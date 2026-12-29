package dns

import "encoding/binary"

// wireReader is a zero-allocation cursor reader over a byte slice.
type wireReader struct {
	buf    []byte
	offset int
}

func newWireReader(buf []byte) *wireReader {
	return &wireReader{buf: buf, offset: 0}
}

func (r *wireReader) remaining() int {
	return len(r.buf) - r.offset
}

func (r *wireReader) readUint16() (uint16, error) {
	if r.remaining() < 2 {
		return 0, errTruncated
	}
	v := binary.BigEndian.Uint16(r.buf[r.offset:])
	r.offset += 2
	return v, nil
}

func (r *wireReader) readUint32() (uint32, error) {
	if r.remaining() < 4 {
		return 0, errTruncated
	}
	v := binary.BigEndian.Uint32(r.buf[r.offset:])
	r.offset += 4
	return v, nil
}

func (r *wireReader) readBytes(n int) ([]byte, error) {
	if r.remaining() < n {
		return nil, errTruncated
	}
	b := r.buf[r.offset : r.offset+n]
	r.offset += n
	return b, nil
}

func (r *wireReader) peek() (byte, error) {
	if r.remaining() < 1 {
		return 0, errTruncated
	}
	return r.buf[r.offset], nil
}

// wireWriter is a cursor writer that builds DNS messages into a pre-allocated buffer.
type wireWriter struct {
	buf        []byte
	offset     int
	compressed map[string]int
}

func newWireWriter(buf []byte) *wireWriter {
	return &wireWriter{
		buf:        buf,
		offset:     0,
		compressed: make(map[string]int, 16),
	}
}

func (w *wireWriter) writeUint16(v uint16) error {
	if len(w.buf)-w.offset < 2 {
		return errBufferFull
	}
	binary.BigEndian.PutUint16(w.buf[w.offset:], v)
	w.offset += 2
	return nil
}

func (w *wireWriter) writeUint32(v uint32) error {
	if len(w.buf)-w.offset < 4 {
		return errBufferFull
	}
	binary.BigEndian.PutUint32(w.buf[w.offset:], v)
	w.offset += 4
	return nil
}

func (w *wireWriter) writeBytes(b []byte) error {
	if len(w.buf)-w.offset < len(b) {
		return errBufferFull
	}
	copy(w.buf[w.offset:], b)
	w.offset += len(b)
	return nil
}

func (w *wireWriter) bytes() []byte {
	return w.buf[:w.offset]
}

// Unpack parses a DNS message from wire format.
func Unpack(buf []byte) (*Message, error) {
	if len(buf) < 12 {
		return nil, errTruncated
	}

	msg := &Message{}
	msg.Raw = make([]byte, len(buf))
	copy(msg.Raw, buf)

	r := newWireReader(buf)

	// Cannot fail: the 12-octet header is present (checked above).
	_ = msg.Header.Unpack(r)

	// Questions
	offset := r.offset
	for i := 0; i < int(msg.Header.QDCount); i++ {
		q, newOffset, err := UnpackQuestion(buf, offset)
		if err != nil {
			return nil, err
		}
		offset = newOffset
		msg.Questions = append(msg.Questions, q)
	}

	// Helper: unpack N resource records
	unpackRRs := func(count uint16) ([]ResourceRecord, error) {
		var rrs []ResourceRecord
		for i := 0; i < int(count); i++ {
			rr, newOffset, err := UnpackRR(buf, offset)
			if err != nil {
				return nil, err
			}
			rrs = append(rrs, rr)
			offset = newOffset
		}
		return rrs, nil
	}

	var err error

	if msg.Answers, err = unpackRRs(msg.Header.ANCount); err != nil {
		return nil, err
	}
	if msg.Authority, err = unpackRRs(msg.Header.NSCount); err != nil {
		return nil, err
	}
	if msg.Additional, err = unpackRRs(msg.Header.ARCount); err != nil {
		return nil, err
	}

	// Extract EDNS0 from Additional
	for i, rr := range msg.Additional {
		if rr.Type == TypeOPT {
			msg.EDNS0, _ = ParseOPT(&msg.Additional[i])
			break
		}
	}

	return msg, nil
}

// Pack serializes a DNS message to wire format.
func Pack(msg *Message, buf []byte) ([]byte, error) {
	// Reject counts that would wrap when written to the 16-bit header fields.
	if len(msg.Questions) > 0xFFFF || len(msg.Answers) > 0xFFFF || len(msg.Authority) > 0xFFFF || len(msg.Additional) > 0xFFFF {
		return nil, errInvalidMessage
	}
	w := newWireWriter(buf)

	// Update counts
	msg.Header.QDCount = uint16(len(msg.Questions))
	msg.Header.ANCount = uint16(len(msg.Answers))
	msg.Header.NSCount = uint16(len(msg.Authority))
	msg.Header.ARCount = uint16(len(msg.Additional))

	if err := msg.Header.Pack(w); err != nil {
		return nil, err
	}

	// Questions
	for _, q := range msg.Questions {
		if err := EncodeName(w, q.Name); err != nil {
			return nil, err
		}
		if err := w.writeUint16(q.Type); err != nil {
			return nil, err
		}
		if err := w.writeUint16(q.Class); err != nil {
			return nil, err
		}
	}

	// Pack resource records with RDATA name compression for applicable types
	packRRs := func(rrs []ResourceRecord) error {
		for _, rr := range rrs {
			if err := EncodeName(w, rr.Name); err != nil {
				return err
			}
			if err := w.writeUint16(rr.Type); err != nil {
				return err
			}
			if err := w.writeUint16(rr.Class); err != nil {
				return err
			}
			if err := w.writeUint32(rr.TTL); err != nil {
				return err
			}

			if err := packRData(w, rr); err != nil {
				return err
			}
		}
		return nil
	}

	if err := packRRs(msg.Answers); err != nil {
		return nil, err
	}
	if err := packRRs(msg.Authority); err != nil {
		return nil, err
	}
	if err := packRRs(msg.Additional); err != nil {
		return nil, err
	}

	return w.bytes(), nil
}

// writeUncompressedName writes a domain name into RDATA WITHOUT compression.
// RFC 3597 §4 forbids a receiver from decompressing names inside the RDATA of
// any type not on the RFC 1035 §4.1.4 "well-known" list, so emitting a
// compression pointer there is read back as literal bytes (0xC0…) and corrupts
// the name. Several types mandate this explicitly: RRSIG Signer's Name
// (RFC 4034 §3.1.7), NSEC Next Domain Name (RFC 4034 §4.1.3 / §6.2), DNAME
// target (RFC 6672 §2.1) and SRV target (RFC 2782). Keying compression
// case-insensitively (for 0x20) makes these names match earlier owners more
// often, so they MUST be written out in full.
//
// Every caller passes a name DecodeName just produced from RDATA, and such a
// name always re-encodes (labels and escapes are preserved), so the encode
// error is impossible here.
func writeUncompressedName(w *wireWriter, name string) error {
	nb, _ := EncodeNameToBytes(name)
	return w.writeBytes(nb)
}

// packRData writes a resource record's RDATA to the wire writer. RDATA domain
// names on the RFC 1035 §4.1.4 well-known list (NS, CNAME, PTR, MX, SOA) are
// re-encoded with compression; names in all other types (DNAME, SRV, RRSIG,
// NSEC) are written uncompressed per RFC 3597 §4. Remaining types are raw.
func packRData(w *wireWriter, rr ResourceRecord) error {
	// Reserve 2 bytes for RDLENGTH, fill in after writing RDATA
	rdLenOffset := w.offset
	if err := w.writeUint16(0); err != nil { // placeholder
		return err
	}
	rdStart := w.offset

	var err error
	if len(rr.RData) == 0 {
		// Nothing to write — RDLENGTH stays 0
		binary.BigEndian.PutUint16(w.buf[rdLenOffset:], 0)
		return nil
	}

	switch rr.Type {
	case TypeNS, TypeCNAME, TypePTR:
		// Single domain name — decompress from RData, re-encode with compression
		// (RFC 1035 §4.1.4 lists these as compressible).
		name, _, nameErr := DecodeName(rr.RData, 0)
		if nameErr != nil {
			err = w.writeBytes(rr.RData)
		} else {
			err = EncodeName(w, name)
		}

	case TypeDNAME:
		// RFC 6672 §2.1: the DNAME target MUST NOT be compressed.
		name, _, nameErr := DecodeName(rr.RData, 0)
		if nameErr != nil {
			err = w.writeBytes(rr.RData)
		} else {
			err = writeUncompressedName(w, name)
		}

	case TypeMX:
		if len(rr.RData) >= 2 {
			// uint16 preference + domain name
			if err = w.writeBytes(rr.RData[:2]); err != nil {
				return err
			}
			name, _, nameErr := DecodeName(rr.RData, 2)
			if nameErr != nil {
				err = w.writeBytes(rr.RData[2:])
			} else {
				err = EncodeName(w, name)
			}
		} else {
			err = w.writeBytes(rr.RData)
		}

	case TypeSOA:
		mname, off1, err1 := DecodeName(rr.RData, 0)
		if err1 != nil {
			err = w.writeBytes(rr.RData)
			break
		}
		rname, off2, err2 := DecodeName(rr.RData, off1)
		if err2 != nil {
			err = w.writeBytes(rr.RData)
			break
		}
		if err = EncodeName(w, mname); err != nil {
			return err
		}
		if err = EncodeName(w, rname); err != nil {
			return err
		}
		// 5 × uint32 serials
		remaining := rr.RData[off2:]
		err = w.writeBytes(remaining)

	case TypeSRV:
		if len(rr.RData) >= 6 {
			// uint16 priority + uint16 weight + uint16 port + domain name
			if err = w.writeBytes(rr.RData[:6]); err != nil {
				return err
			}
			name, _, nameErr := DecodeName(rr.RData, 6)
			if nameErr != nil {
				err = w.writeBytes(rr.RData[6:])
			} else {
				err = writeUncompressedName(w, name) // RFC 2782: SRV target not compressed
			}
		} else {
			err = w.writeBytes(rr.RData)
		}

	case TypeRRSIG:
		// 18 bytes fixed fields + signer name (plain) + signature
		if len(rr.RData) >= 18 {
			if err = w.writeBytes(rr.RData[:18]); err != nil {
				return err
			}
			signerName, nameEnd, nameErr := DecodeName(rr.RData, 18)
			if nameErr != nil {
				err = w.writeBytes(rr.RData[18:])
			} else {
				if err = writeUncompressedName(w, signerName); err != nil {
					return err
				}
				// Write signature bytes after the signer name
				if nameEnd < len(rr.RData) {
					err = w.writeBytes(rr.RData[nameEnd:])
				}
			}
		} else {
			err = w.writeBytes(rr.RData)
		}

	case TypeNSEC:
		// Next domain name (plain) + type bitmaps
		name, nameEnd, nameErr := DecodeName(rr.RData, 0)
		if nameErr != nil {
			err = w.writeBytes(rr.RData)
		} else {
			if err = writeUncompressedName(w, name); err != nil {
				return err
			}
			if nameEnd < len(rr.RData) {
				err = w.writeBytes(rr.RData[nameEnd:])
			}
		}

	default:
		// A, AAAA, TXT, OPT, unknown: write raw
		err = w.writeBytes(rr.RData)
	}

	if err != nil {
		return err
	}

	// Patch RDLENGTH with actual bytes written
	rdLen := w.offset - rdStart
	if rdLen > 0xFFFF {
		return errInvalidMessage
	}
	binary.BigEndian.PutUint16(w.buf[rdLenOffset:], uint16(rdLen))
	return nil
}
