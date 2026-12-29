package dns

import (
	"bytes"
	"testing"
)

// TestDottedLabelRoundTrip: a label containing '.' or '\' octets must survive
// decode -> encode unchanged (RFC 1035 §5.1 escapes). Before, "a.b" as one
// label came back as two labels, and a leading '.' re-encoded as an empty
// label that ended the wire name early.
func TestDottedLabelRoundTrip(t *testing.T) {
	cases := []struct {
		wire []byte
		pres string
	}{
		{[]byte{3, 'a', '.', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}, `a\.b.example`},
		{[]byte{2, '.', 'x', 0}, `\.x`},
		{[]byte{1, '.', 0}, `\.`},
		{[]byte{2, 'a', '\\', 1, 'z', 0}, `a\\.z`},
		{[]byte{1, '\\', 0}, `\\`},
	}
	for _, tc := range cases {
		name, _, err := DecodeName(tc.wire, 0)
		if err != nil || name != tc.pres {
			t.Fatalf("DecodeName(%v) = %q, %v; want %q", tc.wire, name, err, tc.pres)
		}
		got, err := EncodeNameToBytes(name)
		if err != nil || !bytes.Equal(got, tc.wire) {
			t.Errorf("EncodeNameToBytes(%q) = %v, %v; want %v", name, got, err, tc.wire)
		}
		if plain := encodePlainName(name); !bytes.Equal(plain, tc.wire) {
			t.Errorf("encodePlainName(%q) = %v", name, plain)
		}
		w := newWireWriter(make([]byte, 64))
		if err := EncodeName(w, name); err != nil || !bytes.Equal(w.bytes(), tc.wire) {
			t.Errorf("EncodeName(%q) = %v, %v", name, w.bytes(), err)
		}
		// Trailing root dot is accepted and ignored.
		if got, _ := EncodeNameToBytes(name + "."); !bytes.Equal(got, tc.wire) {
			t.Errorf("with root dot: %v", got)
		}
	}
}

func TestEncodeRejectsEmptyLabelsAndBadEscapes(t *testing.T) {
	for _, name := range []string{"a..b", ".a", "a.b..", `a\`, `a\\\`, `a\.b..c`, `a\.b..`} {
		if _, err := EncodeNameToBytes(name); err == nil {
			t.Errorf("EncodeNameToBytes(%q) accepted", name)
		}
		if err := EncodeName(newWireWriter(make([]byte, 64)), name); err == nil {
			t.Errorf("EncodeName(%q) accepted", name)
		}
	}
	// The plain encoder cannot fail; it drops empty labels instead of
	// emitting a zero-length label mid-name.
	if got := encodePlainName("a..b"); !bytes.Equal(got, []byte{1, 'a', 1, 'b', 0}) {
		t.Errorf("encodePlainName(a..b) = %v", got)
	}
	// Compression keys keep escaped labels distinct from split ones.
	w := newWireWriter(make([]byte, 128))
	EncodeName(w, `a\.b.example`)
	before := w.offset
	EncodeName(w, "a.b.example")
	if w.offset-before == 2 {
		t.Fatal(`"a.b.example" compressed against the single-label "a\.b"`)
	}
}

func TestDecodeNameEscapedLengthLimit(t *testing.T) {
	// 4 labels of 63 dots = 4*64+1 = 257 wire octets: too long, even though
	// the escape-doubled presentation length is what grows.
	var wire []byte
	for i := 0; i < 3; i++ {
		wire = append(wire, 63)
		wire = append(wire, bytes.Repeat([]byte{'.'}, 63)...)
	}
	wire = append(wire, 61)
	wire = append(wire, bytes.Repeat([]byte{'.'}, 61)...)
	wire = append(wire, 0) // 3*64+62+1 = 255: exactly the limit
	if _, _, err := DecodeName(wire, 0); err != nil {
		t.Fatalf("255-octet dotted name rejected: %v", err)
	}
	wire = append(wire[:len(wire)-1], 1, 'x', 0)
	if _, _, err := DecodeName(wire, 0); err != errNameTooLong {
		t.Fatalf("257-octet name: %v", err)
	}
}
