package server

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

// oversizedQuestionQuery is a stream-transport query whose question section
// alone exceeds the 4 KiB pooled buffer.
func oversizedQuestionQuery() []byte {
	const questions = 1200
	q := make([]byte, 12, 12+questions*5)
	binary.BigEndian.PutUint16(q[0:2], 0xBEEF)
	binary.BigEndian.PutUint16(q[4:6], questions)
	for i := 0; i < questions; i++ {
		q = append(q, 0, 0, 1, 0, 1) // root A IN
	}
	return q
}

// A question section larger than the pooled scratch buffer made buildError
// slice past its capacity. The recovery handler in Handle called buildError
// again and panicked a second time, so the panic escaped; DoT and DoQ had no
// recover of their own and one unauthenticated query killed the process.
func TestHandle_OversizedQuestionSectionDoesNotPanic(t *testing.T) {
	h := testHandler()
	query := oversizedQuestionQuery()
	resp, err := h.Handle(query, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	if got := resp[3] & 0x0F; got != dns.RCodeFormErr {
		t.Errorf("rcode = %d, want FORMERR", got)
	}
	if !bytes.Equal(resp[12:], query[12:]) {
		t.Error("question section not echoed intact")
	}
}
