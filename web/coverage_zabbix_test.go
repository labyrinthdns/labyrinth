package web

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/cache"
	"github.com/labyrinthdns/labyrinth/metrics"
)

func zbxdFrame(key string) []byte {
	out := []byte("ZBXD\x01")
	l := make([]byte, 8)
	binary.LittleEndian.PutUint64(l, uint64(len(key)))
	out = append(out, l...)
	return append(out, key...)
}

func readZabbixReply(t *testing.T, r io.Reader) string {
	t.Helper()
	body, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if len(body) < 13 || string(body[:5]) != "ZBXD\x01" {
		t.Fatalf("bad reply header: %q", body)
	}
	if n := binary.LittleEndian.Uint64(body[5:13]); int(n) != len(body)-13 {
		t.Fatalf("declared length %d != payload %d", n, len(body)-13)
	}
	return string(body[13:])
}

func TestZabbixFrameIncomplete(t *testing.T) {
	frame := zbxdFrame("labyrinth.uptime")
	cases := []struct {
		in   []byte
		want bool
	}{
		{nil, true},                     // empty is a prefix of the signature
		{[]byte("ZB"), true},            // signature prefix
		{[]byte("ag"), false},           // plain-text request
		{[]byte("agent.ping\n"), false}, // plain-text request
		{frame[:9], true},               // header incomplete
		{frame[:15], true},              // payload incomplete
		{frame, false},                  // complete
		{[]byte("ZBXD\x02aaaaaaaaaaaa"), false},
	}
	for _, c := range cases {
		if got := zabbixFrameIncomplete(c.in); got != c.want {
			t.Errorf("zabbixFrameIncomplete(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// End-to-end over TCP: a ZBXD frame split across several writes is
// reassembled before the key is resolved.
func TestStartZabbixAgent_SplitFrameOverTCP(t *testing.T) {
	m := metrics.NewMetrics()
	c := cache.NewCache(100, 5, 60, 10, m)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if err := StartZabbixAgent(context.Background(), "127.0.0.1:notaport", m, c, logger); err == nil ||
		!strings.Contains(err.Error(), "zabbix agent listen") {
		t.Fatalf("bad addr err = %v", err)
	}

	addr := freeLoopbackPort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- StartZabbixAgent(ctx, addr, m, c, logger) }()

	var conn net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for {
		var err error
		conn, err = net.Dial("tcp", addr)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	frame := zbxdFrame("labyrinth.cache.entries")
	for _, part := range [][]byte{frame[:3], frame[3:9], frame[9:16], frame[16:]} {
		if _, err := conn.Write(part); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := readZabbixReply(t, conn); got != "0" {
		t.Fatalf("cache.entries reply = %q, want 0", got)
	}
	conn.Close()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("agent returned %v on shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not stop")
	}
}

type errAfterConn struct {
	net.Conn
	first []byte
	reads int
}

func (c *errAfterConn) Read(p []byte) (int, error) {
	c.reads++
	if c.reads == 1 {
		return copy(p, c.first), nil
	}
	return 0, errors.New("connection reset")
}
func (c *errAfterConn) Write(p []byte) (int, error) { return 0, errors.New("unexpected write") }
func (c *errAfterConn) SetDeadline(time.Time) error { return nil }
func (c *errAfterConn) Close() error                { return nil }

// A transport error mid-frame drops the connection without replying.
func TestHandleZabbixConn_ReadErrorMidFrame(t *testing.T) {
	m := metrics.NewMetrics()
	c := cache.NewCache(100, 5, 60, 10, m)
	conn := &errAfterConn{first: zbxdFrame("labyrinth.uptime")[:7]}
	handleZabbixConn(conn, m, c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if conn.reads != 2 {
		t.Fatalf("reads = %d, want 2 (partial frame then error)", conn.reads)
	}
}
