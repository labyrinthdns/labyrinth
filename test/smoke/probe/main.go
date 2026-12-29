//go:build smoke

// Command probe speaks the protocols that dig and curl cannot be relied on
// for: DNS over QUIC, DNS over HTTP/3 and the dashboard's WebSockets. It exits
// 0 when the check named by its first argument holds.
//
//	probe doq|doh3|dot-oversized|doq-oversized <host:port>
//	probe ws <url> <token> <substring expected in the first message>
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var insecure = &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"doq"}} // self-signed smoke certificate

// localQuery asks for host.local.smoke A, which answers 10.9.9.9.
func localQuery() []byte {
	q := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{"host", "local", "smoke"} {
		q = append(append(q, byte(len(label))), label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// oversizedQuery has a question section larger than the server's pooled 4 KiB
// buffer; one such query over DoT or DoQ used to kill the process.
func oversizedQuery() []byte {
	q := []byte{0, 0, 1, 0, 0x04, 0xB0, 0, 0, 0, 0, 0, 0}
	return append(q, bytes.Repeat([]byte{0, 0, 1, 0, 1}, 1200)...)
}

func frame(q []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...) }

func unframe(r io.Reader) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(head))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func overDoQ(ctx context.Context, addr string, q []byte) ([]byte, error) {
	conn, err := quic.DialAddr(ctx, addr, insecure, nil)
	if err != nil {
		return nil, err
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write(frame(q)); err != nil {
		return nil, err
	}
	stream.Close()
	stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	return unframe(stream)
}

func overDoT(addr string, q []byte) ([]byte, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(frame(q)); err != nil {
		return nil, err
	}
	return unframe(conn)
}

func overDoH3(ctx context.Context, addr string, q []byte) ([]byte, error) {
	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/dns-query", bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 3 {
		return nil, fmt.Errorf("%s over %s", resp.Status, resp.Proto)
	}
	return io.ReadAll(resp.Body)
}

func wantAddress(msg []byte, err error) error {
	if err == nil && !bytes.HasSuffix(msg, []byte{0, 4, 10, 9, 9, 9}) {
		err = fmt.Errorf("unexpected answer %x", msg)
	}
	return err
}

func wantFormErr(msg []byte, err error) error {
	if err == nil && (len(msg) < 12 || msg[3]&0x0F != 1) {
		err = fmt.Errorf("want FORMERR, got %d octets", len(msg))
	}
	return err
}

func webSocket(ctx context.Context, url, token, want string) error {
	conn, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + token}},
	})
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	_, msg, err := conn.Read(ctx)
	if err == nil && !strings.Contains(string(msg), want) {
		err = fmt.Errorf("first message %.200s", msg)
	}
	return err
}

func run(args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch {
	case len(args) == 2 && args[0] == "doq":
		return wantAddress(overDoQ(ctx, args[1], localQuery()))
	case len(args) == 2 && args[0] == "doh3":
		return wantAddress(overDoH3(ctx, args[1], localQuery()))
	case len(args) == 2 && args[0] == "dot-oversized":
		return wantFormErr(overDoT(args[1], oversizedQuery()))
	case len(args) == 2 && args[0] == "doq-oversized":
		return wantFormErr(overDoQ(ctx, args[1], oversizedQuery()))
	case len(args) == 4 && args[0] == "ws":
		return webSocket(ctx, args[1], args[2], args[3])
	}
	return fmt.Errorf("unknown check %q", args)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
