package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func querySubscriberCount(s *AdminServer) int {
	s.queryLog.subMu.Lock()
	defer s.queryLog.subMu.Unlock()
	return len(s.queryLog.subs)
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func withPingInterval(t *testing.T, d time.Duration) {
	t.Helper()
	orig := wsKeepalivePingInterval
	wsKeepalivePingInterval = d
	t.Cleanup(func() { wsKeepalivePingInterval = orig })
}

// readQueryEntries reads WS frames in the background (which is also what lets
// the client answer server pings) and forwards decoded entries.
func readQueryEntries(ctx context.Context, conn *websocket.Conn) <-chan QueryEntry {
	out := make(chan QueryEntry, 256)
	go func() {
		defer close(out)
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var e QueryEntry
			if json.Unmarshal(data, &e) == nil {
				out <- e
			}
		}
	}()
	return out
}

func TestQueryStreamWS_BackfillThenLive(t *testing.T) {
	srv := testAdminServer(t)
	srv.RecordQuery("192.0.2.1", "before.org", "A", "NOERROR", false, 1)
	conn, ctx := dialRoutedWS(t, srv, "/api/queries/stream")
	entries := readQueryEntries(ctx, conn)

	select {
	case e := <-entries:
		if e.QName != "before.org" {
			t.Fatalf("backfill entry = %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no backfill entry")
	}
	waitFor(t, 5*time.Second, "subscription", func() bool { return querySubscriberCount(srv) == 1 })
	srv.RecordQuery("192.0.2.1", "after.org", "AAAA", "NXDOMAIN", false, 2)
	select {
	case e := <-entries:
		if e.QName != "after.org" || e.RCode != "NXDOMAIN" {
			t.Fatalf("live entry = %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no live entry")
	}
}

// Regression: handleQueryStreamWS never read from the socket, so the pong for
// its keepalive Ping was never processed. Each Ping blocked for its full 10s
// timeout (stalling the stream) and then failed, closing a healthy client.
func TestQueryStreamWS_KeepalivePingKeepsHealthyStream(t *testing.T) {
	withPingInterval(t, 30*time.Millisecond)
	srv := testAdminServer(t)
	conn, ctx := dialRoutedWS(t, srv, "/api/queries/stream")
	entries := readQueryEntries(ctx, conn)
	waitFor(t, 5*time.Second, "subscription", func() bool { return querySubscriberCount(srv) == 1 })

	// Let several keepalive pings happen, then verify entries still flow
	// promptly on the same connection.
	for i := 0; i < 3; i++ {
		time.Sleep(100 * time.Millisecond)
		srv.RecordQuery("192.0.2.9", "alive.org", "A", "NOERROR", false, 1)
		select {
		case e, ok := <-entries:
			if !ok {
				t.Fatalf("round %d: stream closed by server", i)
			}
			if e.QName != "alive.org" {
				t.Fatalf("round %d: entry = %+v", i, e)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("round %d: entry not delivered within 2s (stream stalled on keepalive ping)", i)
		}
	}
}

// A client going away is noticed without waiting for the next write or ping,
// so its subscription is released promptly.
func TestQueryStreamWS_ClientCloseReleasesSubscription(t *testing.T) {
	srv := testAdminServer(t)
	conn, _ := dialRoutedWS(t, srv, "/api/queries/stream")
	waitFor(t, 5*time.Second, "subscription", func() bool { return querySubscriberCount(srv) == 1 })
	_ = conn.Close(websocket.StatusNormalClosure, "bye")
	waitFor(t, 5*time.Second, "unsubscribe after client close", func() bool { return querySubscriberCount(srv) == 0 })
}

// ---------------------------------------------------------------------------
// Time-series WebSocket
// ---------------------------------------------------------------------------

func TestParseTSSubscription_Branches(t *testing.T) {
	if sub, ok := parseTSSubscription("", "", ""); !ok || sub.Mode != "live" || sub.PushEvery != time.Second {
		t.Fatalf("default live = %+v %v", sub, ok)
	}
	sub, ok := parseTSSubscription("history", "24h", "")
	if !ok || sub.Window != 24*time.Hour || sub.InterStr != "15m" || sub.Interval != 15*time.Minute {
		t.Fatalf("24h default interval = %+v %v", sub, ok)
	}
	if sub, ok := parseTSSubscription("history", "1h", "5m"); !ok || sub.Interval != 5*time.Minute || sub.Window != time.Hour {
		t.Fatalf("1h/5m = %+v %v", sub, ok)
	}
	for _, c := range [][3]string{
		{"stream", "", ""},
		{"history", "7d", ""},
		{"history", "1h", "1m"},
		// "live" is a key of validTSSubscriptions but not a duration.
		{"history", "live", "1s"},
	} {
		if sub, ok := parseTSSubscription(c[0], c[1], c[2]); ok {
			t.Errorf("parseTSSubscription%v = %+v, want rejection", c, sub)
		}
	}
}

func readTSMessage(t *testing.T, ctx context.Context, conn *websocket.Conn) tsMessage {
	t.Helper()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var m tsMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("decode %q: %v", data, err)
	}
	return m
}

// Subscription updates are applied by the read goroutine; malformed or
// invalid updates are ignored and the stream keeps its subscription. Keepalive
// pings succeed because the handler reads the socket.
func TestTimeSeriesWS_SubscriptionUpdatesAndKeepalive(t *testing.T) {
	withPingInterval(t, 20*time.Millisecond)
	srv := testAdminServer(t)
	srv.timeSeries.Record(true, 1, false)
	conn, ctx := dialRoutedWS(t, srv, "/api/stats/timeseries/ws?mode=live")

	if m := readTSMessage(t, ctx, conn); m.Mode != "live" || m.Delta {
		t.Fatalf("initial = %+v", m)
	}
	for _, msg := range []string{"not json", `{"mode":"history","window":"7d"}`} {
		if err := conn.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
			t.Fatal(err)
		}
	}
	// Ignored updates: the next push is still a live delta.
	if m := readTSMessage(t, ctx, conn); m.Mode != "live" || !m.Delta {
		t.Fatalf("after ignored updates = %+v", m)
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"mode":"history","window":"15m","interval":"1m"}`)); err != nil {
		t.Fatal(err)
	}
	// The push ticker keeps running at the live cadence until it is reset,
	// after which history snapshots arrive.
	deadline := time.Now().Add(5 * time.Second)
	for {
		m := readTSMessage(t, ctx, conn)
		if m.Mode == "history" {
			if m.Window != "15m" || m.Interval != "1m" || m.Delta {
				t.Fatalf("history push = %+v", m)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("subscription update never applied")
		}
	}
}

func TestTimeSeriesWS_RejectsNonUpgrade(t *testing.T) {
	srv := testAdminServer(t)
	w := httptest.NewRecorder()
	srv.handleTimeSeriesWS(w, httptest.NewRequest(http.MethodGet, "/api/stats/timeseries/ws", nil))
	if w.Code < 400 {
		t.Fatalf("plain GET = %d", w.Code)
	}
}

// When the client is already gone, the initial push fails and the handler
// returns instead of entering its loop.
func TestTimeSeriesWS_InitialPushFailureReturns(t *testing.T) {
	srv := testAdminServer(t)
	done := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		// Cancel the request context before the handler runs its writes.
		ctx, cancel := context.WithCancel(r.Context())
		cancel()
		srv.handleTimeSeriesWS(w, r.WithContext(ctx))
		close(done)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/ws", nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	_ = readQueryEntries(ctx, conn) // answers the server's close handshake
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after failed initial push")
	}
}
