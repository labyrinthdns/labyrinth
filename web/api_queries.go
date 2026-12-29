package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"
)

// handleRecentQueries handles GET /api/queries/recent?limit=50.
func (s *AdminServer) handleRecentQueries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 1000 {
		limit = 1000
	}

	entries := s.queryLog.Recent(limit)
	if entries == nil {
		entries = []QueryEntry{}
	}

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"entries": entries,
		"count":   len(entries),
	})
}

// handleQueryStreamWS handles WebSocket upgrade for live query streaming.
// On connect, sends the last 50 entries as backfill, then streams new entries.
func (s *AdminServer) handleQueryStreamWS(w http.ResponseWriter, r *http.Request) {
	// H-2: enforce same-origin for WS upgrade. nhooyr/websocket compares
	// Origin to Host when InsecureSkipVerify is false; missing Origin
	// (non-browser clients) is allowed.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		s.logger.Error("websocket accept failed", "error", err)
		return
	}
	conn.SetReadLimit(MaxWebSocketMessageBytes)
	defer conn.Close(websocket.StatusNormalClosure, "closing")

	// The stream is server→client only, but coder/websocket processes
	// control frames (the pong for the keepalive Ping below, the peer's
	// close) only while something reads the connection. Without a reader
	// every Ping waited for a pong that was never read, timed out, and tore
	// down a healthy stream ~40s after it opened. CloseRead runs that reader
	// and cancels ctx as soon as the peer goes away.
	ctx := conn.CloseRead(r.Context())

	// The backfill and the subscription are taken together, so an entry
	// recorded while the backfill is being written is neither lost nor doubled.
	subID, ch, backfill := s.queryLog.SubscribeWithRecent(50)
	defer s.queryLog.Unsubscribe(subID)
	for _, entry := range backfill {
		if writeWSJSON(ctx, conn, entry) != nil {
			return
		}
	}

	// Keepalive: send a websocket ping every 30s. This both surfaces dead
	// peers quickly (browser tab in background, laptop asleep, NAT/proxy
	// idle timeout) and keeps intermediaries from silently dropping the
	// connection. Without this, clients can sit on a zombie OPEN socket
	// until TCP RST eventually arrives — minutes later.
	pingTicker := time.NewTicker(wsKeepalivePingInterval)
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pingTicker.C:
			pingCtx, cancel := context.WithTimeout(ctx, wsPingTimeout)
			err := conn.Ping(pingCtx)
			cancel()
			if err != nil {
				return
			}
		case entry, ok := <-ch:
			if !ok {
				return
			}
			if writeWSJSON(ctx, conn, entry) != nil {
				return
			}
		}
	}
}

// wsWriteTimeout and wsPingTimeout bound how long a client that stopped
// reading can hold a stream. Variables so tests need not wait them out.
var (
	wsWriteTimeout = 5 * time.Second
	wsPingTimeout  = 10 * time.Second
)

// writeWSJSON sends v as one text frame. The messages are plain structs of
// this package, which always marshal.
func writeWSJSON(ctx context.Context, conn *websocket.Conn, v any) error {
	data, _ := json.Marshal(v)
	writeCtx, cancel := context.WithTimeout(ctx, wsWriteTimeout)
	defer cancel()
	// A deadline that passes during the write breaks the connection even when
	// the frame itself still went out.
	return errors.Join(conn.Write(writeCtx, websocket.MessageText, data), writeCtx.Err())
}
