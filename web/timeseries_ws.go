package web

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// tsSubscription holds the current subscription parameters for a time-series WS client.
type tsSubscription struct {
	Mode      string        `json:"mode"`     // "live" or "history"
	Window    time.Duration `json:"-"`        // 60s for live; 15m/1h/24h for history
	Interval  time.Duration `json:"-"`        // 2s for live; 1m/2m/5m/15m/30m/1h for history
	PushEvery time.Duration `json:"-"`        // 2s for live; 10s for history
	WindowStr string        `json:"window"`   // original string
	InterStr  string        `json:"interval"` // original string
}

// tsMessage is the JSON envelope pushed to the client.
// When Delta is true the client merges Buckets by timestamp into its
// existing window instead of replacing the whole series (live mode).
type tsMessage struct {
	Mode     string   `json:"mode"`
	Window   string   `json:"window"`
	Interval string   `json:"interval"`
	Delta    bool     `json:"delta,omitempty"`
	Buckets  []Bucket `json:"buckets"`
}

// tsClientUpdate is sent by the client to change subscription on the fly.
type tsClientUpdate struct {
	Mode     string `json:"mode"`
	Window   string `json:"window"`
	Interval string `json:"interval"`
}

// validTSSubscriptions defines the allowed (window → interval[]) combos.
var validTSSubscriptions = map[string][]string{
	"15m": {"1m"},
	"1h":  {"2m", "5m"},
	"24h": {"15m", "30m", "1h"},
}

// parseTSSubscription validates and builds a tsSubscription from string params.
func parseTSSubscription(mode, windowStr, intervalStr string) (*tsSubscription, bool) {
	if mode == "" {
		mode = "live"
	}

	// Normalise: for live mode, window and interval are fixed.
	if mode == "live" {
		return &tsSubscription{
			Mode:      "live",
			Window:    60 * time.Second,
			Interval:  1 * time.Second,
			PushEvery: 1 * time.Second,
			WindowStr: "1m",
			InterStr:  "1s",
		}, true
	}

	if mode != "history" {
		return nil, false
	}

	allowed, ok := validTSSubscriptions[windowStr]
	if !ok {
		return nil, false
	}

	found := false
	if intervalStr == "" {
		intervalStr = allowed[0] // default to first option
		found = true
	} else {
		for _, a := range allowed {
			if a == intervalStr {
				found = true
				break
			}
		}
	}
	if !found {
		return nil, false
	}

	// Both are keys of the table above, which are valid durations.
	window, _ := time.ParseDuration(windowStr)
	interval, _ := time.ParseDuration(intervalStr)

	return &tsSubscription{
		Mode:      "history",
		Window:    window,
		Interval:  interval,
		PushEvery: 10 * time.Second,
		WindowStr: windowStr,
		InterStr:  intervalStr,
	}, true
}

// handleTimeSeriesWS handles WebSocket connections for time-series streaming.
// Query params: mode=live|history, window=15m|1h|24h, interval=1m|2m|5m|15m|30m|1h
func (s *AdminServer) handleTimeSeriesWS(w http.ResponseWriter, r *http.Request) {
	// H-2: enforce same-origin for WS upgrade.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		s.logger.Error("timeseries ws accept failed", "error", err)
		return
	}
	conn.SetReadLimit(MaxWebSocketMessageBytes)
	defer conn.Close(websocket.StatusNormalClosure, "closing")

	q := r.URL.Query()
	sub, ok := parseTSSubscription(q.Get("mode"), q.Get("window"), q.Get("interval"))
	if !ok {
		conn.Close(websocket.StatusPolicyViolation, "invalid subscription params")
		return
	}

	// The request context does not end when a hijacked connection does, so the
	// reader below cancels ctx once the client is gone.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Channel for subscription updates from client messages.
	var subMu sync.Mutex

	// Read goroutine: listen for client subscription updates.
	go func() {
		defer cancel()
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var update tsClientUpdate
			if err := json.Unmarshal(data, &update); err != nil {
				continue
			}
			newSub, ok := parseTSSubscription(update.Mode, update.Window, update.Interval)
			if !ok {
				continue
			}
			subMu.Lock()
			*sub = *newSub
			subMu.Unlock()
		}
	}()

	// The reader goroutine above can rewrite *sub at any time, so every use
	// takes a copy under subMu, which is not held across the network write.
	currentSub := func() tsSubscription {
		subMu.Lock()
		defer subMu.Unlock()
		return *sub
	}
	interval := currentSub().PushEvery
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Keepalive ping — see handleQueryStreamWS for rationale.
	pingTicker := time.NewTicker(wsKeepalivePingInterval)
	defer pingTicker.Stop()

	// The first push is a full snapshot. Later ones are, in live mode, only the
	// last 2 buckets as a delta merge; history mode always sends the full
	// aggregated snapshot.
	for first := true; ; first = false {
		cur := currentSub()
		if cur.PushEvery != interval {
			interval = cur.PushEvery
			ticker.Reset(interval)
		}
		if err := s.pushTimeSeries(ctx, conn, &cur, !first && cur.Mode == "live"); err != nil {
			return
		}

		for due := false; !due; {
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
			case <-ticker.C:
				due = true
			}
		}
	}
}

// pushTimeSeries sends a time-series snapshot (or live delta) to the WebSocket client.
func (s *AdminServer) pushTimeSeries(ctx context.Context, conn *websocket.Conn, sub *tsSubscription, delta bool) error {
	var buckets []Bucket
	if delta && sub.Mode == "live" {
		buckets = s.timeSeries.LatestBuckets(2)
		for i := range buckets {
			total := buckets[i].CacheHits + buckets[i].CacheMisses
			if total > 0 {
				buckets[i].CacheHitRatio = float64(buckets[i].CacheHits) / float64(total)
			}
		}
	} else {
		buckets = s.timeSeries.SnapshotAggregated(sub.Window, sub.Interval)
	}
	if buckets == nil {
		buckets = []Bucket{}
	}

	msg := tsMessage{
		Mode:     sub.Mode,
		Window:   sub.WindowStr,
		Interval: sub.InterStr,
		Delta:    delta,
		Buckets:  buckets,
	}

	return writeWSJSON(ctx, conn, msg)
}
