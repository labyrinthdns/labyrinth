package web

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/labyrinthdns/labyrinth/config"
)

const (
	dashboardLayoutBeginMarker = "# labyrinth:webui-layout begin"
	dashboardLayoutEndMarker   = "# labyrinth:webui-layout end"
)

var allowedDashboardPanels = map[string]struct{}{
	"query_types":      {},
	"network_security": {},
	"top_lists":        {},
}

type dashboardLayoutPayload struct {
	PanelOrder   []string `json:"panel_order"`
	HiddenPanels []string `json:"hidden_panels"`
}

func normalizeDashboardPanelIDs(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(strings.ToLower(raw))
		if id == "" {
			continue
		}
		if _, ok := allowedDashboardPanels[id]; !ok {
			continue
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func buildDashboardLayoutBlock(panelOrder, hiddenPanels []string) string {
	return renderDashboardLayoutBlock(panelOrder, hiddenPanels, true)
}

// renderDashboardLayoutBlock renders the managed layout block. withWebHeader
// emits a top-level "web:" section; without it the block is the body of an
// existing "web:" section (2-space indented, as the config parser expects).
func renderDashboardLayoutBlock(panelOrder, hiddenPanels []string, withWebHeader bool) string {
	var b strings.Builder
	b.WriteString(dashboardLayoutBeginMarker)
	b.WriteString("\n")
	if withWebHeader {
		b.WriteString("web:\n")
	}
	b.WriteString("  dashboard:\n")

	b.WriteString("    panel_order:")
	if len(panelOrder) == 0 {
		b.WriteString(" \"\"\n")
	} else {
		b.WriteString("\n")
		for _, id := range panelOrder {
			b.WriteString("      - ")
			b.WriteString(id)
			b.WriteString("\n")
		}
	}

	b.WriteString("    hidden_panels:")
	if len(hiddenPanels) == 0 {
		b.WriteString(" \"\"\n")
	} else {
		b.WriteString("\n")
		for _, id := range hiddenPanels {
			b.WriteString("      - ")
			b.WriteString(id)
			b.WriteString("\n")
		}
	}

	b.WriteString(dashboardLayoutEndMarker)
	b.WriteString("\n")
	return b.String()
}

// isTopLevelWebHeader reports whether line opens the top-level "web:" mapping
// (column 0, no inline value, optional trailing comment).
func isTopLevelWebHeader(line string) bool {
	if i := strings.Index(line, "#"); i >= 0 {
		line = line[:i]
	}
	return strings.TrimRight(line, " \t\r\n") == "web:"
}

// upsertDashboardLayoutBlock writes the managed layout block into content,
// replacing any previous block.
//
// When the document already has a top-level "web:" section the block is
// nested inside it instead of opening a second "web:" key. A second top-level
// "web:" is accepted by the config parser but is a duplicate YAML key, so
// /api/config/raw (rejectDuplicateYAMLKeys) refused to save the file again
// after any dashboard layout change. A block in that older shape is migrated
// on the next save because the previous block is always removed first.
func upsertDashboardLayoutBlock(content string, panelOrder, hiddenPanels []string) string {
	start := strings.Index(content, dashboardLayoutBeginMarker)
	end := strings.Index(content, dashboardLayoutEndMarker)
	if start >= 0 && end > start {
		end += len(dashboardLayoutEndMarker)
		content = content[:start] + strings.TrimLeft(content[end:], "\r\n")
	}

	lines := strings.SplitAfter(content, "\n")
	for i, line := range lines {
		if !isTopLevelWebHeader(line) {
			continue
		}
		if !strings.HasSuffix(line, "\n") {
			lines[i] = line + "\n"
		}
		block := renderDashboardLayoutBlock(panelOrder, hiddenPanels, false)
		updated := strings.Join(lines[:i+1], "") + block + strings.Join(lines[i+1:], "")
		if !strings.HasSuffix(updated, "\n") {
			updated += "\n"
		}
		return updated
	}

	block := buildDashboardLayoutBlock(panelOrder, hiddenPanels)
	trimmed := strings.TrimRight(content, "\r\n")
	if trimmed == "" {
		return block
	}
	return trimmed + "\n\n" + block
}

// handleDashboardLayout handles GET/PUT /api/dashboard/layout.
func (s *AdminServer) handleDashboardLayout(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.config.Load()
		order := completeDashboardPanelOrder(cfg.Web.Dashboard.PanelOrder)
		hidden := normalizeDashboardPanelIDs(cfg.Web.Dashboard.HiddenPanels)
		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"panel_order":   order,
			"hidden_panels": hidden,
		})
	case http.MethodPut:
		var req dashboardLayoutPayload
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
			return
		}

		panelOrder := completeDashboardPanelOrder(req.PanelOrder)
		hiddenPanels := normalizeDashboardPanelIDs(req.HiddenPanels)

		// Serialise read-modify-write of the on-disk YAML against
		// concurrent /api/config/raw PUT and other dashboard PUTs.
		// Without the lock, two concurrent layout reorders both
		// ReadFile the same baseline, both upsert their own panel
		// order, and writeFileAtomically lets the second writer
		// silently drop the first writer's delta.
		s.configFileMu.Lock()
		defer s.configFileMu.Unlock()

		path := s.configFilePath()
		raw, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "failed to read config: " + err.Error()})
			return
		}

		updated := upsertDashboardLayoutBlock(string(raw), panelOrder, hiddenPanels)
		if err := writeFileAtomically(path, []byte(updated)); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "failed to save dashboard layout: " + err.Error()})
			return
		}

		// Keep in-memory config in sync; preserve runtime config if parse fails.
		// On parse failure, copy-on-write: load → shallow copy → set the
		// dashboard fields on the copy → publish. New slices come from the
		// caller (panelOrder, hiddenPanels), so no aliasing with the
		// previous-snapshot readers.
		if parsed, parseErr := config.Parse([]byte(updated)); parseErr == nil {
			s.config.Store(parsed)
		} else {
			curCfg := s.config.Load()
			newCfg := *curCfg
			newCfg.Web.Dashboard.PanelOrder = panelOrder
			newCfg.Web.Dashboard.HiddenPanels = hiddenPanels
			s.config.Store(&newCfg)
		}

		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"status":        "saved",
			"panel_order":   panelOrder,
			"hidden_panels": hiddenPanels,
			"path":          path,
			"storage":       "yaml",
		})
	default:
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func defaultDashboardPanelOrder() []string {
	return []string{
		"query_types",
		"network_security",
		"top_lists",
	}
}

func completeDashboardPanelOrder(order []string) []string {
	if len(order) == 0 {
		return defaultDashboardPanelOrder()
	}
	existing := normalizeDashboardPanelIDs(order)
	seen := make(map[string]struct{}, len(existing))
	for _, id := range existing {
		seen[id] = struct{}{}
	}
	for _, id := range defaultDashboardPanelOrder() {
		if _, ok := seen[id]; ok {
			continue
		}
		existing = append(existing, id)
	}
	return existing
}
