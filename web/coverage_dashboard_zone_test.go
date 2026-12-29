package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/resolver"
)

type layoutResp struct {
	Status       string   `json:"status"`
	PanelOrder   []string `json:"panel_order"`
	HiddenPanels []string `json:"hidden_panels"`
	Path         string   `json:"path"`
	Storage      string   `json:"storage"`
	Error        string   `json:"error"`
}

func decodeLayout(t *testing.T, w *httptest.ResponseRecorder) layoutResp {
	t.Helper()
	var r layoutResp
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return r
}

func TestCompleteDashboardPanelOrder(t *testing.T) {
	def := defaultDashboardPanelOrder()
	if got := completeDashboardPanelOrder(nil); !reflect.DeepEqual(got, def) {
		t.Errorf("nil order = %v", got)
	}
	// Known IDs keep their position, unknown/duplicate IDs are dropped and
	// missing defaults are appended in default order.
	got := completeDashboardPanelOrder([]string{" TOP_LISTS ", "bogus", "top_lists"})
	want := []string{"top_lists", "query_types", "network_security"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("partial order = %v, want %v", got, want)
	}
	// Mutating the returned default must not leak into the next call.
	got = completeDashboardPanelOrder(nil)
	got[0] = "mutated"
	if completeDashboardPanelOrder(nil)[0] != def[0] {
		t.Error("default order is shared between calls")
	}
}

func TestBuildDashboardLayoutBlock_EmptyLists(t *testing.T) {
	block := buildDashboardLayoutBlock(nil, nil)
	if !strings.Contains(block, "panel_order: \"\"\n") || !strings.Contains(block, "hidden_panels: \"\"\n") {
		t.Fatalf("empty lists not rendered as empty scalars: %q", block)
	}
	// An existing block with no trailing newline after the end marker is
	// replaced and the result is newline-terminated.
	content := "a: 1\n" + strings.TrimSuffix(block, "\n")
	out := upsertDashboardLayoutBlock(content, []string{"top_lists"}, nil)
	if !strings.HasSuffix(out, "\n") || strings.Count(out, dashboardLayoutBeginMarker) != 1 || !strings.Contains(out, "      - top_lists\n") {
		t.Fatalf("replace without trailing newline = %q", out)
	}
	// Empty content becomes just the block.
	if got := upsertDashboardLayoutBlock("\n\n", nil, nil); got != block {
		t.Fatalf("upsert into blank = %q", got)
	}
}

func TestDashboardLayout_GetPutRoundTrip(t *testing.T) {
	srv := testAdminServer(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "labyrinth.yaml")
	if err := os.WriteFile(path, []byte("server:\n  listen_addr: \"127.0.0.1:5353\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.SetConfigPath(path)

	// GET with nothing configured returns the defaults.
	got := decodeLayout(t, routedRequest(t, srv, http.MethodGet, "/api/dashboard/layout", ""))
	if !reflect.DeepEqual(got.PanelOrder, defaultDashboardPanelOrder()) || len(got.HiddenPanels) != 0 {
		t.Fatalf("default GET = %+v", got)
	}

	// PUT persists a normalised layout to the YAML file.
	w := routedRequest(t, srv, http.MethodPut, "/api/dashboard/layout",
		`{"panel_order":["top_lists","nope"],"hidden_panels":["Query_Types","query_types","x"]}`)
	if w.Code != 200 {
		t.Fatalf("PUT = %d %s", w.Code, w.Body.String())
	}
	put := decodeLayout(t, w)
	wantOrder := []string{"top_lists", "query_types", "network_security"}
	if put.Status != "saved" || put.Storage != "yaml" || put.Path != path ||
		!reflect.DeepEqual(put.PanelOrder, wantOrder) || !reflect.DeepEqual(put.HiddenPanels, []string{"query_types"}) {
		t.Fatalf("PUT response = %+v", put)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "listen_addr") || strings.Count(string(raw), dashboardLayoutBeginMarker) != 1 {
		t.Fatalf("file after PUT:\n%s", raw)
	}

	// The in-memory config now serves the saved layout.
	got = decodeLayout(t, routedRequest(t, srv, http.MethodGet, "/api/dashboard/layout", ""))
	if !reflect.DeepEqual(got.PanelOrder, wantOrder) || !reflect.DeepEqual(got.HiddenPanels, []string{"query_types"}) {
		t.Fatalf("GET after PUT = %+v", got)
	}

	// A second PUT replaces the block rather than appending another.
	if w := routedRequest(t, srv, http.MethodPut, "/api/dashboard/layout", `{"panel_order":[],"hidden_panels":[]}`); w.Code != 200 {
		t.Fatalf("second PUT = %d", w.Code)
	}
	raw, _ = os.ReadFile(path)
	if strings.Count(string(raw), dashboardLayoutBeginMarker) != 1 {
		t.Fatalf("block duplicated:\n%s", raw)
	}
	got = decodeLayout(t, routedRequest(t, srv, http.MethodGet, "/api/dashboard/layout", ""))
	if !reflect.DeepEqual(got.PanelOrder, defaultDashboardPanelOrder()) || len(got.HiddenPanels) != 0 {
		t.Fatalf("GET after reset = %+v", got)
	}
}

// When the file does not validate as a config (min_ttl > max_ttl), the layout is still saved and the
// running config is updated copy-on-write instead of being replaced.
func TestDashboardLayout_PutUnparseableConfigKeepsRuntime(t *testing.T) {
	srv := testAdminServer(t)
	path := filepath.Join(t.TempDir(), "labyrinth.yaml")
	if err := os.WriteFile(path, []byte("cache:\n  min_ttl: 500\n  max_ttl: 100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.SetConfigPath(path)
	before := srv.config.Load()

	w := routedRequest(t, srv, http.MethodPut, "/api/dashboard/layout", `{"panel_order":["network_security"],"hidden_panels":["top_lists"]}`)
	if w.Code != 200 {
		t.Fatalf("PUT = %d %s", w.Code, w.Body.String())
	}
	after := srv.config.Load()
	if after == before {
		t.Fatal("config pointer not republished")
	}
	if after.Web.Addr != before.Web.Addr || after.Web.QueryLogBuffer != before.Web.QueryLogBuffer {
		t.Fatalf("runtime config not preserved: %+v", after.Web)
	}
	if !reflect.DeepEqual(after.Web.Dashboard.HiddenPanels, []string{"top_lists"}) ||
		after.Web.Dashboard.PanelOrder[0] != "network_security" {
		t.Fatalf("dashboard not applied: %+v", after.Web.Dashboard)
	}
	if len(before.Web.Dashboard.HiddenPanels) != 0 {
		t.Fatal("previous snapshot was mutated in place")
	}
}

func TestDashboardLayout_PutErrors(t *testing.T) {
	srv := testAdminServer(t)
	srv.SetConfigPath(filepath.Join(t.TempDir(), "labyrinth.yaml"))

	if w := routedRequest(t, srv, http.MethodDelete, "/api/dashboard/layout", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE = %d", w.Code)
	}
	if w := routedRequest(t, srv, http.MethodPut, "/api/dashboard/layout", "{nope"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON = %d", w.Code)
	}

	// Config path is a directory: read fails with something other than
	// not-exist.
	dirPath := t.TempDir()
	srv.SetConfigPath(dirPath)
	w := routedRequest(t, srv, http.MethodPut, "/api/dashboard/layout", `{}`)
	if w.Code != http.StatusInternalServerError || !strings.Contains(decodeLayout(t, w).Error, "failed to read config") {
		t.Fatalf("dir path = %d %s", w.Code, w.Body.String())
	}

	// Missing parent directory: the read is a tolerated not-exist, but the
	// atomic write cannot create its temp file.
	srv.SetConfigPath(filepath.Join(t.TempDir(), "missing", "labyrinth.yaml"))
	before := srv.config.Load()
	w = routedRequest(t, srv, http.MethodPut, "/api/dashboard/layout", `{"hidden_panels":["top_lists"]}`)
	if w.Code != http.StatusInternalServerError || !strings.Contains(decodeLayout(t, w).Error, "failed to save dashboard layout") {
		t.Fatalf("missing dir = %d %s", w.Code, w.Body.String())
	}
	if srv.config.Load() != before {
		t.Fatal("failed save must not change the running config")
	}

	// A fresh file in an existing directory is created from scratch.
	fresh := filepath.Join(t.TempDir(), "new.yaml")
	srv.SetConfigPath(fresh)
	if w := routedRequest(t, srv, http.MethodPut, "/api/dashboard/layout", `{}`); w.Code != 200 {
		t.Fatalf("fresh file = %d %s", w.Code, w.Body.String())
	}
	raw, err := os.ReadFile(fresh)
	if err != nil || !strings.HasPrefix(string(raw), dashboardLayoutBeginMarker) {
		t.Fatalf("fresh file content = %q, %v", raw, err)
	}
}

// ---------------------------------------------------------------------------
// Zones
// ---------------------------------------------------------------------------

func TestLocalZoneTypeName(t *testing.T) {
	for typ, want := range map[resolver.LocalZoneType]string{
		resolver.LocalStatic:       "static",
		resolver.LocalDeny:         "deny",
		resolver.LocalRefuse:       "refuse",
		resolver.LocalRedirect:     "redirect",
		resolver.LocalTransparent:  "transparent",
		resolver.LocalZoneType(99): "unknown",
	} {
		if got := localZoneTypeName(typ); got != want {
			t.Errorf("localZoneTypeName(%d) = %q, want %q", typ, got, want)
		}
	}
}

func TestZoneList_AllTypesAndMethod(t *testing.T) {
	srv := testAdminServerWithResolver(t)
	if w := routedRequest(t, srv, http.MethodPost, "/api/zones", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d", w.Code)
	}
	soa := append(dns.BuildPlainName("ns.sec.org"), dns.BuildPlainName("h.sec.org")...)
	soa = append(soa, make([]byte, 20)...)
	srv.resolver.SetLocalZones(resolver.NewLocalZoneTable([]resolver.LocalZone{
		{Name: "deny.org", Type: resolver.LocalDeny},
		{Name: "refuse.org", Type: resolver.LocalRefuse},
		{Name: "redirect.org", Type: resolver.LocalRedirect, Records: []resolver.LocalRecord{{Name: "redirect.org", Type: dns.TypeA, TTL: 1, RData: []byte{1, 1, 1, 1}}}},
		{Name: "transparent.org", Type: resolver.LocalTransparent},
		{Name: "sec.org", Type: resolver.LocalStatic, Records: []resolver.LocalRecord{{Name: "sec.org", Type: dns.TypeSOA, TTL: 1, RData: soa}}},
	}))
	w := routedRequest(t, srv, http.MethodGet, "/api/zones", "")
	var zones []struct {
		Name   string `json:"name"`
		Kind   string `json:"kind"`
		Type   string `json:"type"`
		Count  int    `json:"record_count"`
		Source string `json:"source"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &zones); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	got := map[string]string{}
	for _, z := range zones {
		got[z.Name] = z.Type + "/" + z.Source
		if z.Kind != "local" {
			t.Errorf("zone %s kind %q", z.Name, z.Kind)
		}
	}
	want := map[string]string{
		"deny.org": "deny/static", "refuse.org": "refuse/static", "redirect.org": "redirect/static",
		"transparent.org": "transparent/static", "sec.org": "static/secondary",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("zones = %v, want %v", got, want)
	}
}

// Regression: the zone endpoints dereferenced s.resolver unconditionally and
// panicked when the admin server runs without a resolver (a state the other
// handlers — trust chain, DNSSEC, diagnostics — explicitly tolerate).
func TestZoneEndpoints_NilResolver(t *testing.T) {
	srv := testAdminServer(t)
	w := routedRequest(t, srv, http.MethodGet, "/api/zones", "")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "null" {
		t.Fatalf("list without resolver = %d %q", w.Code, w.Body.String())
	}
	w = routedRequest(t, srv, http.MethodGet, "/api/zones/example.org/export", "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("export without resolver = %d %q", w.Code, w.Body.String())
	}
}

func TestZoneExport_EmptyNameAndEmptyZone(t *testing.T) {
	srv := testAdminServerWithResolver(t)
	srv.resolver.SetLocalZones(resolver.NewLocalZoneTable([]resolver.LocalZone{
		{Name: "empty.org", Type: resolver.LocalDeny},
	}))
	if w := routedRequest(t, srv, http.MethodGet, "/api/zones/%20/export", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("blank name = %d", w.Code)
	}
	w := routedRequest(t, srv, http.MethodGet, "/api/zones/empty.org/export", "")
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "has no records") {
		t.Fatalf("empty zone = %d %q", w.Code, w.Body.String())
	}
}

func TestZoneExport_FormatErrorIs500(t *testing.T) {
	srv := testAdminServerWithResolver(t)
	// An A record with 3-byte RDATA cannot be rendered by the zone writer.
	srv.resolver.SetLocalZones(resolver.NewLocalZoneTable([]resolver.LocalZone{
		{Name: "broken.org", Type: resolver.LocalStatic, Records: []resolver.LocalRecord{
			{Name: "broken.org", Type: dns.TypeA, TTL: 60, RData: []byte{1, 2, 3}},
		}},
	}))
	w := routedRequest(t, srv, http.MethodGet, "/api/zones/broken.org/export", "")
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "format zone") {
		t.Fatalf("broken zone = %d %q", w.Code, w.Body.String())
	}
}

// Regression: saving a dashboard layout into a config that already has a
// top-level "web:" section appended a second "web:" key. config.Parse merged
// it, but /api/config/raw rejects duplicate keys, so the operator could no
// longer save the config editor's own content after reordering a panel.
func TestDashboardLayout_ExistingWebSectionStaysEditable(t *testing.T) {
	srv := testAdminServer(t)
	path := filepath.Join(t.TempDir(), "labyrinth.yaml")
	original := "server:\n  listen_addr: \"127.0.0.1:5353\"\nweb:  # admin UI\n  enabled: true\n  addr: \"127.0.0.1:8099\"\ncache:\n  max_entries: 5000\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.SetConfigPath(path)

	for i, body := range []string{
		`{"panel_order":["top_lists"],"hidden_panels":["query_types"]}`,
		`{"panel_order":["network_security"],"hidden_panels":[]}`,
	} {
		if w := routedRequest(t, srv, http.MethodPut, "/api/dashboard/layout", body); w.Code != 200 {
			t.Fatalf("layout PUT %d = %d %s", i, w.Code, w.Body.String())
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if n := strings.Count(content, "\nweb:"); n != 1 {
		t.Fatalf("expected exactly one top-level web: section, got %d:\n%s", n, content)
	}
	if strings.Count(content, dashboardLayoutBeginMarker) != 1 {
		t.Fatalf("managed block duplicated:\n%s", content)
	}
	if err := rejectDuplicateYAMLKeys(content); err != nil {
		t.Fatalf("saved layout produced duplicate keys: %v\n%s", err, content)
	}

	// The running config sees both the operator's web settings and the layout.
	cfg := srv.config.Load()
	if !cfg.Web.Enabled || cfg.Web.Addr != "127.0.0.1:8099" || cfg.Cache.MaxEntries != 5000 {
		t.Fatalf("operator settings lost: web=%+v cache=%+v", cfg.Web, cfg.Cache)
	}
	wantOrder := []string{"network_security", "query_types", "top_lists"}
	if !reflect.DeepEqual(cfg.Web.Dashboard.PanelOrder, wantOrder) || len(cfg.Web.Dashboard.HiddenPanels) != 0 {
		t.Fatalf("dashboard = %+v", cfg.Web.Dashboard)
	}

	// Round-trip through the config editor: GET raw, PUT it back unchanged.
	w := routedRequest(t, srv, http.MethodGet, "/api/config/raw", "")
	if w.Code != 200 {
		t.Fatalf("GET raw = %d", w.Code)
	}
	payload, _ := json.Marshal(map[string]string{"content": decodeJSON(t, w)["content"].(string)})
	if w := routedRequest(t, srv, http.MethodPut, "/api/config/raw", string(payload)); w.Code != 200 {
		t.Fatalf("config editor re-save after layout change = %d %s", w.Code, w.Body.String())
	}
}

// A block written in the older top-level shape is migrated into the existing
// web: section on the next save.
func TestUpsertDashboardLayoutBlock_MigratesTopLevelBlock(t *testing.T) {
	legacy := "web:\n  enabled: true\n\n" + buildDashboardLayoutBlock([]string{"top_lists"}, nil)
	if rejectDuplicateYAMLKeys(legacy) == nil {
		t.Fatal("precondition: legacy layout is expected to carry a duplicate web: key")
	}
	out := upsertDashboardLayoutBlock(legacy, []string{"query_types"}, []string{"top_lists"})
	if err := rejectDuplicateYAMLKeys(out); err != nil {
		t.Fatalf("migrated content still has duplicates: %v\n%s", err, out)
	}
	if strings.Count(out, dashboardLayoutBeginMarker) != 1 || !strings.HasPrefix(out, "web:\n"+dashboardLayoutBeginMarker) {
		t.Fatalf("block not nested under web:\n%s", out)
	}
	// A web: header on the last line without a newline is handled too.
	out = upsertDashboardLayoutBlock("a: 1\nweb:", nil, nil)
	if !strings.HasPrefix(out, "a: 1\nweb:\n"+dashboardLayoutBeginMarker+"\n  dashboard:\n") || !strings.HasSuffix(out, "\n") {
		t.Fatalf("header without newline:\n%q", out)
	}
	// Indented or valued "web" keys are not the top-level section header.
	for _, line := range []string{"  web:", "web: true", "webx:"} {
		if isTopLevelWebHeader(line) {
			t.Errorf("isTopLevelWebHeader(%q) = true", line)
		}
	}
}
