package blocklist

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

func redirectReq(t *testing.T, raw string) *http.Request {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Request{URL: u}
}

func TestBlocklistCheckRedirect(t *testing.T) {
	cases := []struct {
		url  string
		via  int
		want string // "" = allowed
	}{
		{"https://93.184.216.34/list.txt", 0, ""},
		{"http://[2606:2800:220:1:248:1893:25c8:1946]/l", 4, ""},
		{"https://93.184.216.34/l", 5, "too many redirects"},
		{"file:///etc/passwd", 0, "disallowed scheme"},
		{"gopher://93.184.216.34/", 0, "disallowed scheme"},
		{"http://127.0.0.1:8080/api", 0, "internal address"},
		{"http://169.254.169.254/latest/meta-data", 0, "internal address"},
		{"http://10.1.2.3/", 0, "internal address"},
		{"http://[::1]/", 0, "internal address"},
		{"http://[fe80::1]/", 0, "internal address"},
		{"http://224.0.0.1/", 0, "internal address"},
		{"http://0.0.0.0/", 0, "internal address"},
		{"http://x..y/", 0, "redirect host"},
	}
	for _, tc := range cases {
		err := blocklistCheckRedirect(redirectReq(t, tc.url), make([]*http.Request, tc.via))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: unexpected refusal %v", tc.url, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: err=%v, want %q", tc.url, err, tc.want)
		}
	}
}

// A list server that redirects to an internal address must not be followed:
// the manager records the error instead of fetching the internal URL.
func TestRefreshRefusesRedirectToInternal(t *testing.T) {
	var internalHit atomic.Bool
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHit.Store(true)
		w.Write([]byte("0.0.0.0 internal.example\n"))
	}))
	defer internal.Close()
	redir := httptest.NewServer(http.RedirectHandler(internal.URL+"/secret", http.StatusFound))
	defer redir.Close()

	mgr := NewManager(ManagerConfig{Lists: []ListEntry{{URL: redir.URL, Format: "hosts"}}}, newSilentLogger())
	mgr.RefreshAll()
	if internalHit.Load() {
		t.Fatal("redirect to loopback was followed")
	}
	if src := mgr.Sources()[0]; !strings.Contains(src.Error, "internal address") {
		t.Fatalf("source error = %q", src.Error)
	}
}

func TestRefreshKeepsLastGoodOnFailure(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/hosts":
			w.Write([]byte("0.0.0.0 ads.example # tracker\n# full comment\n0.0.0.0 track.example\n"))
		case "/domains":
			w.Write([]byte("plain.example # inline\n! adblock comment\n"))
		case "/rpz":
			w.Write([]byte("bad.example CNAME .\n*.wild.example 60 IN CNAME .\nip.example A 10.0.0.1\nbadip.example A nope\nv6only.example A ::1\n"))
		}
	}))
	defer srv.Close()
	mgr := NewManager(ManagerConfig{Lists: []ListEntry{
		{URL: srv.URL + "/hosts", Format: "hosts"},
		{URL: srv.URL + "/domains", Format: "domains"},
		{URL: srv.URL + "/rpz", Format: "rpz"},
	}}, newSilentLogger())

	check := func(phase string) {
		t.Helper()
		for _, d := range []string{"ads.example", "track.example", "plain.example"} {
			if !mgr.IsBlocked(d) {
				t.Errorf("%s: %s not blocked", phase, d)
			}
		}
		for _, d := range []string{"bad.example", "x.wild.example", "ip.example"} {
			if mgr.RPZAction(d) == nil {
				t.Errorf("%s: no RPZ action for %s", phase, d)
			}
		}
		for _, d := range []string{"badip.example", "v6only.example"} {
			if mgr.RPZAction(d) != nil {
				t.Errorf("%s: invalid A rdata produced a rule for %s", phase, d)
			}
		}
	}
	mgr.RefreshAll()
	check("initial")

	fail.Store(true)
	mgr.RefreshAll()
	check("after failed refresh")
	for _, src := range mgr.Sources() {
		if !strings.Contains(src.Error, "500") {
			t.Errorf("%s: error %q not recorded", src.URL, src.Error)
		}
	}
}

func TestRPZActionAllowListAndNilMatcher(t *testing.T) {
	mgr := NewManager(ManagerConfig{Whitelist: []string{"ok.example"}}, newSilentLogger())
	mgr.RefreshAll() // installs the configured allow list into the matcher
	mgr.rpzMatcher.Store(nil)
	if mgr.RPZAction("any.example") != nil {
		t.Error("nil RPZ matcher must yield no action")
	}
	m := NewRPZMatcher()
	m.AddRule(RPZRule{Name: "ok.example", Action: RPZAction{Type: RPZActionNXDomain}})
	mgr.rpzMatcher.Store(m)
	if mgr.RPZAction("ok.example") != nil {
		t.Error("allow-listed name must bypass RPZ")
	}
}

func TestBlockedDomainsSnapshot(t *testing.T) {
	mgr := NewManager(ManagerConfig{}, newSilentLogger())
	if b, a := mgr.BlockedDomains(); len(b) != 0 || len(a) != 0 {
		t.Fatalf("fresh manager: %v %v", b, a)
	}
	mgr.BlockDomain("one.example")
	mgr.BlockDomain("two.example")
	mgr.UnblockDomain("three.example")
	b, a := mgr.BlockedDomains()
	sort.Strings(b)
	if len(b) != 2 || b[0] != "one.example" || b[1] != "two.example" || len(a) != 1 || a[0] != "three.example" {
		t.Fatalf("blocks=%v allows=%v", b, a)
	}
}
