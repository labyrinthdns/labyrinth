package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"unicode"

	"github.com/labyrinthdns/labyrinth/config"
)

// Sanity caps on user-supplied setup fields. Real values are tiny;
// these ceilings only filter pathological inputs that would round-trip
// into YAML on disk and crash on next startup or balloon memory.
const (
	setupMaxStringLen     = 256
	setupMaxCacheEntries  = 10_000_000
	setupMaxResolverDepth = 1024
	setupMaxRateLimitRate = 1_000_000.0
	setupMaxRateBurst     = 1_000_000
)

// validateSetupRequest enforces the caps above. Returns the first
// violation as an error so the operator gets a clear message about
// which field is wrong. The password is checked by HashPassword.
func validateSetupRequest(req *SetupRequest) error {
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		return fmt.Errorf("username is required")
	}
	if len(req.ListenAddr) > setupMaxStringLen {
		return fmt.Errorf("listen_addr exceeds %d-byte cap", setupMaxStringLen)
	}
	if len(req.WebAddr) > setupMaxStringLen {
		return fmt.Errorf("web_addr exceeds %d-byte cap", setupMaxStringLen)
	}
	if len(req.Username) > setupMaxStringLen {
		return fmt.Errorf("username exceeds %d-byte cap", setupMaxStringLen)
	}
	// A line break would otherwise start a new line of the YAML file.
	for field, value := range map[string]string{
		"username": req.Username, "listen_addr": req.ListenAddr, "web_addr": req.WebAddr,
		"log_level": req.LogLevel, "log_format": req.LogFormat,
	} {
		if strings.ContainsFunc(value, unicode.IsControl) {
			return fmt.Errorf("%s contains invalid control characters", field)
		}
	}
	if len(req.LogLevel) > setupMaxStringLen {
		return fmt.Errorf("log_level exceeds %d-byte cap", setupMaxStringLen)
	}
	if len(req.LogFormat) > setupMaxStringLen {
		return fmt.Errorf("log_format exceeds %d-byte cap", setupMaxStringLen)
	}
	if req.MaxCacheSize > setupMaxCacheEntries {
		return fmt.Errorf("max_cache_size exceeds %d entries", setupMaxCacheEntries)
	}
	if req.MaxDepth > setupMaxResolverDepth {
		return fmt.Errorf("max_depth exceeds %d", setupMaxResolverDepth)
	}
	if req.RateLimitRate < 0 || req.RateLimitRate > setupMaxRateLimitRate {
		return fmt.Errorf("rate_limit_rate out of range [0, %g]", setupMaxRateLimitRate)
	}
	if req.RateLimitBurst < 0 || req.RateLimitBurst > setupMaxRateBurst {
		return fmt.Errorf("rate_limit_burst out of range [0, %d]", setupMaxRateBurst)
	}
	return nil
}

// SetupRequest represents the JSON body for the setup completion endpoint.
type SetupRequest struct {
	ListenAddr     string  `json:"listen_addr"`
	WebAddr        string  `json:"web_addr"`
	Username       string  `json:"username"`
	Password       string  `json:"password"`
	MaxCacheSize   int     `json:"max_cache_size"`
	MaxDepth       int     `json:"max_depth"`
	RateLimitRate  float64 `json:"rate_limit_rate"`
	RateLimitBurst int     `json:"rate_limit_burst"`
	LogLevel       string  `json:"log_level"`
	LogFormat      string  `json:"log_format"`
}

// handleSetupStatus handles GET /api/setup/status — returns setup state.
func (s *AdminServer) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"setup_required": !s.setupDone.Load(),
		"version":        Version,
	})
}

// handleSetupComplete handles POST /api/setup/complete — creates initial config.
func (s *AdminServer) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	if s.setupDone.Load() {
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "setup already completed"})
		return
	}

	// Singleflight gate: the endpoint is unauthenticated, and an
	// attacker could otherwise fire dozens of concurrent POSTs that
	// all race past the setupDone check and into writeConfigYAML —
	// where os.Create's O_TRUNC semantics let the second writer
	// blow away the first writer's bytes mid-flush, producing a
	// corrupt config on disk. The CAS gate serialises the handler;
	// the loser sees 409 immediately without touching the file system.
	if !s.setupRunning.CompareAndSwap(false, true) {
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "setup already in progress"})
		return
	}
	defer s.setupRunning.Store(false)

	var req SetupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	// Sanity-cap user-controlled fields before they round-trip into
	// YAML on disk. The setup endpoint can be hit before any
	// authentication exists, so an attacker reaching it first could
	// otherwise submit pathological values that crash on next
	// startup or balloon resolver memory.
	if err := validateSetupRequest(&req); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	passwordHash, err := HashPassword(req.Password)
	if err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// Apply defaults
	if req.ListenAddr == "" {
		req.ListenAddr = ":53"
	}
	if req.WebAddr == "" {
		req.WebAddr = "127.0.0.1:8080"
	}
	if req.MaxCacheSize <= 0 {
		req.MaxCacheSize = 100000
	}
	if req.MaxDepth <= 0 {
		req.MaxDepth = 30
	}
	if req.LogLevel == "" {
		req.LogLevel = "info"
	}
	if req.LogFormat == "" {
		req.LogFormat = "json"
	}

	// Write config file at the configured path (not a hardcoded relative
	// "labyrinth.yaml"). Refuse if a usable file already exists at that
	// path — defence in depth for C-1 in case setupDone was somehow not
	// seeded (older configs, manual flag flips, etc.).
	cfgPath := s.configFilePath()
	if info, statErr := os.Stat(cfgPath); statErr == nil && !info.IsDir() && info.Size() > 0 {
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "config already exists; refusing to overwrite"})
		return
	}
	// Check the result before it reaches the disk. A setting that stops the
	// next start (an unusable listen_addr, say) could not be corrected here
	// any more: once a config exists, every further attempt gets a 409.
	content := renderConfigYAML(req, passwordHash)
	published, err := checkSetupConfig(content, &req)
	if err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := os.WriteFile(cfgPath, content, 0o600); err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "failed to write config: " + err.Error()})
		return
	}
	// L-2: WriteFile keeps the mode of an existing (empty) file; tighten it, as
	// the file holds the bcrypt hash. Best-effort: Windows semantics differ.
	_ = os.Chmod(cfgPath, 0o600)

	// Setup changes the auth boundary immediately: publish the complete snapshot
	// in one atomic Store so protected APIs and /api/auth/login observe exactly
	// the persisted credentials together.
	s.config.Store(published)
	s.setupDone.Store(true)
	s.logger.Info("setup completed, config written", "path", cfgPath)

	jsonResponse(w, http.StatusOK, map[string]string{"status": "setup complete"})
}

// checkSetupConfig parses the generated file as the next start will and
// rejects it when a setting would be refused, ignored or read back changed.
func checkSetupConfig(content []byte, req *SetupRequest) (*config.Config, error) {
	problems, err := config.LintContent(content)
	if len(problems) > 0 {
		return nil, errors.New(problems[0])
	}
	cfg, _ := config.Parse(content) // fails exactly when LintContent did
	if err == nil && cfg.Web.Auth.Username != req.Username {
		// The config parser has no escape sequences, so a quote or backslash
		// would come back as a different name and lock the operator out.
		err = errors.New("username contains characters the config file cannot hold")
	}
	return cfg, err
}

// renderConfigYAML builds a labyrinth.yaml using fmt.Fprintf (no YAML library).
func renderConfigYAML(cfg SetupRequest, passwordHash string) []byte {
	f := new(bytes.Buffer)

	// Escape YAML string values that might contain special characters
	escYAML := func(s string) string {
		if strings.ContainsAny(s, ":#{}[]&*!|>'\"%@`") || s == "" {
			return fmt.Sprintf("%q", s)
		}
		return s
	}

	fmt.Fprintf(f, "# Labyrinth DNS configuration\n")
	fmt.Fprintf(f, "# Generated by setup wizard\n\n")

	fmt.Fprintf(f, "server:\n")
	fmt.Fprintf(f, "  listen_addr: %s\n", escYAML(cfg.ListenAddr))
	fmt.Fprintf(f, "\n")

	fmt.Fprintf(f, "resolver:\n")
	fmt.Fprintf(f, "  max_depth: %d\n", cfg.MaxDepth)
	fmt.Fprintf(f, "  qname_minimization: true\n")
	fmt.Fprintf(f, "  prefer_ipv4: true\n")
	fmt.Fprintf(f, "\n")

	fmt.Fprintf(f, "cache:\n")
	fmt.Fprintf(f, "  max_entries: %d\n", cfg.MaxCacheSize)
	fmt.Fprintf(f, "\n")

	if cfg.RateLimitRate > 0 {
		fmt.Fprintf(f, "security:\n")
		fmt.Fprintf(f, "  rate_limit:\n")
		fmt.Fprintf(f, "    enabled: true\n")
		fmt.Fprintf(f, "    rate: %g\n", cfg.RateLimitRate)
		if cfg.RateLimitBurst > 0 {
			fmt.Fprintf(f, "    burst: %d\n", cfg.RateLimitBurst)
		}
		fmt.Fprintf(f, "\n")
	}

	fmt.Fprintf(f, "logging:\n")
	fmt.Fprintf(f, "  level: %s\n", escYAML(cfg.LogLevel))
	fmt.Fprintf(f, "  format: %s\n", escYAML(cfg.LogFormat))
	fmt.Fprintf(f, "\n")

	fmt.Fprintf(f, "web:\n")
	fmt.Fprintf(f, "  enabled: true\n")
	fmt.Fprintf(f, "  addr: %s\n", escYAML(cfg.WebAddr))
	if cfg.Username != "" {
		fmt.Fprintf(f, "  auth:\n")
		fmt.Fprintf(f, "    username: %s\n", escYAML(cfg.Username))
		fmt.Fprintf(f, "    password_hash: %s\n", escYAML(passwordHash))
	}

	return f.Bytes()
}
