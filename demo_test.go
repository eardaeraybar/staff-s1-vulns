package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func localRequest(path string) *http.Request {
	r := httptest.NewRequest("GET", path, nil)
	r.Host = "127.0.0.1:8088"
	return r
}

// The demo must fill every screen without a client to reach the network with.
func TestDemo(t *testing.T) {
	cfg, now := defaultConfig(), time.Now().UTC()
	s, rec, err := demoStore(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	h := (&Server{s: s, y: demoSyncer(s, cfg, now), rec: rec, cfg: cfg, started: now, demo: true}).Handler()
	for _, p := range []string{"/", "/api/v1/status", "/api/v1/dashboard", "/api/v1/report?days=30", "/api/v1/remediation", "/api/v1/vulns",
		"/api/v1/hosts", "/api/v1/eol", "/api/v1/apps", "/api/v1/events", "/api/v1/vulns/CVE-2023-22515", "/api/v1/apps/1001/hosts", "/feed.rss",
		"/api/v1/dashboard?scope=Berlin", "/api/v1/vulns.csv", "/api/v1/hosts.csv"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, localRequest(p))
		if w.Code != 200 || w.Body.Len() < 60 {
			t.Errorf("%s: %d, %d bytes", p, w.Code, w.Body.Len())
		}
	}
	for id, apps := range s.exposure {
		if len(apps) == 0 || s.data.S1CVE[id].Description == "" {
			t.Errorf("%s has no application or description", id)
		}
	}
	d := s.dash(cfg, func(string) *SSVC { return nil }, now)
	if d.Tiers[1] == 0 || d.Tiers[2] == 0 || d.Tiers[3] == 0 || d.Tiers[4] == 0 || len(d.Sites) != 3 {
		t.Errorf("demo tiers %v, %d sites", d.Tiers, len(d.Sites))
	}
	r := localRequest("/api/v1/sync/s1")
	r.Method = "POST"
	r.Header.Set("X-Staff", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 409 {
		t.Errorf("sync in demo: %d", w.Code)
	}
	if err := s.Save(); err != nil {
		t.Errorf("save in demo: %v", err)
	}
}

func TestHostHeader(t *testing.T) {
	cfg := defaultConfig()
	cfg.Notify.ConsoleURL = "https://staff.example"
	s := newTestStore(t)
	h := (&Server{s: s, y: &Syncer{}, rec: &RecordCache{offline: true}, cfg: cfg}).Handler()
	for host, want := range map[string]int{"127.0.0.1:8088": 200, "localhost:8088": 200, "staff.example": 200, "evil.example": 403, "evil.example:8088": 403, "127.0.0.1:9": 403} {
		r := localRequest("/api/v1/events")
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("Host %s: %d, want %d", host, w.Code, want)
		}
	}
}

func TestCheckListen(t *testing.T) {
	for listen, ok := range map[string]bool{"127.0.0.1:8088": true, "localhost:1": true, "[::1]:8088": true, "0.0.0.0:8088": false, ":8088": false, "192.0.2.1:8088": false, "staff.example:80": false} {
		c := Config{Listen: listen}
		if err := c.checkListen(); (err == nil) != ok {
			t.Errorf("%s without a token: %v", listen, err)
		}
		c.APIToken = "x"
		if err := c.checkListen(); err != nil {
			t.Errorf("%s with a token: %v", listen, err)
		}
	}
}

func TestConfigNotFromWorkingDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	if p := defaultConfigPath(); !strings.Contains(p, "staff") || p == "config.json" {
		t.Errorf("default config path %q", p)
	}
}
