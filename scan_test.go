package main

import (
	"testing"
	"time"
)

func TestScans(t *testing.T) {
	s := newTestStore(t)
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	if in := s.scans(now); in.Endpoints != 0 || in.Newest != "" || in.MainDay != "" {
		t.Errorf("empty store: %+v", in)
	}
	h := func(name, scan string) Host { return Host{Name: name, LastScan: scan} }
	addApp(s, "1", "100", "A 1", 1, []Host{h("a", "2026-12-16T01:00:00Z"), h("b", "2026-12-16T09:00:00Z"), h("c", "2026-12-23T10:00:00Z")}, "CVE-1")
	// The same endpoint under another application, with an older reading, and one never scanned.
	addApp(s, "2", "100", "B 1", 1, []Host{h("A", "2026-12-01T01:00:00Z"), h("d", "2026-11-01T01:00:00Z"), h("e", "")}, "CVE-2")
	want := scanInfo{Newest: "2026-12-23T10:00:00Z", MainDay: "2026-12-16", MainCount: 2, Endpoints: 4, Stale: 1, StaleDays: 14}
	if in := s.scans(now); in != want {
		t.Errorf("got %+v, want %+v", in, want)
	}
}
