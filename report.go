package main

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The executive report is the dashboard for a period, written for people who decide rather than
// patch: where we stand, what changed since the start of the period, and what to update first.
// The page prints to A4; the browser's "Save as PDF" makes the file.

type reportKEV struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Tier      int      `json:"tier"`
	Due       string   `json:"due"`
	Added     string   `json:"added"`
	Ransom    bool     `json:"ransomware"`
	Endpoints int      `json:"endpoints"`
	Servers   int      `json:"servers"`
	Apps      []string `json:"apps,omitempty"`
}

type report struct {
	Generated time.Time      `json:"generated"`
	Days      int            `json:"days"`
	From      string         `json:"from"`
	Dash      dashboard      `json:"dash"`
	Baseline  *DaySnap       `json:"baseline,omitempty"` // the trend point at (or nearest after) the start
	Trend     []DaySnap      `json:"trend"`
	Events    map[string]int `json:"events"` // alerts raised in the period, by kind
	Overdue   []reportKEV    `json:"overdue"`
	Sites     []string       `json:"sites"`
}

// report builds the executive report. Caller holds s.mu (read).
func (s *Store) report(cfg Config, ssvc func(string) *SSVC, now time.Time, days int) report {
	from := now.AddDate(0, 0, -days)
	r := report{Generated: now, Days: days, From: from.Format("2006-01-02"), Events: map[string]int{}, Trend: []DaySnap{}, Overdue: []reportKEV{}}
	r.Dash = s.dash(cfg, ssvc, now)
	r.Dash.History = nil
	for _, h := range s.data.History {
		if h.Date >= r.From {
			r.Trend = append(r.Trend, h)
		}
	}
	if len(r.Trend) > 0 && r.Trend[0].Date != now.Format("2006-01-02") {
		b := r.Trend[0]
		r.Baseline = &b
	}
	for _, e := range s.data.Events {
		if e.Time.After(from) {
			r.Events[e.Kind]++
		}
	}
	today := now.Format("2006-01-02")
	for id := range s.exposure {
		v, _, o := s.view(id, ssvc(id), cfg, now)
		if v.KEV == nil || v.KEV.DueDate == "" || v.KEV.DueDate >= today {
			continue
		}
		title := v.Title
		if title == "" {
			title = v.KEV.Name
		}
		r.Overdue = append(r.Overdue, reportKEV{ID: id, Title: truncate(title, 120), Tier: o.Tier, Due: v.KEV.DueDate, Added: v.KEV.DateAdded,
			Ransom: v.KEV.Ransomware, Endpoints: o.Endpoints, Servers: o.Servers, Apps: appNames(o.Apps, 1)})
	}
	// Most urgent first: tier, then servers, then reach, then the longest overdue.
	slices.SortFunc(r.Overdue, func(a, b reportKEV) int {
		switch {
		case a.Tier != b.Tier:
			return a.Tier - b.Tier
		case a.Servers != b.Servers:
			return b.Servers - a.Servers
		case a.Endpoints != b.Endpoints:
			return b.Endpoints - a.Endpoints
		}
		return strings.Compare(a.Due, b.Due)
	})
	r.Overdue = r.Overdue[:min(10, len(r.Overdue))]
	ids := cfg.SentinelOne.SiteIDs
	if s.scope != nil {
		ids = s.scope
	}
	for _, id := range ids {
		r.Sites = append(r.Sites, siteLabel(s.data.S1Sites, id))
	}
	return r
}

func (sv *Server) report(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 365 {
		days = 30
	}
	sv.s.mu.RLock()
	rep := sv.scope(r).report(sv.cfg, sv.ssvc, time.Now().UTC(), days)
	sv.s.mu.RUnlock()
	if rep.Sites == nil {
		rep.Sites = []string{}
	}
	writeJSON(w, rep)
}
