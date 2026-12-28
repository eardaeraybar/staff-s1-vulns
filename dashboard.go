package main

import (
	"math"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

// DaySnap is one day of the trend: CVEs per tier, KEV CVEs and endpoints carrying P1/P2.
type DaySnap struct {
	Date   string `json:"date"`
	Health int    `json:"health,omitempty"`
	Tiers  [5]int `json:"tiers"` // index 1..4
	KEV    int    `json:"kev"`
	Hosts  int    `json:"hosts"`
}

type tierCount [5]int

type dashApp struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Site      string    `json:"site"`
	Endpoints int       `json:"endpoints"`
	Tiers     tierCount `json:"tiers"`
}

type dashGroup struct {
	Name  string    `json:"name"`
	Tiers tierCount `json:"tiers"`
}

type dashboard struct {
	Tiers         tierCount   `json:"tiers"`
	CVEs          int         `json:"cves"`
	KEV           int         `json:"kev"`
	Ransomware    int         `json:"ransomware"`
	Hosts         int         `json:"hosts"` // distinct endpoints carrying a P1/P2 CVE (where read)
	KEVOverdue    int         `json:"kev_overdue"`
	KEVServers    int         `json:"kev_servers"`
	RansomServers int         `json:"ransomware_servers"`
	Health        Health      `json:"health"`
	Servers       int         `json:"servers"` // of which server/critical
	ActApps       int         `json:"act_apps"`
	Apps          []dashApp   `json:"apps"`
	Products      []Product   `json:"products"`
	Sites         []dashGroup `json:"sites"`
	Vendors       []dashGroup `json:"vendors"`
	Age           []dashGroup `json:"age"` // P1/P2 CVEs by how long they have been installed
	NewKEV        []Row       `json:"new_kev"`
	Events        []Event     `json:"events"`
	History       []DaySnap   `json:"history"`
	S1Synced      time.Time   `json:"s1_synced"`
	Scan          scanInfo    `json:"scan"`
	KEVVersion    string      `json:"kev_version"`
	EPSSDate      string      `json:"epss_date"`
}

var ageBuckets = []struct {
	name string
	days float64
}{{"< 1 week", 7}, {"1–4 weeks", 30}, {"1–3 months", 90}, {"3–12 months", 365}, {"> 1 year", 1e9}}

// dash computes the dashboard. Caller holds s.mu (read).
func (s *Store) dash(cfg Config, ssvc func(string) *SSVC, now time.Time) dashboard {
	var d dashboard
	apps := map[string]*dashApp{}
	sites := map[string]*tierCount{}
	vendors := map[string]*tierCount{} // by vendorKey
	vendorName := map[string]string{}
	age := make([]tierCount, len(ageBuckets))
	hosts, servers := map[string]bool{}, map[string]bool{}
	for id, list := range s.exposure {
		v, e, o := s.view(id, ssvc(id), cfg, now)
		t := o.Tier
		d.Tiers[t]++
		d.CVEs++
		if v.KEV != nil {
			d.KEV++
			if v.KEV.DueDate != "" && v.KEV.DueDate < now.Format("2006-01-02") {
				d.KEVOverdue++
			}
			if v.KEV.Ransomware {
				d.Ransomware++
			}
			r := rowOf(v, e, o)
			if r.Servers > 0 {
				d.KEVServers++
				if v.KEV.Ransomware {
					d.RansomServers++
				}
			}
			d.NewKEV = append(d.NewKEV, r)
		}
		seenSite, seenVendor := map[string]bool{}, map[string]bool{}
		var oldest time.Time
		for _, app := range list {
			a := apps[app.ID]
			if a == nil {
				a = &dashApp{ID: app.ID, Name: app.Name, Site: siteLabel(s.data.S1Sites, app.Site), Endpoints: app.Endpoints}
				apps[app.ID] = a
			}
			a.Tiers[t]++
			site := siteLabel(s.data.S1Sites, app.Site)
			if !seenSite[site] {
				seenSite[site] = true
				if sites[site] == nil {
					sites[site] = &tierCount{}
				}
				sites[site][t]++
			}
			if vn := cleanVendor(app.Vendor); vn != "" {
				vk := vendorKey(vn)
				if sp, ok := vendorName[vk]; !ok || len(vn) < len(sp) {
					vendorName[vk] = vn // show the shortest spelling: "Google", not "Google LLC"
				}
				if !seenVendor[vk] {
					seenVendor[vk] = true
					if vendors[vk] == nil {
						vendors[vk] = &tierCount{}
					}
					vendors[vk][t]++
				}
			}
			if !app.Detected.IsZero() && (oldest.IsZero() || app.Detected.Before(oldest)) {
				oldest = app.Detected
			}
			if t <= 2 {
				for _, h := range app.Hosts {
					hosts[h.Name] = true
					if isCriticalHost(h, cfg.SentinelOne) {
						servers[h.Name] = true
					}
				}
			}
		}
		if !oldest.IsZero() {
			days := now.Sub(oldest).Hours() / 24
			for i, b := range ageBuckets {
				if days < b.days {
					age[i][t]++
					break
				}
			}
		}
	}
	d.Hosts, d.Servers = len(hosts), len(servers)

	for _, a := range apps {
		if a.Tiers[1]+a.Tiers[2] > 0 {
			d.ActApps++
		}
		d.Apps = append(d.Apps, *a)
	}
	urgent := func(t tierCount) [4]int { return [4]int{t[1], t[2], t[3], t[4]} }
	less := func(a, b tierCount) bool {
		x, y := urgent(a), urgent(b)
		for i := range x {
			if x[i] != y[i] {
				return x[i] > y[i]
			}
		}
		return false
	}
	sort.Slice(d.Apps, func(i, j int) bool {
		if d.Apps[i].Tiers != d.Apps[j].Tiers {
			return less(d.Apps[i].Tiers, d.Apps[j].Tiers)
		}
		return d.Apps[i].Name < d.Apps[j].Name
	})
	d.Apps = d.Apps[:min(10, len(d.Apps))]
	groups := func(m map[string]*tierCount, n int) []dashGroup {
		var out []dashGroup
		for k, v := range m {
			out = append(out, dashGroup{k, *v})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Tiers != out[j].Tiers {
				return less(out[i].Tiers, out[j].Tiers)
			}
			return out[i].Name < out[j].Name
		})
		return out[:min(n, len(out))]
	}
	d.Sites, d.Vendors = groups(sites, 12), groups(vendors, 10)
	for i := range d.Vendors {
		d.Vendors[i].Name = vendorName[d.Vendors[i].Name]
	}
	for i, b := range ageBuckets {
		d.Age = append(d.Age, dashGroup{b.name, age[i]})
	}
	slices.SortFunc(d.NewKEV, func(a, b Row) int {
		if c := strings.Compare(b.KEV, a.KEV); c != 0 {
			return c
		}
		if a.Tier != b.Tier {
			return a.Tier - b.Tier
		}
		return b.Endpoints - a.Endpoints
	})
	d.NewKEV = d.NewKEV[:min(8, len(d.NewKEV))]
	for i := len(s.data.Events) - 1; i >= 0 && len(d.Events) < 8; i-- {
		d.Events = append(d.Events, s.data.Events[i])
	}
	d.Health = healthOf(&d)
	ps := s.products(cfg, ssvc, now)
	d.Products = ps[:min(10, len(ps))]
	for i := range d.Products {
		d.Products[i].Versions = nil // the card needs totals only
	}
	d.History = s.data.History
	d.Scan = s.scans(now)
	d.S1Synced, d.KEVVersion, d.EPSSDate = s.data.S1Synced, s.data.KEVVersion, s.data.EPSSDate
	return d
}

// recordDay stores today's numbers in the trend (one entry per day, the last write wins).
func (s *Store) recordDay(cfg Config, ssvc func(string) *SSVC) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.data.S1Baseline {
		return // half a first sync would draw a misleading point
	}
	day := now.Format("2006-01-02")
	s.data.History = addDay(s.data.History, s.dash(cfg, ssvc, now), day)
	if s.data.SiteHistory == nil {
		s.data.SiteHistory = map[string][]DaySnap{}
	}
	for id := range s.data.S1Sites {
		s.data.SiteHistory[id] = addDay(s.data.SiteHistory[id], s.scoped([]string{id}).dash(cfg, ssvc, now), day)
	}
}

// addDay puts one day's numbers in a trend (one entry per day, the last write wins).
func addDay(h []DaySnap, d dashboard, day string) []DaySnap {
	snap := DaySnap{Date: day, Health: max(1, d.Health.Score), Tiers: d.Tiers, KEV: d.KEV, Hosts: d.Hosts}
	if n := len(h); n > 0 && h[n-1].Date == snap.Date {
		h[n-1] = snap
	} else {
		h = append(h, snap)
	}
	if len(h) > 400 {
		h = h[len(h)-400:]
	}
	return h
}

func (sv *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	sv.s.mu.RLock()
	d := sv.scope(r).dash(sv.cfg, sv.ssvc, time.Now().UTC())
	sv.s.mu.RUnlock()
	if d.Apps == nil {
		d.Apps = []dashApp{}
	}
	writeJSON(w, d)
}

// Health is a 0–100 score for the estate: 100 minus the points lost on five measures. Each measure
// loses points in proportion to its count up to a cap, so every fix moves the score and the
// breakdown says exactly where the points went.
type Health struct {
	Score int          `json:"score"`
	Band  string       `json:"band"` // healthy, fair, at_risk, critical
	Parts []HealthPart `json:"parts"`
}

type HealthPart struct {
	Code   string  `json:"code"`
	Label  string  `json:"label"`
	Count  int     `json:"count"`
	Cap    int     `json:"cap"`
	Weight float64 `json:"weight"`
	Lost   float64 `json:"lost"`
	Href   string  `json:"href"`
}

// The score rests on what is known to be exploited: CISA KEV and ransomware use.
var healthModel = []struct {
	code, label string
	cap         int
	weight      float64
	href        string
}{
	{"kev", "KEV CVEs installed", 200, 25, "#/vulns?exploit=kev"},
	{"kev_overdue", "KEV past CISA due date", 150, 20, "#/vulns?exploit=kev&sort=kev&dir=asc"},
	{"kev_servers", "KEV CVEs on servers", 100, 20, "#/vulns?exploit=kev&asset=server"},
	{"ransomware", "Ransomware CVEs", 30, 20, "#/vulns?exploit=ransomware"},
	{"ransomware_servers", "Ransomware on servers", 10, 15, "#/vulns?exploit=ransomware&asset=server"},
}

func healthOf(d *dashboard) Health {
	counts := map[string]int{"kev": d.KEV, "kev_overdue": d.KEVOverdue, "kev_servers": d.KEVServers, "ransomware": d.Ransomware, "ransomware_servers": d.RansomServers}
	h := Health{}
	lost := 0.0
	for _, m := range healthModel {
		n := counts[m.code]
		l := m.weight * min(1, float64(n)/float64(m.cap))
		lost += l
		h.Parts = append(h.Parts, HealthPart{Code: m.code, Label: m.label, Count: n, Cap: m.cap, Weight: m.weight, Lost: math.Round(l*10) / 10, Href: m.href})
	}
	h.Score = int(math.Round(100 - lost))
	switch {
	case h.Score >= 80:
		h.Band = "healthy"
	case h.Score >= 60:
		h.Band = "fair"
	case h.Score >= 40:
		h.Band = "at_risk"
	default:
		h.Band = "critical"
	}
	return h
}
