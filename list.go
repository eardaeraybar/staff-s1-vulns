package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Query filters our CVEs. Free words match the CVE ID, title, description and application
// names; filters:
//
//	tier:1 tier:<=2  kev:true  ransomware:true  epss:>=10%  cvss:>=9  server:true
//	site:north  app:chrome  vendor:microsoft  host:srv01  date:<30d  endpoints:>=10
type Query struct {
	Words      []string
	Tier       *numCmp
	KEV        *bool
	Ransomware *bool
	Server     *bool
	EPSS       *numCmp
	CVSS       *numCmp
	Endpoints  *numCmp
	Site       []string
	App        []string
	AppID      []string
	Vendor     []string
	Host       []string
	Published  time.Duration
}

type numCmp struct {
	Op  string
	Val float64
}

func (c *numCmp) match(v float64) bool {
	switch c.Op {
	case ">=":
		return v >= c.Val
	case ">":
		return v > c.Val
	case "<=":
		return v <= c.Val
	case "<":
		return v < c.Val
	}
	return v == c.Val
}

// parseCmp reads ">=9", "<2", "10%" or "3"; a bare number means ">=" unless exact is set.
func parseCmp(s string, percent, exact bool) (*numCmp, error) {
	op := ""
	for _, p := range []string{">=", "<=", ">", "<", "="} {
		if strings.HasPrefix(s, p) {
			op, s = p, s[len(p):]
			break
		}
	}
	if op == "" {
		op = ">="
		if exact {
			op = "="
		}
	}
	s = strings.TrimPrefix(strings.ToLower(s), "p")
	pct := strings.HasSuffix(s, "%")
	f, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
	if err != nil {
		return nil, fmt.Errorf("expected a number, got %q", s)
	}
	if percent && (pct || f > 1) {
		f /= 100
	}
	return &numCmp{op, f}, nil
}

func parseBool(s string) (*bool, error) {
	switch strings.ToLower(s) {
	case "true", "yes", "1":
		t := true
		return &t, nil
	case "false", "no", "0":
		f := false
		return &f, nil
	}
	return nil, fmt.Errorf("expected true or false, got %q", s)
}

func parseAge(s string) (time.Duration, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "<"), "=")
	if len(s) < 2 {
		return 0, fmt.Errorf("bad age %q", s)
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("bad age %q", s)
	}
	unit := map[byte]time.Duration{'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour, 'y': 365 * 24 * time.Hour}[s[len(s)-1]]
	if unit == 0 {
		return 0, fmt.Errorf("bad age %q (use h, d, w or y)", s)
	}
	return time.Duration(n) * unit, nil
}

func ParseQuery(q string) (Query, error) {
	var out Query
	for _, tok := range strings.Fields(q) {
		field, val, ok := strings.Cut(tok, ":")
		if !ok || val == "" || strings.HasPrefix(strings.ToUpper(tok), "CVE-") {
			out.Words = append(out.Words, strings.ToLower(tok))
			continue
		}
		var err error
		lv := strings.ToLower(val)
		switch strings.ToLower(field) {
		case "tier", "p":
			out.Tier, err = parseCmp(val, false, true)
		case "kev":
			out.KEV, err = parseBool(val)
		case "ransomware":
			out.Ransomware, err = parseBool(val)
		case "server", "critical":
			out.Server, err = parseBool(val)
		case "epss":
			out.EPSS, err = parseCmp(val, true, false)
		case "cvss":
			out.CVSS, err = parseCmp(val, false, false)
		case "endpoints":
			out.Endpoints, err = parseCmp(val, false, false)
		case "site":
			out.Site = append(out.Site, lv)
		case "app", "application":
			out.App = append(out.App, lv)
		case "appid":
			out.AppID = append(out.AppID, val)
		case "vendor":
			out.Vendor = append(out.Vendor, lv)
		case "host", "endpoint":
			out.Host = append(out.Host, lv)
		case "date", "published":
			out.Published, err = parseAge(val)
		default:
			out.Words = append(out.Words, strings.ToLower(tok))
		}
		if err != nil {
			return out, fmt.Errorf("%s: %w", field, err)
		}
	}
	return out, nil
}

func containsAny(hay string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

func (q *Query) match(v *Vuln, e *EPSSScore, o *Org, now time.Time) bool {
	if q.Tier != nil && !q.Tier.match(float64(o.Tier)) {
		return false
	}
	if q.KEV != nil && (v.KEV != nil) != *q.KEV {
		return false
	}
	if q.Ransomware != nil && (v.KEV != nil && v.KEV.Ransomware) != *q.Ransomware {
		return false
	}
	if q.Server != nil && (o.Servers > 0) != *q.Server {
		return false
	}
	if q.EPSS != nil && (e == nil || !q.EPSS.match(e.Score)) {
		return false
	}
	if q.CVSS != nil && (v.CVSS == nil || !q.CVSS.match(v.CVSS.Score)) {
		return false
	}
	if q.Endpoints != nil && !q.Endpoints.match(float64(o.Endpoints)) {
		return false
	}
	if q.Published > 0 && (v.Published.IsZero() || now.Sub(v.Published) > q.Published) {
		return false
	}
	if len(q.Site) > 0 && !slices.ContainsFunc(o.Sites, func(s string) bool { return containsAny(strings.ToLower(s), q.Site) }) {
		return false
	}
	if len(q.App) > 0 && !slices.ContainsFunc(o.Apps, func(a OrgApp) bool { return containsAny(strings.ToLower(a.Name), q.App) }) {
		return false
	}
	if len(q.AppID) > 0 && !slices.ContainsFunc(o.Apps, func(a OrgApp) bool { return slices.Contains(q.AppID, a.ID) }) {
		return false
	}
	if len(q.Vendor) > 0 && !slices.ContainsFunc(o.Apps, func(a OrgApp) bool { return containsAny(strings.ToLower(a.Vendor), q.Vendor) }) {
		return false
	}
	if len(q.Host) > 0 && !slices.ContainsFunc(o.Apps, func(a OrgApp) bool {
		return slices.ContainsFunc(a.Hosts, func(h Host) bool { return containsAny(strings.ToLower(h.Name), q.Host) })
	}) {
		return false
	}
	if len(q.Words) > 0 {
		var b strings.Builder
		b.WriteString(strings.ToLower(v.ID + " " + v.Title + " " + v.Description))
		for _, a := range o.Apps {
			b.WriteString(" " + strings.ToLower(a.Name+" "+a.Vendor))
		}
		hay := b.String()
		for _, w := range q.Words {
			if !strings.Contains(hay, w) {
				return false
			}
		}
	}
	return true
}

// Row is the list form of one of our CVEs.
type Row struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Published  time.Time  `json:"published"`
	CVSS       *CVSS      `json:"cvss,omitempty"`
	EPSS       *EPSSScore `json:"epss,omitempty"`
	KEV        string     `json:"kev,omitempty"` // date added
	Ransomware bool       `json:"ransomware,omitempty"`
	Tier       int        `json:"tier"`
	Endpoints  int        `json:"endpoints"`
	Servers    int        `json:"servers"`
	Sites      []string   `json:"sites,omitempty"`
	Apps       []string   `json:"apps,omitempty"`
	Vendors    []string   `json:"vendors,omitempty"`
	Reasons    []Reason   `json:"reasons"`
}

func rowOf(v *Vuln, e *EPSSScore, o Org) Row {
	r := Row{ID: v.ID, Title: v.Title, Published: v.Published, CVSS: v.CVSS, EPSS: e, Tier: o.Tier,
		Endpoints: o.Endpoints, Servers: o.Servers, Sites: o.Sites, Apps: appNames(o.Apps, 3), Reasons: o.Reasons}
	if r.Title == "" {
		r.Title = truncate(v.Description, 180)
	}
	for _, a := range o.Apps {
		if a.Vendor != "" && !slices.Contains(r.Vendors, a.Vendor) {
			r.Vendors = append(r.Vendors, a.Vendor)
		}
	}
	if v.KEV != nil {
		r.KEV, r.Ransomware = v.KEV.DateAdded, v.KEV.Ransomware
	}
	return r
}

// sortRows: "priority" (tier, then KEV, EPSS, servers, endpoints), "epss", "cvss", "endpoints",
// "published" or "kev" (date added). Highest first.
func sortRows(rows []Row, key string) {
	val := func(r Row) float64 {
		switch key {
		case "cvss":
			if r.CVSS != nil {
				return r.CVSS.Score
			}
		case "epss":
			if r.EPSS != nil {
				return r.EPSS.Score
			}
		case "endpoints":
			return float64(r.Endpoints)
		case "published":
			return float64(r.Published.Unix())
		case "kev":
			if t, err := time.Parse("2006-01-02", r.KEV); err == nil {
				return float64(t.Unix())
			}
			return -1
		default:
			v := float64(5-r.Tier) * 1e9
			if r.KEV != "" {
				v += 1e8
			}
			if r.EPSS != nil {
				v += r.EPSS.Score * 1e7
			}
			return v + float64(min(r.Servers, 999))*1e4 + float64(min(r.Endpoints, 9999))
		}
		return 0
	}
	slices.SortStableFunc(rows, func(a, b Row) int {
		va, vb := val(a), val(b)
		if va != vb {
			if va > vb {
				return -1
			}
			return 1
		}
		return strings.Compare(b.ID, a.ID)
	})
}

// AppRow is one SentinelOne application with the tiers of the CVEs it carries.
type AppRow struct {
	ID        string      `json:"id"`
	Site      string      `json:"site"`
	Name      string      `json:"name"`
	Vendor    string      `json:"vendor"`
	Endpoints int         `json:"endpoints"`
	Servers   int         `json:"servers"`
	CVEs      int         `json:"cves"`
	KEV       int         `json:"kev"`
	Tiers     map[int]int `json:"tiers"`
	Top       int         `json:"top"` // best (lowest) tier
	MaxEPSS   float64     `json:"max_epss"`
	Detected  string      `json:"detected"`
}
