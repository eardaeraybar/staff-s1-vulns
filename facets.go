package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Filters are the structured filters of the list views. Each facet is OR within itself and AND
// across facets. Facet counts are computed with every filter applied except the facet's own, so a
// count says how many rows choosing that value would add.
type Filters struct {
	Tier     []string // "1".."4"
	Severity []string // CRITICAL, HIGH, MEDIUM, LOW, NONE
	Site     []string
	Vendor   []string
	Asset    []string // server, workstation
	Exploit  []string // kev, ransomware, none
	EPSS     []string // 50, 10, 1, 0 (bucket lower bounds in %)
	Pub      string   // published within N days
}

const (
	fTier = iota
	fSeverity
	fSite
	fVendor
	fAsset
	fExploit
	fEPSS
	fPub
	fCount
)

var facetNames = [fCount]string{"tier", "severity", "site", "vendor", "asset", "exploit", "epss", "pub"}

func parseFilters(v url.Values) Filters {
	multi := func(k string) []string {
		var out []string
		for _, x := range v[k] {
			for _, p := range strings.Split(x, "\x1f") { // unit separator lets values contain commas
				if p = strings.TrimSpace(p); p != "" {
					out = append(out, p)
				}
			}
		}
		return out
	}
	return Filters{Tier: multi("tier"), Severity: multi("severity"), Site: multi("site"), Vendor: multi("vendor"),
		Asset: multi("asset"), Exploit: multi("exploit"), EPSS: multi("epss"), Pub: v.Get("pub")}
}

func epssBucket(e *EPSSScore) string {
	if e == nil {
		return "0"
	}
	switch {
	case e.Score >= 0.5:
		return "50"
	case e.Score >= 0.1:
		return "10"
	case e.Score >= 0.01:
		return "1"
	}
	return "0"
}

// dims are the facet values of one row (a row can have several sites and vendors).
type dims [fCount][]string

// canon maps a vendorKey to the one spelling shown for it ("Google", not "Google LLC").
func rowDims(r *Row, now time.Time, canon map[string]string) dims {
	var d dims
	d[fTier] = []string{strconv.Itoa(r.Tier)}
	sev := "NONE"
	if r.CVSS != nil {
		sev = severityOf(r.CVSS.Score)
	}
	d[fSeverity] = []string{sev}
	d[fSite] = r.Sites
	for _, v := range r.Vendors {
		if n := canon[vendorKey(v)]; n != "" && !slices.Contains(d[fVendor], n) {
			d[fVendor] = append(d[fVendor], n)
		}
	}
	if r.Servers > 0 {
		d[fAsset] = []string{"server"}
	} else {
		d[fAsset] = []string{"workstation"}
	}
	switch {
	case r.KEV != "" && r.Ransomware:
		d[fExploit] = []string{"kev", "ransomware"}
	case r.KEV != "":
		d[fExploit] = []string{"kev"}
	default:
		d[fExploit] = []string{"none"}
	}
	d[fEPSS] = []string{epssBucket(r.EPSS)}
	if !r.Published.IsZero() {
		age := now.Sub(r.Published).Hours() / 24
		for _, n := range []int{7, 30, 90, 365} {
			if age <= float64(n) {
				d[fPub] = append(d[fPub], strconv.Itoa(n))
			}
		}
	}
	return d
}

func (f *Filters) sel(i int) []string {
	switch i {
	case fTier:
		return f.Tier
	case fSeverity:
		return f.Severity
	case fSite:
		return f.Site
	case fVendor:
		return f.Vendor
	case fAsset:
		return f.Asset
	case fExploit:
		return f.Exploit
	case fEPSS:
		return f.EPSS
	case fPub:
		if f.Pub != "" {
			return []string{f.Pub}
		}
	}
	return nil
}

// passMask has bit i set when the row passes facet i.
func (f *Filters) passMask(d dims) uint {
	var m uint
	for i := 0; i < fCount; i++ {
		s := f.sel(i)
		if i == fExploit && len(s) > 0 {
			// Nested values (every ransomware CVE is in KEV): each choice narrows, so match all of them.
			if !slices.ContainsFunc(s, func(v string) bool { return !slices.Contains(d[i], v) }) {
				m |= 1 << i
			}
			continue
		}
		if len(s) == 0 || slices.ContainsFunc(d[i], func(v string) bool { return slices.Contains(s, v) }) {
			m |= 1 << i
		}
	}
	return m
}

const allPass = 1<<fCount - 1

type FacetValue struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// filterRows applies the filters and returns the matching rows and the facet counts.
func filterRows(rows []Row, f Filters, now time.Time) ([]Row, map[string][]FacetValue) {
	counts := make([]map[string]int, fCount)
	for i := range counts {
		counts[i] = map[string]int{}
	}
	canon := map[string]string{}
	for i := range rows {
		for _, v := range rows[i].Vendors {
			k := vendorKey(v)
			if n, ok := canon[k]; !ok || len(v) < len(n) || (len(v) == len(n) && v < n) {
				canon[k] = v
			}
		}
	}
	var out []Row
	for i := range rows {
		d := rowDims(&rows[i], now, canon)
		m := f.passMask(d)
		if m == allPass {
			out = append(out, rows[i])
		}
		for fi := 0; fi < fCount; fi++ {
			if m|1<<fi != allPass {
				continue // fails another facet
			}
			for _, v := range d[fi] {
				counts[fi][v]++
			}
		}
	}
	facets := map[string][]FacetValue{}
	for fi, c := range counts {
		var vs []FacetValue
		for v, n := range c {
			vs = append(vs, FacetValue{v, n})
		}
		// Fixed facets keep their natural order; sites and vendors go by count.
		order := map[int][]string{
			fTier: {"1", "2", "3", "4"}, fSeverity: {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"},
			fAsset: {"server", "workstation"}, fExploit: {"kev", "ransomware", "none"},
			fEPSS: {"50", "10", "1", "0"}, fPub: {"7", "30", "90", "365"},
		}[fi]
		if order != nil {
			sort.Slice(vs, func(a, b int) bool { return slices.Index(order, vs[a].Value) < slices.Index(order, vs[b].Value) })
		} else {
			sort.Slice(vs, func(a, b int) bool {
				if vs[a].Count != vs[b].Count {
					return vs[a].Count > vs[b].Count
				}
				return vs[a].Value < vs[b].Value
			})
		}
		// Selected values stay visible even when their count is zero.
		for _, s := range f.sel(fi) {
			if !slices.ContainsFunc(vs, func(x FacetValue) bool { return x.Value == s }) {
				vs = append(vs, FacetValue{s, 0})
			}
		}
		facets[facetNames[fi]] = vs
	}
	return out, facets
}

// sortCol sorts by a column, ascending or descending; ties fall back to priority order.
func sortCol(rows []Row, col string, asc bool) {
	sortRows(rows, "priority")
	if col == "" || col == "priority" {
		if asc {
			slices.Reverse(rows)
		}
		return
	}
	key := func(r *Row) (float64, string) {
		switch col {
		case "id":
			return 0, r.ID
		case "cvss":
			if r.CVSS != nil {
				return r.CVSS.Score, ""
			}
			return -1, ""
		case "epss":
			if r.EPSS != nil {
				return r.EPSS.Score, ""
			}
			return -1, ""
		case "endpoints":
			return float64(r.Endpoints), ""
		case "servers":
			return float64(r.Servers), ""
		case "published":
			return float64(r.Published.Unix()), ""
		case "kev":
			if t, err := time.Parse("2006-01-02", r.KEV); err == nil {
				return float64(t.Unix()), ""
			}
			return -1, ""
		case "app":
			if len(r.Apps) > 0 {
				return 0, strings.ToLower(r.Apps[0])
			}
		}
		return 0, ""
	}
	slices.SortStableFunc(rows, func(a, b Row) int {
		na, sa := key(&a)
		nb, sb := key(&b)
		c := 0
		switch {
		case na < nb:
			c = -1
		case na > nb:
			c = 1
		default:
			c = strings.Compare(sa, sb)
		}
		if !asc {
			c = -c
		}
		return c
	})
}

// listVulns builds, filters and sorts our CVE rows from the request.
func (sv *Server) listVulns(r *http.Request) ([]Row, map[string][]FacetValue, error) {
	qv := r.URL.Query()
	q, err := ParseQuery(qv.Get("q"))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	var rows []Row
	sv.s.mu.RLock()
	st := sv.scope(r)
	for id := range st.exposure {
		v, e, o := st.view(id, sv.ssvc(id), sv.cfg, now)
		if q.match(v, e, &o, now) {
			rows = append(rows, rowOf(v, e, o))
		}
	}
	sv.s.mu.RUnlock()
	rows, facets := filterRows(rows, parseFilters(qv), now)
	sortCol(rows, qv.Get("sort"), qv.Get("dir") == "asc")
	return rows, facets, nil
}

func (sv *Server) vulns(w http.ResponseWriter, r *http.Request) {
	rows, facets, err := sv.listVulns(r)
	if err != nil {
		httpErr(w, 400, "bad_query", err.Error())
		return
	}
	if rows == nil {
		rows = []Row{}
	}
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if size <= 0 || size > 500 {
		size = 50
	}
	pg, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pages := max(1, (len(rows)+size-1)/size)
	pg = min(max(pg, 1), pages)
	items := rows[min((pg-1)*size, len(rows)):min(pg*size, len(rows))]
	writeJSON(w, map[string]any{"items": items, "total": len(rows), "page": pg, "pages": pages, "size": size, "facets": facets})
}

// vulnsCSV exports the current view (all pages).
func (sv *Server) vulnsCSV(w http.ResponseWriter, r *http.Request) {
	rows, _, err := sv.listVulns(r)
	if err != nil {
		httpErr(w, 400, "bad_query", err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="staff-cves-%s.csv"`, time.Now().Format("2006-01-02")))
	w.Write([]byte("\ufeff")) // Excel reads UTF-8 with a BOM
	cw := csv.NewWriter(w)
	cw.Write([]string{"Priority", "CVE", "Title", "Applications", "Vendors", "Sites", "Endpoints", "Servers", "CVSS", "Severity", "EPSS %", "CISA KEV added", "Ransomware", "Published", "Reasons"})
	for _, x := range rows {
		cvss, sev := "", ""
		if x.CVSS != nil {
			cvss, sev = strconv.FormatFloat(x.CVSS.Score, 'f', 1, 64), x.CVSS.Severity
		}
		ep := ""
		if x.EPSS != nil {
			ep = strconv.FormatFloat(x.EPSS.Score*100, 'f', 2, 64)
		}
		pub := ""
		if !x.Published.IsZero() {
			pub = x.Published.Format("2006-01-02")
		}
		var reasons []string
		for _, rs := range x.Reasons {
			reasons = append(reasons, rs.Text)
		}
		cw.Write(csvSafe([]string{"P" + strconv.Itoa(x.Tier), x.ID, x.Title, strings.Join(x.Apps, "; "), strings.Join(x.Vendors, "; "),
			strings.Join(x.Sites, "; "), strconv.Itoa(x.Endpoints), strconv.Itoa(x.Servers), cvss, sev, ep, x.KEV,
			strconv.FormatBool(x.Ransomware), pub, strings.Join(reasons, " | ")}))
	}
	cw.Flush()
}

// csvSafe stops spreadsheet formula injection from text that came from outside.
func csvSafe(rec []string) []string {
	for i, s := range rec {
		if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
			rec[i] = "'" + s
		}
	}
	return rec
}
