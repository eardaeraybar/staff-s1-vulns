package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The endpoint view: the same SentinelOne data turned around, one row per endpoint with the
// vulnerable applications on it. Endpoints are known for applications whose endpoint list was
// read; the sync reads them for every vulnerable application.

type HostRow struct {
	Key      string    `json:"key"`
	Name     string    `json:"name"`
	Site     string    `json:"site"`
	Type     string    `json:"type"`
	OS       string    `json:"os"`
	Family   string    `json:"family"`
	Group    string    `json:"group"`
	LastScan string    `json:"last_scan"`
	Critical bool      `json:"critical"`
	Agents   int       `json:"agents"`
	Apps     int       `json:"apps"`
	CVEs     int       `json:"cves"`
	Tiers    tierCount `json:"tiers"`
	Top      int       `json:"top"`
	KEV      int       `json:"kev"`
	Ransom   int       `json:"ransomware"`
	MaxEPSS  float64   `json:"max_epss"`
	OSEOL    *EOLInfo  `json:"os_eol,omitempty"`
	EOLApps  int       `json:"eol_apps"`
	appIDs   []string
}

type cveFacts struct {
	tier      int // organisation tier (as on every other screen)
	kev       bool
	ransom    bool
	epss      float64
	exploited bool // KEV or CISA SSVC "active"
	likely    bool // EPSS over the threshold
	critical  bool // CVSS 9.0+
}

// on is the tier of the CVE on one endpoint: the tier rules with "on a server or critical asset"
// read for that endpoint alone, so a laptop is not P1 because a server elsewhere has the CVE.
func (f cveFacts) on(critical bool) int {
	switch {
	case f.exploited && critical:
		return 1
	case f.exploited || f.likely && critical:
		return 2
	case f.likely || f.critical && critical:
		return 3
	}
	return 4
}

// cveFacts computes tier and signals of every CVE once. Caller holds s.mu (read).
func (s *Store) cveFacts(cfg Config, ssvc func(string) *SSVC, now time.Time) map[string]cveFacts {
	out := make(map[string]cveFacts, len(s.exposure))
	for id := range s.exposure {
		sv := ssvc(id)
		v, e, o := s.view(id, sv, cfg, now)
		f := cveFacts{tier: o.Tier, kev: v.KEV != nil, ransom: v.KEV != nil && v.KEV.Ransomware,
			exploited: v.KEV != nil || sv != nil && sv.Exploitation == "active", critical: v.CVSS != nil && v.CVSS.Score >= 9}
		if e != nil {
			f.epss, f.likely = e.Score, e.Score >= cfg.EPSSAlert
		}
		out[id] = f
	}
	return out
}

func hostKey(site, name string) string { return site + "|" + strings.ToLower(name) }

// hostRows builds one row per endpoint. SentinelOne can list a reinstalled host under two agents;
// they are one row, with the newest scan's details. Caller holds s.mu (read).
func (s *Store) hostRows(cfg Config, facts map[string]cveFacts, now time.Time) (rows []*HostRow, appsRead, appsAll int) {
	by := map[string]*HostRow{}
	cves := map[string]map[string]bool{}
	agents := map[string]map[string]bool{}
	for _, app := range s.data.S1Apps {
		appsAll++
		if app.HostsFetched.IsZero() {
			continue
		}
		appsRead++
		eol := softwareEOL(app.Name, now) != nil
		seen := map[string]bool{}
		for _, h := range app.Hosts {
			k := hostKey(app.Site, h.Name)
			r := by[k]
			if r == nil {
				r = &HostRow{Key: k, Name: h.Name, Site: siteLabel(s.data.S1Sites, app.Site), Top: 4}
				by[k], cves[k], agents[k] = r, map[string]bool{}, map[string]bool{}
			}
			agents[k][h.LastScan+"|"+h.OS] = true
			if h.LastScan >= r.LastScan {
				r.Type, r.OS, r.Group, r.LastScan = h.Type, h.OS, h.Group, h.LastScan
			}
			if isCriticalHost(h, cfg.SentinelOne) {
				r.Critical = true
			}
			if seen[k] {
				continue
			}
			seen[k] = true
			r.Apps++
			r.appIDs = append(r.appIDs, app.ID)
			if eol {
				r.EOLApps++
			}
			for _, id := range app.CVEs {
				if cves[k][id] {
					continue
				}
				cves[k][id] = true
			}
		}
	}
	rows = make([]*HostRow, 0, len(by))
	for k, r := range by {
		for id := range cves[k] {
			f, ok := facts[id]
			if !ok {
				continue
			}
			t := f.on(r.Critical)
			r.Tiers[t]++
			r.Top = min(r.Top, t)
			if f.kev {
				r.KEV++
			}
			if f.ransom {
				r.Ransom++
			}
			r.MaxEPSS = max(r.MaxEPSS, f.epss)
		}
		r.CVEs = len(cves[k])
		r.Agents = max(1, len(agents[k]))
		r.Family = osFamily(r.OS)
		r.OSEOL = osEOL(r.OS, now)
		rows = append(rows, r)
	}
	return rows, appsRead, appsAll
}

func hostRisk(a, b *HostRow) int {
	for t := 1; t <= 4; t++ {
		if a.Tiers[t] != b.Tiers[t] {
			return b.Tiers[t] - a.Tiers[t]
		}
	}
	if a.Critical != b.Critical {
		if a.Critical {
			return -1
		}
		return 1
	}
	return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
}

func hostEOLDims(r *HostRow) []string {
	var d []string
	if r.OSEOL != nil {
		if r.OSEOL.Status == "ended" {
			d = append(d, "os")
		} else {
			d = append(d, "os_soon")
		}
	}
	if r.EOLApps > 0 {
		d = append(d, "software")
	}
	if d == nil {
		d = []string{"none"}
	}
	return d
}

func hostExploitDims(r *HostRow) []string {
	switch {
	case r.Ransom > 0:
		return []string{"kev", "ransomware"}
	case r.KEV > 0:
		return []string{"kev"}
	}
	return []string{"none"}
}

// facetRows applies OR-within, AND-across facet filters and counts every facet with all other
// filters applied. narrow lists facets whose choices must all match (nested values).
func facetRows[T any](rows []T, names []string, dimsOf func(T) [][]string, sel map[string][]string, narrow map[string]bool) ([]T, map[string][]FacetValue) {
	n := len(names)
	all := uint(1)<<n - 1
	counts := make([]map[string]int, n)
	for i := range counts {
		counts[i] = map[string]int{}
	}
	var out []T
	for _, r := range rows {
		d := dimsOf(r)
		var m uint
		for k, name := range names {
			s := sel[name]
			switch {
			case len(s) == 0:
				m |= 1 << k
			case narrow[name]:
				if !slices.ContainsFunc(s, func(v string) bool { return !slices.Contains(d[k], v) }) {
					m |= 1 << k
				}
			case slices.ContainsFunc(d[k], func(v string) bool { return slices.Contains(s, v) }):
				m |= 1 << k
			}
		}
		if m == all {
			out = append(out, r)
		}
		for k := range names {
			if m|1<<k == all {
				for _, v := range d[k] {
					counts[k][v]++
				}
			}
		}
	}
	facets := map[string][]FacetValue{}
	for k, name := range names {
		var vs []FacetValue
		for v, c := range counts[k] {
			vs = append(vs, FacetValue{v, c})
		}
		sort.Slice(vs, func(a, b int) bool {
			if name == "tier" {
				return vs[a].Value < vs[b].Value
			}
			if vs[a].Count != vs[b].Count {
				return vs[a].Count > vs[b].Count
			}
			return vs[a].Value < vs[b].Value
		})
		for _, s := range sel[name] {
			if !slices.ContainsFunc(vs, func(x FacetValue) bool { return x.Value == s }) {
				vs = append(vs, FacetValue{s, 0})
			}
		}
		facets[name] = vs
	}
	return out, facets
}

func multiParam(r *http.Request, k string) []string {
	var out []string
	for _, x := range r.URL.Query()[k] {
		for _, p := range strings.Split(x, "\x1f") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

var hostFacetNames = []string{"tier", "exploit", "eol", "os", "site"}

func (sv *Server) listHosts(r *http.Request) ([]*HostRow, map[string][]FacetValue, [2]int) {
	qv := r.URL.Query()
	now := time.Now().UTC()
	sv.s.mu.RLock()
	st := sv.scope(r)
	facts := st.cveFacts(sv.cfg, sv.ssvc, now)
	all, read, total := st.hostRows(sv.cfg, facts, now)
	sv.s.mu.RUnlock()
	words := strings.Fields(strings.ToLower(qv.Get("q")))
	if len(words) > 0 {
		kept := all[:0]
		for _, h := range all {
			hay := strings.ToLower(h.Name + " " + h.OS + " " + h.Group + " " + h.Site)
			if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(hay, w) }) {
				kept = append(kept, h)
			}
		}
		all = kept
	}
	sel := map[string][]string{}
	for _, n := range hostFacetNames {
		sel[n] = multiParam(r, n)
	}
	rows, facets := facetRows(all, hostFacetNames, func(h *HostRow) [][]string {
		return [][]string{{strconv.Itoa(h.Top)}, hostExploitDims(h), hostEOLDims(h), {h.Family}, {h.Site}}
	}, sel, map[string]bool{"exploit": true})
	asc := qv.Get("dir") == "asc"
	col := qv.Get("sort")
	slices.SortStableFunc(rows, func(a, b *HostRow) int {
		c := 0
		switch col {
		case "name":
			c = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		case "os":
			c = strings.Compare(a.OS, b.OS)
		case "type":
			c = strings.Compare(a.Type, b.Type)
		case "apps":
			c = a.Apps - b.Apps
		case "cves":
			c = a.CVEs - b.CVEs
		case "kev":
			c = a.KEV - b.KEV
		case "eol":
			c = a.EOLApps - b.EOLApps
			if c == 0 {
				c = boolInt(a.OSEOL != nil) - boolInt(b.OSEOL != nil)
			}
		case "scan":
			c = strings.Compare(a.LastScan, b.LastScan)
		default: // priority: riskiest is "largest"
			c = -hostRisk(a, b)
		}
		if !asc {
			c = -c
		}
		if c == 0 {
			c = hostRisk(a, b)
		}
		return c
	})
	return rows, facets, [2]int{read, total}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (sv *Server) hosts(w http.ResponseWriter, r *http.Request) {
	rows, facets, cov := sv.listHosts(r)
	var sum struct {
		Hosts    int       `json:"hosts"`
		Servers  int       `json:"servers"`
		Top      tierCount `json:"top"`
		OSEOL    int       `json:"os_eol"`
		OSSoon   int       `json:"os_soon"`
		EOLApps  int       `json:"eol_software"`
		AppsRead int       `json:"apps_read"`
		AppsAll  int       `json:"apps_all"`
	}
	sum.AppsRead, sum.AppsAll = cov[0], cov[1]
	for _, h := range rows {
		sum.Hosts++
		if h.Critical {
			sum.Servers++
		}
		sum.Top[h.Top]++
		if h.OSEOL != nil && h.OSEOL.Status == "ended" {
			sum.OSEOL++
		} else if h.OSEOL != nil {
			sum.OSSoon++
		}
		if h.EOLApps > 0 {
			sum.EOLApps++
		}
	}
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if size <= 0 || size > 500 {
		size = 50
	}
	pg, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pages := max(1, (len(rows)+size-1)/size)
	pg = min(max(pg, 1), pages)
	items := rows[min((pg-1)*size, len(rows)):min(pg*size, len(rows))]
	if items == nil {
		items = []*HostRow{}
	}
	writeJSON(w, map[string]any{"items": items, "total": len(rows), "page": pg, "pages": pages, "size": size, "facets": facets, "summary": sum})
}

func (sv *Server) hostsCSV(w http.ResponseWriter, r *http.Request) {
	rows, _, _ := sv.listHosts(r)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="staff-endpoints-%s.csv"`, time.Now().Format("2006-01-02")))
	w.Write([]byte("\ufeff"))
	cw := csv.NewWriter(w)
	cw.Write([]string{"Priority", "Endpoint", "Site", "Type", "Group", "Operating system", "OS support", "P1 CVEs", "P2 CVEs", "P3 CVEs", "All CVEs",
		"CISA KEV", "Ransomware", "Max EPSS %", "Vulnerable applications", "End-of-life applications", "Last scan"})
	for _, h := range rows {
		support := "supported"
		if h.OSEOL != nil {
			support = h.OSEOL.Product + ": " + eolDays(h.OSEOL)
		}
		cw.Write(csvSafe([]string{"P" + strconv.Itoa(h.Top), h.Name, h.Site, h.Type, h.Group, h.OS, support,
			strconv.Itoa(h.Tiers[1]), strconv.Itoa(h.Tiers[2]), strconv.Itoa(h.Tiers[3]), strconv.Itoa(h.CVEs),
			strconv.Itoa(h.KEV), strconv.Itoa(h.Ransom), strconv.FormatFloat(h.MaxEPSS*100, 'f', 2, 64),
			strconv.Itoa(h.Apps), strconv.Itoa(h.EOLApps), h.LastScan}))
	}
	cw.Flush()
}

type hostApp struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Vendor   string    `json:"vendor"`
	CVEs     int       `json:"cves"`
	Tiers    tierCount `json:"tiers"`
	Top      int       `json:"top"`
	KEV      int       `json:"kev"`
	Ransom   int       `json:"ransomware"`
	MaxEPSS  float64   `json:"max_epss"`
	Detected string    `json:"detected"`
	EOL      *EOLInfo  `json:"eol,omitempty"`
}

type hostCVE struct {
	ID     string  `json:"id"`
	Tier   int     `json:"tier"`
	KEV    bool    `json:"kev"`
	Ransom bool    `json:"ransomware"`
	EPSS   float64 `json:"epss"`
	App    string  `json:"app"`
}

// host returns one endpoint with its vulnerable applications and its most urgent CVEs.
func (sv *Server) host(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	now := time.Now().UTC()
	sv.s.mu.RLock()
	st := sv.scope(r)
	facts := st.cveFacts(sv.cfg, sv.ssvc, now)
	rows, _, _ := st.hostRows(sv.cfg, facts, now)
	var h *HostRow
	for _, x := range rows {
		if x.Key == key {
			h = x
			break
		}
	}
	if h == nil {
		sv.s.mu.RUnlock()
		httpErr(w, 404, "not_found", "unknown endpoint")
		return
	}
	apps := []hostApp{}
	cves := []hostCVE{}
	seen := map[string]bool{}
	for _, id := range h.appIDs {
		app := st.data.S1Apps[id]
		if app == nil {
			continue
		}
		ha := hostApp{ID: app.ID, Name: app.Name, Vendor: cleanVendor(app.Vendor), CVEs: len(app.CVEs), Top: 4,
			Detected: app.Detected.Format("2006-01-02"), EOL: softwareEOL(app.Name, now)}
		for _, c := range app.CVEs {
			f, ok := facts[c]
			if !ok {
				continue
			}
			t := f.on(h.Critical)
			ha.Tiers[t]++
			ha.Top = min(ha.Top, t)
			if f.kev {
				ha.KEV++
			}
			if f.ransom {
				ha.Ransom++
			}
			ha.MaxEPSS = max(ha.MaxEPSS, f.epss)
			if t <= 3 && !seen[c] {
				seen[c] = true
				cves = append(cves, hostCVE{ID: c, Tier: t, KEV: f.kev, Ransom: f.ransom, EPSS: f.epss, App: app.Name})
			}
		}
		apps = append(apps, ha)
	}
	sv.s.mu.RUnlock()
	slices.SortFunc(apps, func(a, b hostApp) int {
		if a.Top != b.Top {
			return a.Top - b.Top
		}
		for t := 1; t <= 4; t++ {
			if a.Tiers[t] != b.Tiers[t] {
				return b.Tiers[t] - a.Tiers[t]
			}
		}
		return strings.Compare(a.Name, b.Name)
	})
	slices.SortFunc(cves, func(a, b hostCVE) int {
		if a.Tier != b.Tier {
			return a.Tier - b.Tier
		}
		if a.KEV != b.KEV {
			return boolInt(b.KEV) - boolInt(a.KEV)
		}
		if a.EPSS != b.EPSS {
			if a.EPSS > b.EPSS {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	more := 0
	if len(cves) > 100 {
		more, cves = len(cves)-100, cves[:100]
	}
	writeJSON(w, map[string]any{"host": h, "apps": apps, "cves": cves, "more_cves": more})
}

// ---------- end of life ----------

type EOLHost struct {
	Name string `json:"name"`
	Site string `json:"site"`
	Type string `json:"type"`
	OS   string `json:"os"`
	Crit bool   `json:"critical"`
}

type EOLVersion struct {
	AppID     string `json:"app_id"`
	Name      string `json:"name"`
	Site      string `json:"site"`
	Endpoints int    `json:"endpoints"`
	CVEs      int    `json:"cves"`
}

type EOLRow struct {
	Key  string `json:"key"`
	Kind string `json:"kind"` // software, os
	EOLInfo
	Installs  int          `json:"installs"`
	Hosts     []EOLHost    `json:"hosts"`
	Servers   int          `json:"servers"`
	HostsRead bool         `json:"hosts_read"` // every version's endpoints are known
	CVEs      int          `json:"cves"`
	Tiers     tierCount    `json:"tiers"`
	KEV       int          `json:"kev"`
	Versions  []EOLVersion `json:"versions,omitempty"`
	Sites     []string     `json:"sites"` // site names of its endpoints and versions
}

// appInstalls is the number of distinct endpoints of an application: from its endpoint list when
// read, since SentinelOne's endpointCount can lag far behind it (1 against hundreds of hosts).
func appInstalls(app *S1App) int {
	if app.HostsFetched.IsZero() {
		return app.Endpoints
	}
	seen := map[string]bool{}
	for _, h := range app.Hosts {
		seen[strings.ToLower(h.Name)] = true
	}
	return max(len(seen), boolInt(len(app.Hosts) == 0 && app.Endpoints > 0)*app.Endpoints)
}

// eolRows lists end-of-life software (grouped by release) and operating systems. Caller holds
// s.mu (read).
func (s *Store) eolRows(cfg Config, facts map[string]cveFacts, now time.Time) []*EOLRow {
	by := map[string]*EOLRow{}
	hostSeen := map[string]map[string]bool{}
	cveSeen := map[string]map[string]bool{}
	addSite := func(row *EOLRow, site string) {
		if l := siteLabel(s.data.S1Sites, site); !slices.Contains(row.Sites, l) {
			row.Sites = append(row.Sites, l)
		}
	}
	addHost := func(row *EOLRow, site string, h Host) {
		k := hostKey(site, h.Name)
		if hostSeen[row.Key][k] {
			return
		}
		hostSeen[row.Key][k] = true
		crit := isCriticalHost(h, cfg.SentinelOne)
		if crit {
			row.Servers++
		}
		row.Hosts = append(row.Hosts, EOLHost{Name: h.Name, Site: siteLabel(s.data.S1Sites, site), Type: h.Type, OS: h.OS, Crit: crit})
		addSite(row, site)
	}
	get := func(kind string, e *EOLInfo) *EOLRow {
		k := kind + "|" + e.Product
		r := by[k]
		if r == nil {
			r = &EOLRow{Key: k, Kind: kind, EOLInfo: *e, HostsRead: true, Hosts: []EOLHost{}, Sites: []string{}}
			by[k], hostSeen[k], cveSeen[k] = r, map[string]bool{}, map[string]bool{}
		}
		return r
	}
	for _, app := range s.data.S1Apps {
		// Operating systems, from every endpoint SentinelOne listed.
		for _, h := range app.Hosts {
			if e := osEOL(h.OS, now); e != nil {
				addHost(get("os", e), app.Site, h)
			}
		}
		e := softwareEOL(app.Name, now)
		if e == nil {
			continue
		}
		r := get("software", e)
		n := appInstalls(app)
		r.Installs += n
		r.Versions = append(r.Versions, EOLVersion{AppID: app.ID, Name: app.Name, Site: siteLabel(s.data.S1Sites, app.Site), Endpoints: n, CVEs: len(app.CVEs)})
		addSite(r, app.Site)
		if app.HostsFetched.IsZero() {
			r.HostsRead = false
		}
		for _, h := range app.Hosts {
			addHost(r, app.Site, h)
		}
		for _, c := range app.CVEs {
			if cveSeen[r.Key][c] {
				continue
			}
			cveSeen[r.Key][c] = true
			if f, ok := facts[c]; ok {
				r.Tiers[f.tier]++
				if f.kev {
					r.KEV++
				}
			}
		}
	}
	out := make([]*EOLRow, 0, len(by))
	for _, r := range by {
		r.CVEs = len(cveSeen[r.Key])
		if r.Kind == "os" {
			r.Installs = len(r.Hosts)
		}
		slices.SortFunc(r.Versions, func(a, b EOLVersion) int { return b.Endpoints - a.Endpoints })
		slices.SortFunc(r.Hosts, func(a, b EOLHost) int {
			if a.Crit != b.Crit {
				return boolInt(b.Crit) - boolInt(a.Crit)
			}
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		})
		out = append(out, r)
	}
	return out
}

func (sv *Server) listEOL(r *http.Request) ([]*EOLRow, map[string][]FacetValue) {
	qv := r.URL.Query()
	now := time.Now().UTC()
	sv.s.mu.RLock()
	st := sv.scope(r)
	facts := st.cveFacts(sv.cfg, sv.ssvc, now)
	all := st.eolRows(sv.cfg, facts, now)
	sv.s.mu.RUnlock()
	if words := strings.Fields(strings.ToLower(qv.Get("q"))); len(words) > 0 {
		kept := all[:0]
		for _, e := range all {
			hay := strings.ToLower(e.Product)
			for _, v := range e.Versions {
				hay += " " + strings.ToLower(v.Name)
			}
			for _, h := range e.Hosts {
				hay += " " + strings.ToLower(h.Name)
			}
			if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(hay, w) }) {
				kept = append(kept, e)
			}
		}
		all = kept
	}
	names := []string{"kind", "status", "site"}
	sel := map[string][]string{}
	for _, n := range names {
		sel[n] = multiParam(r, n)
	}
	rows, facets := facetRows(all, names, func(e *EOLRow) [][]string {
		return [][]string{{e.Kind}, {e.Status}, e.Sites}
	}, sel, nil)
	asc := qv.Get("dir") == "asc"
	risk := func(a, b *EOLRow) int { // riskier first
		if a.Status != b.Status {
			if a.Status == "ended" {
				return -1
			}
			return 1
		}
		if a.Servers != b.Servers {
			return b.Servers - a.Servers
		}
		for t := 1; t <= 3; t++ {
			if a.Tiers[t] != b.Tiers[t] {
				return b.Tiers[t] - a.Tiers[t]
			}
		}
		if a.Installs != b.Installs {
			return b.Installs - a.Installs
		}
		return strings.Compare(a.Product, b.Product)
	}
	slices.SortStableFunc(rows, func(a, b *EOLRow) int {
		c := 0
		switch qv.Get("sort") {
		case "name":
			c = strings.Compare(strings.ToLower(a.Product), strings.ToLower(b.Product))
		case "date":
			c = strings.Compare(a.Date, b.Date)
		case "installs":
			c = a.Installs - b.Installs
		case "servers":
			c = a.Servers - b.Servers
		case "cves":
			c = a.CVEs - b.CVEs
		default:
			c = -risk(a, b)
		}
		if !asc {
			c = -c
		}
		if c == 0 {
			c = risk(a, b)
		}
		return c
	})
	return rows, facets
}

func (sv *Server) eol(w http.ResponseWriter, r *http.Request) {
	rows, facets := sv.listEOL(r)
	var sum struct {
		Software     int `json:"software"`      // releases out of support
		SoftInstalls int `json:"soft_installs"` // their installs
		OS           int `json:"os"`            // OS releases out of support
		OSHosts      int `json:"os_hosts"`
		OSServers    int `json:"os_servers"`
		Soon         int `json:"soon"` // releases ending within eolSoon days
	}
	for _, e := range rows {
		if e.Status == "soon" {
			sum.Soon++
			continue
		}
		if e.Kind == "software" {
			sum.Software++
			sum.SoftInstalls += e.Installs
		} else {
			sum.OS++
			sum.OSHosts += len(e.Hosts)
			sum.OSServers += e.Servers
		}
	}
	if rows == nil {
		rows = []*EOLRow{}
	}
	writeJSON(w, map[string]any{"items": rows, "total": len(rows), "facets": facets, "summary": sum, "soon_days": eolSoon})
}

func (sv *Server) eolCSV(w http.ResponseWriter, r *http.Request) {
	rows, _ := sv.listEOL(r)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="staff-end-of-life-%s.csv"`, time.Now().Format("2006-01-02")))
	w.Write([]byte("\ufeff"))
	cw := csv.NewWriter(w)
	cw.Write([]string{"Kind", "Release", "Sites", "Support", "End of support", "Installs", "Endpoints", "Servers", "P1 CVEs", "P2 CVEs", "P3 CVEs", "All CVEs", "CISA KEV", "Action", "Endpoint names"})
	for _, e := range rows {
		var hs []string
		for _, h := range e.Hosts {
			hs = append(hs, h.Name)
		}
		kind := map[string]string{"software": "Software", "os": "Operating system"}[e.Kind]
		cw.Write(csvSafe([]string{kind, e.Product, strings.Join(e.Sites, "; "), eolDays(&e.EOLInfo), e.Date, strconv.Itoa(e.Installs), strconv.Itoa(len(e.Hosts)), strconv.Itoa(e.Servers),
			strconv.Itoa(e.Tiers[1]), strconv.Itoa(e.Tiers[2]), strconv.Itoa(e.Tiers[3]), strconv.Itoa(e.CVEs), strconv.Itoa(e.KEV), e.Note, strings.Join(hs, "; ")}))
	}
	cw.Flush()
}
