package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Remediation groups SentinelOne application versions into products ("Google Chrome" for every
// Chrome version), because the work is "update this product", not "fix this CVE".

type ProductVersion struct {
	AppID     string    `json:"app_id"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Site      string    `json:"site"`
	Endpoints int       `json:"endpoints"`
	Servers   int       `json:"servers"`
	CVEs      int       `json:"cves"`
	Tiers     tierCount `json:"tiers"`
	KEV       int       `json:"kev"`
	Top       int       `json:"top"`
	Detected  string    `json:"detected"`
	HostsRead bool      `json:"hosts_read"`
	EOL       *EOLInfo  `json:"eol,omitempty"`
}

type Product struct {
	Key       string           `json:"key"`
	Name      string           `json:"name"`
	Vendor    string           `json:"vendor"`
	Top       int              `json:"top"`
	Tiers     tierCount        `json:"tiers"` // distinct CVEs across versions, by tier
	CVEs      int              `json:"cves"`
	KEV       int              `json:"kev"`
	Ransom    int              `json:"ransomware"`
	MaxEPSS   float64          `json:"max_epss"`
	Endpoints int              `json:"endpoints"` // installs (sum over versions)
	Servers   int              `json:"servers"`   // distinct server/critical hosts, where read
	Oldest    string           `json:"oldest"`    // earliest detection
	EOL       int              `json:"eol"`       // versions out of vendor support
	Sites     []string         `json:"sites"`     // site names of its versions
	AppIDs    []string         `json:"app_ids"`
	Versions  []ProductVersion `json:"versions"`
}

var (
	versionTok = regexp.MustCompile(`^[vV]?\d[\w.:+~\-]*$`)
	archTok    = map[string]bool{"x64": true, "x86": true, "(x64)": true, "(x86)": true, "64-bit": true, "32-bit": true, "(64-bit)": true, "(32-bit)": true, "amd64": true, "arm64": true}
)

// productName splits an S1 application name into product and version: every token from the first
// version-looking one (after the first word) is the version; architecture words are dropped.
func productName(name string) (product, version string) {
	f := strings.Fields(name)
	cut := len(f)
	for i := 1; i < len(f); i++ {
		if versionTok.MatchString(f[i]) {
			cut = i
			break
		}
	}
	var keep []string
	for i, t := range f[:cut] {
		if archTok[strings.ToLower(t)] || (i > 0 && instanceTok(t, keep)) {
			continue
		}
		keep = append(keep, t)
	}
	if len(keep) == 0 {
		keep = f[:1]
	}
	return strings.TrimRight(strings.Join(keep, " "), " -–:"), strings.Join(f[cut:], " ")
}

// instanceTok reports a service-instance suffix that repeats an earlier word of the name:
// "Apache Tomcat Tomcat9" and "Apache Tomcat Tomcat8_9001_Billing" are both Apache Tomcat.
func instanceTok(t string, before []string) bool {
	lt := strings.ToLower(t)
	for _, w := range before {
		lw := strings.ToLower(w)
		if len(lw) >= 4 && len(lt) > len(lw) && strings.HasPrefix(lt, lw) {
			return true
		}
	}
	return false
}

var legalWords = map[string]bool{"llc": true, "inc": true, "incorporated": true, "corporation": true, "corp": true, "ltd": true,
	"limited": true, "gmbh": true, "co": true, "company": true, "sa": true, "ag": true, "bv": true, "america": true, "plc": true, "srl": true}

// vendorKey ignores case, punctuation and legal-form words ("Google LLC" = "Google").
func vendorKey(v string) string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if !legalWords[w] {
			out = append(out, w)
		}
	}
	return strings.Join(out, "")
}

func productKey(product, vendor string) string {
	norm := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return unicode.ToLower(r)
			}
			return -1
		}, s)
	}
	return norm(product) + "|" + vendorKey(vendor)
}

// products builds the remediation list. Caller holds s.mu (read).
func (s *Store) products(cfg Config, ssvc func(string) *SSVC, now time.Time) []Product {
	type cveInfo struct {
		tier   int
		kev    bool
		ransom bool
		epss   float64
	}
	info := map[string]cveInfo{}
	for id := range s.exposure {
		v, e, o := s.view(id, ssvc(id), cfg, now)
		ci := cveInfo{tier: o.Tier, kev: v.KEV != nil, ransom: v.KEV != nil && v.KEV.Ransomware}
		if e != nil {
			ci.epss = e.Score
		}
		info[id] = ci
	}
	type acc struct {
		p       *Product
		cves    map[string]bool
		servers map[string]bool
	}
	byKey := map[string]*acc{}
	for _, app := range s.data.S1Apps {
		if len(app.CVEs) == 0 {
			continue
		}
		pn, ver := productName(app.Name)
		vendor := cleanVendor(app.Vendor)
		key := productKey(pn, vendor)
		a := byKey[key]
		if a != nil && vendor != "" && (a.p.Vendor == "" || len(vendor) < len(a.p.Vendor)) {
			a.p.Vendor = vendor // the shortest spelling reads best ("Google" over "Google LLC")
		}
		if a == nil {
			a = &acc{p: &Product{Key: key, Name: pn, Vendor: vendor, Top: 4}, cves: map[string]bool{}, servers: map[string]bool{}}
			byKey[key] = a
		}
		pv := ProductVersion{AppID: app.ID, Name: app.Name, Version: ver, Site: siteLabel(s.data.S1Sites, app.Site), Endpoints: app.Endpoints, CVEs: len(app.CVEs), Top: 4,
			Detected: app.Detected.Format("2006-01-02"), HostsRead: !app.HostsFetched.IsZero(), EOL: softwareEOL(app.Name, now)}
		if pv.EOL != nil && pv.EOL.Status == "ended" {
			a.p.EOL++
		}
		for _, h := range app.Hosts {
			if isCriticalHost(h, cfg.SentinelOne) {
				pv.Servers++
				a.servers[h.Name] = true
			}
		}
		for _, id := range app.CVEs {
			ci := info[id]
			if ci.tier == 0 {
				continue
			}
			pv.Tiers[ci.tier]++
			pv.Top = min(pv.Top, ci.tier)
			if ci.kev {
				pv.KEV++
			}
			if !a.cves[id] {
				a.cves[id] = true
				a.p.Tiers[ci.tier]++
				if ci.kev {
					a.p.KEV++
				}
				if ci.ransom {
					a.p.Ransom++
				}
				a.p.MaxEPSS = max(a.p.MaxEPSS, ci.epss)
			}
		}
		a.p.Top = min(a.p.Top, pv.Top)
		a.p.Endpoints += app.Endpoints
		if a.p.Oldest == "" || pv.Detected < a.p.Oldest {
			a.p.Oldest = pv.Detected
		}
		if !slices.Contains(a.p.Sites, pv.Site) {
			a.p.Sites = append(a.p.Sites, pv.Site)
		}
		a.p.Versions = append(a.p.Versions, pv)
	}
	out := make([]Product, 0, len(byKey))
	for _, a := range byKey {
		a.p.CVEs = len(a.cves)
		a.p.Servers = len(a.servers)
		slices.Sort(a.p.Sites)
		sort.Slice(a.p.Versions, func(i, j int) bool {
			x, y := a.p.Versions[i], a.p.Versions[j]
			if x.Top != y.Top {
				return x.Top < y.Top
			}
			if x.Endpoints != y.Endpoints {
				return x.Endpoints > y.Endpoints
			}
			return x.Name < y.Name
		})
		for _, v := range a.p.Versions {
			a.p.AppIDs = append(a.p.AppIDs, v.AppID)
		}
		out = append(out, *a.p)
	}
	sortProducts(out, "", false)
	return out
}

// riskLess orders by what updating closes: P1, then P2, then P3, then reach.
func riskLess(a, b *Product) bool {
	for t := 1; t <= 3; t++ {
		if a.Tiers[t] != b.Tiers[t] {
			return a.Tiers[t] > b.Tiers[t]
		}
	}
	if a.Servers != b.Servers {
		return a.Servers > b.Servers
	}
	if a.Endpoints != b.Endpoints {
		return a.Endpoints > b.Endpoints
	}
	return a.Name < b.Name
}

// sortProducts sorts by a column; asc false means largest, latest or riskiest first. Ties fall
// back to risk order.
func sortProducts(ps []Product, col string, asc bool) {
	natural := func(a, b *Product) int {
		f := func(x, y float64) int {
			switch {
			case x < y:
				return -1
			case x > y:
				return 1
			}
			return 0
		}
		switch col {
		case "name":
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		case "oldest":
			return strings.Compare(a.Oldest, b.Oldest)
		case "endpoints":
			return f(float64(a.Endpoints), float64(b.Endpoints))
		case "servers":
			return f(float64(a.Servers), float64(b.Servers))
		case "cves":
			return f(float64(a.CVEs), float64(b.CVEs))
		case "kev":
			return f(float64(a.KEV), float64(b.KEV))
		case "epss":
			return f(a.MaxEPSS, b.MaxEPSS)
		case "versions":
			return f(float64(len(a.Versions)), float64(len(b.Versions)))
		}
		switch { // risk: less risky is "smaller"
		case riskLess(a, b):
			return 1
		case riskLess(b, a):
			return -1
		}
		return 0
	}
	slices.SortStableFunc(ps, func(a, b Product) int {
		c := natural(&a, &b)
		if !asc {
			c = -c
		}
		if c != 0 {
			return c
		}
		switch {
		case riskLess(&a, &b):
			return -1
		case riskLess(&b, &a):
			return 1
		}
		return 0
	})
}

func productDims(p *Product) [5][]string {
	ex := []string{"none"}
	if p.KEV > 0 {
		ex = []string{"kev"}
		if p.Ransom > 0 {
			ex = append(ex, "ransomware")
		}
	}
	asset := "workstation"
	if p.Servers > 0 {
		asset = "server"
	}
	return [5][]string{{strconv.Itoa(p.Top)}, {p.Vendor}, ex, {asset}, p.Sites}
}

func (sv *Server) listProducts(r *http.Request) ([]Product, map[string][]FacetValue) {
	qv := r.URL.Query()
	words := strings.Fields(strings.ToLower(qv.Get("q")))
	f := parseFilters(qv)
	sv.s.mu.RLock()
	all := sv.scope(r).products(sv.cfg, sv.ssvc, time.Now().UTC())
	sv.s.mu.RUnlock()
	names := []string{"tier", "vendor", "exploit", "asset", "site"}
	sel := [5][]string{f.Tier, f.Vendor, f.Exploit, f.Asset, f.Site}
	counts := [5]map[string]int{{}, {}, {}, {}, {}}
	const all5 = 1<<5 - 1
	var rows []Product
	for i := range all {
		p := &all[i]
		if len(words) > 0 {
			hay := strings.ToLower(p.Name + " " + p.Vendor)
			for _, v := range p.Versions {
				hay += " " + strings.ToLower(v.Name)
			}
			hay += " " + strings.ToLower(strings.Join(p.Sites, " "))
			if slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(hay, w) }) {
				continue
			}
		}
		d := productDims(p)
		var m uint
		for k := 0; k < 5; k++ {
			switch {
			case k == 2 && len(sel[k]) > 0: // exploitation narrows: match every choice (see passMask)
				if !slices.ContainsFunc(sel[k], func(v string) bool { return !slices.Contains(d[k], v) }) {
					m |= 1 << k
				}
			case len(sel[k]) == 0 || slices.ContainsFunc(d[k], func(v string) bool { return slices.Contains(sel[k], v) }):
				m |= 1 << k
			}
		}
		if m == all5 {
			rows = append(rows, *p)
		}
		for k := 0; k < 5; k++ {
			if m|1<<k == all5 {
				for _, v := range d[k] {
					counts[k][v]++
				}
			}
		}
	}
	facets := map[string][]FacetValue{}
	for k, name := range names {
		var vs []FacetValue
		for v, n := range counts[k] {
			vs = append(vs, FacetValue{v, n})
		}
		exploitOrder := map[string]int{"kev": 0, "ransomware": 1, "none": 2}
		sort.Slice(vs, func(a, b int) bool {
			if k == 2 {
				return exploitOrder[vs[a].Value] < exploitOrder[vs[b].Value]
			}
			if k != 1 && k != 4 {
				return vs[a].Value < vs[b].Value
			}
			if vs[a].Count != vs[b].Count {
				return vs[a].Count > vs[b].Count
			}
			return vs[a].Value < vs[b].Value
		})
		for _, s := range sel[k] {
			if !slices.ContainsFunc(vs, func(x FacetValue) bool { return x.Value == s }) {
				vs = append(vs, FacetValue{s, 0})
			}
		}
		facets[name] = vs
	}
	sortProducts(rows, qv.Get("sort"), qv.Get("dir") == "asc")
	return rows, facets
}

func (sv *Server) remediation(w http.ResponseWriter, r *http.Request) {
	rows, facets := sv.listProducts(r)
	if rows == nil {
		rows = []Product{}
	}
	var sum struct {
		Products int       `json:"products"`
		Versions int       `json:"versions"`
		Top      tierCount `json:"top"` // products by their most urgent tier
		Installs int       `json:"installs"`
	}
	for _, p := range rows {
		sum.Products++
		sum.Versions += len(p.Versions)
		sum.Top[p.Top]++
		sum.Installs += p.Endpoints
	}
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if size <= 0 || size > 500 {
		size = 50
	}
	pg, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pages := max(1, (len(rows)+size-1)/size)
	pg = min(max(pg, 1), pages)
	items := rows[min((pg-1)*size, len(rows)):min(pg*size, len(rows))]
	writeJSON(w, map[string]any{"items": items, "total": len(rows), "page": pg, "pages": pages, "size": size, "facets": facets, "summary": sum})
}

func (sv *Server) remediationCSV(w http.ResponseWriter, r *http.Request) {
	rows, _ := sv.listProducts(r)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="staff-remediation-%s.csv"`, time.Now().Format("2006-01-02")))
	w.Write([]byte("\ufeff"))
	cw := csv.NewWriter(w)
	cw.Write([]string{"Priority", "Product", "Vendor", "Sites", "P1 CVEs", "P2 CVEs", "P3 CVEs", "All CVEs", "CISA KEV", "Ransomware", "Max EPSS %", "Installs", "Servers", "Vulnerable versions", "Detected since", "Versions"})
	for _, p := range rows {
		var vs []string
		for _, v := range p.Versions {
			vs = append(vs, fmt.Sprintf("%s [%s] (%d endpoints, top P%d)", v.Name, v.Site, v.Endpoints, v.Top))
		}
		cw.Write(csvSafe([]string{"P" + strconv.Itoa(p.Top), p.Name, p.Vendor, strings.Join(p.Sites, "; "), strconv.Itoa(p.Tiers[1]), strconv.Itoa(p.Tiers[2]), strconv.Itoa(p.Tiers[3]),
			strconv.Itoa(p.CVEs), strconv.Itoa(p.KEV), strconv.Itoa(p.Ransom), strconv.FormatFloat(p.MaxEPSS*100, 'f', 2, 64),
			strconv.Itoa(p.Endpoints), strconv.Itoa(p.Servers), strconv.Itoa(len(p.Versions)), p.Oldest, strings.Join(vs, "; ")}))
	}
	cw.Flush()
}
