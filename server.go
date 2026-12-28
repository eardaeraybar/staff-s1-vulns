package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

type Server struct {
	s       *Store
	y       *Syncer
	rec     *RecordCache
	cfg     Config
	n       *Notifier
	started time.Time
	demo    bool
}

func (sv *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /api/v1/status", sv.status)
	mux.HandleFunc("GET /api/v1/dashboard", sv.dashboard)
	mux.HandleFunc("GET /api/v1/report", sv.report)
	mux.HandleFunc("GET /api/v1/remediation", sv.remediation)
	mux.HandleFunc("GET /api/v1/remediation.csv", sv.remediationCSV)
	mux.HandleFunc("GET /api/v1/vulns", sv.vulns)
	mux.HandleFunc("GET /api/v1/vulns.csv", sv.vulnsCSV)
	mux.HandleFunc("GET /api/v1/vulns/{id}", sv.vuln)
	mux.HandleFunc("GET /api/v1/hosts", sv.hosts)
	mux.HandleFunc("GET /api/v1/hosts.csv", sv.hostsCSV)
	mux.HandleFunc("GET /api/v1/host", sv.host)
	mux.HandleFunc("GET /api/v1/eol", sv.eol)
	mux.HandleFunc("GET /api/v1/eol.csv", sv.eolCSV)
	mux.HandleFunc("GET /api/v1/apps", sv.apps)
	mux.HandleFunc("GET /api/v1/apps/{id}/hosts", sv.appHosts)
	mux.HandleFunc("GET /api/v1/events", sv.events)
	mux.HandleFunc("POST /api/v1/sync/{job}", sv.kick)
	mux.HandleFunc("GET /feed.json", sv.feedJSON)
	mux.HandleFunc("GET /feed.rss", sv.feedRSS)
	return sv.secure(mux)
}

func (sv *Server) secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", csp)
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Cache-Control", "no-store")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		if sv.cfg.APIToken == "" && !sv.cfg.allowedHost(r.Host) {
			httpErr(w, 403, "forbidden", "unknown host name: open Staff at the address it prints, or set notify.console_url")
			return
		}
		if sv.cfg.APIToken != "" && r.URL.Path != "/" && !isStatic(r.URL.Path) {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == "" {
				got = r.URL.Query().Get("token") // feed readers cannot send headers
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(sv.cfg.APIToken)) != 1 {
				httpErr(w, 401, "unauthorized", "missing or wrong API token")
				return
			}
		}
		// State-changing requests must come from this page, not another site.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Staff") != "1" {
			httpErr(w, 403, "forbidden", "missing X-Staff header")
			return
		}
		h.ServeHTTP(w, r)
	})
}

func isStatic(p string) bool {
	return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".css") || strings.HasSuffix(p, ".svg")
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code, "message": msg})
}

// scope is the store as the request's site scope sees it: ?scope=London (a site name or ID,
// repeatable) limits every number to those sites. Caller holds sv.s.mu (read).
func (sv *Server) scope(r *http.Request) *Store {
	return sv.s.scoped(multiParam(r, "scope"))
}

// ssvc returns cached CISA SSVC data; lists never fetch per row.
func (sv *Server) ssvc(id string) *SSVC {
	if rc := sv.rec.Peek(id); rc != nil {
		return rc.SSVC
	}
	return nil
}

func (sv *Server) status(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	sv.s.mu.RLock()
	st := sv.scope(r)
	tiers := map[int]int{}
	views := map[string]int{}
	for id := range st.exposure {
		v, _, o := st.view(id, sv.ssvc(id), sv.cfg, now)
		tiers[o.Tier]++
		if v.KEV != nil {
			views["kev"]++
		}
		if v.KEV != nil && v.KEV.Ransomware {
			views["ransomware"]++
		}
		if o.Tier <= 3 && !v.Published.IsZero() && now.Sub(v.Published) <= 30*24*time.Hour {
			views["new30"]++
		}
	}
	for _, e := range st.eolRows(sv.cfg, nil, now) {
		if e.Status == "ended" {
			views["eol"]++
		}
	}
	out := map[string]any{
		"version":   version,
		"demo":      sv.demo,
		"started":   sv.started,
		"cves":      len(st.exposure),
		"tiers":     tiers,
		"views":     views,
		"apps":      len(st.data.S1Apps),
		"sites":     sv.s.data.S1Sites,
		"s1_synced": sv.s.data.S1Synced,
		"scan":      st.scans(now),
		"kev":       sv.s.data.KEVVersion,
		"epss_date": sv.s.data.EPSSDate,
		"events":    len(st.data.Events),
		"records":   map[string]int{"s1": len(sv.s.data.S1Apps), "kev": len(sv.s.data.KEV), "epss": len(sv.s.data.EPSS)},
	}
	// Each site on its own, for the site menu: CVEs and P1, with tiers worked out within the site.
	type siteStat struct {
		Name string `json:"name"`
		CVEs int    `json:"cves"`
		P1   int    `json:"p1"`
	}
	stats := []siteStat{}
	for id := range sv.s.data.S1Sites {
		v := sv.s.scoped([]string{id})
		ss := siteStat{Name: siteLabel(sv.s.data.S1Sites, id), CVEs: len(v.exposure)}
		for cve := range v.exposure {
			if _, _, o := v.view(cve, sv.ssvc(cve), sv.cfg, now); o.Tier == 1 {
				ss.P1++
			}
		}
		stats = append(stats, ss)
	}
	slices.SortFunc(stats, func(a, b siteStat) int { return strings.Compare(a.Name, b.Name) })
	out["site_stats"] = stats
	sv.s.mu.RUnlock()
	var jobs []JobStatus
	for _, j := range sv.y.Jobs {
		jobs = append(jobs, j.Status())
	}
	out["jobs"] = jobs
	out["sentinelone"] = sv.cfg.SentinelOne.Enabled() || sv.demo
	if u, err := url.Parse(sv.cfg.SentinelOne.URL); err == nil {
		out["s1_host"] = u.Host
	}
	out["data_hosts"] = dataHosts
	out["site_ids"] = sv.cfg.SentinelOne.SiteIDs
	out["s1_every"] = sv.cfg.SentinelOne.EveryMinutes
	out["critical_rules"] = len(sv.cfg.SentinelOne.CriticalGroups) + len(sv.cfg.SentinelOne.CriticalHosts)
	out["auth"] = sv.cfg.APIToken != ""
	out["listen"] = sv.cfg.Listen
	if st, err := os.Stat(sv.s.path); err == nil {
		out["store"] = map[string]any{"path": sv.s.path, "bytes": st.Size(), "saved": st.ModTime().UTC()}
	}
	var chans []map[string]any
	for _, w := range sv.cfg.Notify.Webhooks {
		host := ""
		if u, err := url.Parse(w.URL); err == nil {
			host = u.Host
		}
		chans = append(chans, map[string]any{"name": w.Name, "type": w.Type, "target": host, "max_tier": w.MaxTier})
	}
	if e := sv.cfg.Notify.Email; e != nil {
		chans = append(chans, map[string]any{"name": "email", "type": "email", "target": strings.Join(e.To, ", "), "max_tier": e.MaxTier})
	}
	out["channel_info"] = chans
	out["epss_alert"] = sv.cfg.EPSSAlert
	if sv.n != nil {
		out["notify"] = sv.n.Status()
		out["notify_channels"] = sv.n.Channels()
	}
	writeJSON(w, out)
}

type listResp struct {
	Items      any         `json:"items"`
	Total      int         `json:"total"`
	NextCursor string      `json:"next_cursor,omitempty"`
	Tiers      map[int]int `json:"tiers,omitempty"`
}

func pageOf[T any](rows []T, r *http.Request) ([]T, string) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
	offset = max(offset, 0)
	if offset >= len(rows) {
		return []T{}, ""
	}
	end := min(offset+limit, len(rows))
	next := ""
	if end < len(rows) {
		next = strconv.Itoa(end)
	}
	return rows[offset:end], next
}

// apps lists SentinelOne applications by the most urgent CVE they carry, with facets for site,
// vendor, top tier and KEV.
func (sv *Server) apps(w http.ResponseWriter, r *http.Request) {
	qv := r.URL.Query()
	words := strings.Fields(strings.ToLower(qv.Get("q")))
	f := parseFilters(qv)
	now := time.Now().UTC()
	tierOf := map[string]int{}
	var all []AppRow
	sv.s.mu.RLock()
	st := sv.scope(r)
	for id := range st.exposure {
		_, _, o := st.view(id, sv.ssvc(id), sv.cfg, now)
		tierOf[id] = o.Tier
	}
	for _, app := range st.data.S1Apps {
		site := siteLabel(st.data.S1Sites, app.Site)
		hay := strings.ToLower(app.Name + " " + app.Vendor + " " + site)
		if slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(hay, w) }) {
			continue
		}
		ar := AppRow{ID: app.ID, Site: site, Name: app.Name, Vendor: cleanVendor(app.Vendor),
			Endpoints: app.Endpoints, CVEs: len(app.CVEs), Tiers: map[int]int{}, Top: 4, Detected: app.Detected.Format("2006-01-02")}
		for _, h := range app.Hosts {
			if isCriticalHost(h, sv.cfg.SentinelOne) {
				ar.Servers++
			}
		}
		for _, id := range app.CVEs {
			t := tierOf[id]
			ar.Tiers[t]++
			ar.Top = min(ar.Top, t)
			if _, ok := st.data.KEV[id]; ok {
				ar.KEV++
			}
			ar.MaxEPSS = max(ar.MaxEPSS, st.data.EPSS[id].Score)
		}
		all = append(all, ar)
	}
	sv.s.mu.RUnlock()

	// Facets: tier (top), site, vendor, exploit (kev / none).
	dimsOf := func(a *AppRow) [4]string {
		ex := "none"
		if a.KEV > 0 {
			ex = "kev"
		}
		return [4]string{strconv.Itoa(a.Top), a.Site, a.Vendor, ex}
	}
	sel := [4][]string{f.Tier, f.Site, f.Vendor, f.Exploit}
	counts := [4]map[string]int{{}, {}, {}, {}}
	rows := []AppRow{}
	for i := range all {
		d := dimsOf(&all[i])
		var m uint
		for k := 0; k < 4; k++ {
			if len(sel[k]) == 0 || slices.Contains(sel[k], d[k]) {
				m |= 1 << k
			}
		}
		if m == 15 {
			rows = append(rows, all[i])
		}
		for k := 0; k < 4; k++ {
			if m|1<<k == 15 {
				counts[k][d[k]]++
			}
		}
	}
	facets := map[string][]FacetValue{}
	for k, name := range []string{"tier", "site", "vendor", "exploit"} {
		var vs []FacetValue
		for v, n := range counts[k] {
			vs = append(vs, FacetValue{v, n})
		}
		sort.Slice(vs, func(a, b int) bool {
			if k == 0 || k == 3 {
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
	asc := qv.Get("dir") == "asc"
	key := func(a *AppRow) (float64, string) {
		switch qv.Get("sort") {
		case "name":
			return 0, strings.ToLower(a.Name)
		case "vendor":
			return 0, strings.ToLower(a.Vendor)
		case "endpoints":
			return float64(a.Endpoints), ""
		case "cves":
			return float64(a.CVEs), ""
		case "kev":
			return float64(a.KEV), ""
		case "epss":
			return a.MaxEPSS, ""
		case "detected":
			return 0, a.Detected
		}
		// priority: best tier, then how many CVEs in it, then reach
		return float64(5-a.Top)*1e12 + float64(a.Tiers[a.Top])*1e6 + float64(a.Endpoints), ""
	}
	slices.SortStableFunc(rows, func(a, b AppRow) int {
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
		if qv.Get("sort") == "" || qv.Get("sort") == "priority" {
			c = -c
			if asc {
				c = -c
			}
		} else if !asc {
			c = -c
		}
		if c == 0 {
			c = strings.Compare(a.Name, b.Name)
		}
		return c
	})
	size, _ := strconv.Atoi(qv.Get("size"))
	if size <= 0 || size > 500 {
		size = 50
	}
	pg, _ := strconv.Atoi(qv.Get("page"))
	pages := max(1, (len(rows)+size-1)/size)
	pg = min(max(pg, 1), pages)
	items := rows[min((pg-1)*size, len(rows)):min(pg*size, len(rows))]
	writeJSON(w, map[string]any{"items": items, "total": len(rows), "page": pg, "pages": pages, "size": size, "facets": facets})
}

type vulnDetail struct {
	*Vuln
	EPSS   *EPSSScore `json:"epss,omitempty"`
	Org    Org        `json:"org"`
	Record *CVERecord `json:"record,omitempty"`
	Links  []string   `json:"links"`
}

func (sv *Server) detail(ctx context.Context, id string, sites []string) (*vulnDetail, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	sv.s.mu.RLock()
	_, ours := sv.s.scoped(sites).exposure[id]
	sv.s.mu.RUnlock()
	if !ours {
		return nil, false
	}
	rec := sv.rec.Get(ctx, id) // official CVE record + CISA SSVC, fetched on demand
	var ssvc *SSVC
	if rec != nil {
		ssvc = rec.SSVC
	}
	sv.s.mu.RLock()
	v, e, o := sv.s.scoped(sites).view(id, ssvc, sv.cfg, time.Now().UTC())
	sv.s.mu.RUnlock()
	if rec != nil && rec.Title != "" && v.Title == "" {
		v.Title = rec.Title
	}
	links := []string{"https://www.cve.org/CVERecord?id=" + id, "https://nvd.nist.gov/vuln/detail/" + id}
	if v.KEV != nil {
		links = append(links, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="+id)
	}
	return &vulnDetail{Vuln: v, EPSS: e, Org: o, Record: rec, Links: links}, true
}

func (sv *Server) vuln(w http.ResponseWriter, r *http.Request) {
	d, ok := sv.detail(r.Context(), r.PathValue("id"), multiParam(r, "scope"))
	if !ok {
		httpErr(w, 404, "not_found", "SentinelOne does not report this CVE in the chosen sites")
		return
	}
	writeJSON(w, d)
}

// appHosts reads (and keeps) the endpoints of one application, on demand.
func (sv *Server) appHosts(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	sv.s.mu.RLock()
	app := sv.s.data.S1Apps[appID]
	var site string
	var cached []Host
	fresh := false
	if app != nil {
		site, cached, fresh = app.Site, app.Hosts, time.Since(app.HostsFetched) < 6*time.Hour
	}
	sv.s.mu.RUnlock()
	if app == nil {
		httpErr(w, 404, "not_found", "unknown application")
		return
	}
	if fresh || sv.demo {
		writeJSON(w, map[string]any{"hosts": cached})
		return
	}
	a, err := newS1API(sv.cfg.SentinelOne)
	if err != nil {
		httpErr(w, 503, "s1", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	hs, err := a.hosts(ctx, site, appID)
	if err != nil {
		httpErr(w, 502, "s1", err.Error())
		return
	}
	sv.s.mu.Lock()
	if app := sv.s.data.S1Apps[appID]; app != nil {
		app.Hosts, app.HostsFetched = hs, time.Now().UTC()
	}
	sv.s.mu.Unlock()
	writeJSON(w, map[string]any{"hosts": hs})
}

func (sv *Server) filterEvents(r *http.Request) []Event {
	var since time.Time
	if s := r.URL.Query().Get("since"); s != "" {
		since, _ = time.Parse(time.RFC3339, s)
	}
	kinds := strings.Split(r.URL.Query().Get("kind"), ",")
	if kinds[0] == "" {
		kinds = nil
	}
	sv.s.mu.RLock()
	defer sv.s.mu.RUnlock()
	evs := sv.scope(r).data.Events
	out := []Event{}
	for i := len(evs) - 1; i >= 0 && len(out) < 1000; i-- {
		e := evs[i]
		if !e.Time.After(since) {
			break
		}
		if kinds == nil || slices.Contains(kinds, e.Kind) {
			out = append(out, e)
		}
	}
	return out
}

func (sv *Server) events(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"items": sv.filterEvents(r)})
}

func (sv *Server) kick(w http.ResponseWriter, r *http.Request) {
	j := sv.y.Job(r.PathValue("job"))
	if j == nil {
		httpErr(w, 404, "not_found", "unknown source")
		return
	}
	if sv.demo {
		httpErr(w, 409, "demo", "demo data: there is nothing to sync")
		return
	}
	j.Kick()
	writeJSON(w, map[string]string{"queued": j.Name})
}

var eventTitle = map[string]string{
	EvKEVAdded: "Added to CISA KEV", EvEPSSCrossed: "EPSS over threshold",
	EvExposed: "New exposure", EvResolved: "Resolved",
}

func (sv *Server) baseURL(r *http.Request) string {
	if u := strings.TrimRight(sv.cfg.Notify.ConsoleURL, "/"); u != "" {
		return u
	}
	return "http://" + r.Host
}

func (sv *Server) feedJSON(w http.ResponseWriter, r *http.Request) {
	type item struct {
		ID      string    `json:"id"`
		URL     string    `json:"url"`
		Title   string    `json:"title"`
		Content string    `json:"content_text"`
		Date    time.Time `json:"date_published"`
		Tags    []string  `json:"tags"`
	}
	items := []item{}
	for _, e := range sv.filterEvents(r) {
		items = append(items, item{
			ID: e.Kind + ":" + e.ID + ":" + e.Time.Format(time.RFC3339), URL: sv.baseURL(r) + "/#/cve/" + url.PathEscape(e.ID),
			Title: eventTitle[e.Kind] + ": " + e.ID, Content: e.Detail, Date: e.Time, Tags: []string{e.Kind},
		})
	}
	w.Header().Set("Content-Type", "application/feed+json")
	json.NewEncoder(w).Encode(map[string]any{
		"version": "https://jsonfeed.org/version/1.1", "title": "Staff: our vulnerability alerts",
		"home_page_url": sv.baseURL(r) + "/", "items": items,
	})
}

func (sv *Server) feedRSS(w http.ResponseWriter, r *http.Request) {
	type item struct {
		Title   string `xml:"title"`
		Link    string `xml:"link"`
		GUID    string `xml:"guid"`
		PubDate string `xml:"pubDate"`
		Desc    string `xml:"description"`
		Cat     string `xml:"category"`
	}
	type channel struct {
		Title string `xml:"title"`
		Link  string `xml:"link"`
		Desc  string `xml:"description"`
		Items []item `xml:"item"`
	}
	ch := channel{Title: "Staff: our vulnerability alerts", Link: sv.baseURL(r) + "/",
		Desc: "KEV additions, EPSS jumps, new and resolved exposures in our SentinelOne sites"}
	for _, e := range sv.filterEvents(r) {
		ch.Items = append(ch.Items, item{
			Title: eventTitle[e.Kind] + ": " + e.ID, Link: sv.baseURL(r) + "/#/cve/" + url.PathEscape(e.ID),
			GUID: e.Kind + ":" + e.ID + ":" + e.Time.Format(time.RFC3339), PubDate: e.Time.Format(time.RFC1123Z),
			Desc: e.Detail, Cat: e.Kind,
		})
	}
	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	fmt.Fprint(w, xml.Header)
	xml.NewEncoder(w).Encode(struct {
		XMLName xml.Name `xml:"rss"`
		Version string   `xml:"version,attr"`
		Channel channel  `xml:"channel"`
	}{Version: "2.0", Channel: ch})
}
