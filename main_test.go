package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testCfg() Config {
	c := defaultConfig()
	c.SentinelOne.CriticalHosts = []string{"*dc*"}
	return c
}

func newTestStore(t *testing.T) *Store {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addApp(s *Store, id, site, name string, endpoints int, hosts []Host, cves ...string) *S1App {
	a := &S1App{ID: id, Site: site, Name: name, Endpoints: endpoints, CVEs: cves, Hosts: hosts}
	if hosts != nil {
		a.HostsFetched = time.Now()
	}
	s.data.S1Apps[id] = a
	return a
}

func TestTiers(t *testing.T) {
	s := newTestStore(t)
	cfg := testCfg()
	now := time.Now()
	server := []Host{{Name: "web01", Type: "server"}}
	laptop := []Host{{Name: "lap7", Type: "laptop"}}
	dc := []Host{{Name: "site-dc-02", Type: "desktop"}}
	addApp(s, "1", "100", "Exchange", 1, server, "CVE-1")  // KEV on server -> P1
	addApp(s, "2", "100", "Chrome", 1, laptop, "CVE-2")    // KEV on laptop -> P2
	addApp(s, "3", "100", "Agent", 1, dc, "CVE-3")         // EPSS high on critical host -> P2
	addApp(s, "4", "100", "Zip", 1, laptop, "CVE-4")       // EPSS high on laptop -> P3
	addApp(s, "5", "100", "Lib", 1, server, "CVE-5")       // CVSS 9.8 on server, no signal -> P3
	addApp(s, "6", "100", "Old", 3, nil, "CVE-6", "CVE-5") // nothing -> P4; hosts unknown
	s.data.KEV["CVE-1"] = KEV{DateAdded: "2020-01-01"}
	s.data.KEV["CVE-2"] = KEV{DateAdded: now.Format("2006-01-02"), Ransomware: true}
	s.data.EPSS["CVE-3"] = EPSSScore{Score: 0.4, Pct: 0.99}
	s.data.EPSS["CVE-4"] = EPSSScore{Score: 0.2, Pct: 0.95}
	s.data.S1CVE["CVE-5"] = S1CVE{Score: 9.8, Version: "3.1", Severity: "CRITICAL"}
	s.rebuildExposure()
	want := map[string]int{"CVE-1": 1, "CVE-2": 2, "CVE-3": 2, "CVE-4": 3, "CVE-5": 3, "CVE-6": 4}
	for id, tier := range want {
		_, _, o := s.view(id, nil, cfg, now)
		if o.Tier != tier {
			t.Errorf("%s: tier %d, want %d (%+v)", id, o.Tier, tier, o.Reasons)
		}
	}
	// SSVC "active" promotes like KEV.
	if _, _, o := s.view("CVE-4", &SSVC{Exploitation: "active"}, cfg, now); o.Tier != 2 {
		t.Errorf("SSVC active on laptop: %d", o.Tier)
	}
	_, _, o := s.view("CVE-5", nil, cfg, now)
	if o.Endpoints != 4 || o.Servers != 1 {
		t.Errorf("endpoints/servers: %d/%d (known hosts plus unknown counts)", o.Endpoints, o.Servers)
	}
	_, _, o = s.view("CVE-2", nil, cfg, now)
	codes := ""
	for _, r := range o.Reasons {
		codes += r.Code + " "
	}
	if !strings.Contains(codes, "kev_recent") || !strings.Contains(codes, "ransomware") {
		t.Errorf("reasons: %s", codes)
	}
}

func TestQueryAndSort(t *testing.T) {
	s := newTestStore(t)
	cfg := testCfg()
	now := time.Now()
	addApp(s, "1", "100", "Microsoft Exchange Server", 2, []Host{{Name: "mail01", Type: "server"}}, "CVE-2026-1")
	s.data.S1Apps["1"].Vendor = "Microsoft"
	addApp(s, "2", "100", "7zip", 9, nil, "CVE-2026-2")
	s.data.S1Sites["100"] = "North"
	s.data.KEV["CVE-2026-1"] = KEV{DateAdded: "2026-01-01", Name: "Exchange RCE"}
	s.data.EPSS["CVE-2026-2"] = EPSSScore{Score: 0.3}
	s.data.S1CVE["CVE-2026-2"] = S1CVE{Score: 7.8, Published: now.AddDate(0, 0, -3)}
	s.rebuildExposure()
	cases := map[string][]string{
		"exchange":                      {"CVE-2026-1"},
		"kev:true site:north":           {"CVE-2026-1"},
		"vendor:microsoft host:mail":    {"CVE-2026-1"},
		"server:false epss:>=20%":       {"CVE-2026-2"},
		"tier:1":                        {"CVE-2026-1"},
		"tier:<=3":                      {"CVE-2026-1", "CVE-2026-2"},
		"endpoints:>=5 date:<7d cvss:7": {"CVE-2026-2"},
		"app:7zip kev:true":             {},
	}
	for in, want := range cases {
		q, err := ParseQuery(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		var rows []Row
		for id := range s.exposure {
			v, e, o := s.view(id, nil, cfg, now)
			if q.match(v, e, &o, now) {
				rows = append(rows, rowOf(v, e, o))
			}
		}
		sortRows(rows, "priority")
		var got []string
		for _, r := range rows {
			got = append(got, r.ID)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
	for _, bad := range []string{"tier:x", "date:<5x", "kev:maybe"} {
		if _, err := ParseQuery(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSignalsOnlyForOurCVEs(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	addApp(s, "1", "100", "Chrome", 4, nil, "CVE-OURS")
	s.rebuildExposure()
	cat := &kevCatalog{CatalogVersion: "1"}
	cat.Vulnerabilities = append(cat.Vulnerabilities, struct {
		CVEID          string   `json:"cveID"`
		VendorProject  string   `json:"vendorProject"`
		Product        string   `json:"product"`
		Name           string   `json:"vulnerabilityName"`
		DateAdded      string   `json:"dateAdded"`
		Description    string   `json:"shortDescription"`
		RequiredAction string   `json:"requiredAction"`
		DueDate        string   `json:"dueDate"`
		Ransomware     string   `json:"knownRansomwareCampaignUse"`
		CWEs           []string `json:"cwes"`
	}{CVEID: "CVE-OLD", Name: "old"})
	applyKEV(s, cat, now) // baseline
	add := func(id string) {
		v := cat.Vulnerabilities[0]
		v.CVEID, v.Name = id, id
		cat.Vulnerabilities = append(cat.Vulnerabilities, v)
	}
	add("CVE-OURS")
	add("CVE-NOT-OURS")
	cat.CatalogVersion = "2"
	applyKEV(s, cat, now)
	if len(s.data.Events) != 1 || s.data.Events[0].ID != "CVE-OURS" || s.data.Events[0].Kind != EvKEVAdded {
		t.Fatalf("events: %+v", s.data.Events)
	}
	if _, ok := s.data.KEV["CVE-NOT-OURS"]; !ok {
		t.Fatal("whole catalog must be kept")
	}

	in := "#model_version:v1,score_date:2026-12-16T00:00:00Z\ncve,epss,percentile\nCVE-OURS,0.01,0.5\nCVE-NOT-OURS,0.01,0.5\n" +
		strings.Repeat("CVE-1999-0001,0.01,0.1\n", 1000)
	date, rows, err := parseEPSS(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	applyEPSS(s, date, rows, 0.1, now)
	rows[0].Score, rows[1].Score = 0.5, 0.5
	applyEPSS(s, "2026-12-17", rows, 0.1, now)
	if len(s.data.Events) != 2 || s.data.Events[1].ID != "CVE-OURS" || s.data.Events[1].Kind != EvEPSSCrossed {
		t.Fatalf("EPSS events: %+v", s.data.Events)
	}
	if s.data.EPSS["CVE-NOT-OURS"].Crossed != "2026-12-17" {
		t.Fatal("crossing must be recorded for every CVE, in case it shows up later")
	}
}

func TestExposureChanges(t *testing.T) {
	s := newTestStore(t)
	cfg := testCfg()
	now := time.Now()
	s.data.KEV["CVE-A"] = KEV{DateAdded: "2024-01-01"}
	s.data.KEV["CVE-B"] = KEV{DateAdded: "2024-01-01"}
	addApp(s, "1", "100", "Chrome 120", 3, nil, "CVE-A")
	s.rebuildExposure()
	before := s.snapshotPriority(cfg, now)
	delete(s.data.S1Apps, "1") // patched
	addApp(s, "2", "100", "Edge 99", 1, nil, "CVE-B")
	s.rebuildExposure()
	evs := s.exposureChanges(before, cfg, now)
	if len(evs) != 2 || evs[0].ID != "CVE-A" || evs[0].Kind != EvResolved || evs[1].ID != "CVE-B" || evs[1].Kind != EvExposed {
		t.Fatalf("%+v", evs)
	}
}

// fakeS1 serves the Application Risk endpoints the sync reads.
func fakeS1(t *testing.T) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "ApiToken tok" {
			w.WriteHeader(401)
			return
		}
		q := r.URL.Query()
		var body string
		switch r.URL.Path {
		case "/web/api/v2.1/sites":
			body = `{"data":{"sites":[{"id":"100","name":"North"}]}}`
		case "/web/api/v2.1/application-management/risks/applications":
			if q.Get("cursor") == "" {
				body = `{"data":[{"applicationId":"11","cveCount":2,"endpointCount":2,"name":"curl 7.81","vendor":"Ubuntu &lt;dev&gt;","detectionDate":"2026-10-01T08:38:54Z"}],"pagination":{"nextCursor":"c2","totalItems":2}}`
			} else {
				body = `{"data":[{"applicationId":"12","cveCount":1,"endpointCount":1,"name":"7zip","vendor":"Igor","detectionDate":"2026-10-01T08:38:54Z"}],"pagination":{"nextCursor":null,"totalItems":2}}`
			}
		case "/web/api/v2.1/application-management/risks/cves":
			if q.Get("applicationIds") == "11" {
				body = `{"data":[{"cveId":"CVE-2023-38545","nvdBaseScore":"9.80","cvssVersion":"3.1","severity":"CRITICAL","description":"heap overflow","publishedDate":"2023-10-18T04:15:00Z"},{"cveId":"CVE-2023-38546","nvdBaseScore":"3.70","severity":"LOW"}],"pagination":{"nextCursor":null}}`
			} else {
				body = `{"data":[{"cveId":"CVE-2022-47111","nvdBaseScore":"3.30","severity":"LOW"}],"pagination":{"nextCursor":null}}`
			}
		case "/web/api/v2.1/application-management/risks/endpoints":
			body = `{"data":[{"endpointName":"SRV01","endpointType":"server","osType":"linux","groupName":"Server"},{"endpointName":"lap1","endpointType":"laptop"}],"pagination":{"nextCursor":null}}`
		default:
			w.WriteHeader(404)
			return
		}
		w.Write([]byte(body))
	}))
}

func TestSyncS1(t *testing.T) {
	srv := fakeS1(t)
	defer srv.Close()
	testS1Transport = srv.Client().Transport
	defer func() { testS1Transport = nil }()
	t.Setenv("STAFF_S1_TOKEN", "tok")
	cfg := testCfg()
	cfg.SentinelOne = S1Config{URL: srv.URL, SiteIDs: []string{"100"}}
	if err := cfg.SentinelOne.check(); err != nil {
		t.Fatal(err)
	}
	s := newTestStore(t)
	s.data.EPSS["CVE-2023-38545"] = EPSSScore{Score: 0.3}
	res, err := syncS1(t.Context(), nil, s, cfg, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.data.S1Apps) != 2 || s.data.S1Sites["100"] != "North" || len(s.exposure) != 3 {
		t.Fatalf("%s: apps %d exposure %d", res, len(s.data.S1Apps), len(s.exposure))
	}
	app := s.data.S1Apps["11"]
	if app.Vendor != "Ubuntu" || len(app.Hosts) != 2 {
		t.Fatalf("app: %+v", app)
	}
	if s.data.S1Apps["12"].HostsFetched.IsZero() {
		t.Fatal("endpoints are read for every vulnerable application")
	}
	_, _, o := s.view("CVE-2023-38545", nil, cfg, time.Now())
	if o.Tier != 2 || o.Servers != 1 || o.Sites[0] != "North" {
		t.Fatalf("EPSS 30%% on a server must be P2: %+v", o)
	}
	// Second run: no new CVE lists to read, no events (nothing changed).
	res, err = syncS1(t.Context(), nil, s, cfg, func(string) {})
	if err != nil || !strings.Contains(res, "0 CVE lists read") || len(s.data.Events) != 0 {
		t.Fatalf("%s %v %+v", res, err, s.data.Events)
	}
}

func TestParseCVERecord(t *testing.T) {
	raw := `{"cveMetadata":{"state":"PUBLISHED","assignerShortName":"palo_alto"},
	"containers":{"cna":{"title":"PAN-OS command injection","metrics":[{"cvssV4_0":{"baseScore":10,"vectorString":"CVSS:4.0/AV:N","baseSeverity":"CRITICAL"},"format":"CVSS"}]},
	"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"active"},{"Automatable":"yes"},{"Technical Impact":"total"}],"timestamp":"2024-04-17"}}}]}]}}`
	r, err := parseCVERecord([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if r.SSVC == nil || r.SSVC.Exploitation != "active" || r.SSVC.TechnicalImpact != "total" || len(r.CVSS) != 1 {
		t.Fatalf("%+v %+v", r, r.SSVC)
	}
}

func TestGuardRefusesOtherHosts(t *testing.T) {
	c := NewClient()
	for _, u := range []string{"https://example.com/", "http://www.cisa.gov/x", "https://www.cisa.gov.evil.io/"} {
		if _, err := c.Get(t.Context(), u, nil); err == nil || !strings.Contains(err.Error(), "guard") {
			t.Errorf("%s: want guard refusal, got %v", u, err)
		}
	}
	s1 := NewClient("tenant.sentinelone.net")
	if _, err := s1.Get(t.Context(), "https://www.cisa.gov/", nil); err == nil {
		t.Error("the SentinelOne client must not reach public hosts")
	}
	pu, _ := url.Parse("https://cveawg.mitre.org/api/cve/CVE-1")
	if c.check(pu) != nil {
		t.Error("allowed host refused")
	}
}

func TestServer(t *testing.T) {
	s := newTestStore(t)
	cfg := testCfg()
	cfg.APIToken = "secret"
	addApp(s, "1", "100", "Exchange", 1, []Host{{Name: "mail", Type: "server"}}, "CVE-2026-1")
	s.data.KEV["CVE-2026-1"] = KEV{DateAdded: "2026-01-01"}
	s.rebuildExposure()
	sv := &Server{s: s, y: NewSyncer(NewClient(), s, cfg), rec: NewRecordCache(NewClient()), cfg: cfg, n: NewNotifier(s, cfg, nil)}
	h := sv.Handler()
	do := func(method, path string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	auth := map[string]string{"Authorization": "Bearer secret"}
	if c := do("GET", "/api/v1/status", nil).Code; c != 401 {
		t.Errorf("no token: %d", c)
	}
	if c := do("GET", "/", nil).Code; c != 200 {
		t.Errorf("index must load without token: %d", c)
	}
	if c := do("POST", "/api/v1/sync/kev", auth).Code; c != 403 {
		t.Errorf("POST without X-Staff: %d", c)
	}
	w := do("GET", "/api/v1/vulns?tier=1", auth)
	var lr struct {
		Items  []Row                   `json:"items"`
		Facets map[string][]FacetValue `json:"facets"`
	}
	json.Unmarshal(w.Body.Bytes(), &lr)
	if w.Code != 200 || len(lr.Items) != 1 || lr.Items[0].Tier != 1 || lr.Facets["tier"][0].Count != 1 {
		t.Errorf("vulns: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", "/api/v1/vulns?tier=2", auth); !strings.Contains(w.Body.String(), `"total":0`) || !strings.Contains(w.Body.String(), `{"value":"1","count":1}`) {
		t.Errorf("facet counts ignore their own filter: %s", w.Body.String())
	}
	if w := do("GET", "/api/v1/vulns.csv", auth); !strings.Contains(w.Body.String(), "P1,CVE-2026-1") {
		t.Errorf("csv: %s", w.Body.String())
	}
	if c := do("GET", "/api/v1/vulns/CVE-1999-0001", auth).Code; c != 404 {
		t.Errorf("a CVE that is not ours: %d", c)
	}
	if c := do("GET", "/api/v1/vulns?q=cvss:abc", auth).Code; c != 400 {
		t.Errorf("bad query: %d", c)
	}
	if w := do("GET", "/api/v1/apps", auth); !strings.Contains(w.Body.String(), `"top":1`) {
		t.Errorf("apps: %s", w.Body.String())
	}
	var rep report
	w = do("GET", "/api/v1/report?days=7", auth)
	json.Unmarshal(w.Body.Bytes(), &rep)
	if w.Code != 200 || rep.Days != 7 || rep.Dash.Tiers[1] != 1 || len(rep.Overdue) != 0 {
		t.Errorf("report: %d %s", w.Code, w.Body.String())
	}
}

func TestNotifySelection(t *testing.T) {
	ns := []Notice{
		{Event: Event{Kind: EvKEVAdded}, Org: &Org{Tier: 1}},
		{Event: Event{Kind: EvEPSSCrossed}, Org: &Org{Tier: 3}},
		{Event: Event{Kind: EvResolved}},
	}
	if got := selectNotices(ns, 2, nil); len(got) != 2 {
		t.Errorf("default: %d", len(got))
	}
	if got := selectNotices(ns, 4, []string{EvEPSSCrossed}); len(got) != 1 {
		t.Errorf("kinds: %d", len(got))
	}
	var nc NotifyConfig
	nc.Webhooks = []Webhook{{Type: "teams", URL: "http://x"}}
	if nc.check() == nil {
		t.Error("http webhook accepted")
	}
}

func TestKeepSites(t *testing.T) {
	s := &Store{data: storeData{S1Apps: map[string]*S1App{
		"a": {ID: "a", Site: "1", CVEs: []string{"CVE-2026-0001"}},
		"b": {ID: "b", Site: "2", CVEs: []string{"CVE-2026-0002"}},
	}, S1Sites: map[string]string{"1": "North", "2": "Other"}, S1CVE: map[string]S1CVE{"CVE-2026-0001": {}, "CVE-2026-0002": {}}}}
	s.rebuildExposure()
	if n := s.keepSites([]string{"1"}); n != 1 || len(s.data.S1Apps) != 1 || len(s.data.S1Sites) != 1 || len(s.exposure) != 1 || len(s.data.S1CVE) != 1 || len(s.data.Events) != 0 {
		t.Errorf("keepSites: %d %v %v", n, s.data.S1Sites, s.exposure)
	}
}

func TestProductName(t *testing.T) {
	for in, want := range map[string][2]string{
		"Google Chrome 118.0.1000.1":                           {"Google Chrome", "118.0.1000.1"},
		"Google Chrome x64 136.0.1000.1":                       {"Google Chrome", "136.0.1000.1"},
		"linux-kernel 6.4.0-100000.1.1-default":                {"linux-kernel", "6.4.0-100000.1.1-default"},
		"7zip 21.99+dfsg-1":                                    {"7zip", "21.99+dfsg-1"},
		"Desktop Runtime x64 6.0.99":                           {"Desktop Runtime", "6.0.99"},
		"inetutils 2:2.5-3ubuntu99":                            {"inetutils", "2:2.5-3ubuntu99"},
		"Microsoft .NET - Windows Server Hosting 9.0.99.10001": {"Microsoft .NET - Windows Server Hosting", "9.0.99.10001"},
	} {
		p, v := productName(in)
		if p != want[0] || v != want[1] {
			t.Errorf("%q: %q %q", in, p, v)
		}
	}
	if productKey("Google Chrome", "Google LLC") != productKey("Google Chrome", "Google") || productKey("kernel", "Oracle America") != productKey("kernel", "Oracle Corporation") {
		t.Error("vendor legal forms not ignored")
	}
	if productKey("7-Zip", "Igor Pavlov") != productKey("7zip", "Igor  Pavlov") {
		t.Error("key not normalised")
	}
}

func TestHealth(t *testing.T) {
	d := dashboard{}
	if h := healthOf(&d); h.Score != 100 || h.Band != "healthy" {
		t.Errorf("clean estate: %+v", h)
	}
	d.KEV, d.KEVOverdue, d.KEVServers, d.Ransomware, d.RansomServers = 100, 75, 50, 15, 5 // half of every cap
	if h := healthOf(&d); h.Score != 50 || h.Band != "at_risk" || h.Parts[0].Lost != 12.5 {
		t.Errorf("half: %+v", h)
	}
	d.KEV = 10000
	if h := healthOf(&d); h.Parts[0].Lost != 25 {
		t.Errorf("cap: %+v", h.Parts[0])
	}
}

func TestExploitFacetNarrows(t *testing.T) {
	now := time.Now()
	rows := []Row{{ID: "a", KEV: "2026-01-01", Ransomware: true}, {ID: "b", KEV: "2026-01-01"}, {ID: "c"}}
	got, _ := filterRows(rows, Filters{Exploit: []string{"kev", "ransomware"}}, now)
	if len(got) != 1 || got[0].ID != "a" {
		t.Errorf("kev+ransomware: %v", got)
	}
	got, _ = filterRows(rows, Filters{Exploit: []string{"kev"}}, now)
	if len(got) != 2 {
		t.Errorf("kev: %v", got)
	}
}

func TestProductNameInstances(t *testing.T) {
	for in, want := range map[string]string{
		"Apache Tomcat Tomcat9 9.0.999":              "Apache Tomcat",
		"Apache Tomcat Tomcat8_9001_Billing 8.5.999": "Apache Tomcat",
		"Apache Tomcat Tomcat89002ORDERS 8.5.999":    "Apache Tomcat",
		"Apache Tomcat 9.0.1":                        "Apache Tomcat",
		"Google Chrome 156.0.1000.1":                 "Google Chrome",
		"Microsoft Office Professional Plus 2016":    "Microsoft Office Professional Plus",
	} {
		if got, _ := productName(in); got != want {
			t.Errorf("productName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRecordDescription(t *testing.T) {
	r, err := parseCVERecord([]byte(`{"cveMetadata":{"state":"PUBLISHED"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"First  part.\n\n\n\nSecond\npart."}]}}}`))
	if err != nil || r.Description != "First part.\n\nSecond part." {
		t.Fatalf("description = %q, %v", r.Description, err)
	}
}

func TestReport(t *testing.T) {
	s := newTestStore(t)
	cfg := testCfg()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	addApp(s, "1", "100", "Exchange", 1, []Host{{Name: "mail", Type: "server"}}, "CVE-1")
	addApp(s, "2", "100", "Chrome", 5, []Host{{Name: "lap", Type: "laptop"}}, "CVE-2")
	s.data.KEV["CVE-1"] = KEV{DateAdded: "2026-01-01", DueDate: "2026-01-22"}
	s.data.KEV["CVE-2"] = KEV{DateAdded: "2026-12-10", DueDate: "2026-12-31"}
	s.data.History = []DaySnap{{Date: "2026-10-01"}, {Date: "2026-12-01", Tiers: [5]int{0, 3, 2}}, {Date: "2026-12-18"}}
	s.data.Events = []Event{{Time: now.AddDate(0, 0, -60), Kind: EvResolved}, {Time: now.AddDate(0, 0, -8), Kind: EvKEVAdded}, {Time: now.AddDate(0, 0, -1), Kind: EvResolved}}
	s.rebuildExposure()
	r := s.report(cfg, func(string) *SSVC { return nil }, now, 30)
	if r.Baseline == nil || r.Baseline.Date != "2026-12-01" || len(r.Trend) != 2 {
		t.Errorf("baseline/trend: %+v %d", r.Baseline, len(r.Trend))
	}
	if r.Events[EvResolved] != 1 || r.Events[EvKEVAdded] != 1 {
		t.Errorf("events in period: %v", r.Events)
	}
	if len(r.Overdue) != 1 || r.Overdue[0].ID != "CVE-1" || r.Overdue[0].Tier != 1 {
		t.Errorf("overdue KEV: %+v", r.Overdue)
	}
	if r.Dash.History != nil {
		t.Error("the report carries the period trend, not the full history")
	}
}

func TestSoftwareEOL(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	cases := map[string]string{
		"Microsoft SQL Server 2016 13.3.1000.1":                  "SQL Server 2016",
		"Microsoft SQL Server 2022 16.0.1000.4":                  "",
		"Microsoft SQL Server Management Studio - 18.99":         "",
		"Microsoft Office Professional Plus 2016 16.0.1000.1001": "Office 2016",
		"Office 2003 11.0": "Office 2003",
		"Microsoft Visual C++ 2008 Redistributable - x64 9.0.10001": "Visual C++ 2008 Redistributable",
		"Microsoft Visual C++ Redistributable - 14.38.10001":        "",
		"Microsoft Visual Studio 2010 Tools for Office Runtime":     "",
		"Microsoft .NET Framework Multi-Targeting Pack 4.5.10001":   ".NET Framework 4.5",
		"Microsoft .NET Framework 4 Multi-Targeting Pack 4.0.10001": ".NET Framework 4",
		"Microsoft .NET Framework 4.8.1 SDK 4.8.10001":              "",
		"Microsoft Windows Desktop Runtime - 8.0.99.10001":          ".NET 8",
		"Microsoft ASP.NET Core - Shared Framework 6.0.99.10001":    ".NET 6",
		".NET Core x64 3.1.99":                                      ".NET Core 3.1",
		"Desktop Runtime x64 10.0.99":                               "",
		".NET x64 5.144.10001.1002":                                 "",
		"Python 3.9.99":                                             "Python 3.9",
		"python3.12 3.12.99-1":                                      "",
		"Apache Tomcat Tomcat8_9001_Billing 8.5.998":                "Apache Tomcat 8.5",
		"Apache Tomcat Tomcat10_9003_Stock 10.1.999":                "",
		"Microsoft Teams 1.2.00.10001":                              "Microsoft Teams classic",
		"New Microsoft Teams 25.1":                                  "",
		"SAP GUI for Windows 7.50.99":                               "SAP GUI for Windows 7.50",
		"SAP GUI for Windows 64bit 8.00.99":                         "",
		"MySQL Server 5.7.99":                                       "MySQL Server 5.7",
		"PostgreSQL 14 14.99":                                       "PostgreSQL 14",
		"PostgreSQL 17 17.99":                                       "",
		"Node.js 26.99.0":                                           "",
		"Node.js 20.99.0":                                           "Node.js 20",
		"Google Chrome 158.0.1000.1":                                "",
	}
	for name, want := range cases {
		got := ""
		if e := softwareEOL(name, now); e != nil {
			got = e.Product
		}
		if got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	if e := softwareEOL("Microsoft SQL Server 2016 13.3.1000.1", now); e.Status != "ended" || e.Days < 150 {
		t.Errorf("SQL 2016: %+v", e)
	}
}

func TestOSEOL(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	cases := map[string]string{
		"Windows Server 2012 R2 Standard 9600":                       "ended Windows Server 2012 R2",
		"Windows Server 2016 Standard 14393":                         "soon Windows Server 2016",
		"Windows Server 2022 Standard 20348":                         "",
		"Windows 10 Enterprise LTSC 17763":                           "",
		"Windows 10 IoT Enterprise LTSC 19044":                       "",
		"Windows 10 Enterprise 19045":                                "ended Windows 10 Enterprise 22H2",
		"Windows 10 Pro 18363":                                       "ended Windows 10 Pro/Home 1909",
		"Windows 11 Enterprise 22631":                                "ended Windows 11 Enterprise 23H2",
		"Windows 11 Enterprise 26100":                                "",
		"Windows 11 Pro 26100":                                       "ended Windows 11 Pro/Home 24H2",
		"Windows 11 Enterprise LTSC 26100":                           "",
		"macOS 14.0 (23A1)":                                          "ended macOS 14",
		"macOS 26.0 (25A1)":                                          "",
		"Linux Ubuntu 22.04.5 LTS 6.8.0-1-generic":                   "soon Ubuntu 22.04",
		"Linux Ubuntu 20.04.6 LTS 5.4.0":                             "ended Ubuntu 20.04",
		"Linux Red Hat Enterprise Server release 7.9 (Maipo) 3.10.0": "ended Red Hat Enterprise Linux 7",
		"Linux Oracle Server release 8.10 5.15.0":                    "",
		"Linux SUSE Enterprise Server 15 SP5 5.14.21":                "ended SUSE Linux Enterprise Server 15 SP5",
		"Linux SUSE Enterprise Server 15 SP7 6.4":                    "",
		"Linux Debian GNU/13 (trixie) 7.0.1-1-generic":               "",
	}
	for os, want := range cases {
		got := ""
		if e := osEOL(os, now); e != nil {
			got = e.Status + " " + e.Product
		}
		if got != want {
			t.Errorf("%q: %q, want %q", os, got, want)
		}
	}
	if f := osFamily("Windows Server 2012 R2 Standard 9600"); f != "Windows Server 2012 R2" {
		t.Errorf("family %q", f)
	}
}

func TestHostRows(t *testing.T) {
	s := newTestStore(t)
	cfg := testCfg()
	now := time.Now()
	srv := Host{Name: "SRV01", Type: "server", OS: "Windows Server 2012 R2 Standard 9600", LastScan: "2026-12-01"}
	old := Host{Name: "srv01", Type: "server", OS: "Windows Server 2012 R2 Standard 9600", LastScan: "2026-01-01"}
	lap := Host{Name: "lap1", Type: "laptop", OS: "Windows 11 Enterprise 26100"}
	addApp(s, "1", "100", "Microsoft SQL Server 2014 12.0", 1, []Host{srv, old}, "CVE-1", "CVE-2")
	addApp(s, "2", "100", "Google Chrome 150", 2, []Host{srv, lap}, "CVE-2", "CVE-3")
	addApp(s, "3", "100", "Zip 1", 1, nil, "CVE-4")
	s.data.KEV["CVE-1"] = KEV{DateAdded: "2020-01-01"}
	s.rebuildExposure()
	facts := s.cveFacts(cfg, func(string) *SSVC { return nil }, now)
	// A KEV CVE is P1 on a server and P2 on a laptop, whatever its organisation tier.
	if f := facts["CVE-1"]; f.tier != 1 || f.on(true) != 1 || f.on(false) != 2 {
		t.Errorf("per-endpoint tier: %+v", f)
	}
	rows, read, all := s.hostRows(cfg, facts, now)
	if read != 2 || all != 3 || len(rows) != 2 {
		t.Fatalf("read %d of %d, %d rows", read, all, len(rows))
	}
	for _, h := range rows {
		if h.Name == "SRV01" || h.Name == "srv01" {
			if h.Apps != 2 || h.CVEs != 3 || h.Top != 1 || h.KEV != 1 || h.EOLApps != 1 || h.OSEOL == nil || h.Agents != 2 || !h.Critical {
				t.Errorf("server row: %+v", h)
			}
		} else if h.Apps != 1 || h.CVEs != 2 || h.OSEOL != nil || h.EOLApps != 0 || h.Top != 4 {
			t.Errorf("laptop row: %+v", h)
		}
	}
	eol := s.eolRows(cfg, facts, now)
	kinds := map[string]int{}
	for _, e := range eol {
		kinds[e.Kind]++
		if e.Kind == "software" && (e.Product != "SQL Server 2014" || len(e.Hosts) != 1 || e.Servers != 1 || e.CVEs != 2) {
			t.Errorf("software: %+v", e)
		}
		if e.Kind == "os" && (len(e.Hosts) != 1 || e.Servers != 1) {
			t.Errorf("os: %+v", e)
		}
	}
	if kinds["software"] != 1 || kinds["os"] != 1 {
		t.Errorf("eol rows %v", kinds)
	}
}

// TestSiteScope: ?scope= reads every screen for one site alone. A CVE that is P1 because of a
// North server is only P2 for Çınar, whose copy is on a laptop.
func TestSiteScope(t *testing.T) {
	s := newTestStore(t)
	cfg := testCfg()
	s.data.S1Sites["100"] = "North"
	s.data.S1Sites["200"] = "Çınar"
	s.data.S1Sites["300"] = "South"
	addApp(s, "1", "100", "Exchange 15.1", 1, []Host{{Name: "mail", Type: "server", OS: "Windows Server 2012 R2"}}, "CVE-2026-1")
	addApp(s, "2", "200", "Exchange 15.2", 1, []Host{{Name: "lap1", Type: "laptop"}}, "CVE-2026-1", "CVE-2026-2")
	addApp(s, "3", "300", "Python 3.8.10", 1, []Host{{Name: "dev1", Type: "laptop"}}, "CVE-2026-3")
	s.data.KEV["CVE-2026-1"] = KEV{DateAdded: "2026-01-01"}
	s.rebuildExposure()
	s.data.Events = []Event{
		{Time: time.Now(), Kind: EvKEVAdded, ID: "CVE-2026-1", Sites: []string{"100", "200"}},
		{Time: time.Now(), Kind: EvExposed, ID: "CVE-2026-1", Sites: []string{"100"}},
		{Time: time.Now(), Kind: EvResolved, ID: "CVE-2026-9", Sites: []string{"300"}},
		{Time: time.Now(), Kind: EvEPSSCrossed, ID: "CVE-2026-3"}, // before events carried sites: matched by CVE
	}
	sv := &Server{s: s, y: NewSyncer(NewClient(), s, cfg), rec: NewRecordCache(NewClient()), cfg: cfg, n: NewNotifier(s, cfg, nil)}
	h := sv.Handler()
	get := func(path string, v any) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, localRequest(path))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if v != nil {
			json.Unmarshal(w.Body.Bytes(), v)
		}
		return w.Body.String()
	}
	var d dashboard
	get("/api/v1/dashboard", &d)
	if d.Tiers[1] != 1 || d.CVEs != 3 {
		t.Errorf("all sites: %v %d", d.Tiers, d.CVEs)
	}
	get("/api/v1/dashboard?scope="+url.QueryEscape("Çınar"), &d)
	if d.Tiers[1] != 0 || d.Tiers[2] != 1 || d.CVEs != 2 {
		t.Errorf("Çınar: %v %d", d.Tiers, d.CVEs)
	}
	get("/api/v1/dashboard?scope=200", &d) // a site ID works too
	if d.CVEs != 2 {
		t.Errorf("by ID: %d", d.CVEs)
	}
	var lr struct {
		Items  []Row                   `json:"items"`
		Total  int                     `json:"total"`
		Facets map[string][]FacetValue `json:"facets"`
	}
	get("/api/v1/vulns?scope=North", &lr)
	if lr.Total != 1 || lr.Items[0].Tier != 1 || len(lr.Facets["site"]) != 1 {
		t.Errorf("vulns North: %+v", lr)
	}
	get("/api/v1/vulns?scope=Nowhere", &lr)
	if lr.Total != 0 {
		t.Errorf("unknown site must show nothing, got %d", lr.Total)
	}
	var pr struct {
		Items  []Product               `json:"items"`
		Facets map[string][]FacetValue `json:"facets"`
	}
	get("/api/v1/remediation", &pr)
	if len(pr.Facets["site"]) != 3 {
		t.Errorf("remediation site facet: %v", pr.Facets["site"])
	}
	get("/api/v1/remediation?site=South", &pr)
	if len(pr.Items) != 1 || pr.Items[0].Name != "Python" {
		t.Errorf("remediation site filter: %+v", pr.Items)
	}
	get("/api/v1/remediation?scope=North", &pr)
	if len(pr.Items) != 1 || pr.Items[0].Endpoints != 1 || pr.Items[0].Top != 1 {
		t.Errorf("remediation North: %+v", pr.Items)
	}
	var er struct {
		Items  []*EOLRow               `json:"items"`
		Facets map[string][]FacetValue `json:"facets"`
	}
	get("/api/v1/eol", &er)
	if len(er.Items) != 2 || len(er.Facets["site"]) != 2 {
		t.Errorf("eol: %d items, site facet %v", len(er.Items), er.Facets["site"])
	}
	get("/api/v1/eol?scope=South", &er)
	if len(er.Items) != 1 || er.Items[0].Product != "Python 3.8" {
		t.Errorf("eol South: %+v", er.Items)
	}
	var hr struct {
		Total int `json:"total"`
	}
	get("/api/v1/hosts?scope=North", &hr)
	if hr.Total != 1 {
		t.Errorf("hosts North: %d", hr.Total)
	}
	var ev struct {
		Items []Event `json:"items"`
	}
	get("/api/v1/events?scope=North", &ev)
	if len(ev.Items) != 2 {
		t.Errorf("events North: %+v", ev.Items)
	}
	get("/api/v1/events?scope=South", &ev)
	if len(ev.Items) != 2 {
		t.Errorf("events South: %+v", ev.Items)
	}
	if body := get("/feed.json?scope=Çınar", nil); strings.Count(body, `"id":"kev_added`) != 1 || strings.Contains(body, "exposed") {
		t.Errorf("feed Çınar: %s", body)
	}
	var st struct {
		CVEs int `json:"cves"`
	}
	get("/api/v1/status?scope=South", &st)
	if st.CVEs != 1 {
		t.Errorf("status South: %d", st.CVEs)
	}
	var rep report
	get("/api/v1/report?scope=North", &rep)
	if len(rep.Sites) != 1 || rep.Sites[0] != "North" || rep.Dash.Tiers[1] != 1 {
		t.Errorf("report North: %v %v", rep.Sites, rep.Dash.Tiers)
	}
	if c := httptest.NewRecorder(); true {
		h.ServeHTTP(c, localRequest("/api/v1/vulns/CVE-2026-3?scope=North"))
		if c.Code != 404 {
			t.Errorf("a South CVE seen from North: %d", c.Code)
		}
	}
	// The trend is kept for each site too.
	s.data.S1Baseline = true
	s.recordDay(cfg, func(string) *SSVC { return nil })
	if len(s.data.History) != 1 || len(s.data.SiteHistory["100"]) != 1 || s.data.SiteHistory["100"][0].Tiers[1] != 1 || s.data.SiteHistory["200"][0].Tiers[1] != 0 {
		t.Errorf("site history: %+v", s.data.SiteHistory)
	}
	s.mu.RLock()
	if v := s.scoped([]string{"North"}); len(v.data.History) != 1 {
		t.Errorf("scoped history: %+v", v.data.History)
	}
	s.mu.RUnlock()
}
