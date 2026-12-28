package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"
)

// Demo mode shows invented endpoints and applications, with no token, no network and nothing
// written to disk. The CVEs with an exploitation signal are real public records (CISA KEV, FIRST
// EPSS, CVE Program); the rest are invented and numbered CVE-<year>-9000001 and up.

//go:embed demo/public-cves.json
var demoCVEs []byte

type demoCVE struct {
	ID          string   `json:"id"`
	Score       float64  `json:"score"`
	Version     string   `json:"version"`
	Severity    string   `json:"severity"`
	Published   string   `json:"published"`
	Description string   `json:"description"`
	SSVC        []string `json:"ssvc"` // exploitation, automatable, technical impact
	EPSS        float64  `json:"epss"`
	Pct         float64  `json:"pct"`
	KEV         KEV      `json:"kev"`
}

// demoApps: servers and clients are how many endpoints of each kind have the application, other
// is how many invented CVEs it carries besides the public ones.
var demoApps = []struct {
	name, vendor            string
	servers, clients, other int
	days                    int // since first detected
	cves                    []string
}{
	{"Google Chrome 156.0.8078.11", "Google LLC", 2, 34, 6, 21, []string{"CVE-2026-125350"}},
	{"Google Chrome 151.0.7922.40", "Google LLC", 1, 9, 14, 96, []string{"CVE-2026-125350", "CVE-2026-87491", "CVE-2026-85046"}},
	{"Google Chrome 122.0.6261.95", "Google LLC", 0, 2, 40, 410, []string{"CVE-2026-125350", "CVE-2026-87491", "CVE-2026-85046", "CVE-2024-3157"}},
	{"WinRAR 6.11 (64-bit)", "win.rar GmbH", 0, 11, 2, 380, []string{"CVE-2023-38831", "CVE-2025-8088"}},
	{"WinRAR 7.01 (64-bit)", "win.rar GmbH", 1, 6, 1, 140, []string{"CVE-2025-8088"}},
	{"Atlassian Confluence 8.5.1", "Atlassian", 1, 0, 9, 45, []string{"CVE-2023-22515", "CVE-2023-22518", "CVE-2023-22527"}},
	{"Microsoft Exchange Server 2019 15.2.1118.7", "Microsoft Corporation", 2, 0, 8, 200, []string{"CVE-2022-41082", "CVE-2022-41040", "CVE-2023-21529"}},
	{"Veeam Backup & Replication 11.0.1.1261", "Veeam Software Group GmbH", 1, 0, 4, 73, []string{"CVE-2023-27532", "CVE-2024-40711"}},
	{"Mozilla Firefox 128.0", "Mozilla", 0, 13, 18, 160, []string{"CVE-2024-9680"}},
	{"PHP 8.1.12", "The PHP Group", 2, 1, 11, 12, []string{"CVE-2024-4577"}},
	{"Apache Tomcat 9.0.75", "Apache Software Foundation", 4, 0, 10, 58, []string{"CVE-2023-45648"}},
	{"Apache Tomcat 8.5.81", "Apache Software Foundation", 2, 0, 16, 300, []string{"CVE-2023-45648"}},
	{"linux-image-generic 5.15.0-91.101", "Ubuntu", 9, 0, 60, 33, []string{"CVE-2024-1086"}},
	{"Microsoft Office Professional Plus 2019 16.0.10396", "Microsoft Corporation", 0, 28, 7, 65, []string{"CVE-2026-124194"}},
	{"Microsoft SQL Server 2016 13.0.5026.0", "Microsoft Corporation", 3, 0, 5, 500, []string{"CVE-2020-0618", "CVE-2019-1068"}},
	{"7-Zip 19.02 (x64)", "Igor Pavlov", 6, 41, 5, 250, nil},
	{"Python 3.8.10", "Python Software Foundation", 3, 8, 9, 220, nil},
	{"Node.js 18.16.0", "OpenJS Foundation", 2, 7, 12, 90, nil},
	{"Notepad++ 8.4.1", "Notepad++ Team", 4, 17, 4, 130, nil},
	{"PuTTY 0.76", "Simon Tatham", 5, 9, 2, 190, nil},
	{"openssl 3.0.2-0ubuntu1.10", "Ubuntu", 9, 0, 13, 40, nil},
	{"Microsoft Windows Desktop Runtime - 6.0.21.32717", "Microsoft Corporation", 4, 22, 6, 110, nil},
	{"VLC media player 3.0.13", "VideoLAN", 0, 12, 3, 75, nil},
	{"Wireshark 4.0.6", "The Wireshark developer community", 1, 3, 15, 26, nil},
	{"Git 2.39.1", "The Git Development Community", 2, 10, 5, 84, nil},
	{"Zoom Workplace 6.0.11", "Zoom", 0, 31, 3, 5, nil},
}

var demoSites = []struct{ id, name string }{{"1", "London"}, {"2", "Berlin"}, {"3", "Lisbon"}}

type demoHost struct {
	Host
	site string
}

func demoHosts(rng *rand.Rand, now time.Time) (servers, clients []demoHost) {
	serverOS := []string{"Windows Server 2022 Standard 20348", "Windows Server 2019 Standard 17763", "Windows Server 2016 Standard 14393",
		"Windows Server 2012 R2 Standard 9600", "Linux Ubuntu 22.04.5 LTS 5.15.0-91-generic", "Linux Ubuntu 24.04.2 LTS 6.8.0-60-generic"}
	clientOS := []string{"Windows 11 Enterprise 26100", "Windows 11 Enterprise 26100", "Windows 11 Enterprise 22631", "Windows 10 Enterprise 19045", "macOS 26.0 (25A1)"}
	scan := func(i int) string {
		d := 1 // the weekly scan; a few endpoints lag behind
		if i%11 == 0 {
			d = 20 + rng.IntN(30)
		}
		return now.AddDate(0, 0, -d).Add(-time.Duration(rng.IntN(120)) * time.Minute).Format(time.RFC3339)
	}
	for i := range 24 {
		s := demoSites[i%3]
		servers = append(servers, demoHost{Host{Name: fmt.Sprintf("srv-%02d.example", i+1), Type: "server", OS: serverOS[i%len(serverOS)], Group: "Servers", LastScan: scan(i)}, s.id})
	}
	for i := range 72 {
		s := demoSites[i%3]
		typ := "laptop"
		if i%4 == 0 {
			typ = "desktop"
		}
		clients = append(clients, demoHost{Host{Name: fmt.Sprintf("pc-%03d.example", i+1), Type: typ, OS: clientOS[i%len(clientOS)], Group: "Workstations", LastScan: scan(i)}, s.id})
	}
	return servers, clients
}

// demoStore builds the data set in memory. It has no path, so Save writes nothing.
func demoStore(cfg Config, now time.Time) (*Store, *RecordCache, error) {
	var public []demoCVE
	if err := json.Unmarshal(demoCVEs, &public); err != nil {
		return nil, nil, fmt.Errorf("demo data: %w", err)
	}
	rng := rand.New(rand.NewPCG(1, 2)) // the same data on every start
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")
	s := &Store{data: storeData{Version: storeVersion, KEV: map[string]KEV{}, EPSS: map[string]EPSSScore{}, S1Apps: map[string]*S1App{},
		S1Sites: map[string]string{}, S1CVE: map[string]S1CVE{}, SiteHistory: map[string][]DaySnap{},
		S1Baseline: true, S1Synced: now, KEVVersion: "demo", EPSSDate: yesterday}}
	rec := &RecordCache{m: map[string]*CVERecord{}, offline: true}
	for _, x := range demoSites {
		s.data.S1Sites[x.id] = x.name
	}
	for _, c := range public {
		pub, _ := time.Parse("2006-01-02", c.Published)
		s.data.S1CVE[c.ID] = S1CVE{Score: c.Score, Version: c.Version, Severity: c.Severity, Published: pub, Description: c.Description}
		s.data.KEV[c.ID] = c.KEV
		s.data.EPSS[c.ID] = EPSSScore{Score: c.EPSS, Pct: c.Pct, Date: yesterday}
		r := &CVERecord{Fetched: now, State: "PUBLISHED", Title: c.KEV.Name, Description: c.Description}
		if len(c.SSVC) == 3 {
			r.SSVC = &SSVC{Exploitation: c.SSVC[0], Automatable: c.SSVC[1], TechnicalImpact: c.SSVC[2]}
		}
		rec.m[c.ID] = r
	}

	servers, clients := demoHosts(rng, now)
	pick := func(from []demoHost, n int) []demoHost {
		var out []demoHost
		for _, i := range rng.Perm(len(from))[:n] {
			out = append(out, from[i])
		}
		return out
	}
	next := 9000001
	for i, a := range demoApps {
		cves := slices.Clone(a.cves)
		for range a.other {
			pub := now.AddDate(0, 0, -rng.IntN(700))
			id := fmt.Sprintf("CVE-%d-%d", pub.Year(), next)
			next++
			score := float64(31+rng.IntN(65)) / 10
			epss := rng.Float64() * 0.03
			if rng.IntN(14) == 0 {
				epss = 0.1 + rng.Float64()*0.4
			}
			s.data.S1CVE[id] = S1CVE{Score: score, Version: "3.1", Severity: severityOf(score), Published: pub, Description: "Invented entry of the demo data. It is not a real vulnerability."}
			s.data.EPSS[id] = EPSSScore{Score: epss, Pct: min(0.99, 0.3+epss*4), Date: yesterday}
			cves = append(cves, id)
		}
		bySite := map[string][]Host{}
		for _, h := range append(pick(servers, a.servers), pick(clients, a.clients)...) {
			bySite[h.site] = append(bySite[h.site], h.Host)
		}
		for _, x := range demoSites {
			hs := bySite[x.id]
			if len(hs) == 0 {
				continue
			}
			id := fmt.Sprintf("%s%03d", x.id, i+1)
			s.data.S1Apps[id] = &S1App{ID: id, Site: x.id, Name: a.name, Vendor: a.vendor, Endpoints: len(hs), CVECount: len(cves),
				Detected: now.AddDate(0, 0, -a.days), CVEs: cves, CVEsFetched: now, Hosts: hs, HostsFetched: now, LastSeen: now}
		}
	}
	s.rebuildExposure()

	ssvc := func(id string) *SSVC {
		if r := rec.m[id]; r != nil {
			return r.SSVC
		}
		return nil
	}
	s.data.History = demoTrend(s.dash(cfg, ssvc, now), now)
	for _, x := range demoSites {
		s.data.SiteHistory[x.id] = demoTrend(s.scoped([]string{x.id}).dash(cfg, ssvc, now), now)
	}
	event := func(days int, kind, id, detail string) {
		s.addEvent(Event{Time: now.AddDate(0, 0, -days), Kind: kind, ID: id, Detail: detail, Sites: s.sitesOf(id)})
	}
	event(44, EvKEVAdded, "CVE-2026-124194", "Microsoft Office: added to CISA KEV")
	event(26, EvEPSSCrossed, "CVE-2026-85046", "EPSS 7.9% → 65.4% (percentile 99), first Google Chrome 151.0.7922.40")
	event(12, EvExposed, "CVE-2024-4577", "P1: PHP 8.1.12 on a new endpoint")
	event(6, EvResolved, "CVE-2021-44228", "Was P1; no longer reported by SentinelOne")
	event(2, EvKEVAdded, "CVE-2023-45648", "Apache Tomcat: added to CISA KEV")
	return s, rec, nil
}

// demoTrend ends at today's numbers and starts about a third higher, 90 days ago.
func demoTrend(d dashboard, now time.Time) []DaySnap {
	var h []DaySnap
	for back := 90; back >= 0; back-- {
		f := 1 + 0.35*float64(back/6)/15
		x := DaySnap{Date: now.AddDate(0, 0, -back).Format("2006-01-02"), Health: max(1, d.Health.Score-back/6),
			KEV: int(float64(d.KEV) * f), Hosts: min(96, int(float64(d.Hosts)*f))}
		for t, n := range d.Tiers {
			x.Tiers[t] = int(float64(n) * f)
		}
		h = append(h, x)
	}
	return h
}

// demoSyncer lists the usual sources as read, and never runs them.
func demoSyncer(s *Store, cfg Config, now time.Time) *Syncer {
	y := &Syncer{s: s, cfg: cfg}
	for _, j := range []*Job{{Name: "s1", Label: "SentinelOne Application Risk", Every: 12 * time.Hour},
		{Name: "kev", Label: "CISA KEV", Every: time.Hour}, {Name: "epss", Label: "FIRST EPSS", Every: 6 * time.Hour}} {
		j.LastRun, j.LastOK, j.Result = now, now, "demo data"
		y.Jobs = append(y.Jobs, j)
	}
	return y
}
