package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Org is the organisation view of one CVE: a priority tier with the reasons for it, and where it
// is installed. Tiers, not scores:
//
//	P1 exploited in the wild (CISA KEV or CISA SSVC "active") and on a server or critical asset
//	P2 exploited in the wild on any endpoint, or EPSS over the threshold on a server/critical asset
//	P3 EPSS over the threshold anywhere, or critical CVSS (9.0+) on a server/critical asset
//	P4 everything else SentinelOne reports
type Org struct {
	Tier      int      `json:"tier"`
	Endpoints int      `json:"endpoints"`
	Servers   int      `json:"servers"`
	Critical  []string `json:"critical,omitempty"` // server or critical host names (first 20)
	Sites     []string `json:"sites,omitempty"`
	Apps      []OrgApp `json:"apps,omitempty"`
	Reasons   []Reason `json:"reasons"`
}

type Reason struct {
	Level  string `json:"level"` // act, watch, info
	Code   string `json:"code"`
	Text   string `json:"text"`
	Source string `json:"source"`
}

type OrgApp struct {
	ID        string `json:"id"`
	Site      string `json:"site"`
	Name      string `json:"name"`
	Vendor    string `json:"vendor"`
	Endpoints int    `json:"endpoints"`
	Hosts     []Host `json:"hosts,omitempty"`
	HostsRead bool   `json:"hosts_read"`
	Detected  string `json:"detected"`
}

func isCriticalHost(h Host, cfg S1Config) bool {
	return strings.EqualFold(h.Type, "server") || globMatch(cfg.CriticalGroups, h.Group) || globMatch(cfg.CriticalHosts, h.Name)
}

func daysSince(now time.Time, date string) (int, bool) {
	t, err := time.Parse("2006-01-02", date)
	if err != nil {
		return 0, false
	}
	return int(now.Sub(t).Hours() / 24), true
}

func ago(days int) string {
	switch {
	case days <= 0:
		return "today"
	case days == 1:
		return "yesterday"
	}
	return fmt.Sprintf("%d days ago", days)
}

// orgView builds the organisation view. ssvc may be nil when the CVE record was not read.
func orgView(v *Vuln, e *EPSSScore, ssvc *SSVC, apps []*S1App, cfg Config, sites map[string]string, now time.Time) Org {
	o := Org{Tier: 4, Reasons: []Reason{}}
	hostSeen := map[string]bool{}
	siteSeen := map[string]bool{}
	unknownHosts := 0
	for _, app := range apps {
		oa := OrgApp{ID: app.ID, Site: siteLabel(sites, app.Site), Name: app.Name, Vendor: cleanVendor(app.Vendor),
			Endpoints: app.Endpoints, Hosts: app.Hosts, HostsRead: !app.HostsFetched.IsZero(), Detected: app.Detected.Format("2006-01-02")}
		o.Apps = append(o.Apps, oa)
		if !siteSeen[oa.Site] {
			siteSeen[oa.Site] = true
			o.Sites = append(o.Sites, oa.Site)
		}
		if !oa.HostsRead {
			unknownHosts += app.Endpoints
		}
		for _, h := range app.Hosts {
			if hostSeen[h.Name] {
				continue
			}
			hostSeen[h.Name] = true
			if isCriticalHost(h, cfg.SentinelOne) {
				o.Servers++
				if len(o.Critical) < 20 {
					o.Critical = append(o.Critical, h.Name)
				}
			}
		}
	}
	o.Endpoints = len(hostSeen) + unknownHosts
	slices.SortFunc(o.Apps, func(a, b OrgApp) int { return b.Endpoints - a.Endpoints })

	kev := v.KEV != nil
	active := ssvc != nil && ssvc.Exploitation == "active"
	exploited := kev || active
	likely := e != nil && e.Score >= cfg.EPSSAlert
	critical := v.CVSS != nil && v.CVSS.Score >= 9
	important := o.Servers > 0
	switch {
	case exploited && important:
		o.Tier = 1
	case exploited || likely && important:
		o.Tier = 2
	case likely || critical && important:
		o.Tier = 3
	}
	add := func(level, code, src, f string, a ...any) {
		o.Reasons = append(o.Reasons, Reason{Level: level, Code: code, Text: fmt.Sprintf(f, a...), Source: src})
	}
	if len(apps) > 0 {
		where := fmt.Sprintf("On %s in %s", plural(o.Endpoints, "endpoint"), strings.Join(o.Sites, ", "))
		if o.Servers > 0 {
			where += fmt.Sprintf(", %s or critical", plural(o.Servers, "server"))
		}
		lvl := map[int]string{1: "act", 2: "act", 3: "watch", 4: "info"}[o.Tier]
		add(lvl, "installed", "SentinelOne", "%s, through %s", where, plural(len(o.Apps), "application"))
	}
	if kev {
		k := v.KEV
		d, ok := daysSince(now, k.DateAdded)
		if ok && d <= 30 {
			add("act", "kev_recent", "CISA KEV", "Added to CISA KEV %s: exploited in the wild", ago(d))
		} else {
			add("act", "kev", "CISA KEV", "Exploited in the wild (CISA KEV since %s)", k.DateAdded)
		}
		if k.Ransomware {
			add("act", "ransomware", "CISA KEV", "Known use in ransomware campaigns")
		}
	}
	if ssvc != nil && ssvc.Exploitation != "" && ssvc.Exploitation != "none" {
		lvl := "watch"
		if active {
			lvl = "act"
		}
		add(lvl, "ssvc", "CISA SSVC", "CISA SSVC: exploitation %s, automatable %s, technical impact %s", ssvc.Exploitation, ssvc.Automatable, ssvc.TechnicalImpact)
	}
	if e != nil {
		if d, ok := daysSince(now, e.Crossed); ok && d <= 14 {
			add("act", "epss_crossed", "FIRST EPSS", "EPSS rose over %.0f%% %s (now %.1f%%)", cfg.EPSSAlert*100, ago(d), e.Score*100)
		} else if likely {
			add("watch", "epss", "FIRST EPSS", "EPSS %s: among the top %s of CVEs most likely to be exploited", epssText(e.Score), topText(e.Pct))
		}
		if e.PrevDate != "" && e.Score-e.Prev >= 0.2 {
			add("watch", "epss_jump", "FIRST EPSS", "EPSS jumped %.1f → %.1f%% since %s", e.Prev*100, e.Score*100, e.PrevDate)
		}
	}
	if critical && !exploited && !likely {
		add("info", "cvss", v.CVSS.Source, "Critical CVSS %.1f, no exploitation signal", v.CVSS.Score)
	}
	return o
}

func first(s []string, n int) []string {
	if len(s) > n {
		return append(slices.Clone(s[:n]), fmt.Sprintf("+%d", len(s)-n))
	}
	return s
}

func appNames(apps []OrgApp, n int) []string {
	var out []string
	for i, a := range apps {
		if i == n {
			out = append(out, fmt.Sprintf("+%d more", len(apps)-n))
			break
		}
		out = append(out, a.Name)
	}
	return out
}

// view returns the Vuln, EPSS and Org of one CVE. Caller holds a lock.
func (s *Store) view(id string, ssvc *SSVC, cfg Config, now time.Time) (*Vuln, *EPSSScore, Org) {
	v, e := s.vuln(id), s.epss(id)
	return v, e, orgView(v, e, ssvc, s.exposure[id], cfg, s.data.S1Sites, now)
}

type priorSnap struct {
	tier  int
	apps  map[string]string // app ID -> name
	sites []string          // site IDs
}

// snapshotPriority remembers the P1/P2 CVEs and their applications. Caller holds a lock.
func (s *Store) snapshotPriority(cfg Config, now time.Time) map[string]priorSnap {
	out := map[string]priorSnap{}
	for id, apps := range s.exposure {
		_, _, o := s.view(id, nil, cfg, now)
		if o.Tier > 2 {
			continue
		}
		ps := priorSnap{tier: o.Tier, apps: map[string]string{}}
		for _, a := range apps {
			ps.apps[a.ID] = a.Name + " (" + siteLabel(s.data.S1Sites, a.Site) + ")"
		}
		ps.sites = s.sitesOf(id)
		out[id] = ps
	}
	return out
}

// exposureChanges compares P1/P2 exposure with a snapshot: an application newly carrying a P1/P2
// CVE, or a P1/P2 CVE no longer reported anywhere. Caller holds the write lock.
func (s *Store) exposureChanges(before map[string]priorSnap, cfg Config, now time.Time) []Event {
	var evs []Event
	for id, apps := range s.exposure {
		_, _, o := s.view(id, nil, cfg, now)
		if o.Tier > 2 {
			continue
		}
		prev := before[id]
		for _, a := range apps {
			if _, ok := prev.apps[a.ID]; !ok {
				evs = append(evs, Event{Time: now, Kind: EvExposed, ID: id,
					Detail: fmt.Sprintf("P%d: %s on %s in %s", o.Tier, a.Name, plural(a.Endpoints, "endpoint"), siteLabel(s.data.S1Sites, a.Site)), Sites: []string{a.Site}})
			}
		}
	}
	for id, ps := range before {
		if len(s.exposure[id]) == 0 {
			var was []string
			for _, n := range ps.apps {
				was = append(was, n)
			}
			slices.Sort(was)
			evs = append(evs, Event{Time: now, Kind: EvResolved, ID: id,
				Detail: fmt.Sprintf("Was P%d; no longer reported by SentinelOne (was on %s)", ps.tier, strings.Join(first(was, 3), "; ")), Sites: ps.sites})
		}
	}
	slices.SortFunc(evs, func(a, b Event) int { return strings.Compare(a.ID, b.ID) })
	return evs
}

// epssText and topText keep very high scores readable ("99.9%" rather than "100.0%").
func epssText(s float64) string {
	if s >= 0.999 {
		return ">99.9%"
	}
	return strconv.FormatFloat(s*100, 'f', 1, 64) + "%"
}

func topText(pct float64) string {
	top := (1 - pct) * 100
	if top < 0.1 {
		return "0.1%"
	}
	return strconv.FormatFloat(top, 'f', 1, 64) + "%"
}

// plural writes "1 endpoint" or "3 endpoints" (with thousands separators).
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return commas(n) + " " + noun + "s"
}

func commas(n int) string {
	s := strconv.Itoa(n)
	if n < 0 {
		return "-" + commas(-n)
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
