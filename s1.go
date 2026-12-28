package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// S1Config connects Staff to SentinelOne Application Risk (read only). The token comes from the
// OS credential store ("staff -set-token sentinelone") or STAFF_S1_TOKEN; a Viewer role is enough.
type S1Config struct {
	URL            string   `json:"url"`
	SiteIDs        []string `json:"site_ids"`
	EveryMinutes   int      `json:"every_minutes"`
	Parallel       int      `json:"parallel"`        // concurrent requests to SentinelOne (default 8)
	CriticalGroups []string `json:"critical_groups"` // glob, case-insensitive, e.g. "Server*"
	CriticalHosts  []string `json:"critical_hosts"`  // glob on endpoint name, e.g. "*DC*"
	host           string
}

func (c *S1Config) check() error {
	if c.URL == "" {
		return nil
	}
	u, err := url.Parse(strings.TrimRight(c.URL, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("sentinelone.url must be https://TENANT.sentinelone.net")
	}
	c.URL, c.host = u.Scheme+"://"+u.Host, u.Hostname()
	for _, id := range c.SiteIDs {
		if _, err := strconv.ParseUint(id, 10, 64); err != nil {
			return fmt.Errorf("sentinelone.site_ids: %q is not a site ID", id)
		}
	}
	if len(c.SiteIDs) == 0 {
		return fmt.Errorf("sentinelone.site_ids is required (Application Risk reads one site at a time)")
	}
	if c.EveryMinutes < 60 {
		c.EveryMinutes = 720
	}
	if c.Parallel < 1 || c.Parallel > 16 {
		c.Parallel = 8
	}
	return nil
}

func (c *S1Config) Enabled() bool { return c.URL != "" }

// S1App is one vulnerable application version in one site, with the CVEs SentinelOne matched.
type S1App struct {
	ID           string    `json:"id"`
	Site         string    `json:"site"`
	Name         string    `json:"name"`
	Vendor       string    `json:"vendor"`
	Endpoints    int       `json:"endpoints"`
	CVECount     int       `json:"cve_count"`
	Detected     time.Time `json:"detected"`
	CVEs         []string  `json:"cves,omitempty"`
	CVEsFetched  time.Time `json:"cves_fetched"`
	Hosts        []Host    `json:"hosts,omitempty"`
	HostsFetched time.Time `json:"hosts_fetched"`
	LastSeen     time.Time `json:"last_seen"`
}

// S1CVE is what SentinelOne says about a CVE; used for CVEs older than the NVD backfill.
type S1CVE struct {
	Score       float64   `json:"s"`
	Version     string    `json:"v"`
	Severity    string    `json:"sev"`
	Published   time.Time `json:"p"`
	Description string    `json:"d"`
}

type Host struct {
	Name     string `json:"name"`
	Type     string `json:"type"` // server, laptop, desktop, kubernetes node...
	OS       string `json:"os"`
	Group    string `json:"group"`
	LastScan string `json:"last_scan,omitempty"`
}

type s1API struct {
	c     *Client
	base  string
	token string
}

func newS1API(cfg S1Config) (*s1API, error) {
	t := secret("sentinelone")
	if t == "" {
		return nil, errors.New("no SentinelOne token: run 'staff -set-token sentinelone' or set STAFF_S1_TOKEN")
	}
	c := NewClient(cfg.host)
	if testS1Transport != nil {
		c.hc.Transport = testS1Transport
	}
	return &s1API{c: c, base: cfg.URL + "/web/api/v2.1", token: t}, nil
}

// testS1Transport lets tests point the SentinelOne client at a local TLS server.
var testS1Transport http.RoundTripper

// get reads one S1 path, backing off on 429 and retrying a 5xx twice.
func (a *s1API) get(ctx context.Context, p string, q url.Values, out any) error {
	wait := time.Second
	for attempt := 0; ; attempt++ {
		resp, err := a.c.Get(ctx, a.base+p+"?"+q.Encode(), map[string]string{"Authorization": "ApiToken " + a.token})
		if err != nil {
			return err
		}
		if resp.StatusCode == 200 {
			defer resp.Body.Close()
			return json.NewDecoder(resp.Body).Decode(out)
		}
		herr := asHTTPError(resp)
		retry := resp.StatusCode == 429 && attempt < 6 || resp.StatusCode >= 500 && attempt < 2
		if !retry {
			if resp.StatusCode == 401 || resp.StatusCode == 403 {
				return fmt.Errorf("SentinelOne refused the token (%d): it needs read access to Application Risk in these sites", resp.StatusCode)
			}
			return herr
		}
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
		wait = min(wait*2, 30*time.Second)
	}
}

type s1Page[T any] struct {
	Data       []T `json:"data"`
	Pagination struct {
		NextCursor *string `json:"nextCursor"`
		TotalItems int     `json:"totalItems"`
	} `json:"pagination"`
}

// all walks every page of a cursor-paged list.
func s1All[T any](ctx context.Context, a *s1API, p string, q url.Values) ([]T, error) {
	var out []T
	q.Set("limit", "1000")
	for {
		var page s1Page[T]
		if err := a.get(ctx, p, q, &page); err != nil {
			return out, err
		}
		out = append(out, page.Data...)
		if page.Pagination.NextCursor == nil || *page.Pagination.NextCursor == "" || len(page.Data) == 0 {
			return out, nil
		}
		q.Set("cursor", *page.Pagination.NextCursor)
	}
}

type s1AppRow struct {
	ApplicationID string    `json:"applicationId"`
	CVECount      int       `json:"cveCount"`
	DetectionDate time.Time `json:"detectionDate"`
	EndpointCount int       `json:"endpointCount"`
	Name          string    `json:"name"`
	Vendor        string    `json:"vendor"`
	HighestScore  string    `json:"highestNvdBaseScore"`
}

type s1EndpointRow struct {
	EndpointName string `json:"endpointName"`
	EndpointType string `json:"endpointType"`
	OSVersion    string `json:"osVersion"`
	OSType       string `json:"osType"`
	GroupName    string `json:"groupName"`
	LastScanDate string `json:"lastScanDate"`
}

func (a *s1API) hosts(ctx context.Context, site, appID string) ([]Host, error) {
	rows, err := s1All[s1EndpointRow](ctx, a, "/application-management/risks/endpoints",
		url.Values{"siteIds": {site}, "applicationIds": {appID}})
	if err != nil {
		return nil, err
	}
	hs := make([]Host, 0, len(rows))
	for _, r := range rows {
		os := r.OSVersion
		if os == "" {
			os = r.OSType
		}
		hs = append(hs, Host{Name: r.EndpointName, Type: r.EndpointType, OS: os, Group: r.GroupName, LastScan: r.LastScanDate})
	}
	return hs, nil
}

// syncS1 mirrors Application Risk: every vulnerable application per site and, for applications
// that are new or whose CVE count changed, the CVE list. Endpoints are read for applications that
// carry a CVE with an exploitation signal. Progress is saved as it goes, so the first (long) run
// resumes after an interruption.
func syncS1(ctx context.Context, _ *Client, s *Store, cfg Config, progress func(string)) (string, error) {
	a, err := newS1API(cfg.SentinelOne)
	if err != nil {
		return "", err
	}
	var sites struct {
		Data struct {
			Sites []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"sites"`
		} `json:"data"`
	}
	s.keepSites(cfg.SentinelOne.SiteIDs)
	if err := a.get(ctx, "/sites", url.Values{"siteIds": {strings.Join(cfg.SentinelOne.SiteIDs, ",")}, "limit": {"100"}}, &sites); err != nil {
		return "", err
	}
	s.mu.Lock()
	for _, x := range sites.Data.Sites {
		s.data.S1Sites[x.ID] = x.Name
	}
	baseline := !s.data.S1Baseline
	before := s.snapshotPriority(cfg, time.Now().UTC())
	s.mu.Unlock()

	now := time.Now().UTC()
	newApps := 0
	type job struct {
		app   *S1App
		score float64
	}
	var todo []job
	for _, site := range cfg.SentinelOne.SiteIDs {
		rows, err := s1All[s1AppRow](ctx, a, "/application-management/risks/applications", url.Values{"siteIds": {site}})
		if err != nil {
			return "", fmt.Errorf("site %s applications: %w", site, err)
		}
		progress(fmt.Sprintf("site %s: %d applications", s.siteName(site), len(rows)))
		s.mu.Lock()
		seen := map[string]bool{}
		for _, r := range rows {
			seen[r.ApplicationID] = true
			app, ok := s.data.S1Apps[r.ApplicationID]
			if !ok {
				app = &S1App{ID: r.ApplicationID, Site: site}
				s.data.S1Apps[r.ApplicationID] = app
				newApps++
			}
			app.Name, app.Vendor = html.UnescapeString(r.Name), cleanVendor(html.UnescapeString(r.Vendor))
			if app.Endpoints != r.EndpointCount {
				app.HostsFetched = time.Time{}
			}
			app.Endpoints, app.Detected, app.LastSeen = r.EndpointCount, r.DetectionDate, now
			if app.CVEsFetched.IsZero() || app.CVECount != r.CVECount {
				score, _ := strconv.ParseFloat(r.HighestScore, 64)
				todo = append(todo, job{app, score})
			}
			app.CVECount = r.CVECount
		}
		// Applications no longer reported in this site were removed or patched. The listing is
		// complete here (an error returned above), so this cannot drop applications by mistake.
		for id, app := range s.data.S1Apps {
			if app.Site == site && !seen[id] {
				delete(s.data.S1Apps, id)
			}
		}
		s.mu.Unlock()
	}

	// CVE lists, most severe applications first, several at a time. The lists fill the views as
	// they arrive, so the first sync is usable long before it ends.
	slices.SortStableFunc(todo, func(x, y job) int {
		if x.score != y.score {
			if x.score > y.score {
				return -1
			}
			return 1
		}
		return y.app.Endpoints - x.app.Endpoints
	})
	var done atomic.Int64
	err = parallel(ctx, cfg.SentinelOne.Parallel, len(todo), func(i int) error {
		app := todo[i].app
		type cveRow struct {
			CVEID       string `json:"cveId"`
			Description string `json:"description"`
			Score       string `json:"nvdBaseScore"`
			Version     string `json:"cvssVersion"`
			Severity    string `json:"severity"`
			Published   string `json:"publishedDate"`
		}
		cves, err := s1All[cveRow](ctx, a, "/application-management/risks/cves",
			url.Values{"siteIds": {app.Site}, "applicationIds": {app.ID}})
		if err != nil {
			return fmt.Errorf("CVEs of %s: %w", app.Name, err)
		}
		ids := make([]string, 0, len(cves))
		s.mu.Lock()
		for _, c := range cves {
			if !isCVE(c.CVEID) {
				continue
			}
			ids = append(ids, c.CVEID)
			if _, ok := s.data.S1CVE[c.CVEID]; !ok {
				score, _ := strconv.ParseFloat(c.Score, 64)
				pub, _ := time.Parse(time.RFC3339, c.Published)
				s.data.S1CVE[c.CVEID] = S1CVE{Score: score, Version: c.Version, Severity: strings.ToUpper(c.Severity),
					Published: pub, Description: truncate(c.Description, 400)}
			}
		}
		app.CVEs, app.CVEsFetched = ids, time.Now().UTC()
		n := done.Add(1)
		if n%250 == 0 {
			s.rebuildExposure()
		}
		s.mu.Unlock()
		if n%25 == 0 || int(n) == len(todo) {
			progress(fmt.Sprintf("CVE lists %d / %d", n, len(todo)))
		}
		if n%500 == 0 {
			s.Save()
		}
		return nil
	})
	fetched := int(done.Load())
	if err != nil {
		s.mu.Lock()
		s.rebuildExposure()
		s.mu.Unlock()
		return "", err
	}

	// Endpoints of every vulnerable application, for the endpoint and end-of-life views. Those
	// with an exploitation signal first and every day; the rest when new, when their endpoint
	// count changed (that clears HostsFetched) or once a week.
	s.mu.RLock()
	var hostTodo, hostLater []*S1App
	for _, app := range s.data.S1Apps {
		age := time.Since(app.HostsFetched)
		if age < 24*time.Hour {
			continue
		}
		if slices.ContainsFunc(app.CVEs, func(id string) bool { return s.signal(id, cfg.EPSSAlert) }) {
			hostTodo = append(hostTodo, app)
		} else if app.HostsFetched.IsZero() || age >= 7*24*time.Hour {
			hostLater = append(hostLater, app)
		}
	}
	s.mu.RUnlock()
	hostTodo = append(hostTodo, hostLater...)
	var hdone atomic.Int64
	err = parallel(ctx, cfg.SentinelOne.Parallel, len(hostTodo), func(i int) error {
		app := hostTodo[i]
		hs, err := a.hosts(ctx, app.Site, app.ID)
		if err != nil {
			return fmt.Errorf("endpoints of %s: %w", app.Name, err)
		}
		s.mu.Lock()
		app.Hosts, app.HostsFetched = hs, time.Now().UTC()
		s.mu.Unlock()
		if n := hdone.Add(1); n%25 == 0 {
			progress(fmt.Sprintf("endpoints %d / %d", n, len(hostTodo)))
		}
		return nil
	})
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	s.rebuildExposure()
	// Forget what SentinelOne no longer reports.
	for id := range s.data.S1CVE {
		if len(s.exposure[id]) == 0 {
			delete(s.data.S1CVE, id)
		}
	}
	var exposed, resolved int
	if !baseline {
		for _, ev := range s.exposureChanges(before, cfg, now) {
			s.addEvent(ev)
			if ev.Kind == EvExposed {
				exposed++
			} else {
				resolved++
			}
		}
	}
	s.data.S1Baseline = true
	s.data.S1Synced = now
	apps := len(s.data.S1Apps)
	s.mu.Unlock()
	siteText := "1 site"
	if n := len(cfg.SentinelOne.SiteIDs); n != 1 {
		siteText = fmt.Sprintf("%d sites", n)
	}
	return fmt.Sprintf("%s in %s, %s new, %s read; %s new and %s resolved P1/P2 exposures",
		plural(apps, "application"), siteText, commas(newApps), plural(fetched, "CVE list"), commas(exposed), commas(resolved)), nil
}

// signal reports whether a CVE has an exploitation signal: KEV or EPSS over the threshold.
// Caller holds a lock.
func (s *Store) signal(id string, alert float64) bool {
	if _, ok := s.data.KEV[id]; ok {
		return true
	}
	return s.data.EPSS[id].Score >= alert
}

// parallel runs f(0..n-1) on up to workers goroutines and stops at the first error.
func parallel(ctx context.Context, workers, n int, f func(i int) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	next := make(chan int)
	errc := make(chan error, workers)
	var wg sync.WaitGroup
	for w := 0; w < min(workers, n); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				if err := f(i); err != nil {
					errc <- err
					cancel()
					return
				}
			}
		}()
	}
feed:
	for i := 0; i < n; i++ {
		select {
		case next <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
	select {
	case err := <-errc:
		return err
	default:
		return ctx.Err()
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// cleanVendor drops the maintainer e-mail Linux packages carry ("Ubuntu Developers <x@y>").
func cleanVendor(v string) string {
	if i := strings.Index(v, " <"); i > 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

func globMatch(patterns []string, s string) bool {
	s = strings.ToLower(s)
	for _, p := range patterns {
		if ok, _ := path.Match(strings.ToLower(p), s); ok {
			return true
		}
	}
	return false
}

// listS1Sites prints every SentinelOne site the token can read, to find the IDs for
// sentinelone.site_ids. Read only; the token is never printed.
func listS1Sites(ctx context.Context, cfg S1Config) error {
	a, err := newS1API(cfg)
	if err != nil {
		return err
	}
	var sites struct {
		Data struct {
			Sites []struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				State       string `json:"state"`
				AccountName string `json:"accountName"`
			} `json:"sites"`
		} `json:"data"`
	}
	if err := a.get(ctx, "/sites", url.Values{"limit": {"1000"}}, &sites); err != nil {
		return err
	}
	for _, x := range sites.Data.Sites {
		mark := " "
		if slices.Contains(cfg.SiteIDs, x.ID) {
			mark = "*"
		}
		fmt.Printf("%s %-20s %-30s %-10s %s\n", mark, x.ID, x.Name, x.State, x.AccountName)
	}
	fmt.Println("* already in sentinelone.site_ids")
	return nil
}
