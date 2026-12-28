package main

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxEvents    = 5000
	storeVersion = 2
)

// Store holds everything in memory and persists it as one gzip'd JSON file (mode 0600).
type Store struct {
	mu   sync.RWMutex
	data storeData
	// exposure maps each CVE to the SentinelOne applications that carry it. Rebuilt, not stored.
	exposure map[string][]*S1App
	// scope is the site IDs of a view made by scoped; nil for the whole store.
	scope []string

	saveMu sync.Mutex
	path   string
}

type storeData struct {
	Version    int                  `json:"version"`
	KEV        map[string]KEV       `json:"kev"`
	KEVVersion string               `json:"kev_version"`
	EPSS       map[string]EPSSScore `json:"epss"`
	EPSSDate   string               `json:"epss_date"`
	S1Apps     map[string]*S1App    `json:"s1_apps"`
	S1Sites    map[string]string    `json:"s1_sites"`
	S1CVE      map[string]S1CVE     `json:"s1_cve"`
	S1Baseline bool                 `json:"s1_baseline"`
	S1Synced   time.Time            `json:"s1_synced"`
	Events     []Event              `json:"events"`
	Notified   time.Time            `json:"notified"`
	History    []DaySnap            `json:"history"`
	// SiteHistory is the same trend for each site on its own, by SentinelOne site ID.
	SiteHistory map[string][]DaySnap `json:"site_history,omitempty"`
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "store.json.gz")}
	f, err := os.Open(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		defer f.Close()
		zr, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		if err := json.NewDecoder(zr).Decode(&s.data); err != nil {
			return nil, err
		}
		if s.data.Version != storeVersion {
			s.data = storeData{} // older layout: start again, everything is re-read from the sources
		}
	}
	s.data.Version = storeVersion
	if s.data.KEV == nil {
		s.data.KEV = map[string]KEV{}
	}
	if s.data.EPSS == nil {
		s.data.EPSS = map[string]EPSSScore{}
	}
	if s.data.S1Apps == nil {
		s.data.S1Apps = map[string]*S1App{}
	}
	if s.data.S1Sites == nil {
		s.data.S1Sites = map[string]string{}
	}
	if s.data.S1CVE == nil {
		s.data.S1CVE = map[string]S1CVE{}
	}
	s.rebuildExposure()
	return s, nil
}

// Save writes the store atomically. It holds the read lock while encoding.
func (s *Store) Save() error {
	if s.path == "" {
		return nil // demo data
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".store-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	zw, _ := gzip.NewWriterLevel(tmp, gzip.BestSpeed)
	s.mu.RLock()
	err = json.NewEncoder(zw).Encode(&s.data)
	s.mu.RUnlock()
	if err == nil {
		err = zw.Close()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// keepSites drops applications and site names of SentinelOne sites that are no longer configured,
// so taking a site out of scope removes its data without raising "resolved" signals.
func (s *Store) keepSites(ids []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := map[string]bool{}
	for _, id := range ids {
		keep[id] = true
	}
	n := 0
	for id, app := range s.data.S1Apps {
		if !keep[app.Site] {
			delete(s.data.S1Apps, id)
			n++
		}
	}
	for id := range s.data.S1Sites {
		if !keep[id] {
			delete(s.data.S1Sites, id)
		}
	}
	for id := range s.data.SiteHistory {
		if !keep[id] {
			delete(s.data.SiteHistory, id)
		}
	}
	if n > 0 {
		s.rebuildExposure()
		for id := range s.data.S1CVE {
			if len(s.exposure[id]) == 0 {
				delete(s.data.S1CVE, id)
			}
		}
		s.data.History = nil // the trend counted the other sites
	}
	return n
}

// rebuildExposure maps CVEs to applications. Caller holds the write lock (or is OpenStore).
func (s *Store) rebuildExposure() {
	ex := map[string][]*S1App{}
	for _, app := range s.data.S1Apps {
		for _, id := range app.CVEs {
			ex[id] = append(ex[id], app)
		}
	}
	s.exposure = ex
}

// vuln builds the view of a CVE from SentinelOne and KEV data. Caller holds a lock.
func (s *Store) vuln(id string) *Vuln {
	v := &Vuln{ID: id}
	if c, ok := s.data.S1CVE[id]; ok {
		v.Description, v.Published = c.Description, c.Published
		if c.Score > 0 {
			v.CVSS = &CVSS{Version: c.Version, Score: c.Score, Severity: c.Severity, Source: "NVD via SentinelOne"}
		}
	}
	if k, ok := s.data.KEV[id]; ok {
		v.KEV, v.Title, v.CWEs = &k, k.Name, k.CWEs
		if v.Description == "" {
			v.Description = k.Description
		}
	}
	return v
}

func (s *Store) epss(id string) *EPSSScore {
	if e, ok := s.data.EPSS[id]; ok {
		return &e
	}
	return nil
}

func (s *Store) addEvent(e Event) {
	s.data.Events = append(s.data.Events, e)
	if n := len(s.data.Events); n > maxEvents {
		s.data.Events = append([]Event(nil), s.data.Events[n-maxEvents:]...)
	}
}

func (s *Store) siteName(id string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return siteLabel(s.data.S1Sites, id)
}

func siteLabel(sites map[string]string, id string) string {
	if n := sites[id]; n != "" {
		return n
	}
	return "site " + id
}

// siteIDs resolves site names (as the screens show them) or site IDs to SentinelOne site IDs.
// Caller holds a lock.
func (s *Store) siteIDs(names []string) []string {
	var out []string
	for _, n := range names {
		for id, label := range s.data.S1Sites {
			if (strings.EqualFold(label, n) || id == n || strings.EqualFold(siteLabel(s.data.S1Sites, id), n)) && !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
		if id, ok := strings.CutPrefix(n, "site "); ok && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// scoped returns a read-only view of the store holding only the given sites (names or IDs), so
// every screen can be read on its own: tiers,
// endpoints, products, trend and alerts all count that site alone. No names means every site.
// A name that matches no site gives an empty view. Caller holds s.mu (read) while the view is used.
func (s *Store) scoped(names []string) *Store {
	if len(names) == 0 {
		return s
	}
	ids := s.siteIDs(names)
	in := func(id string) bool { return slices.Contains(ids, id) }
	v := &Store{data: s.data, path: s.path, scope: ids}
	if v.scope == nil {
		v.scope = []string{}
	}
	v.data.S1Apps = make(map[string]*S1App)
	for id, app := range s.data.S1Apps {
		if in(app.Site) {
			v.data.S1Apps[id] = app
		}
	}
	v.data.History = nil
	if len(ids) == 1 {
		v.data.History = s.data.SiteHistory[ids[0]]
	}
	v.rebuildExposure()
	v.data.Events = nil
	for _, e := range s.data.Events {
		if len(e.Sites) > 0 && slices.ContainsFunc(e.Sites, in) || len(e.Sites) == 0 && len(v.exposure[e.ID]) > 0 {
			v.data.Events = append(v.data.Events, e)
		}
	}
	return v
}

// sitesOf lists the site IDs of the applications that carry a CVE. Caller holds a lock.
func (s *Store) sitesOf(cve string) []string {
	var out []string
	for _, a := range s.exposure[cve] {
		if !slices.Contains(out, a.Site) {
			out = append(out, a.Site)
		}
	}
	slices.Sort(out)
	return out
}
