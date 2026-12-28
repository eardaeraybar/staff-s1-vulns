package main

import "time"

// staleScanDays is when an endpoint's last SentinelOne scan counts as old.
const staleScanDays = 14

// scanInfo says when SentinelOne last scanned the endpoints, which is not when Staff read the
// result. A few endpoints are scanned every day, so the newest scan alone would look fresher than
// the data is: MainDay is the day on which most endpoints had their last scan.
type scanInfo struct {
	Newest    string `json:"newest"`     // newest scan of any endpoint, RFC 3339
	MainDay   string `json:"main_day"`   // YYYY-MM-DD, UTC
	MainCount int    `json:"main_count"` // endpoints last scanned on MainDay
	Endpoints int    `json:"endpoints"`  // endpoints with a known scan time
	Stale     int    `json:"stale"`      // of which last scanned over staleScanDays ago
	StaleDays int    `json:"stale_days"`
}

// scans summarises the last scan of every endpoint. Caller holds s.mu (read).
func (s *Store) scans(now time.Time) scanInfo {
	last := map[string]time.Time{}
	for _, app := range s.data.S1Apps {
		for _, h := range app.Hosts {
			t, err := time.Parse(time.RFC3339, h.LastScan)
			if err != nil {
				continue
			}
			if k := hostKey(app.Site, h.Name); t.After(last[k]) {
				last[k] = t
			}
		}
	}
	in := scanInfo{Endpoints: len(last), StaleDays: staleScanDays}
	var newest time.Time
	days := map[string]int{}
	for _, t := range last {
		if t.After(newest) {
			newest = t
		}
		if now.Sub(t) > staleScanDays*24*time.Hour {
			in.Stale++
		}
		days[t.UTC().Format("2006-01-02")]++
	}
	for d, n := range days {
		if n > in.MainCount || n == in.MainCount && d > in.MainDay {
			in.MainDay, in.MainCount = d, n
		}
	}
	if !newest.IsZero() {
		in.Newest = newest.UTC().Format(time.RFC3339)
	}
	return in
}
