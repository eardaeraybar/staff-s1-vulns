package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const epssURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

type epssRow struct {
	ID    string
	Score float64
	Pct   float64
}

// parseEPSS reads the FIRST EPSS CSV: a "#model_version:...,score_date:..." comment line, a
// header, then cve,epss,percentile rows. It returns the score date (YYYY-MM-DD).
func parseEPSS(r io.Reader) (string, []epssRow, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	date := ""
	rows := make([]epssRow, 0, 320000)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			for _, part := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
				if v, ok := strings.CutPrefix(part, "score_date:"); ok && len(v) >= 10 {
					date = v[:10]
				}
			}
			continue
		}
		if strings.HasPrefix(line, "cve,") {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 || !isCVE(f[0]) {
			continue
		}
		s, err1 := strconv.ParseFloat(f[1], 64)
		p, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rows = append(rows, epssRow{f[0], s, p})
	}
	if err := sc.Err(); err != nil {
		return "", nil, err
	}
	if date == "" {
		return "", nil, fmt.Errorf("EPSS file has no score_date")
	}
	if len(rows) < 1000 {
		return "", nil, fmt.Errorf("EPSS file has only %d rows", len(rows))
	}
	return date, rows, nil
}

func syncEPSS(ctx context.Context, c *Client, s *Store, cfg Config, progress func(string)) (string, error) {
	resp, err := c.Get(ctx, epssURL, nil)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", asHTTPError(resp)
	}
	defer resp.Body.Close()
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("EPSS: %w", err)
	}
	date, rows, err := parseEPSS(zr)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return applyEPSS(s, date, rows, cfg.EPSSAlert, time.Now().UTC()), nil
}

// applyEPSS stores a day of scores, keeping the previous score for change tracking and raising
// an event when a score rises over the alert threshold. Caller holds the write lock.
func applyEPSS(s *Store, date string, rows []epssRow, alert float64, now time.Time) string {
	if date == s.data.EPSSDate {
		return "scores for " + date + " already loaded"
	}
	baseline := s.data.EPSSDate == ""
	crossed := 0
	for _, r := range rows {
		old, had := s.data.EPSS[r.ID]
		n := EPSSScore{Score: r.Score, Pct: r.Pct, Date: date, Crossed: old.Crossed}
		if had {
			n.Prev, n.PrevDate = old.Score, old.Date
		}
		if r.Score >= alert && (!had || old.Score < alert) && !baseline {
			n.Crossed = date
			if apps := s.exposure[r.ID]; len(apps) > 0 {
				crossed++
				s.addEvent(Event{Time: now, Kind: EvEPSSCrossed, ID: r.ID,
					Detail: fmt.Sprintf("EPSS %.1f%% → %.1f%% (percentile %.0f), on %d application(s), first %s",
						old.Score*100, r.Score*100, r.Pct*100, len(apps), apps[0].Name), Sites: s.sitesOf(r.ID)})
			}
		}
		s.data.EPSS[r.ID] = n
	}
	s.data.EPSSDate = date
	if baseline {
		return fmt.Sprintf("scores for %s: %d CVEs (baseline)", date, len(rows))
	}
	return fmt.Sprintf("scores for %s: %d CVEs, %d of ours crossed %.0f%%", date, len(rows), crossed, alert*100)
}
