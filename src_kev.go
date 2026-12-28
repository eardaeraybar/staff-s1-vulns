package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type kevCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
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
	} `json:"vulnerabilities"`
}

// syncKEV keeps the whole catalog (it is small) so a CVE that shows up in SentinelOne later is
// recognised at once. Signals are raised only for CVEs present in our environment.
func syncKEV(ctx context.Context, c *Client, s *Store, cfg Config, _ func(string)) (string, error) {
	resp, err := c.Get(ctx, kevURL, nil)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", asHTTPError(resp)
	}
	var cat kevCatalog
	err = json.NewDecoder(resp.Body).Decode(&cat)
	resp.Body.Close()
	if err != nil {
		return "", fmt.Errorf("KEV catalog: %w", err)
	}
	if len(cat.Vulnerabilities) == 0 {
		return "", fmt.Errorf("KEV catalog is empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return applyKEV(s, &cat, time.Now().UTC()), nil
}

func applyKEV(s *Store, cat *kevCatalog, now time.Time) string {
	if cat.CatalogVersion == s.data.KEVVersion {
		return "catalog " + cat.CatalogVersion + " unchanged"
	}
	baseline := len(s.data.KEV) == 0
	ours := 0
	for _, k := range cat.Vulnerabilities {
		id := strings.TrimSpace(k.CVEID)
		if !isCVE(id) {
			continue
		}
		_, had := s.data.KEV[id]
		s.data.KEV[id] = KEV{
			DateAdded: k.DateAdded, DueDate: k.DueDate,
			Ransomware:    strings.EqualFold(k.Ransomware, "Known"),
			VendorProject: k.VendorProject, Product: k.Product, Name: k.Name, Description: k.Description,
			RequiredAction: k.RequiredAction, CWEs: k.CWEs,
		}
		if apps := s.exposure[id]; !had && !baseline && len(apps) > 0 {
			ours++
			d := fmt.Sprintf("%s: on %d application(s), first %s", k.Name, len(apps), apps[0].Name)
			if strings.EqualFold(k.Ransomware, "Known") {
				d += " (known ransomware use)"
			}
			s.addEvent(Event{Time: now, Kind: EvKEVAdded, ID: id, Detail: d, Sites: s.sitesOf(id)})
		}
	}
	s.data.KEVVersion = cat.CatalogVersion
	if baseline {
		return fmt.Sprintf("catalog %s: %d entries (baseline)", cat.CatalogVersion, len(cat.Vulnerabilities))
	}
	return fmt.Sprintf("catalog %s: %d entries, %d new ones present here", cat.CatalogVersion, len(cat.Vulnerabilities), ours)
}
