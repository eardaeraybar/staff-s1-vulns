package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CVERecord holds what Staff reads on demand from the official CVE record: the CNA's own
// ratings (for the source-disagreement view) and CISA's Vulnrichment SSVC decision points.
type CVERecord struct {
	Fetched  time.Time `json:"fetched"`
	State    string    `json:"state"`
	Assigner string    `json:"assigner,omitempty"`
	Title    string    `json:"title,omitempty"`
	// Description is the CNA's full English description (SentinelOne's copy is shortened).
	Description string `json:"description,omitempty"`
	CVSS        []CVSS `json:"cvss,omitempty"`
	SSVC        *SSVC  `json:"ssvc,omitempty"`
	Error       string `json:"error,omitempty"`
}

type SSVC struct {
	Exploitation    string `json:"exploitation"`     // none, poc, active
	Automatable     string `json:"automatable"`      // yes, no
	TechnicalImpact string `json:"technical_impact"` // partial, total
	Timestamp       string `json:"timestamp,omitempty"`
}

type cveRecordJSON struct {
	Metadata struct {
		State             string `json:"state"`
		AssignerShortName string `json:"assignerShortName"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA recContainer   `json:"cna"`
		ADP []recContainer `json:"adp"`
	} `json:"containers"`
}

type recContainer struct {
	Title        string `json:"title"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	ProviderMetadata struct {
		ShortName string `json:"shortName"`
	} `json:"providerMetadata"`
	Metrics []map[string]json.RawMessage `json:"metrics"`
}

type recCVSS struct {
	BaseScore    float64 `json:"baseScore"`
	VectorString string  `json:"vectorString"`
	BaseSeverity string  `json:"baseSeverity"`
}

type recOther struct {
	Type    string `json:"type"`
	Content struct {
		Options   []map[string]string `json:"options"`
		Timestamp string              `json:"timestamp"`
	} `json:"content"`
}

func parseCVERecord(b []byte) (*CVERecord, error) {
	var r cveRecordJSON
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := &CVERecord{State: r.Metadata.State, Assigner: r.Metadata.AssignerShortName, Title: r.Containers.CNA.Title}
	for _, d := range r.Containers.CNA.Descriptions {
		if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
			out.Description = tidyText(d.Value)
			break
		}
	}
	read := func(c recContainer, who string) {
		for _, m := range c.Metrics {
			for key, raw := range m {
				ver := map[string]string{"cvssV4_0": "4.0", "cvssV3_1": "3.1", "cvssV3_0": "3.0", "cvssV2_0": "2.0"}[key]
				if ver != "" {
					var x recCVSS
					if json.Unmarshal(raw, &x) == nil && x.BaseScore > 0 {
						sev := strings.ToUpper(x.BaseSeverity)
						if sev == "" {
							sev = severityOf(x.BaseScore)
						}
						out.CVSS = append(out.CVSS, CVSS{Version: ver, Score: x.BaseScore, Vector: x.VectorString, Severity: sev, Source: who})
					}
				}
				if key == "other" {
					var o recOther
					if json.Unmarshal(raw, &o) == nil && o.Type == "ssvc" {
						s := &SSVC{Timestamp: o.Content.Timestamp}
						for _, opt := range o.Content.Options {
							for k, v := range opt {
								switch strings.ToLower(k) {
								case "exploitation":
									s.Exploitation = strings.ToLower(v)
								case "automatable":
									s.Automatable = strings.ToLower(v)
								case "technical impact":
									s.TechnicalImpact = strings.ToLower(v)
								}
							}
						}
						out.SSVC = s
					}
				}
			}
		}
	}
	read(r.Containers.CNA, "cna:"+r.Metadata.AssignerShortName)
	for _, a := range r.Containers.ADP {
		read(a, "adp:"+a.ProviderMetadata.ShortName)
	}
	return out, nil
}

// RecordCache fetches CVE records lazily, when someone opens a CVE, and keeps them for 12 hours.
type RecordCache struct {
	mu sync.Mutex
	m  map[string]*CVERecord
	c  *Client
	// offline serves only what is in m (demo data).
	offline bool
}

func NewRecordCache(c *Client) *RecordCache { return &RecordCache{m: map[string]*CVERecord{}, c: c} }

func (rc *RecordCache) Peek(id string) *CVERecord {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.m[id]
}

func (rc *RecordCache) Get(ctx context.Context, id string) *CVERecord {
	if !isCVE(id) {
		return nil
	}
	if rc.offline {
		return rc.Peek(id)
	}
	rc.mu.Lock()
	if r, ok := rc.m[id]; ok && time.Since(r.Fetched) < 12*time.Hour && (r.Error == "" || time.Since(r.Fetched) < 10*time.Minute) {
		rc.mu.Unlock()
		return r
	}
	rc.mu.Unlock()
	r := rc.fetch(ctx, id)
	rc.mu.Lock()
	if len(rc.m) > 20000 {
		rc.m = map[string]*CVERecord{}
	}
	rc.m[id] = r
	rc.mu.Unlock()
	return r
}

func (rc *RecordCache) fetch(ctx context.Context, id string) *CVERecord {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	fail := func(err error) *CVERecord {
		return &CVERecord{Fetched: time.Now(), Error: err.Error()}
	}
	resp, err := rc.c.Get(ctx, "https://cveawg.mitre.org/api/cve/"+id, nil)
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != 200 {
		return fail(asHTTPError(resp))
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return fail(fmt.Errorf("CVE record: %w", err))
	}
	r, err := parseCVERecord(raw)
	if err != nil {
		return fail(err)
	}
	r.Fetched = time.Now()
	return r
}

// tidyText trims a description and collapses runs of blank lines into one paragraph break.
func tidyText(s string) string {
	var paras []string
	for _, p := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n\n") {
		if p = strings.Join(strings.Fields(p), " "); p != "" {
			paras = append(paras, p)
		}
	}
	return strings.Join(paras, "\n\n")
}
