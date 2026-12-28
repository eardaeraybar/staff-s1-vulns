package main

import (
	"strings"
	"time"
)

// Vuln is the view of one CVE found in our environment: what SentinelOne says about it,
// joined with CISA KEV. It is built on demand, never stored.
type Vuln struct {
	ID          string    `json:"id"`
	Title       string    `json:"title,omitempty"`
	Description string    `json:"description,omitempty"`
	Published   time.Time `json:"published"`
	CVSS        *CVSS     `json:"cvss,omitempty"`
	CWEs        []string  `json:"cwes,omitempty"`
	KEV         *KEV      `json:"kev,omitempty"`
}

type CVSS struct {
	Version  string  `json:"version"`
	Score    float64 `json:"score"`
	Vector   string  `json:"vector,omitempty"`
	Severity string  `json:"severity"`
	Source   string  `json:"source"`
}

type KEV struct {
	DateAdded      string   `json:"date_added"`
	DueDate        string   `json:"due_date,omitempty"`
	Ransomware     bool     `json:"ransomware"`
	VendorProject  string   `json:"vendor_project,omitempty"`
	Product        string   `json:"product,omitempty"`
	Name           string   `json:"name,omitempty"`
	Description    string   `json:"description,omitempty"`
	RequiredAction string   `json:"required_action,omitempty"`
	CWEs           []string `json:"cwes,omitempty"`
}

type EPSSScore struct {
	Score    float64 `json:"s"`
	Pct      float64 `json:"p"`
	Date     string  `json:"d"`
	Prev     float64 `json:"ps,omitempty"`
	PrevDate string  `json:"pd,omitempty"`
	// Crossed is the score date on which the score last rose over the alert threshold.
	Crossed string `json:"c,omitempty"`
}

type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	ID     string    `json:"id"`
	Detail string    `json:"detail"`
	Sites  []string  `json:"sites,omitempty"` // SentinelOne site IDs the event is about
}

// Event kinds. All are about CVEs present in our environment.
const (
	EvKEVAdded    = "kev_added"    // one of our CVEs was added to CISA KEV
	EvEPSSCrossed = "epss_crossed" // one of our CVEs rose over the EPSS threshold
	EvExposed     = "exposed"      // a P1/P2 CVE appeared on a new application
	EvResolved    = "resolved"     // a P1/P2 CVE is no longer reported anywhere
)

func severityOf(score float64) string {
	switch {
	case score >= 9:
		return "CRITICAL"
	case score >= 7:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	}
	return "NONE"
}

func isCVE(id string) bool { return strings.HasPrefix(id, "CVE-") }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}
