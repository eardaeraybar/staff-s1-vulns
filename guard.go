package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Client is the only way Staff reaches the network. It sends GET requests over HTTPS to a fixed
// list of public vulnerability data hosts and refuses everything else, including redirects that
// leave the list. Nothing about the organisation (assets, decisions, queries) is ever sent.
type Client struct {
	hc      *http.Client
	allowed map[string]bool
}

var dataHosts = []string{
	"www.cisa.gov",               // KEV catalog
	"epss.empiricalsecurity.com", // FIRST EPSS
	"cveawg.mitre.org",           // CVE records (CNA + CISA ADP / Vulnrichment SSVC)
}

// NewClient allows the given hosts, or the public data hosts when none are given. Staff keeps one
// client per purpose, so the SentinelOne token can only ever reach the SentinelOne console and
// webhook payloads only the configured webhook hosts.
func NewClient(hosts ...string) *Client {
	if len(hosts) == 0 {
		hosts = dataHosts
	}
	c := &Client{allowed: map[string]bool{}}
	for _, h := range hosts {
		c.allowed[h] = true
	}
	c.hc = &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return c.check(req.URL)
		},
	}
	return c
}

func (c *Client) check(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("guard: refused non-HTTPS URL %s", u.Redacted())
	}
	if !c.allowed[u.Hostname()] {
		return fmt.Errorf("guard: refused host %q", u.Hostname())
	}
	return nil
}

func (c *Client) Get(ctx context.Context, raw string, hdr map[string]string) (*http.Response, error) {
	return c.Do(ctx, http.MethodGet, raw, nil, hdr)
}

// Do is used for GET everywhere and for POST only by the notifier (webhooks).
func (c *Client) Do(ctx context.Context, method, raw string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if err := c.check(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "staff/"+version)
	for k, v := range hdr {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	return c.hc.Do(req)
}

// HTTPError carries the status of a failed request so callers can back off on rate limits.
type HTTPError struct {
	Status int
	URL    string
	Body   string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("HTTP %d from %s: %s", e.Status, e.URL, e.Body)
}

func asHTTPError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	resp.Body.Close()
	return &HTTPError{Status: resp.StatusCode, URL: resp.Request.URL.Host + resp.Request.URL.Path, Body: string(b)}
}
