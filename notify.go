package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

type NotifyConfig struct {
	ConsoleURL string    `json:"console_url"` // link target in messages, e.g. http://staff.local:8088
	Webhooks   []Webhook `json:"webhooks"`
	Email      *Email    `json:"email"`
	hosts      []string
}

// Webhook posts signals to Microsoft Teams (Workflows webhook), Slack, or any URL as JSON.
// By default only P1 and P2 signals are sent. "resolved" events are always sent when their
// kind is allowed, since they carry good news about something that was P1/P2.
type Webhook struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"` // teams, slack, generic
	URL     string   `json:"url"`
	Secret  string   `json:"secret"`   // generic: HMAC-SHA256 of the body in X-Staff-Signature
	MaxTier int      `json:"max_tier"` // send CVEs up to this tier (default 2)
	Kinds   []string `json:"kinds"`    // limit to these event kinds
}

type Email struct {
	SMTP    string   `json:"smtp"` // host:port, STARTTLS required (port 465 uses TLS)
	From    string   `json:"from"`
	To      []string `json:"to"`
	User    string   `json:"user"` // password: staff -set-token smtp
	MaxTier int      `json:"max_tier"`
	Kinds   []string `json:"kinds"`
}

func (n *NotifyConfig) check() error {
	for i := range n.Webhooks {
		w := &n.Webhooks[i]
		u, err := url.Parse(w.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("notify.webhooks[%d]: url must be https", i)
		}
		w.Type = strings.ToLower(w.Type)
		if !slices.Contains([]string{"teams", "slack", "generic"}, w.Type) {
			return fmt.Errorf("notify.webhooks[%d]: type must be teams, slack or generic", i)
		}
		if w.MaxTier < 1 || w.MaxTier > 4 {
			w.MaxTier = 2
		}
		if w.Name == "" {
			w.Name = w.Type + " " + u.Hostname()
		}
		n.hosts = append(n.hosts, u.Hostname())
	}
	if e := n.Email; e != nil {
		if _, _, err := net.SplitHostPort(e.SMTP); err != nil || e.From == "" || len(e.To) == 0 {
			return fmt.Errorf("notify.email needs smtp (host:port), from and to")
		}
		if e.MaxTier < 1 || e.MaxTier > 4 {
			e.MaxTier = 2
		}
	}
	return nil
}

// Notice is one event with its context, as sent to a channel.
type Notice struct {
	Event Event  `json:"event"`
	Title string `json:"title"`
	URL   string `json:"url"`
	Org   *Org   `json:"org,omitempty"`
	CVSS  *CVSS  `json:"cvss,omitempty"`
	EPSS  string `json:"epss,omitempty"`
	KEV   bool   `json:"kev"`
}

type channelStatus struct {
	Name    string    `json:"name"`
	LastOK  time.Time `json:"last_ok"`
	LastErr string    `json:"last_error,omitempty"`
	Sent    int       `json:"sent"`
}

type Notifier struct {
	s      *Store
	cfg    Config
	rec    *RecordCache
	c      *Client
	mu     sync.Mutex
	status map[string]*channelStatus
}

func NewNotifier(s *Store, cfg Config, rec *RecordCache) *Notifier {
	n := &Notifier{s: s, cfg: cfg, rec: rec, status: map[string]*channelStatus{}}
	if len(cfg.Notify.hosts) > 0 {
		n.c = NewClient(cfg.Notify.hosts...)
	}
	return n
}

func (n *Notifier) Enabled() bool { return len(n.cfg.Notify.Webhooks) > 0 || n.cfg.Notify.Email != nil }

func (n *Notifier) Status() []channelStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []channelStatus
	for _, s := range n.status {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b channelStatus) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (n *Notifier) Start(ctx context.Context) {
	if !n.Enabled() {
		return
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			n.runOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// runOnce sends the events after the last notified time. A failed channel is logged and shown in
// Sources; the events are not resent, so a broken webhook cannot flood a channel when it recovers.
func (n *Notifier) runOnce(ctx context.Context) {
	n.s.mu.RLock()
	since := n.s.data.Notified
	var evs []Event
	for _, e := range n.s.data.Events {
		if e.Time.After(since) {
			evs = append(evs, e)
		}
	}
	n.s.mu.RUnlock()
	if len(evs) == 0 {
		return
	}
	if since.IsZero() {
		// First start with notifications on: do not replay history.
		n.markNotified(evs[len(evs)-1].Time)
		return
	}
	notices := make([]Notice, 0, len(evs))
	for _, e := range evs {
		notices = append(notices, n.notice(e))
	}
	for _, w := range n.cfg.Notify.Webhooks {
		sel := selectNotices(notices, w.MaxTier, w.Kinds)
		if len(sel) > 0 {
			n.record(w.Name, len(sel), n.sendWebhook(ctx, w, sel))
		}
	}
	if e := n.cfg.Notify.Email; e != nil {
		sel := selectNotices(notices, e.MaxTier, e.Kinds)
		if len(sel) > 0 {
			n.record("email", len(sel), n.sendEmail(e, sel))
		}
	}
	n.markNotified(evs[len(evs)-1].Time)
}

func (n *Notifier) markNotified(t time.Time) {
	n.s.mu.Lock()
	n.s.data.Notified = t
	n.s.mu.Unlock()
	n.s.Save()
}

func (n *Notifier) record(name string, count int, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.status[name]
	if st == nil {
		st = &channelStatus{Name: name}
		n.status[name] = st
	}
	if err != nil {
		st.LastErr = time.Now().Format("2006-01-02 15:04") + ": " + err.Error()
		log.Printf("notify %s: %v", name, err)
		return
	}
	st.LastErr, st.LastOK = "", time.Now()
	st.Sent += count
}

func (n *Notifier) notice(e Event) Notice {
	base := strings.TrimRight(n.cfg.Notify.ConsoleURL, "/")
	if base == "" {
		base = "http://" + n.cfg.Listen
	}
	nt := Notice{Event: e, URL: base + "/#/cve/" + url.PathEscape(e.ID)}
	var ssvc *SSVC
	if r := n.rec.Peek(e.ID); r != nil {
		ssvc = r.SSVC
	}
	n.s.mu.RLock()
	defer n.s.mu.RUnlock()
	v, ep, o := n.s.view(e.ID, ssvc, n.cfg, time.Now().UTC())
	nt.Title = v.Title
	if nt.Title == "" {
		nt.Title = truncate(v.Description, 140)
	}
	nt.CVSS, nt.KEV = v.CVSS, v.KEV != nil
	if ep != nil {
		nt.EPSS = fmt.Sprintf("%.1f%%", ep.Score*100)
	}
	if len(o.Apps) > 0 {
		if len(o.Apps) > 5 {
			o.Apps = slices.Clone(o.Apps[:5])
		} else {
			o.Apps = slices.Clone(o.Apps)
		}
		for i := range o.Apps {
			o.Apps[i].Hosts = nil
		}
		nt.Org = &o
	}
	return nt
}

func selectNotices(ns []Notice, maxTier int, kinds []string) []Notice {
	var out []Notice
	for _, n := range ns {
		if len(kinds) > 0 && !slices.Contains(kinds, n.Event.Kind) {
			continue
		}
		if n.Event.Kind == EvResolved || n.Org != nil && n.Org.Tier <= maxTier {
			out = append(out, n)
		}
	}
	return out
}

// Channels names the configured channels, for the Sources page (no URLs or secrets).
func (n *Notifier) Channels() []string {
	var out []string
	for _, w := range n.cfg.Notify.Webhooks {
		out = append(out, w.Name)
	}
	if n.cfg.Notify.Email != nil {
		out = append(out, "email")
	}
	return out
}

func (n Notice) line() string {
	var b strings.Builder
	label := eventTitle[n.Event.Kind]
	if label == "" {
		label = n.Event.Kind
	}
	if n.Org != nil {
		fmt.Fprintf(&b, "[P%d] ", n.Org.Tier)
	}
	fmt.Fprintf(&b, "%s: %s", label, n.Event.ID)
	if n.Title != "" {
		fmt.Fprintf(&b, " (%s)", truncate(n.Title, 120))
	}
	return b.String()
}

func (n Notice) facts() [][2]string {
	var f [][2]string
	f = append(f, [2]string{"Alert", n.Event.Detail})
	if n.Org != nil {
		where := plural(n.Org.Endpoints, "endpoint")
		if n.Org.Servers > 0 {
			where += fmt.Sprintf(", %d server/critical (%s)", n.Org.Servers, strings.Join(first(n.Org.Critical, 5), ", "))
		}
		if len(n.Org.Apps) > 0 {
			where += " via " + strings.Join(appNames(n.Org.Apps, 3), "; ")
		}
		f = append(f, [2]string{"In our environment", where})
	}
	if n.CVSS != nil {
		f = append(f, [2]string{"CVSS", fmt.Sprintf("%.1f %s", n.CVSS.Score, n.CVSS.Severity)})
	}
	if n.EPSS != "" {
		f = append(f, [2]string{"EPSS", n.EPSS})
	}
	if n.KEV {
		f = append(f, [2]string{"CISA KEV", "yes"})
	}
	return f
}

// maxPerMessage keeps a burst (e.g. a large KEV update) to a digest instead of a flood.
const maxPerMessage = 15

func (n *Notifier) sendWebhook(ctx context.Context, w Webhook, ns []Notice) error {
	if n.c == nil {
		return fmt.Errorf("no webhook client")
	}
	more := 0
	if len(ns) > maxPerMessage {
		more, ns = len(ns)-maxPerMessage, ns[:maxPerMessage]
	}
	var body any
	switch w.Type {
	case "slack":
		var b strings.Builder
		for _, x := range ns {
			fmt.Fprintf(&b, "*<%s|%s>*\n", x.URL, x.line())
			for _, f := range x.facts() {
				fmt.Fprintf(&b, "• %s: %s\n", f[0], f[1])
			}
		}
		if more > 0 {
			fmt.Fprintf(&b, "_…and %d more alerts in Staff_\n", more)
		}
		body = map[string]string{"text": b.String()}
	case "teams":
		var items []any
		for _, x := range ns {
			var facts []any
			for _, f := range x.facts() {
				facts = append(facts, map[string]string{"title": f[0], "value": f[1]})
			}
			items = append(items,
				map[string]any{"type": "TextBlock", "text": "[" + x.line() + "](" + x.URL + ")", "wrap": true, "weight": "Bolder", "separator": true},
				map[string]any{"type": "FactSet", "facts": facts})
		}
		if more > 0 {
			items = append(items, map[string]any{"type": "TextBlock", "text": fmt.Sprintf("…and %d more alerts in Staff", more), "isSubtle": true})
		}
		body = map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"type": "AdaptiveCard", "version": "1.4",
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "body": items},
		}}}
	default:
		body = map[string]any{"source": "staff", "notices": ns, "more": more}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	hdr := map[string]string{"Content-Type": "application/json"}
	if w.Secret != "" {
		m := hmac.New(sha256.New, []byte(w.Secret))
		m.Write(b)
		hdr["X-Staff-Signature"] = "sha256=" + hex.EncodeToString(m.Sum(nil))
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := n.c.Do(ctx, "POST", w.URL, bytes.NewReader(b), hdr)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return asHTTPError(resp)
	}
	resp.Body.Close()
	return nil
}

func (n *Notifier) sendEmail(e *Email, ns []Notice) error {
	more := 0
	if len(ns) > 50 {
		more, ns = len(ns)-50, ns[:50]
	}
	subj := "Staff: " + plural(len(ns)+more, "vulnerability alert")
	if len(ns) == 1 {
		subj = "Staff: " + ns[0].line()
	}
	var b strings.Builder
	for _, x := range ns {
		fmt.Fprintf(&b, "%s\n%s\n", x.line(), x.URL)
		for _, f := range x.facts() {
			fmt.Fprintf(&b, "  %s: %s\n", f[0], f[1])
		}
		b.WriteString("\n")
	}
	if more > 0 {
		fmt.Fprintf(&b, "…and %d more alerts in Staff.\n", more)
	}
	msg := "From: " + e.From + "\r\nTo: " + strings.Join(e.To, ", ") + "\r\nSubject: " + strings.NewReplacer("\r", " ", "\n", " ").Replace(subj) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + strings.ReplaceAll(b.String(), "\n", "\r\n")
	host, port, _ := net.SplitHostPort(e.SMTP)
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var c *smtp.Client
	var err error
	if port == "465" {
		conn, derr := tls.DialWithDialer(&net.Dialer{Timeout: 20 * time.Second}, "tcp", e.SMTP, tlsCfg)
		if derr != nil {
			return derr
		}
		c, err = smtp.NewClient(conn, host)
	} else {
		conn, derr := net.DialTimeout("tcp", e.SMTP, 20*time.Second)
		if derr != nil {
			return derr
		}
		c, err = smtp.NewClient(conn, host)
		if err == nil {
			if ok, _ := c.Extension("STARTTLS"); !ok {
				c.Close()
				return fmt.Errorf("%s does not offer STARTTLS; refusing to send in clear text", e.SMTP)
			}
			err = c.StartTLS(tlsCfg)
		}
	}
	if err != nil {
		return err
	}
	defer c.Close()
	if e.User != "" {
		if err := c.Auth(smtp.PlainAuth("", e.User, secret("smtp"), host)); err != nil {
			return err
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return c.Quit()
}
