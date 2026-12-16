// Package alert publishes ntfy messages when a host stops reporting or
// stops applying security updates. Whether an alert is already firing is
// stored in SQLite, so a restart does not send it again.
package alert

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

const (
	interval = 15 * time.Minute
	timeout  = 10 * time.Second
	// patchDefault is how long a security update must stay pending.
	patchDefault = 7 * 24 * time.Hour
)

// Config is the ntfy publisher. An empty URL leaves alerts off.
type Config struct {
	URL   string
	Token string
	Stale time.Duration
	Patch time.Duration
}

// Message is one ntfy publish.
type Message struct {
	Title    string
	Priority string
	Tags     string
	Body     string
}

// ConfigFromEnv reads SPM_NTFY_URL, SPM_NTFY_TOKEN, SPM_ALERT_STALE_HOURS,
// and SPM_ALERT_PATCH_DAYS. An http URL is rejected.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{Stale: store.StaleAfter, Patch: patchDefault}
	if v := strings.TrimSpace(getenv("SPM_ALERT_STALE_HOURS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 24*365 {
			return Config{}, errors.New("SPM_ALERT_STALE_HOURS must be a positive number of hours")
		}
		cfg.Stale = time.Duration(n) * time.Hour
	}
	if v := strings.TrimSpace(getenv("SPM_ALERT_PATCH_DAYS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 3650 {
			return Config{}, errors.New("SPM_ALERT_PATCH_DAYS must be a positive number of days")
		}
		cfg.Patch = time.Duration(n) * 24 * time.Hour
	}
	raw := strings.TrimSpace(getenv("SPM_NTFY_URL"))
	if raw == "" {
		return cfg, nil
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return Config{}, errors.New("SPM_NTFY_URL must be an https URL")
	}
	cfg.URL = raw
	cfg.Token = strings.TrimSpace(getenv("SPM_NTFY_TOKEN"))
	return cfg, nil
}

// Start runs the checker until ctx is cancelled. A missing URL leaves alerts off.
func Start(ctx context.Context, st *store.Store, getenv func(string) string, log io.Writer) error {
	cfg, err := ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	if cfg.URL == "" {
		return nil
	}
	c := &Checker{Store: st, Config: cfg, Log: log}
	go c.Loop(ctx)
	return nil
}

// Checker evaluates hosts and publishes transitions.
type Checker struct {
	Store    *store.Store
	Config   Config
	Log      io.Writer
	Now      func() time.Time
	Interval time.Duration
	Send     func(context.Context, Message) error
}

// Loop checks once, then every 15 minutes, and returns when ctx is cancelled.
func (c *Checker) Loop(ctx context.Context) {
	c.Tick(ctx)
	every := c.Interval
	if every <= 0 {
		every = interval
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.Tick(ctx)
		}
	}
}

type change struct {
	HostID  int64
	Kind    string
	Firing  bool
	Message Message
}

// Tick publishes each transition. A failed send leaves that condition unchanged.
func (c *Checker) Tick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	hosts, err := c.Store.AlertHosts(ctx, now)
	if err != nil {
		c.logf("spm-server: ntfy: %s", err)
		return
	}
	firing, err := c.Store.AlertFiring(ctx)
	if err != nil {
		c.logf("spm-server: ntfy: %s", err)
		return
	}
	for _, ch := range evaluate(hosts, firing, now, c.Config.Stale, c.Config.Patch) {
		if ctx.Err() != nil {
			return
		}
		if err := c.send(ctx, ch.Message); err != nil {
			c.logf("spm-server: ntfy: %s", err)
			continue
		}
		if err := c.Store.SetAlert(ctx, ch.HostID, ch.Kind, ch.Firing); err != nil {
			c.logf("spm-server: ntfy: save state: %s", err)
		}
	}
}

func (c *Checker) send(ctx context.Context, msg Message) error {
	if c.Send != nil {
		return c.Send(ctx, msg)
	}
	return Publish(ctx, c.Config, msg)
}

func (c *Checker) logf(format string, args ...any) {
	if c.Log == nil {
		return
	}
	fmt.Fprintf(c.Log, format+"\n", args...)
}

func evaluate(hosts []store.AlertHost, firing map[store.AlertID]bool, now time.Time, stale, patch time.Duration) []change {
	var out []change
	for _, h := range hosts {
		if h.LastSeen.IsZero() {
			continue
		}
		name := hostLabel(h.Name, h.Hostname)
		out = append(out, transition(h, firing, store.AlertStale, !h.LastSeen.After(now.Add(-stale)), func(on bool) Message {
			if on {
				return Message{
					Title:    "spm: " + name + " stopped reporting",
					Priority: "high",
					Tags:     "warning",
					Body:     fmt.Sprintf("%s hasn't reported in %s", name, age(now.Sub(h.LastSeen))),
				}
			}
			return Message{
				Title:    "spm: " + name + " reporting",
				Priority: "default",
				Tags:     "white_check_mark",
				Body:     name + " is reporting again",
			}
		})...)
		n, oldest, late := securityLate(h.SecuritySince, now, patch)
		out = append(out, transition(h, firing, store.AlertPatch, late, func(on bool) Message {
			if on {
				noun := "security updates"
				if n == 1 {
					noun = "security update"
				}
				return Message{
					Title:    "spm: " + name + " not patching",
					Priority: "high",
					Tags:     "package",
					Body:     fmt.Sprintf("%s has %d %s pending for %s", name, n, noun, age(oldest)),
				}
			}
			return Message{
				Title:    "spm: " + name + " patching",
				Priority: "default",
				Tags:     "white_check_mark",
				Body:     name + " has no overdue security updates",
			}
		})...)
	}
	return out
}

func transition(h store.AlertHost, firing map[store.AlertID]bool, kind string, trouble bool, msg func(bool) Message) []change {
	id := store.AlertID{HostID: h.ID, Kind: kind}
	if trouble == firing[id] {
		return nil
	}
	return []change{{HostID: h.ID, Kind: kind, Firing: trouble, Message: msg(trouble)}}
}

func securityLate(since []time.Time, now time.Time, limit time.Duration) (n int, oldest time.Duration, late bool) {
	cutoff := now.Add(-limit)
	for _, t := range since {
		if t.IsZero() || !t.Before(cutoff) {
			continue
		}
		n++
		if d := now.Sub(t); d > oldest {
			oldest = d
		}
	}
	return n, oldest, n > 0
}

func hostLabel(name, hostname string) string {
	s := strings.TrimSpace(hostname)
	if s == "" {
		s = name
	}
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func age(d time.Duration) string {
	if d < time.Hour {
		return "1h"
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	days := int(d / (24 * time.Hour))
	if days == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", days)
}

// Publish POSTs a plain-text message. The token is sent as a bearer header
// and is never included in the error text.
func Publish(ctx context.Context, cfg Config, msg Message) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, strings.NewReader(msg.Body))
	if err != nil {
		return errors.New("ntfy: bad request")
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", msg.Title)
	req.Header.Set("Priority", msg.Priority)
	req.Header.Set("Tags", msg.Tags)
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("ntfy redirect is not https")
			}
			if len(via) >= 3 {
				return errors.New("ntfy: too many redirects")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("ntfy: request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy: status %d", resp.StatusCode)
	}
	return nil
}
