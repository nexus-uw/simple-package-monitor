// Package vuln enriches pending security updates on spm-server with
// severity data from OSV.dev and the CISA Known Exploited Vulnerabilities
// catalog. Agents stay offline apart from pushing reports.
//
// OSV.dev indexes Debian and Ubuntu vulnerabilities by source package, while
// reports carry binary package names. Binary names are mapped to source
// names with the distribution's own Packages indexes, cached in SQLite.
package vuln

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/lifecycle"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

// Production feed URLs. They are always https.
const (
	DefaultOSVURL    = "https://api.osv.dev"
	DefaultKEVURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultDebianURL = "https://deb.debian.org/debian"
	DefaultUbuntuURL = "https://archive.ubuntu.com/ubuntu"
	DefaultPortsURL  = "https://ports.ubuntu.com/ubuntu-ports"
)

const (
	// PackageTTL is how long a cached package vulnerability summary stays fresh.
	PackageTTL = 6 * time.Hour
	// KEVTTL is how long the cached CISA KEV catalog stays fresh.
	KEVTTL = 24 * time.Hour
	// Interval is how often the background loop checks for work.
	Interval = time.Hour

	maxOSVBytes   = 32 << 20
	maxKEVBytes   = 10 << 20
	maxIndexBytes = 64 << 20
	maxIndexPlain = 512 << 20
	httpTimeout   = 60 * time.Second
)

// Options configures a Syncer. Empty URLs use the production https feeds.
// Tests set them to local httptest servers.
type Options struct {
	OSVURL    string
	KEVURL    string
	DebianURL string
	UbuntuURL string
	PortsURL  string
	Client    *http.Client
	Log       io.Writer
	Now       func() time.Time
}

// Syncer refreshes cached vulnerability data.
type Syncer struct {
	st   *store.Store
	opts Options
}

// New returns a Syncer.
func New(st *store.Store, opts Options) *Syncer {
	if opts.OSVURL == "" {
		opts.OSVURL = DefaultOSVURL
	}
	if opts.KEVURL == "" {
		opts.KEVURL = DefaultKEVURL
	}
	if opts.DebianURL == "" {
		opts.DebianURL = DefaultDebianURL
	}
	if opts.UbuntuURL == "" {
		opts.UbuntuURL = DefaultUbuntuURL
	}
	if opts.PortsURL == "" {
		opts.PortsURL = DefaultPortsURL
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: httpTimeout}
	}
	if opts.Log == nil {
		opts.Log = io.Discard
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	opts.OSVURL = strings.TrimRight(opts.OSVURL, "/")
	opts.DebianURL = strings.TrimRight(opts.DebianURL, "/")
	opts.UbuntuURL = strings.TrimRight(opts.UbuntuURL, "/")
	opts.PortsURL = strings.TrimRight(opts.PortsURL, "/")
	return &Syncer{st: st, opts: opts}
}

// Enabled reports whether SPM_VULN_SYNC turns feed sync on. It is on unless
// the value is 0, false, off, no, or disabled.
func Enabled(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "1", "true", "on", "yes", "enabled":
		return true, nil
	case "0", "false", "off", "no", "disabled":
		return false, nil
	}
	return false, fmt.Errorf("SPM_VULN_SYNC must be on or off")
}

// Start runs the sync loop in the background until ctx is done. The first
// run happens right away. Failures are logged and retried on the next tick.
func Start(ctx context.Context, st *store.Store, log io.Writer) {
	s := New(st, Options{Log: log})
	go func() {
		t := time.NewTicker(Interval)
		defer t.Stop()
		for {
			s.RunOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// RunOnce refreshes the KEV catalog when it is older than KEVTTL, then
// queries OSV.dev for pending security packages whose cached data is
// missing or older than PackageTTL. Errors are logged, never returned to
// callers of the server.
func (s *Syncer) RunOnce(ctx context.Context) {
	now := s.opts.Now().UTC()
	kevChanged := false
	last, err := s.st.VulnSynced(ctx, "kev")
	if err != nil {
		s.logf("vuln: read kev sync time: %s", err)
	} else if last.IsZero() || now.Sub(last) >= KEVTTL {
		if err := s.syncKEV(ctx, now); err != nil {
			if ctx.Err() == nil {
				s.logf("vuln: cisa kev: %s", err)
			}
		} else {
			kevChanged = true
		}
	}
	if err := s.syncPackages(ctx, now); err != nil && ctx.Err() == nil {
		s.logf("vuln: osv: %s", err)
	}
	if kevChanged {
		if _, err := s.st.ApplyKEV(ctx); err != nil {
			s.logf("vuln: apply kev: %s", err)
		}
	}
}

func (s *Syncer) logf(format string, args ...any) {
	fmt.Fprintf(s.opts.Log, "spm-server: "+format+"\n", args...)
}

type target struct {
	eco       string
	name      string
	version   string
	candidate string
	codename  string
	osID      string
	osVersion string
	arches    map[string]bool
}

func (s *Syncer) syncPackages(ctx context.Context, now time.Time) error {
	pending, err := s.st.ListPendingSecurity(ctx)
	if err != nil {
		return err
	}
	fetched, err := s.st.PkgVulnFetched(ctx)
	if err != nil {
		return err
	}
	targets := map[[3]string]*target{}
	var order [][3]string
	for _, p := range pending {
		eco := store.Ecosystem(p.OSID, p.OSVersionID)
		if eco == "" || p.Name == "" {
			continue
		}
		k := [3]string{eco, p.Name, p.InstalledVersion}
		t, ok := targets[k]
		if !ok {
			t = &target{eco: eco, name: p.Name, version: p.InstalledVersion, candidate: p.CandidateVersion, codename: p.OSCodename,
				osID: p.OSID, osVersion: p.OSVersionID, arches: map[string]bool{}}
			targets[k] = t
			order = append(order, k)
		}
		if p.OSCodename != "" {
			t.codename = p.OSCodename
		}
		if p.CandidateVersion != t.candidate {
			// Hosts disagree on the candidate; skip candidate filtering.
			t.candidate = ""
		}
		t.arches[indexArch(p.Arch)] = true
	}
	var due []*target
	for _, k := range order {
		if at, ok := fetched[k]; ok && now.Sub(at) < PackageTTL {
			continue
		}
		due = append(due, targets[k])
	}
	if len(due) == 0 {
		return nil
	}
	kev, err := s.st.KEVSet(ctx)
	if err != nil {
		return err
	}
	sources, err := s.resolveSources(ctx, due, now)
	if err != nil {
		return err
	}
	// Group by the OSV query: one query per (ecosystem, source, version).
	type qkey struct{ eco, source, version, candidate string }
	groups := map[qkey][]*target{}
	var qorder []qkey
	for _, t := range due {
		src := t.name
		if m, ok := sources[t.eco]; ok {
			if v, ok := m[t.name]; ok && v != "" {
				src = v
			}
		}
		q := qkey{t.eco, src, t.version, t.candidate}
		if _, ok := groups[q]; !ok {
			qorder = append(qorder, q)
		}
		groups[q] = append(groups[q], t)
	}
	var firstErr error
	failures := 0
	for _, q := range qorder {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		records, err := s.queryOSV(ctx, q.eco, q.source, q.version)
		if err == nil {
			records = s.fixedByCandidate(ctx, q.eco, q.source, groups[q], records)
		}
		if err != nil {
			failures++
			if firstErr == nil {
				firstErr = fmt.Errorf("%s %s %s: %w", q.eco, q.source, q.version, err)
			}
			continue
		}
		sum := Summarize(q.eco, records, kev)
		for _, t := range groups[q] {
			err := s.st.SavePkgVuln(ctx, store.PkgVuln{
				Ecosystem: t.eco, PkgName: t.name, InstalledVersion: t.version,
				MaxSeverity: sum.MaxSeverity, KEV: sum.KEV, CVEs: sum.CVEs, FetchedAt: now,
			})
			if err != nil {
				return err
			}
		}
	}
	if firstErr != nil {
		return fmt.Errorf("%d of %d queries failed: %w", failures, len(qorder), firstErr)
	}
	return nil
}

func indexArch(arch string) string {
	arch = strings.TrimSpace(arch)
	if arch == "" || arch == "all" {
		return "amd64"
	}
	return arch
}

// resolveSources returns binary-to-source maps per ecosystem, downloading
// distribution package indexes only for names not cached yet.
func (s *Syncer) resolveSources(ctx context.Context, due []*target, now time.Time) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	type idxKey struct{ eco, arch string }
	missing := map[idxKey]map[string]bool{}
	for _, t := range due {
		m, ok := out[t.eco]
		if !ok {
			var err error
			m, err = s.st.PkgSources(ctx, t.eco)
			if err != nil {
				return nil, err
			}
			out[t.eco] = m
		}
		if _, ok := m[t.name]; ok {
			continue
		}
		for arch := range t.arches {
			k := idxKey{t.eco, arch}
			if missing[k] == nil {
				missing[k] = map[string]bool{}
			}
			missing[k][t.name] = true
		}
	}
	keys := make([]idxKey, 0, len(missing))
	for k := range missing {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].eco != keys[j].eco {
			return keys[i].eco < keys[j].eco
		}
		return keys[i].arch < keys[j].arch
	})
	for _, k := range keys {
		want := missing[k]
		var sample *target
		for _, t := range due {
			if t.eco == k.eco {
				sample = t
				break
			}
		}
		found, err := s.fetchSources(ctx, sample, k.arch, want)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Fall back to querying OSV with the binary name.
			s.logf("vuln: source packages for %s %s: %s", k.eco, k.arch, err)
		}
		if len(found) > 0 {
			if err := s.st.SavePkgSources(ctx, k.eco, found, now); err != nil {
				return nil, err
			}
			for n, src := range found {
				out[k.eco][n] = src
			}
		}
	}
	return out, nil
}

func codenameFor(t *target) string {
	c := strings.ToLower(strings.TrimSpace(t.codename))
	if c == "" {
		c = lifecycle.Codename(t.osID, t.osVersion)
	}
	return c
}

// fetch reads url with a size limit. Production URLs are https; redirects
// from https to plain http are refused.
func (s *Syncer) fetch(ctx context.Context, method, url string, body io.Reader, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "spm-server")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *s.opts.Client
	prev := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to %s", req.URL.Scheme)
		}
		if prev != nil {
			return prev(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", redactURL(url), resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: response larger than %d bytes", redactURL(url), limit)
	}
	return b, nil
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "feed"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// fixedByCandidate keeps the records that affect the installed version but
// no longer affect the candidate version, i.e. the vulnerabilities the
// pending update fixes. OSV lists every vulnerability that ever affected a
// package version, including ones the distribution chose not to fix, so the
// unfiltered list overstates the update. If hosts disagree on the candidate
// or the candidate query fails, the installed-version records are kept.
func (s *Syncer) fixedByCandidate(ctx context.Context, eco, source string, ts []*target, installed []Record) []Record {
	candidate := ""
	for _, t := range ts {
		if t.candidate == "" {
			return installed
		}
		if candidate == "" {
			candidate = t.candidate
		} else if candidate != t.candidate {
			return installed
		}
	}
	if candidate == "" || candidate == ts[0].version {
		return installed
	}
	fixed, err := s.queryOSV(ctx, eco, source, candidate)
	if err != nil {
		if ctx.Err() == nil {
			s.logf("vuln: osv candidate %s %s %s: %s", eco, source, candidate, err)
		}
		return installed
	}
	still := make(map[string]bool, len(fixed))
	for _, r := range fixed {
		still[r.ID] = true
	}
	out := make([]Record, 0, len(installed))
	for _, r := range installed {
		if !still[r.ID] {
			out = append(out, r)
		}
	}
	return out
}
