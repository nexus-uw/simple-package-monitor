// Package readapi implements the shared read-only query layer, the /api/v1/
// read-only JSON API, and the optional /mcp Streamable HTTP endpoint.
package readapi

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/lifecycle"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/semver"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

const (
	DefaultLimit = 100
	MaxLimit     = 500
	DefaultDays  = 90
	MaxDays      = 90
)

// ErrBadInput means a caller supplied an invalid query parameter or tool argument.
var ErrBadInput = errors.New("invalid input")

// Service exposes the shared read-only queries used by both the JSON API and
// the MCP tools.
type Service struct {
	st     *store.Store
	status func(string) string
	// fleetLatest, when set, makes version_status follow the UI rule: when
	// SPM_LATEST_AGENT_VERSION is unset, the newest agent version any host
	// reports counts as latest if it is newer than the server's own version.
	fleetLatest *FleetLatestPolicy
	now         func() time.Time
}

// FleetLatestPolicy is the agent version policy used with the fleet-max
// fallback. It mirrors the policy the UI reports against.
type FleetLatestPolicy struct {
	Latest         string
	Min            string
	LatestExplicit bool
}

// UseFleetLatest makes version_status use pol with the fleet-max fallback
// instead of the Status function passed to NewService.
func (s *Service) UseFleetLatest(pol FleetLatestPolicy) {
	s.fleetLatest = &pol
}

// effectiveLatest returns the agent version treated as latest. An explicit
// SPM_LATEST_AGENT_VERSION is used as is. Otherwise it is the newer of
// Latest and the newest valid version reported by any host in fleet.
func (p FleetLatestPolicy) effectiveLatest(fleet []store.FleetHost) string {
	latest := p.Latest
	if p.LatestExplicit || latest == "" || !semver.Valid(latest) {
		return latest
	}
	for _, h := range fleet {
		v := h.AgentVersion
		if v == "" || !semver.Valid(v) {
			continue
		}
		if c, err := semver.Compare(v, latest); err == nil && c > 0 {
			latest = v
		}
	}
	return latest
}

// statusFor returns "", "outdated", or "unsupported" for version.
// Unsupported wins over outdated.
func (p FleetLatestPolicy) statusFor(version, latest string) string {
	if version == "" || !semver.Valid(version) {
		return ""
	}
	if p.Min != "" {
		if c, err := semver.Compare(version, p.Min); err == nil && c < 0 {
			return "unsupported"
		}
	}
	if latest != "" {
		if c, err := semver.Compare(version, latest); err == nil && c < 0 {
			return "outdated"
		}
	}
	return ""
}

// fleetVersions loads the fleet when the fleet-max fallback can apply.
func (s *Service) fleetVersions(ctx context.Context) ([]store.FleetHost, error) {
	if s.fleetLatest == nil || s.fleetLatest.LatestExplicit {
		return nil, nil
	}
	return s.st.ListFleet(ctx)
}

// versionStatus returns the version status for one agent version. fleet is
// the fleet loaded by fleetVersions (nil when not needed).
func (s *Service) versionStatus(version string, fleet []store.FleetHost) string {
	if version == "" {
		return ""
	}
	if s.fleetLatest != nil {
		p := *s.fleetLatest
		return p.statusFor(version, p.effectiveLatest(fleet))
	}
	if s.status != nil {
		return s.status(version)
	}
	return ""
}

// NewService creates a shared read-only query service.
// status returns "", "outdated", or "unsupported" for an agent version.
func NewService(st *store.Store, status func(string) string) *Service {
	return &Service{
		st:     st,
		status: status,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// Summary is the fleet-wide overview returned by FleetSummary.
type Summary struct {
	Hosts             int    `json:"hosts"`
	SecurityHosts     int    `json:"security_hosts"`
	KEVHosts          int    `json:"kev_hosts"`
	RebootHosts       int    `json:"reboot_hosts"`
	StaleHosts        int    `json:"stale_hosts"`
	PendingHosts      int    `json:"pending_hosts"`
	OutdatedAgents    int    `json:"outdated_agents"`
	UnsupportedAgents int    `json:"unsupported_agents"`
	GeneratedAt       string `json:"generated_at"`
}

// HostFilter narrows ListHosts results.
type HostFilter struct {
	Stale    *bool
	Security *bool
	Reboot   *bool
	KEV      *bool
	Limit    int
}

// OSDetails describes a host's OS release and lifecycle assessment.
type OSDetails struct {
	PrettyName       string `json:"pretty_name"`
	ID               string `json:"id"`
	VersionID        string `json:"version_id"`
	VersionCodename  string `json:"version_codename"`
	LifecycleStatus  string `json:"lifecycle_status"`
	LifecycleSummary string `json:"lifecycle_summary"`
	UpgradeTarget    string `json:"upgrade_target,omitempty"`
}

// HostSummary is one host in ListHosts and the base of HostDetail.
type HostSummary struct {
	Name           string    `json:"name"`
	Hostname       string    `json:"hostname"`
	OS             OSDetails `json:"os"`
	Environment    string    `json:"environment"`
	Virtualization string    `json:"virtualization"`
	PendingCount   int       `json:"pending_count"`
	SecurityCount  int       `json:"security_count"`
	KEVCount       int       `json:"kev_count"`
	MaxSeverity    string    `json:"max_severity"`
	Reboot         bool      `json:"reboot"`
	LastSeen       string    `json:"last_seen,omitempty"`
	Stale          bool      `json:"stale"`
	State          string    `json:"state"`
	AgentVersion   string    `json:"agent_version"`
	VersionStatus  string    `json:"version_status"`
	Unattended     string    `json:"unattended"`
}

// HostList is the response of ListHosts.
type HostList struct {
	Hosts []HostSummary `json:"hosts"`
	Total int           `json:"total"`
}

// Package is one pending package on a host.
type Package struct {
	Name       string   `json:"name"`
	Installed  string   `json:"installed"`
	Candidate  string   `json:"candidate"`
	Security   bool     `json:"security"`
	HeldBack   bool     `json:"held_back"`
	HoldReason string   `json:"hold_reason,omitempty"`
	Severity   string   `json:"severity,omitempty"`
	KEV        bool     `json:"kev"`
	CVEs       []string `json:"cves,omitempty"`
}

// HostDetail is one host plus its pending packages.
type HostDetail struct {
	HostSummary
	Packages []Package `json:"packages"`
}

// PendingSecurityItem is one pending security update across the fleet.
type PendingSecurityItem struct {
	Host      string   `json:"host"`
	Package   string   `json:"package"`
	Installed string   `json:"installed"`
	Candidate string   `json:"candidate"`
	FirstSeen string   `json:"first_seen,omitempty"`
	Severity  string   `json:"severity,omitempty"`
	KEV       bool     `json:"kev"`
	CVEs      []string `json:"cves,omitempty"`
}

// PendingSecurityList is the response of ListPendingSecurity.
type PendingSecurityList struct {
	Updates []PendingSecurityItem `json:"updates"`
	Total   int                   `json:"total"`
}

// TrendRow is one UTC day of fleet or host patching metrics.
type TrendRow struct {
	Date              string  `json:"date"`
	Pending           int     `json:"pending"`
	Security          int     `json:"security"`
	FullyPatchedShare float64 `json:"fully_patched_share"`
	Reboot            int     `json:"reboot"`
	Stale             int     `json:"stale"`
}

// TrendsResult is the response of GetTrends.
type TrendsResult struct {
	Days                int        `json:"days"`
	Host                string     `json:"host,omitempty"`
	Rows                []TrendRow `json:"rows"`
	MedianDays          *float64   `json:"median_days,omitempty"`
	P90Days             *float64   `json:"p90_days,omitempty"`
	OpenSecurityUpdates int        `json:"open_security_updates"`
}

// FleetSummary returns fleet-wide counts across all active hosts.
func (s *Service) FleetSummary(ctx context.Context) (Summary, error) {
	hosts, err := s.allHosts(ctx)
	if err != nil {
		return Summary{}, err
	}
	now := s.now().UTC()
	out := Summary{
		Hosts:       len(hosts),
		GeneratedAt: now.Format(time.RFC3339),
	}
	for _, h := range hosts {
		if h.SecurityCount > 0 {
			out.SecurityHosts++
		}
		if h.KEVCount > 0 {
			out.KEVHosts++
		}
		if h.Reboot {
			out.RebootHosts++
		}
		if h.State == "pending" {
			out.PendingHosts++
		} else if h.Stale {
			out.StaleHosts++
		}
		switch h.VersionStatus {
		case "outdated":
			out.OutdatedAgents++
		case "unsupported":
			out.UnsupportedAgents++
		}
	}
	return out, nil
}

// ListHosts returns active hosts matching filter, ordered worst-first.
func (s *Service) ListHosts(ctx context.Context, filter HostFilter) (HostList, error) {
	limit, err := normalizeLimit(filter.Limit)
	if err != nil {
		return HostList{}, err
	}
	hosts, err := s.allHosts(ctx)
	if err != nil {
		return HostList{}, err
	}
	filtered := make([]HostSummary, 0, len(hosts))
	for _, h := range hosts {
		if filter.Stale != nil && h.Stale != *filter.Stale {
			continue
		}
		if filter.Security != nil && (h.SecurityCount > 0) != *filter.Security {
			continue
		}
		if filter.Reboot != nil && h.Reboot != *filter.Reboot {
			continue
		}
		if filter.KEV != nil && (h.KEVCount > 0) != *filter.KEV {
			continue
		}
		filtered = append(filtered, h)
	}
	total := len(filtered)
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return HostList{Hosts: filtered, Total: total}, nil
}

// GetHost returns one active host (by name or unambiguous hostname) and its
// pending packages.
func (s *Service) GetHost(ctx context.Context, host string) (HostDetail, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return HostDetail{}, fmt.Errorf("%w: host is required", ErrBadInput)
	}
	name, err := s.st.ResolveHostName(ctx, host)
	if err != nil {
		return HostDetail{}, err
	}
	v, err := s.st.HostViewByName(ctx, name)
	if err != nil {
		return HostDetail{}, err
	}
	now := s.now().UTC()
	stale, state, lastSeen := hostTiming(v.LastSeen, now)
	fleet, err := s.fleetVersions(ctx)
	if err != nil {
		return HostDetail{}, err
	}
	verStatus := s.versionStatus(v.AgentVersion, fleet)
	pkgs := make([]Package, 0, len(v.Packages))
	var secCount, kevCount int
	var maxSev string
	for _, p := range v.Packages {
		sec := p.Security && p.Installed != ""
		holdReason := report.EffectiveHoldReason(p.Installed, p.HeldBack, p.HoldReason)
		if sec {
			secCount++
			if p.KEV {
				kevCount++
			}
			if store.SeverityRank(p.Severity) > store.SeverityRank(maxSev) {
				maxSev = p.Severity
			}
		}
		pkgs = append(pkgs, Package{
			Name:       p.Name,
			Installed:  p.Installed,
			Candidate:  p.Candidate,
			Security:   sec,
			HeldBack:   p.HeldBack,
			HoldReason: holdReason,
			Severity:   p.Severity,
			KEV:        p.KEV,
			CVEs:       cveIDs(p.CVEs),
		})
	}
	unattended := ""
	if v.UUKnown {
		if !v.UUInstalled {
			unattended = "not installed"
		} else if !v.UUEnabled {
			unattended = "off"
		}
	}
	pretty := v.OSPretty
	if pretty == "" {
		pretty = v.OS
	}
	return HostDetail{
		HostSummary: HostSummary{
			Name:           v.Name,
			Hostname:       v.Hostname,
			OS:             buildOSDetails(v.OSInfo, pretty, now),
			Environment:    v.Environment,
			Virtualization: v.Virtualization,
			PendingCount:   len(v.Packages),
			SecurityCount:  secCount,
			KEVCount:       kevCount,
			MaxSeverity:    maxSev,
			Reboot:         v.Reboot,
			LastSeen:       lastSeen,
			Stale:          stale,
			State:          state,
			AgentVersion:   v.AgentVersion,
			VersionStatus:  verStatus,
			Unattended:     unattended,
		},
		Packages: pkgs,
	}, nil
}

// ListPendingSecurity returns pending security updates across all active hosts,
// ordered worst-first (KEV, severity, oldest first_seen).
func (s *Service) ListPendingSecurity(ctx context.Context, limit int) (PendingSecurityList, error) {
	lim, err := normalizeLimit(limit)
	if err != nil {
		return PendingSecurityList{}, err
	}
	all, err := s.st.ListPendingSecurityUpdates(ctx)
	if err != nil {
		return PendingSecurityList{}, err
	}
	total := len(all)
	if len(all) > lim {
		all = all[:lim]
	}
	out := make([]PendingSecurityItem, 0, len(all))
	for _, u := range all {
		firstSeen := ""
		if !u.FirstSeen.IsZero() {
			firstSeen = u.FirstSeen.UTC().Format(time.RFC3339)
		}
		out = append(out, PendingSecurityItem{
			Host:      u.Host,
			Package:   u.Package,
			Installed: u.Installed,
			Candidate: u.Candidate,
			FirstSeen: firstSeen,
			Severity:  u.Severity,
			KEV:       u.KEV,
			CVEs:      cveIDs(u.CVEs),
		})
	}
	return PendingSecurityList{Updates: out, Total: total}, nil
}

// GetTrends returns daily rollup rows and time-to-patch percentiles for the
// fleet or a single host.
func (s *Service) GetTrends(ctx context.Context, days int, host string) (TrendsResult, error) {
	if days == 0 {
		days = DefaultDays
	}
	if days < 1 || days > MaxDays {
		return TrendsResult{}, fmt.Errorf("%w: days must be between 1 and %d", ErrBadInput, MaxDays)
	}
	host = strings.TrimSpace(host)
	resolvedHost := ""
	if host != "" {
		name, err := s.st.ResolveHostName(ctx, host)
		if err != nil {
			return TrendsResult{}, err
		}
		resolvedHost = name
	}
	now := s.now().UTC()
	since := now.Truncate(24*time.Hour).AddDate(0, 0, -(days - 1))
	trendDays, err := s.st.TrendDays(ctx, since, resolvedHost)
	if err != nil {
		return TrendsResult{}, err
	}
	samples, open, err := s.st.SecurityPatchTimes(ctx, since, resolvedHost)
	if err != nil {
		return TrendsResult{}, err
	}
	rows := make([]TrendRow, 0, len(trendDays))
	for _, d := range trendDays {
		share := 0.0
		if d.Hosts > 0 {
			share = round2(float64(d.Patched) / float64(d.Hosts))
		}
		rows = append(rows, TrendRow{
			Date:              d.Day,
			Pending:           d.Pending,
			Security:          d.Security,
			FullyPatchedShare: share,
			Reboot:            d.Reboot,
			Stale:             d.Stale,
		})
	}
	res := TrendsResult{
		Days:                days,
		Host:                resolvedHost,
		Rows:                rows,
		OpenSecurityUpdates: open,
	}
	if len(samples) > 0 {
		cp := append([]float64(nil), samples...)
		sort.Float64s(cp)
		med := round2(median(cp))
		p90v := round2(p90(cp))
		res.MedianDays = &med
		res.P90Days = &p90v
	}
	return res, nil
}

func (s *Service) allHosts(ctx context.Context) ([]HostSummary, error) {
	fleet, err := s.st.ListFleet(ctx)
	if err != nil {
		return nil, err
	}
	reboots, err := s.st.LatestRebootByHost(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	out := make([]HostSummary, 0, len(fleet))
	for _, h := range fleet {
		stale, state, lastSeen := hostTiming(h.LastSeen, now)
		verStatus := s.versionStatus(h.AgentVersion, fleet)
		maxSev := ""
		if h.Security > 0 {
			maxSev = h.MaxSeverity
		}
		out = append(out, HostSummary{
			Name:           h.Name,
			Hostname:       h.Hostname,
			OS:             buildOSDetails(h.OSInfo, h.OSPretty, now),
			Environment:    h.Environment,
			Virtualization: h.Virtualization,
			PendingCount:   h.Pending,
			SecurityCount:  h.Security,
			KEVCount:       h.KEVCount,
			MaxSeverity:    maxSev,
			Reboot:         reboots[h.Name],
			LastSeen:       lastSeen,
			Stale:          stale,
			State:          state,
			AgentVersion:   h.AgentVersion,
			VersionStatus:  verStatus,
			Unattended:     h.Unattended,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.KEVCount != b.KEVCount {
			return a.KEVCount > b.KEVCount
		}
		ra, rb := store.SeverityRank(a.MaxSeverity), store.SeverityRank(b.MaxSeverity)
		if ra != rb {
			return ra > rb
		}
		if a.SecurityCount != b.SecurityCount {
			return a.SecurityCount > b.SecurityCount
		}
		if a.PendingCount != b.PendingCount {
			return a.PendingCount > b.PendingCount
		}
		if a.Stale != b.Stale {
			return a.Stale
		}
		return a.Name < b.Name
	})
	return out, nil
}

func buildOSDetails(info store.OSInfo, pretty string, now time.Time) OSDetails {
	if pretty == "" {
		pretty = strings.TrimSpace(info.OSID + " " + info.OSVersionID)
	}
	a := lifecycle.Evaluate(info.OSID, info.OSVersionID, info.OSCodename, pretty, now)
	return OSDetails{
		PrettyName:       pretty,
		ID:               info.OSID,
		VersionID:        info.OSVersionID,
		VersionCodename:  info.OSCodename,
		LifecycleStatus:  a.Status,
		LifecycleSummary: a.Summary,
		UpgradeTarget:    a.UpgradeTarget,
	}
}

func hostTiming(last time.Time, now time.Time) (stale bool, state string, lastSeen string) {
	if last.IsZero() {
		return false, "pending", ""
	}
	lastSeen = last.UTC().Format(time.RFC3339)
	if !last.After(now.Add(-store.StaleAfter)) {
		return true, "stale", lastSeen
	}
	return false, "ok", lastSeen
}

func normalizeLimit(limit int) (int, error) {
	if limit == 0 {
		return DefaultLimit, nil
	}
	if limit < 0 {
		return 0, fmt.Errorf("%w: limit must be positive", ErrBadInput)
	}
	if limit > MaxLimit {
		return MaxLimit, nil
	}
	return limit, nil
}

func cveIDs(list []store.VulnCVE) []string {
	if len(list) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, c := range list {
		id := strings.TrimSpace(c.CVE)
		if id == "" {
			id = strings.TrimSpace(c.ID)
		}
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func median(sorted []float64) float64 {
	n := len(sorted)
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

func p90(sorted []float64) float64 {
	n := len(sorted)
	i := int(math.Ceil(0.9*float64(n))) - 1
	if i < 0 {
		i = 0
	}
	if i >= n {
		i = n - 1
	}
	return sorted[i]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
