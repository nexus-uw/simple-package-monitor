package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
)

// PendingSecurityUpdate is one pending security package on an active host,
// enriched with cached vulnerability data when available.
type PendingSecurityUpdate struct {
	Host      string
	Package   string
	Installed string
	Candidate string
	FirstSeen time.Time
	Severity  string
	KEV       bool
	CVEs      []VulnCVE
}

type reportMeta struct {
	reboot     bool
	errorCount int
}

func (s *Store) latestReportMetaByHost(ctx context.Context) (map[string]reportMeta, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.name, r.body
		FROM hosts h
		JOIN reports r ON r.id = (
			SELECT MAX(r2.id) FROM reports r2 WHERE r2.host_id = h.id
		)
		WHERE EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]reportMeta{}
	for rows.Next() {
		var name, body string
		if err := rows.Scan(&name, &body); err != nil {
			return nil, err
		}
		var doc struct {
			RebootRequired struct {
				Required bool `json:"required"`
			} `json:"reboot_required"`
			Errors []string `json:"errors"`
		}
		if json.Unmarshal([]byte(body), &doc) == nil {
			out[name] = reportMeta{
				reboot:     doc.RebootRequired.Required,
				errorCount: len(doc.Errors),
			}
		}
	}
	return out, rows.Err()
}

// LatestRebootByHost returns the latest reboot_required flag for each active
// host that has submitted at least one report.
func (s *Store) LatestRebootByHost(ctx context.Context) (map[string]bool, error) {
	meta, err := s.latestReportMetaByHost(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(meta))
	for name, m := range meta {
		out[name] = m.reboot
	}
	return out, nil
}

// ResolveHostName resolves a host identifier by exact active host name first,
// then by active hostname if unambiguous.
func (s *Store) ResolveHostName(ctx context.Context, hostOrHostname string) (string, error) {
	hostOrHostname = strings.TrimSpace(hostOrHostname)
	if hostOrHostname == "" {
		return "", ErrNotFound
	}
	var name string
	err := s.db.QueryRowContext(ctx, `
		SELECT h.name
		FROM hosts h
		WHERE h.name = ? AND EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		)`, hostOrHostname).Scan(&name)
	if err == nil {
		return name, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.name
		FROM hosts h
		WHERE h.hostname = ? AND EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		)
		LIMIT 2`, hostOrHostname)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var matches []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return "", err
		}
		matches = append(matches, n)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	switch len(matches) {
	case 0:
		return "", ErrNotFound
	case 1:
		return matches[0], nil
	default:
		return "", ErrAmbiguousHost
	}
}

// ListPendingSecurityUpdates returns pending security packages across all
// active hosts, enriched with cached vulnerability data and ordered worst-first
// (KEV, severity, oldest first_seen, host, package).
func (s *Store) ListPendingSecurityUpdates(ctx context.Context) ([]PendingSecurityUpdate, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.name, h.os_id, h.os_version_id, p.name, p.installed, p.candidate, p.first_seen
		FROM packages p
		JOIN hosts h ON h.id = p.host_id
		WHERE p.security != 0 AND p.installed != '' AND EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type item struct {
		upd   PendingSecurityUpdate
		osID  string
		osVer string
	}
	var items []item
	for rows.Next() {
		var it item
		var firstSeen int64
		if err := rows.Scan(&it.upd.Host, &it.osID, &it.osVer, &it.upd.Package, &it.upd.Installed, &it.upd.Candidate, &firstSeen); err != nil {
			return nil, err
		}
		if firstSeen > 0 {
			it.upd.FirstSeen = time.UnixMilli(firstSeen).UTC()
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	vulns, err := s.loadPkgVulns(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PendingSecurityUpdate, 0, len(items))
	for _, it := range items {
		eco := Ecosystem(it.osID, it.osVer)
		if eco != "" {
			if v, ok := vulns[vulnKey{eco, it.upd.Package, it.upd.Installed}]; ok {
				it.upd.Severity = v.MaxSeverity
				it.upd.KEV = v.KEV
				it.upd.CVEs = v.CVEs
			}
		}
		out = append(out, it.upd)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity)
		if ra != rb {
			return ra > rb
		}
		if !a.FirstSeen.Equal(b.FirstSeen) {
			if a.FirstSeen.IsZero() {
				return false
			}
			if b.FirstSeen.IsZero() {
				return true
			}
			return a.FirstSeen.Before(b.FirstSeen)
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Package < b.Package
	})
	return out, nil
}
