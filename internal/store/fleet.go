package store

import (
	"context"
	"database/sql"
	"time"
)

// FleetHost is one non-revoked host for the fleet page.
type FleetHost struct {
	Name         string
	Hostname     string
	AgentVersion string
	Pending      int
	Security     int
	LastSeen     time.Time
	// Unattended is "", "off", or "not installed".
	Unattended string
	// MaxSeverity is the highest known severity among pending security
	// packages: critical, high, medium, low, or unknown. Empty when none
	// of them has been checked.
	MaxSeverity string
	// CriticalCount and HighCount count pending security packages whose
	// highest severity is critical or high.
	CriticalCount int
	HighCount     int
	// KEVCount counts pending security packages with at least one CVE in
	// the CISA Known Exploited Vulnerabilities catalog.
	KEVCount int
	// Checked is true when at least one pending security package has
	// cached vulnerability data.
	Checked bool
	OSInfo
}

// ListFleet returns hosts that still have an active token.
// Pending and security counts come from the current package snapshot.
func (s *Store) ListFleet(ctx context.Context) ([]FleetHost, error) {
	cutoff := time.Now().UTC().Add(-UnattendedGrace).UnixMilli()
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.name, h.hostname, h.agent_version, h.last_seen,
		       (SELECT COUNT(*) FROM packages p WHERE p.host_id = h.id),
		       (SELECT COUNT(*) FROM packages p
		        WHERE p.host_id = h.id AND p.security != 0
		          AND NOT (
		            h.uu_known != 0 AND h.uu_installed != 0 AND h.uu_enabled != 0
		            AND p.first_seen > ?
		          )),
		       CASE
		         WHEN h.uu_known = 0 THEN ''
		         WHEN h.uu_installed = 0 THEN 'not installed'
		         WHEN h.uu_enabled = 0 THEN 'off'
		         ELSE ''
		       END,
		       h.os_id, h.os_version_id, h.os_version_codename, h.os_pretty_name,
		       h.host_environment, h.host_virtualization
		FROM hosts h
		WHERE EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		)`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FleetHost
	for rows.Next() {
		var h FleetHost
		var last sql.NullInt64
		if err := rows.Scan(&h.Name, &h.Hostname, &h.AgentVersion, &last, &h.Pending, &h.Security, &h.Unattended,
			&h.OSID, &h.OSVersionID, &h.OSCodename, &h.OSPretty, &h.Environment, &h.Virtualization); err != nil {
			return nil, err
		}
		if last.Valid {
			h.LastSeen = time.UnixMilli(last.Int64).UTC()
		}
		out = append(out, h)
	}
	if out == nil {
		out = []FleetHost{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.enrichFleet(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}
