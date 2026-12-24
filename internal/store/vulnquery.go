package store

import (
	"context"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

// HostPkg is one pending package on the host detail page, with cached
// vulnerability data when the package is a security update.
type HostPkg struct {
	Name       string
	Arch       string
	Installed  string
	Candidate  string
	Security   bool
	HeldBack   bool
	HoldReason string
	// Severity is critical, high, medium, low, or unknown once the package
	// has been checked. Empty means not checked, or not a security update.
	Severity string
	KEV      bool
	CVEs     []VulnCVE
	// Checked is when the vulnerability data was fetched. Zero if never.
	Checked time.Time
}

type vulnKey struct {
	eco, name, version string
}

func (s *Store) loadPkgVulns(ctx context.Context) (map[vulnKey]PkgVuln, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT ecosystem, pkg_name, installed_version, max_severity, kev, cves_json, fetched_at
		FROM pkg_vulns`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[vulnKey]PkgVuln{}
	for rows.Next() {
		var v PkgVuln
		var kev int
		var raw string
		var at int64
		if err := rows.Scan(&v.Ecosystem, &v.PkgName, &v.InstalledVersion, &v.MaxSeverity, &kev, &raw, &at); err != nil {
			return nil, err
		}
		v.KEV = kev != 0
		v.CVEs = decodeCVEs(raw)
		v.FetchedAt = time.UnixMilli(at).UTC()
		out[vulnKey{v.Ecosystem, v.PkgName, v.InstalledVersion}] = v
	}
	return out, rows.Err()
}

// enrichFleet attaches vulnerability data for each host's pending security
// packages. It uses the same unattended-upgrades grace period as the
// security count, so a package that is not counted is not flagged either.
func (s *Store) enrichFleet(ctx context.Context, hosts []FleetHost) error {
	vulns, err := s.loadPkgVulns(ctx)
	if err != nil || len(vulns) == 0 {
		return err
	}
	cutoff := time.Now().UTC().Add(-UnattendedGrace).UnixMilli()
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.name, h.os_id, h.os_version_id, p.name, p.installed
		FROM packages p
		JOIN hosts h ON h.id = p.host_id
		WHERE p.security != 0 AND p.installed != ''
		  AND NOT (
		    h.uu_known != 0 AND h.uu_installed != 0 AND h.uu_enabled != 0
		    AND p.first_seen > ?
		  )`, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	idx := map[string]int{}
	for i := range hosts {
		idx[hosts[i].Name] = i
	}
	for rows.Next() {
		var host, osID, osVer, name, installed string
		if err := rows.Scan(&host, &osID, &osVer, &name, &installed); err != nil {
			return err
		}
		i, ok := idx[host]
		if !ok {
			continue
		}
		v, ok := vulns[vulnKey{Ecosystem(osID, osVer), name, installed}]
		if !ok {
			continue
		}
		h := &hosts[i]
		h.Checked = true
		if SeverityRank(v.MaxSeverity) > SeverityRank(h.MaxSeverity) {
			h.MaxSeverity = v.MaxSeverity
		}
		switch v.MaxSeverity {
		case "critical":
			h.CriticalCount++
		case "high":
			h.HighCount++
		}
		if v.KEV {
			h.KEVCount++
		}
	}
	return rows.Err()
}

// hostPackages returns the pending packages of host id with cached
// vulnerability data attached to security packages.
func (s *Store) hostPackages(ctx context.Context, id int64, osID, osVer string) ([]HostPkg, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, arch, installed, candidate, security, held_back, hold_reason
		FROM packages WHERE host_id = ?
		ORDER BY
			CASE
				WHEN installed = '' OR hold_reason = 'new_dep' THEN 2
				WHEN held_back != 0 OR hold_reason IN ('kept_back', 'held', 'phased') THEN 1
				ELSE 0
			END ASC,
			CASE WHEN security != 0 AND installed != '' THEN 0 ELSE 1 END ASC,
			name, arch`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostPkg{}
	for rows.Next() {
		var p HostPkg
		var sec, held int
		var holdReason string
		if err := rows.Scan(&p.Name, &p.Arch, &p.Installed, &p.Candidate, &sec, &held, &holdReason); err != nil {
			return nil, err
		}
		p.Security = sec != 0 && p.Installed != ""
		p.HeldBack = held != 0
		p.HoldReason = report.EffectiveHoldReason(p.Installed, p.HeldBack, holdReason)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	eco := Ecosystem(osID, osVer)
	if eco == "" {
		return out, nil
	}
	vulns, err := s.loadPkgVulns(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		p := &out[i]
		if !p.Security {
			continue
		}
		v, ok := vulns[vulnKey{eco, p.Name, p.Installed}]
		if !ok {
			continue
		}
		p.Severity = v.MaxSeverity
		p.KEV = v.KEV
		p.CVEs = v.CVEs
		p.Checked = v.FetchedAt
	}
	return out, nil
}
