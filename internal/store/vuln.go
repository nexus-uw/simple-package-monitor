package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// VulnCVE is one vulnerability affecting a pending package, as stored in
// pkg_vulns.cves_json.
type VulnCVE struct {
	ID       string `json:"id"`
	CVE      string `json:"cve"`
	Severity string `json:"severity"`
	KEV      bool   `json:"kev"`
	URL      string `json:"url"`
}

// PkgVuln is the cached vulnerability summary for one pending package.
type PkgVuln struct {
	Ecosystem        string
	PkgName          string
	InstalledVersion string
	MaxSeverity      string
	KEV              bool
	CVEs             []VulnCVE
	FetchedAt        time.Time
}

// PendingPkg is one pending security package on an active host.
type PendingPkg struct {
	OSID             string
	OSVersionID      string
	OSCodename       string
	Arch             string
	Name             string
	InstalledVersion string
	CandidateVersion string
}

// KEVEntry is one CVE in the CISA Known Exploited Vulnerabilities catalog.
type KEVEntry struct {
	CVEID     string
	DateAdded string
}

// ListPendingSecurity returns the distinct pending security packages of
// hosts that still have an active token.
func (s *Store) ListPendingSecurity(ctx context.Context) ([]PendingPkg, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT h.os_id, h.os_version_id, h.os_version_codename, p.arch, p.name, p.installed, p.candidate
		FROM packages p
		JOIN hosts h ON h.id = p.host_id
		WHERE p.security != 0 AND p.installed != '' AND EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		)
		ORDER BY h.os_id, h.os_version_id, p.name, p.installed`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingPkg
	for rows.Next() {
		var p PendingPkg
		if err := rows.Scan(&p.OSID, &p.OSVersionID, &p.OSCodename, &p.Arch, &p.Name, &p.InstalledVersion, &p.CandidateVersion); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PkgVulnFetched returns when each cached package vulnerability summary was
// fetched, keyed by ecosystem, package name, and installed version.
func (s *Store) PkgVulnFetched(ctx context.Context) (map[[3]string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, pkg_name, installed_version, fetched_at FROM pkg_vulns`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[[3]string]time.Time{}
	for rows.Next() {
		var k [3]string
		var at int64
		if err := rows.Scan(&k[0], &k[1], &k[2], &at); err != nil {
			return nil, err
		}
		out[k] = time.UnixMilli(at).UTC()
	}
	return out, rows.Err()
}

// SavePkgVuln stores or replaces one package vulnerability summary.
func (s *Store) SavePkgVuln(ctx context.Context, v PkgVuln) error {
	cves := v.CVEs
	if cves == nil {
		cves = []VulnCVE{}
	}
	b, err := json.Marshal(cves)
	if err != nil {
		return err
	}
	kev := 0
	if v.KEV {
		kev = 1
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO pkg_vulns(ecosystem, pkg_name, installed_version, max_severity, kev, cves_json, fetched_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ecosystem, pkg_name, installed_version) DO UPDATE SET
			max_severity = excluded.max_severity,
			kev = excluded.kev,
			cves_json = excluded.cves_json,
			fetched_at = excluded.fetched_at`,
		v.Ecosystem, v.PkgName, v.InstalledVersion, v.MaxSeverity, kev, string(b), v.FetchedAt.UTC().UnixMilli())
	return err
}

// ReplaceKEV replaces the cached CISA KEV catalog and records the sync time.
func (s *Store) ReplaceKEV(ctx context.Context, entries []KEVEntry, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM kev_cves`); err != nil {
		return err
	}
	now := at.UTC().UnixMilli()
	for _, e := range entries {
		id := strings.ToUpper(strings.TrimSpace(e.CVEID))
		if id == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO kev_cves(cve_id, date_added, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(cve_id) DO UPDATE SET date_added = excluded.date_added, updated_at = excluded.updated_at`,
			id, e.DateAdded, now); err != nil {
			return err
		}
	}
	if err := setSync(ctx, tx, "kev", now); err != nil {
		return err
	}
	return tx.Commit()
}

// KEVSet returns the CVE IDs in the cached CISA KEV catalog.
func (s *Store) KEVSet(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cve_id FROM kev_cves`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = struct{}{}
	}
	return out, rows.Err()
}

// ApplyKEV recomputes the kev flags of every cached package summary from the
// cached KEV catalog. It returns the number of rows changed.
func (s *Store) ApplyKEV(ctx context.Context) (int, error) {
	kev, err := s.KEVSet(ctx)
	if err != nil {
		return 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, pkg_name, installed_version, kev, cves_json FROM pkg_vulns`)
	if err != nil {
		return 0, err
	}
	type change struct {
		key  [3]string
		kev  int
		cves string
	}
	var changes []change
	for rows.Next() {
		var k [3]string
		var was int
		var raw string
		if err := rows.Scan(&k[0], &k[1], &k[2], &was, &raw); err != nil {
			rows.Close()
			return 0, err
		}
		var cves []VulnCVE
		if err := json.Unmarshal([]byte(raw), &cves); err != nil {
			continue
		}
		any := false
		for i := range cves {
			_, hit := kev[strings.ToUpper(cves[i].CVE)]
			cves[i].KEV = hit && strings.HasPrefix(strings.ToUpper(cves[i].CVE), "CVE-")
			any = any || cves[i].KEV
		}
		flag := 0
		if any {
			flag = 1
		}
		b, err := json.Marshal(cves)
		if err != nil {
			rows.Close()
			return 0, err
		}
		if flag != was || string(b) != raw {
			changes = append(changes, change{k, flag, string(b)})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, c := range changes {
		if _, err := s.db.ExecContext(ctx, `
			UPDATE pkg_vulns SET kev = ?, cves_json = ?
			WHERE ecosystem = ? AND pkg_name = ? AND installed_version = ?`,
			c.kev, c.cves, c.key[0], c.key[1], c.key[2]); err != nil {
			return 0, err
		}
	}
	return len(changes), nil
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func setSync(ctx context.Context, e execer, name string, at int64) error {
	_, err := e.ExecContext(ctx, `
		INSERT INTO vuln_sync(name, synced_at) VALUES (?, ?)
		ON CONFLICT(name) DO UPDATE SET synced_at = excluded.synced_at`, name, at)
	return err
}

// VulnSynced returns when the named feed ("kev") was last stored.
// The zero time means never.
func (s *Store) VulnSynced(ctx context.Context, name string) (time.Time, error) {
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT synced_at FROM vuln_sync WHERE name = ?`, name).Scan(&at)
	if err == sql.ErrNoRows {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(at).UTC(), nil
}

// PkgSources returns cached binary-to-source package names for ecosystem.
func (s *Store) PkgSources(ctx context.Context, ecosystem string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT pkg_name, source FROM pkg_sources WHERE ecosystem = ?`, ecosystem)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, src string
		if err := rows.Scan(&n, &src); err != nil {
			return nil, err
		}
		out[n] = src
	}
	return out, rows.Err()
}

// SavePkgSources caches binary-to-source package names for ecosystem.
func (s *Store) SavePkgSources(ctx context.Context, ecosystem string, m map[string]string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := at.UTC().UnixMilli()
	for n, src := range m {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO pkg_sources(ecosystem, pkg_name, source, fetched_at) VALUES (?, ?, ?, ?)
			ON CONFLICT(ecosystem, pkg_name) DO UPDATE SET source = excluded.source, fetched_at = excluded.fetched_at`,
			ecosystem, n, src, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// decodeCVEs parses pkg_vulns.cves_json. Bad JSON yields no CVEs.
func decodeCVEs(raw string) []VulnCVE {
	var out []VulnCVE
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}
