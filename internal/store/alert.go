package store

import (
	"context"
	"database/sql"
	"time"
)

const (
	// AlertStale is the stopped-reporting condition.
	AlertStale = "stale"
	// AlertPatch is the security-update condition.
	AlertPatch = "patch"
)

// Pending is one current package and when this candidate was first received.
type Pending struct {
	Name      string
	Arch      string
	Candidate string
	Security  bool
	FirstSeen time.Time
}

// AlertHost is a non-revoked host that has reported at least once.
type AlertHost struct {
	ID            int64
	Name          string
	Hostname      string
	LastSeen      time.Time
	SecuritySince []time.Time
}

// AlertID identifies one condition on one host.
type AlertID struct {
	HostID int64
	Kind   string
}

type seenPkg struct {
	candidate string
	seen      int64
}

func packageSeen(ctx context.Context, tx *sql.Tx, hostID int64) (map[string]seenPkg, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT name, arch, candidate, first_seen FROM packages WHERE host_id = ?`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]seenPkg{}
	for rows.Next() {
		var name, arch, candidate string
		var seen int64
		if err := rows.Scan(&name, &arch, &candidate, &seen); err != nil {
			return nil, err
		}
		out[name+"\x00"+arch] = seenPkg{candidate: candidate, seen: seen}
	}
	return out, rows.Err()
}

// Pending returns the host's current packages, including first_seen.
func (s *Store) Pending(ctx context.Context, hostID int64) ([]Pending, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, arch, installed, candidate, security, first_seen
		FROM packages WHERE host_id = ? ORDER BY name, arch`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Pending
	for rows.Next() {
		var p Pending
		var installed string
		var sec, seen int
		if err := rows.Scan(&p.Name, &p.Arch, &installed, &p.Candidate, &sec, &seen); err != nil {
			return nil, err
		}
		p.Security = sec != 0 && installed != ""
		if seen > 0 {
			p.FirstSeen = time.UnixMilli(int64(seen)).UTC()
		}
		out = append(out, p)
	}
	if out == nil {
		out = []Pending{}
	}
	return out, rows.Err()
}

// AlertHosts returns non-revoked hosts that have reported, with the receive
// time of each current security update.
func (s *Store) AlertHosts(ctx context.Context, now time.Time) ([]AlertHost, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.id, h.name, h.hostname, h.last_seen
		FROM hosts h
		WHERE h.last_seen IS NOT NULL
		  AND EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		  )
		ORDER BY h.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertHost
	byID := map[int64]int{}
	for rows.Next() {
		var h AlertHost
		var last int64
		if err := rows.Scan(&h.ID, &h.Name, &h.Hostname, &last); err != nil {
			return nil, err
		}
		h.LastSeen = time.UnixMilli(last).UTC()
		byID[h.ID] = len(out)
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	cutoff := now.UTC().Add(-UnattendedGrace).UnixMilli()
	pkgs, err := s.db.QueryContext(ctx, `
		SELECT p.host_id, p.first_seen
		FROM packages p
		JOIN hosts h ON h.id = p.host_id
		WHERE p.security != 0 AND p.installed != '' AND p.first_seen > 0
		  AND NOT (
		    h.uu_known != 0 AND h.uu_installed != 0 AND h.uu_enabled != 0
		    AND p.first_seen > ?
		  )`, cutoff)
	if err != nil {
		return nil, err
	}
	defer pkgs.Close()
	for pkgs.Next() {
		var id, seen int64
		if err := pkgs.Scan(&id, &seen); err != nil {
			return nil, err
		}
		i, ok := byID[id]
		if !ok {
			continue
		}
		out[i].SecuritySince = append(out[i].SecuritySince, time.UnixMilli(seen).UTC())
	}
	return out, pkgs.Err()
}

// AlertFiring returns conditions that have already sent a trouble alert.
func (s *Store) AlertFiring(ctx context.Context) (map[AlertID]bool, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT host_id, kind FROM alert_state WHERE firing != 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[AlertID]bool{}
	for rows.Next() {
		var id AlertID
		if err := rows.Scan(&id.HostID, &id.Kind); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// SetAlert records whether a condition is currently firing.
// Call it only after the ntfy publish succeeds.
func (s *Store) SetAlert(ctx context.Context, hostID int64, kind string, firing bool) error {
	v := 0
	if firing {
		v = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_state(host_id, kind, firing) VALUES (?, ?, ?)
		ON CONFLICT(host_id, kind) DO UPDATE SET firing = excluded.firing`,
		hostID, kind, v)
	return err
}
