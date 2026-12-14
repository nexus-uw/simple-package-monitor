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
}

// ListFleet returns hosts that still have an active token.
// Pending and security counts come from the current package snapshot.
func (s *Store) ListFleet(ctx context.Context) ([]FleetHost, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.name, h.hostname, h.agent_version, h.last_seen,
		       (SELECT COUNT(*) FROM packages p WHERE p.host_id = h.id),
		       (SELECT COUNT(*) FROM packages p WHERE p.host_id = h.id AND p.security != 0)
		FROM hosts h
		WHERE EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FleetHost
	for rows.Next() {
		var h FleetHost
		var last sql.NullInt64
		if err := rows.Scan(&h.Name, &h.Hostname, &h.AgentVersion, &last, &h.Pending, &h.Security); err != nil {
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
	return out, rows.Err()
}
