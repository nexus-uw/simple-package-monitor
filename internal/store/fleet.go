package store

import (
	"context"
	"database/sql"
	"time"
)

// FleetHost is the denormalized row the UI lists and shows.
type FleetHost struct {
	ID             int64
	Name           string
	Hostname       string
	PrettyName     string
	OSID           string
	OSVersionID    string
	AgentVersion   string
	PendingCount   int
	SecurityCount  int
	RebootRequired bool
	KernelRunning  string
	KernelNewest   string
	LastSeen       time.Time
	ListsUpdated   time.Time
	ActiveTokens   int
}

// Fleet returns every host. Order is not significant; the UI sorts it.
func (s *Store) Fleet(ctx context.Context) ([]FleetHost, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.id, h.name, h.hostname, h.pretty_name, h.os_id, h.os_version_id,
		       h.agent_version, h.pending_count, h.security_count, h.reboot_required,
		       h.kernel_running, h.kernel_newest, h.last_seen, h.lists_updated_at,
		       (SELECT COUNT(*) FROM host_tokens t WHERE t.host_id = h.id AND t.revoked_at IS NULL)
		FROM hosts h`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FleetHost
	for rows.Next() {
		h, err := scanFleet(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	if out == nil {
		out = []FleetHost{}
	}
	return out, rows.Err()
}

// HostDetail returns one host.
func (s *Store) HostDetail(ctx context.Context, id int64) (FleetHost, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT h.id, h.name, h.hostname, h.pretty_name, h.os_id, h.os_version_id,
		       h.agent_version, h.pending_count, h.security_count, h.reboot_required,
		       h.kernel_running, h.kernel_newest, h.last_seen, h.lists_updated_at,
		       (SELECT COUNT(*) FROM host_tokens t WHERE t.host_id = h.id AND t.revoked_at IS NULL)
		FROM hosts h WHERE h.id = ?`, id)
	h, err := scanFleet(row)
	if err == sql.ErrNoRows {
		return FleetHost{}, ErrNotFound
	}
	return h, err
}

type scanner interface {
	Scan(dest ...any) error
}

func scanFleet(sc scanner) (FleetHost, error) {
	var h FleetHost
	var reboot int
	var last, lists sql.NullInt64
	err := sc.Scan(&h.ID, &h.Name, &h.Hostname, &h.PrettyName, &h.OSID, &h.OSVersionID,
		&h.AgentVersion, &h.PendingCount, &h.SecurityCount, &reboot,
		&h.KernelRunning, &h.KernelNewest, &last, &lists, &h.ActiveTokens)
	if err != nil {
		return FleetHost{}, err
	}
	h.RebootRequired = reboot != 0
	if last.Valid {
		h.LastSeen = time.UnixMilli(last.Int64).UTC()
	}
	if lists.Valid {
		h.ListsUpdated = time.UnixMilli(lists.Int64).UTC()
	}
	return h, nil
}

// RevokeHost marks every active token for the host revoked.
func (s *Store) RevokeHost(ctx context.Context, id int64) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE host_tokens SET revoked_at = ?
		WHERE host_id = ? AND revoked_at IS NULL`, time.Now().UTC().UnixMilli(), id)
	return err
}
