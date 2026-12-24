package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

const (
	// ReportRetention is how long raw report bodies are kept.
	ReportRetention = 14 * 24 * time.Hour
	// RollupRetentionDefault is how long host_daily and resolved lifecycle rows are kept.
	RollupRetentionDefault = 400
	// RollupRetentionMin is the shortest allowed rollup retention.
	RollupRetentionMin = 90
)

// lifeRow is one pending package name and candidate in the report being saved.
// first is the packages.first_seen clock, shared with the not-patching alert.
type lifeRow struct {
	security int
	first    int64
}

// RollupKeepDays reads ROLLUP_RETENTION_DAYS. Unset means 400. Values below 90 are rejected.
func RollupKeepDays(getenv func(string) string) (int, error) {
	v := strings.TrimSpace(getenv("ROLLUP_RETENTION_DAYS"))
	if v == "" {
		return RollupRetentionDefault, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < RollupRetentionMin {
		return 0, errors.New("ROLLUP_RETENTION_DAYS must be at least 90")
	}
	return n, nil
}

// StartTrends fills missing daily rows and prunes old ones until ctx is cancelled.
func StartTrends(ctx context.Context, st *Store, days int, log io.Writer) {
	if log == nil {
		log = io.Discard
	}
	go runTrends(ctx, st, days, log)
}

func runTrends(ctx context.Context, st *Store, days int, log io.Writer) {
	tick := func() {
		if ctx.Err() != nil {
			return
		}
		if err := st.MaintainTrends(ctx, time.Now().UTC(), days); err != nil && ctx.Err() == nil {
			fmt.Fprintf(log, "spm-server: trends: %s\n", err)
		}
	}
	tick()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}

func hostWasStale(ctx context.Context, tx *sql.Tx, hostID, now int64) (bool, error) {
	var last sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT last_seen FROM hosts WHERE id = ?`, hostID).Scan(&last)
	if err != nil {
		return false, err
	}
	if !last.Valid {
		return false, nil
	}
	seen := time.UnixMilli(last.Int64).UTC()
	return !seen.After(time.UnixMilli(now).UTC().Add(-StaleAfter)), nil
}

func writeDaily(ctx context.Context, tx *sql.Tx, hostID int64, at time.Time, rep report.Report) error {
	reboot := 0
	if rep.RebootRequired.Required {
		reboot = 1
	}
	var lists any
	if rep.Apt.ListsUpdatedAt != nil {
		age := at.Sub(rep.Apt.ListsUpdatedAt.UTC())
		if age < 0 {
			age = 0
		}
		lists = int(age / time.Hour)
	}
	secCount := 0
	for _, p := range rep.Apt.Packages {
		if p.IsActionableSecurity() {
			secCount++
		}
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO host_daily(host_id, day, pending_count, security_count, reboot_required, stale, lists_age_hours)
		VALUES (?, ?, ?, ?, ?, 0, ?)
		ON CONFLICT(host_id, day) DO UPDATE SET
			pending_count = excluded.pending_count,
			security_count = excluded.security_count,
			reboot_required = excluded.reboot_required,
			stale = 0,
			lists_age_hours = excluded.lists_age_hours`,
		hostID, at.Format("2006-01-02"), rep.Apt.PendingCount, secCount, reboot, lists)
	return err
}

func writeLifecycle(ctx context.Context, tx *sql.Tx, hostID, now int64, lives map[string]lifeRow, stale bool) error {
	open := map[string]bool{}
	for key, row := range lives {
		name, cand, _ := strings.Cut(key, "\x00")
		open[key] = true
		var existing int64
		var resolved sql.NullInt64
		err := tx.QueryRowContext(ctx, `
			SELECT first_seen_at, resolved_at FROM update_lifecycle
			WHERE host_id = ? AND package = ? AND candidate_version = ?`,
			hostID, name, cand).Scan(&existing, &resolved)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx, `
				INSERT INTO update_lifecycle(host_id, package, candidate_version, security, first_seen_at, last_seen_at)
				VALUES (?, ?, ?, ?, ?, ?)`,
				hostID, name, cand, row.security, row.first, now)
			if err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		first := existing
		if resolved.Valid {
			first = row.first
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE update_lifecycle
			SET security = ?, first_seen_at = ?, last_seen_at = ?, resolved_at = NULL
			WHERE host_id = ? AND package = ? AND candidate_version = ?`,
			row.security, first, now, hostID, name, cand); err != nil {
			return err
		}
	}
	if stale {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT package, candidate_version FROM update_lifecycle
		WHERE host_id = ? AND resolved_at IS NULL`, hostID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type pair struct{ name, cand string }
	var gone []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.name, &p.cand); err != nil {
			return err
		}
		if !open[p.name+"\x00"+p.cand] {
			gone = append(gone, p)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, p := range gone {
		if _, err := tx.ExecContext(ctx, `
			UPDATE update_lifecycle SET resolved_at = ?
			WHERE host_id = ? AND package = ? AND candidate_version = ? AND resolved_at IS NULL`,
			now, hostID, p.name, p.cand); err != nil {
			return err
		}
	}
	return nil
}

// MaintainTrends inserts a stale host_daily row for each non-revoked host that
// has reported before but not on today's UTC date, then drops rows past retention.
// It does not resolve pending lifecycle rows.
func (s *Store) MaintainTrends(ctx context.Context, now time.Time, keepDays int) error {
	if keepDays < RollupRetentionMin {
		keepDays = RollupRetentionMin
	}
	now = now.UTC()
	today := now.Format("2006-01-02")
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `
		SELECT h.id FROM hosts h
		WHERE h.last_seen IS NOT NULL
		  AND EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM host_daily d WHERE d.host_id = h.id AND d.day = ?
		  )`, today)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, id := range ids {
		if err := fillStaleDay(ctx, tx, id, today); err != nil {
			return err
		}
	}
	cutoffDay := now.AddDate(0, 0, -keepDays).Format("2006-01-02")
	cutoff := now.AddDate(0, 0, -keepDays).UnixMilli()
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_daily WHERE day < ?`, cutoffDay); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM update_lifecycle WHERE resolved_at IS NOT NULL AND resolved_at < ?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM reports WHERE received_at < ?`, now.Add(-ReportRetention).UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

func fillStaleDay(ctx context.Context, tx *sql.Tx, hostID int64, day string) error {
	var pending, security, reboot int
	var lists sql.NullInt64
	err := tx.QueryRowContext(ctx, `
		SELECT pending_count, security_count, reboot_required, lists_age_hours
		FROM host_daily WHERE host_id = ? ORDER BY day DESC LIMIT 1`, hostID).
		Scan(&pending, &security, &reboot, &lists)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
			SELECT COUNT(*), COALESCE(SUM(CASE WHEN security != 0 AND installed != '' THEN 1 ELSE 0 END), 0) FROM packages WHERE host_id = ?`, hostID).
			Scan(&pending, &security)
		reboot = 0
		lists = sql.NullInt64{}
	}
	if err != nil {
		return err
	}
	var listsVal any
	if lists.Valid {
		listsVal = lists.Int64
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO host_daily(host_id, day, pending_count, security_count, reboot_required, stale, lists_age_hours)
		VALUES (?, ?, ?, ?, ?, 1, ?)`,
		hostID, day, pending, security, reboot, listsVal)
	return err
}
