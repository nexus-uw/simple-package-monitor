package store

import (
	"context"
	"time"
)

// TrendDay is one UTC day of host_daily, summed across the fleet or one host.
type TrendDay struct {
	Day      string
	Pending  int
	Security int
	Patched  int
	Reboot   int
	Stale    int
	Hosts    int
}

// TrendDays returns rollup days on or after since. An empty hostName is the fleet.
func (s *Store) TrendDays(ctx context.Context, since time.Time, hostName string) ([]TrendDay, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT day,
		       SUM(pending_count),
		       SUM(security_count),
		       SUM(CASE WHEN pending_count = 0 THEN 1 ELSE 0 END),
		       SUM(CASE WHEN reboot_required != 0 THEN 1 ELSE 0 END),
		       SUM(CASE WHEN stale != 0 THEN 1 ELSE 0 END),
		       COUNT(*)
		FROM host_daily
		WHERE day >= ?
		  AND (? = '' OR host_id = (SELECT id FROM hosts WHERE name = ?))
		GROUP BY day
		ORDER BY day`, since.UTC().Format("2006-01-02"), hostName, hostName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrendDay
	for rows.Next() {
		var d TrendDay
		if err := rows.Scan(&d.Day, &d.Pending, &d.Security, &d.Patched, &d.Reboot, &d.Stale, &d.Hosts); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SecurityPatchTimes returns completed security-update durations, in days,
// resolved on or after since, and how many security updates are still open.
func (s *Store) SecurityPatchTimes(ctx context.Context, since time.Time, hostName string) (resolved []float64, open int, err error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT first_seen_at, resolved_at
		FROM update_lifecycle
		WHERE security != 0
		  AND resolved_at IS NOT NULL
		  AND resolved_at >= ?
		  AND (? = '' OR host_id = (SELECT id FROM hosts WHERE name = ?))`,
		since.UTC().UnixMilli(), hostName, hostName)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var first, done int64
		if err := rows.Scan(&first, &done); err != nil {
			return nil, 0, err
		}
		days := float64(done-first) / float64(24*time.Hour/time.Millisecond)
		if days < 0 {
			days = 0
		}
		resolved = append(resolved, days)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	err = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM update_lifecycle
		WHERE security != 0
		  AND resolved_at IS NULL
		  AND (? = '' OR host_id = (SELECT id FROM hosts WHERE name = ?))`,
		hostName, hostName).Scan(&open)
	return resolved, open, err
}
