package store

import (
	"context"
	"encoding/base32"
	"strings"
	"time"
)

// CreateBoundEnrollCode mints a one-time enrollment key for hostname. The key
// expires after EnrollTTL and enrolls only a host named hostname, and only
// when no host with that name exists (active or revoked). It returns
// ErrExists when a host with that name already exists, without creating a key.
func (s *Store) CreateBoundEnrollCode(ctx context.Context, hostname string) (string, time.Time, error) {
	hostname = strings.TrimSpace(hostname)
	if !ValidName(hostname) {
		return "", time.Time{}, ErrBadName
	}
	code, _, err := newSecret(10, base32.StdEncoding.WithPadding(base32.NoPadding))
	if err != nil {
		return "", time.Time{}, err
	}
	code = strings.ToLower(code)
	now := time.Now().UTC()
	exp := now.Add(EnrollTTL)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name = ?`, hostname).Scan(&exists)
	if err != nil {
		return "", time.Time{}, err
	}
	if exists > 0 {
		return "", time.Time{}, ErrExists
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO enroll_codes(code_hash, expires_at, bound_name) VALUES (?, ?, ?)`,
		hashSecret(code), exp.UnixMilli(), hostname); err != nil {
		return "", time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", time.Time{}, err
	}
	return code, exp, nil
}
