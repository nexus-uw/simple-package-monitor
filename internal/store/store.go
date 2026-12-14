// Package store is the server's SQLite database.
//
// The file is <data dir>/spm.db. Tokens and enroll codes are stored as
// SHA-256 hashes; the plaintext is shown once by the command that created
// it and is never written to the database.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
	_ "modernc.org/sqlite"
)

const (
	// DBFile is the database name inside the data directory.
	DBFile = "spm.db"
	// EnrollTTL is how long a CLI enroll code stays valid.
	EnrollTTL = 15 * time.Minute
	// UIEnrollTTL is how long an enrollment token from the web UI stays valid.
	UIEnrollTTL = 24 * time.Hour
	// SetupTTL is how long a one-time admin setup or password-reset URL stays valid.
	SetupTTL = 30 * time.Minute
	// SessionTTL is how long a UI session cookie stays valid.
	SessionTTL = 12 * time.Hour
)

var (
	// ErrExists means the host name is already enrolled.
	ErrExists = errors.New("host already exists")
	// ErrNotFound means the token or host does not match a row.
	ErrNotFound = errors.New("not found")
	// ErrBadCode means the enroll code is unknown, used, or expired.
	ErrBadCode = errors.New("enroll code is invalid or expired")
// ErrBadName means the host name is empty or has characters outside [A-Za-z0-9._-].
ErrBadName = errors.New("invalid host name")
// ErrLocked means login is temporarily refused after repeated failures.
ErrLocked = errors.New("login locked")
// ErrBadPassword means the username or password did not match.
ErrBadPassword = errors.New("invalid credentials")
)

// Host is one enrolled machine. LastSeen is zero until the first report.
type Host struct {
	ID            int64
	Name          string
	AgentVersion  string
	OSID          string
	OSVersionID   string
	Arch          string
	Hostname      string
	MachineIDHash string
	LastSeen      time.Time
	CreatedAt     time.Time
}

// Open creates the data directory if needed and applies schema migrations.
func Open(dir string) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("data directory is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	path := filepath.Join(dir, DBFile)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		f.Close()
	} else if !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("create database: %w", err)
	}

	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	s := &Store{db: db}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func dsn(path string) string {
	// Absolute paths become file:///... URLs. Pragmas apply to every
	// pooled connection. foreign_keys and busy_timeout are not persistent,
	// so they cannot be set once at startup.
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"}
	return u.String()
}

// Store is a SQLite connection pool.
type Store struct {
	db *sql.DB
}

// Close closes the pool.
func (s *Store) Close() error {
	return s.db.Close()
}

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// ValidName reports whether name can be used as a host name.
func ValidName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// AddHost inserts a host and returns a new bearer token. The token is not stored.
func (s *Store) AddHost(ctx context.Context, name string) (string, error) {
	if !ValidName(name) {
		return "", ErrBadName
	}
	token, hash, err := newSecret(32, base64.RawURLEncoding)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC().UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO hosts(name, created_at) VALUES (?, ?)`, name, now)
	if err != nil {
		if isUnique(err) {
			return "", ErrExists
		}
		return "", err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_tokens(host_id, token_hash, created_at) VALUES (?, ?, ?)`, id, hash, now); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// CreateEnrollCode returns a one-time code that Enroll will exchange for a host token.
func (s *Store) CreateEnrollCode(ctx context.Context) (string, error) {
	return s.CreateEnrollCodeFor(ctx, "", EnrollTTL)
}

// CreateEnrollCodeFor stores a hashed enroll code. label may be empty.
// The code is single-use. ttl must be positive.
func (s *Store) CreateEnrollCodeFor(ctx context.Context, label string, ttl time.Duration) (string, error) {
	if label != "" && !ValidName(label) {
		return "", ErrBadName
	}
	if ttl <= 0 {
		return "", errors.New("enroll ttl must be positive")
	}
	code, _, err := newSecret(10, base32.StdEncoding.WithPadding(base32.NoPadding))
	if err != nil {
		return "", err
	}
	code = strings.ToLower(code)
	exp := time.Now().UTC().Add(ttl).UnixMilli()
	_, err = s.db.ExecContext(ctx, `INSERT INTO enroll_codes(code_hash, expires_at, label) VALUES (?, ?, ?)`, hashSecret(code), exp, label)
	if err != nil {
		return "", err
	}
	return code, nil
}

// Enroll consumes code and creates the host. The returned token is not stored.
func (s *Store) Enroll(ctx context.Context, name, code string) (string, error) {
	name = strings.TrimSpace(name)
	code = strings.ToLower(strings.TrimSpace(code))
	if code == "" {
		return "", ErrBadCode
	}
	token, tokenHash, err := newSecret(32, base64.RawURLEncoding)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC().UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE enroll_codes SET used_at = ?
		WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?`, now, hashSecret(code), now)
	if err != nil {
		return "", err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", err
	}
	if n != 1 {
		return "", ErrBadCode
	}
	if name == "" {
		if err := tx.QueryRowContext(ctx, `SELECT label FROM enroll_codes WHERE code_hash = ?`, hashSecret(code)).Scan(&name); err != nil {
			return "", err
		}
		name = strings.TrimSpace(name)
	}
	if !ValidName(name) {
		return "", ErrBadName
	}
	hostRes, err := tx.ExecContext(ctx, `INSERT INTO hosts(name, created_at) VALUES (?, ?)`, name, now)
	if err != nil {
		if isUnique(err) {
			return "", ErrExists
		}
		return "", err
	}
	id, err := hostRes.LastInsertId()
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_tokens(host_id, token_hash, created_at) VALUES (?, ?, ?)`, id, tokenHash, now); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		if isUnique(err) {
			return "", ErrExists
		}
		return "", err
	}
	return token, nil
}

// Authenticate returns the host for a bearer token.
func (s *Store) Authenticate(ctx context.Context, token string) (Host, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 256 {
		return Host{}, ErrNotFound
	}
	return s.scanHost(ctx, `
		SELECT h.id, h.name, h.agent_version, h.os_id, h.os_version_id, h.arch,
		       h.hostname, h.machine_id_hash, h.last_seen, h.created_at
		FROM host_tokens t
		JOIN hosts h ON h.id = t.host_id
		WHERE t.token_hash = ? AND t.revoked_at IS NULL`, hashSecret(token))
}

// HostByName returns one host.
func (s *Store) HostByName(ctx context.Context, name string) (Host, error) {
	return s.scanHost(ctx, `
		SELECT id, name, agent_version, os_id, os_version_id, arch,
		       hostname, machine_id_hash, last_seen, created_at
		FROM hosts WHERE name = ?`, name)
}

func (s *Store) scanHost(ctx context.Context, query string, arg any) (Host, error) {
	var h Host
	var last sql.NullInt64
	var created int64
	err := s.db.QueryRowContext(ctx, query, arg).Scan(
		&h.ID, &h.Name, &h.AgentVersion, &h.OSID, &h.OSVersionID, &h.Arch,
		&h.Hostname, &h.MachineIDHash, &last, &created,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Host{}, ErrNotFound
	}
	if err != nil {
		return Host{}, err
	}
	h.CreatedAt = time.UnixMilli(created).UTC()
	if last.Valid {
		h.LastSeen = time.UnixMilli(last.Int64).UTC()
	}
	return h, nil
}

// ListHosts returns hosts ordered by name. It does not include tokens.
func (s *Store) ListHosts(ctx context.Context) ([]Host, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, agent_version, os_id, os_version_id, arch,
		       hostname, machine_id_hash, last_seen, created_at
		FROM hosts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		var h Host
		var last sql.NullInt64
		var created int64
		if err := rows.Scan(&h.ID, &h.Name, &h.AgentVersion, &h.OSID, &h.OSVersionID, &h.Arch, &h.Hostname, &h.MachineIDHash, &last, &created); err != nil {
			return nil, err
		}
		h.CreatedAt = time.UnixMilli(created).UTC()
		if last.Valid {
			h.LastSeen = time.UnixMilli(last.Int64).UTC()
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Seen is what a report says about the agent, plus OS and arch from the User-Agent.
type Seen struct {
	OSID        string
	OSVersionID string
	Arch        string
}

// SaveReport appends the raw report and replaces the host's current packages.
func (s *Store) SaveReport(ctx context.Context, hostID int64, rep report.Report, raw []byte, seen Seen) error {
	now := time.Now().UTC().UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO reports(host_id, reported_at, received_at, agent_version, schema_version, body)
		VALUES (?, ?, ?, ?, ?, ?)`,
		hostID, rep.ReportedAt.UTC().UnixMilli(), now, rep.AgentVersion, rep.SchemaVersion, string(raw),
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE host_id = ?`, hostID); err != nil {
		return err
	}
	for _, p := range rep.Apt.Packages {
		sec, held := 0, 0
		if p.Security {
			sec = 1
		}
		if p.HeldBack {
			held = 1
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO packages(host_id, name, arch, installed, candidate, security, held_back, origin)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			hostID, p.Name, p.Arch, p.Installed, p.Candidate, sec, held, p.Origin,
		); err != nil {
			return err
		}
	}
	var lists any
	if rep.Apt.ListsUpdatedAt != nil {
		lists = rep.Apt.ListsUpdatedAt.UTC().UnixMilli()
	}
	reboot := 0
	if rep.RebootRequired.Required {
		reboot = 1
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE hosts
		SET agent_version = ?, os_id = ?, os_version_id = ?, arch = ?,
		    hostname = ?, machine_id_hash = ?, last_seen = ?,
		    pretty_name = ?, pending_count = ?, security_count = ?,
		    reboot_required = ?, kernel_running = ?, kernel_newest = ?,
		    lists_updated_at = ?
		WHERE id = ?`,
		rep.AgentVersion, seen.OSID, seen.OSVersionID, seen.Arch,
		rep.Host.Hostname, rep.Host.MachineIDHash, now,
		rep.Host.OS.PrettyName, rep.Apt.PendingCount, rep.Apt.SecurityCount,
		reboot, rep.Kernel.Running, rep.Kernel.NewestInstalled, lists,
		hostID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// Packages returns the current package snapshot for a host, ordered by name.
func (s *Store) Packages(ctx context.Context, hostID int64) ([]report.Package, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, arch, installed, candidate, security, held_back, origin
		FROM packages WHERE host_id = ? ORDER BY name, arch`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []report.Package
	for rows.Next() {
		var p report.Package
		var sec, held int
		if err := rows.Scan(&p.Name, &p.Arch, &p.Installed, &p.Candidate, &sec, &held, &p.Origin); err != nil {
			return nil, err
		}
		p.Security = sec != 0
		p.HeldBack = held != 0
		out = append(out, p)
	}
	if out == nil {
		out = []report.Package{}
	}
	return out, rows.Err()
}

// ReportCount returns how many reports are stored for the host.
func (s *Store) ReportCount(ctx context.Context, hostID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reports WHERE host_id = ?`, hostID).Scan(&n)
	return n, err
}

func (s *Store) migrate(ctx context.Context) error {
	c, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			c.ExecContext(ctx, "ROLLBACK")
		}
	}()
	if _, err := c.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		)`); err != nil {
		return err
	}
	var current int
	if err := c.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return err
	}
	for i, stmt := range migrations {
		version := i + 1
		if version <= current {
			continue
		}
		if _, err := c.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migration %d: %w", version, err)
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`, version, time.Now().UTC().UnixMilli()); err != nil {
			return err
		}
	}
	if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

func newSecret(n int, enc interface{ EncodeToString([]byte) string }) (plain, hash string, err error) {
	buf := make([]byte, n)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	plain = enc.EncodeToString(buf)
	return plain, hashSecret(plain), nil
}

func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func isUnique(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique")
}
