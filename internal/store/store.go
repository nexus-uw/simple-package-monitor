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
	// EnrollTTL is how long a one-time enroll code stays valid.
	EnrollTTL = 15 * time.Minute
	// UIEnrollTTL is how long a one-time enroll code created on the Add host
	// page stays valid. Codes from spm-server enroll-code use EnrollTTL.
	UIEnrollTTL = 24 * time.Hour
	// StaleAfter is how long a host can go without a report before the fleet
	// marks it stale, and the default for ntfy stale alerts. It is twice the
	// agent's 6h timer.
	StaleAfter = 12 * time.Hour
	// UnattendedGrace is how long a security update can sit on a host that
	// installs updates automatically before it counts as needing attention.
	UnattendedGrace = 24 * time.Hour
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
	if err := putHost(ctx, tx, name, hash, now); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// RevokeHost marks every active token for name revoked.
// An unknown or already-revoked name returns ErrNotFound.
func (s *Store) RevokeHost(ctx context.Context, name string) error {
	if !ValidName(name) {
		return ErrNotFound
	}
	now := time.Now().UTC().UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE host_tokens SET revoked_at = ?
		WHERE revoked_at IS NULL AND host_id = (SELECT id FROM hosts WHERE name = ?)`, now, name)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// CreateEnrollCode returns a one-time code that Enroll will exchange for a host token.
// The code expires after EnrollTTL.
func (s *Store) CreateEnrollCode(ctx context.Context) (string, error) {
	return s.createEnrollCode(ctx, EnrollTTL)
}

// CreateUIEnrollCode returns a one-time code for the web UI Add host page.
// The code expires after UIEnrollTTL.
func (s *Store) CreateUIEnrollCode(ctx context.Context) (string, error) {
	return s.createEnrollCode(ctx, UIEnrollTTL)
}

func (s *Store) createEnrollCode(ctx context.Context, ttl time.Duration) (string, error) {
	code, hash, err := newSecret(10, base32.StdEncoding.WithPadding(base32.NoPadding))
	if err != nil {
		return "", err
	}
	code = strings.ToLower(code)
	hash = hashSecret(code)
	exp := time.Now().UTC().Add(ttl).UnixMilli()
	_, err = s.db.ExecContext(ctx, `INSERT INTO enroll_codes(code_hash, expires_at) VALUES (?, ?)`, hash, exp)
	if err != nil {
		return "", err
	}
	return code, nil
}

// Enroll consumes code and creates the host. The returned token is not stored.
func (s *Store) Enroll(ctx context.Context, name, code string) (string, error) {
	if !ValidName(name) {
		return "", ErrBadName
	}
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
	// A key minted by the enrollment-key API is bound to one host name and
	// only creates a host that does not exist yet. Any failure rolls back
	// the claim above, so the key stays unused.
	var bound string
	if err := tx.QueryRowContext(ctx, `SELECT bound_name FROM enroll_codes WHERE code_hash = ?`, hashSecret(code)).Scan(&bound); err != nil {
		return "", err
	}
	if bound != "" {
		if bound != name {
			return "", ErrBadCode
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name = ?`, name).Scan(&exists); err != nil {
			return "", err
		}
		if exists > 0 {
			return "", ErrExists
		}
	}
	if err := putHost(ctx, tx, name, tokenHash, now); err != nil {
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
	return s.saveReport(ctx, hostID, rep, raw, seen, time.Now().UTC())
}

func (s *Store) saveReport(ctx context.Context, hostID int64, rep report.Report, raw []byte, seen Seen, at time.Time) error {
	now := at.UTC().UnixMilli()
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
	kept, err := packageSeen(ctx, tx, hostID)
	if err != nil {
		return err
	}
	wasStale, err := hostWasStale(ctx, tx, hostID, now)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE host_id = ?`, hostID); err != nil {
		return err
	}
	lives := map[string]lifeRow{}
	for _, p := range rep.Apt.Packages {
		sec, held := 0, 0
		if p.IsActionableSecurity() {
			sec = 1
		}
		holdReason := p.EffectiveHoldReason()
		if p.HeldBack {
			held = 1
		}
		first := now
		if prev, ok := kept[p.Name+"\x00"+p.Arch]; ok && prev.candidate == p.Candidate && prev.seen > 0 {
			first = prev.seen
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO packages(host_id, name, arch, installed, candidate, security, held_back, hold_reason, origin, first_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			hostID, p.Name, p.Arch, p.Installed, p.Candidate, sec, held, holdReason, p.Origin, first,
		); err != nil {
			return err
		}
		key := p.Name + "\x00" + p.Candidate
		row := lives[key]
		if row.first == 0 || first < row.first {
			row.first = first
		}
		if sec == 1 {
			row.security = 1
		}
		lives[key] = row
	}
	if err := writeLifecycle(ctx, tx, hostID, now, lives, wasStale); err != nil {
		return err
	}
	if err := writeDaily(ctx, tx, hostID, at.UTC(), rep); err != nil {
		return err
	}
	uuKnown, uuInst, uuEn, uuReboot := 0, 0, 0, 0
	var origins string
	if u := rep.Unattended; u != nil {
		uuKnown = 1
		if u.Installed {
			uuInst = 1
		}
		if u.Enabled {
			uuEn = 1
		}
		if u.AutomaticReboot {
			uuReboot = 1
		}
		origins = strings.Join(u.Origins, "\n")
		if len(origins) > 4000 {
			origins = origins[:4000]
		}
	}
	osID, osVer := seen.OSID, seen.OSVersionID
	if rep.Host.OS.ID != "" {
		osID, osVer = rep.Host.OS.ID, rep.Host.OS.VersionID
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE hosts
		SET agent_version = ?, os_id = ?, os_version_id = ?, arch = ?,
		    hostname = ?, machine_id_hash = ?, last_seen = ?,
		    uu_known = ?, uu_installed = ?, uu_enabled = ?, uu_reboot = ?, uu_origins = ?,
		    host_environment = ?, host_virtualization = ?, os_version_codename = ?, os_pretty_name = ?
		WHERE id = ?`,
		rep.AgentVersion, osID, osVer, seen.Arch,
		rep.Host.Hostname, rep.Host.MachineIDHash, now,
		uuKnown, uuInst, uuEn, uuReboot, origins,
		clip(rep.Host.Environment, 32), clip(rep.Host.Virtualization, 32),
		clip(rep.Host.OS.VersionCodename, 64), clip(rep.Host.OS.PrettyName, 200), hostID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// Packages returns the current package snapshot for a host, ordered by name.
func (s *Store) Packages(ctx context.Context, hostID int64) ([]report.Package, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, arch, installed, candidate, security, held_back, hold_reason, origin
		FROM packages WHERE host_id = ? ORDER BY name, arch`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []report.Package
	for rows.Next() {
		var p report.Package
		var sec, held int
		var holdReason string
		if err := rows.Scan(&p.Name, &p.Arch, &p.Installed, &p.Candidate, &sec, &held, &holdReason, &p.Origin); err != nil {
			return nil, err
		}
		p.Security = sec != 0 && p.Installed != ""
		p.HeldBack = held != 0
		p.HoldReason = report.EffectiveHoldReason(p.Installed, p.HeldBack, holdReason)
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

// putHost inserts the host, or a new token when that name's tokens are all revoked.
func putHost(ctx context.Context, tx *sql.Tx, name, tokenHash string, now int64) error {
	res, err := tx.ExecContext(ctx, `INSERT INTO hosts(name, created_at) VALUES (?, ?)`, name, now)
	if err != nil {
		if !isUnique(err) {
			return err
		}
		var id int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE name = ?`, name).Scan(&id); err != nil {
			return err
		}
		var active int
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM host_tokens WHERE host_id = ? AND revoked_at IS NULL`, id).Scan(&active); err != nil {
			return err
		}
		if active > 0 {
			return ErrExists
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO host_tokens(host_id, token_hash, created_at) VALUES (?, ?, ?)`, id, tokenHash, now)
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO host_tokens(host_id, token_hash, created_at) VALUES (?, ?, ?)`, id, tokenHash, now)
	return err
}

func isUnique(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique")
}

// clip bounds an agent-supplied string before it is stored.
func clip(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}
