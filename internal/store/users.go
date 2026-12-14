package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
)

const (
	// SessionTTL is how long a UI login stays valid.
	SessionTTL = 12 * time.Hour

	loginFailureLimit = 5
	loginLockout      = 15 * time.Minute
)

// ErrLocked means login is refused after repeated failures.
var ErrLocked = errors.New("login locked")

// ErrBadPassword means the username or password did not match.
var ErrBadPassword = errors.New("invalid credentials")

// SetupTTL is how long a one-time admin setup or password-reset URL stays valid.
const SetupTTL = 30 * time.Minute

// UserCount returns how many UI users exist.
func (s *Store) UserCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// EnsureSetupToken returns a new setup token when no admin exists and no
// unused setup token is still valid. The plaintext is not stored. A later
// restart does not mint another token until this one expires, because the
// plaintext is already gone.
func (s *Store) EnsureSetupToken(ctx context.Context) (token string, created bool, err error) {
	n, err := s.UserCount(ctx)
	if err != nil || n > 0 {
		return "", false, err
	}
	var existing int
	now := time.Now().UTC().UnixMilli()
	err = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_tokens
		WHERE purpose = 'setup' AND used_at IS NULL AND expires_at > ?`, now).Scan(&existing)
	if err != nil || existing > 0 {
		return "", false, err
	}
	token, err = s.insertUserToken(ctx, "setup", "", SetupTTL)
	if err != nil {
		return "", false, err
	}
	return token, true, nil
}

// CreateResetToken returns a one-time password reset token for an existing user.
func (s *Store) CreateResetToken(ctx context.Context, name string) (string, error) {
	if !ValidName(name) {
		return "", ErrBadName
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return s.insertUserToken(ctx, "reset", name, SetupTTL)
}

func (s *Store) insertUserToken(ctx context.Context, purpose, userName string, ttl time.Duration) (string, error) {
	plain, err := randomToken()
	if err != nil {
		return "", err
	}
	exp := time.Now().UTC().Add(ttl).UnixMilli()
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO user_tokens(token_hash, purpose, user_name, expires_at)
		VALUES (?, ?, ?, ?)`, hashSecret(plain), purpose, userName, exp)
	if err != nil {
		return "", err
	}
	return plain, nil
}

// AddUser inserts a user. passwordHash must already be an argon2id encoding.
func (s *Store) AddUser(ctx context.Context, name, passwordHash string) error {
	if !ValidName(name) {
		return ErrBadName
	}
	if passwordHash == "" {
		return errors.New("password hash is empty")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO users(name, password_hash, created_at) VALUES (?, ?, ?)`,
		name, passwordHash, time.Now().UTC().UnixMilli())
	if isUnique(err) {
		return ErrExists
	}
	return err
}

// RedeemSetup creates the first admin and consumes the setup token.
func (s *Store) RedeemSetup(ctx context.Context, token, name, passwordHash string) error {
	if !ValidName(name) {
		return ErrBadName
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return ErrBadCode
	}
	now := time.Now().UTC().UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrExists
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE user_tokens SET used_at = ?
		WHERE token_hash = ? AND purpose = 'setup' AND used_at IS NULL AND expires_at > ?`,
		now, hashSecret(token), now)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrBadCode
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO users(name, password_hash, created_at) VALUES (?, ?, ?)`, name, passwordHash, now); err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	return tx.Commit()
}

// RedeemReset sets the user's password and consumes the reset token.
func (s *Store) RedeemReset(ctx context.Context, token, passwordHash string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return ErrBadCode
	}
	now := time.Now().UTC().UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	err = tx.QueryRowContext(ctx, `
		SELECT user_name FROM user_tokens
		WHERE token_hash = ? AND purpose = 'reset' AND used_at IS NULL AND expires_at > ?`,
		hashSecret(token), now).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrBadCode
	}
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE name = ?`, passwordHash, name)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_tokens SET used_at = ? WHERE token_hash = ?`, now, hashSecret(token)); err != nil {
		return err
	}
	return tx.Commit()
}

// Login checks the password and the failure lockout.
// A missing user still runs argon2id against a dummy hash.
func (s *Store) Login(ctx context.Context, name, password string) (int64, error) {
	name = strings.TrimSpace(name)
	now := time.Now().UTC()
	locked, err := s.loginLocked(ctx, name, now)
	if err != nil {
		return 0, err
	}
	if locked {
		auth.Verify(auth.DummyHash, password)
		return 0, ErrLocked
	}
	var id int64
	var hash string
	err = s.db.QueryRowContext(ctx, `SELECT id, password_hash FROM users WHERE name = ?`, name).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		auth.Verify(auth.DummyHash, password)
		if err := s.noteLoginFailure(ctx, name, now); err != nil {
			return 0, err
		}
		return 0, ErrBadPassword
	}
	if err != nil {
		return 0, err
	}
	if !auth.Verify(hash, password) {
		if err := s.noteLoginFailure(ctx, name, now); err != nil {
			return 0, err
		}
		return 0, ErrBadPassword
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM login_failures WHERE username = ?`, name); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Store) loginLocked(ctx context.Context, name string, now time.Time) (bool, error) {
	var n int
	cutoff := now.Add(-loginLockout).UnixMilli()
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM login_failures
		WHERE username = ? AND at > ?`, name, cutoff).Scan(&n)
	return n >= loginFailureLimit, err
}

func (s *Store) noteLoginFailure(ctx context.Context, name string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO login_failures(username, at) VALUES (?, ?)`, name, now.UnixMilli())
	return err
}

// Session is an authenticated UI session. CSRF is the form token, not the cookie.
type Session struct {
	UserID int64
	Name   string
	CSRF   string
}

// CreateSession stores a hashed session cookie and returns the cookie value and CSRF token.
func (s *Store) CreateSession(ctx context.Context, userID int64) (cookie, csrf string, err error) {
	cookie, err = randomToken()
	if err != nil {
		return "", "", err
	}
	csrf, err = randomToken()
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sessions(token_hash, user_id, csrf, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?)`,
		hashSecret(cookie), userID, csrf, now.Add(SessionTTL).UnixMilli(), now.UnixMilli())
	if err != nil {
		return "", "", err
	}
	return cookie, csrf, nil
}

// LookupSession returns the session for a cookie value.
func (s *Store) LookupSession(ctx context.Context, cookie string) (Session, error) {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" || len(cookie) > 256 {
		return Session{}, ErrNotFound
	}
	var sess Session
	var exp int64
	err := s.db.QueryRowContext(ctx, `
		SELECT s.user_id, u.name, s.csrf, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ?`, hashSecret(cookie)).Scan(&sess.UserID, &sess.Name, &sess.CSRF, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	if time.Now().UTC().UnixMilli() > exp {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashSecret(cookie))
		return Session{}, ErrNotFound
	}
	return sess, nil
}

// DeleteSession removes a session cookie.
func (s *Store) DeleteSession(ctx context.Context, cookie string) error {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashSecret(cookie))
	return err
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// PasswordHash returns the stored hash for tests and later login checks.
func (s *Store) PasswordHash(ctx context.Context, name string) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE name = ?`, name).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return hash, err
}
