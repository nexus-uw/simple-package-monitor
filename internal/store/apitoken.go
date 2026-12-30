package store

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	// APITokenScopeRead grants the read-only JSON API and /mcp.
	APITokenScopeRead = "read"
	// APITokenScopeEnroll grants only POST /api/v1/enroll-keys.
	APITokenScopeEnroll = "enroll"
	// APITokenPrefix identifies read-only API tokens.
	APITokenPrefix = "spm_ro_"
	// APITokenEnrollPrefix identifies enrollment-key API tokens.
	APITokenEnrollPrefix = "spm_enroll_"
)

// ValidAPITokenScope reports whether scope is a supported API token scope.
func ValidAPITokenScope(scope string) bool {
	return scope == APITokenScopeRead || scope == APITokenScopeEnroll
}

var (
	// ErrBadScope means an API token scope is unsupported or does not match.
	ErrBadScope = errors.New("unsupported api token scope")
	// ErrTokenExists means an API token with that name already exists.
	ErrTokenExists = errors.New("api token name already exists")
	// ErrAmbiguousHost means a hostname matches more than one active host.
	ErrAmbiguousHost = errors.New("hostname matches multiple hosts")
)

// APIToken is metadata for one API token. Token hashes are never exposed.
type APIToken struct {
	ID         int64
	Name       string
	Scope      string
	CreatedAt  time.Time
	LastUsedAt time.Time
	RevokedAt  time.Time
}

// APIAuditEntry is one row from api_audit_log.
type APIAuditEntry struct {
	ID         int64
	OccurredAt time.Time
	TokenID    int64
	TokenName  string
	Surface    string
	Action     string
	Status     string
}

// CreateAPIToken mints a high-entropy API token, stores only its SHA-256 hex
// hash, and returns the plaintext token once alongside its metadata.
// Supported scopes are "read" and "enroll".
func (s *Store) CreateAPIToken(ctx context.Context, name, scope string) (string, APIToken, error) {
	name = strings.TrimSpace(name)
	if !ValidName(name) {
		return "", APIToken{}, ErrBadName
	}
	scope = strings.TrimSpace(scope)
	if scope == "" {
		scope = APITokenScopeRead
	}
	if !ValidAPITokenScope(scope) {
		return "", APIToken{}, ErrBadScope
	}
	prefix := APITokenPrefix
	if scope == APITokenScopeEnroll {
		prefix = APITokenEnrollPrefix
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", APIToken{}, err
	}
	plain := prefix + base64.RawURLEncoding.EncodeToString(buf)
	hash := hashSecret(plain)
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO api_tokens(name, scope, token_hash, created_at)
		VALUES (?, ?, ?, ?)`, name, scope, hash, now.UnixMilli())
	if err != nil {
		if isUnique(err) {
			return "", APIToken{}, ErrTokenExists
		}
		return "", APIToken{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return "", APIToken{}, err
	}
	return plain, APIToken{
		ID:        id,
		Name:      name,
		Scope:     scope,
		CreatedAt: now,
	}, nil
}

// AuthenticateAPIToken validates rawToken against api_tokens for requiredScope.
// Revoked or wrong-scope tokens are rejected. On success, last_used_at is updated.
func (s *Store) AuthenticateAPIToken(ctx context.Context, rawToken, requiredScope string) (APIToken, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return APIToken{}, ErrNotFound
	}
	wantHash := hashSecret(rawToken)
	var tok APIToken
	var storedHash string
	var created int64
	var lastUsed, revoked sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, scope, token_hash, created_at, last_used_at, revoked_at
		FROM api_tokens
		WHERE token_hash = ?`, wantHash).Scan(
		&tok.ID, &tok.Name, &tok.Scope, &storedHash, &created, &lastUsed, &revoked,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, err
	}
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(wantHash)) != 1 {
		return APIToken{}, ErrNotFound
	}
	if revoked.Valid {
		return APIToken{}, ErrNotFound
	}
	if requiredScope != "" && tok.Scope != requiredScope {
		return APIToken{}, ErrBadScope
	}
	tok.CreatedAt = time.UnixMilli(created).UTC()
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, now.UnixMilli(), tok.ID); err != nil {
		return APIToken{}, err
	}
	tok.LastUsedAt = now
	return tok, nil
}

// ListAPITokens returns all API tokens ordered newest-first. Hashes are never returned.
func (s *Store) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, scope, created_at, last_used_at, revoked_at
		FROM api_tokens
		ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var tok APIToken
		var created int64
		var lastUsed, revoked sql.NullInt64
		if err := rows.Scan(&tok.ID, &tok.Name, &tok.Scope, &created, &lastUsed, &revoked); err != nil {
			return nil, err
		}
		tok.CreatedAt = time.UnixMilli(created).UTC()
		if lastUsed.Valid {
			tok.LastUsedAt = time.UnixMilli(lastUsed.Int64).UTC()
		}
		if revoked.Valid {
			tok.RevokedAt = time.UnixMilli(revoked.Int64).UTC()
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

// RevokeAPIToken revokes an active API token by name or numeric ID.
func (s *Store) RevokeAPIToken(ctx context.Context, nameOrID string) error {
	nameOrID = strings.TrimSpace(nameOrID)
	if nameOrID == "" {
		return ErrNotFound
	}
	now := time.Now().UTC().UnixMilli()
	res, err := s.db.ExecContext(ctx, `
		UPDATE api_tokens SET revoked_at = ?
		WHERE name = ? AND revoked_at IS NULL`, now, nameOrID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if id, perr := strconv.ParseInt(nameOrID, 10, 64); perr == nil && id > 0 {
		res, err = s.db.ExecContext(ctx, `
			UPDATE api_tokens SET revoked_at = ?
			WHERE id = ? AND revoked_at IS NULL`, now, id)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
	}
	return ErrNotFound
}

// RecordAPIAudit records one read API or MCP request in api_audit_log.
func (s *Store) RecordAPIAudit(ctx context.Context, tokenID int64, tokenName, surface, action, status string) error {
	var tid any
	if tokenID > 0 {
		tid = tokenID
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO api_audit_log(occurred_at, token_id, token_name, surface, action, status)
		VALUES (?, ?, ?, ?, ?, ?)`,
		time.Now().UTC().UnixMilli(), tid, tokenName, surface, action, status)
	return err
}

// ListAPIAudit returns up to limit most recent audit log rows.
func (s *Store) ListAPIAudit(ctx context.Context, limit int) ([]APIAuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, occurred_at, token_id, token_name, surface, action, status
		FROM api_audit_log
		ORDER BY id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIAuditEntry{}
	for rows.Next() {
		var e APIAuditEntry
		var at int64
		var tid sql.NullInt64
		if err := rows.Scan(&e.ID, &at, &tid, &e.TokenName, &e.Surface, &e.Action, &e.Status); err != nil {
			return nil, err
		}
		e.OccurredAt = time.UnixMilli(at).UTC()
		if tid.Valid {
			e.TokenID = tid.Int64
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
