package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnrollScopeToken(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	readPlain, _, err := st.CreateAPIToken(ctx, "reader", APITokenScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(readPlain, APITokenPrefix) {
		t.Fatalf("read token %q %+v", readPlain[:7], "")
	}
	enrollPlain, meta, err := st.CreateAPIToken(ctx, "builder", APITokenScopeEnroll)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enrollPlain, APITokenEnrollPrefix) || meta.Scope != APITokenScopeEnroll {
		t.Fatalf("enroll token prefix/scope %+v", meta)
	}
	if _, _, err := st.CreateAPIToken(ctx, "writer", "write"); err != ErrBadScope {
		t.Fatalf("write scope: %v", err)
	}
	if _, err := st.AuthenticateAPIToken(ctx, enrollPlain, APITokenScopeEnroll); err != nil {
		t.Fatalf("enroll token for enroll scope: %v", err)
	}
	if _, err := st.AuthenticateAPIToken(ctx, enrollPlain, APITokenScopeRead); err != ErrBadScope {
		t.Fatalf("enroll token for read scope: %v", err)
	}
	if _, err := st.AuthenticateAPIToken(ctx, readPlain, APITokenScopeEnroll); err != ErrBadScope {
		t.Fatalf("read token for enroll scope: %v", err)
	}
	if _, err := st.AuthenticateAPIToken(ctx, readPlain, APITokenScopeRead); err != nil {
		t.Fatalf("read token for read scope: %v", err)
	}
	var stored string
	if err := st.db.QueryRow(`SELECT token_hash FROM api_tokens WHERE name = 'builder'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == enrollPlain || stored != hashSecret(enrollPlain) {
		t.Fatal("enroll token is not stored as its hash")
	}
	if err := st.RevokeAPIToken(ctx, "builder"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthenticateAPIToken(ctx, enrollPlain, APITokenScopeEnroll); err != ErrNotFound {
		t.Fatalf("revoked enroll token: %v", err)
	}
}

func TestBoundEnrollCode(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)

	code, exp, err := st.CreateBoundEnrollCode(ctx, "new1")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(exp); d < EnrollTTL-time.Minute || d > EnrollTTL+time.Minute {
		t.Fatalf("expiry %s", d)
	}
	if _, err := st.Enroll(ctx, "other", code); err != ErrBadCode {
		t.Fatalf("wrong hostname: %v", err)
	}
	if _, err := st.HostByName(ctx, "other"); err != ErrNotFound {
		t.Fatalf("wrong hostname created a host: %v", err)
	}
	tok, err := st.Enroll(ctx, "new1", code)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := st.Authenticate(ctx, tok); err != nil || h.Name != "new1" {
		t.Fatalf("authenticate %+v %v", h, err)
	}
	if _, err := st.Enroll(ctx, "new1", code); err != ErrBadCode {
		t.Fatalf("second use: %v", err)
	}

	// Existing active host: minting is refused.
	if _, _, err := st.CreateBoundEnrollCode(ctx, "new1"); err != ErrExists {
		t.Fatalf("mint for existing host: %v", err)
	}

	// Host appears after minting: redemption is refused and the host keeps its token.
	code2, _, err := st.CreateBoundEnrollCode(ctx, "race")
	if err != nil {
		t.Fatal(err)
	}
	manual, err := st.AddHost(ctx, "race")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, "race", code2); err != ErrExists {
		t.Fatalf("redeem after host created: %v", err)
	}
	if h, err := st.Authenticate(ctx, manual); err != nil || h.Name != "race" {
		t.Fatalf("existing host token changed: %v", err)
	}

	// Revoked host: neither minting nor a key minted earlier may re-enroll it.
	code3, _, err := st.CreateBoundEnrollCode(ctx, "gone")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHost(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeHost(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, "gone", code3); err != ErrExists {
		t.Fatalf("redeem for revoked host: %v", err)
	}
	if _, _, err := st.CreateBoundEnrollCode(ctx, "gone"); err != ErrExists {
		t.Fatalf("mint for revoked host: %v", err)
	}
	// Unbound codes keep their existing re-enroll behaviour for revoked hosts.
	plain, err := st.CreateEnrollCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, "gone", plain); err != nil {
		t.Fatalf("unbound re-enroll of revoked host: %v", err)
	}

	if _, _, err := st.CreateBoundEnrollCode(ctx, "bad name!"); err != ErrBadName {
		t.Fatalf("bad name: %v", err)
	}
}

func TestBoundEnrollCodeExpires(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	code, _, err := st.CreateBoundEnrollCode(ctx, "late")
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Add(-time.Minute).UnixMilli()
	if _, err := st.db.Exec(`UPDATE enroll_codes SET expires_at = ? WHERE code_hash = ?`, past, hashSecret(code)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, "late", code); err != ErrBadCode {
		t.Fatalf("expired key: %v", err)
	}
}

func TestBoundEnrollCodeConcurrentRedeem(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	code, _, err := st.CreateBoundEnrollCode(ctx, "once")
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	var ok, bad atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := st.Enroll(ctx, "once", code)
			switch err {
			case nil:
				ok.Add(1)
			case ErrBadCode:
				bad.Add(1)
			default:
				t.Errorf("unexpected error %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != 1 || bad.Load() != n-1 {
		t.Fatalf("ok=%d bad=%d", ok.Load(), bad.Load())
	}
}

// TestEnrollScopeMigration builds a database at the schema just before the
// bound_name migration, with a read token and an unused enroll code, then
// opens it and checks both still work and enroll tokens can be created.
func TestEnrollScopeMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, DBFile)
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	prev := len(migrations) - 1
	for i := 0; i < prev; i++ {
		if _, err := db.Exec(migrations[i]); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES (?, 0)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	readPlain, _, err := newSecret(32, base64.RawURLEncoding)
	if err != nil {
		t.Fatal(err)
	}
	readPlain = APITokenPrefix + readPlain
	if _, err := db.Exec(`INSERT INTO api_tokens(name, scope, token_hash, created_at) VALUES ('old-reader', 'read', ?, 0)`, hashSecret(readPlain)); err != nil {
		t.Fatal(err)
	}
	oldCode := "abcdefghijklmnop"
	future := time.Now().UTC().Add(time.Hour).UnixMilli()
	if _, err := db.Exec(`INSERT INTO enroll_codes(code_hash, expires_at) VALUES (?, ?)`, hashSecret(oldCode), future); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.AuthenticateAPIToken(ctx, readPlain, APITokenScopeRead); err != nil {
		t.Fatalf("existing read token after migration: %v", err)
	}
	if _, err := st.Enroll(ctx, "legacy", oldCode); err != nil {
		t.Fatalf("existing enroll code after migration: %v", err)
	}
	enrollPlain, _, err := st.CreateAPIToken(ctx, "builder", APITokenScopeEnroll)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthenticateAPIToken(ctx, enrollPlain, APITokenScopeEnroll); err != nil {
		t.Fatal(err)
	}
	code, _, err := st.CreateBoundEnrollCode(ctx, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, "fresh", code); err != nil {
		t.Fatal(err)
	}
}
