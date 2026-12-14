package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
)

func TestSetupTokenIsHashedAndSingleUse(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)

	token, created, err := st.EnsureSetupToken(ctx)
	if err != nil || !created || token == "" {
		t.Fatalf("setup %q created=%v err=%v", token, created, err)
	}
	again, created, err := st.EnsureSetupToken(ctx)
	if err != nil || created || again != "" {
		t.Fatalf("second setup %q created=%v err=%v", again, created, err)
	}
	assertSecretAbsent(t, st, token)

	hash, err := auth.Hash("a-long-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RedeemSetup(ctx, token, "ada", hash); err != nil {
		t.Fatal(err)
	}
	got, err := st.PasswordHash(ctx, "ada")
	if err != nil || !auth.Verify(got, "a-long-password") {
		t.Fatalf("hash verify %v", err)
	}
	if _, created, err := st.EnsureSetupToken(ctx); err != nil || created {
		t.Fatalf("setup after user created=%v err=%v", created, err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	if err := st.RedeemSetup(ctx, token, "ada", hash); err != ErrBadCode {
		t.Fatalf("reuse: %v", err)
	}
}

func TestResetTokenReplacesPassword(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	first, err := auth.Hash("first-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", first); err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", first); err != ErrExists {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := st.CreateResetToken(ctx, "missing"); err != ErrNotFound {
		t.Fatalf("missing user: %v", err)
	}
	token, err := st.CreateResetToken(ctx, "ada")
	if err != nil {
		t.Fatal(err)
	}
	assertSecretAbsent(t, st, token)
	next, err := auth.Hash("second-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RedeemReset(ctx, token, next); err != nil {
		t.Fatal(err)
	}
	got, err := st.PasswordHash(ctx, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Verify(got, "first-password") || !auth.Verify(got, "second-password") {
		t.Fatal("password was not replaced")
	}
	if err := st.RedeemReset(ctx, token, next); err != ErrBadCode {
		t.Fatalf("reuse: %v", err)
	}
}

func assertSecretAbsent(t *testing.T, st *Store, secret string) {
	t.Helper()
	if _, err := st.db.Exec("PRAGMA wal_checkpoint(FULL)"); err != nil {
		t.Fatal(err)
	}
	var path string
	if err := st.db.QueryRow("PRAGMA database_list").Scan(new(int), new(string), &path); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + "-wal"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("plaintext secret stored in %s", filepath.Base(name))
		}
	}
}
