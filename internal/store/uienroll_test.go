package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestUIEnrollCodeTTL(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	before := time.Now().UTC()
	uiCode, err := st.CreateUIEnrollCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cliCode, err := st.CreateEnrollCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, DBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	expiry := func(code string) time.Time {
		var ms int64
		if err := db.QueryRow(`SELECT expires_at FROM enroll_codes WHERE code_hash = ?`, hashSecret(code)).Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return time.UnixMilli(ms).UTC()
	}
	if d := expiry(uiCode).Sub(before); d < UIEnrollTTL-time.Minute || d > UIEnrollTTL+time.Minute {
		t.Fatalf("ui code ttl %s", d)
	}
	if d := expiry(cliCode).Sub(before); d < EnrollTTL-time.Minute || d > EnrollTTL+time.Minute {
		t.Fatalf("cli code ttl %s", d)
	}
	if _, err := st.Enroll(ctx, "web2", uiCode); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, "web3", uiCode); err != ErrBadCode {
		t.Fatalf("reuse: %v", err)
	}
}
