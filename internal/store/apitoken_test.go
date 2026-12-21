package store

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestAPITokensAndAudit(t *testing.T) {
	ctx := context.Background()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, _, err := st.CreateAPIToken(ctx, "bad name!", APITokenScopeRead); !errors.Is(err, ErrBadName) {
		t.Fatalf("expected ErrBadName, got %v", err)
	}
	if _, _, err := st.CreateAPIToken(ctx, "admin-tok", "write"); !errors.Is(err, ErrBadScope) {
		t.Fatalf("expected ErrBadScope, got %v", err)
	}

	plain, meta, err := st.CreateAPIToken(ctx, "reader-1", APITokenScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, APITokenPrefix) || len(plain) < len(APITokenPrefix)+40 {
		t.Fatalf("unexpected token format: %q", plain)
	}
	if meta.ID <= 0 || meta.Name != "reader-1" || meta.Scope != APITokenScopeRead || meta.CreatedAt.IsZero() {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	if _, _, err := st.CreateAPIToken(ctx, "reader-1", APITokenScopeRead); !errors.Is(err, ErrTokenExists) {
		t.Fatalf("expected ErrTokenExists, got %v", err)
	}

	authed, err := st.AuthenticateAPIToken(ctx, plain, APITokenScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	if authed.ID != meta.ID || authed.Name != "reader-1" || authed.LastUsedAt.IsZero() {
		t.Fatalf("unexpected authed token: %+v", authed)
	}

	if _, err := st.AuthenticateAPIToken(ctx, plain, "write"); !errors.Is(err, ErrBadScope) {
		t.Fatalf("expected ErrBadScope, got %v", err)
	}

	if _, err := st.AuthenticateAPIToken(ctx, "spm_ro_nonexistent", APITokenScopeRead); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	list, err := st.ListAPITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "reader-1" || list[0].LastUsedAt.IsZero() || !list[0].RevokedAt.IsZero() {
		t.Fatalf("unexpected list: %+v", list)
	}

	if err := st.RecordAPIAudit(ctx, meta.ID, meta.Name, "api", "GET /api/v1/summary", "ok"); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAPIAudit(ctx, meta.ID, meta.Name, "mcp", "fleet_summary", "ok"); err != nil {
		t.Fatal(err)
	}
	entries, err := st.ListAPIAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Surface != "mcp" || entries[0].Action != "fleet_summary" || entries[1].Surface != "api" {
		t.Fatalf("unexpected audit entries: %+v", entries)
	}

	if err := st.RevokeAPIToken(ctx, "reader-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthenticateAPIToken(ctx, plain, APITokenScopeRead); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected revoked token to fail auth, got %v", err)
	}
	if err := st.RevokeAPIToken(ctx, "reader-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected second revoke to return ErrNotFound, got %v", err)
	}

	_, meta2, err := st.CreateAPIToken(ctx, "reader-2", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeAPIToken(ctx, strconv.FormatInt(meta2.ID, 10)); err != nil {
		t.Fatal(err)
	}
}
