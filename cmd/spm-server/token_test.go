package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestTokenCLI(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "SPM_DATA_DIR" {
			return dir
		}
		return ""
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"token", "add", "--name", "cli-reader", "--scope", "read"}, getenv, &out, &errBuf, ctx); code != 0 {
		t.Fatalf("token add failed: code=%d stderr=%s", code, errBuf.String())
	}
	plain := strings.TrimSpace(out.String())
	if !strings.HasPrefix(plain, "spm_ro_") {
		t.Fatalf("unexpected token stdout: %q", plain)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"token", "add", "--name", "bad", "--scope", "write"}, getenv, &out, &errBuf, ctx); code == 0 {
		t.Fatal("expected write scope to fail")
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"token", "list"}, getenv, &out, &errBuf, ctx); code != 0 {
		t.Fatalf("token list failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "cli-reader") || !strings.Contains(out.String(), "active") || strings.Contains(out.String(), plain) {
		t.Fatalf("unexpected token list output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"token", "revoke", "cli-reader"}, getenv, &out, &errBuf, ctx); code != 0 {
		t.Fatalf("token revoke failed: code=%d stderr=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"token", "list"}, getenv, &out, &errBuf, ctx); code != 0 {
		t.Fatalf("token list after revoke failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "revoked") {
		t.Fatalf("expected revoked status in list: %q", out.String())
	}
}

func TestTokenCLIEnrollScope(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "SPM_DATA_DIR" {
			return dir
		}
		return ""
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"token", "add", "--name", "builder", "--scope", "enroll"}, getenv, &out, &errBuf, ctx); code != 0 {
		t.Fatalf("token add enroll failed: code=%d stderr=%s", code, errBuf.String())
	}
	if plain := strings.TrimSpace(out.String()); !strings.HasPrefix(plain, "spm_enroll_") {
		t.Fatalf("unexpected token stdout: %q", plain)
	}
	out.Reset()
	if code := run([]string{"token", "list"}, getenv, &out, &errBuf, ctx); code != 0 || !strings.Contains(out.String(), "\tenroll\t") {
		t.Fatalf("token list: code=%d out=%q", code, out.String())
	}
}
