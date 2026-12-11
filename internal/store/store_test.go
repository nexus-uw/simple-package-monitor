package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestOpenMigrateAndForeignKeys(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	info, err := os.Stat(filepath.Join(dir, DBFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}

	var fk int
	if err := st.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys %d", fk)
	}
	var mode string
	if err := st.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode %q", mode)
	}
	if _, err := st.db.Exec(`INSERT INTO packages(host_id, name, arch, installed, candidate, security, held_back, origin) VALUES (999, 'a', 'amd64', '', '1', 0, 0, '')`); err == nil {
		t.Fatal("expected foreign key failure")
	}

	st.Close()
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	var n int
	if err := st2.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != len(migrations) {
		t.Fatalf("migrations %d", n)
	}
}

func TestTokenIsHashed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHost(ctx, "web1"); err != ErrExists {
		t.Fatalf("second add: %v", err)
	}
	if _, err := st.AddHost(ctx, "../etc"); err != ErrBadName {
		t.Fatalf("bad name: %v", err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil || host.Name != "web1" {
		t.Fatalf("auth %+v %v", host, err)
	}
	if _, err := st.Authenticate(ctx, token+"x"); err != ErrNotFound {
		t.Fatalf("bad token: %v", err)
	}

	if _, err := st.db.Exec("PRAGMA wal_checkpoint(FULL)"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{DBFile, DBFile + "-wal"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(token)) {
			t.Fatalf("plaintext token stored in %s", name)
		}
	}
	var hashes int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM host_tokens WHERE token_hash = ?`, hashSecret(token)).Scan(&hashes); err != nil {
		t.Fatal(err)
	}
	if hashes != 1 {
		t.Fatalf("hash rows %d", hashes)
	}
}

func TestSaveReportReplacesPackages(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	token, err := st.AddHost(ctx, "db1")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	first := sampleReport("1.2.3")
	raw := []byte(`{"schema_version":1,"hostname":"db1"}`)
	if err := st.SaveReport(ctx, host.ID, first, raw, Seen{OSID: "debian", OSVersionID: "12", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	second := sampleReport("1.2.4")
	second.Apt.Packages = []report.Package{{
		Name: "libc6", Arch: "amd64", Installed: "2.36", Candidate: "2.37", Origin: "Debian:12/bookworm-updates",
	}}
	second.Apt.PendingCount = 1
	second.Apt.SecurityCount = 0
	if err := st.SaveReport(ctx, host.ID, second, raw, Seen{OSID: "debian", OSVersionID: "12", Arch: "arm64"}); err != nil {
		t.Fatal(err)
	}
	got, err := st.Packages(ctx, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "libc6" || got[0].HeldBack || got[0].Security {
		t.Fatalf("packages %+v", got)
	}
	n, err := st.ReportCount(ctx, host.ID)
	if err != nil || n != 2 {
		t.Fatalf("reports %d %v", n, err)
	}
	h, err := st.HostByName(ctx, "db1")
	if err != nil {
		t.Fatal(err)
	}
	if h.AgentVersion != "1.2.4" || h.Arch != "arm64" || h.OSID != "debian" || h.OSVersionID != "12" || h.Hostname != "db1" {
		t.Fatalf("host %+v", h)
	}
	if h.LastSeen.IsZero() || time.Since(h.LastSeen) > time.Minute {
		t.Fatalf("last_seen %s", h.LastSeen)
	}
	list, err := st.ListHosts(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "db1" {
		t.Fatalf("list %+v %v", list, err)
	}
}

func TestEnrollCodeOnce(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	code, err := st.CreateEnrollCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	token, err := st.Enroll(ctx, "edge", code)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authenticate(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, "other", code); err != ErrBadCode {
		t.Fatalf("reuse: %v", err)
	}
	if _, err := st.Enroll(ctx, "edge", "nope"); err != ErrBadCode {
		t.Fatalf("bad code: %v", err)
	}
	code2, err := st.CreateEnrollCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, "edge", code2); err != ErrExists {
		t.Fatalf("exists: %v", err)
	}
}

func openStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func sampleReport(version string) report.Report {
	r := report.New(version, time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	r.Host.Hostname = "db1"
	r.Host.MachineIDHash = "sha256:abc"
	r.Kernel = report.Kernel{Running: "6.1.0", NewestInstalled: "6.1.0"}
	r.Apt.Packages = []report.Package{
		{Name: "openssl", Arch: "amd64", Installed: "3.0.0", Candidate: "3.0.1", Security: true, Origin: "Debian-Security:12/bookworm-security"},
		{Name: "bash", Arch: "amd64", Installed: "5.2", Candidate: "5.2.15", Origin: "Debian:12/bookworm-updates"},
	}
	r.Apt.PendingCount = 2
	r.Apt.SecurityCount = 1
	return r
}
