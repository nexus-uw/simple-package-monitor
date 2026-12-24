package collect

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestCollectHeldPhasedAndNewDep(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n")
	mustWrite(t, filepath.Join(root, "proc/uptime"), "100.0 1.0\n")
	mustWrite(t, filepath.Join(root, "proc/sys/kernel/osrelease"), "6.8.0-45-generic\n")
	mustWrite(t, filepath.Join(root, "var/lib/dpkg/status"), "Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n\n")
	mustWrite(t, filepath.Join(root, "var/lib/apt/lists/inrelease"), "x\n")

	const upOut = `The following packages have been kept back:
  fwupd
The following upgrades have been deferred due to phasing:
  pkg-phased
The following packages will be upgraded:
  openssl
Inst openssl [3.0.13-1] (3.0.13-2 Ubuntu:24.04/noble-security [amd64])
`
	const distOut = `Inst openssl [3.0.13-1] (3.0.13-2 Ubuntu:24.04/noble-security [amd64])
Inst fwupd [1.9.10-1] (1.9.20-1 Ubuntu:24.04/noble-updates [amd64])
Inst libnewdep1 (1.0-1 Ubuntu:24.04/noble-security [amd64])
`
	var queried []string
	got := Collect(context.Background(), Options{
		Root:         root,
		AgentVersion: "1.0.0",
		Now:          func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) },
		Hostname:     func() (string, error) { return "web-01.example.com", nil },
		AptUpgrade:   func(context.Context) (string, error) { return upOut, nil },
		AptDistUpgrade: func(context.Context) (string, error) {
			return distOut, nil
		},
		AptHold: func(context.Context) ([]string, error) {
			return []string{"pkg-held", "pkg-current"}, nil
		},
		AptPolicy: func(_ context.Context, names []string) (string, error) {
			queried = append([]string(nil), names...)
			return `pkg-current:
  Installed: 1.0
  Candidate: 1.0
pkg-held:
  Installed: 2.0-1
  Candidate: 2.1-1
pkg-phased:
  Installed: 3.0-1
  Candidate: 3.1-1
`, nil
		},
		AptConfig: func(context.Context) (string, error) { return "", nil },
	})
	if err := report.Validate(got); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(got.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", got.Errors)
	}
	wantQueried := []string{"pkg-current", "pkg-held", "pkg-phased"}
	if !reflect.DeepEqual(queried, wantQueried) {
		t.Errorf("queried policy = %v, want %v", queried, wantQueried)
	}
	if got.Apt.SecurityCount != 1 {
		t.Errorf("security_count = %d, want 1 (uninstalled libnewdep1 must not count)", got.Apt.SecurityCount)
	}
	byName := map[string]report.Package{}
	for _, p := range got.Apt.Packages {
		byName[p.Name] = p
	}
	if _, ok := byName["pkg-current"]; ok {
		t.Errorf("pkg-current at latest candidate should not be added: %+v", byName["pkg-current"])
	}
	if p := byName["openssl"]; !p.Security || p.HeldBack || p.HoldReason != report.HoldNone {
		t.Errorf("openssl = %+v", p)
	}
	if p := byName["fwupd"]; p.Security || !p.HeldBack || p.HoldReason != report.HoldKeptBack {
		t.Errorf("fwupd = %+v", p)
	}
	if p := byName["libnewdep1"]; p.Security || p.HoldReason != report.HoldNewDep {
		t.Errorf("libnewdep1 = %+v", p)
	}
	if p := byName["pkg-held"]; p.Security || !p.HeldBack || p.HoldReason != report.HoldManual || p.Installed != "2.0-1" || p.Candidate != "2.1-1" {
		t.Errorf("pkg-held = %+v", p)
	}
	if p := byName["pkg-phased"]; p.Security || !p.HeldBack || p.HoldReason != report.HoldPhased || p.Installed != "3.0-1" || p.Candidate != "3.1-1" {
		t.Errorf("pkg-phased = %+v", p)
	}
}

func TestRunAptHoldFallsBackToDpkg(t *testing.T) {
	dir := t.TempDir()
	dpkg := filepath.Join(dir, "dpkg")
	body := "#!/bin/sh\nprintf 'curl\\t\\tinstall\\nnginx\\t\\thold\\n'\n"
	if err := os.WriteFile(dpkg, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	got, err := runAptHold(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"nginx"}) {
		t.Fatalf("got %v, want [nginx]", got)
	}
}
