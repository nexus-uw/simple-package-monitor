package collect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestCollectFixtureRoot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc/os-release"), `
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
ID=debian
`)
	mustWrite(t, filepath.Join(root, "etc/machine-id"), "0123456789abcdef0123456789abcdef\n")
	mustWrite(t, filepath.Join(root, "proc/uptime"), "1234567.89 99.00\n")
	mustWrite(t, filepath.Join(root, "proc/sys/kernel/osrelease"), "6.12.48+deb13-amd64\n")
	mustWrite(t, filepath.Join(root, "var/lib/dpkg/status"), `
Package: linux-image-amd64
Status: install ok installed
Architecture: amd64
Version: 6.12.57-1

Package: linux-image-6.12.48+deb13-amd64
Status: install ok installed
Architecture: amd64
Version: 6.12.48-1

Package: linux-image-6.12.57+deb13-amd64-dbg
Status: install ok installed
Architecture: amd64
Version: 6.12.57-1

Package: linux-image-6.12.57+deb13-amd64
Status: install ok installed
Architecture: amd64
Version: 6.12.57-1

Package: linux-image-unsigned-6.8.0-45-generic
Status: install ok installed
Architecture: amd64
Version: 6.8.0-45.45

Package: leftover
Status: install ok unpacked
Architecture: amd64
Version: 1
`)
	mustWrite(t, filepath.Join(root, "run/reboot-required"), "*** System restart required ***\n")
	mustWrite(t, filepath.Join(root, "run/reboot-required.pkgs"), "linux-image-amd64\n\nlibc6\nlinux-image-amd64\n")

	oldList := filepath.Join(root, "var/lib/apt/lists/old_InRelease")
	newList := filepath.Join(root, "var/lib/apt/lists/deb.debian.org_debian_dists_trixie_InRelease")
	lock := filepath.Join(root, "var/lib/apt/lists/lock")
	partial := filepath.Join(root, "var/lib/apt/lists/partial/newer")
	mustWrite(t, oldList, "old\n")
	mustWrite(t, newList, "new\n")
	mustWrite(t, lock, "lock\n")
	mustWrite(t, partial, "partial\n")
	link := filepath.Join(root, "var/lib/apt/lists/escape")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Fatal(err)
	}
	oldT := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	newT := time.Date(2026, 12, 10, 6, 12, 3, 0, time.UTC)
	future := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	chtimes(t, oldList, oldT)
	chtimes(t, newList, newT)
	chtimes(t, lock, future)
	chtimes(t, partial, future)

	when := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	const aptOut = "Inst openssl [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])\n" +
		"Inst curl [8.14.1-2] (8.14.1-2+deb13u1 Debian:13/stable [amd64])\n" +
		"Conf openssl (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])\n"
	const distOut = aptOut +
		"Inst linux-image-6.12.63+deb13-amd64 (6.12.63-1 Debian:13/stable [amd64])\n"

	got := Collect(context.Background(), Options{
		Root:         root,
		AgentVersion: "0.1.0",
		Now:          func() time.Time { return when },
		Hostname:     func() (string, error) { return "web1", nil },
		AptUpgrade:   func(context.Context) (string, error) { return aptOut, nil },
		AptDistUpgrade: func(context.Context) (string, error) {
			return distOut, nil
		},
		AptConfig: func(context.Context) (string, error) { return "", nil },
	})
	if err := report.Validate(got); err != nil {
		t.Fatal(err)
	}
	if got.Host.Hostname != "web1" {
		t.Fatalf("hostname %q", got.Host.Hostname)
	}
	if got.Host.MachineIDHash != hashMachineID("0123456789abcdef0123456789abcdef") {
		t.Fatalf("machine id hash %q", got.Host.MachineIDHash)
	}
	if got.Host.OS != (report.OS{ID: "debian", VersionID: "13", PrettyName: "Debian GNU/Linux 13 (trixie)"}) {
		t.Fatalf("os %+v", got.Host.OS)
	}
	if got.UptimeSeconds != 1234567 {
		t.Fatalf("uptime %d", got.UptimeSeconds)
	}
	if got.Kernel.Running != "6.12.48+deb13-amd64" || got.Kernel.NewestInstalled != "6.12.57+deb13-amd64" {
		t.Fatalf("kernel %+v", got.Kernel)
	}
	if !got.RebootRequired.Required {
		t.Fatal("expected reboot required")
	}
	if strings.Join(got.RebootRequired.Packages, ",") != "linux-image-amd64,libc6" {
		t.Fatalf("reboot packages %v", got.RebootRequired.Packages)
	}
	if got.Apt.ListsUpdatedAt == nil || !got.Apt.ListsUpdatedAt.Equal(newT) {
		t.Fatalf("lists mtime %v", got.Apt.ListsUpdatedAt)
	}
	if got.Apt.PendingCount != 3 || got.Apt.SecurityCount != 1 {
		t.Fatalf("counts pending=%d security=%d", got.Apt.PendingCount, got.Apt.SecurityCount)
	}
	if got.Apt.Packages[0].Name != "openssl" || !got.Apt.Packages[0].Security || got.Apt.Packages[0].HeldBack {
		t.Fatalf("first package %+v", got.Apt.Packages[0])
	}
	if got.Apt.Packages[2].Name != "linux-image-6.12.63+deb13-amd64" || !got.Apt.Packages[2].HeldBack {
		t.Fatalf("held back package %+v", got.Apt.Packages[2])
	}
	if len(got.Errors) != 0 {
		t.Fatalf("unexpected errors %v", got.Errors)
	}
	if !got.ReportedAt.Equal(when) {
		t.Fatalf("reported_at %s", got.ReportedAt)
	}
}

func TestHashMachineID(t *testing.T) {
	// sha256("abc")
	const want = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := hashMachineID("abc\n"); got != want {
		t.Fatalf("got %s", got)
	}
	if hashMachineID(" \n") != "" {
		t.Fatal("blank machine-id should be omitted")
	}
}

func TestNoKernelPackageRepeatsRunning(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc/os-release"), "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n")
	mustWrite(t, filepath.Join(root, "proc/uptime"), "10.1 1\n")
	mustWrite(t, filepath.Join(root, "proc/sys/kernel/osrelease"), "6.8.0-45-generic\n")
	mustWrite(t, filepath.Join(root, "var/lib/dpkg/status"), "Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n\n")
	mustWrite(t, filepath.Join(root, "var/lib/apt/lists/inrelease"), "x\n")

	got := Collect(context.Background(), Options{
		Root:     root,
		Now:      func() time.Time { return time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC) },
		Hostname: func() (string, error) { return "h", nil },
		AptUpgrade: func(context.Context) (string, error) {
			return "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", nil
		},
		AptDistUpgrade: func(context.Context) (string, error) {
			return "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", nil
		},
		AptConfig: func(context.Context) (string, error) { return "", nil },
	})
	if err := report.Validate(got); err != nil {
		t.Fatal(err)
	}
	if got.Kernel.NewestInstalled != got.Kernel.Running {
		t.Fatalf("kernel %+v", got.Kernel)
	}
	if got.RebootRequired.Required {
		t.Fatal("reboot flag should be absent")
	}
	if got.Host.MachineIDHash != "" {
		t.Fatal("missing machine-id should be omitted, not an error")
	}
}

func TestRunAptGetIsSimulateOnly(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "args")
	envLog := filepath.Join(dir, "env")
	script := filepath.Join(dir, "apt-get")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$0\" \"$@\" > " + shellQuote(log) + "\n" +
		"env > " + shellQuote(envLog) + "\n" +
		"echo '0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("APT_CONFIG", "/tmp/should-not-leak")
	t.Setenv("SPM_SECRET", "nope")

	for _, sub := range []string{"upgrade", "dist-upgrade"} {
		out, err := runAptSim(context.Background(), sub)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "0 upgraded") {
			t.Fatalf("stdout %q", out)
		}
		raw, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		want := aptGetArgs(sub)
		if len(lines) != 1+len(want) {
			t.Fatalf("recorded argv %q", lines)
		}
		if !strings.HasPrefix(lines[0], "/") || filepath.Base(lines[0]) != "apt-get" {
			t.Fatalf("argv0 %q", lines[0])
		}
		gotArgs := lines[1:]
		if strings.Join(gotArgs, "\n") != strings.Join(want, "\n") {
			t.Fatalf("args\n got  %q\n want %q", gotArgs, want)
		}
		if gotArgs[len(gotArgs)-1] != sub {
			t.Fatalf("subcommand %q", gotArgs)
		}
		for _, a := range gotArgs[:len(gotArgs)-1] {
			switch a {
			case "update", "install", "upgrade", "dist-upgrade", "full-upgrade", "remove", "purge", "sh", "-c":
				t.Fatalf("forbidden argument %q in %q", a, gotArgs)
			}
		}
	}
	if _, err := runAptSim(context.Background(), "update"); err == nil {
		t.Fatal("update was accepted")
	}
	env, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	text := string(env)
	for _, leak := range []string{"SPM_SECRET", "APT_CONFIG", "should-not-leak", "nope"} {
		if strings.Contains(text, leak) {
			t.Fatalf("environment leaked %q:\n%s", leak, text)
		}
	}
	if !strings.Contains(text, "LC_ALL=C") {
		t.Fatalf("expected LC_ALL=C in child env:\n%s", text)
	}
}

func TestLiveCollect(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("tests must not run the collector as root")
	}
	if _, err := exec.LookPath("apt-get"); err != nil {
		t.Skip("apt-get not installed")
	}
	got := Collect(context.Background(), Options{AgentVersion: "0.1.0"})
	if err := report.Validate(got); err != nil {
		t.Fatalf("validate: %v\nerrors: %v", err, got.Errors)
	}
	if got.SchemaVersion != 1 {
		t.Fatalf("schema %d", got.SchemaVersion)
	}
	if got.Host.Hostname == "" {
		t.Fatal("empty hostname")
	}
	if got.Host.OS.ID == "" {
		t.Fatalf("empty os id, errors=%v", got.Errors)
	}
}

func mustWrite(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func chtimes(t *testing.T, path string, when time.Time) {
	t.Helper()
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
