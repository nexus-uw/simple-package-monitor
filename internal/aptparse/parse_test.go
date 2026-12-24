package aptparse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestParseSynthetic(t *testing.T) {
	const output = `
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  openssl curl
2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst openssl [3.0.15-1~deb12u1] (3.0.16-1~deb12u1 Debian-Security:12/stable-security [amd64])
Inst curl [8.14.1-2] (8.14.1-2+deb13u1 Debian:13/stable [amd64])
Inst libssl3:arm64 [3.0.2-0ubuntu1.18] (3.0.2-0ubuntu1.19 Ubuntu:22.04/jammy-security [arm64])
Inst linux-image-6.8.0-51-generic (6.8.0-51.52 Ubuntu:24.04/noble-updates [amd64])
Inst foo [1.0] (2.0 Debian:12/bookworm, Debian-Security:12/stable-security [all])
Inst broken [1.0] (2.0 Debian:12/stable [amd64]) [other on broken]
Inst openssh-server [1:9.2p1-2] (1:10.0p1-7+deb13u1 Debian:13/stable [amd64])
Inst localpkg [1.0] (1.1 localhost [all])
Inst doc-example [1.0] (1.1 Debian:13-security [amd64])
Conf openssl (3.0.16-1~deb12u1 Debian-Security:12/stable-security [amd64])
Conf curl (8.14.1-2+deb13u1 Debian:13/stable [amd64])
Remv linux-image-6.1.0-21-amd64 [6.1.0-21-1]
Purg oldpkg [1.0]
Inst not a valid line
`
	got, bad := Parse(output)
	if len(bad) != 1 || !strings.HasPrefix(bad[0], "Inst not a valid") {
		t.Fatalf("unparsed = %#v", bad)
	}
	want := []report.Package{
		{Name: "openssl", Arch: "amd64", Installed: "3.0.15-1~deb12u1", Candidate: "3.0.16-1~deb12u1", Security: true, Origin: "Debian-Security:12/stable-security"},
		{Name: "curl", Arch: "amd64", Installed: "8.14.1-2", Candidate: "8.14.1-2+deb13u1", Security: false, Origin: "Debian:13/stable"},
		{Name: "libssl3", Arch: "arm64", Installed: "3.0.2-0ubuntu1.18", Candidate: "3.0.2-0ubuntu1.19", Security: true, Origin: "Ubuntu:22.04/jammy-security"},
		{Name: "linux-image-6.8.0-51-generic", Arch: "amd64", Installed: "", Candidate: "6.8.0-51.52", Security: false, HoldReason: report.HoldNewDep, Origin: "Ubuntu:24.04/noble-updates"},
		{Name: "foo", Arch: "all", Installed: "1.0", Candidate: "2.0", Security: true, Origin: "Debian:12/bookworm, Debian-Security:12/stable-security"},
		{Name: "broken", Arch: "amd64", Installed: "1.0", Candidate: "2.0", Security: false, Origin: "Debian:12/stable"},
		{Name: "openssh-server", Arch: "amd64", Installed: "1:9.2p1-2", Candidate: "1:10.0p1-7+deb13u1", Security: false, Origin: "Debian:13/stable"},
		{Name: "localpkg", Arch: "all", Installed: "1.0", Candidate: "1.1", Security: false, Origin: "localhost"},
		{Name: "doc-example", Arch: "amd64", Installed: "1.0", Candidate: "1.1", Security: true, Origin: "Debian:13-security"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d packages, want %d\n%#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("package %d\n got  %+v\n want %+v", i, got[i], want[i])
		}
	}
}

func TestParseUbuntu2404ArchiveLine(t *testing.T) {
	// Real apt 2.8.4 lines from Ubuntu 24.04 after apt-get update on 2026-12-10.
	// bsdutils is in both pockets; tar is security-only. The same candidate in
	// a -security suite is a security update.
	const output = "" +
		"Inst bsdutils [1:2.39.3-9ubuntu6.6] (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
		"Inst tar [1.35+dfsg-3ubuntu0.4] (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-security [amd64])\n" +
		"Conf bsdutils (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n"
	got, bad := Parse(output)
	if len(bad) != 0 {
		t.Fatal(bad)
	}
	if len(got) != 2 {
		t.Fatalf("%#v", got)
	}
	if got[0].Name != "bsdutils" || got[0].Installed != "1:2.39.3-9ubuntu6.6" || !got[0].Security {
		t.Fatalf("%+v", got[0])
	}
	if got[0].Origin != "Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security" {
		t.Fatalf("origin %q", got[0].Origin)
	}
	if got[1].Name != "tar" || !got[1].Security || got[1].Origin != "Ubuntu:24.04/noble-security" {
		t.Fatalf("%+v", got[1])
	}
}

func TestParseEmptyUpgrade(t *testing.T) {
	const output = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
	got, bad := Parse(output)
	if len(got) != 0 || len(bad) != 0 {
		t.Fatalf("got %#v bad %#v", got, bad)
	}
}

func TestParseIgnoresNonInst(t *testing.T) {
	got, bad := Parse("Remv only [1.0]\nConf only (1.0 Debian:12/stable [amd64])\n")
	if len(got) != 0 || bad != nil {
		t.Fatalf("got %#v bad %#v", got, bad)
	}
}

func TestIsSecurityOrigin(t *testing.T) {
	sec := []string{
		"Debian-Security:12/stable-security",
		"Debian-Security:12/oldstable-security",
		"Debian-Security:13/stable-security",
		"Ubuntu:22.04/jammy-security",
		"Ubuntu:24.04/noble-security",
		"UbuntuESM:22.04/jammy-infra-security",
		"Debian:13-security",
		"Debian:12/bookworm, Debian-Security:12/stable-security",
	}
	for _, o := range sec {
		if !IsSecurityOrigin(o) {
			t.Errorf("expected security: %s", o)
		}
	}
	plain := []string{
		"",
		"localhost",
		"Debian:12/stable",
		"Debian:12/bookworm-updates",
		"Debian:13/stable",
		"Ubuntu:22.04/jammy-updates",
		"Ubuntu:24.04/noble-updates",
		"Ubuntu:24.04/noble-proposed",
		"Debian:12/stable-security-proposed",
	}
	for _, o := range plain {
		if IsSecurityOrigin(o) {
			t.Errorf("expected non-security: %s", o)
		}
	}
}

func TestCapturedFixtures(t *testing.T) {
	dir := filepath.Join("testdata")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".txt") {
			continue
		}
		seen[name] = true
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), "\nInst ") && !strings.HasPrefix(string(raw), "Inst ") {
				t.Fatalf("fixture %s has no Inst line; it is not an upgrade capture", name)
			}
			pkgs, bad := Parse(string(raw))
			if len(bad) != 0 {
				t.Fatalf("unparsed Inst lines: %v", bad)
			}
			if len(pkgs) == 0 {
				t.Fatal("parsed zero packages")
			}
			expRaw, err := os.ReadFile(filepath.Join(dir, strings.TrimSuffix(name, ".txt")+".expect"))
			if err != nil {
				t.Fatal(err)
			}
			want := parseExpect(t, string(expRaw))
			if len(pkgs) != len(want) {
				t.Fatalf("got %d packages, want %d\n%#v", len(pkgs), len(want), pkgs)
			}
			for i := range want {
				if pkgs[i] != want[i] {
					t.Errorf("package %d\n got  %+v\n want %+v", i, pkgs[i], want[i])
				}
			}
			sec := 0
			for _, p := range pkgs {
				if p.Security {
					sec++
					if !IsSecurityOrigin(p.Origin) {
						t.Errorf("%s marked security but origin %q is not", p.Name, p.Origin)
					}
				}
			}
			if sec == 0 {
				t.Fatal("fixture has no security upgrade; captures should include one")
			}
		})
	}
	for _, name := range []string{
		"debian-12.txt",
		"debian-13.txt",
		"ubuntu-22.04.txt",
		"ubuntu-24.04.txt",
	} {
		if !seen[name] {
			t.Errorf("missing captured fixture %s", name)
		}
	}
}

// parseExpect reads lines of:
//
//	name arch installed candidate security origin
//
// origin may contain spaces. security is "security" or "other".
func parseExpect(t *testing.T, text string) []report.Package {
	t.Helper()
	var out []report.Package
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, " ", 6)
		if len(fields) != 6 {
			t.Fatalf("bad expect line %q", line)
		}
		sec := false
		switch fields[4] {
		case "security":
			sec = true
		case "other":
			sec = false
		default:
			t.Fatalf("bad security field in %q", line)
		}
		installed := fields[2]
		if installed == "-" {
			installed = ""
		}
		out = append(out, report.Package{
			Name:      fields[0],
			Arch:      fields[1],
			Installed: installed,
			Candidate: fields[3],
			Security:  sec,
			Origin:    fields[5],
		})
	}
	return out
}
