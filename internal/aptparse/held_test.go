package aptparse

import (
	"reflect"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestParseUninstalledSecurityDepNotFlagged(t *testing.T) {
	const out = "Inst libnewdep1 (1.2.3-1 Ubuntu:24.04/noble-security [amd64])\n" +
		"Inst fwupd [1.9.10-1] (1.9.20-1 Ubuntu:24.04/noble-updates [amd64])\n"
	pkgs, bad := Parse(out)
	if len(bad) != 0 {
		t.Fatalf("unexpected bad lines: %v", bad)
	}
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Security {
		t.Errorf("uninstalled new dependency marked security: %+v", pkgs[0])
	}
	if pkgs[0].HoldReason != report.HoldNewDep {
		t.Errorf("new dep hold_reason = %q, want %q", pkgs[0].HoldReason, report.HoldNewDep)
	}
	if pkgs[1].Security || pkgs[1].HoldReason != report.HoldNone {
		t.Errorf("ordinary upgrade unexpected flags: %+v", pkgs[1])
	}
}

func TestParseHeldSections(t *testing.T) {
	const out = "Reading package lists...\r\n" +
		"The following packages have been kept back:\r\n" +
		"  fwupd linux-generic\r\n" +
		"  linux-headers-generic\r\n" +
		"The following upgrades have been deferred due to phasing:\r\n" +
		"  python3-software-properties\r\n" +
		"The following packages will be upgraded:\r\n" +
		"  curl\r\n" +
		"1 upgraded, 0 newly installed, 0 to remove and 4 not upgraded.\r\n"
	kept, phased := ParseHeldSections(out)
	wantKept := []string{"fwupd", "linux-generic", "linux-headers-generic"}
	wantPhased := []string{"python3-software-properties"}
	if !reflect.DeepEqual(kept, wantKept) {
		t.Errorf("kept = %v, want %v", kept, wantKept)
	}
	if !reflect.DeepEqual(phased, wantPhased) {
		t.Errorf("phased = %v, want %v", phased, wantPhased)
	}
}

func TestParseHeldListsAndSelections(t *testing.T) {
	got := ParseHeldList("nginx\r\n\n  postgresql:amd64  \n")
	want := []string{"nginx", "postgresql:amd64"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseHeldList = %v, want %v", got, want)
	}
	sel := ParseDpkgSelectionsHeld("curl\t\t\tinstall\nnginx\t\t\thold\noldpkg\t\t\tdeinstall\nlibfoo:i386\thold\n")
	wantSel := []string{"nginx", "libfoo:i386"}
	if !reflect.DeepEqual(sel, wantSel) {
		t.Errorf("ParseDpkgSelectionsHeld = %v, want %v", sel, wantSel)
	}
}

func TestParseAptCachePolicy(t *testing.T) {
	const out = `nginx:
  Installed: 1.24.0-2ubuntu7
  Candidate: 1.24.0-2ubuntu7.1
  Version table:
libfoo:i386:
  Installed: (none)
  Candidate: 2.0-1
python3-software-properties:
  Installed: 0.99.48
  Candidate: 0.99.49.1
`
	got := ParseAptCachePolicy(out)
	want := []PolicyEntry{
		{Name: "nginx", Arch: "", Installed: "1.24.0-2ubuntu7", Candidate: "1.24.0-2ubuntu7.1"},
		{Name: "libfoo", Arch: "i386", Installed: "", Candidate: "2.0-1"},
		{Name: "python3-software-properties", Arch: "", Installed: "0.99.48", Candidate: "0.99.49.1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("policy = %+v, want %+v", got, want)
	}
}
