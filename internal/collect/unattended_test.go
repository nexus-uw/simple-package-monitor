package collect

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

const aptDump = `
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Allowed-Origins "";
Unattended-Upgrade::Allowed-Origins:: "origin=Debian,codename=${distro_codename},label=Debian-Security";
Unattended-Upgrade::Origins-Pattern "";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename}-security";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename}-security";
Unattended-Upgrade::Automatic-Reboot "true";
`

func TestParseAptConfigDump(t *testing.T) {
	upgrade, lists, reboot, origins := parseAptConfigDump(aptDump)
	if !upgrade || !lists || !reboot || len(origins) != 2 {
		t.Fatalf("upgrade %v lists %v reboot %v origins %v", upgrade, lists, reboot, origins)
	}
	upgrade, lists, reboot, origins = parseAptConfigDump("APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Update-Package-Lists \"0\";\n")
	if !upgrade || lists || reboot || len(origins) != 0 {
		t.Fatalf("lists off: upgrade %v lists %v", upgrade, lists)
	}
}

func TestCollectUnattended(t *testing.T) {
	status := "Package: bash\nStatus: install ok installed\n\nPackage: unattended-upgrades\nStatus: install ok installed\n\n"
	got := unattendedReport(aptDump, status, report.OS{})
	if !got.Installed || !got.Enabled || !got.AutomaticReboot || len(got.Origins) != 2 {
		t.Fatalf("%+v", got)
	}
	missing := unattendedReport(aptDump, "Package: bash\nStatus: install ok installed\n\n", report.OS{})
	if missing.Installed || missing.Enabled {
		t.Fatalf("not installed %+v", missing)
	}
	if !missing.AutomaticReboot {
		t.Fatal("reboot flag is independent of the package")
	}

	root := t.TempDir()
	mustWrite(t, root+"/etc/os-release", "ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian\"\n")
	mustWrite(t, root+"/proc/uptime", "10 1\n")
	mustWrite(t, root+"/proc/sys/kernel/osrelease", "6.1.0\n")
	mustWrite(t, root+"/var/lib/dpkg/status", status)
	mustWrite(t, root+"/var/lib/apt/lists/inrelease", "x\n")
	rep := Collect(context.Background(), Options{
		Root:     root,
		Now:      func() time.Time { return time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC) },
		Hostname: func() (string, error) { return "web1", nil },
		AptUpgrade: func(context.Context) (string, error) {
			return "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", nil
		},
		AptDistUpgrade: func(context.Context) (string, error) {
			return "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", nil
		},
		AptConfig: func(context.Context) (string, error) { return aptDump, nil },
	})
	if rep.Unattended == nil || !rep.Unattended.Enabled || rep.SchemaVersion != 1 {
		t.Fatalf("%+v errors %v", rep.Unattended, rep.Errors)
	}
	if strings.Join(rep.Unattended.Origins, "|") == "" {
		t.Fatal("origins empty")
	}
}

const ubuntuDump = `
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Allowed-Origins "";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}ESMApps:${distro_codename}-apps-security";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}ESM:${distro_codename}-infra-security";
Unattended-Upgrade::Automatic-Reboot "false";
`

func TestUnattendedReportExpandsDistroVars(t *testing.T) {
	status := "Package: unattended-upgrades\nStatus: install ok installed\n\n"
	cases := []struct {
		name string
		dump string
		os   report.OS
		want []string
	}{
		{"ubuntu with codename", ubuntuDump, report.OS{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"},
			[]string{"Ubuntu:noble", "Ubuntu:noble-security", "UbuntuESMApps:noble-apps-security", "UbuntuESM:noble-infra-security"}},
		{"ubuntu version only", ubuntuDump, report.OS{ID: "ubuntu", VersionID: "24.04"},
			[]string{"Ubuntu:noble", "Ubuntu:noble-security", "UbuntuESMApps:noble-apps-security", "UbuntuESM:noble-infra-security"}},
		{"debian trixie", aptDump, report.OS{ID: "debian", VersionID: "13", VersionCodename: "trixie"},
			[]string{"origin=Debian,codename=trixie,label=Debian-Security", "origin=Debian,codename=trixie-security"}},
		{"debian bookworm version only", aptDump, report.OS{ID: "debian", VersionID: "12"},
			[]string{"origin=Debian,codename=bookworm,label=Debian-Security", "origin=Debian,codename=bookworm-security"}},
		{"no os metadata", ubuntuDump, report.OS{},
			[]string{"${distro_id}:${distro_codename}", "${distro_id}:${distro_codename}-security", "${distro_id}ESMApps:${distro_codename}-apps-security", "${distro_id}ESM:${distro_codename}-infra-security"}},
		{"unknown version", ubuntuDump, report.OS{ID: "ubuntu", VersionID: "99.04"},
			[]string{"Ubuntu:${distro_codename}", "Ubuntu:${distro_codename}-security", "UbuntuESMApps:${distro_codename}-apps-security", "UbuntuESM:${distro_codename}-infra-security"}},
	}
	for _, c := range cases {
		got := unattendedReport(c.dump, status, c.os)
		if strings.Join(got.Origins, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: origins %q, want %q", c.name, got.Origins, c.want)
		}
	}
}

func TestExpandDistroVarsDeduplicates(t *testing.T) {
	got := expandDistroVars([]string{"${distro_codename}", "noble", "${distro_codename}"}, report.OS{ID: "ubuntu", VersionCodename: "noble"})
	if strings.Join(got, "|") != "noble" {
		t.Fatalf("got %q", got)
	}
}
