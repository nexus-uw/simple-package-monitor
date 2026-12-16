package collect

import (
	"context"
	"strings"
	"testing"
	"time"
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
	got := unattendedReport(aptDump, status)
	if !got.Installed || !got.Enabled || !got.AutomaticReboot || len(got.Origins) != 2 {
		t.Fatalf("%+v", got)
	}
	missing := unattendedReport(aptDump, "Package: bash\nStatus: install ok installed\n\n")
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
