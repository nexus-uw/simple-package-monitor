// Package packaging_test checks the systemd units and Debian maintainer
// scripts shipped in the spm-agent .deb.
package packaging_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	return filepath.Dir(filepath.Dir(file))
}

func readUnit(t *testing.T, name string) map[string][]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "systemd", name))
	if err != nil {
		t.Fatal(err)
	}
	sections := map[string][]string{}
	section := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		sections[section] = append(sections[section], line)
	}
	return sections
}

func has(u map[string][]string, section, directive string) bool {
	for _, l := range u[section] {
		if l == directive {
			return true
		}
	}
	return false
}

func hasKey(u map[string][]string, section, key string) bool {
	for _, l := range u[section] {
		if strings.HasPrefix(l, key+"=") {
			return true
		}
	}
	return false
}

func TestPeriodicTimerKeepsCalendarSchedule(t *testing.T) {
	u := readUnit(t, "spm-agent.timer")
	for _, d := range []string{"OnCalendar=*-*-* 00/6:00:00", "RandomizedDelaySec=30min", "Persistent=true"} {
		if !has(u, "Timer", d) {
			t.Errorf("spm-agent.timer missing %s", d)
		}
	}
	// RandomizedDelaySec= applies to every trigger of a timer, so a boot
	// trigger here would be delayed by up to 30 minutes. Boot reports use
	// the separate spm-agent-boot.timer instead.
	for _, k := range []string{"OnBootSec", "OnStartupSec"} {
		if hasKey(u, "Timer", k) {
			t.Errorf("spm-agent.timer has %s, which RandomizedDelaySec=30min would delay", k)
		}
	}
}

func TestBootTimerReportsShortlyAfterBoot(t *testing.T) {
	u := readUnit(t, "spm-agent-boot.timer")
	for _, d := range []string{"OnBootSec=2min", "RandomizedDelaySec=1min", "Unit=spm-agent.service", "WantedBy=timers.target"} {
		section := "Timer"
		if strings.HasPrefix(d, "WantedBy") {
			section = "Install"
		}
		if !has(u, section, d) {
			t.Errorf("spm-agent-boot.timer missing %s", d)
		}
	}
	if hasKey(u, "Timer", "OnCalendar") || hasKey(u, "Timer", "Persistent") {
		t.Error("spm-agent-boot.timer should only fire after boot")
	}
	if has(u, "Timer", "RandomizedDelaySec=30min") {
		t.Error("boot timer must not inherit the long periodic delay")
	}
}

func TestServiceWaitsForNetworkAndConfig(t *testing.T) {
	u := readUnit(t, "spm-agent.service")
	for _, d := range []string{"After=network-online.target", "Wants=network-online.target", "ConditionPathExists=/etc/spm/agent.conf", "Type=oneshot"} {
		if !has(u, "Unit", d) && !has(u, "Service", d) {
			t.Errorf("spm-agent.service missing %s", d)
		}
	}
	// Nothing may pull the oneshot into boot directly; timers start it.
	if _, ok := u["Install"]; ok {
		t.Error("spm-agent.service should not have an [Install] section")
	}
}

func TestPresetDisablesBothTimers(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "systemd", "50-spm-agent.preset"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"disable spm-agent.timer", "disable spm-agent-boot.timer"} {
		found := false
		for _, l := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(l) == d {
				found = true
			}
		}
		if !found {
			t.Errorf("preset missing %q", d)
		}
	}
}

func TestSystemdUnitsVerify(t *testing.T) {
	bin, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze not installed")
	}
	dir := filepath.Join(repoRoot(t), "packaging", "systemd")
	cmd := exec.Command(bin, "verify",
		filepath.Join(dir, "spm-agent.service"),
		filepath.Join(dir, "spm-agent.timer"),
		filepath.Join(dir, "spm-agent-boot.timer"))
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), "Permission denied") {
		t.Skipf("systemd-analyze verify cannot run here:\n%s", out)
	}
	// The agent binary is not installed on a build host, and systemd-analyze
	// also scans unrelated host OS units (e.g. under /usr/lib/systemd/system)
	// that may emit deprecation warnings on CI runners.
	const notInstalled = "Command /usr/bin/spm-agent is not executable"
	failed := false
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" || strings.Contains(line, notInstalled) || !strings.Contains(line, "spm-agent") {
			continue
		}
		failed = true
		t.Errorf("systemd-analyze verify: %s", line)
	}
	if err != nil && !failed && !strings.Contains(string(out), notInstalled) {
		t.Fatalf("systemd-analyze verify: %v\n%s", err, out)
	}
}

func TestMaintainerScriptsArePOSIXSh(t *testing.T) {
	root := repoRoot(t)
	files := []string{
		"packaging/debian/postinst",
		"packaging/debian/prerm",
		"packaging/debian/postrm",
		"scripts/maintainer-scripts_test.sh",
	}
	for _, sh := range []string{"sh", "dash"} {
		bin, err := exec.LookPath(sh)
		if err != nil {
			continue
		}
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(root, f))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(data), "#!/bin/sh\n") {
				t.Errorf("%s does not start with #!/bin/sh", f)
			}
			if out, err := exec.Command(bin, "-n", filepath.Join(root, f)).CombinedOutput(); err != nil {
				t.Errorf("%s -n %s: %v\n%s", sh, f, err, out)
			}
		}
	}
}

func TestMaintainerScriptBehavior(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "maintainer-scripts_test.sh")
	out, err := exec.Command("sh", script).CombinedOutput()
	if err != nil {
		t.Fatalf("maintainer script tests: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "skip:") {
		t.Skip(strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), "ok maintainer scripts") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}
