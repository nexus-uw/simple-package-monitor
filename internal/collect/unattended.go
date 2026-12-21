package collect

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/lifecycle"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

const aptConfigTimeout = 15 * time.Second

var aptConfigLine = regexp.MustCompile(`^(\S+)\s+"(.*)";\s*$`)

// runAptConfig dumps the merged apt configuration. The argument list is fixed.
func runAptConfig(ctx context.Context) (string, error) {
	bin, err := exec.LookPath("apt-config")
	if err != nil {
		return "", fmt.Errorf("apt-config not found")
	}
	ctx, cancel := context.WithTimeout(ctx, aptConfigTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "dump")
	cmd.Dir = "/"
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"LANG=C",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := oneLine(stderr.String(), 300)
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s", msg)
	}
	return stdout.String(), nil
}

func unattendedReport(dump, status string, os report.OS) report.Unattended {
	upgrade, lists, reboot, origins := parseAptConfigDump(dump)
	origins = expandDistroVars(origins, os)
	installed := debInstalled(status, "unattended-upgrades")
	if origins == nil {
		origins = []string{}
	}
	return report.Unattended{
		Installed:       installed,
		Enabled:         installed && upgrade && lists,
		Origins:         origins,
		AutomaticReboot: reboot,
	}
}

// expandDistroVars fills in ${distro_id} and ${distro_codename} in origin
// patterns using the host's os-release fields, dropping duplicates that the
// substitution creates. Placeholders it cannot resolve stay as they are.
func expandDistroVars(origins []string, os report.OS) []string {
	if len(origins) == 0 {
		return origins
	}
	out := make([]string, 0, len(origins))
	seen := map[string]struct{}{}
	for _, o := range origins {
		o = lifecycle.ExpandDistroVars(o, os.ID, os.VersionID, os.VersionCodename)
		if _, ok := seen[o]; ok {
			continue
		}
		seen[o] = struct{}{}
		out = append(out, o)
	}
	return out
}

func parseAptConfigDump(dump string) (upgrade, lists, reboot bool, origins []string) {
	seen := map[string]struct{}{}
	var upgradeVal, listsVal string
	for _, line := range strings.Split(dump, "\n") {
		m := aptConfigLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		key, val := m[1], m[2]
		switch {
		case key == "APT::Periodic::Unattended-Upgrade":
			upgradeVal = val
		case key == "APT::Periodic::Update-Package-Lists":
			listsVal = val
		case key == "Unattended-Upgrade::Automatic-Reboot":
			reboot = truthy(val)
		case strings.HasPrefix(key, "Unattended-Upgrade::Allowed-Origins::"),
			strings.HasPrefix(key, "Unattended-Upgrade::Origins-Pattern::"):
			if val == "" || len(origins) >= 32 {
				continue
			}
			if _, ok := seen[val]; ok {
				continue
			}
			seen[val] = struct{}{}
			origins = append(origins, val)
		}
	}
	return periodicOn(upgradeVal), periodicOn(listsVal), reboot, origins
}

func periodicOn(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || v == "0" || strings.EqualFold(v, "false") || strings.EqualFold(v, "no") {
		return false
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return true
	}
	return n > 0
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func debInstalled(status, name string) bool {
	sc := bufio.NewScanner(strings.NewReader(status))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var pkg, st string
	flush := func() bool {
		return pkg == name && st == "install ok installed"
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if flush() {
				return true
			}
			pkg, st = "", ""
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch key {
		case "Package":
			pkg = strings.TrimSpace(val)
		case "Status":
			st = strings.TrimSpace(val)
		}
	}
	return flush()
}
