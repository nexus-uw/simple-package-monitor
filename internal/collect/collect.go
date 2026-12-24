// Package collect gathers a schema v1 report from the local system.
//
// Every check is read-only and runs as the calling user. The only processes
// the collector starts are `apt-get -s upgrade`, `apt-get -s dist-upgrade`,
// `apt-mark showhold` (falling back to `dpkg --get-selections`),
// `apt-cache policy`, `apt-config dump`, and `systemd-detect-virt` for host
// environment detection. It does not refresh package lists, take locks it
// needs privileges for, or open a network connection. The HTTPS push lives
// outside this package.
package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/aptparse"
	"github.com/nexus-uw/simple-package-monitor/internal/buildinfo"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

const (
	maxOSRelease  = 64 * 1024
	maxMachineID  = 256
	maxUptime     = 256
	maxKernelRel  = 256
	maxDpkgStatus = 64 * 1024 * 1024
	maxRebootPkgs = 64 * 1024
)

// Options overrides filesystem root and command hooks. Zero values read the
// real host. Tests set Root and Apt; production leaves them empty.
type Options struct {
	Root         string
	AgentVersion string
	Now          func() time.Time
	Hostname     func() (string, error)
	// AptUpgrade and AptDistUpgrade override the two simulations. Leave both
	// nil to run apt-get. Tests set both; a nil dist-upgrade hook is the
	// real command, which tests must not leave unset.
	AptUpgrade     func(ctx context.Context) (string, error)
	AptDistUpgrade func(ctx context.Context) (string, error)
	// AptHold overrides `apt-mark showhold` (and dpkg --get-selections
	// fallback). Nil runs the real command only when no simulation hooks or
	// fixture Root are set.
	AptHold func(ctx context.Context) ([]string, error)
	// AptPolicy overrides `apt-cache policy <names...>`. Nil runs the real
	// command only when no simulation hooks or fixture Root are set.
	AptPolicy func(ctx context.Context, names []string) (string, error)
	// AptConfig overrides `apt-config dump`. Nil runs the real command.
	AptConfig func(ctx context.Context) (string, error)
	// DetectVirt overrides systemd-detect-virt. arg is "--container", "--vm",
	// or "". Nil runs the real command, except under a fixture Root, where
	// systemd-detect-virt is skipped and only the fixture files are read.
	DetectVirt func(ctx context.Context, arg string) virtProbe
}

// Collect builds a report. Individual check failures are stored in Errors
// and the rest of the report is still filled in.
func Collect(ctx context.Context, opt Options) report.Report {
	if opt.AgentVersion == "" {
		opt.AgentVersion = buildinfo.Version
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Hostname == nil {
		opt.Hostname = os.Hostname
	}
	liveApt := opt.AptUpgrade == nil && opt.AptDistUpgrade == nil && (opt.Root == "" || opt.Root == "/")
	if opt.AptUpgrade == nil {
		opt.AptUpgrade = func(ctx context.Context) (string, error) {
			return runAptSim(ctx, "upgrade")
		}
	}
	if opt.AptDistUpgrade == nil {
		opt.AptDistUpgrade = func(ctx context.Context) (string, error) {
			return runAptSim(ctx, "dist-upgrade")
		}
	}
	if opt.AptHold == nil && liveApt {
		opt.AptHold = runAptHold
	}
	if opt.AptPolicy == nil && liveApt {
		opt.AptPolicy = runAptPolicy
	}
	if opt.AptConfig == nil {
		opt.AptConfig = runAptConfig
	}

	r := report.New(opt.AgentVersion, opt.Now())

	host, err := opt.Hostname()
	if err != nil {
		addErr(&r, "hostname: %s", err.Error())
	} else {
		r.Host.Hostname = host
	}

	if id, err := readFileString(opt.path("/etc/machine-id"), maxMachineID); err != nil {
		if !os.IsNotExist(err) {
			addErr(&r, "machine-id: %s", err.Error())
		}
	} else if hash := hashMachineID(id); hash != "" {
		r.Host.MachineIDHash = hash
	}

	if data, err := readFileString(opt.path("/etc/os-release"), maxOSRelease); err != nil {
		addErr(&r, "os-release: %s", err.Error())
	} else {
		id, ver, pretty, codename := parseOSRelease(data)
		r.Host.OS.ID = id
		r.Host.OS.VersionID = ver
		r.Host.OS.PrettyName = pretty
		r.Host.OS.VersionCodename = codename
		if id == "" {
			addErr(&r, "os-release: ID is empty")
		}
	}

	detect := opt.DetectVirt
	if detect == nil && (opt.Root == "" || opt.Root == "/") {
		detect = runDetectVirt
	}
	r.Host.Environment, r.Host.Virtualization = detectEnvironment(ctx, opt.path, detect)

	if data, err := readFileString(opt.path("/proc/uptime"), maxUptime); err != nil {
		addErr(&r, "uptime: %s", err.Error())
	} else if secs, err := parseUptime(data); err != nil {
		addErr(&r, "uptime: %s", err.Error())
	} else {
		r.UptimeSeconds = secs
	}

	if data, err := readFileString(opt.path("/proc/sys/kernel/osrelease"), maxKernelRel); err != nil {
		addErr(&r, "kernel: %s", err.Error())
	} else {
		r.Kernel.Running = strings.TrimSpace(data)
	}

	statusPath := opt.path("/var/lib/dpkg/status")
	status, statusErr := readFileString(statusPath, maxDpkgStatus)
	if statusErr != nil {
		addErr(&r, "kernel packages: %s", statusErr.Error())
	} else if newest := newestKernel(installedKernels(strings.NewReader(status))); newest != "" {
		r.Kernel.NewestInstalled = newest
	} else {
		// No linux-image package is installed (a container, or a custom
		// kernel). Repeat the running release so the pair does not look
		// like drift.
		r.Kernel.NewestInstalled = r.Kernel.Running
	}

	required, pkgs, rebootErr := rebootState(
		opt.path("/run/reboot-required"),
		opt.path("/run/reboot-required.pkgs"),
	)
	if rebootErr != nil && os.IsNotExist(rebootErr) {
		rebootErr = nil
	}
	// /var/run is usually a symlink to /run. Fall back when /run is absent,
	// which happens in a chroot that only populated var/run.
	if !required && rebootErr == nil {
		if altReq, altPkgs, altErr := rebootState(
			opt.path("/var/run/reboot-required"),
			opt.path("/var/run/reboot-required.pkgs"),
		); altErr == nil && altReq {
			required, pkgs = altReq, altPkgs
		}
	}
	if rebootErr != nil {
		addErr(&r, "reboot-required: %s", rebootErr.Error())
	}
	r.RebootRequired.Required = required
	r.RebootRequired.Packages = pkgs

	listsDir := opt.path("/var/lib/apt/lists")
	if mt, err := newestListMtime(listsDir); err != nil {
		addErr(&r, "apt lists: %s", err.Error())
	} else {
		r.Apt.ListsUpdatedAt = &mt
	}

	upOut, upErr := opt.AptUpgrade(ctx)
	if upErr != nil {
		addErr(&r, "apt-get -s upgrade: %s", upErr.Error())
	}
	distOut, distErr := opt.AptDistUpgrade(ctx)
	if distErr != nil {
		addErr(&r, "apt-get -s dist-upgrade: %s", distErr.Error())
	}
	upPkgs, upBad := aptparse.Parse(upOut)
	distPkgs, distBad := aptparse.Parse(distOut)
	keptBack, phased := aptparse.ParseHeldSections(upOut)
	var held []string
	if opt.AptHold != nil {
		var holdErr error
		held, holdErr = opt.AptHold(ctx)
		if holdErr != nil {
			addErr(&r, "apt holds: %s", holdErr.Error())
		}
	}
	// A failed upgrade with no Inst lines must not mark every dist-upgrade
	// package held back; that would hide ordinary pending updates.
	upFailed := upErr != nil && len(upPkgs) == 0
	var merged []report.Package
	if upFailed {
		merged = distPkgs
	} else {
		merged = mergeSimulations(upPkgs, distPkgs)
	}
	if merged == nil {
		merged = []report.Package{}
	}
	missing := annotateHeld(merged, held, phased, keptBack, upFailed)
	if len(missing) > 0 && opt.AptPolicy != nil {
		policyOut, policyErr := opt.AptPolicy(ctx, missing)
		if policyErr != nil {
			addErr(&r, "apt-cache policy: %s", policyErr.Error())
		} else {
			entries := aptparse.ParseAptCachePolicy(policyOut)
			merged = appendPolicyPackages(merged, entries, held, phased, keptBack)
		}
	}
	r.Apt.Packages = merged
	r.Apt.PendingCount = len(merged)
	sec := 0
	for _, p := range merged {
		if p.IsActionableSecurity() {
			sec++
		}
	}
	r.Apt.SecurityCount = sec
	noteBad := func(which string, bad []string) {
		const maxBad = 20
		for i, line := range bad {
			if i == maxBad {
				addErr(&r, "apt %s: %d further unrecognized upgrade lines", which, len(bad)-maxBad)
				return
			}
			addErr(&r, "apt %s: unrecognized upgrade line: %s", which, oneLine(line, 200))
		}
	}
	noteBad("upgrade", upBad)
	noteBad("dist-upgrade", distBad)

	if dump, err := opt.AptConfig(ctx); err != nil {
		addErr(&r, "unattended-upgrades: %s", err.Error())
	} else if statusErr != nil {
		addErr(&r, "unattended-upgrades: %s", statusErr.Error())
	} else {
		info := unattendedReport(dump, status, r.Host.OS)
		r.Unattended = &info
	}

	return r
}

func (o Options) path(p string) string {
	if o.Root == "" || o.Root == "/" {
		return p
	}
	return filepath.Join(o.Root, strings.TrimPrefix(filepath.Clean(p), "/"))
}

func addErr(r *report.Report, format string, args ...any) {
	r.Errors = append(r.Errors, fmt.Sprintf(format, args...))
}

// hashMachineID returns "sha256:" plus the hex digest of the trimmed id.
// An empty file yields an empty string so the field is omitted.
func hashMachineID(content string) string {
	id := strings.TrimSpace(content)
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(id))
	return "sha256:" + hex.EncodeToString(sum[:])
}
