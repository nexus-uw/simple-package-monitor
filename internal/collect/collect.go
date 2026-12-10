// Package collect gathers a schema v1 report from the local system.
//
// Every check is read-only and runs as the calling user. The only process
// the collector starts is `apt-get -s upgrade`. It does not refresh package
// lists, take locks it needs privileges for, or open a network connection.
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
	Apt          func(ctx context.Context) (string, error)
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
	if opt.Apt == nil {
		opt.Apt = runAptGet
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
		id, ver, pretty := parseOSRelease(data)
		r.Host.OS.ID = id
		r.Host.OS.VersionID = ver
		r.Host.OS.PrettyName = pretty
		if id == "" {
			addErr(&r, "os-release: ID is empty")
		}
	}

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

	output, aptErr := opt.Apt(ctx)
	if aptErr != nil {
		addErr(&r, "apt-get -s upgrade: %s", aptErr.Error())
	}
	pkgsParsed, bad := aptparse.Parse(output)
	r.Apt.Packages = pkgsParsed
	r.Apt.PendingCount = len(pkgsParsed)
	sec := 0
	for _, p := range pkgsParsed {
		if p.Security {
			sec++
		}
	}
	r.Apt.SecurityCount = sec
	const maxBad = 20
	for i, line := range bad {
		if i == maxBad {
			addErr(&r, "apt: %d further unrecognized upgrade lines", len(bad)-maxBad)
			break
		}
		addErr(&r, "apt: unrecognized upgrade line: %s", oneLine(line, 200))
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
