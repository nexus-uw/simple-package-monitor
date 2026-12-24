// Package report is the schema v1 document the agent prints and, later,
// posts to the server. Field names and meaning match the design doc.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/semver"
)

// SchemaVersion is the only report schema this milestone emits.
const SchemaVersion = 1

// Hold reason values for Package.HoldReason. Empty means an ordinary upgrade
// that apt-get upgrade would install.
const (
	HoldNone     = ""
	HoldNewDep   = "new_dep"
	HoldKeptBack = "kept_back"
	HoldManual   = "held"
	HoldPhased   = "phased"
)

// Report is one host's package status.
type Report struct {
	SchemaVersion  int            `json:"schema_version"`
	AgentVersion   string         `json:"agent_version"`
	ReportedAt     time.Time      `json:"reported_at"`
	Host           Host           `json:"host"`
	UptimeSeconds  int64          `json:"uptime_seconds"`
	Kernel         Kernel         `json:"kernel"`
	RebootRequired RebootRequired `json:"reboot_required"`
	Apt            Apt            `json:"apt"`
	Errors         []string       `json:"errors"`
	// Unattended is optional. Older agents omit it; schema_version stays 1.
	Unattended *Unattended `json:"unattended_upgrades,omitempty"`
}

// Unattended is the effective unattended-upgrades setup from apt-config.
type Unattended struct {
	Installed       bool     `json:"installed"`
	Enabled         bool     `json:"enabled"`
	Origins         []string `json:"origins"`
	AutomaticReboot bool     `json:"automatic_reboot"`
}

// Host identifies the machine. MachineIDHash is omitted when /etc/machine-id
// cannot be read. It is sha256 of the id, never the raw id.
type Host struct {
	Hostname      string `json:"hostname"`
	MachineIDHash string `json:"machine_id_hash,omitempty"`
	OS            OS     `json:"os"`
	// Environment is "bare-metal", "vm", "container", or "unknown".
	// Virtualization is the runtime, such as "kvm" or "lxc". Both are
	// omitted by older agents; schema_version stays 1.
	Environment    string `json:"environment,omitempty"`
	Virtualization string `json:"virtualization,omitempty"`
}

// OS is the subset of /etc/os-release the dashboard shows.
type OS struct {
	ID         string `json:"id"`
	VersionID  string `json:"version_id"`
	PrettyName string `json:"pretty_name"`
	// VersionCodename is VERSION_CODENAME from os-release, such as "trixie".
	VersionCodename string `json:"version_codename,omitempty"`
}

// Kernel is the running release and the newest installed linux-image release.
// Both are uname -r style strings. Drift is running != newest_installed.
type Kernel struct {
	Running         string `json:"running"`
	NewestInstalled string `json:"newest_installed"`
}

// RebootRequired mirrors /run/reboot-required and reboot-required.pkgs.
type RebootRequired struct {
	Required bool     `json:"required"`
	Packages []string `json:"packages"`
}

// Apt is the simulated upgrade. ListsUpdatedAt is omitted when the list
// directory has no list files, so a missing timestamp is not a fake epoch.
type Apt struct {
	ListsUpdatedAt *time.Time `json:"lists_updated_at,omitempty"`
	PendingCount   int        `json:"pending_count"`
	SecurityCount  int        `json:"security_count"`
	Packages       []Package  `json:"packages"`
}

// Package is one package a simulated upgrade would unpack, or a held/phased
// package with a newer candidate.
// HeldBack is true when apt-get upgrade keeps the package back and only
// apt-get dist-upgrade would change it (a new kernel image, for example), or
// when it is manually held or phased. HoldReason gives the specific reason
// ("new_dep", "kept_back", "held", or "phased"). Older agents omit HoldReason.
type Package struct {
	Name       string `json:"name"`
	Arch       string `json:"arch"`
	Installed  string `json:"installed"`
	Candidate  string `json:"candidate"`
	Security   bool   `json:"security"`
	HeldBack   bool   `json:"held_back"`
	HoldReason string `json:"hold_reason,omitempty"`
	Origin     string `json:"origin"`
}

// EffectiveHoldReason returns p.HoldReason, inferring new_dep when nothing is
// installed and kept_back when held_back is set by an older agent.
func (p Package) EffectiveHoldReason() string {
	return EffectiveHoldReason(p.Installed, p.HeldBack, p.HoldReason)
}

// EffectiveHoldReason normalizes a package's hold reason for backward
// compatibility with older agents that omit hold_reason.
func EffectiveHoldReason(installed string, heldBack bool, holdReason string) string {
	if holdReason != "" {
		return holdReason
	}
	if installed == "" {
		return HoldNewDep
	}
	if heldBack {
		return HoldKeptBack
	}
	return HoldNone
}

// IsActionableSecurity reports whether a package represents an installed
// security update. Newly installed dependencies (installed == "") are never
// actionable security updates on their own.
func (p Package) IsActionableSecurity() bool {
	return p.Security && p.Installed != ""
}

// New returns a report with the slices set to empty arrays so JSON encodes
// them as [] rather than null.
func New(agentVersion string, reportedAt time.Time) Report {
	return Report{
		SchemaVersion: SchemaVersion,
		AgentVersion:  agentVersion,
		ReportedAt:    reportedAt.UTC().Truncate(time.Second),
		Errors:        []string{},
		RebootRequired: RebootRequired{
			Packages: []string{},
		},
		Apt: Apt{
			Packages: []Package{},
		},
	}
}

// Write encodes r as indented JSON, followed by a newline.
func Write(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Validate checks structural consistency of a schema v1 report.
// It does not require every collector to have succeeded: a degraded report
// still has schema_version 1, with the failure named in errors.
func Validate(r Report) error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version is %d, want %d", r.SchemaVersion, SchemaVersion)
	}
	if !semver.Valid(r.AgentVersion) {
		return fmt.Errorf("agent_version %q is not valid semver", r.AgentVersion)
	}
	if r.ReportedAt.IsZero() {
		return fmt.Errorf("reported_at is empty")
	}
	if r.Errors == nil {
		return fmt.Errorf("errors is null")
	}
	if r.Apt.Packages == nil {
		return fmt.Errorf("apt.packages is null")
	}
	if r.RebootRequired.Packages == nil {
		return fmt.Errorf("reboot_required.packages is null")
	}
	if r.Apt.PendingCount != len(r.Apt.Packages) {
		return fmt.Errorf("pending_count %d != %d packages", r.Apt.PendingCount, len(r.Apt.Packages))
	}
	sec := 0
	for i, p := range r.Apt.Packages {
		if p.Name == "" {
			return fmt.Errorf("packages[%d] has an empty name", i)
		}
		if p.Candidate == "" {
			return fmt.Errorf("package %s has an empty candidate version", p.Name)
		}
		if p.Security {
			sec++
			if p.Origin == "" {
				return fmt.Errorf("package %s is marked security with an empty origin", p.Name)
			}
		}
	}
	if r.Apt.SecurityCount != sec {
		return fmt.Errorf("security_count %d != %d security packages", r.Apt.SecurityCount, sec)
	}
	if sec > r.Apt.PendingCount {
		return fmt.Errorf("security_count %d exceeds pending_count %d", sec, r.Apt.PendingCount)
	}
	return nil
}
