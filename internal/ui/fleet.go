package ui

import (
	"fmt"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

// HostPage is the per-host report.
type HostPage struct {
	Name         string
	DisplayName  string
	OS           string
	Arch         string
	AgentVersion string
	AgentStatus  string
	AgentBadge   AgentBadge
	// LatestAgentVersion is the effective latest agent version, set when
	// AgentStatus is non-empty.
	LatestAgentVersion string
	LastReport         string
	Stale              bool
	Reported           bool
	Reboot             bool
	ErrorCount         int
	Packages           []HostPkg
	ShowPkgGroups      bool
	Unattended         string
	HostType           string
	Lifecycle          LifeBadge
	KEVBanner          string
	RiskBanner         RiskBanner
}

// HostPkg is one pending package on the host page.
type HostPkg struct {
	Name       string
	Installed  string
	Candidate  string
	Security   string
	HoldReason string
	HoldBadge  HoldBadge
	GroupStart string
	Severity   SevBadge
	KEV        bool
	KEVBadge   SevBadge
	CVEs       CVEList
}

// Row is one host on the fleet page.
type Row struct {
	Name         string
	DisplayName  string
	LastReport   string
	Pending      int
	PendingNote  string
	HeldBack     int
	NewDep       int
	Security     int
	Reboot       bool
	ErrorCount   int
	RiskPills    []RiskPill
	AgentVersion string
	AgentStatus  string
	AgentBadge   AgentBadge
	Stale        bool
	Never        bool
	Unattended   string
	OS           string
	HostType     string
	Lifecycle    LifeBadge
	Severity     SevBadge
	KEVCount     int
	KEVBadge     SevBadge
}

// BuildFleet marks stale hosts and sorts worst-first.
// latest is the effective latest agent version.
func BuildFleet(hosts []store.FleetHost, now time.Time, pol AgentPolicy, latest string) []Row {
	rows := make([]Row, 0, len(hosts))
	for _, h := range hosts {
		row := Row{
			Name:         h.Name,
			DisplayName:  h.Name,
			Pending:      h.Pending,
			HeldBack:     h.HeldBack,
			NewDep:       h.NewDep,
			PendingNote:  pendingNote(h.HeldBack, h.NewDep),
			Security:     h.Security,
			Reboot:       h.Reboot,
			ErrorCount:   h.ErrorCount,
			AgentVersion: h.AgentVersion,
			Unattended:   h.Unattended,
			OS:           OSLabel(h.OSInfo),
			HostType:     HostTypeLabel(h.Environment, h.Virtualization),
			Lifecycle:    LifecycleBadge(h.OSInfo, now),
			KEVCount:     h.KEVCount,
		}
		if h.Security > 0 {
			row.Severity = SeverityBadge(h.MaxSeverity)
		}
		if h.KEVCount > 0 {
			row.KEVBadge = kevBadge(h.KEVCount)
		}
		if h.Hostname != "" {
			row.DisplayName = h.Hostname
		}
		if h.LastSeen.IsZero() {
			row.Never = true
			row.LastReport = "never"
		} else {
			row.LastReport = relative(now.Sub(h.LastSeen))
			if !h.LastSeen.After(now.Add(-store.StaleAfter)) {
				row.Stale = true
			}
		}
		if h.AgentVersion != "" {
			row.AgentStatus = pol.status(h.AgentVersion, latest)
			row.AgentBadge = agentBadge(row.AgentStatus, latest)
		}
		row.RiskPills = hostRiskPills(row)
		rows = append(rows, row)
	}
	Sort(rows)
	return rows
}

// Sort orders rows worst-first: never reported, then stale, then most
// pending packages with known exploited CVEs (CISA KEV), then highest
// severity, then most security updates, then reboot required, then collector
// errors, then most pending updates, then name.
func Sort(rows []Row) {
	for i := 1; i < len(rows); i++ {
		j := i
		for j > 0 && worse(rows[j], rows[j-1]) {
			rows[j], rows[j-1] = rows[j-1], rows[j]
			j--
		}
	}
}

func severityRank(class string) int {
	return store.SeverityRank(class)
}

func worse(a, b Row) bool {
	if a.Never != b.Never {
		return a.Never
	}
	if a.Stale != b.Stale {
		return a.Stale
	}
	if a.KEVCount != b.KEVCount {
		return a.KEVCount > b.KEVCount
	}
	if ra, rb := severityRank(a.Severity.Class), severityRank(b.Severity.Class); ra != rb {
		return ra > rb
	}
	if a.Security != b.Security {
		return a.Security > b.Security
	}
	if a.Reboot != b.Reboot {
		return a.Reboot
	}
	if (a.ErrorCount > 0) != (b.ErrorCount > 0) {
		return a.ErrorCount > 0
	}
	if a.Pending != b.Pending {
		return a.Pending > b.Pending
	}
	return a.Name < b.Name
}

func relative(d time.Duration) string {
	if d < time.Minute {
		return "just now"
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

// fleetAgentVersions lists the agent versions hosts have reported.
func fleetAgentVersions(hosts []store.FleetHost) []string {
	versions := make([]string, 0, len(hosts))
	for _, h := range hosts {
		versions = append(versions, h.AgentVersion)
	}
	return versions
}
