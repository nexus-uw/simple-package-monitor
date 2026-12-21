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
	LastReport   string
	Stale        bool
	Reported     bool
	Reboot       bool
	Packages     []HostPkg
	Unattended   string
	HostType     string
	Lifecycle    LifeBadge
}

// HostPkg is one pending package on the host page.
type HostPkg struct {
	Name      string
	Installed string
	Candidate string
	Security  string
}

// Row is one host on the fleet page.
type Row struct {
	Name         string
	DisplayName  string
	LastReport   string
	Pending      int
	Security     int
	AgentVersion string
	AgentStatus  string
	Stale        bool
	Never        bool
	Unattended   string
	OS           string
	HostType     string
	Lifecycle    LifeBadge
}

// BuildFleet marks stale hosts and sorts worst-first.
// status returns "", "outdated", or "unsupported".
func BuildFleet(hosts []store.FleetHost, now time.Time, status func(string) string) []Row {
	rows := make([]Row, 0, len(hosts))
	for _, h := range hosts {
		row := Row{
			Name:         h.Name,
			DisplayName:  h.Name,
			Pending:      h.Pending,
			Security:     h.Security,
			AgentVersion: h.AgentVersion,
			Unattended:   h.Unattended,
			OS:           OSLabel(h.OSInfo),
			HostType:     HostTypeLabel(h.Environment, h.Virtualization),
			Lifecycle:    LifecycleBadge(h.OSInfo, now),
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
		if h.AgentVersion != "" && status != nil {
			row.AgentStatus = status(h.AgentVersion)
		}
		rows = append(rows, row)
	}
	Sort(rows)
	return rows
}

// Sort orders rows worst-first: never reported, then stale, then most
// security updates, then most pending updates, then name.
func Sort(rows []Row) {
	for i := 1; i < len(rows); i++ {
		j := i
		for j > 0 && worse(rows[j], rows[j-1]) {
			rows[j], rows[j-1] = rows[j-1], rows[j]
			j--
		}
	}
}

func worse(a, b Row) bool {
	if a.Never != b.Never {
		return a.Never
	}
	if a.Stale != b.Stale {
		return a.Stale
	}
	if a.Security != b.Security {
		return a.Security > b.Security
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
