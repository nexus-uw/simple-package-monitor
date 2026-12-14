package ui

import (
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

// Row is one host on the fleet page, already sorted by Sort.
type Row struct {
	ID            int64
	Name          string
	DisplayName   string
	OS            string
	Pending       int
	Security      int
	Reboot        bool
	NeverReported bool
	Stale         bool
	Kernel        string
	AgentVersion  string
	AgentStatus   string
	LastSeen      time.Time
}

// Summary is the fleet page's top line.
type Summary struct {
	Total     int
	Security  int
	Reboot    int
	Stale     int
	AgentWarn int
}

// BuildFleet summarizes and sorts hosts. status returns "", "outdated", or "unsupported".
func BuildFleet(hosts []store.FleetHost, now time.Time, staleAfter time.Duration, status func(string) string) (Summary, []Row) {
	if staleAfter <= 0 {
		staleAfter = 48 * time.Hour
	}
	rows := make([]Row, 0, len(hosts))
	var sum Summary
	sum.Total = len(hosts)
	for _, h := range hosts {
		row := Row{
			ID:           h.ID,
			Name:         h.Name,
			DisplayName:  h.Name,
			Pending:      h.PendingCount,
			Security:     h.SecurityCount,
			Reboot:       h.RebootRequired,
			AgentVersion: h.AgentVersion,
		}
		if h.Hostname != "" {
			row.DisplayName = h.Hostname
		}
		if h.PrettyName != "" {
			row.OS = h.PrettyName
		} else {
			row.OS = strings.TrimSpace(h.OSID + " " + h.OSVersionID)
		}
		if h.LastSeen.IsZero() {
			row.NeverReported = true
		} else {
			row.LastSeen = h.LastSeen
			if !h.LastSeen.After(now.Add(-staleAfter)) {
				row.Stale = true
				sum.Stale++
			}
		}
		if h.SecurityCount > 0 {
			sum.Security++
		}
		if h.RebootRequired {
			sum.Reboot++
		}
		if h.KernelRunning != "" && h.KernelNewest != "" && h.KernelRunning != h.KernelNewest {
			row.Kernel = h.KernelRunning + " → " + h.KernelNewest
		} else if h.KernelRunning != "" {
			row.Kernel = "no"
		}
		if h.AgentVersion != "" && status != nil {
			row.AgentStatus = status(h.AgentVersion)
			if row.AgentStatus != "" {
				sum.AgentWarn++
			}
		}
		rows = append(rows, row)
	}
	Sort(rows)
	return sum, rows
}

// Sort orders rows worst-first: never reported, then stale, then most
// security updates, then reboot needed, then most pending updates, then name.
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
	if a.NeverReported != b.NeverReported {
		return a.NeverReported
	}
	if a.Stale != b.Stale {
		return a.Stale
	}
	if a.Security != b.Security {
		return a.Security > b.Security
	}
	if a.Reboot != b.Reboot {
		return a.Reboot
	}
	if a.Pending != b.Pending {
		return a.Pending > b.Pending
	}
	return a.Name < b.Name
}
