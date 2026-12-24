package ui

import (
	"fmt"
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

// RiskPill is a compact reason label explaining why a host is or is not at risk.
// Class is one of: kev, critical, high, medium, low, warn, ok, muted.
type RiskPill struct {
	Label string
	Class string
	Title string
}

// RiskBanner is the concise risk explanation shown on the host detail page.
// Class is one of: bad, warn, ok, muted.
type RiskBanner struct {
	Label  string
	Detail string
	Class  string
}

// RiskSummaryItem is one chip in the fleet-wide risk summary strip.
type RiskSummaryItem struct {
	Label string
	Count int
	Class string
}

// HoldBadge is the subtle status badge for held-back, held, phased, or
// uninstalled new-dependency packages.
type HoldBadge struct {
	Label string
	Class string
	Title string
}

func holdBadge(reason string) HoldBadge {
	switch reason {
	case report.HoldNewDep:
		return HoldBadge{
			Label: "new dep",
			Class: "new-dep",
			Title: "Not currently installed; would be newly installed as a dependency. Never counted as a security update.",
		}
	case report.HoldKeptBack:
		return HoldBadge{
			Label: "kept back",
			Class: "kept-back",
			Title: "Kept back by apt-get upgrade (only dist-upgrade would change it).",
		}
	case report.HoldManual:
		return HoldBadge{
			Label: "held",
			Class: "held",
			Title: "Manually held with apt-mark hold or dpkg selections.",
		}
	case report.HoldPhased:
		return HoldBadge{
			Label: "phased",
			Class: "phased",
			Title: "Deferred by apt due to phased rollout.",
		}
	default:
		return HoldBadge{}
	}
}

func pkgGroupLabel(reason string) string {
	switch reason {
	case report.HoldNewDep:
		return "New dependencies (not installed)"
	case report.HoldKeptBack, report.HoldManual, report.HoldPhased:
		return "Kept back / held / phased"
	default:
		return "Installed upgrades"
	}
}

func hostRiskPills(row Row) []RiskPill {
	var pills []RiskPill
	switch {
	case row.Never:
		pills = append(pills, RiskPill{
			Label: "Never reported",
			Class: "muted",
			Title: "This host has not submitted a report yet.",
		})
	case row.Stale:
		pills = append(pills, RiskPill{
			Label: "Stale",
			Class: "warn",
			Title: "Last report is older than the stale threshold.",
		})
	case row.KEVCount > 0:
		pills = append(pills, RiskPill{
			Label: "KEV",
			Class: "kev",
			Title: row.KEVBadge.Title,
		})
	case row.Severity.Class == "critical":
		pills = append(pills, RiskPill{
			Label: "Critical CVE",
			Class: "critical",
			Title: "Pending installed security update fixes a critical CVE.",
		})
	case row.Severity.Class == "high":
		pills = append(pills, RiskPill{
			Label: "High CVE",
			Class: "high",
			Title: "Pending installed security update fixes a high-severity CVE.",
		})
	case row.Severity.Class == "medium":
		pills = append(pills, RiskPill{
			Label: "Medium CVE",
			Class: "medium",
			Title: "Pending installed security update fixes a medium-severity CVE.",
		})
	case row.Severity.Class == "low":
		pills = append(pills, RiskPill{
			Label: "Low CVE",
			Class: "low",
			Title: "Pending installed security update fixes a low-severity CVE.",
		})
	case row.Security > 0:
		pills = append(pills, RiskPill{
			Label: "Security updates",
			Class: "warn",
			Title: pluralize(row.Security, "installed security update", "installed security updates") + " pending.",
		})
	case row.Reboot:
		pills = append(pills, RiskPill{
			Label: "Reboot needed",
			Class: "warn",
			Title: "No installed security updates pending, but a reboot is required.",
		})
	case row.ErrorCount > 0:
		pills = append(pills, RiskPill{
			Label: "Error",
			Class: "warn",
			Title: pluralize(row.ErrorCount, "collector error", "collector errors") + " in the latest report.",
		})
	default:
		title := "No installed security updates, reboots, or report errors pending."
		if row.Pending > 0 {
			title = "No installed security updates pending (" + pendingBreakdown(row.Pending, row.HeldBack, row.NewDep) + ")."
		}
		pills = append(pills, RiskPill{
			Label: "OK",
			Class: "ok",
			Title: title,
		})
		return pills
	}

	// Add concise secondary pills when a stale/security host also has another signal.
	if row.Stale {
		if row.KEVCount > 0 {
			pills = append(pills, RiskPill{Label: "KEV", Class: "kev", Title: row.KEVBadge.Title})
		} else if row.Security > 0 {
			pills = append(pills, RiskPill{Label: "Security updates", Class: "warn", Title: pluralize(row.Security, "installed security update", "installed security updates") + " pending."})
		}
	}
	if row.Reboot && (row.Stale || row.Security > 0) {
		pills = append(pills, RiskPill{Label: "Reboot", Class: "warn", Title: "Reboot required to finish updates."})
	}
	if row.ErrorCount > 0 && (row.Stale || row.Security > 0 || row.Reboot) {
		pills = append(pills, RiskPill{Label: "Error", Class: "warn", Title: pluralize(row.ErrorCount, "collector error", "collector errors") + " in the latest report."})
	}
	return pills
}

// BuildRiskSummary computes concise fleet-wide risk counts for the top strip.
func BuildRiskSummary(rows []Row) []RiskSummaryItem {
	var kev, critHigh, sec, reboot, stale, errHosts, ok int
	for _, r := range rows {
		switch {
		case r.Never || r.Stale:
			stale++
		case r.KEVCount > 0:
			kev++
		case r.Severity.Class == "critical" || r.Severity.Class == "high":
			critHigh++
		case r.Security > 0:
			sec++
		case r.Reboot:
			reboot++
		case r.ErrorCount > 0:
			errHosts++
		default:
			ok++
		}
	}
	var out []RiskSummaryItem
	if kev > 0 {
		out = append(out, RiskSummaryItem{Label: "KEV", Count: kev, Class: "kev"})
	}
	if critHigh > 0 {
		out = append(out, RiskSummaryItem{Label: "Critical/High", Count: critHigh, Class: "critical"})
	}
	if sec > 0 {
		out = append(out, RiskSummaryItem{Label: "Security", Count: sec, Class: "warn"})
	}
	if reboot > 0 {
		out = append(out, RiskSummaryItem{Label: "Reboot needed", Count: reboot, Class: "warn"})
	}
	if stale > 0 {
		out = append(out, RiskSummaryItem{Label: "Stale / never", Count: stale, Class: "muted"})
	}
	if errHosts > 0 {
		out = append(out, RiskSummaryItem{Label: "Error", Count: errHosts, Class: "warn"})
	}
	if ok > 0 || len(rows) > 0 {
		out = append(out, RiskSummaryItem{Label: "OK", Count: ok, Class: "ok"})
	}
	return out
}

func buildHostRiskBanner(h HostPage) RiskBanner {
	if !h.Reported {
		return RiskBanner{
			Label:  "Pending first report",
			Detail: "No package or security data has been received yet.",
			Class:  "muted",
		}
	}
	var secCount, kevCount, ordinaryCount, heldCount, newDepCount int
	maxSev := ""
	for _, p := range h.Packages {
		switch p.HoldReason {
		case report.HoldNewDep:
			newDepCount++
		case report.HoldKeptBack, report.HoldManual, report.HoldPhased:
			heldCount++
		default:
			ordinaryCount++
		}
		if p.Security == "yes" {
			secCount++
			if p.KEV {
				kevCount++
			}
			if severityRank(p.Severity.Class) > severityRank(maxSev) {
				maxSev = p.Severity.Class
			}
		}
	}
	breakdown := hostPkgBreakdown(ordinaryCount, secCount, heldCount, newDepCount)
	var extras []string
	if h.Reboot {
		extras = append(extras, "reboot required")
	}
	if h.ErrorCount > 0 {
		extras = append(extras, pluralize(h.ErrorCount, "collector error", "collector errors"))
	}
	extraSuffix := ""
	if len(extras) > 0 {
		extraSuffix = " (" + strings.Join(extras, "; ") + ")"
	}

	if h.Stale {
		detail := "Last report was " + h.LastReport + "; status may be outdated."
		if secCount > 0 {
			detail += " Last known: " + pluralize(secCount, "installed security update", "installed security updates") + " pending."
		} else {
			detail += " Last known: no installed security updates pending."
		}
		return RiskBanner{
			Label:  "Stale",
			Detail: detail + extraSuffix,
			Class:  "warn",
		}
	}
	if kevCount > 0 {
		return RiskBanner{
			Label:  "At risk: KEV",
			Detail: pluralize(kevCount, "installed security update fixes", "installed security updates fix") + " a CVE in the CISA Known Exploited Vulnerabilities catalog" + extraSuffix + ".",
			Class:  "bad",
		}
	}
	if maxSev == "critical" || maxSev == "high" {
		sevLabel := strings.ToUpper(maxSev[:1]) + maxSev[1:]
		return RiskBanner{
			Label:  "At risk: " + sevLabel + " CVE",
			Detail: pluralize(secCount, "installed security update", "installed security updates") + " pending (highest severity: " + maxSev + ")" + extraSuffix + ".",
			Class:  "bad",
		}
	}
	if secCount > 0 {
		detail := pluralize(secCount, "installed security update", "installed security updates") + " pending"
		if maxSev != "" && maxSev != "unknown" {
			detail += " (highest severity: " + maxSev + ")"
		}
		return RiskBanner{
			Label:  "At risk: Security updates",
			Detail: detail + extraSuffix + ".",
			Class:  "warn",
		}
	}
	if h.Reboot {
		detail := "No installed security updates pending, but a reboot is required to finish updates."
		if breakdown != "" {
			detail += " Pending: " + breakdown + "."
		}
		return RiskBanner{
			Label:  "Reboot needed",
			Detail: detail,
			Class:  "warn",
		}
	}
	if h.ErrorCount > 0 {
		detail := "No installed security updates pending, but the latest report had " + pluralize(h.ErrorCount, "collector error", "collector errors") + "."
		if breakdown != "" {
			detail += " Pending: " + breakdown + "."
		}
		return RiskBanner{
			Label:  "Report error",
			Detail: detail,
			Class:  "warn",
		}
	}
	if len(h.Packages) > 0 {
		return RiskBanner{
			Label:  "OK",
			Detail: "No installed security updates pending. Pending: " + breakdown + ".",
			Class:  "ok",
		}
	}
	return RiskBanner{
		Label:  "OK",
		Detail: "Up to date with no pending packages or installed security updates.",
		Class:  "ok",
	}
}

func hostPkgBreakdown(ordinary, sec, held, newDep int) string {
	nonSecOrdinary := ordinary - sec
	var parts []string
	if nonSecOrdinary > 0 {
		parts = append(parts, pluralize(nonSecOrdinary, "non-security upgrade", "non-security upgrades"))
	}
	if held > 0 {
		parts = append(parts, pluralize(held, "kept-back/held/phased package", "kept-back/held/phased packages"))
	}
	if newDep > 0 {
		parts = append(parts, pluralize(newDep, "new dependency (not installed)", "new dependencies (not installed)"))
	}
	return strings.Join(parts, ", ")
}

func pendingBreakdown(total, held, newDep int) string {
	var parts []string
	ordinary := total - held - newDep
	if ordinary > 0 {
		parts = append(parts, pluralize(ordinary, "upgrade", "upgrades"))
	}
	if held > 0 {
		parts = append(parts, fmt.Sprintf("%d held/kept back", held))
	}
	if newDep > 0 {
		parts = append(parts, pluralize(newDep, "new dep", "new deps"))
	}
	return strings.Join(parts, ", ")
}

func pendingNote(held, newDep int) string {
	var parts []string
	if held > 0 {
		parts = append(parts, fmt.Sprintf("%d held", held))
	}
	if newDep > 0 {
		parts = append(parts, pluralize(newDep, "new dep", "new deps"))
	}
	return strings.Join(parts, ", ")
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}
