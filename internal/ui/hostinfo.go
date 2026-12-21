package ui

import (
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/lifecycle"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

// LifeBadge is an OS lifecycle label. Class is a CSS class: ok, warn, bad,
// or muted. Empty Label means nothing is shown.
type LifeBadge struct {
	Label string
	Class string
	Title string
}

// HostTypeLabel is a compact host environment label such as "VM (kvm)",
// "LXC", or "Bare metal". It is empty when the agent did not report one.
func HostTypeLabel(env, virt string) string {
	virt = strings.TrimSpace(virt)
	switch env {
	case "bare-metal":
		return "Bare metal"
	case "vm":
		if virt == "" {
			return "VM"
		}
		return "VM (" + virt + ")"
	case "container":
		switch virt {
		case "":
			return "Container"
		case "lxc", "lxc-libvirt":
			return "LXC"
		case "wsl":
			return "WSL"
		case "container-other":
			return "Container"
		}
		return strings.ToUpper(virt[:1]) + virt[1:]
	case "unknown":
		return "Unknown"
	}
	return ""
}

// LifecycleBadge rates the host's OS release at now.
func LifecycleBadge(o store.OSInfo, now time.Time) LifeBadge {
	if o.OSID == "" && o.OSVersionID == "" && o.OSCodename == "" {
		return LifeBadge{}
	}
	a := lifecycle.Evaluate(o.OSID, o.OSVersionID, o.OSCodename, o.OSPretty, now)
	b := LifeBadge{Class: "muted", Title: a.Summary}
	switch a.Status {
	case lifecycle.StatusUpToDate:
		b.Label, b.Class = "Up to date", "ok"
	case lifecycle.StatusUpgradable:
		b.Label, b.Class = "Upgradable", "warn"
		if short := shortTarget(a.UpgradeTarget); short != "" {
			b.Label += " -> " + short
		}
	case lifecycle.StatusMaint:
		b.Label, b.Class = "Maintenance", "warn"
	case lifecycle.StatusEOL:
		b.Label, b.Class = "EOL", "bad"
	case lifecycle.StatusRolling:
		b.Label = "Rolling"
	default:
		return LifeBadge{}
	}
	var dates []string
	if a.StandardEOL != "" {
		dates = append(dates, "standard support ends "+a.StandardEOL)
	}
	if a.MaintenanceEOL != "" {
		dates = append(dates, "maintenance ends "+a.MaintenanceEOL)
	}
	if len(dates) > 0 {
		b.Title += "; " + strings.Join(dates, ", ")
	}
	return b
}

// shortTarget turns "Ubuntu 26.04 LTS" into "26.04 LTS" and
// "Debian 13 (trixie)" into "Debian 13".
func shortTarget(target string) string {
	if v, ok := strings.CutPrefix(target, "Ubuntu "); ok {
		return v
	}
	if strings.HasPrefix(target, "Debian ") {
		name, _, _ := strings.Cut(target, " (")
		return name
	}
	return target
}

// OSLabel is the OS name for the fleet table.
func OSLabel(o store.OSInfo) string {
	if o.OSPretty != "" {
		return o.OSPretty
	}
	return strings.TrimSpace(o.OSID + " " + o.OSVersionID)
}
