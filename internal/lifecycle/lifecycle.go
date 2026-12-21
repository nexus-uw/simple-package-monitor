// Package lifecycle rates a Debian or Ubuntu release against an embedded
// table of release and end-of-support dates. It makes no network calls and
// takes the current time as a parameter, so results are deterministic.
package lifecycle

import (
	"strings"
	"time"
)

// Status values.
const (
	StatusUpToDate   = "up_to_date"
	StatusUpgradable = "upgradable"
	StatusMaint      = "maintenance"
	StatusEOL        = "eol"
	StatusRolling    = "rolling"
	StatusUnknown    = "unknown"
)

// Track values.
const (
	TrackLTS     = "lts"
	TrackInterim = "interim"
	TrackStable  = "stable"
	TrackRolling = "rolling"
)

// Assessment is the lifecycle state of one OS release at one time.
// StandardEOL and MaintenanceEOL are YYYY-MM-DD, or empty when unknown.
// MaintenanceEOL is the end of Ubuntu ESM or Debian LTS.
type Assessment struct {
	Status         string `json:"status"`
	Track          string `json:"track,omitempty"`
	UpgradeTarget  string `json:"upgrade_target,omitempty"`
	StandardEOL    string `json:"standard_eol,omitempty"`
	MaintenanceEOL string `json:"maintenance_eol,omitempty"`
	Summary        string `json:"summary"`
}

type release struct {
	version  string
	codename string
	name     string // display name, e.g. "Ubuntu 26.04 LTS"
	lts      bool
	release  string
	// upgradeFrom is when the previous LTS may upgrade to this LTS (the
	// .1 point release). Empty for non-LTS releases.
	upgradeFrom string
	eol         string // end of standard support
	maintEOL    string // end of ESM (Ubuntu) or LTS (Debian)
}

func day(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// ended reports whether the support period ending on date has passed.
// The end date itself still counts as supported.
func ended(now time.Time, date string) bool {
	if date == "" {
		return false
	}
	return now.UTC().Truncate(24 * time.Hour).After(day(date))
}

func released(now time.Time, date string) bool {
	if date == "" {
		return false
	}
	return !now.UTC().Truncate(24 * time.Hour).Before(day(date))
}

// Dates come from distro-info-data (debian.csv, ubuntu.csv).
var ubuntuReleases = []release{
	{version: "18.04", codename: "bionic", name: "Ubuntu 18.04 LTS", lts: true, release: "2018-04-26", upgradeFrom: "2018-07-26", eol: "2023-05-31", maintEOL: "2028-04-26"},
	{version: "18.10", codename: "cosmic", name: "Ubuntu 18.10", release: "2018-10-18", eol: "2019-07-18"},
	{version: "19.04", codename: "disco", name: "Ubuntu 19.04", release: "2019-04-18", eol: "2020-01-23"},
	{version: "19.10", codename: "eoan", name: "Ubuntu 19.10", release: "2019-10-17", eol: "2020-07-17"},
	{version: "20.04", codename: "focal", name: "Ubuntu 20.04 LTS", lts: true, release: "2020-04-23", upgradeFrom: "2020-08-06", eol: "2025-05-29", maintEOL: "2030-04-23"},
	{version: "20.10", codename: "groovy", name: "Ubuntu 20.10", release: "2020-10-22", eol: "2021-07-22"},
	{version: "21.04", codename: "hirsute", name: "Ubuntu 21.04", release: "2021-04-22", eol: "2022-01-20"},
	{version: "21.10", codename: "impish", name: "Ubuntu 21.10", release: "2021-10-14", eol: "2022-07-14"},
	{version: "22.04", codename: "jammy", name: "Ubuntu 22.04 LTS", lts: true, release: "2022-04-21", upgradeFrom: "2022-08-11", eol: "2027-06-01", maintEOL: "2032-04-21"},
	{version: "22.10", codename: "kinetic", name: "Ubuntu 22.10", release: "2022-10-20", eol: "2023-07-20"},
	{version: "23.04", codename: "lunar", name: "Ubuntu 23.04", release: "2023-04-20", eol: "2024-01-25"},
	{version: "23.10", codename: "mantic", name: "Ubuntu 23.10", release: "2023-10-12", eol: "2024-07-11"},
	{version: "24.04", codename: "noble", name: "Ubuntu 24.04 LTS", lts: true, release: "2024-04-25", upgradeFrom: "2024-08-29", eol: "2029-05-31", maintEOL: "2034-04-25"},
	{version: "24.10", codename: "oracular", name: "Ubuntu 24.10", release: "2024-10-10", eol: "2025-07-10"},
	{version: "25.04", codename: "plucky", name: "Ubuntu 25.04", release: "2025-04-17", eol: "2026-01-15"},
	{version: "25.10", codename: "questing", name: "Ubuntu 25.10", release: "2025-10-09", eol: "2026-07-09"},
	{version: "26.04", codename: "resolute", name: "Ubuntu 26.04 LTS", lts: true, release: "2026-04-23", upgradeFrom: "2026-08-27", eol: "2031-05-29", maintEOL: "2036-04-23"},
	{version: "26.10", codename: "stonking", name: "Ubuntu 26.10", release: "2026-10-15", eol: "2027-07-15"},
	{version: "27.04", codename: "tenacious", name: "Ubuntu 27.04", release: "2027-04-22", eol: "2028-01-20"},
}

var debianReleases = []release{
	{version: "9", codename: "stretch", name: "Debian 9 (stretch)", release: "2017-06-17", eol: "2020-07-18", maintEOL: "2022-06-30"},
	{version: "10", codename: "buster", name: "Debian 10 (buster)", release: "2019-07-06", eol: "2022-09-10", maintEOL: "2024-06-30"},
	{version: "11", codename: "bullseye", name: "Debian 11 (bullseye)", release: "2021-08-14", eol: "2024-08-14", maintEOL: "2026-08-31"},
	{version: "12", codename: "bookworm", name: "Debian 12 (bookworm)", release: "2023-06-10", eol: "2026-07-11", maintEOL: "2028-06-30"},
	{version: "13", codename: "trixie", name: "Debian 13 (trixie)", release: "2025-08-09", eol: "2028-08-09", maintEOL: "2030-06-30"},
	{version: "14", codename: "forky", name: "Debian 14 (forky)"},
	{version: "15", codename: "duke", name: "Debian 15 (duke)"},
}

// Evaluate rates the OS described by os-release fields at time now.
func Evaluate(id, versionID, codename, pretty string, now time.Time) Assessment {
	id = strings.ToLower(strings.TrimSpace(id))
	versionID = strings.TrimSpace(versionID)
	codename = strings.ToLower(strings.TrimSpace(codename))
	prettyLower := strings.ToLower(pretty)
	switch id {
	case "ubuntu":
		return evalUbuntu(versionID, codename, now)
	case "debian":
		return evalDebian(versionID, codename, prettyLower, now)
	}
	return unknown()
}

func unknown() Assessment {
	return Assessment{Status: StatusUnknown, Summary: "Unknown"}
}

func rolling() Assessment {
	return Assessment{Status: StatusRolling, Track: TrackRolling, Summary: "Rolling"}
}

func find(table []release, versionID, codename string) int {
	for i, r := range table {
		if versionID != "" && r.version == versionID {
			return i
		}
	}
	if versionID == "" && codename != "" {
		for i, r := range table {
			if r.codename == codename {
				return i
			}
		}
	}
	return -1
}

func evalUbuntu(versionID, codename string, now time.Time) Assessment {
	i := find(ubuntuReleases, versionID, codename)
	if i < 0 && versionID != "" && codename != "" {
		i = find(ubuntuReleases, "", codename)
	}
	if i < 0 {
		return unknown()
	}
	r := ubuntuReleases[i]
	if r.lts {
		a := Assessment{Track: TrackLTS, StandardEOL: r.eol, MaintenanceEOL: r.maintEOL}
		// The next LTS is the upgrade target once its .1 point release is out.
		for _, n := range ubuntuReleases[i+1:] {
			if n.lts {
				if released(now, n.upgradeFrom) {
					a.UpgradeTarget = n.name
				}
				break
			}
		}
		switch {
		case ended(now, r.maintEOL):
			a.Status, a.Summary = StatusEOL, "End of life"
		case ended(now, r.eol):
			a.Status, a.Summary = StatusMaint, "Maintenance (ESM)"
		case a.UpgradeTarget != "":
			a.Status, a.Summary = StatusUpgradable, "Upgradable to "+a.UpgradeTarget
		default:
			a.Status, a.Summary = StatusUpToDate, "Up to date"
		}
		return a
	}
	a := Assessment{Track: TrackInterim, StandardEOL: r.eol}
	if i+1 < len(ubuntuReleases) && released(now, ubuntuReleases[i+1].release) {
		a.UpgradeTarget = ubuntuReleases[i+1].name
	}
	switch {
	case ended(now, r.eol):
		a.Status, a.Summary = StatusEOL, "End of life"
	case a.UpgradeTarget != "":
		a.Status, a.Summary = StatusUpgradable, "Upgradable to "+a.UpgradeTarget
	default:
		a.Status, a.Summary = StatusUpToDate, "Up to date"
	}
	return a
}

func evalDebian(versionID, codename, pretty string, now time.Time) Assessment {
	if codename == "sid" || codename == "unstable" || codename == "testing" ||
		strings.Contains(pretty, "sid") || strings.Contains(pretty, "unstable") || strings.Contains(pretty, "testing") {
		return rolling()
	}
	i := find(debianReleases, versionID, codename)
	if i < 0 {
		if versionID == "" && codename == "" {
			return rolling()
		}
		return unknown()
	}
	r := debianReleases[i]
	// A numbered release that has not been released yet is still testing.
	if !released(now, r.release) || (versionID == "" && strings.Contains(pretty, "/")) {
		return rolling()
	}
	a := Assessment{Track: TrackStable, StandardEOL: r.eol, MaintenanceEOL: r.maintEOL}
	// Next stable, if it has been released.
	if i+1 < len(debianReleases) && released(now, debianReleases[i+1].release) {
		a.UpgradeTarget = debianReleases[i+1].name
	}
	switch {
	case ended(now, r.maintEOL):
		a.Status, a.Summary = StatusEOL, "End of life"
	case ended(now, r.eol):
		a.Status, a.Summary = StatusMaint, "Maintenance (Debian LTS)"
	case a.UpgradeTarget != "":
		a.Status, a.Summary = StatusUpgradable, "Upgradable to "+a.UpgradeTarget
	default:
		a.Status, a.Summary = StatusUpToDate, "Up to date"
	}
	return a
}

// Codename returns the release codename for a Debian or Ubuntu version ID,
// such as "noble" for Ubuntu 24.04 or "trixie" for Debian 13. It returns ""
// for other distributions or unknown versions.
func Codename(osID, versionID string) string {
	versionID = strings.TrimSpace(versionID)
	if versionID == "" {
		return ""
	}
	var table []release
	switch strings.ToLower(strings.TrimSpace(osID)) {
	case "ubuntu":
		table = ubuntuReleases
	case "debian":
		table = debianReleases
	default:
		return ""
	}
	if i := find(table, versionID, ""); i >= 0 {
		return table[i].codename
	}
	return ""
}

// DistroID returns the distributor ID spelled the way lsb_release -is prints
// it, such as "Ubuntu" or "Debian". Other lowercase IDs get their first
// letter capitalized. An empty ID returns "".
func DistroID(osID string) string {
	id := strings.TrimSpace(osID)
	switch strings.ToLower(id) {
	case "":
		return ""
	case "ubuntu":
		return "Ubuntu"
	case "debian":
		return "Debian"
	}
	r := []rune(id)
	if r[0] >= 'a' && r[0] <= 'z' {
		r[0] -= 'a' - 'A'
	}
	return string(r)
}

// ExpandDistroVars replaces the ${distro_id} and ${distro_codename}
// placeholders that unattended-upgrades expands at runtime in its origin
// patterns. codename is VERSION_CODENAME when known; otherwise the codename
// is looked up from osID and versionID. A placeholder that cannot be
// resolved is left as it is.
func ExpandDistroVars(s, osID, versionID, codename string) string {
	if id := DistroID(osID); id != "" {
		s = strings.ReplaceAll(s, "${distro_id}", id)
	}
	codename = strings.ToLower(strings.TrimSpace(codename))
	if codename == "" {
		codename = Codename(osID, versionID)
	}
	if codename != "" {
		s = strings.ReplaceAll(s, "${distro_codename}", codename)
	}
	return s
}
