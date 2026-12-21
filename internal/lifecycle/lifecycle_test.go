package lifecycle

import (
	"testing"
	"time"
)

func at(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t.Add(12 * time.Hour)
}

func TestEvaluate(t *testing.T) {
	cases := []struct {
		name                      string
		id, ver, code, pretty     string
		now                       string
		status, track, target     string
		stdEOL, maintEOL, summary string
	}{
		{"ubuntu 24.04 before 26.04.1", "ubuntu", "24.04", "noble", "Ubuntu 24.04.4 LTS", "2026-08-01", StatusUpToDate, TrackLTS, "", "2029-05-31", "2034-04-25", "Up to date"},
		{"ubuntu 24.04 after 26.04.1", "ubuntu", "24.04", "noble", "Ubuntu 24.04.4 LTS", "2026-12-20", StatusUpgradable, TrackLTS, "Ubuntu 26.04 LTS", "2029-05-31", "2034-04-25", "Upgradable to Ubuntu 26.04 LTS"},
		{"ubuntu 22.04 targets next LTS", "ubuntu", "22.04", "jammy", "", "2026-12-20", StatusUpgradable, TrackLTS, "Ubuntu 24.04 LTS", "2027-06-01", "2032-04-21", "Upgradable to Ubuntu 24.04 LTS"},
		{"ubuntu 20.04 in ESM", "ubuntu", "20.04", "focal", "", "2026-12-20", StatusMaint, TrackLTS, "Ubuntu 22.04 LTS", "2025-05-29", "2030-04-23", "Maintenance (ESM)"},
		{"ubuntu 18.04 in ESM", "ubuntu", "18.04", "bionic", "", "2026-12-20", StatusMaint, TrackLTS, "Ubuntu 20.04 LTS", "2023-05-31", "2028-04-26", "Maintenance (ESM)"},
		{"ubuntu 20.04 after ESM", "ubuntu", "20.04", "focal", "", "2030-04-24", StatusEOL, TrackLTS, "Ubuntu 22.04 LTS", "2025-05-29", "2030-04-23", "End of life"},
		{"ubuntu 26.04 newest LTS", "ubuntu", "26.04", "resolute", "", "2026-12-20", StatusUpToDate, TrackLTS, "", "2031-05-29", "2036-04-23", "Up to date"},
		{"ubuntu 26.10 current interim", "ubuntu", "26.10", "stonking", "", "2026-12-20", StatusUpToDate, TrackInterim, "", "2027-07-15", "", "Up to date"},
		{"ubuntu 26.10 after 27.04", "ubuntu", "26.10", "stonking", "", "2027-05-01", StatusUpgradable, TrackInterim, "Ubuntu 27.04", "2027-07-15", "", "Upgradable to Ubuntu 27.04"},
		{"ubuntu 25.10 eol", "ubuntu", "25.10", "questing", "", "2026-12-20", StatusEOL, TrackInterim, "Ubuntu 26.04 LTS", "2026-07-09", "", "End of life"},
		{"ubuntu codename only", "ubuntu", "", "noble", "", "2026-12-20", StatusUpgradable, TrackLTS, "Ubuntu 26.04 LTS", "2029-05-31", "2034-04-25", "Upgradable to Ubuntu 26.04 LTS"},
		{"ubuntu unknown release", "ubuntu", "28.04", "", "", "2026-12-20", StatusUnknown, "", "", "", "", "Unknown"},
		{"debian 13 current stable", "debian", "13", "trixie", "Debian GNU/Linux 13 (trixie)", "2026-12-20", StatusUpToDate, TrackStable, "", "2028-08-09", "2030-06-30", "Up to date"},
		{"debian 12 in LTS", "debian", "12", "bookworm", "Debian GNU/Linux 12 (bookworm)", "2026-12-20", StatusMaint, TrackStable, "Debian 13 (trixie)", "2026-07-11", "2028-06-30", "Maintenance (Debian LTS)"},
		{"debian 12 before trixie", "debian", "12", "bookworm", "", "2025-01-01", StatusUpToDate, TrackStable, "", "2026-07-11", "2028-06-30", "Up to date"},
		{"debian 12 after trixie in regular support", "debian", "12", "bookworm", "", "2026-01-01", StatusUpgradable, TrackStable, "Debian 13 (trixie)", "2026-07-11", "2028-06-30", "Upgradable to Debian 13 (trixie)"},
		{"debian 11 past LTS", "debian", "11", "bullseye", "", "2026-12-20", StatusEOL, TrackStable, "Debian 12 (bookworm)", "2024-08-14", "2026-08-31", "End of life"},
		{"debian 12 past LTS", "debian", "12", "bookworm", "", "2028-07-01", StatusEOL, TrackStable, "Debian 13 (trixie)", "2026-07-11", "2028-06-30", "End of life"},
		{"debian sid", "debian", "", "sid", "Debian GNU/Linux trixie/sid", "2026-12-20", StatusRolling, TrackRolling, "", "", "", "Rolling"},
		{"debian testing forky", "debian", "", "forky", "Debian GNU/Linux forky/sid", "2026-12-20", StatusRolling, TrackRolling, "", "", "", "Rolling"},
		{"debian testing by pretty name", "debian", "", "trixie", "Debian GNU/Linux trixie/sid", "2024-01-01", StatusRolling, TrackRolling, "", "", "", "Rolling"},
		{"debian unreleased version", "debian", "14", "forky", "", "2026-12-20", StatusRolling, TrackRolling, "", "", "", "Rolling"},
		{"debian no version", "debian", "", "", "", "2026-12-20", StatusRolling, TrackRolling, "", "", "", "Rolling"},
		{"other distro", "fedora", "43", "", "", "2026-12-20", StatusUnknown, "", "", "", "", "Unknown"},
		{"empty", "", "", "", "", "2026-12-20", StatusUnknown, "", "", "", "", "Unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := Evaluate(c.id, c.ver, c.code, c.pretty, at(c.now))
			if a.Status != c.status || a.Track != c.track || a.UpgradeTarget != c.target ||
				a.StandardEOL != c.stdEOL || a.MaintenanceEOL != c.maintEOL || a.Summary != c.summary {
				t.Fatalf("got %+v", a)
			}
		})
	}
}

func TestEOLDayStillSupported(t *testing.T) {
	if a := Evaluate("debian", "11", "bullseye", "", at("2026-08-31")); a.Status != StatusMaint {
		t.Fatalf("on LTS end day: %+v", a)
	}
	if a := Evaluate("debian", "11", "bullseye", "", at("2026-09-01")); a.Status != StatusEOL {
		t.Fatalf("after LTS end day: %+v", a)
	}
}

func TestCodenameAndExpandDistroVars(t *testing.T) {
	for _, c := range []struct{ id, ver, want string }{
		{"ubuntu", "24.04", "noble"},
		{"Ubuntu", "22.04", "jammy"},
		{"debian", "13", "trixie"},
		{"debian", "12", "bookworm"},
		{"fedora", "43", ""},
		{"ubuntu", "", ""},
	} {
		if got := Codename(c.id, c.ver); got != c.want {
			t.Errorf("Codename(%q, %q) = %q, want %q", c.id, c.ver, got, c.want)
		}
	}
	for _, c := range []struct{ id, want string }{{"ubuntu", "Ubuntu"}, {"debian", "Debian"}, {"linuxmint", "Linuxmint"}, {"", ""}} {
		if got := DistroID(c.id); got != c.want {
			t.Errorf("DistroID(%q) = %q, want %q", c.id, got, c.want)
		}
	}
}
