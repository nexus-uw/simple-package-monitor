package ui

import (
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestHostTypeLabel(t *testing.T) {
	cases := []struct{ env, virt, want string }{
		{"vm", "kvm", "VM (kvm)"},
		{"vm", "", "VM"},
		{"container", "lxc", "LXC"},
		{"container", "docker", "Docker"},
		{"container", "podman", "Podman"},
		{"container", "wsl", "WSL"},
		{"container", "container-other", "Container"},
		{"container", "", "Container"},
		{"bare-metal", "", "Bare metal"},
		{"unknown", "", "Unknown"},
		{"", "", ""},
	}
	for _, c := range cases {
		if got := HostTypeLabel(c.env, c.virt); got != c.want {
			t.Errorf("%q %q: got %q want %q", c.env, c.virt, got, c.want)
		}
	}
}

func TestLifecycleBadge(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		o            store.OSInfo
		label, class string
	}{
		{store.OSInfo{OSID: "ubuntu", OSVersionID: "24.04", OSCodename: "noble"}, "Upgradable -> 26.04 LTS", "warn"},
		{store.OSInfo{OSID: "ubuntu", OSVersionID: "26.04"}, "Up to date", "ok"},
		{store.OSInfo{OSID: "ubuntu", OSVersionID: "20.04"}, "Maintenance", "warn"},
		{store.OSInfo{OSID: "ubuntu", OSVersionID: "25.10"}, "EOL", "bad"},
		{store.OSInfo{OSID: "debian", OSVersionID: "12"}, "Maintenance", "warn"},
		{store.OSInfo{OSID: "debian", OSVersionID: "13"}, "Up to date", "ok"},
		{store.OSInfo{OSID: "debian", OSVersionID: "11"}, "EOL", "bad"},
		{store.OSInfo{OSID: "debian", OSCodename: "sid"}, "Rolling", "muted"},
		{store.OSInfo{OSID: "debian", OSPretty: "Debian GNU/Linux forky/sid"}, "Rolling", "muted"},
		{store.OSInfo{}, "", ""},
		{store.OSInfo{OSID: "fedora", OSVersionID: "43"}, "", ""},
	}
	for _, c := range cases {
		b := LifecycleBadge(c.o, now)
		if b.Label != c.label || (c.label != "" && b.Class != c.class) {
			t.Errorf("%+v: got %+v want %q %q", c.o, b, c.label, c.class)
		}
	}
	b := LifecycleBadge(store.OSInfo{OSID: "ubuntu", OSVersionID: "24.04"}, now)
	if b.Title != "Upgradable to Ubuntu 26.04 LTS; standard support ends 2029-05-31, maintenance ends 2034-04-25" {
		t.Errorf("title %q", b.Title)
	}
}
