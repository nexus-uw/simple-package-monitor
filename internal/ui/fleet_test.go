package ui

import (
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestFleetSortWorstFirst(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	hosts := []store.FleetHost{
		{Name: "fresh", Hostname: "fresh.example", AgentVersion: "1.2.0", Pending: 1, LastSeen: now.Add(-time.Hour)},
		{Name: "secure", Hostname: "secure.example", AgentVersion: "1.0.0", Pending: 3, Security: 2, LastSeen: now.Add(-2 * time.Hour)},
		{Name: "old", Hostname: "old.example", AgentVersion: "0.9.0", Pending: 9, LastSeen: now.Add(-48 * time.Hour)},
		{Name: "quiet", Hostname: "quiet.example", AgentVersion: "1.2.0"},
	}
	rows := BuildFleet(hosts, now, func(v string) string {
		switch v {
		case "0.9.0":
			return "unsupported"
		case "1.0.0":
			return "outdated"
		default:
			return ""
		}
	})
	want := []string{"quiet", "old", "secure", "fresh"}
	if len(rows) != len(want) {
		t.Fatalf("%d rows", len(rows))
	}
	for i, name := range want {
		if rows[i].Name != name {
			t.Fatalf("row %d is %s, want %s", i, rows[i].Name, name)
		}
	}
	if !rows[0].Never || rows[0].LastReport != "never" {
		t.Fatalf("quiet %+v", rows[0])
	}
	if !rows[1].Stale || rows[1].AgentStatus != "unsupported" || rows[1].LastReport != "2d ago" {
		t.Fatalf("old %+v", rows[1])
	}
	if rows[2].AgentStatus != "outdated" || rows[2].Security != 2 || rows[2].Stale {
		t.Fatalf("secure %+v", rows[2])
	}
	if rows[3].DisplayName != "fresh.example" || rows[3].LastReport != "1h ago" {
		t.Fatalf("fresh %+v", rows[3])
	}
}
