package ui

import (
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestBuildTrend(t *testing.T) {
	if got := BuildTrend(nil, nil, 0); !got.Empty {
		t.Fatal("expected empty")
	}
	days := []store.TrendDay{
		{Day: "2026-06-01", Pending: 2, Security: 1, Patched: 1, Reboot: 1, Stale: 1, Hosts: 2},
		{Day: "2026-06-02", Pending: 4, Security: 2, Patched: 0, Reboot: 0, Stale: 0, Hosts: 1},
	}
	got := BuildTrend(days, []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 2)
	if got.Empty || len(got.Charts) != 5 {
		t.Fatalf("%+v", got)
	}
	if got.Charts[0].Title != "Pending updates" || got.Charts[0].Points == "" || got.Charts[0].Aria != "pending updates, last 90 days, latest 4" {
		t.Fatalf("pending %+v", got.Charts[0])
	}
	if got.Charts[2].Aria != "share of hosts fully patched, last 90 days, latest 0 percent" {
		t.Fatalf("patched %s", got.Charts[2].Aria)
	}
	if len(got.Charts[3].Bars) != 2 || got.Charts[3].Bars[0].H == "0.0" {
		t.Fatalf("reboot bars %+v", got.Charts[3].Bars)
	}
	if len(got.Charts[0].Weeks) != 1 || got.Charts[0].Weeks[0].Label != "Jun 1" || got.Charts[0].Weeks[0].Value != "3" {
		t.Fatalf("weeks %+v", got.Charts[0].Weeks)
	}
	if got.Charts[2].Weeks[0].Value != "25%" {
		t.Fatalf("patched week %s", got.Charts[2].Weeks[0].Value)
	}
	if got.Patch != "median 5.5 days, p90 9 days, 2 still pending" {
		t.Fatalf("patch %s", got.Patch)
	}
	none := BuildTrend(days[:1], nil, 0)
	if none.Patch != "no completed security updates, 0 still pending" || none.Charts[0].Points == "" {
		t.Fatalf("sparse %+v", none)
	}
}
