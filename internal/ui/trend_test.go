package ui

import (
	"strings"
	"testing"
	"time"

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
	if len(got.Charts[3].Bars) != 1 || got.Charts[3].Bars[0].H == "0.0" {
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
	if none.Patch != "no completed security updates, 0 still pending" || len(none.Charts[0].Dots) != 1 {
		t.Fatalf("sparse %+v", none)
	}
}

func TestSparseTrendMarkersAndLabels(t *testing.T) {
	one := BuildTrend([]store.TrendDay{{Day: "2026-12-20", Pending: 3, Hosts: 1}}, nil, 0)
	c := one.Charts[0]
	if c.Points != "" || len(c.Dots) != 1 {
		t.Fatalf("one day should be a single marker: %+v", c)
	}
	// Newest day sits at the right end of the fixed 90-day window.
	if c.Dots[0].X != "787.6" || c.Dots[0].Y != "8.0" {
		t.Fatalf("dot %+v", c.Dots[0])
	}
	if c.Max != "3" || c.Latest != "3" || c.Start != "Sep 22" || c.End != "Dec 20" {
		t.Fatalf("labels %+v", c)
	}
	zero := one.Charts[4]
	if len(zero.Bars) != 0 || zero.Max != "0" || zero.Latest != "0" {
		t.Fatalf("all-zero stale %+v", zero)
	}
	if p := one.Charts[2]; p.Max != "0%" || p.Latest != "0%" {
		t.Fatalf("percent labels %+v", p)
	}

	var days []store.TrendDay
	for i := 0; i < 40; i++ {
		days = append(days, store.TrendDay{Day: time.Date(2026, 11, 1+i, 0, 0, 0, 0, time.UTC).Format("2006-01-02"), Pending: i % 5, Hosts: 1})
	}
	long := BuildTrend(days, nil, 0).Charts[0]
	if len(long.Dots) != 1 || long.Points == "" {
		t.Fatalf("long series should mark only the latest point: %d dots", len(long.Dots))
	}
}

func TestWeeklyTable(t *testing.T) {
	days := []store.TrendDay{
		{Day: "2026-06-01", Pending: 2, Security: 1, Patched: 1, Reboot: 1, Stale: 1, Hosts: 2},
		{Day: "2026-06-02", Pending: 4, Security: 2, Patched: 0, Reboot: 0, Stale: 0, Hosts: 1},
		{Day: "2026-06-09", Pending: 6, Security: 0, Patched: 2, Reboot: 1, Stale: 0, Hosts: 2},
	}
	tb := BuildTrend(days, nil, 0).Table
	wantCols := []string{"Pending updates", "Security updates", "Fully patched", "Reboot", "Stale"}
	if strings.Join(tb.Columns, "|") != strings.Join(wantCols, "|") {
		t.Fatalf("columns %v", tb.Columns)
	}
	if len(tb.Rows) != 2 || tb.Rows[0].Label != "Jun 1" || tb.Rows[1].Label != "Jun 8" {
		t.Fatalf("rows %+v", tb.Rows)
	}
	if got := strings.Join(tb.Rows[0].Values, "|"); got != "3|2|25%|1|1" {
		t.Fatalf("week 1 %s", got)
	}
	if got := strings.Join(tb.Rows[1].Values, "|"); got != "6|0|100%|1|0" {
		t.Fatalf("week 2 %s", got)
	}
}
