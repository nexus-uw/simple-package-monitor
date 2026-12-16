package ui

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

const trendDays = 90

// Trend is the 90-day block on the fleet and host pages.
type Trend struct {
	Empty  bool
	Charts []Chart
	Patch  string
}

// Chart is one sparkline or bar chart plus its weekly table.
type Chart struct {
	Title  string
	Aria   string
	Points string
	Bars   []Rect
	Value  string
	Weeks  []WeekRow
}

// Rect is one SVG bar.
type Rect struct {
	X, Y, W, H string
}

// WeekRow is one weekly fallback row.
type WeekRow struct {
	Label string
	Value string
}

// BuildTrend turns rollup days and security-update durations into charts.
func BuildTrend(days []store.TrendDay, samples []float64, open int) Trend {
	if len(days) == 0 && len(samples) == 0 && open == 0 {
		return Trend{Empty: true}
	}
	var t Trend
	if len(days) == 0 {
		t.Charts = nil
	} else {
		pending := series(days, func(d store.TrendDay) float64 { return float64(d.Pending) })
		security := series(days, func(d store.TrendDay) float64 { return float64(d.Security) })
		patched := series(days, func(d store.TrendDay) float64 {
			if d.Hosts == 0 {
				return 0
			}
			return 100 * float64(d.Patched) / float64(d.Hosts)
		})
		reboot := series(days, func(d store.TrendDay) float64 { return float64(d.Reboot) })
		stale := series(days, func(d store.TrendDay) float64 { return float64(d.Stale) })
		t.Charts = []Chart{
			lineChart("Pending updates", "pending updates", pending, false),
			lineChart("Security updates", "pending security updates", security, false),
			lineChart("Fully patched", "share of hosts fully patched", patched, true),
			barChart("Reboot", "hosts needing a reboot", reboot),
			barChart("Stale", "stale hosts", stale),
		}
	}
	t.Patch = patchSummary(samples, open)
	return t
}

type point struct {
	day   string
	value float64
}

func series(days []store.TrendDay, value func(store.TrendDay) float64) []point {
	out := make([]point, len(days))
	for i, d := range days {
		out[i] = point{day: d.Day, value: value(d)}
	}
	return out
}

func lineChart(title, what string, pts []point, percent bool) Chart {
	return Chart{
		Title:  title,
		Aria:   aria(what, pts, percent),
		Points: linePoints(values(pts)),
		Value:  title,
		Weeks:  weeks(pts, percent),
	}
}

func barChart(title, what string, pts []point) Chart {
	return Chart{
		Title: title,
		Aria:  aria(what, pts, false),
		Bars:  barRects(values(pts)),
		Value: title,
		Weeks: weeks(pts, false),
	}
}

func aria(what string, pts []point, percent bool) string {
	latest := 0.0
	if len(pts) > 0 {
		latest = pts[len(pts)-1].value
	}
	if percent {
		return fmt.Sprintf("%s, last 90 days, latest %d percent", what, int(math.Round(latest)))
	}
	return fmt.Sprintf("%s, last 90 days, latest %d", what, int(math.Round(latest)))
}

func values(pts []point) []float64 {
	out := make([]float64, len(pts))
	for i, p := range pts {
		out[i] = p.value
	}
	return out
}

func linePoints(vals []float64) string {
	if len(vals) == 0 {
		return ""
	}
	max := maxOf(vals)
	var b strings.Builder
	for i, v := range vals {
		if i > 0 {
			b.WriteByte(' ')
		}
		x, y := xy(i, len(vals), v, max)
		fmt.Fprintf(&b, "%.1f,%.1f", x, y)
		if len(vals) == 1 {
			fmt.Fprintf(&b, " %.1f,%.1f", x+2, y)
		}
	}
	return b.String()
}

func barRects(vals []float64) []Rect {
	if len(vals) == 0 {
		return nil
	}
	max := maxOf(vals)
	n := len(vals)
	slot := 178.0 / float64(n)
	bw := slot - 0.4
	if bw < 0.4 {
		bw = slot
	}
	out := make([]Rect, len(vals))
	for i, v := range vals {
		_, y := xy(i, n, v, max)
		h := 35 - y
		if v > 0 && h < 1 {
			h = 1
			y = 35 - h
		}
		out[i] = Rect{
			X: fmt.Sprintf("%.1f", 1+float64(i)*slot),
			Y: fmt.Sprintf("%.1f", y),
			W: fmt.Sprintf("%.1f", bw),
			H: fmt.Sprintf("%.1f", h),
		}
	}
	return out
}

func xy(i, n int, v, max float64) (float64, float64) {
	x := 1.0
	if n > 1 {
		x = 1 + float64(i)/float64(n-1)*178
	}
	y := 35 - (v/max)*32
	return x, y
}

func maxOf(vals []float64) float64 {
	max := 0.0
	for _, v := range vals {
		if v > max {
			max = v
		}
	}
	if max == 0 {
		return 1
	}
	return max
}

func weeks(pts []point, percent bool) []WeekRow {
	if len(pts) == 0 {
		return nil
	}
	type acc struct {
		label string
		sum   float64
		n     int
	}
	var order []string
	by := map[string]*acc{}
	for _, p := range pts {
		key := weekStart(p.day)
		a := by[key]
		if a == nil {
			a = &acc{label: key}
			by[key] = a
			order = append(order, key)
		}
		a.sum += p.value
		a.n++
	}
	out := make([]WeekRow, 0, len(order))
	for _, key := range order {
		a := by[key]
		mean := a.sum / float64(a.n)
		text := strconv.Itoa(int(math.Round(mean)))
		if percent {
			text = text + "%"
		}
		out = append(out, WeekRow{Label: a.label, Value: text})
	}
	return out
}

func weekStart(day string) string {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return day
	}
	wd := int(t.Weekday())
	if wd == 0 {
		wd = 7
	}
	return t.AddDate(0, 0, -(wd - 1)).Format("Jan 2")
}

func patchSummary(samples []float64, open int) string {
	openText := fmt.Sprintf("%d still pending", open)
	if len(samples) == 0 {
		return "no completed security updates, " + openText
	}
	cp := append([]float64(nil), samples...)
	sort.Float64s(cp)
	return fmt.Sprintf("median %s days, p90 %s days, %s", formatDays(median(cp)), formatDays(p90(cp)), openText)
}

func median(sorted []float64) float64 {
	n := len(sorted)
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

func p90(sorted []float64) float64 {
	n := len(sorted)
	i := int(math.Ceil(0.9*float64(n))) - 1
	if i < 0 {
		i = 0
	}
	if i >= n {
		i = n - 1
	}
	return sorted[i]
}

func formatDays(v float64) string {
	if math.Abs(v-math.Round(v)) < 0.05 {
		return strconv.Itoa(int(math.Round(v)))
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}
