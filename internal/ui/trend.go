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

// Chart geometry in SVG user units. The plot leaves room on the right so a
// marker on the newest day is not clipped by the edge.
const (
	plotLeft   = 4.0
	plotRight  = 792.0
	plotTop    = 8.0
	plotBottom = 92.0
	// markerLimit is the most points that each get their own marker; longer
	// series only mark the newest point so the line stays readable.
	markerLimit = 31
)

// Trend is the 90-day block on the fleet and host pages.
type Trend struct {
	Empty  bool
	Charts []Chart
	Patch  string
	// Table holds the weekly rollup shown in one disclosure below the charts.
	Table TrendTable
}

// TrendTable is the weekly rollup of every chart, one column per chart.
type TrendTable struct {
	Columns []string
	Rows    []TrendTableRow
}

// TrendTableRow is one week of the weekly rollup.
type TrendTableRow struct {
	Label  string
	Values []string
}

// Chart is one line or bar chart.
type Chart struct {
	Title  string
	Aria   string
	Points string
	// Dots are point markers for line charts.
	Dots []Dot
	Bars []Rect
	// Latest is the newest value, Max the top of the scale, and Start and End
	// the first and last day of the 90-day window.
	Latest string
	Max    string
	Start  string
	End    string
	Value  string
	Weeks  []WeekRow
}

// Dot is one SVG point marker.
type Dot struct {
	X, Y string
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
		w := newWindow(days)
		t.Charts = []Chart{
			lineChart("Pending updates", "pending updates", pending, false, w),
			lineChart("Security updates", "pending security updates", security, false, w),
			lineChart("Fully patched", "share of hosts fully patched", patched, true, w),
			barChart("Reboot", "hosts needing a reboot", reboot, w),
			barChart("Stale", "stale hosts", stale, w),
		}
		t.Table = weeklyTable(t.Charts)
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

// window is the fixed 90-day span the charts plot against, ending on the
// newest day with data, so sparse history sits at the right ("today") end.
type window struct {
	end   time.Time
	dated bool
	n     int
}

func newWindow(days []store.TrendDay) window {
	w := window{n: len(days)}
	if len(days) == 0 {
		return w
	}
	end, err := time.Parse("2006-01-02", days[len(days)-1].Day)
	if err != nil {
		return w
	}
	w.end, w.dated = end, true
	return w
}

// slot returns the day's index in the window, 0 for the oldest day shown and
// trendDays-1 for the newest, and the number of slots.
func (w window) slot(i int, day string) (int, int) {
	if w.dated {
		if d, err := time.Parse("2006-01-02", day); err == nil {
			off := int(math.Round(w.end.Sub(d).Hours() / 24))
			s := trendDays - 1 - off
			if s < 0 {
				s = 0
			}
			if s > trendDays-1 {
				s = trendDays - 1
			}
			return s, trendDays
		}
	}
	if w.n < 1 {
		return 0, 1
	}
	return i, w.n
}

func (w window) labels(pts []point) (string, string) {
	if len(pts) == 0 {
		return "", ""
	}
	if w.dated {
		return w.end.AddDate(0, 0, -(trendDays - 1)).Format("Jan 2"), w.end.Format("Jan 2")
	}
	return pts[0].day, pts[len(pts)-1].day
}

func formatValue(v float64, percent bool) string {
	s := strconv.Itoa(int(math.Round(v)))
	if percent {
		s += "%"
	}
	return s
}

func lineChart(title, what string, pts []point, percent bool, w window) Chart {
	start, end := w.labels(pts)
	c := Chart{
		Title:  title,
		Aria:   aria(what, pts, percent),
		Points: linePoints(pts, w),
		Dots:   lineDots(pts, w),
		Value:  title,
		Weeks:  weeks(pts, percent),
		Max:    formatValue(peak(pts), percent),
		Start:  start,
		End:    end,
	}
	if len(pts) > 0 {
		c.Latest = formatValue(pts[len(pts)-1].value, percent)
	}
	return c
}

func barChart(title, what string, pts []point, w window) Chart {
	start, end := w.labels(pts)
	c := Chart{
		Title: title,
		Aria:  aria(what, pts, false),
		Bars:  barRects(pts, w),
		Value: title,
		Weeks: weeks(pts, false),
		Max:   formatValue(peak(pts), false),
		Start: start,
		End:   end,
	}
	if len(pts) > 0 {
		c.Latest = formatValue(pts[len(pts)-1].value, false)
	}
	return c
}

func peak(pts []point) float64 {
	m := 0.0
	for _, p := range pts {
		if p.value > m {
			m = p.value
		}
	}
	return m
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

// scaleMax is the value at the top of the plot; an all-zero series uses 1 so
// it draws flat on the baseline.
func scaleMax(pts []point) float64 {
	if m := peak(pts); m > 0 {
		return m
	}
	return 1
}

func yFor(v, max float64) float64 {
	if v < 0 {
		v = 0
	}
	return plotBottom - (v/max)*(plotBottom-plotTop)
}

// lineX returns the x of a day in a line chart, centred in its slot.
func lineX(w window, i int, day string) float64 {
	s, n := w.slot(i, day)
	slot := (plotRight - plotLeft) / float64(n)
	return plotLeft + (float64(s)+0.5)*slot
}

func linePoints(pts []point, w window) string {
	if len(pts) < 2 {
		// A single day is drawn as a marker only.
		return ""
	}
	max := scaleMax(pts)
	var b strings.Builder
	for i, p := range pts {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%.1f,%.1f", lineX(w, i, p.day), yFor(p.value, max))
	}
	return b.String()
}

func lineDots(pts []point, w window) []Dot {
	if len(pts) == 0 {
		return nil
	}
	max := scaleMax(pts)
	from := len(pts) - 1
	if len(pts) <= markerLimit {
		from = 0
	}
	out := make([]Dot, 0, len(pts)-from)
	for i := from; i < len(pts); i++ {
		out = append(out, Dot{
			X: fmt.Sprintf("%.1f", lineX(w, i, pts[i].day)),
			Y: fmt.Sprintf("%.1f", yFor(pts[i].value, max)),
		})
	}
	return out
}

func barRects(pts []point, w window) []Rect {
	if len(pts) == 0 {
		return nil
	}
	max := scaleMax(pts)
	var out []Rect
	for i, p := range pts {
		if p.value <= 0 {
			// Zero days stay empty; the baseline shows they are zero.
			continue
		}
		s, n := w.slot(i, p.day)
		slot := (plotRight - plotLeft) / float64(n)
		bw := slot * 0.7
		if bw < 2.5 {
			bw = 2.5
		}
		if bw > slot && slot >= 1 {
			bw = slot
		}
		x := plotLeft + (float64(s)+0.5)*slot - bw/2
		y := yFor(p.value, max)
		h := plotBottom - y
		if h < 2 {
			h = 2
			y = plotBottom - h
		}
		out = append(out, Rect{
			X: fmt.Sprintf("%.1f", x),
			Y: fmt.Sprintf("%.1f", y),
			W: fmt.Sprintf("%.1f", bw),
			H: fmt.Sprintf("%.1f", h),
		})
	}
	return out
}

// weeklyTable joins the per-chart weekly rows into one table.
func weeklyTable(charts []Chart) TrendTable {
	var t TrendTable
	index := map[string]int{}
	for _, c := range charts {
		t.Columns = append(t.Columns, c.Title)
		for _, wk := range c.Weeks {
			if _, ok := index[wk.Label]; !ok {
				index[wk.Label] = len(t.Rows)
				t.Rows = append(t.Rows, TrendTableRow{Label: wk.Label})
			}
		}
	}
	for i := range t.Rows {
		t.Rows[i].Values = make([]string, len(charts))
	}
	for j, c := range charts {
		for _, wk := range c.Weeks {
			t.Rows[index[wk.Label]].Values[j] = wk.Value
		}
	}
	return t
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
