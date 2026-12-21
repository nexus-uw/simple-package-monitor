package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version,omitempty"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package           osvPackage `json:"package"`
	EcosystemSpecific struct {
		Urgency        string `json:"urgency"`
		UbuntuPriority string `json:"ubuntu_priority"`
	} `json:"ecosystem_specific"`
}

// Record is the subset of an OSV vulnerability used for enrichment.
type Record struct {
	ID               string         `json:"id"`
	Aliases          []string       `json:"aliases"`
	Upstream         []string       `json:"upstream"`
	Withdrawn        string         `json:"withdrawn"`
	Severity         []osvSeverity  `json:"severity"`
	Affected         []osvAffected  `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

type osvResponse struct {
	Vulns         []Record `json:"vulns"`
	NextPageToken string   `json:"next_page_token"`
}

// queryOSV returns the OSV records affecting source package version in eco.
func (s *Syncer) queryOSV(ctx context.Context, eco, source, version string) ([]Record, error) {
	var all []Record
	token := ""
	for page := 0; page < 20; page++ {
		body, err := json.Marshal(osvQuery{
			Package:   osvPackage{Name: source, Ecosystem: eco},
			Version:   version,
			PageToken: token,
		})
		if err != nil {
			return nil, err
		}
		b, err := s.fetch(ctx, "POST", s.opts.OSVURL+"/v1/query", bytes.NewReader(body), maxOSVBytes)
		if err != nil {
			return nil, err
		}
		var resp osvResponse
		if err := json.Unmarshal(b, &resp); err != nil {
			return nil, fmt.Errorf("decode osv response: %w", err)
		}
		all = append(all, resp.Vulns...)
		if resp.NextPageToken == "" {
			return all, nil
		}
		token = resp.NextPageToken
	}
	return all, nil
}

var cveRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// Summary is the stored result for one pending package.
type Summary struct {
	MaxSeverity string
	KEV         bool
	CVEs        []store.VulnCVE
}

// Summarize turns OSV records for one source package into a Summary.
// Advisory records (DSA, DLA, USN) are folded into the CVEs they list when
// those CVEs are present as their own records.
func Summarize(eco string, records []Record, kev map[string]struct{}) Summary {
	type item struct {
		id       string
		cves     []string
		severity string
		advisory bool
	}
	var items []item
	covered := map[string]bool{}
	for _, r := range records {
		if r.Withdrawn != "" || r.ID == "" {
			continue
		}
		cves := recordCVEs(r)
		advisory := isAdvisory(r.ID)
		if !advisory {
			for _, c := range cves {
				covered[c] = true
			}
		}
		items = append(items, item{id: r.ID, cves: cves, severity: recordSeverity(eco, r), advisory: advisory})
	}
	byCVE := map[string]store.VulnCVE{}
	var out []store.VulnCVE
	add := func(c store.VulnCVE) {
		key := c.CVE
		if prev, ok := byCVE[key]; ok {
			if store.SeverityRank(c.Severity) > store.SeverityRank(prev.Severity) {
				prev.Severity = c.Severity
			}
			prev.KEV = prev.KEV || c.KEV
			byCVE[key] = prev
			return
		}
		byCVE[key] = c
	}
	for _, it := range items {
		if it.advisory {
			allCovered := len(it.cves) > 0
			for _, c := range it.cves {
				if !covered[c] {
					allCovered = false
				}
			}
			if allCovered {
				// Still let the advisory raise severity of covered CVEs.
				for _, c := range it.cves {
					add(makeCVE(it.id, c, it.severity, kev))
				}
				continue
			}
			if len(it.cves) == 0 {
				add(makeCVE(it.id, it.id, it.severity, kev))
				continue
			}
		}
		if len(it.cves) == 0 {
			add(makeCVE(it.id, it.id, it.severity, kev))
			continue
		}
		for _, c := range it.cves {
			add(makeCVE(it.id, c, it.severity, kev))
		}
	}
	for _, c := range byCVE {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := store.SeverityRank(out[i].Severity), store.SeverityRank(out[j].Severity)
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		if ri != rj {
			return ri > rj
		}
		return out[i].CVE < out[j].CVE
	})
	sum := Summary{CVEs: out}
	if sum.CVEs == nil {
		sum.CVEs = []store.VulnCVE{}
	}
	for _, c := range out {
		if store.SeverityRank(c.Severity) > store.SeverityRank(sum.MaxSeverity) || sum.MaxSeverity == "" {
			sum.MaxSeverity = c.Severity
		}
		if c.KEV {
			sum.KEV = true
		}
	}
	if len(out) > 0 && sum.MaxSeverity == "" {
		sum.MaxSeverity = "unknown"
	}
	return sum
}

func makeCVE(id, cve, severity string, kev map[string]struct{}) store.VulnCVE {
	if severity == "" {
		severity = "unknown"
	}
	_, hit := kev[cve]
	link := "https://osv.dev/vulnerability/" + url.PathEscape(id)
	if cveRE.MatchString(cve) {
		link = "https://nvd.nist.gov/vuln/detail/" + cve
	}
	return store.VulnCVE{ID: id, CVE: cve, Severity: severity, KEV: hit && cveRE.MatchString(cve), URL: link}
}

func isAdvisory(id string) bool {
	for _, p := range []string{"DSA-", "DLA-", "DTSA-", "USN-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

func recordCVEs(r Record) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.ToUpper(strings.TrimSpace(s))
		if cveRE.MatchString(s) && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(r.ID)
	for _, a := range r.Aliases {
		add(a)
	}
	for _, a := range r.Upstream {
		add(a)
	}
	return out
}

// recordSeverity rates one record for the queried ecosystem. The
// distribution's own rating wins when it has one: Ubuntu priority from the
// "Ubuntu" severity entry, or Debian urgency. CVSS is used only when the
// distribution has not rated the issue.
func recordSeverity(eco string, r Record) string {
	best := ""
	consider := func(s string) {
		if s == "" {
			return
		}
		if best == "" || store.SeverityRank(s) > store.SeverityRank(best) {
			best = s
		}
	}
	for _, a := range r.Affected {
		if a.Package.Ecosystem != eco {
			continue
		}
		consider(normalizeDistro(a.EcosystemSpecific.UbuntuPriority))
		consider(normalizeDistro(a.EcosystemSpecific.Urgency))
	}
	for _, sv := range r.Severity {
		if !strings.HasPrefix(sv.Type, "CVSS") {
			consider(normalizeDistro(sv.Score))
		}
	}
	if ds := r.DatabaseSpecific; ds != nil {
		if v, ok := ds["severity"].(string); ok {
			consider(normalizeDistro(v))
		}
	}
	if best != "" {
		return best
	}
	for _, sv := range r.Severity {
		if strings.HasPrefix(sv.Type, "CVSS_V3") {
			consider(cvssSeverity(sv.Score))
		}
	}
	if best == "" {
		for _, sv := range r.Severity {
			if strings.HasPrefix(sv.Type, "CVSS") {
				consider(cvssSeverity(sv.Score))
			}
		}
	}
	if best == "" {
		return "unknown"
	}
	return best
}

func normalizeDistro(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low", "negligible", "unimportant":
		return "low"
	}
	return ""
}

// cvssSeverity maps a CVSS vector or numeric score to a severity.
func cvssSeverity(score string) string {
	score = strings.TrimSpace(score)
	if score == "" {
		return ""
	}
	var v float64
	if strings.HasPrefix(score, "CVSS:3") {
		v = cvss3Base(score)
	} else if n, err := parseFloat(score); err == nil {
		v = n
	} else {
		return ""
	}
	if v < 0 {
		return ""
	}
	switch {
	case v >= 9.0:
		return "critical"
	case v >= 7.0:
		return "high"
	case v >= 4.0:
		return "medium"
	case v > 0:
		return "low"
	}
	return ""
}

func parseFloat(s string) (float64, error) {
	var f float64
	_, err := fmt.Sscanf(s, "%g", &f)
	return f, err
}

// cvss3Base computes the CVSS v3.0/v3.1 base score from a vector string.
// It returns -1 when the vector is incomplete.
func cvss3Base(vector string) float64 {
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		k, v, ok := strings.Cut(part, ":")
		if ok {
			m[k] = v
		}
	}
	scopeChanged := m["S"] == "C"
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scopeChanged {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, okPR := prTable[m["PR"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	imp := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, okC := imp[m["C"]]
	i, okI := imp[m["I"]]
	a, okA := imp[m["A"]]
	if av == 0 || ac == 0 || !okPR || ui == 0 || !okC || !okI || !okA {
		return -1
	}
	isc := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(isc-0.029) - 3.25*math.Pow(isc-0.02, 15)
	} else {
		impact = 6.42 * isc
	}
	if impact <= 0 {
		return 0
	}
	expl := 8.22 * av * ac * pr * ui
	var score float64
	if scopeChanged {
		score = math.Min(1.08*(impact+expl), 10)
	} else {
		score = math.Min(impact+expl, 10)
	}
	return roundUp1(score)
}

func roundUp1(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64(i/10000+1) / 10
}
