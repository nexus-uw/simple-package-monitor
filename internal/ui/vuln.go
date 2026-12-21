package ui

import (
	"fmt"
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

// SevBadge is a severity or KEV label. Class is a CSS class: critical,
// high, medium, low, unknown, or kev.
type SevBadge struct {
	Label string
	Class string
	Title string
}

// CVELink is one vulnerability link on the host page.
type CVELink struct {
	Label string
	URL   string
	KEV   bool
}

// CVEList is the CVE links shown for one package, capped at MaxCVELinks.
type CVEList struct {
	Links []CVELink
	More  int
}

// MaxCVELinks is how many CVE links the host page shows per package.
// Kernel updates can fix thousands of CVEs.
const MaxCVELinks = 12

// MoreText describes the hidden links.
func (l CVEList) MoreText() string {
	if l.More == 1 {
		return "+1 more"
	}
	return fmt.Sprintf("+%d more", l.More)
}

// SeverityBadge returns the badge for a normalized severity. Empty and
// unknown severities return no badge unless unknown is shown by the caller.
func SeverityBadge(sev string) SevBadge {
	switch sev {
	case "critical", "high", "medium", "low":
		return SevBadge{Label: strings.ToUpper(sev[:1]) + sev[1:], Class: sev, Title: "Highest severity among CVEs fixed by this update (OSV.dev)"}
	case "unknown":
		return SevBadge{Label: "Unknown", Class: "unknown", Title: "CVEs found, but no severity rating"}
	}
	return SevBadge{}
}

func kevBadge(n int) SevBadge {
	title := "Pending security update fixes a CVE in the CISA Known Exploited Vulnerabilities catalog"
	if n > 1 {
		title = fmt.Sprintf("%d pending security updates fix CVEs in the CISA Known Exploited Vulnerabilities catalog", n)
	}
	return SevBadge{Label: "KEV", Class: "kev", Title: title}
}

// CVELinks returns links for stored CVEs, KEV first and then by severity.
// Only https URLs on osv.dev or nvd.nist.gov are kept. At most
// MaxCVELinks are returned; the rest are counted in More.
func CVELinks(cves []store.VulnCVE) CVEList {
	var out []CVELink
	for _, c := range cves {
		label := c.CVE
		if label == "" {
			label = c.ID
		}
		if label == "" {
			continue
		}
		link := CVELink{Label: label, KEV: c.KEV}
		if safeVulnURL(c.URL) {
			link.URL = c.URL
		}
		out = append(out, link)
	}
	list := CVEList{Links: out}
	if len(out) > MaxCVELinks {
		list.Links = out[:MaxCVELinks]
		list.More = len(out) - MaxCVELinks
	}
	return list
}

func safeVulnURL(u string) bool {
	return strings.HasPrefix(u, "https://nvd.nist.gov/vuln/detail/") ||
		strings.HasPrefix(u, "https://osv.dev/vulnerability/")
}

// KEVBanner describes hosts with pending known exploited vulnerabilities.
func KEVBanner(rows []Row) string {
	n := 0
	for _, r := range rows {
		if r.KEVCount > 0 {
			n++
		}
	}
	switch n {
	case 0:
		return ""
	case 1:
		return "1 host has a known exploited vulnerability (CISA KEV) with a pending security update."
	}
	return fmt.Sprintf("%d hosts have known exploited vulnerabilities (CISA KEV) with pending security updates.", n)
}
