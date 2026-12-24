// Package aptparse reads the simulation lines printed by apt-get -s upgrade.
//
// apt writes one line per dpkg action (see pkgSimulate in apt-pkg/algorithms.cc):
//
//	Inst name[:arch] [installed] (candidate Label:Version/Suite [arch])
//	Conf name (candidate Label:Version/Suite [arch])
//	Remv name [installed]
//	Purg name [installed]
//
// Only Inst lines are pending upgrades. Conf repeats Inst, and Remv/Purg are
// removals, which `apt-get upgrade` does not perform. A trailing " [breaks]"
// annotation is ignored.
//
// Security follows the design doc: a candidate is a security update when any
// of its origin suites ends in "-security" (Debian stable-security, Ubuntu
// jammy-security, ESM pockets, and the doc's short Debian:13-security form).
// Uninstalled new dependencies (no [installed] bracket) are not marked
// security updates and carry hold_reason "new_dep".
// The stored origin is apt's release string with the architecture bracket
// removed, because arch has its own field. apt's real string looks like
// "Debian-Security:12/stable-security", not the shortened example in the doc.
package aptparse

import (
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

// Parse returns the packages an upgrade simulation would unpack, in the
// order apt printed them. Unparsed Inst lines are returned separately so the
// collector can record them without dropping the lines it understood.
func Parse(output string) (packages []report.Package, unparsed []string) {
	packages = []report.Package{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, ""))
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		pkg, err := parseInst(line)
		if err != nil {
			unparsed = append(unparsed, line)
			continue
		}
		packages = append(packages, pkg)
	}
	return packages, unparsed
}

func parseInst(line string) (report.Package, error) {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "Inst"))
	name, rest, ok := strings.Cut(rest, " ")
	if !ok || name == "" {
		return report.Package{}, errBad(line)
	}
	rest = strings.TrimSpace(rest)

	installed := ""
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return report.Package{}, errBad(line)
		}
		installed = rest[1:end]
		rest = strings.TrimSpace(rest[end+1:])
	}

	if !strings.HasPrefix(rest, "(") {
		return report.Package{}, errBad(line)
	}
	close := strings.IndexByte(rest, ')')
	if close < 0 {
		return report.Package{}, errBad(line)
	}
	inside := rest[1:close]

	arch := ""
	if strings.HasSuffix(inside, "]") {
		if i := strings.LastIndex(inside, " ["); i >= 0 {
			arch = inside[i+2 : len(inside)-1]
			inside = strings.TrimSpace(inside[:i])
			if strings.Contains(arch, " ") || arch == "" {
				return report.Package{}, errBad(line)
			}
		}
	}

	candidate, origin, ok := strings.Cut(inside, " ")
	if !ok {
		candidate = inside
		origin = ""
	}
	if candidate == "" {
		return report.Package{}, errBad(line)
	}

	// FullName(true) appends :arch only for a foreign architecture.
	// The bracket arch is authoritative when both are present.
	if i := strings.LastIndex(name, ":"); i > 0 {
		qual := name[i+1:]
		if qual != "" && !strings.ContainsAny(qual, "/ ") {
			name = name[:i]
			if arch == "" {
				arch = qual
			}
		}
	}

	holdReason := report.HoldNone
	if installed == "" {
		holdReason = report.HoldNewDep
	}

	return report.Package{
		Name:       name,
		Arch:       arch,
		Installed:  installed,
		Candidate:  candidate,
		Security:   installed != "" && IsSecurityOrigin(origin),
		HoldReason: holdReason,
		Origin:     origin,
	}, nil
}

type badLine string

func (e badLine) Error() string { return string(e) }

func errBad(line string) error { return badLine(line) }

// IsSecurityOrigin reports whether any suite in an apt release string ends
// in "-security". Components are separated by ", " the way apt joins them.
func IsSecurityOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	for _, part := range strings.Split(origin, ", ") {
		if strings.HasSuffix(suiteOf(part), "-security") {
			return true
		}
	}
	return false
}

// suiteOf extracts the archive suite from one "Label:Version/Suite" component.
// With no slash, the part after the label colon is the suite, which covers
// the design doc's "Debian:13-security" example. With neither, the whole
// component is returned (apt uses "localhost" for a repo without a Release).
func suiteOf(component string) string {
	component = strings.TrimSpace(component)
	if i := strings.IndexByte(component, ':'); i >= 0 {
		component = component[i+1:]
	}
	if i := strings.LastIndex(component, "/"); i >= 0 {
		component = component[i+1:]
	}
	return component
}
