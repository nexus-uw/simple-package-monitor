package push

import (
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/semver"
)

// ParseUserAgent reads the agent header produced by UserAgent.
// The accepted forms are:
//
//	spm-agent/<semver> (<os id> <version id>; <arch>)
//	spm-agent/<semver> (<os id>; <arch>)
//
// ok is false when the header is missing, has a different product, or the
// version is not semver. Callers then fall back to the report's agent_version.
func ParseUserAgent(s string) (version, osID, versionID, arch string, ok bool) {
	s = strings.TrimSpace(s)
	const prefix = "spm-agent/"
	if !strings.HasPrefix(s, prefix) {
		return "", "", "", "", false
	}
	rest := s[len(prefix):]
	version, rest, found := strings.Cut(rest, " ")
	if !found || !semver.Valid(version) {
		return "", "", "", "", false
	}
	if len(rest) < 3 || rest[0] != '(' || rest[len(rest)-1] != ')' {
		return "", "", "", "", false
	}
	inner := rest[1 : len(rest)-1]
	osPart, arch, found := strings.Cut(inner, ";")
	if !found {
		return "", "", "", "", false
	}
	osPart = strings.TrimSpace(osPart)
	arch = strings.TrimSpace(arch)
	if osPart == "" || arch == "" || strings.ContainsAny(arch, " \t") {
		return "", "", "", "", false
	}
	osID, versionID, _ = strings.Cut(osPart, " ")
	osID = strings.TrimSpace(osID)
	versionID = strings.TrimSpace(versionID)
	if osID == "" || strings.ContainsAny(osID, " \t") {
		return "", "", "", "", false
	}
	return version, osID, versionID, arch, true
}
