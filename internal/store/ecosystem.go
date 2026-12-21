package store

import (
	"strconv"
	"strings"
)

// ubuntuLTS reports whether an Ubuntu version is an LTS release: April
// (.04) of an even year, such as 22.04, 24.04, or 26.04.
func ubuntuLTS(major, minor string) bool {
	y, err1 := strconv.Atoi(major)
	m, err2 := strconv.Atoi(minor)
	return err1 == nil && err2 == nil && m == 4 && y%2 == 0
}

// Ecosystem maps a host OS to the OSV.dev ecosystem that tracks its
// distribution security fixes. It returns "" for unsupported systems.
//
// Ubuntu LTS releases use "Ubuntu:<version>:LTS"; interim releases use
// "Ubuntu:<version>". Debian uses "Debian:<major>".
func Ecosystem(osID, versionID string) string {
	id := strings.ToLower(strings.TrimSpace(osID))
	ver := strings.TrimSpace(versionID)
	switch id {
	case "debian":
		major, _, _ := strings.Cut(ver, ".")
		if major == "" || !digits(major) {
			return ""
		}
		return "Debian:" + major
	case "ubuntu":
		major, minor, ok := strings.Cut(ver, ".")
		if !ok || !digits(major) || !digits(minor) {
			return ""
		}
		eco := "Ubuntu:" + major + "." + minor
		if ubuntuLTS(major, minor) {
			eco += ":LTS"
		}
		return eco
	}
	return ""
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// SeverityRank orders normalized severities: critical 4, high 3, medium 2,
// low 1, anything else 0.
func SeverityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}
