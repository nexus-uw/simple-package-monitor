// Package semver checks version strings against the SemVer 2.0.0 grammar.
// It does not compare versions.
package semver

import "strings"

// Valid reports whether s is a SemVer 2.0.0 version: MAJOR.MINOR.PATCH,
// an optional pre-release, and an optional build.
// Numeric identifiers must not have leading zeros. The leading "v" is rejected.
func Valid(s string) bool {
	if s == "" || strings.Contains(s, " ") {
		return false
	}
	core := s
	build := ""
	if i := strings.IndexByte(s, '+'); i >= 0 {
		build = s[i+1:]
		core = s[:i]
		if build == "" {
			return false
		}
	}
	pre := ""
	if i := strings.IndexByte(core, '-'); i >= 0 {
		pre = core[i+1:]
		core = core[:i]
		if pre == "" {
			return false
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if !numericID(p) {
			return false
		}
	}
	if pre != "" {
		for _, id := range strings.Split(pre, ".") {
			if !numericID(id) && !alnumID(id) {
				return false
			}
		}
	}
	if build != "" {
		for _, id := range strings.Split(build, ".") {
			if !buildID(id) {
				return false
			}
		}
	}
	return true
}

func numericID(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '0' {
		return s == "0"
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func alnumID(s string) bool {
	if s == "" {
		return false
	}
	nonDigit := false
	for i := 0; i < len(s); i++ {
		if !identChar(s[i]) {
			return false
		}
		if s[i] < '0' || s[i] > '9' {
			nonDigit = true
		}
	}
	return nonDigit
}

func buildID(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !identChar(s[i]) {
			return false
		}
	}
	return true
}

func identChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-'
}
