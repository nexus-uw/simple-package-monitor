// Package semver checks version strings against the SemVer 2.0.0 grammar
// and compares them with Compare. Build metadata does not affect precedence.
package semver

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Valid reports whether s is a SemVer 2.0.0 version: MAJOR.MINOR.PATCH,
// an optional pre-release, and an optional build.
// Numeric identifiers must not have leading zeros. The leading "v" is rejected.
func Valid(s string) bool {
	_, err := parse(s)
	return err == nil
}

// Compare returns -1, 0, or 1 when a is less than, equal to, or greater than b
// under SemVer 2.0.0 precedence. Build metadata is ignored. Both strings must
// be valid semver.
//
// A rolling Debian version X.Y.Z~gitN.<sha> is accepted too. It is older than
// X.Y.Z, and a larger commit count N is newer. The short sha is ignored.
func Compare(a, b string) (int, error) {
	pa, err := parse(a)
	if err != nil {
		return 0, fmt.Errorf("version %q: %w", a, err)
	}
	pb, err := parse(b)
	if err != nil {
		return 0, fmt.Errorf("version %q: %w", b, err)
	}
	if c := cmpInt(pa.major, pb.major); c != 0 {
		return c, nil
	}
	if c := cmpInt(pa.minor, pb.minor); c != 0 {
		return c, nil
	}
	if c := cmpInt(pa.patch, pb.patch); c != 0 {
		return c, nil
	}
	return cmpPre(pa.pre, pb.pre), nil
}

type version struct {
	major, minor, patch int
	pre                 []string
}

// parseDebianGit accepts 0.1.0~git12.abcdef, the version stamped into master builds.
func parseDebianGit(s string) (version, bool) {
	core, rest, ok := strings.Cut(s, "~git")
	if !ok {
		return version{}, false
	}
	count, sha, ok := strings.Cut(rest, ".")
	if !ok || !numericID(count) || !hexID(sha) {
		return version{}, false
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return version{}, false
	}
	nums := [3]int{}
	for i, p := range parts {
		if !numericID(p) {
			return version{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return version{}, false
		}
		nums[i] = n
	}
	// 0.git.N is a pre-release of the upstream version, so it sorts before X.Y.Z.
	return version{major: nums[0], minor: nums[1], patch: nums[2], pre: []string{"0", "git", count}}, true
}

func hexID(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func parse(s string) (version, error) {
	var zero version
	if v, ok := parseDebianGit(s); ok {
		return v, nil
	}
	if s == "" || strings.Contains(s, " ") {
		return zero, errors.New("not semver")
	}
	core := s
	build := ""
	if i := strings.IndexByte(s, '+'); i >= 0 {
		build = s[i+1:]
		core = s[:i]
		if build == "" {
			return zero, errors.New("not semver")
		}
	}
	pre := ""
	if i := strings.IndexByte(core, '-'); i >= 0 {
		pre = core[i+1:]
		core = core[:i]
		if pre == "" {
			return zero, errors.New("not semver")
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return zero, errors.New("not semver")
	}
	nums := [3]int{}
	for i, p := range parts {
		if !numericID(p) {
			return zero, errors.New("not semver")
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return zero, errors.New("not semver")
		}
		nums[i] = n
	}
	var preIDs []string
	if pre != "" {
		preIDs = strings.Split(pre, ".")
		for _, id := range preIDs {
			if !numericID(id) && !alnumID(id) {
				return zero, errors.New("not semver")
			}
		}
	}
	if build != "" {
		for _, id := range strings.Split(build, ".") {
			if !buildID(id) {
				return zero, errors.New("not semver")
			}
		}
	}
	return version{major: nums[0], minor: nums[1], patch: nums[2], pre: preIDs}, nil
}

func cmpPre(a, b []string) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	// A release version has higher precedence than a pre-release of the same core.
	if len(a) == 0 {
		return 1
	}
	if len(b) == 0 {
		return -1
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if c := cmpIdent(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmpInt(len(a), len(b))
}

func cmpIdent(a, b string) int {
	aNum := numericID(a)
	bNum := numericID(b)
	switch {
	case aNum && bNum:
		// numericID rejects leading zeros, so the longer digit string is larger.
		if c := cmpInt(len(a), len(b)); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	case aNum:
		return -1
	case bNum:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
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
