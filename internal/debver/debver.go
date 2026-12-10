// Package debver compares Debian package version strings.
//
// The ordering follows the Debian Policy Manual and dpkg's verrevcmp:
// epoch numerically, then upstream, then revision. A missing revision
// compares as an empty revision.
package debver

import "strings"

// Compare returns -1 if a < b, 0 if a == b, and 1 if a > b.
func Compare(a, b string) int {
	ae, au, ar := split(a)
	be, bu, br := split(b)
	if ae != be {
		if ae < be {
			return -1
		}
		return 1
	}
	if c := verrevcmp(au, bu); c != 0 {
		return sign(c)
	}
	return sign(verrevcmp(ar, br))
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	default:
		return 0
	}
}

// split separates [epoch:]upstream[-revision]. The epoch is the numeric
// prefix before the first colon. The revision is the part after the last
// hyphen. Versions with no hyphen have an empty revision.
func split(v string) (epoch int, upstream, revision string) {
	if i := strings.IndexByte(v, ':'); i > 0 && digitsOnly(v[:i]) {
		for _, c := range v[:i] {
			epoch = epoch*10 + int(c-'0')
		}
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func digitsOnly(s string) bool {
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

// verrevcmp is dpkg's revision comparison. Non-digit runs compare with
// tilde before end-of-string before letters before other characters.
// Digit runs compare as integers, and a longer integer wins.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac := order(at(a, i))
			bc := order(at(b, j))
			if ac != bc {
				return ac - bc
			}
			if i < len(a) {
				i++
			}
			if j < len(b) {
				j++
			}
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		firstDiff := 0
		for i < len(a) && j < len(b) && isDigit(a[i]) && isDigit(b[j]) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

func at(s string, i int) byte {
	if i >= len(s) {
		return 0
	}
	return s[i]
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func order(c byte) int {
	switch {
	case isDigit(c):
		return 0
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	case c == '~':
		return -1
	case c != 0:
		return int(c) + 256
	default:
		return 0
	}
}
