package collect

import (
	"strconv"
	"strings"
)

// parseOSRelease reads ID, VERSION_ID, PRETTY_NAME, and VERSION_CODENAME
// from /etc/os-release.
func parseOSRelease(data string) (id, versionID, pretty, codename string) {
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = unquoteOS(val)
		switch key {
		case "ID":
			id = val
		case "VERSION_ID":
			versionID = val
		case "PRETTY_NAME":
			pretty = val
		case "VERSION_CODENAME":
			codename = val
		}
	}
	return id, versionID, pretty, codename
}

func unquoteOS(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		if s, err := strconv.Unquote(v); err == nil {
			return s
		}
		return v[1 : len(v)-1]
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1]
	}
	return v
}

// parseUptime converts the first field of /proc/uptime to whole seconds.
func parseUptime(data string) (int64, error) {
	fields := strings.Fields(data)
	if len(fields) == 0 {
		return 0, errf("empty")
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || f < 0 {
		return 0, errf("not a number")
	}
	return int64(f), nil
}

type errf string

func (e errf) Error() string { return string(e) }
