package aptparse

import "strings"

const (
	keptBackHeader = "The following packages have been kept back:"
	phasedHeader   = "The following upgrades have been deferred due to phasing:"
)

// ParseHeldSections parses package names listed under apt-get's
// "The following packages have been kept back:" and
// "The following upgrades have been deferred due to phasing:" blocks.
func ParseHeldSections(output string) (keptBack, phased []string) {
	var target *[]string
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case keptBackHeader:
			target = &keptBack
			continue
		case phasedHeader:
			target = &phased
			continue
		}
		if target == nil {
			continue
		}
		if trimmed == "" || (line[0] != ' ' && line[0] != '\t') {
			target = nil
			continue
		}
		*target = append(*target, strings.Fields(trimmed)...)
	}
	return keptBack, phased
}

// ParseHeldList parses newline-separated package names from apt-mark showhold.
func ParseHeldList(output string) []string {
	var out []string
	for _, raw := range strings.Split(output, "\n") {
		name := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if name == "" {
			continue
		}
		out = append(out, name)
	}
	return out
}

// ParseDpkgSelectionsHeld parses package names marked "hold" in
// dpkg --get-selections output.
func ParseDpkgSelectionsHeld(output string) []string {
	var out []string
	for _, raw := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimRight(raw, "\r"))
		if len(fields) >= 2 && fields[1] == "hold" {
			out = append(out, fields[0])
		}
	}
	return out
}

// PolicyEntry is one package stanza from apt-cache policy.
type PolicyEntry struct {
	Name      string
	Arch      string
	Installed string
	Candidate string
}

// ParseAptCachePolicy reads installed and candidate versions from
// apt-cache policy output. "(none)" values become empty strings.
func ParseAptCachePolicy(output string) []PolicyEntry {
	var out []PolicyEntry
	cur := -1
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' && strings.HasSuffix(trimmed, ":") {
			token := strings.TrimSuffix(trimmed, ":")
			name, arch := SplitNameArch(token)
			if name == "" {
				cur = -1
				continue
			}
			out = append(out, PolicyEntry{Name: name, Arch: arch})
			cur = len(out) - 1
			continue
		}
		if cur < 0 {
			continue
		}
		if strings.HasPrefix(trimmed, "Installed:") {
			v := strings.TrimSpace(strings.TrimPrefix(trimmed, "Installed:"))
			if v == "(none)" {
				v = ""
			}
			out[cur].Installed = v
		} else if strings.HasPrefix(trimmed, "Candidate:") {
			v := strings.TrimSpace(strings.TrimPrefix(trimmed, "Candidate:"))
			if v == "(none)" {
				v = ""
			}
			out[cur].Candidate = v
		}
	}
	return out
}

// SplitNameArch splits an optional :arch qualifier from a Debian package token.
func SplitNameArch(token string) (name, arch string) {
	token = strings.TrimSpace(token)
	if i := strings.LastIndex(token, ":"); i > 0 {
		qual := token[i+1:]
		if qual != "" && !strings.ContainsAny(qual, "/ ") {
			return token[:i], qual
		}
	}
	return token, ""
}
