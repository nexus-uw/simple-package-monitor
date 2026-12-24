package collect

import (
	"sort"

	"github.com/nexus-uw/simple-package-monitor/internal/aptparse"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

// mergeSimulations combines apt-get -s upgrade with apt-get -s dist-upgrade.
// Packages upgrade would unpack are not held back. Packages that appear only
// in dist-upgrade are kept back by upgrade (new kernel images are the usual
// case) and are flagged held_back. Uninstalled new dependencies never carry
// security=true and are marked hold_reason="new_dep". Identity is name plus
// architecture: a package upgrade would change keeps that candidate even if
// dist-upgrade would pick a different one.
func mergeSimulations(upgrade, dist []report.Package) []report.Package {
	out := make([]report.Package, 0, len(upgrade)+len(dist))
	seen := make(map[string]struct{}, len(upgrade)+len(dist))
	for _, p := range upgrade {
		p.HeldBack = false
		if p.Installed == "" {
			p.Security = false
			p.HoldReason = report.HoldNewDep
		} else {
			p.HoldReason = report.HoldNone
		}
		seen[pkgKey(p)] = struct{}{}
		out = append(out, p)
	}
	for _, p := range dist {
		if _, ok := seen[pkgKey(p)]; ok {
			continue
		}
		p.HeldBack = true
		if p.Installed == "" {
			p.Security = false
			p.HoldReason = report.HoldNewDep
		} else {
			p.HoldReason = report.HoldKeptBack
		}
		seen[pkgKey(p)] = struct{}{}
		out = append(out, p)
	}
	return out
}

func pkgKey(p report.Package) string {
	return p.Name + "\x00" + p.Arch
}

type pkgSet struct {
	exact map[string]bool
	bare  map[string]bool
}

func newPkgSet(tokens []string) pkgSet {
	s := pkgSet{
		exact: map[string]bool{},
		bare:  map[string]bool{},
	}
	for _, tok := range tokens {
		name, arch := aptparse.SplitNameArch(tok)
		if name == "" {
			continue
		}
		if arch != "" {
			s.exact[name+"\x00"+arch] = true
		} else {
			s.bare[name] = true
		}
	}
	return s
}

func (s pkgSet) has(name, arch string) bool {
	if s.bare[name] {
		return true
	}
	if arch != "" {
		return s.exact[name+"\x00"+arch]
	}
	// If policy output omitted arch, check whether any exact entry matched name.
	for k := range s.exact {
		if len(k) > len(name) && k[:len(name)] == name && k[len(name)] == '\x00' {
			return true
		}
	}
	return false
}

// annotateHeld classifies merged packages with hold_reason and returns sorted,
// deduplicated tokens for kept-back, phased, or manually held packages absent
// from merged so the collector can query apt-cache policy for them.
func annotateHeld(merged []report.Package, held, phased, keptBack []string, upFailed bool) []string {
	heldSet := newPkgSet(held)
	phasedSet := newPkgSet(phased)
	keptSet := newPkgSet(keptBack)

	presentExact := make(map[string]bool, len(merged))
	presentBare := make(map[string]bool, len(merged))
	for i := range merged {
		p := &merged[i]
		presentExact[pkgKey(*p)] = true
		presentBare[p.Name] = true
		if p.Installed == "" {
			p.Security = false
			p.HoldReason = report.HoldNewDep
			continue
		}
		switch {
		case heldSet.has(p.Name, p.Arch):
			p.HeldBack = true
			p.HoldReason = report.HoldManual
		case phasedSet.has(p.Name, p.Arch):
			p.HeldBack = true
			p.HoldReason = report.HoldPhased
		case keptSet.has(p.Name, p.Arch) || (!upFailed && p.HeldBack):
			p.HeldBack = true
			p.HoldReason = report.HoldKeptBack
		default:
			p.HoldReason = report.HoldNone
		}
	}

	missingSet := map[string]struct{}{}
	addMissing := func(tokens []string) {
		for _, tok := range tokens {
			name, arch := aptparse.SplitNameArch(tok)
			if name == "" {
				continue
			}
			if arch != "" {
				if presentExact[name+"\x00"+arch] {
					continue
				}
				missingSet[name+":"+arch] = struct{}{}
			} else {
				if presentBare[name] {
					continue
				}
				missingSet[name] = struct{}{}
			}
		}
	}
	addMissing(held)
	addMissing(phased)
	addMissing(keptBack)

	if len(missingSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(missingSet))
	for tok := range missingSet {
		out = append(out, tok)
	}
	sort.Strings(out)
	return out
}

func appendPolicyPackages(merged []report.Package, entries []aptparse.PolicyEntry, held, phased, keptBack []string) []report.Package {
	heldSet := newPkgSet(held)
	phasedSet := newPkgSet(phased)
	keptSet := newPkgSet(keptBack)

	presentExact := make(map[string]bool, len(merged))
	presentBare := make(map[string]bool, len(merged))
	for _, p := range merged {
		presentExact[pkgKey(p)] = true
		presentBare[p.Name] = true
	}

	for _, e := range entries {
		if e.Name == "" || e.Installed == "" || e.Candidate == "" || e.Installed == e.Candidate {
			continue
		}
		if e.Arch != "" && presentExact[e.Name+"\x00"+e.Arch] {
			continue
		}
		if e.Arch == "" && presentBare[e.Name] {
			continue
		}
		var reason string
		switch {
		case heldSet.has(e.Name, e.Arch):
			reason = report.HoldManual
		case phasedSet.has(e.Name, e.Arch):
			reason = report.HoldPhased
		case keptSet.has(e.Name, e.Arch):
			reason = report.HoldKeptBack
		default:
			continue
		}
		merged = append(merged, report.Package{
			Name:       e.Name,
			Arch:       e.Arch,
			Installed:  e.Installed,
			Candidate:  e.Candidate,
			Security:   false,
			HeldBack:   true,
			HoldReason: reason,
			Origin:     "",
		})
		presentExact[e.Name+"\x00"+e.Arch] = true
		presentBare[e.Name] = true
	}
	return merged
}
