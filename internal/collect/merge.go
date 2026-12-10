package collect

import "github.com/nexus-uw/simple-package-monitor/internal/report"

// mergeSimulations combines apt-get -s upgrade with apt-get -s dist-upgrade.
// Packages upgrade would unpack are not held back. Packages that appear only
// in dist-upgrade are kept back by upgrade (new kernel images are the usual
// case) and are flagged held_back. Identity is name plus architecture: a
// package upgrade would change keeps that candidate even if dist-upgrade
// would pick a different one.
func mergeSimulations(upgrade, dist []report.Package) []report.Package {
	out := make([]report.Package, 0, len(upgrade)+len(dist))
	seen := make(map[string]struct{}, len(upgrade)+len(dist))
	for _, p := range upgrade {
		p.HeldBack = false
		seen[pkgKey(p)] = struct{}{}
		out = append(out, p)
	}
	for _, p := range dist {
		if _, ok := seen[pkgKey(p)]; ok {
			continue
		}
		p.HeldBack = true
		seen[pkgKey(p)] = struct{}{}
		out = append(out, p)
	}
	return out
}

func pkgKey(p report.Package) string {
	return p.Name + "\x00" + p.Arch
}
