package vuln

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"strings"
)

// fetchSources downloads Packages.gz indexes for the target's release and
// returns source package names for the wanted binary names. Names that no
// index lists map to themselves only if... they are left out, and the
// caller queries OSV with the binary name.
func (s *Syncer) fetchSources(ctx context.Context, t *target, arch string, want map[string]bool) (map[string]string, error) {
	found := map[string]string{}
	if t == nil {
		return found, nil
	}
	urls := indexURLs(s.opts, t, arch)
	if len(urls) == 0 {
		return found, fmt.Errorf("unknown release")
	}
	remaining := map[string]bool{}
	for n := range want {
		remaining[n] = true
	}
	var firstErr error
	ok := 0
	for _, u := range urls {
		if len(remaining) == 0 {
			break
		}
		if ctx.Err() != nil {
			return found, ctx.Err()
		}
		b, err := s.fetch(ctx, "GET", u, nil, maxIndexBytes)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		ok++
		zr, err := gzip.NewReader(strings.NewReader(string(b)))
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", redactURL(u), err)
			}
			continue
		}
		scanSources(io.LimitReader(zr, maxIndexPlain), remaining, found)
		zr.Close()
	}
	if ok == 0 && firstErr != nil {
		return found, firstErr
	}
	return found, nil
}

func indexURLs(o Options, t *target, arch string) []string {
	code := codenameFor(t)
	if code == "" || !safeToken(code) || !safeToken(arch) {
		return nil
	}
	var out []string
	add := func(base string, suites, comps []string) {
		for _, suite := range suites {
			for _, c := range comps {
				out = append(out, base+"/dists/"+suite+"/"+c+"/binary-"+arch+"/Packages.gz")
			}
		}
	}
	switch {
	case strings.HasPrefix(t.eco, "Debian:"):
		add(o.DebianURL, []string{code, code + "-updates"}, []string{"main", "contrib", "non-free", "non-free-firmware"})
	case strings.HasPrefix(t.eco, "Ubuntu:"):
		base := o.UbuntuURL
		if arch != "amd64" && arch != "i386" {
			base = o.PortsURL
		}
		add(base, []string{code + "-security", code + "-updates", code}, []string{"main", "restricted", "universe", "multiverse"})
	}
	return out
}

func safeToken(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// scanSources reads a Debian Packages index and records the source package
// of each wanted binary. Found names are removed from remaining.
func scanSources(r io.Reader, remaining map[string]bool, found map[string]string) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	pkg, src := "", ""
	flush := func() {
		if pkg != "" && remaining[pkg] {
			name := src
			if name == "" {
				name = pkg
			}
			found[pkg] = normalizeSource(name)
			delete(remaining, pkg)
		}
		pkg, src = "", ""
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if v, ok := strings.CutPrefix(line, "Package: "); ok {
			pkg = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Source: "); ok {
			name, _, _ := strings.Cut(strings.TrimSpace(v), " ")
			src = name
		}
	}
	flush()
}

// normalizeSource maps Debian signed kernel images, whose source package is
// linux-signed-<arch>, to linux, which is where OSV tracks kernel CVEs.
func normalizeSource(src string) string {
	if strings.HasPrefix(src, "linux-signed-") {
		return "linux"
	}
	return src
}
