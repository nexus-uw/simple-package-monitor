package collect

import (
	"bufio"
	"io"
	"regexp"
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/debver"
)

// kernelPkg is an installed linux-image package.
// Release is the uname -r string taken from the package name.
// Version is the Debian package version, used only to order them.
type kernelPkg struct {
	Release string
	Version string
}

// linux-image-6.8.0-51-generic and linux-image-unsigned-6.8.0-51-generic.
// Metapackages (linux-image-amd64, linux-image-generic) do not match because
// the next character is not a digit. Debug symbols are filtered separately.
var kernelImage = regexp.MustCompile(`^linux-image-(?:unsigned-)?([0-9]\S+)$`)

// installedKernels reads /var/lib/dpkg/status and returns kernel image
// packages whose status is "install ok installed".
func installedKernels(r io.Reader) []kernelPkg {
	var out []kernelPkg
	sc := bufio.NewScanner(r)
	// Package descriptions can be long, but the fields we need are short.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	fields := map[string]string{}
	flush := func() {
		if fields["Status"] == "install ok installed" {
			if rel, ok := kernelRelease(fields["Package"]); ok {
				out = append(out, kernelPkg{Release: rel, Version: fields["Version"]})
			}
		}
		fields = map[string]string{}
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields[key] = strings.TrimSpace(val)
	}
	if len(fields) > 0 {
		flush()
	}
	return out
}

func kernelRelease(name string) (string, bool) {
	if name == "" || strings.HasSuffix(name, "-dbg") || strings.HasSuffix(name, "-dbgsym") {
		return "", false
	}
	m := kernelImage.FindStringSubmatch(name)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// newestKernel returns the uname -r of the highest Debian package version.
func newestKernel(pkgs []kernelPkg) string {
	if len(pkgs) == 0 {
		return ""
	}
	best := pkgs[0]
	for _, p := range pkgs[1:] {
		switch c := debver.Compare(p.Version, best.Version); {
		case c > 0:
			best = p
		case c == 0 && debver.Compare(p.Release, best.Release) > 0:
			best = p
		}
	}
	return best.Release
}
