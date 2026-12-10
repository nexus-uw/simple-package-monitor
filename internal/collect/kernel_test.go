package collect

import (
	"strings"
	"testing"
)

func TestInstalledKernelsIgnoresMetaAndDebug(t *testing.T) {
	status := `
Package: linux-image-generic
Status: install ok installed
Version: 6.8.0-51.52

Package: linux-image-6.8.0-45-generic
Status: install ok installed
Version: 6.8.0-45.45

Package: linux-image-6.8.0-51-generic
Status: install ok installed
Version: 6.8.0-51.52

Package: linux-image-6.8.0-51-generic-dbgsym
Status: install ok installed
Version: 6.8.0-51.52

Package: linux-image-unsigned-6.8.0-40-generic
Status: install ok installed
Version: 6.8.0-40.40

Package: linux-image-6.8.0-31-generic
Status: deinstall ok config-files
Version: 6.8.0-31.31
`
	got := installedKernels(strings.NewReader(status))
	if len(got) != 3 {
		t.Fatalf("got %#v", got)
	}
	if newestKernel(got) != "6.8.0-51-generic" {
		t.Fatalf("newest = %q from %#v", newestKernel(got), got)
	}
}

func TestNewestKernelDebianABI(t *testing.T) {
	got := newestKernel([]kernelPkg{
		{Release: "6.12.48+deb13-amd64", Version: "6.12.48-1"},
		{Release: "6.12.57+deb13-amd64", Version: "6.12.57-1"},
	})
	if got != "6.12.57+deb13-amd64" {
		t.Fatalf("newest = %s", got)
	}
}
