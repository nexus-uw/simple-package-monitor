package collect

import (
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestMergeSimulationsMarksKeptBackKernels(t *testing.T) {
	upgrade := []report.Package{{
		Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2",
		Security: true, Origin: "Debian-Security:13/stable-security",
	}}
	dist := []report.Package{
		{Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "Debian-Security:13/stable-security"},
		{Name: "linux-image-6.12.63+deb13-amd64", Arch: "amd64", Candidate: "6.12.63-1", Origin: "Debian:13/stable"},
		{Name: "linux-image-amd64", Arch: "amd64", Installed: "6.12.57-1", Candidate: "6.12.63-1", Security: true, Origin: "Debian-Security:13/stable-security"},
	}
	got := mergeSimulations(upgrade, dist)
	if len(got) != 3 {
		t.Fatalf("%#v", got)
	}
	if got[0].Name != "openssl" || got[0].HeldBack {
		t.Fatalf("openssl %+v", got[0])
	}
	if got[1].Name != "linux-image-6.12.63+deb13-amd64" || !got[1].HeldBack {
		t.Fatalf("new image %+v", got[1])
	}
	if got[2].Name != "linux-image-amd64" || !got[2].HeldBack || !got[2].Security {
		t.Fatalf("metapackage %+v", got[2])
	}
}
