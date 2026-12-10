package buildinfo

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/semver"
)

func TestDefaultVersionIsSemver(t *testing.T) {
	if !semver.Valid(Version) {
		t.Fatalf("default version %q is not semver", Version)
	}
}

func TestVersionScript(t *testing.T) {
	script := filepath.Join("..", "..", "scripts", "version.sh")
	out, err := exec.Command("sh", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(string(out))
	if !semver.Valid(got) {
		t.Fatalf("script printed %q", got)
	}
	if strings.HasPrefix(got, "v") {
		t.Fatalf("version must not keep the v prefix: %s", got)
	}
}
