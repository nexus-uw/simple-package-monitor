package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/aptparse"
)

// aptGetArgs is the only apt invocation the agent performs.
// -s simulates; it does not unpack, configure, or remove packages.
// Debug::NoLocking lets an unprivileged user run the simulation.
// subcommand is only "upgrade" or "dist-upgrade", chosen by the caller
// in this package, never from configuration or the network.
// The agent never runs apt-get update. apt-daily.timer refreshes the lists,
// and the report carries their mtime so the dashboard can flag stale data.
func aptGetArgs(subcommand string) []string {
	return []string{
		"-s",
		"-o", "Debug::NoLocking=true",
		"-o", "APT::Get::Show-User-Simulation-Note=false",
		subcommand,
	}
}

const aptGetTimeout = 2 * time.Minute

func aptEnv() []string {
	return []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"LANG=C",
		"DEBIAN_FRONTEND=noninteractive",
	}
}

// runAptGet executes the fixed simulation with a minimal environment.
// The binary is resolved from PATH, then executed by absolute path so the
// child does not inherit APT_CONFIG, proxies, or any other caller state.
func runAptSim(ctx context.Context, subcommand string) (string, error) {
	switch subcommand {
	case "upgrade", "dist-upgrade":
	default:
		return "", fmt.Errorf("refusing apt-get %s", subcommand)
	}
	return runCmd(ctx, "apt-get", aptGetArgs(subcommand)...)
}

// runAptHold lists manually held packages using apt-mark showhold, falling
// back to dpkg --get-selections if apt-mark is not installed.
func runAptHold(ctx context.Context) ([]string, error) {
	out, err := runCmd(ctx, "apt-mark", "showhold")
	if err == nil {
		return aptparse.ParseHeldList(out), nil
	}
	if !errors.Is(err, exec.ErrNotFound) {
		return nil, err
	}
	out, err = runCmd(ctx, "dpkg", "--get-selections")
	if err != nil {
		return nil, err
	}
	return aptparse.ParseDpkgSelectionsHeld(out), nil
}

// runAptPolicy queries installed and candidate versions for all names in a
// single read-only apt-cache policy invocation.
func runAptPolicy(ctx context.Context, names []string) (string, error) {
	if len(names) == 0 {
		return "", nil
	}
	args := make([]string, 0, len(names)+1)
	args = append(args, "policy")
	for _, n := range names {
		if !validPkgToken(n) {
			return "", fmt.Errorf("refusing invalid package name %q", n)
		}
		args = append(args, n)
	}
	return runCmd(ctx, "apt-cache", args...)
}

func validPkgToken(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '+', c == '-', c == ':':
		default:
			return false
		}
	}
	return true
}

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	bin, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%s not found: %w", name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, aptGetTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = "/"
	cmd.Env = aptEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := oneLine(stderr.String(), 300)
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("%s", msg)
	}
	return stdout.String(), nil
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
