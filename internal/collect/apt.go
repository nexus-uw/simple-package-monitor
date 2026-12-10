package collect

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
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

// runAptGet executes the fixed simulation with a minimal environment.
// The binary is resolved from PATH, then executed by absolute path so the
// child does not inherit APT_CONFIG, proxies, or any other caller state.
func runAptSim(ctx context.Context, subcommand string) (string, error) {
	switch subcommand {
	case "upgrade", "dist-upgrade":
	default:
		return "", fmt.Errorf("refusing apt-get %s", subcommand)
	}
	bin, err := exec.LookPath("apt-get")
	if err != nil {
		return "", fmt.Errorf("apt-get not found")
	}
	ctx, cancel := context.WithTimeout(ctx, aptGetTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, aptGetArgs(subcommand)...)
	cmd.Dir = "/"
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"LANG=C",
		"DEBIAN_FRONTEND=noninteractive",
	}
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
