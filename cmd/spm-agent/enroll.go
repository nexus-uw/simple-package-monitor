package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/config"
	"github.com/nexus-uw/simple-package-monitor/internal/push"
)

const timerUnit = "spm-agent.timer"

// bootTimerUnit reports once shortly after each boot.
const bootTimerUnit = "spm-agent-boot.timer"

// httpClient is nil in production, which selects the system trust store.
// Tests set it so an httptest certificate can be used.
var httpClient func() *http.Client

// enableTimer runs systemctl. Tests replace it.
var enableTimer = func(ctx context.Context) error {
	if err := systemctl(ctx, "enable", "--now", timerUnit); err != nil {
		return err
	}
	// Enable without --now: OnBootSec= has usually passed already, and
	// starting the boot timer now could fire it right away. It starts on
	// the next boot through timers.target.
	return systemctl(ctx, "enable", bootTimerUnit)
}

func systemctl(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	cmd.Stdout = io.Discard
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		what := strings.Join(args, " ")
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			return fmt.Errorf("systemctl %s: %w", what, err)
		}
		return fmt.Errorf("systemctl %s: %s", what, msg)
	}
	return nil
}

// hostName is the name sent to POST /api/v1/enroll. Tests replace it.
var hostName = os.Hostname

func runEnroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("spm-agent enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverURL := fs.String("server", "", "https origin of the spm server")
	code := fs.String("code", "", "one-time enroll code from spm-server enroll-code")
	configPath := fs.String("config", config.DefaultPath, "path to agent.conf")
	noSystemd := fs.Bool("no-systemd", false, "do not enable spm-agent.timer")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: spm-agent enroll --server https://host --code CODE [--config %s] [--no-systemd]\n\n", config.DefaultPath)
		fmt.Fprintf(stderr, "Exchange a one-time code for a host token, write agent.conf, and enable the timer.\n")
		fmt.Fprintf(stderr, "Run this once as root on the agent host. The token is not printed.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*serverURL) == "" || strings.TrimSpace(*code) == "" {
		fs.Usage()
		return 2
	}
	name, err := hostName()
	if err != nil || !validHostName(name) {
		fmt.Fprintf(stderr, "spm-agent: hostname %q cannot be used as the host name\n", name)
		return 1
	}
	if _, err := config.SPMGroup(); err != nil {
		fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var client *http.Client
	if httpClient != nil {
		client = httpClient()
	}
	token, err := push.Enroll(ctx, client, *serverURL, name, *code)
	if err != nil {
		fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
		return 1
	}
	if err := config.Save(*configPath, config.File{ServerURL: strings.TrimSpace(*serverURL), Token: token}); err != nil {
		fmt.Fprintf(stderr, "spm-agent: writing config: %s\n", err.Error())
		return 1
	}
	if !*noSystemd {
		if err := enableTimer(ctx); err != nil {
			fmt.Fprintf(stderr, "spm-agent: config written, but %s\n", err.Error())
			return 1
		}
	}
	fmt.Fprintf(stdout, "enrolled %s\n", name)
	return 0
}

func validHostName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}
