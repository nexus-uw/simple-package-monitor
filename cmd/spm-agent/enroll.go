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

// startFirstReport queues a report without waiting for it to finish.
// Tests replace it.
var startFirstReport = func(ctx context.Context) error {
	return systemctl(ctx, "start", "--no-block", "spm-agent.service")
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
	codeFile := fs.String("code-file", "", "read the one-time enroll code from this file, or - for standard input (keeps the code out of the process list)")
	configPath := fs.String("config", config.DefaultPath, "path to agent.conf")
	noSystemd := fs.Bool("no-systemd", false, "do not enable timers or queue the first report")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: spm-agent enroll --server https://host (--code CODE | --code-file PATH|-) [--config %s] [--no-systemd]\n\n", config.DefaultPath)
		fmt.Fprintf(stderr, "Exchange a one-time code for a host token, write agent.conf, enable the timers, and queue the first report.\n")
		fmt.Fprintf(stderr, "Run this once as root on the agent host. The token is not printed.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*serverURL) == "" || (strings.TrimSpace(*code) == "") == (strings.TrimSpace(*codeFile) == "") {
		fs.Usage()
		return 2
	}
	enrollCode := *code
	if strings.TrimSpace(*codeFile) != "" {
		var err error
		enrollCode, err = readCodeFile(strings.TrimSpace(*codeFile))
		if err != nil {
			fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
			return 1
		}
		if enrollCode == "" {
			fmt.Fprintf(stderr, "spm-agent: enroll code is empty\n")
			return 1
		}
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
	token, err := push.Enroll(ctx, client, *serverURL, name, enrollCode)
	if err != nil {
		fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
		return 1
	}
	if err := config.Save(*configPath, config.File{ServerURL: strings.TrimSpace(*serverURL), Token: token}); err != nil {
		fmt.Fprintf(stderr, "spm-agent: writing config: %s\n", err.Error())
		return 1
	}
	var startErr error
	if !*noSystemd {
		if err := enableTimer(ctx); err != nil {
			fmt.Fprintf(stderr, "spm-agent: config written, but %s\n", err.Error())
			return 1
		}
		// The config is written and the timers are on, so a failure here
		// only delays the first report until the next scheduled run.
		startErr = startFirstReport(ctx)
	}
	fmt.Fprintf(stdout, "enrolled %s\n", name)
	if !*noSystemd {
		if startErr != nil {
			fmt.Fprintf(stderr, "spm-agent: warning: could not queue the first report: %s\n", startErr.Error())
		} else {
			fmt.Fprintln(stdout, "first report queued")
		}
	}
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

// maxCodeFileBytes bounds the enroll code read from a file or standard input.
const maxCodeFileBytes = 4 << 10

// readCodeFile returns the trimmed enroll code stored in path, or read from
// standard input when path is "-". Errors do not include the code.
func readCodeFile(path string) (string, error) {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("reading enroll code file: %w", err)
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxCodeFileBytes+1))
	if err != nil {
		return "", errors.New("reading enroll code failed")
	}
	if len(b) > maxCodeFileBytes {
		return "", errors.New("enroll code input is too long")
	}
	return strings.TrimSpace(string(b)), nil
}
