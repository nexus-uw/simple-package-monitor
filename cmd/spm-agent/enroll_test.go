package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/config"
	"github.com/nexus-uw/simple-package-monitor/internal/server"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestEnrollWritesConfigAndEnablesTimer(t *testing.T) {
	ts, code := enrollServer(t)
	dir := t.TempDir()
	conf := filepath.Join(dir, "agent.conf")
	prevClient, prevHost, prevTimer := httpClient, hostName, enableTimer
	prevGroup, prevChown := config.SPMGroup, config.ChownFile
	t.Cleanup(func() {
		httpClient, hostName, enableTimer = prevClient, prevHost, prevTimer
		config.SPMGroup, config.ChownFile = prevGroup, prevChown
	})
	httpClient = ts.Client
	hostName = func() (string, error) { return "web1", nil }
	config.SPMGroup = func() (int, error) { return 42, nil }
	var chownUID, chownGID int
	config.ChownFile = func(_ string, uid, gid int) error {
		chownUID, chownGID = uid, gid
		return nil
	}
	prevStart := startFirstReport
	t.Cleanup(func() { startFirstReport = prevStart })
	startFirstReport = func(context.Context) error { return nil }

	var timer []string
	enableTimer = func(context.Context) error {
		timer = append(timer, "enable", "--now", timerUnit)
		return nil
	}

	var out, errBuf bytes.Buffer
	args := []string{"enroll", "--server", ts.URL, "--code", code, "--config", conf}
	if c := run(args, &out, &errBuf, 0); c != 0 {
		t.Fatalf("exit %d stderr %s", c, errBuf.String())
	}
	if strings.Contains(out.String(), code) || strings.Contains(errBuf.String(), code) {
		t.Fatal("code leaked")
	}
	cfg, err := config.Load(conf)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != ts.URL || cfg.Token == "" {
		t.Fatalf("config %+v", cfg)
	}
	if strings.Contains(out.String(), cfg.Token) || strings.Contains(errBuf.String(), cfg.Token) {
		t.Fatal("token leaked")
	}
	info, err := os.Stat(conf)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	if chownUID != 0 || chownGID != 42 {
		t.Fatalf("chown %d:%d", chownUID, chownGID)
	}
	if strings.Join(timer, " ") != "enable --now spm-agent.timer" {
		t.Fatalf("timer %v", timer)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".agent.conf-*"))
	if len(matches) != 0 {
		t.Fatalf("temp files left: %v", matches)
	}

	out.Reset()
	errBuf.Reset()
	timer = nil
	bad := filepath.Join(dir, "bad.conf")
	if c := run([]string{"enroll", "--server", ts.URL, "--code", "not-a-code", "--config", bad, "--no-systemd"}, &out, &errBuf, 0); c == 0 {
		t.Fatal("expected bad code to fail")
	}
	if !strings.Contains(errBuf.String(), "invalid or expired") {
		t.Fatalf("stderr %s", errBuf.String())
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("config written after a bad code")
	}
	if timer != nil {
		t.Fatal("timer enabled after a bad code")
	}

	out.Reset()
	errBuf.Reset()
	if c := run([]string{"enroll", "--server", "http://spm.example", "--code", code, "--config", bad, "--no-systemd"}, &out, &errBuf, 0); c == 0 {
		t.Fatal("expected http to be refused")
	}
	if !strings.Contains(errBuf.String(), "refusing http") {
		t.Fatalf("stderr %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	config.SPMGroup = func() (int, error) {
		return 0, errors.New("group spm does not exist; install the spm-agent package")
	}
	missing := filepath.Join(dir, "missing.conf")
	if c := run([]string{"enroll", "--server", ts.URL, "--code", "unused", "--config", missing, "--no-systemd"}, &out, &errBuf, 0); c == 0 {
		t.Fatal("expected missing group to fail")
	}
	if !strings.Contains(errBuf.String(), "group spm does not exist") || strings.Contains(errBuf.String(), "unused") {
		t.Fatalf("stderr %s", errBuf.String())
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("config written without the spm group")
	}
}

func TestEnrollFirstReport(t *testing.T) {
	cases := []struct {
		name       string
		noSystemd  bool
		timerErr   error
		startErr   error
		wantExit   int
		wantCalls  string
		wantQueued bool
	}{
		{name: "starts after enabling timers", wantCalls: "enable timers,start report", wantQueued: true},
		{name: "no systemd", noSystemd: true},
		{name: "start fails", startErr: errors.New("start failed"), wantCalls: "enable timers,start report"},
		{name: "enable fails", timerErr: errors.New("enable failed"), wantExit: 1, wantCalls: "enable timers"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, code := enrollServer(t)
			conf := filepath.Join(t.TempDir(), "agent.conf")
			prevClient, prevHost, prevTimer, prevStart := httpClient, hostName, enableTimer, startFirstReport
			prevGroup, prevChown := config.SPMGroup, config.ChownFile
			t.Cleanup(func() {
				httpClient, hostName, enableTimer, startFirstReport = prevClient, prevHost, prevTimer, prevStart
				config.SPMGroup, config.ChownFile = prevGroup, prevChown
			})
			httpClient = ts.Client
			hostName = func() (string, error) { return "web1", nil }
			config.SPMGroup = func() (int, error) { return 42, nil }
			config.ChownFile = func(string, int, int) error { return nil }

			var calls []string
			enableTimer = func(context.Context) error {
				calls = append(calls, "enable timers")
				return tc.timerErr
			}
			startFirstReport = func(context.Context) error {
				calls = append(calls, "start report")
				if cfg, err := config.Load(conf); err != nil || cfg.Token == "" {
					t.Errorf("report started before config was written: %v", err)
				}
				return tc.startErr
			}

			args := []string{"enroll", "--server", ts.URL, "--code", code, "--config", conf}
			if tc.noSystemd {
				args = append(args, "--no-systemd")
			}
			var out, errBuf bytes.Buffer
			if c := run(args, &out, &errBuf, 0); c != tc.wantExit {
				t.Fatalf("exit %d, want %d; stdout %s stderr %s", c, tc.wantExit, out.String(), errBuf.String())
			}
			if got := strings.Join(calls, ","); got != tc.wantCalls {
				t.Fatalf("calls %q, want %q", got, tc.wantCalls)
			}
			if got := strings.Contains(out.String(), "first report queued"); got != tc.wantQueued {
				t.Fatalf("queued message = %v, want %v; stdout %s", got, tc.wantQueued, out.String())
			}
			if tc.startErr != nil {
				if !strings.Contains(errBuf.String(), "warning:") || !strings.Contains(errBuf.String(), tc.startErr.Error()) {
					t.Fatalf("missing warning; stderr %s", errBuf.String())
				}
			} else if tc.timerErr != nil {
				if !strings.Contains(errBuf.String(), "config written, but enable failed") {
					t.Fatalf("missing timer error; stderr %s", errBuf.String())
				}
			} else if errBuf.Len() != 0 {
				t.Fatalf("unexpected stderr %s", errBuf.String())
			}
			if cfg, err := config.Load(conf); err != nil || cfg.Token == "" {
				t.Fatalf("config %v", err)
			}
		})
	}
}

func TestStartFirstReportCommand(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "args")
	script := `#!/bin/sh
for arg in "$@"; do echo "$arg"; done > "$SPM_TEST_SYSTEMCTL_LOG"
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPM_TEST_SYSTEMCTL_LOG", log)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := startFirstReport(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "start\n--no-block\nspm-agent.service\n" {
		t.Fatalf("systemctl args %q", got)
	}
}

func enrollServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	code, err := st.CreateEnrollCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(server.New(st, server.Policy{}, io.Discard))
	t.Cleanup(ts.Close)
	return ts, code
}
