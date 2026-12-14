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
