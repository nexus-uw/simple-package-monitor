package main

import (
	"bytes"
	"context"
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

func TestEnrollCodeFile(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ts := httptest.NewTLSServer(server.New(st, server.Policy{}, io.Discard))
	defer ts.Close()
	prevClient, prevHost, prevGroup, prevChown := httpClient, hostName, config.SPMGroup, config.ChownFile
	t.Cleanup(func() {
		httpClient, hostName, config.SPMGroup, config.ChownFile = prevClient, prevHost, prevGroup, prevChown
	})
	httpClient = ts.Client
	hostName = func() (string, error) { return "node1", nil }
	config.SPMGroup = func() (int, error) { return 42, nil }
	config.ChownFile = func(string, int, int) error { return nil }

	code, _, err := st.CreateBoundEnrollCode(ctx, "node1")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	codePath := filepath.Join(dir, "code")
	if err := os.WriteFile(codePath, []byte(code+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "agent.conf")
	var out, errBuf bytes.Buffer
	if c := run([]string{"enroll", "--server", ts.URL, "--code-file", codePath, "--config", conf, "--no-systemd"}, &out, &errBuf, 0); c != 0 {
		t.Fatalf("exit %d stderr %s", c, errBuf.String())
	}
	if !strings.Contains(out.String(), "enrolled node1") || strings.Contains(out.String()+errBuf.String(), code) {
		t.Fatalf("output %q %q", out.String(), errBuf.String())
	}
	if cfg, err := config.Load(conf); err != nil || cfg.Token == "" {
		t.Fatalf("config %v", err)
	}

	// Both or neither of --code and --code-file is a usage error.
	for _, args := range [][]string{
		{"enroll", "--server", ts.URL, "--code", code, "--code-file", codePath},
		{"enroll", "--server", ts.URL},
	} {
		out.Reset()
		errBuf.Reset()
		if c := run(args, &out, &errBuf, 0); c != 2 {
			t.Fatalf("%v: exit %d", args, c)
		}
	}

	// A missing code file fails without writing a config.
	out.Reset()
	errBuf.Reset()
	missing := filepath.Join(dir, "missing.conf")
	if c := run([]string{"enroll", "--server", ts.URL, "--code-file", filepath.Join(dir, "nope"), "--config", missing, "--no-systemd"}, &out, &errBuf, 0); c != 1 {
		t.Fatalf("missing code file: exit %d", c)
	}
}
