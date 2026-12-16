package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/collect"
	"github.com/nexus-uw/simple-package-monitor/internal/push"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

// TestAgentPayload posts a report produced by the collector and the same
// JSON encoder and HTTPS client the agent uses.
func TestAgentPayload(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, Policy{Latest: "1.5.0", Min: "1.0.0"}, io.Discard)
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)

	fixture, err := os.ReadFile(filepath.Join("..", "aptparse", "testdata", "ubuntu-24.04.txt"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeRoot(t, root)
	rep := collect.Collect(ctx, collect.Options{
		Root:         root,
		AgentVersion: "1.4.0",
		Now:          func() time.Time { return time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC) },
		Hostname:     func() (string, error) { return "web1", nil },
		AptUpgrade: func(context.Context) (string, error) {
			return string(fixture), nil
		},
		AptDistUpgrade: func(context.Context) (string, error) {
			return string(fixture) + "\nInst linux-image-generic [6.8.0] (6.8.1 Ubuntu:24.04/noble-updates [amd64])\n", nil
		},
		AptConfig: func(context.Context) (string, error) { return "", nil },
	})
	if err := report.Validate(rep); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		t.Fatal(err)
	}
	ua := push.UserAgent("1.4.0", rep.Host.OS.ID, rep.Host.OS.VersionID, "amd64")
	client := ts.Client()
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	res, err := push.Post(ctx, client, ts.URL, token, ua, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !bytes.Contains([]byte(res.Warnings[0]), []byte("outdated")) {
		t.Fatalf("warnings %#v", res.Warnings)
	}

	host, err := st.HostByName(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if host.AgentVersion != "1.4.0" || host.OSID != "ubuntu" || host.OSVersionID != "24.04" || host.Arch != "amd64" || host.Hostname != "web1" {
		t.Fatalf("host %+v", host)
	}
	if host.MachineIDHash == "" {
		t.Fatal("missing machine id hash")
	}
	pkgs, err := st.Packages(ctx, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sawSec, sawHeld bool
	for _, p := range pkgs {
		if p.Name == "spm-fixture-sec" && p.Security && !p.HeldBack {
			sawSec = true
		}
		if p.Name == "linux-image-generic" && p.HeldBack {
			sawHeld = true
		}
	}
	if !sawSec || !sawHeld {
		t.Fatalf("packages %+v", pkgs)
	}
	n, err := st.ReportCount(ctx, host.ID)
	if err != nil || n != 1 {
		t.Fatalf("reports %d %v", n, err)
	}
}

func writeRoot(t *testing.T, root string) {
	t.Helper()
	files := map[string]string{
		"etc/os-release":                 "ID=ubuntu\nVERSION_ID=24.04\nPRETTY_NAME=\"Ubuntu 24.04\"\n",
		"etc/machine-id":                 "0123456789abcdef0123456789abcdef\n",
		"proc/uptime":                    "100.5 0.0\n",
		"proc/sys/kernel/osrelease":      "6.8.0-40-generic\n",
		"var/lib/dpkg/status":            "",
		"var/lib/apt/lists/ubuntu_noble": "Package: x\n",
	}
	for rel, data := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
