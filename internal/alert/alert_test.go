package alert

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestConfigFromEnv(t *testing.T) {
	cfg, err := ConfigFromEnv(func(string) string { return "" })
	if err != nil || cfg.URL != "" || cfg.Stale != store.StaleAfter || cfg.Patch != patchDefault {
		t.Fatalf("%+v %v", cfg, err)
	}
	_, err = ConfigFromEnv(func(k string) string {
		if k == "SPM_NTFY_URL" {
			return "http://ntfy.example/spm"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatal(err)
	}
	cfg, err = ConfigFromEnv(func(k string) string {
		switch k {
		case "SPM_NTFY_URL":
			return "https://ntfy.example/spm"
		case "SPM_NTFY_TOKEN":
			return "secret-token"
		case "SPM_ALERT_STALE_HOURS":
			return "6"
		case "SPM_ALERT_PATCH_DAYS":
			return "3"
		default:
			return ""
		}
	})
	if err != nil || cfg.URL != "https://ntfy.example/spm" || cfg.Token != "secret-token" || cfg.Stale != 6*time.Hour || cfg.Patch != 3*24*time.Hour {
		t.Fatalf("%+v %v", cfg, err)
	}
}

func TestPublish(t *testing.T) {
	const token = "secret-token"
	var gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("auth %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Title") != "spm: grok stopped reporting" || r.Header.Get("Priority") != "high" || r.Header.Get("Tags") != "warning" {
			t.Errorf("headers title %q priority %q tags %q", r.Header.Get("Title"), r.Header.Get("Priority"), r.Header.Get("Tags"))
		}
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	msg := Message{Title: "spm: grok stopped reporting", Priority: "high", Tags: "warning", Body: "grok hasn't reported in 14h"}
	if err := Publish(context.Background(), Config{URL: ts.URL, Token: token}, msg); err != nil {
		t.Fatal(err)
	}
	if gotBody != msg.Body {
		t.Fatalf("body %q", gotBody)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusBadGateway)
	}))
	defer bad.Close()
	err := Publish(context.Background(), Config{URL: bad.URL, Token: token}, msg)
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatal(err)
	}
}

func TestAlertTransitions(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	reportHost(t, st, "web1", "grok")
	base := time.Now().UTC()
	var now time.Time
	failSend := false
	var got []Message
	var logs bytes.Buffer
	c := &Checker{
		Store:  st,
		Config: Config{Stale: store.StaleAfter, Patch: patchDefault, Token: "secret-token"},
		Log:    &logs,
		Now:    func() time.Time { return now },
		Send: func(_ context.Context, msg Message) error {
			if failSend {
				return errDown
			}
			got = append(got, msg)
			return nil
		},
	}
	now = base.Add(time.Hour)
	c.Tick(ctx)
	if len(got) != 0 {
		t.Fatalf("early %+v", got)
	}
	now = base.Add(store.StaleAfter + time.Hour)
	failSend = true
	c.Tick(ctx)
	if len(got) != 0 || !strings.Contains(logs.String(), "down") || strings.Contains(logs.String(), "secret-token") {
		t.Fatalf("retry log %q msgs %d", logs.String(), len(got))
	}
	failSend = false
	c.Tick(ctx)
	if len(got) != 1 || got[0].Priority != "high" || got[0].Tags != "warning" || !strings.Contains(got[0].Body, "grok hasn't reported in") {
		t.Fatalf("stale %+v", got)
	}
	c.Tick(ctx)
	if len(got) != 1 {
		t.Fatal("stale repeated")
	}
	now = base.Add(8 * 24 * time.Hour)
	failSend = true
	c.Tick(ctx)
	failSend = false
	c.Tick(ctx)
	if len(got) != 2 || got[1].Priority != "high" || got[1].Tags != "package" || !strings.Contains(got[1].Body, "grok has 3 security updates pending for") {
		t.Fatalf("patch %+v", got)
	}
	c.Tick(ctx)
	if len(got) != 2 {
		t.Fatal("patch repeated")
	}
	now = base.Add(time.Hour)
	c.Tick(ctx)
	if len(got) != 4 || got[2].Priority != "default" || !strings.Contains(got[2].Body, "grok is reporting again") || got[3].Priority != "default" || !strings.Contains(got[3].Body, "grok has no overdue security updates") {
		t.Fatalf("recover %+v", got)
	}
	c.Tick(ctx)
	if len(got) != 4 {
		t.Fatal("recovery repeated")
	}
}

func TestLoopStops(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		(&Checker{Store: st, Config: Config{Stale: time.Hour, Patch: time.Hour}}).Loop(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop")
	}
}

var errDown = errString("down")

type errString string

func (e errString) Error() string { return string(e) }

func reportHost(t *testing.T, st *store.Store, name, hostname string) {
	t.Helper()
	ctx := context.Background()
	token, err := st.AddHost(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.0.0", time.Now().UTC())
	rep.Host.Hostname = hostname
	for _, pkg := range []string{"openssl", "sudo", "glibc"} {
		rep.Apt.Packages = append(rep.Apt.Packages, report.Package{
			Name: pkg, Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "Debian-Security:12",
		})
	}
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), store.Seen{}); err != nil {
		t.Fatal(err)
	}
}
