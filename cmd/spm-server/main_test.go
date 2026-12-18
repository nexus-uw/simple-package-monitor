package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/buildinfo"
	"github.com/nexus-uw/simple-package-monitor/internal/semver"
	"github.com/nexus-uw/simple-package-monitor/internal/server"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestHealthz(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := http.Server{Handler: server.New(st, server.Policy{}, io.Discard), ReadHeaderTimeout: time.Second}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	base := "http://" + ln.Addr().String()
	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("healthz status %d body %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("content-type %q", ct)
	}

	resp, err = http.Get(base + "/hosts")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /hosts status %d", resp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodPost, base+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz status %d", resp.StatusCode)
	}
}

func TestHealthcheckCommand(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := &http.Server{Handler: server.New(st, server.Policy{}, io.Discard), ReadHeaderTimeout: time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	getenv := func(k string) string {
		if k == "SPM_LISTEN_ADDR" {
			return ln.Addr().String()
		}
		return ""
	}
	var errBuf bytes.Buffer
	if code := run([]string{"healthcheck"}, getenv, io.Discard, &errBuf, context.Background()); code != 0 {
		t.Fatalf("exit %d stderr %s", code, errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("stderr %s", errBuf.String())
	}

	errBuf.Reset()
	missing := func(string) string { return "127.0.0.1:1" }
	if code := run([]string{"healthcheck"}, missing, io.Discard, &errBuf, context.Background()); code == 0 {
		t.Fatal("expected healthcheck failure")
	}
}

func TestUsageAndListenAddr(t *testing.T) {
	var errBuf bytes.Buffer
	if code := run([]string{"--help"}, func(string) string { return "" }, io.Discard, &errBuf, context.Background()); code != 0 {
		t.Fatalf("help exit %d", code)
	}
	if !strings.Contains(errBuf.String(), "SPM_LISTEN_ADDR") || !strings.Contains(errBuf.String(), "--version") || !strings.Contains(errBuf.String(), "SPM_DATA_DIR") || !strings.Contains(errBuf.String(), "host add") {
		t.Fatalf("help: %s", errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"nope"}, func(string) string { return "" }, io.Discard, &errBuf, context.Background()); code != 2 {
		t.Fatalf("unknown exit %d", code)
	}
	if code := run([]string{"healthcheck", "extra"}, func(string) string { return "" }, io.Discard, io.Discard, context.Background()); code != 2 {
		t.Fatalf("extra exit %d", code)
	}

	if got := listenAddr(func(string) string { return "" }); got != ":8080" {
		t.Fatalf("default addr %q", got)
	}
	if got := listenAddr(func(string) string { return " :9090 " }); got != ":9090" {
		t.Fatalf("trimmed addr %q", got)
	}

	u, err := healthURL(":8080")
	if err != nil || u != "http://127.0.0.1:8080/healthz" {
		t.Fatalf("wildcard url %q %v", u, err)
	}
	u, err = healthURL("0.0.0.0:8080")
	if err != nil || u != "http://127.0.0.1:8080/healthz" {
		t.Fatalf("v4 wildcard url %q %v", u, err)
	}
	u, err = healthURL("[::]:8080")
	if err != nil || u != "http://[::1]:8080/healthz" {
		t.Fatalf("v6 wildcard url %q %v", u, err)
	}
	if _, err := healthURL("not-an-addr"); err == nil {
		t.Fatal("expected error")
	}
}

func TestServeShutsDownWhenContextEnds(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	go func() {
		done <- serveListener(ctx, ln, io.Discard, server.New(st, server.Policy{}, io.Discard))
	}()

	url := "http://" + ln.Addr().String() + "/healthz"
	deadline := time.Now().Add(2 * time.Second)
	var resp *http.Response
	for {
		resp, err = http.Get(url)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown timed out")
	}
}

func TestHostRevokeCLI(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "SPM_DATA_DIR" {
			return dir
		}
		return ""
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"host", "add", "web1"}, getenv, &out, &errBuf, context.Background()); code != 0 {
		t.Fatalf("add %d %s", code, errBuf.String())
	}
	token := strings.TrimSpace(out.String())
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"host", "revoke", "web1"}, getenv, &out, &errBuf, context.Background()); code != 0 {
		t.Fatalf("revoke %d %s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "revoked web1") || out.Len() != 0 {
		t.Fatalf("stdout %q stderr %q", out.String(), errBuf.String())
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Authenticate(context.Background(), token); err != store.ErrNotFound {
		t.Fatalf("token after revoke %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"host", "revoke", "web1"}, getenv, &out, &errBuf, context.Background()); code == 0 {
		t.Fatal("second revoke should fail")
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"host", "add", "web1"}, getenv, &out, &errBuf, context.Background()); code != 0 {
		t.Fatalf("re-add %d %s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) == "" || strings.TrimSpace(out.String()) == token {
		t.Fatalf("new token %q", out.String())
	}
}

func TestPublicURLRejectedAtStartup(t *testing.T) {
	for _, raw := range []string{"http://spm.example.com", "https://spm.example.com/login"} {
		getenv := func(k string) string {
			switch k {
			case "SPM_DATA_DIR":
				return t.TempDir()
			case "SPM_PUBLIC_URL":
				return raw
			default:
				return ""
			}
		}
		var out, errBuf bytes.Buffer
		if code := run(nil, getenv, &out, &errBuf, context.Background()); code == 0 || !strings.Contains(errBuf.String(), "SPM_PUBLIC_URL") {
			t.Fatalf("%q exit %d stderr %s", raw, code, errBuf.String())
		}
	}
}

func TestRollupRetentionRejected(t *testing.T) {
	getenv := func(k string) string {
		switch k {
		case "SPM_DATA_DIR":
			return t.TempDir()
		case "ROLLUP_RETENTION_DAYS":
			return "10"
		default:
			return ""
		}
	}
	var out, errBuf bytes.Buffer
	if code := run(nil, getenv, &out, &errBuf, context.Background()); code == 0 || !strings.Contains(errBuf.String(), "ROLLUP_RETENTION_DAYS") {
		t.Fatalf("exit %d stderr %s", code, errBuf.String())
	}
}

func TestNtfyURLRejectedAtStartup(t *testing.T) {
	getenv := func(k string) string {
		switch k {
		case "SPM_DATA_DIR":
			return t.TempDir()
		case "SPM_NTFY_URL":
			return "http://ntfy.example/spm"
		case "SPM_NTFY_TOKEN":
			return "secret-token"
		default:
			return ""
		}
	}
	var out, errBuf bytes.Buffer
	if code := run(nil, getenv, &out, &errBuf, context.Background()); code == 0 {
		t.Fatal("http ntfy URL should fail startup")
	}
	if strings.Contains(errBuf.String(), "secret-token") || !strings.Contains(errBuf.String(), "https") {
		t.Fatalf("stderr %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	getenv = func(k string) string {
		if k == "SPM_DATA_DIR" {
			return t.TempDir()
		}
		return ""
	}
	if code := run([]string{"ntfy-test"}, getenv, &out, &errBuf, context.Background()); code == 0 || !strings.Contains(errBuf.String(), "SPM_NTFY_URL") {
		t.Fatalf("ntfy-test %d %s", code, errBuf.String())
	}
}

func TestVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, func(string) string { return "" }, &out, &errBuf, context.Background()); code != 0 {
		t.Fatalf("exit %d stderr %s", code, errBuf.String())
	}
	got := strings.TrimSpace(out.String())
	if got != buildinfo.Version {
		t.Fatalf("printed %q, buildinfo %q", got, buildinfo.Version)
	}
	if !semver.Valid(got) {
		t.Fatalf("version %q is not semver", got)
	}
}

func TestHostAddPrintsTokenOnce(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "SPM_DATA_DIR" {
			return dir
		}
		return ""
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"host", "add", "web1"}, getenv, &out, &errBuf, context.Background()); code != 0 {
		t.Fatalf("exit %d stderr %s", code, errBuf.String())
	}
	token := strings.TrimSpace(out.String())
	if token == "" || strings.Contains(token, "\n") {
		t.Fatalf("stdout %q", out.String())
	}
	if tokenOnStream(errBuf.String(), token) {
		t.Fatal("token leaked to stderr")
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	host, err := st.Authenticate(context.Background(), token)
	if err != nil || host.Name != "web1" {
		t.Fatalf("auth %+v %v", host, err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"host", "add", "web1"}, getenv, &out, &errBuf, context.Background()); code == 0 {
		t.Fatal("expected duplicate host to fail")
	}
	if out.Len() != 0 {
		t.Fatalf("stdout on failure %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"enroll-code"}, getenv, &out, &errBuf, context.Background()); code != 0 {
		t.Fatalf("enroll exit %d %s", code, errBuf.String())
	}
	code := strings.TrimSpace(out.String())
	if code == "" || tokenOnStream(errBuf.String(), code) {
		t.Fatalf("enroll stdout %q stderr %q", out.String(), errBuf.String())
	}
}

func TestUserCLIPrintsResetURLOnce(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "SPM_DATA_DIR" {
			return dir
		}
		if k == "SPM_PUBLIC_URL" {
			return "https://spm.example/"
		}
		return ""
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"user", "add", "ada"}, getenv, &out, &errBuf, context.Background()); code != 0 {
		t.Fatalf("add exit %d stderr %s", code, errBuf.String())
	}
	url := strings.TrimSpace(out.String())
	if !strings.HasPrefix(url, "https://spm.example/reset/") || tokenOnStream(errBuf.String(), strings.TrimPrefix(url, "https://spm.example/reset/")) {
		t.Fatalf("stdout %q stderr %q", out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"user", "add", "ada"}, getenv, &out, &errBuf, context.Background()); code == 0 || out.Len() != 0 {
		t.Fatalf("duplicate add exit stdout %q", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"user", "reset-password", "ada"}, getenv, &out, &errBuf, context.Background()); code != 0 {
		t.Fatalf("reset exit %d %s", code, errBuf.String())
	}
	reset := strings.TrimSpace(out.String())
	if reset == url || !strings.HasPrefix(reset, "https://spm.example/reset/") || tokenOnStream(errBuf.String(), strings.TrimPrefix(reset, "https://spm.example/reset/")) {
		t.Fatalf("reset stdout %q stderr %q", out.String(), errBuf.String())
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cleared, err := st.LoginCleared(context.Background(), "ada")
	if err != nil || cleared.IsZero() {
		t.Fatalf("login lock clear %v %v", cleared, err)
	}
}

func TestStartupLogsSetupURL(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	getenv := func(k string) string {
		switch k {
		case "SPM_DATA_DIR":
			return dir
		case "SPM_LISTEN_ADDR":
			return "127.0.0.1:0"
		case "SPM_PUBLIC_URL":
			return "https://spm.example"
		default:
			return ""
		}
	}
	var errBuf lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- run(nil, getenv, io.Discard, &errBuf, ctx)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(errBuf.String(), "https://spm.example/setup/") {
		if time.Now().After(deadline) {
			t.Fatalf("stderr %s", errBuf.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d stderr %s", code, errBuf.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown timed out")
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, created, err := st.EnsureSetupToken(context.Background()); err != nil || created {
		t.Fatalf("second setup created=%v err=%v", created, err)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
