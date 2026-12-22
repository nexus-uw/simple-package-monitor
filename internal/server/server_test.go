package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/push"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestHealthz(t *testing.T) {
	st := openStore(t)
	h := New(st, Policy{}, io.Discard)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}

	st.Close()
	resp, err = http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("closed db status %d", resp.StatusCode)
	}
}

func TestReportAuthValidationAndStorage(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	pol := Policy{Latest: "1.3.0", Min: "1.0.0"}
	h := New(st, pol, io.Discard)

	rep := sampleReport("1.2.3")
	body := encodeReport(t, rep)
	ua := push.UserAgent("1.2.3", "debian", "12", "amd64")
	resp := post(t, h, "/api/v1/report", token, ua, body)
	if resp.StatusCode != http.StatusAccepted {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d %s", resp.StatusCode, b)
	}
	if got := resp.Header.Get("X-SPM-Agent-Status"); got != "outdated" {
		t.Fatalf("status header %q", got)
	}
	if got := resp.Header.Get("X-SPM-Latest-Version"); got != "1.3.0" {
		t.Fatalf("latest %q", got)
	}
	resp.Body.Close()

	host, err := st.HostByName(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if host.AgentVersion != "1.2.3" || host.OSID != "debian" || host.OSVersionID != "12" || host.Arch != "amd64" || host.Hostname != "web1" {
		t.Fatalf("host %+v", host)
	}
	pkgs, err := st.Packages(ctx, host.ID)
	if err != nil || len(pkgs) != 2 || !pkgs[0].HeldBack || pkgs[0].Name != "linux-image-amd64" {
		t.Fatalf("packages %+v %v", pkgs, err)
	}

	noAuth := post(t, h, "/api/v1/report", "", ua, body)
	if noAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no auth %d", noAuth.StatusCode)
	}
	noAuth.Body.Close()
	bad := post(t, h, "/api/v1/report", "not-the-token", ua, body)
	if bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad auth %d", bad.StatusCode)
	}
	bad.Body.Close()

	missing := sampleReport("1.2.3")
	missing.Host.Hostname = ""
	resp = post(t, h, "/api/v1/report", token, ua, encodeReport(t, missing))
	if resp.StatusCode != http.StatusUnprocessableEntity {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("missing hostname %d %s", resp.StatusCode, b)
	}
	if resp.Header.Get("X-SPM-Agent-Status") != "outdated" {
		t.Fatalf("422 should still carry version headers, got %q", resp.Header.Get("X-SPM-Agent-Status"))
	}
	resp.Body.Close()

	badSchema := encodeReport(t, sampleReport("1.2.3"))
	badSchema = bytes.Replace(badSchema, []byte(`"schema_version":1`), []byte(`"schema_version":2`), 1)
	resp = post(t, h, "/api/v1/report", token, ua, badSchema)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("schema %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = post(t, h, "/api/v1/report", token, ua, []byte("{"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("json %d", resp.StatusCode)
	}
	resp.Body.Close()

	huge := bytes.Repeat([]byte("a"), MaxReportBytes+1)
	resp = post(t, h, "/api/v1/report", token, ua, huge)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("size %d", resp.StatusCode)
	}
	resp.Body.Close()

	req, err := http.NewRequest(http.MethodGet, "http://example/api/v1/report", nil)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET report %d", rr.Code)
	}
}

func TestUnsupportedIsAccepted(t *testing.T) {
	st := openStore(t)
	token, err := st.AddHost(context.Background(), "old")
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, Policy{Latest: "2.0.0", Min: "2.0.0"}, io.Discard)
	ua := push.UserAgent("1.2.3", "ubuntu", "22.04", "arm64")
	resp := post(t, h, "/api/v1/report", token, ua, encodeReport(t, sampleReport("1.2.3")))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.Header.Get("X-SPM-Agent-Status") != "unsupported" {
		t.Fatalf("header %q", resp.Header.Get("X-SPM-Agent-Status"))
	}
	if resp.Header.Get("X-SPM-Latest-Version") != "2.0.0" {
		t.Fatalf("latest %q", resp.Header.Get("X-SPM-Latest-Version"))
	}
}

func TestCurrentAgentHasNoStatusHeader(t *testing.T) {
	st := openStore(t)
	token, err := st.AddHost(context.Background(), "new")
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, Policy{Latest: "1.2.3+server"}, io.Discard)
	ua := push.UserAgent("1.2.3+agent", "debian", "13", "amd64")
	resp := post(t, h, "/api/v1/report", token, ua, encodeReport(t, sampleReport("1.2.3+agent")))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.Header.Get("X-SPM-Agent-Status") != "" || resp.Header.Get("X-SPM-Latest-Version") != "" {
		t.Fatalf("unexpected headers %q %q", resp.Header.Get("X-SPM-Agent-Status"), resp.Header.Get("X-SPM-Latest-Version"))
	}
}

func TestEnrollEndpoint(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	code, err := st.CreateEnrollCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, Policy{}, io.Discard)
	payload, _ := json.Marshal(map[string]string{"name": "edge-1", "code": strings.ToUpper(code)})
	resp := post(t, h, "/api/v1/enroll", "", "", payload)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d %s", resp.StatusCode, b)
	}
	var got struct {
		Name  string `json:"name"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Name != "edge-1" || got.Token == "" {
		t.Fatalf("body %+v", got)
	}
	if _, err := st.Authenticate(ctx, got.Token); err != nil {
		t.Fatal(err)
	}
	again := post(t, h, "/api/v1/enroll", "", "", payload)
	defer again.Body.Close()
	if again.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reuse %d", again.StatusCode)
	}
}

func TestStatusAndPolicy(t *testing.T) {
	pol := Policy{Latest: "1.2.0", Min: "1.0.0"}
	cases := []struct {
		version, want string
	}{
		{"0.9.0", "unsupported"},
		{"1.0.0", "outdated"},
		{"1.1.0", "outdated"},
		{"1.2.0", ""},
		{"1.2.0+build", ""},
		{"1.3.0", ""},
		{"0.0.0-dev", "unsupported"},
	}
	for _, tc := range cases {
		got, err := Status(tc.version, pol)
		if err != nil || got != tc.want {
			t.Fatalf("Status(%s) = %q %v, want %q", tc.version, got, err, tc.want)
		}
	}
	got, err := PolicyFromEnv(func(string) string { return "" }, "1.4.0")
	if err != nil || got.Latest != "1.4.0" || got.Min != "" {
		t.Fatalf("default policy %+v %v", got, err)
	}
	if got.LatestExplicit {
		t.Fatalf("default policy marked explicit: %+v", got)
	}
	explicit, err := PolicyFromEnv(func(k string) string {
		if k == "SPM_LATEST_AGENT_VERSION" {
			return "0.1.0~git45.bbb"
		}
		return ""
	}, "1.4.0")
	if err != nil || explicit.Latest != "0.1.0~git45.bbb" || !explicit.LatestExplicit {
		t.Fatalf("explicit policy %+v %v", explicit, err)
	}
	if _, err := PolicyFromEnv(func(k string) string {
		if k == "SPM_MIN_AGENT_VERSION" {
			return "v1.2.3"
		}
		return ""
	}, "1.4.0"); err == nil {
		t.Fatal("expected invalid min")
	}
	rolling := Policy{Latest: "0.1.0", Min: "0.1.0~git5.aaaaaaa"}
	if got, err := Status("0.1.0~git4.bbbbbbb", rolling); err != nil || got != "unsupported" {
		t.Fatalf("old rolling %q %v", got, err)
	}
	if got, err := Status("0.1.0~git6.ccccccc", rolling); err != nil || got != "outdated" {
		t.Fatalf("newer rolling %q %v", got, err)
	}
	if got, err := Status("0.1.0", rolling); err != nil || got != "" {
		t.Fatalf("release %q %v", got, err)
	}
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func sampleReport(version string) report.Report {
	r := report.New(version, time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	r.Host.Hostname = "web1"
	r.Kernel = report.Kernel{Running: "6.1.0", NewestInstalled: "6.1.0"}
	r.Apt.Packages = []report.Package{
		{Name: "linux-image-amd64", Arch: "amd64", Installed: "6.1.0", Candidate: "6.1.1", HeldBack: true, Origin: "Debian:12/bookworm-updates"},
		{Name: "openssl", Arch: "amd64", Installed: "3.0.0", Candidate: "3.0.1", Security: true, Origin: "Debian-Security:12/bookworm-security"},
	}
	r.Apt.PendingCount = 2
	r.Apt.SecurityCount = 1
	return r
}

func encodeReport(t *testing.T, r report.Report) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func post(t *testing.T, h http.Handler, path, token, ua string, body []byte) *http.Response {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}
