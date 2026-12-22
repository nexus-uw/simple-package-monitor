package readapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func seedFleet(t *testing.T) (*store.Store, string, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	agentTok, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHost(ctx, "db1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHost(ctx, "pending1"); err != nil {
		t.Fatal(err)
	}

	hosts, err := st.ListHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	idByName := map[string]int64{}
	for _, h := range hosts {
		idByName[h.Name] = h.ID
	}

	now := time.Now().UTC()
	repWeb := report.Report{
		SchemaVersion: 1,
		AgentVersion:  "0.1.0",
		ReportedAt:    now,
		Host: report.Host{
			Hostname:       "web1.example.com",
			Environment:    "vm",
			Virtualization: "kvm",
			OS: report.OS{
				ID:              "ubuntu",
				VersionID:       "24.04",
				VersionCodename: "noble",
				PrettyName:      "Ubuntu 24.04.1 LTS",
			},
		},
		RebootRequired: report.RebootRequired{Required: true},
		Apt: report.Apt{
			PendingCount:  2,
			SecurityCount: 1,
			Packages: []report.Package{
				{Name: "openssl", Arch: "amd64", Installed: "3.0.13-0ubuntu3", Candidate: "3.0.13-0ubuntu3.4", Security: true, Origin: "Ubuntu:noble-security"},
				{Name: "curl", Arch: "amd64", Installed: "8.5.0-2ubuntu10", Candidate: "8.5.0-2ubuntu10.5", Security: false, Origin: "Ubuntu:noble-updates"},
			},
		},
	}
	rawWeb, _ := json.Marshal(repWeb)
	if err := st.SaveReport(ctx, idByName["web1"], repWeb, rawWeb, store.Seen{OSID: "ubuntu", OSVersionID: "24.04", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}

	repDB := report.Report{
		SchemaVersion: 1,
		AgentVersion:  "0.0.9",
		ReportedAt:    now,
		Host: report.Host{
			Hostname:    "db1.example.com",
			Environment: "bare-metal",
			OS: report.OS{
				ID:              "debian",
				VersionID:       "12",
				VersionCodename: "bookworm",
				PrettyName:      "Debian GNU/Linux 12 (bookworm)",
			},
		},
		RebootRequired: report.RebootRequired{Required: false},
		Apt: report.Apt{
			PendingCount:  1,
			SecurityCount: 1,
			Packages: []report.Package{
				{Name: "libpq5", Arch: "amd64", Installed: "15.7-0+deb12u1", Candidate: "15.8-0+deb12u1", Security: true, Origin: "Debian:bookworm-security"},
			},
		},
	}
	rawDB, _ := json.Marshal(repDB)
	if err := st.SaveReport(ctx, idByName["db1"], repDB, rawDB, store.Seen{OSID: "debian", OSVersionID: "12", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}

	if err := st.SavePkgVuln(ctx, store.PkgVuln{
		Ecosystem:        "Ubuntu:24.04:LTS",
		PkgName:          "openssl",
		InstalledVersion: "3.0.13-0ubuntu3",
		MaxSeverity:      "critical",
		KEV:              true,
		CVEs: []store.VulnCVE{
			{ID: "UBUNTU-CVE-2025-0001", CVE: "CVE-2025-0001", Severity: "critical", KEV: true, URL: "https://nvd.nist.gov/vuln/detail/CVE-2025-0001"},
		},
		FetchedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SavePkgVuln(ctx, store.PkgVuln{
		Ecosystem:        "Debian:12",
		PkgName:          "libpq5",
		InstalledVersion: "15.7-0+deb12u1",
		MaxSeverity:      "medium",
		KEV:              false,
		CVEs: []store.VulnCVE{
			{ID: "DSA-5700-1", CVE: "CVE-2025-0002", Severity: "medium", KEV: false, URL: "https://nvd.nist.gov/vuln/detail/CVE-2025-0002"},
		},
		FetchedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	readTok, _, err := st.CreateAPIToken(ctx, "test-reader", store.APITokenScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	return st, readTok, agentTok
}

func versionStatusFn(v string) string {
	if v == "0.0.9" {
		return "outdated"
	}
	return ""
}

func TestSharedQueries(t *testing.T) {
	ctx := context.Background()
	st, _, _ := seedFleet(t)
	svc := NewService(st, versionStatusFn)

	sum, err := svc.FleetSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Hosts != 3 || sum.SecurityHosts != 2 || sum.KEVHosts != 1 || sum.RebootHosts != 1 || sum.PendingHosts != 1 || sum.OutdatedAgents != 1 || sum.StaleHosts != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if sum.GeneratedAt == "" {
		t.Fatal("expected generated_at")
	}

	tTrue := true
	kevList, err := svc.ListHosts(ctx, HostFilter{KEV: &tTrue})
	if err != nil {
		t.Fatal(err)
	}
	if kevList.Total != 1 || len(kevList.Hosts) != 1 || kevList.Hosts[0].Name != "web1" {
		t.Fatalf("unexpected kev hosts: %+v", kevList)
	}
	if kevList.Hosts[0].OS.LifecycleStatus == "" || kevList.Hosts[0].Environment != "vm" || kevList.Hosts[0].Virtualization != "kvm" {
		t.Fatalf("expected OS lifecycle and environment fields: %+v", kevList.Hosts[0])
	}

	detail, err := svc.GetHost(ctx, "web1.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if detail.Name != "web1" || len(detail.Packages) != 2 || detail.KEVCount != 1 || detail.MaxSeverity != "critical" {
		t.Fatalf("unexpected host detail: %+v", detail)
	}

	sec, err := svc.ListPendingSecurity(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if sec.Total != 2 || len(sec.Updates) != 2 {
		t.Fatalf("unexpected pending security: %+v", sec)
	}
	if sec.Updates[0].Host != "web1" || !sec.Updates[0].KEV || sec.Updates[0].Severity != "critical" {
		t.Fatalf("expected KEV/critical first, got %+v", sec.Updates[0])
	}

	trends, err := svc.GetTrends(ctx, 30, "")
	if err != nil {
		t.Fatal(err)
	}
	if trends.Days != 30 || len(trends.Rows) == 0 {
		t.Fatalf("expected trend rows, got %+v", trends)
	}
}

func TestJSONAPIAuthEndpointsRateLimitAndAudit(t *testing.T) {
	ctx := context.Background()
	st, readTok, agentTok := seedFleet(t)

	pwHash, err := auth.Hash("password12345")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "admin", pwHash); err != nil {
		t.Fatal(err)
	}
	uid, err := st.Login(ctx, "admin", "password12345")
	if err != nil {
		t.Fatal(err)
	}
	sessCookie, _, err := st.CreateSession(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	h := NewHandler(st, Options{
		Status:     versionStatusFn,
		PublicHost: "spm.example.com",
		Version:    "0.1.0",
		MCPEnabled: false,
		Limiter:    NewLimiter(0.01, 6),
	})
	h.Mount(mux)

	// 1. Unauthenticated -> 401 with WWW-Authenticate and actionable guidance.
	req := httptest.NewRequest(http.MethodGet, "https://spm.example.com/api/v1/summary", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("expected WWW-Authenticate Bearer, got %q", rec.Header().Get("WWW-Authenticate"))
	}
	if !strings.Contains(rec.Body.String(), "spm-server token add") || !strings.Contains(rec.Body.String(), "/tokens") {
		t.Fatalf("expected actionable 401 guidance, got %s", rec.Body.String())
	}

	// 2. Agent host token rejected.
	req = httptest.NewRequest(http.MethodGet, "https://spm.example.com/api/v1/summary", nil)
	req.Header.Set("Authorization", "Bearer "+agentTok)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected agent token to be rejected with 401, got %d", rec.Code)
	}

	// 3. UI session cookie rejected.
	req = httptest.NewRequest(http.MethodGet, "https://spm.example.com/api/v1/summary", nil)
	req.AddCookie(&http.Cookie{Name: "spm_session", Value: sessCookie})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected session cookie to be rejected with 401, got %d", rec.Code)
	}

	// 4. All 5 JSON endpoints succeed with valid read token.
	endpoints := []string{
		"/api/v1/summary",
		"/api/v1/hosts?security=true&limit=10",
		"/api/v1/hosts/web1",
		"/api/v1/security/pending?limit=10",
		"/api/v1/trends?days=30&host=web1",
	}
	for _, ep := range endpoints {
		req := httptest.NewRequest(http.MethodGet, "https://spm.example.com"+ep, nil)
		req.Header.Set("Authorization", "Bearer "+readTok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d: %s", ep, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
			t.Fatalf("GET %s expected JSON content-type, got %q", ep, ct)
		}
	}

	// 5. Next request within burst=6 succeeds (6th), 7th triggers 429 Too Many Requests.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://spm.example.com/api/v1/summary", nil)
		req.Header.Set("Authorization", "Bearer "+readTok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if i == 0 && rec.Code != http.StatusOK {
			t.Fatalf("expected 6th request to pass burst, got %d", rec.Code)
		}
		if i == 1 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 7th request to hit 429, got %d", rec.Code)
		}
	}

	// 6. Audit log entries recorded.
	audits, err := st.ListAPIAudit(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 7 {
		t.Fatalf("expected 7 audit entries (6 ok + 1 rate_limited), got %d", len(audits))
	}
	if audits[0].Status != "rate_limited" || audits[0].Surface != "api" || audits[0].TokenName != "test-reader" {
		t.Fatalf("unexpected latest audit entry: %+v", audits[0])
	}

	// 7. MCP disabled -> 404 Not Found.
	req = httptest.NewRequest(http.MethodPost, "https://spm.example.com/mcp", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+readTok)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected /mcp to return 404 when disabled, got %d", rec.Code)
	}
}

func TestMCPEnabledParsing(t *testing.T) {
	cases := []struct {
		env     map[string]string
		want    bool
		wantErr bool
	}{
		{map[string]string{}, false, false},
		{map[string]string{"SPM_MCP_ENABLED": "true"}, true, false},
		{map[string]string{"SPM_MCP_ENABLED": "1"}, true, false},
		{map[string]string{"SPM_MCP_ENABLED": "yes"}, true, false},
		{map[string]string{"SPM_MCP_ENABLED": "on"}, true, false},
		{map[string]string{"MCP_ENABLED": "true"}, true, false},
		{map[string]string{"SPM_MCP_ENABLED": "false", "MCP_ENABLED": "true"}, false, false},
		{map[string]string{"SPM_MCP_ENABLED": "maybe"}, false, true},
	}
	for _, tc := range cases {
		got, err := MCPEnabled(func(k string) string { return tc.env[k] })
		if (err != nil) != tc.wantErr {
			t.Fatalf("env=%v err=%v wantErr=%v", tc.env, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("env=%v got=%v want=%v", tc.env, got, tc.want)
		}
	}
}

func TestMCPStreamableHTTP(t *testing.T) {
	ctx := context.Background()
	st, readTok, _ := seedFleet(t)

	mux := http.NewServeMux()
	h := NewHandler(st, Options{
		Status:     versionStatusFn,
		PublicHost: "spm.example.com",
		Version:    "0.1.0",
		MCPEnabled: true,
	})
	h.Mount(mux)

	// 1. Unauthenticated -> 401.
	req := httptest.NewRequest(http.MethodPost, "https://spm.example.com/mcp", strings.NewReader("{}"))
	req.Host = "spm.example.com"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /mcp without auth, got %d", rec.Code)
	}

	// 2. Mismatched Origin -> 403.
	req = httptest.NewRequest(http.MethodPost, "https://spm.example.com/mcp", strings.NewReader("{}"))
	req.Host = "spm.example.com"
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("Authorization", "Bearer "+readTok)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched Origin, got %d", rec.Code)
	}

	// 4. Full MCP Streamable HTTP session (initialize, tools/list, tools/call for all 5 tools).
	ts := httptest.NewServer(mux)
	defer ts.Close()

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			r2 := r.Clone(r.Context())
			r2.Host = "spm.example.com"
			r2.Header.Set("Authorization", "Bearer "+readTok)
			return http.DefaultTransport.RoundTrip(r2)
		}),
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   ts.URL + "/mcp",
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("MCP connect failed: %v", err)
	}
	defer session.Close()

	toolsRes, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools failed: %v", err)
	}
	var names []string
	for _, tool := range toolsRes.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Fatalf("tool %s missing ReadOnlyHint=true", tool.Name)
		}
	}
	sort.Strings(names)
	wantNames := []string{"fleet_summary", "get_host", "get_trends", "list_hosts", "list_pending_security"}
	if !reflect.DeepEqual(names, wantNames) {
		t.Fatalf("unexpected tools: got %v want %v", names, wantNames)
	}

	callAPI := func(path string) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://spm.example.com"+path, nil)
		req.Header.Set("Authorization", "Bearer "+readTok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("API %s failed: %d %s", path, rec.Code, rec.Body.String())
		}
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	callTool := func(name string, args map[string]any) map[string]any {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("CallTool(%s) error: %v", name, err)
		}
		if res.IsError {
			t.Fatalf("CallTool(%s) returned IsError=true: %+v", name, res.Content)
		}
		b, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	sumMCP := callTool("fleet_summary", map[string]any{})
	sumAPI := callAPI("/api/v1/summary")
	delete(sumMCP, "generated_at")
	delete(sumAPI, "generated_at")
	if !reflect.DeepEqual(sumMCP, sumAPI) {
		t.Fatalf("fleet_summary mismatch:\nmcp=%v\napi=%v", sumMCP, sumAPI)
	}

	hostsMCP := callTool("list_hosts", map[string]any{"security": true, "limit": 10})
	hostsAPI := callAPI("/api/v1/hosts?security=true&limit=10")
	if !reflect.DeepEqual(hostsMCP, hostsAPI) {
		t.Fatalf("list_hosts mismatch:\nmcp=%v\napi=%v", hostsMCP, hostsAPI)
	}

	hostMCP := callTool("get_host", map[string]any{"host": "web1"})
	hostAPI := callAPI("/api/v1/hosts/web1")
	if !reflect.DeepEqual(hostMCP, hostAPI) {
		t.Fatalf("get_host mismatch:\nmcp=%v\napi=%v", hostMCP, hostAPI)
	}

	secMCP := callTool("list_pending_security", map[string]any{"limit": 10})
	secAPI := callAPI("/api/v1/security/pending?limit=10")
	if !reflect.DeepEqual(secMCP, secAPI) {
		t.Fatalf("list_pending_security mismatch:\nmcp=%v\napi=%v", secMCP, secAPI)
	}

	trendsMCP := callTool("get_trends", map[string]any{"days": 30, "host": "web1"})
	trendsAPI := callAPI("/api/v1/trends?days=30&host=web1")
	if !reflect.DeepEqual(trendsMCP, trendsAPI) {
		t.Fatalf("get_trends mismatch:\nmcp=%v\napi=%v", trendsMCP, trendsAPI)
	}

	audits, err := st.ListAPIAudit(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	mcpActions := map[string]bool{}
	for _, a := range audits {
		if a.Surface == "mcp" && a.Status == "ok" && a.TokenName == "test-reader" {
			mcpActions[a.Action] = true
		}
	}
	for _, want := range wantNames {
		if !mcpActions[want] {
			t.Fatalf("missing mcp audit log entry for tool %s (got %v)", want, mcpActions)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMCPProxyHostOrigin(t *testing.T) {
	st, readTok, _ := seedFleet(t)

	const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0.0"}}}`

	newMux := func(publicHost string) *http.ServeMux {
		mux := http.NewServeMux()
		NewHandler(st, Options{
			Status:     versionStatusFn,
			PublicHost: publicHost,
			Version:    "0.1.0",
			MCPEnabled: true,
		}).Mount(mux)
		return mux
	}

	type tc struct {
		name       string
		publicHost string
		host       string
		headers    map[string]string
		want       int
	}
	cases := []tc{
		{"public: rewritten upstream Host, no Origin", "spm.example.com", "internal.example.invalid:8080", nil, http.StatusOK},
		{"public: rewritten upstream Host, matching Origin", "spm.example.com", "internal.example.invalid:8080", map[string]string{"Origin": "https://spm.example.com"}, http.StatusOK},
		{"public: rewritten upstream Host, evil Origin", "spm.example.com", "internal.example.invalid:8080", map[string]string{"Origin": "https://evil.example.com"}, http.StatusForbidden},
		{"public: matching Origin with http scheme", "spm.example.com", "internal.example.invalid:8080", map[string]string{"Origin": "http://spm.example.com"}, http.StatusForbidden},
		{"public: matching X-Forwarded-Host", "spm.example.com", "internal.example.invalid:8080", map[string]string{"X-Forwarded-Host": "spm.example.com"}, http.StatusOK},
		{"public: matching X-Forwarded-Host list", "spm.example.com", "internal.example.invalid:8080", map[string]string{"X-Forwarded-Host": " SPM.example.com , internal.example.invalid"}, http.StatusOK},
		{"public: evil X-Forwarded-Host", "spm.example.com", "internal.example.invalid:8080", map[string]string{"X-Forwarded-Host": "evil.example.com"}, http.StatusForbidden},
		{"public: evil Origin wins over matching X-Forwarded-Host", "spm.example.com", "spm.example.com", map[string]string{"X-Forwarded-Host": "spm.example.com", "Origin": "https://evil.example.com"}, http.StatusForbidden},
		{"no public: matching Origin", "", "spm.example.com", map[string]string{"Origin": "http://spm.example.com"}, http.StatusOK},
		{"no public: mismatched Origin", "", "spm.example.com", map[string]string{"Origin": "https://evil.example.com"}, http.StatusForbidden},
		{"no public: no Origin", "", "internal.example.invalid:8080", nil, http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mux := newMux(c.publicHost)
			req := httptest.NewRequest(http.MethodPost, "http://"+c.host+"/mcp", strings.NewReader(initBody))
			req.Host = c.host
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Authorization", "Bearer "+readTok)
			for k, v := range c.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Fatalf("got %d, want %d (body %s)", rec.Code, c.want, rec.Body.String())
			}
		})
	}
}
