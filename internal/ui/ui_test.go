package ui_test

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/server"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestColorScheme(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	setup, created, err := st.EnsureSetupToken(ctx)
	if err != nil || !created {
		t.Fatal(err, created)
	}
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	reset, err := st.CreateResetToken(ctx, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/login", "/setup/" + setup, "/reset/" + reset} {
		assertColorScheme(t, readAll(t, get(t, client, ts.URL+path)))
	}
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{
		"username": {"ada"}, "password": {"correct horse battery"},
	}))
	resp.Body.Close()
	assertColorScheme(t, readAll(t, get(t, client, ts.URL+"/")))
	assertColorScheme(t, readAll(t, get(t, client, ts.URL+"/hosts/web1")))
}

func assertColorScheme(t *testing.T, body string) {
	t.Helper()
	if !strings.Contains(body, "color-scheme: light dark") || !strings.Contains(body, "prefers-color-scheme: dark") {
		t.Fatalf("missing color scheme: %s", body)
	}
}

func TestSetupLoginLogout(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	token, created, err := st.EnsureSetupToken(ctx)
	if err != nil || !created {
		t.Fatal(err, created)
	}

	resp := get(t, client, ts.URL+"/")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("home %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	resp = get(t, client, ts.URL+"/nope")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = post(t, client, ts.URL+"/setup/"+token, withCSRF(t, client, ts.URL+"/setup/"+token, url.Values{
		"username": {"ada"}, "password": {"correct horse battery"}, "confirm": {"correct horse battery"},
	}))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("setup post %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	resp = post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{
		"username": {"ada"}, "password": {"correct horse battery"},
	}))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !sessionCookie(resp) {
		t.Fatal("session cookie missing HttpOnly or SameSite")
	}
	resp.Body.Close()

	home := get(t, client, ts.URL+"/")
	homeBody := readAll(t, home)
	if home.StatusCode != http.StatusOK || !strings.Contains(homeBody, "Signed in as ada") {
		t.Fatalf("home %d %s", home.StatusCode, homeBody)
	}

	resp = post(t, client, ts.URL+"/logout", url.Values{"csrf": {csrfFrom(t, homeBody)}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("logout %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	resp = get(t, client, ts.URL+"/")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("after logout %d", resp.StatusCode)
	}
	resp.Body.Close()

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/report", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	apiResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("api with session cookie %d", apiResp.StatusCode)
	}
}

func TestResetPassword(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("first-password-ok")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	token, err := st.CreateResetToken(ctx, "ada")
	if err != nil {
		t.Fatal(err)
	}
	resp := post(t, client, ts.URL+"/reset/"+token, withCSRF(t, client, ts.URL+"/reset/"+token, url.Values{
		"password": {"second-password-ok"}, "confirm": {"second-password-ok"},
	}))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("reset %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	resp = post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{
		"username": {"ada"}, "password": {"first-password-ok"},
	}))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password %d", resp.StatusCode)
	}
	badLogin := readAll(t, resp)
	resp = post(t, client, ts.URL+"/login", url.Values{
		"csrf": {csrfFrom(t, badLogin)}, "username": {"ada"}, "password": {"second-password-ok"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("new password %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestFleetPageOrderAndAuth(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	if _, err := st.AddHost(ctx, "quiet"); err != nil {
		t.Fatal(err)
	}
	token, err := st.AddHost(ctx, "secure")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.0.0", time.Now().UTC())
	rep.Host.Hostname = "secure.example"
	rep.Apt.Packages = []report.Package{{
		Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "Debian:12/bookworm-security",
	}}
	rep.Apt.PendingCount = 1
	rep.Apt.SecurityCount = 1
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), store.Seen{}); err != nil {
		t.Fatal(err)
	}
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(server.New(st, server.Policy{Latest: "1.2.0"}, io.Discard))
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	resp := get(t, client, ts.URL+"/")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("redirect %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	resp = post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{"username": {"ada"}, "password": {"correct horse battery"}}))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %d", resp.StatusCode)
	}
	resp.Body.Close()
	page := readAll(t, get(t, client, ts.URL+"/"))
	quiet := strings.Index(page, `href="/hosts/quiet"`)
	secure := strings.Index(page, `href="/hosts/secure"`)
	if quiet < 0 || secure < 0 || quiet > secure {
		t.Fatalf("order quiet=%d secure=%d\n%s", quiet, secure, page)
	}
	if !strings.Contains(page, "outdated") || !strings.Contains(page, "never") {
		t.Fatalf("page %s", page)
	}
}

func TestRevokeHost(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{
		"username": {"ada"}, "password": {"correct horse battery"},
	}))
	resp.Body.Close()
	page := readAll(t, get(t, client, ts.URL+"/hosts/web1"))
	if !strings.Contains(page, "Revoke host") || !strings.Contains(page, `name="confirm"`) {
		t.Fatalf("form %s", page)
	}
	csrf := csrfFrom(t, page)
	revokeURL := ts.URL + "/hosts/web1/revoke"
	missingTok := post(t, client, revokeURL, url.Values{"confirm": {"yes"}})
	if missingTok.StatusCode != http.StatusForbidden {
		t.Fatalf("missing csrf %d", missingTok.StatusCode)
	}
	missingTok.Body.Close()
	wrong := post(t, client, revokeURL, url.Values{"csrf": {"not-the-token"}, "confirm": {"yes"}})
	if wrong.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong csrf %d", wrong.StatusCode)
	}
	wrong.Body.Close()
	noConfirm := post(t, client, revokeURL, url.Values{"csrf": {csrf}})
	if noConfirm.StatusCode != http.StatusBadRequest {
		t.Fatalf("confirm %d", noConfirm.StatusCode)
	}
	noConfirm.Body.Close()
	unknown := post(t, client, ts.URL+"/hosts/missing/revoke", url.Values{"csrf": {csrf}, "confirm": {"yes"}})
	if unknown.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown %d", unknown.StatusCode)
	}
	unknown.Body.Close()
	ok := post(t, client, revokeURL, url.Values{"csrf": {csrf}, "confirm": {"yes"}})
	if ok.StatusCode != http.StatusSeeOther || ok.Header.Get("Location") != "/" {
		t.Fatalf("revoke %d %s", ok.StatusCode, ok.Header.Get("Location"))
	}
	ok.Body.Close()
	fleet := readAll(t, get(t, client, ts.URL+"/"))
	if strings.Contains(fleet, "web1") {
		t.Fatalf("still on fleet %s", fleet)
	}
	gone := get(t, client, ts.URL+"/hosts/web1")
	if gone.StatusCode != http.StatusNotFound {
		t.Fatalf("host page %d", gone.StatusCode)
	}
	gone.Body.Close()
	again := post(t, client, revokeURL, url.Values{"csrf": {csrf}, "confirm": {"yes"}})
	if again.StatusCode != http.StatusNotFound {
		t.Fatalf("second revoke %d", again.StatusCode)
	}
	again.Body.Close()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/report", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	reportResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	reportResp.Body.Close()
	if reportResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("report %d", reportResp.StatusCode)
	}
}

func TestTrendChartsRendered(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHost(ctx, "quiet"); err != nil {
		t.Fatal(err)
	}
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.0.0", time.Now().UTC())
	rep.Host.Hostname = "web1"
	rep.Apt.Packages = []report.Package{{
		Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "security",
	}}
	rep.Apt.PendingCount = 1
	rep.Apt.SecurityCount = 1
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), store.Seen{}); err != nil {
		t.Fatal(err)
	}
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{
		"username": {"ada"}, "password": {"correct horse battery"},
	}))
	resp.Body.Close()
	home := readAll(t, get(t, client, ts.URL+"/"))
	for _, want := range []string{"90-day trends", "<svg", "aria-label", "Pending updates", "<details", "no completed security updates"} {
		if !strings.Contains(home, want) {
			t.Fatalf("fleet missing %q\n%s", want, home)
		}
	}
	page := readAll(t, get(t, client, ts.URL+"/hosts/web1"))
	if !strings.Contains(page, "<svg") || !strings.Contains(page, "Fully patched") {
		t.Fatalf("host trend %s", page)
	}
	quiet := readAll(t, get(t, client, ts.URL+"/hosts/quiet"))
	if !strings.Contains(quiet, "No trend data yet") {
		t.Fatalf("quiet %s", quiet)
	}
}

func TestTrendChartsReadableAndSingleWeeklyTable(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.0.0", time.Now().UTC())
	rep.Host.Hostname = "web1"
	rep.Apt.Packages = []report.Package{{
		Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "security",
	}}
	rep.Apt.PendingCount = 1
	rep.Apt.SecurityCount = 1
	rep.RebootRequired.Required = true
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), store.Seen{}); err != nil {
		t.Fatal(err)
	}
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{
		"username": {"ada"}, "password": {"correct horse battery"},
	}))
	resp.Body.Close()

	for _, path := range []string{"/", "/hosts/web1"} {
		page := readAll(t, get(t, client, ts.URL+path))
		if n := strings.Count(page, "<svg"); n != 5 {
			t.Fatalf("%s: got %d charts", path, n)
		}
		if n := strings.Count(page, "<details"); n != 1 {
			t.Fatalf("%s: got %d disclosures, want one weekly table", path, n)
		}
		for _, want := range []string{
			`<svg viewBox="0 0 800 100"`,
			`<line class="axis"`,
			`<line class="grid"`,
			`<circle class="dot"`,
			`<rect class="bar"`,
			"<summary>Weekly trend data (last 90 days)</summary>",
			`<table class="weekly">`,
			"<th>Week of</th><th>Pending updates</th><th>Security updates</th><th>Fully patched</th><th>Reboot</th><th>Stale</th>",
			"latest <strong>1</strong>",
			"aspect-ratio: 8 / 1",
			"--trend-bar:",
			"prefers-color-scheme: dark",
		} {
			if !strings.Contains(page, want) {
				t.Fatalf("%s missing %q\n%s", path, want, page)
			}
		}
		// One day of data: one weekly row with the fleet/host values.
		if !strings.Contains(page, "<td>1</td><td>1</td><td>0%</td><td>1</td><td>0</td>") {
			t.Fatalf("%s weekly row wrong\n%s", path, page)
		}
		for _, bad := range []string{"<script", "http://", "fill: currentColor", "height: 2.4rem", "<summary>Table"} {
			if strings.Contains(page, bad) {
				t.Fatalf("%s contains %q", path, bad)
			}
		}
		assertColorScheme(t, page)
	}
}

func TestUnattendedLabels(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.0.0", time.Now().UTC())
	rep.Host.Hostname = "web1"
	rep.Unattended = &report.Unattended{Installed: false, Origins: []string{}}
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), store.Seen{}); err != nil {
		t.Fatal(err)
	}
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{
		"username": {"ada"}, "password": {"correct horse battery"},
	}))
	resp.Body.Close()
	home := readAll(t, get(t, client, ts.URL+"/"))
	if !strings.Contains(home, "not installed") {
		t.Fatalf("fleet %s", home)
	}
	page := readAll(t, get(t, client, ts.URL+"/hosts/web1"))
	if !strings.Contains(page, "Unattended-upgrades: not installed") {
		t.Fatalf("host %s", page)
	}
}

func TestHostDetailAuthAndOrder(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHost(ctx, "quiet"); err != nil {
		t.Fatal(err)
	}
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.0.0", time.Now().UTC())
	rep.Host.Hostname = "web1.example"
	rep.Apt.Packages = []report.Package{
		{Name: "bash", Arch: "amd64", Installed: "1", Candidate: "2", Origin: "Debian:12/bookworm"},
		{Name: "zlib", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "Debian:12/bookworm-security"},
		{Name: "apt", Arch: "amd64", Installed: "1", Candidate: "3", Security: true, Origin: "Debian:12/bookworm-security"},
	}
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), store.Seen{Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(server.New(st, server.Policy{Latest: "1.2.0"}, io.Discard))
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	resp := get(t, client, ts.URL+"/hosts/web1")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("redirect %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	resp = post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{"username": {"ada"}, "password": {"correct horse battery"}}))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %d", resp.StatusCode)
	}
	missing := get(t, client, ts.URL+"/hosts/nope")
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("missing %d", missing.StatusCode)
	}
	missing.Body.Close()

	page := readAll(t, get(t, client, ts.URL+"/hosts/web1"))
	apt := strings.Index(page, ">apt<")
	zlib := strings.Index(page, ">zlib<")
	bash := strings.Index(page, ">bash<")
	if apt < 0 || zlib < apt || bash < zlib || !strings.Contains(page, "outdated") || !strings.Contains(page, `href="/"`) {
		t.Fatalf("apt=%d zlib=%d bash=%d\n%s", apt, zlib, bash, page)
	}
	quiet := readAll(t, get(t, client, ts.URL+"/hosts/quiet"))
	if !strings.Contains(quiet, "has not reported yet") {
		t.Fatalf("quiet %s", quiet)
	}
}

func testServer(t *testing.T) (*httptest.Server, *http.Client, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ts := httptest.NewTLSServer(server.New(st, server.Policy{}, io.Discard))
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return ts, client, st
}

func get(t *testing.T, c *http.Client, url string) *http.Response {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func post(t *testing.T, c *http.Client, url string, form url.Values) *http.Response {
	t.Helper()
	resp, err := c.PostForm(url, form)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCSRF(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	loginURL := ts.URL + "/login"
	missing := post(t, client, loginURL, url.Values{"username": {"ada"}, "password": {"correct horse battery"}})
	if missing.StatusCode != http.StatusForbidden {
		t.Fatalf("missing login csrf %d", missing.StatusCode)
	}
	missing.Body.Close()
	wrong := withCSRF(t, client, loginURL, url.Values{"username": {"ada"}, "password": {"correct horse battery"}})
	wrong.Set("csrf", "not-the-token")
	resp := post(t, client, loginURL, wrong)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong login csrf %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = post(t, client, loginURL, withCSRF(t, client, loginURL, url.Values{
		"username": {"ada"}, "password": {"correct horse battery"},
	}))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("valid login csrf %d", resp.StatusCode)
	}
	resp.Body.Close()

	home := readAll(t, get(t, client, ts.URL+"/"))
	noTok := post(t, client, ts.URL+"/logout", nil)
	if noTok.StatusCode != http.StatusForbidden {
		t.Fatalf("missing logout csrf %d", noTok.StatusCode)
	}
	noTok.Body.Close()
	bad := post(t, client, ts.URL+"/logout", url.Values{"csrf": {"not-the-token"}})
	if bad.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong logout csrf %d", bad.StatusCode)
	}
	bad.Body.Close()
	ok := post(t, client, ts.URL+"/logout", url.Values{"csrf": {csrfFrom(t, home)}})
	if ok.StatusCode != http.StatusSeeOther || ok.Header.Get("Location") != "/login" {
		t.Fatalf("valid logout csrf %d %s", ok.StatusCode, ok.Header.Get("Location"))
	}
	ok.Body.Close()
}

func withCSRF(t *testing.T, c *http.Client, pageURL string, form url.Values) url.Values {
	t.Helper()
	form.Set("csrf", csrfFrom(t, readAll(t, get(t, c, pageURL))))
	return form
}

func csrfFrom(t *testing.T, body string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("no csrf in %s", body)
	}
	rest := body[i+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end <= 0 {
		t.Fatal("csrf unterminated")
	}
	return rest[:end]
}

func sessionCookie(resp *http.Response) bool {
	for _, c := range resp.Cookies() {
		if c.Name == "spm_session" && c.HttpOnly && c.Secure && c.SameSite == http.SameSiteStrictMode {
			return true
		}
	}
	return false
}

func TestHostUnattendedOriginsExpanded(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	origins := []string{
		"${distro_id}:${distro_codename}",
		"${distro_id}:${distro_codename}-security",
		"${distro_id}ESMApps:${distro_codename}-apps-security",
		"${distro_id}ESM:${distro_codename}-infra-security",
	}
	hosts := []struct {
		name string
		os   report.OS
		want string
	}{
		{"noble", report.OS{ID: "ubuntu", VersionID: "24.04", PrettyName: "Ubuntu 24.04.4 LTS", VersionCodename: "noble"},
			"origins Ubuntu:noble, Ubuntu:noble-security, UbuntuESMApps:noble-apps-security, UbuntuESM:noble-infra-security"},
		{"oldagent", report.OS{ID: "ubuntu", VersionID: "24.04"},
			"origins Ubuntu:noble, Ubuntu:noble-security, UbuntuESMApps:noble-apps-security, UbuntuESM:noble-infra-security"},
		{"trixie", report.OS{ID: "debian", VersionID: "13"},
			"origins Debian:trixie, Debian:trixie-security, DebianESMApps:trixie-apps-security, DebianESM:trixie-infra-security"},
		{"unknown", report.OS{ID: "ubuntu", VersionID: "99.04"},
			"origins Ubuntu:${distro_codename}, Ubuntu:${distro_codename}-security"},
	}
	for _, h := range hosts {
		token, err := st.AddHost(ctx, h.name)
		if err != nil {
			t.Fatal(err)
		}
		host, err := st.Authenticate(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		rep := report.New("0.1.0~git29", time.Now().UTC())
		rep.Host.Hostname = h.name
		rep.Host.OS = h.os
		rep.Unattended = &report.Unattended{Installed: true, Enabled: true, Origins: origins}
		if err := st.SaveReport(ctx, host.ID, rep, []byte("{}"), store.Seen{}); err != nil {
			t.Fatal(err)
		}
	}
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{"username": {"ada"}, "password": {"correct horse battery"}}))
	resp.Body.Close()
	for _, h := range hosts {
		detail := readAll(t, get(t, client, ts.URL+"/hosts/"+h.name))
		if !strings.Contains(detail, h.want) {
			t.Errorf("%s: missing %q\n%s", h.name, h.want, detail)
		}
		if h.name != "unknown" && strings.Contains(detail, "${distro_") {
			t.Errorf("%s: unexpanded placeholder\n%s", h.name, detail)
		}
		if !strings.Contains(detail, "<p class=\"uu\">Unattended-upgrades: ") || !strings.Contains(detail, ".uu { overflow-wrap: anywhere; }") {
			t.Errorf("%s: missing wrapping class\n%s", h.name, detail)
		}
		if strings.Contains(detail, "<script") {
			t.Errorf("%s: has script", h.name)
		}
	}
}
