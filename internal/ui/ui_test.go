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

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/server"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestSetupLoginLogoutAndCSRF(t *testing.T) {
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

	body := get(t, client, ts.URL+"/setup/"+token)
	if body.StatusCode != http.StatusOK {
		t.Fatalf("setup %d", body.StatusCode)
	}
	csrf := csrfToken(t, readAll(t, body))
	if !cookieFlag(body, "spm_csrf") {
		t.Fatal("setup csrf cookie missing HttpOnly or SameSite")
	}

	resp = post(t, client, ts.URL+"/setup/"+token, url.Values{
		"csrf": {csrf}, "username": {"ada"}, "password": {"correct horse battery"}, "confirm": {"correct horse battery"},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("setup post %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	noCSRF := post(t, client, ts.URL+"/login", url.Values{"username": {"ada"}, "password": {"correct horse battery"}})
	if noCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("login without csrf %d", noCSRF.StatusCode)
	}
	noCSRF.Body.Close()

	login := get(t, client, ts.URL+"/login")
	csrf = csrfToken(t, readAll(t, login))
	resp = post(t, client, ts.URL+"/login", url.Values{
		"csrf": {csrf}, "username": {"ada"}, "password": {"correct horse battery"},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	home := get(t, client, ts.URL+"/")
	homeBody := readAll(t, home)
	if home.StatusCode != http.StatusOK || !strings.Contains(homeBody, "Signed in as ada") {
		t.Fatalf("home %d %s", home.StatusCode, homeBody)
	}
	csrf = csrfToken(t, homeBody)
	denied := post(t, client, ts.URL+"/logout", url.Values{})
	if denied.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without csrf %d", denied.StatusCode)
	}
	denied.Body.Close()
	resp = post(t, client, ts.URL+"/logout", url.Values{"csrf": {csrf}})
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

func TestResetAndLockout(t *testing.T) {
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
	page := get(t, client, ts.URL+"/reset/"+token)
	csrf := csrfToken(t, readAll(t, page))
	resp := post(t, client, ts.URL+"/reset/"+token, url.Values{
		"csrf": {csrf}, "password": {"second-password-ok"}, "confirm": {"second-password-ok"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reset %d", resp.StatusCode)
	}
	resp.Body.Close()

	login := get(t, client, ts.URL+"/login")
	csrf = csrfToken(t, readAll(t, login))
	resp = post(t, client, ts.URL+"/login", url.Values{
		"csrf": {csrf}, "username": {"ada"}, "password": {"first-password-ok"},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password %d", resp.StatusCode)
	}
	body := readAll(t, resp)
	for i := 0; i < 4; i++ {
		csrf = csrfToken(t, body)
		resp = post(t, client, ts.URL+"/login", url.Values{
			"csrf": {csrf}, "username": {"ada"}, "password": {"still-wrong-pass"},
		})
		body = readAll(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failure %d status %d", i, resp.StatusCode)
		}
	}
	csrf = csrfToken(t, body)
	resp = post(t, client, ts.URL+"/login", url.Values{
		"csrf": {csrf}, "username": {"ada"}, "password": {"second-password-ok"},
	})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("lockout %d %s", resp.StatusCode, readAll(t, resp))
	}
	resp.Body.Close()
}

func testServer(t *testing.T) (*httptest.Server, *http.Client, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h := server.Handler(st, server.Config{InsecureCookies: true, Log: io.Discard})
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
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

func csrfToken(t *testing.T, body string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("no csrf in %s", body)
	}
	rest := body[i+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		t.Fatal("csrf unterminated")
	}
	return rest[:end]
}

func cookieFlag(resp *http.Response, name string) bool {
	for _, c := range resp.Cookies() {
		if c.Name == name && c.HttpOnly && c.SameSite == http.SameSiteStrictMode && !c.Secure {
			return true
		}
	}
	return false
}
