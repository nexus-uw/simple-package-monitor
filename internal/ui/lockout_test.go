package ui

import (
	"bytes"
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
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestLoginLockout(t *testing.T) {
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
	var logs bytes.Buffer
	u := New(st, func(string) string { return "" }, &logs, "")
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cur := start
	u.now = func() time.Time { return cur }

	mux := http.NewServeMux()
	u.Mount(mux)
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	loginURL := ts.URL + "/login"

	for i := 1; i < userFailLimit; i++ {
		body, code := loginPost(t, client, loginURL, "ada", "wrong-password-1")
		if code != http.StatusUnauthorized || !strings.Contains(body, "Invalid username or password.") || strings.Contains(strings.ToLower(body), "locked") {
			t.Fatalf("failure %d: %d %s", i, code, body)
		}
	}
	if strings.Contains(logs.String(), "login locked") {
		t.Fatalf("locked before %d failures: %s", userFailLimit, logs.String())
	}
	if body, code := loginPost(t, client, loginURL, "ada", "wrong-password-1"); code != http.StatusUnauthorized || !strings.Contains(body, "Invalid username or password.") {
		t.Fatalf("failure %d: %d %s", userFailLimit, code, body)
	}
	if !strings.Contains(logs.String(), "login locked for ada") || strings.Contains(logs.String(), "correct horse") {
		t.Fatalf("log %q", logs.String())
	}
	if body, code := loginPost(t, client, loginURL, "ada", "correct horse battery"); code != http.StatusUnauthorized || !strings.Contains(body, "Invalid username or password.") {
		t.Fatalf("locked correct password %d %s", code, body)
	}
	cur = start.Add(loginLock - time.Second)
	if _, code := loginPost(t, client, loginURL, "ada", "correct horse battery"); code != http.StatusUnauthorized {
		t.Fatalf("still locked %d", code)
	}
	cur = start.Add(loginLock)
	if _, code := loginPost(t, client, loginURL, "ada", "correct horse battery"); code != http.StatusSeeOther {
		t.Fatalf("expired lock %d", code)
	}
	client.Jar.SetCookies(mustURL(t, ts.URL), []*http.Cookie{{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
	}})

	for i := 0; i < userFailLimit; i++ {
		if _, code := loginPost(t, client, loginURL, "ada", "wrong-password-1"); code != http.StatusUnauthorized {
			t.Fatalf("relock %d", code)
		}
	}
	if err := st.ClearLoginLock(ctx, "ada"); err != nil {
		t.Fatal(err)
	}
	if _, code := loginPost(t, client, loginURL, "ada", "correct horse battery"); code != http.StatusSeeOther {
		t.Fatalf("cleared lock %d", code)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestIPLockIsLooser(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := newGate(func() time.Time { return now })
	for i := 0; i < ipFailLimit-1; i++ {
		if g.fail(g.ips, "203.0.113.5", ipFailLimit) {
			t.Fatalf("locked at %d", i+1)
		}
	}
	if g.blocked(g.ips, "203.0.113.5") {
		t.Fatal("locked before the looser limit")
	}
	if !g.fail(g.ips, "203.0.113.5", ipFailLimit) || !g.blocked(g.ips, "203.0.113.5") {
		t.Fatal("ip should lock at the higher limit")
	}
	now = now.Add(loginLock)
	if g.blocked(g.ips, "203.0.113.5") {
		t.Fatal("ip lock should expire")
	}
}

func loginPost(t *testing.T, c *http.Client, loginURL, user, password string) (string, int) {
	t.Helper()
	form := url.Values{"username": {user}, "password": {password}}
	form.Set("csrf", csrfValue(t, c, loginURL))
	resp, err := c.PostForm(loginURL, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), resp.StatusCode
}

func csrfValue(t *testing.T, c *http.Client, pageURL string) string {
	t.Helper()
	resp, err := c.Get(pageURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	const marker = `name="csrf" value="`
	i := strings.Index(string(b), marker)
	if i < 0 {
		t.Fatalf("no csrf in %s", b)
	}
	rest := string(b)[i+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end <= 0 {
		t.Fatal("csrf unterminated")
	}
	return rest[:end]
}
