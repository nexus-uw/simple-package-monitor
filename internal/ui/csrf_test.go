package ui

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestParsePublicURL(t *testing.T) {
	host, err := ParsePublicURL("  https://spm.example.com/  ")
	if err != nil || host != "spm.example.com" {
		t.Fatalf("%q %v", host, err)
	}
	host, err = ParsePublicURL("")
	if err != nil || host != "" {
		t.Fatalf("empty %q %v", host, err)
	}
	for _, raw := range []string{
		"http://spm.example.com",
		"https://",
		"https://user:pass@spm.example.com",
		"https://spm.example.com/login",
		"https://spm.example.com?x=1",
		"https://spm.example.com#f",
		"spm.example.com",
	} {
		if _, err := ParsePublicURL(raw); err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("%q: %v", raw, err)
		}
	}
}

func TestPublicOriginAllowsProxyHost(t *testing.T) {
	ts, client := loginServer(t, "spm.example.com")
	token := loginCSRF(t, client, ts.URL)
	if code := postLogin(t, client, ts.URL, token, "spm.internal.example", "https://spm.example.com"); code != http.StatusUnauthorized {
		t.Fatalf("matching public origin %d", code)
	}
	for _, origin := range []string{"https://evil.example", "http://spm.example.com", "null"} {
		if code := postLogin(t, client, ts.URL, token, "spm.internal.example", origin); code != http.StatusForbidden {
			t.Fatalf("origin %q: %d", origin, code)
		}
	}
}

func TestOriginUsesRequestHostWhenUnset(t *testing.T) {
	ts, client := loginServer(t, "")
	token := loginCSRF(t, client, ts.URL)
	host := ts.Listener.Addr().String()
	if code := postLogin(t, client, ts.URL, token, host, "https://"+host); code != http.StatusUnauthorized {
		t.Fatalf("same host %d", code)
	}
	if code := postLogin(t, client, ts.URL, token, "spm.internal.example", "https://spm.example.com"); code != http.StatusForbidden {
		t.Fatalf("rewritten host without public url %d", code)
	}
}

func loginServer(t *testing.T, publicHost string) (*httptest.Server, *http.Client) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	u := New(st, func(string) string { return "" }, nil, publicHost)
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
	return ts, client
}

func loginCSRF(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	resp, err := c.Get(base + "/login")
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

func postLogin(t *testing.T, c *http.Client, base, token, host, origin string) int {
	t.Helper()
	form := url.Values{"csrf": {token}, "username": {"ada"}, "password": {"wrong-password-1"}}
	req, err := http.NewRequest(http.MethodPost, base+"/login", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = host
	req.Header.Set("Origin", origin)
	// The client looks up cookies by req.Host, which this test rewrites.
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
