package ui_test

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/server"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
	"github.com/nexus-uw/simple-package-monitor/internal/ui"
)

var codeRE = regexp.MustCompile(`Enrollment code: <code>([a-z2-7]+)</code>`)

func signedInServer(t *testing.T, publicHost string) (*httptest.Server, *http.Client, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ts := httptest.NewTLSServer(server.NewPublic(st, server.Policy{}, io.Discard, publicHost))
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{
		"username": {"ada"}, "password": {"correct horse battery"},
	}))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %d", resp.StatusCode)
	}
	return ts, client, st
}

func TestAddHostRequiresLogin(t *testing.T) {
	ts, client, _ := testServer(t)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req, err := http.NewRequest(method, ts.URL+"/hosts/new", strings.NewReader("csrf=x"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Fatalf("%s unauth %d %s", method, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestAddHostForm(t *testing.T) {
	ts, client, _ := signedInServer(t, "")
	fleet := readAll(t, get(t, client, ts.URL+"/"))
	if !strings.Contains(fleet, `href="/hosts/new"`) || !strings.Contains(fleet, "Add host") {
		t.Fatalf("fleet missing Add host link: %s", fleet)
	}
	resp := get(t, client, ts.URL+"/hosts/new")
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control %q", resp.Header.Get("Cache-Control"))
	}
	if !strings.Contains(body, `method="post" action="/hosts/new"`) || !strings.Contains(body, "Generate enrollment code") {
		t.Fatalf("form %s", body)
	}
	if csrfFrom(t, body) == "" {
		t.Fatal("empty csrf")
	}
	if strings.Contains(body, "Enrollment code:") || strings.Contains(body, "<script") {
		t.Fatalf("unexpected content %s", body)
	}
	assertColorScheme(t, body)
}

func TestAddHostCSRF(t *testing.T) {
	ts, client, _ := signedInServer(t, "")
	missing := post(t, client, ts.URL+"/hosts/new", nil)
	missing.Body.Close()
	if missing.StatusCode != http.StatusForbidden {
		t.Fatalf("missing csrf %d", missing.StatusCode)
	}
	bad := post(t, client, ts.URL+"/hosts/new", url.Values{"csrf": {"not-the-token"}})
	bad.Body.Close()
	if bad.StatusCode != http.StatusForbidden {
		t.Fatalf("bad csrf %d", bad.StatusCode)
	}
}

func TestAddHostGeneratesCode(t *testing.T) {
	ts, client, st := signedInServer(t, "")
	csrf := csrfFrom(t, readAll(t, get(t, client, ts.URL+"/hosts/new")))
	resp := post(t, client, ts.URL+"/hosts/new", url.Values{"csrf": {csrf}})
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control %q", resp.Header.Get("Cache-Control"))
	}
	m := codeRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no code %s", body)
	}
	code := m[1]
	if !strings.Contains(body, "<pre><code>") {
		t.Fatalf("no pre block %s", body)
	}
	for _, want := range []string{
		"works once and expires in 24 hours",
		"sudo install -d -m 0755 /etc/apt/keyrings",
		"https://raw.githubusercontent.com/nexus-uw/simple-package-monitor/apt-repo/spm-archive.gpg",
		`Types: deb
URIs: https://raw.githubusercontent.com/nexus-uw/simple-package-monitor/apt-repo
Suites: master
Components: main
Signed-By: /etc/apt/keyrings/spm-archive.gpg`,
		"/etc/apt/sources.list.d/spm.sources",
		"sudo apt update",
		"sudo apt install spm-agent",
		"sudo spm-agent enroll --server https://" + mustHost(t, ts.URL) + " --code " + code,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if strings.Contains(body, "http://") || strings.Contains(body, "<script") {
		t.Fatalf("insecure or scripted %s", body)
	}
	assertColorScheme(t, body)
	if _, err := st.Enroll(context.Background(), "new1", code); err != nil {
		t.Fatalf("enroll with UI code: %v", err)
	}
	if _, err := st.Enroll(context.Background(), "new2", code); err == nil {
		t.Fatal("UI code reused")
	}
	if csrfFrom(t, body) != csrf {
		t.Fatal("session csrf changed")
	}
}

func TestAddHostServerURL(t *testing.T) {
	publicHost, err := ui.ParsePublicURL("https://spm.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		publicHost string
		host       string
	}{
		{"public url", publicHost, "internal.example.invalid:8080"},
		{"request host", "", "spm.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, client, _ := signedInServer(t, tc.publicHost)
			csrf := csrfFrom(t, readAll(t, get(t, client, ts.URL+"/hosts/new")))
			req, err := http.NewRequest(http.MethodPost, ts.URL+"/hosts/new", strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Host = tc.host
			if tc.publicHost != "" {
				req.Header.Set("Origin", "https://spm.example.com")
			}
			// Attach the session cookies explicitly so the overridden Host is the only difference.
			for _, c := range client.Jar.Cookies(req.URL) {
				req.AddCookie(c)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body := readAll(t, resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("post %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
			}
			m := codeRE.FindStringSubmatch(body)
			if m == nil {
				t.Fatalf("no code %s", body)
			}
			if want := "--server https://spm.example.com --code " + m[1]; !strings.Contains(body, want) {
				t.Fatalf("missing %q in %s", want, body)
			}
			if strings.Contains(body, "internal.example.invalid") || strings.Contains(body, "http://") {
				t.Fatalf("wrong server url %s", body)
			}
		})
	}
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}
