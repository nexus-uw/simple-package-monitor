package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestTokensPage(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pwHash, err := auth.Hash("secretpassword12")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "admin", pwHash); err != nil {
		t.Fatal(err)
	}
	uid, err := st.Login(ctx, "admin", "secretpassword12")
	if err != nil {
		t.Fatal(err)
	}
	sessTok, csrf, err := st.CreateSession(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	New(st, AgentPolicy{}, nil, "spm.example.com").Mount(mux)

	// 1. Unauthenticated redirects to /login.
	req := httptest.NewRequest(http.MethodGet, "https://spm.example.com/tokens", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("expected redirect to /login, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 2. Fleet page links to /tokens.
	req = httptest.NewRequest(http.MethodGet, "https://spm.example.com/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessTok})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `href="/tokens"`) {
		t.Fatalf("expected /tokens link on fleet page, got %d", rec.Code)
	}

	// 3. GET /tokens returns 200 with Cache-Control: no-store and no <script>.
	req = httptest.NewRequest(http.MethodGet, "https://spm.example.com/tokens", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessTok})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "<script") {
		t.Fatal("unexpected <script> tag in /tokens page")
	}

	// 4. POST /tokens without CSRF -> 403.
	form := url.Values{"name": {"claude-desktop"}}
	req = httptest.NewRequest(http.MethodPost, "https://spm.example.com/tokens", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessTok})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rec.Code)
	}

	// 5. POST /tokens with CSRF creates token and shows plaintext once with no-store.
	form.Set("csrf", csrf)
	req = httptest.NewRequest(http.MethodPost, "https://spm.example.com/tokens", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://spm.example.com")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessTok})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on token create, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on POST /tokens, got %q", rec.Header().Get("Cache-Control"))
	}
	body := rec.Body.String()
	m := regexp.MustCompile(`spm_ro_[A-Za-z0-9_-]+`).FindString(body)
	if m == "" {
		t.Fatalf("expected plaintext token in response body: %s", body)
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatal("unexpected <script> tag on POST /tokens")
	}

	// 6. Subsequent GET /tokens does not show plaintext token.
	req = httptest.NewRequest(http.MethodGet, "https://spm.example.com/tokens", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessTok})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), m) {
		t.Fatal("plaintext token must not appear on subsequent GET /tokens")
	}

	// 7. POST /tokens/{id}/revoke revokes token and redirects to /tokens.
	tokens, err := st.ListAPITokens(ctx)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("expected 1 token, got %v %v", tokens, err)
	}
	revForm := url.Values{"csrf": {csrf}}
	req = httptest.NewRequest(http.MethodPost, "https://spm.example.com/tokens/1/revoke", strings.NewReader(revForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://spm.example.com")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessTok})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/tokens" {
		t.Fatalf("expected redirect to /tokens, got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := st.AuthenticateAPIToken(ctx, m, store.APITokenScopeRead); err == nil {
		t.Fatal("expected revoked token to fail authentication")
	}
}
