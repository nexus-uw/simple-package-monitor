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

func TestTokensPageEnrollScope(t *testing.T) {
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

	post := func(form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf", csrf)
		req := httptest.NewRequest(http.MethodPost, "https://spm.example.com/tokens", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://spm.example.com")
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessTok})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec := post(url.Values{"name": {"builder"}, "scope": {"enroll"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create enroll token: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	plain := regexp.MustCompile(`spm_enroll_[A-Za-z0-9_-]+`).FindString(body)
	if plain == "" || !strings.Contains(body, "Created enrollment-key token") {
		t.Fatalf("expected enrollment-key token in response: %s", body)
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatal("unexpected <script> tag")
	}
	if _, err := st.AuthenticateAPIToken(ctx, plain, store.APITokenScopeEnroll); err != nil {
		t.Fatalf("created token does not authenticate for enroll: %v", err)
	}

	rec = post(url.Values{"name": {"bad"}, "scope": {"admin"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad scope: %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "https://spm.example.com/tokens", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessTok})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	list := rec.Body.String()
	if !strings.Contains(list, "<td>builder</td>") || !strings.Contains(list, "<td>enroll</td>") || !strings.Contains(list, `name="scope"`) {
		t.Fatalf("token list does not show the enroll scope: %s", list)
	}
	if strings.Contains(list, plain) {
		t.Fatal("plaintext token shown again")
	}
}
