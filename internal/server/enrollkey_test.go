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

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

type enrollKeyResp struct {
	Hostname  string `json:"hostname"`
	Code      string `json:"code"`
	ExpiresAt string `json:"expires_at"`
}

func doReq(t *testing.T, h http.Handler, method, path, bearer, body string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEnrollKeyAPIScopes(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var logs bytes.Buffer
	h := NewWithOptions(st, Policy{}, &logs, "", true)

	readTok, _, err := st.CreateAPIToken(ctx, "reader", store.APITokenScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	enrollTok, _, err := st.CreateAPIToken(ctx, "builder", store.APITokenScopeEnroll)
	if err != nil {
		t.Fatal(err)
	}

	// No token and garbage token.
	for _, tok := range []string{"", "spm_enroll_nope"} {
		if rec := doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", tok, `{"hostname":"web9"}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d", tok, rec.Code)
		}
	}
	// Read token cannot mint.
	rec := doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", readTok, `{"hostname":"web9"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("read token mint: %d %s", rec.Code, rec.Body.String())
	}
	// Enroll token cannot use the read API or /mcp.
	for _, path := range []string{"/api/v1/summary", "/api/v1/hosts", "/api/v1/hosts/web9", "/api/v1/security/pending", "/api/v1/trends"} {
		if rec := doReq(t, h, http.MethodGet, path, enrollTok, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("enroll token on %s: %d", path, rec.Code)
		}
	}
	rec = doReq(t, h, http.MethodPost, "/mcp", enrollTok, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("enroll token on /mcp: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h, http.MethodGet, "/api/v1/summary", readTok, ""); rec.Code != http.StatusOK {
		t.Fatalf("read token on summary: %d", rec.Code)
	}

	// Mint succeeds with the enroll token.
	rec = doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", enrollTok, `{"hostname":"web9"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control %q", rec.Header().Get("Cache-Control"))
	}
	var out enrollKeyResp
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Code == "" || out.Hostname != "web9" || out.ExpiresAt == "" {
		t.Fatalf("mint body %s %v", rec.Body.String(), err)
	}
	if strings.Contains(logs.String(), out.Code) || strings.Contains(logs.String(), enrollTok) || strings.Contains(logs.String(), readTok) {
		t.Fatal("secret logged")
	}

	// Missing hostname, bad hostname, unknown field.
	if rec := doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", enrollTok, `{}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing hostname: %d", rec.Code)
	}
	if rec := doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", enrollTok, `{"hostname":"bad name"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad hostname: %d", rec.Code)
	}
	if rec := doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", enrollTok, `{"hostname":"x","replace":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", rec.Code)
	}

	// Redeem through the existing enroll endpoint; bound to web9; single use.
	if rec := doReq(t, h, http.MethodPost, "/api/v1/enroll", "", `{"name":"other","code":"`+out.Code+`"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("redeem with other name: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "/api/v1/enroll", "", `{"name":"web9","code":"`+out.Code+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("redeem: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h, http.MethodPost, "/api/v1/enroll", "", `{"name":"web9","code":"`+out.Code+`"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("second redeem: %d", rec.Code)
	}

	// Existing hostname: mint refused, host untouched.
	rec = doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", enrollTok, `{"hostname":"web9"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("mint existing: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("conflict cache-control %q", rec.Header().Get("Cache-Control"))
	}

	// Revoked enroll token cannot mint.
	if err := st.RevokeAPIToken(ctx, "builder"); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", enrollTok, `{"hostname":"web10"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token mint: %d", rec.Code)
	}
}

func TestEnrollKeyAPIRateLimit(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := New(st, Policy{}, io.Discard)
	enrollTok, _, err := st.CreateAPIToken(ctx, "builder", store.APITokenScopeEnroll)
	if err != nil {
		t.Fatal(err)
	}
	limited := false
	for i := 0; i < 40; i++ {
		rec := doReq(t, h, http.MethodPost, "/api/v1/enroll-keys", enrollTok, `{}`)
		if rec.Code == http.StatusTooManyRequests {
			limited = true
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Retry-After") == "" {
				t.Fatalf("429 headers %v", rec.Header())
			}
			break
		}
	}
	if !limited {
		t.Fatal("mint endpoint was not rate limited")
	}
}
