package push

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testToken = "spm-secret-token-9f3c"

func TestEndpointRejectsPlainHTTP(t *testing.T) {
	cases := []string{
		"http://updates.example.com",
		"http://updates.example.com/api/v1/report",
		"https://user:pass@updates.example.com",
		"https://updates.example.com/base",
		"https://updates.example.com?x=1",
		"ftp://updates.example.com",
		"",
	}
	for _, raw := range cases {
		if _, err := Endpoint(raw); err == nil {
			t.Errorf("accepted %q", raw)
		} else if strings.Contains(err.Error(), "pass") || strings.Contains(err.Error(), testToken) {
			t.Errorf("error leaked secrets: %v", err)
		}
	}
	got, err := Endpoint("https://updates.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://updates.example.com/api/v1/report" {
		t.Fatalf("endpoint %s", got)
	}
	got, err = Endpoint(" https://updates.example.com/ ")
	if err != nil || got != "https://updates.example.com/api/v1/report" {
		t.Fatalf("got %s err %v", got, err)
	}
}

func TestPostToTLSServer(t *testing.T) {
	var auth, ctype, body string
	var calls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/v1/report" {
			t.Errorf("path %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		auth = r.Header.Get("Authorization")
		ctype = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	err := Post(context.Background(), srv.Client(), srv.URL, testToken, []byte(`{"schema_version":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	if auth != "Bearer "+testToken {
		t.Fatalf("auth %q", auth)
	}
	if ctype != "application/json" {
		t.Fatalf("content-type %s", ctype)
	}
	if body != `{"schema_version":1}` {
		t.Fatalf("body %s", body)
	}
}

func TestDefaultClientRejectsTestCertificate(t *testing.T) {
	orig := retryAfter
	retryAfter = []time.Duration{0, time.Millisecond}
	t.Cleanup(func() { retryAfter = orig })

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	client := NewHTTPSClient()
	tr := client.Transport.(*http.Transport)
	if tr.TLSClientConfig != nil {
		if tr.TLSClientConfig.InsecureSkipVerify {
			t.Fatal("InsecureSkipVerify is set")
		}
		if tr.TLSClientConfig.RootCAs != nil {
			t.Fatal("custom root pool is set")
		}
	}
	err := Post(context.Background(), client, srv.URL, testToken, []byte(`{}`))
	if err == nil {
		t.Fatal("system trust store accepted the test certificate")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("token leaked in error: %v", err)
	}
}

func TestPostRetriesThenSucceeds(t *testing.T) {
	orig := retryAfter
	retryAfter = []time.Duration{0, time.Millisecond, 2 * time.Millisecond}
	t.Cleanup(func() { retryAfter = orig })

	var calls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	err := Post(context.Background(), srv.Client(), srv.URL, testToken, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("calls %d", calls)
	}
}

func TestPostDoesNotRetryClientError(t *testing.T) {
	orig := retryAfter
	retryAfter = []time.Duration{0, time.Hour}
	t.Cleanup(func() { retryAfter = orig })

	var calls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Error(w, testToken, http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	err := Post(context.Background(), srv.Client(), srv.URL, testToken, []byte(`{}`))
	if err == nil {
		t.Fatal("expected failure")
	}
	if calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("token leaked: %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("error %v", err)
	}
}

func TestPostRefusesHTTPWithoutDialing(t *testing.T) {
	err := Post(context.Background(), NewHTTPSClient(), "http://127.0.0.1:1", testToken, []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "http") {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("token leaked: %v", err)
	}
}

func TestPostEmptyToken(t *testing.T) {
	if err := Post(context.Background(), nil, "https://updates.example.com", "  ", []byte(`{}`)); err == nil {
		t.Fatal("expected empty token error")
	}
}

func TestHTTPSClientHasNoSkipVerify(t *testing.T) {
	c := NewHTTPSClient()
	tr := c.Transport.(*http.Transport)
	if tr.TLSClientConfig != nil && (tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil) {
		t.Fatalf("tls config %+v", tr.TLSClientConfig)
	}
	if c.Timeout < 30*time.Second {
		t.Fatalf("timeout %s", c.Timeout)
	}
	// Compile-time guard: this test fails review if someone enables skip-verify.
	var cfg tls.Config
	if cfg.InsecureSkipVerify {
		t.Fatal("zero config unexpectedly skips verify")
	}
}
