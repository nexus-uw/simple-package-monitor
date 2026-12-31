package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

const enrollKeyAction = "POST /api/v1/enroll-keys"

// enrollKey mints a single-use, hostname-bound enrollment key.
// Only an API token with scope "enroll" is accepted. The key and the bearer
// token are never logged.
func (s *srv) enrollKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	raw, ok := bearer(r)
	if !ok {
		s.auditEnrollKey(r, store.APIToken{}, "unauthorized")
		writeEnrollKeyUnauthorized(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	tok, err := s.st.AuthenticateAPIToken(ctx, raw, store.APITokenScopeEnroll)
	cancel()
	if err != nil {
		s.auditEnrollKey(r, store.APIToken{}, "unauthorized")
		writeEnrollKeyUnauthorized(w)
		return
	}
	if !s.enrollLimiter.Allow(tok.ID) {
		s.auditEnrollKey(r, tok, "rate_limited")
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, "rate limit exceeded; retry shortly")
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !isJSON(ct) {
		s.auditEnrollKey(r, tok, "bad_request")
		writeJSON(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	body, err := readLimit(w, r.Body, maxEnrollBytes)
	if err != nil {
		s.auditEnrollKey(r, tok, "bad_request")
		writeReadErr(w, err)
		return
	}
	var req struct {
		Hostname string `json:"hostname"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.auditEnrollKey(r, tok, "bad_request")
		writeJSON(w, http.StatusBadRequest, "invalid json")
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		s.auditEnrollKey(r, tok, "bad_request")
		writeJSON(w, http.StatusBadRequest, "invalid json")
		return
	}
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		s.auditEnrollKey(r, tok, "bad_request")
		writeJSON(w, http.StatusUnprocessableEntity, "hostname is required")
		return
	}
	ctx, cancel = context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	code, exp, err := s.st.CreateBoundEnrollCode(ctx, hostname)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrExists):
			s.auditEnrollKey(r, tok, "conflict")
			writeJSON(w, http.StatusConflict, "host already exists")
		case errors.Is(err, store.ErrBadName):
			s.auditEnrollKey(r, tok, "bad_request")
			writeJSON(w, http.StatusUnprocessableEntity, "invalid host name")
		default:
			s.auditEnrollKey(r, tok, "error")
			fmt.Fprintf(s.log, "spm-server: enroll key: %s\n", err)
			writeJSON(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	s.auditEnrollKey(r, tok, "ok")
	fmt.Fprintf(s.log, "spm-server: enrollment key created for %s by token %s\n", hostname, tok.Name)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(struct {
		Hostname  string `json:"hostname"`
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
	}{Hostname: hostname, Code: code, ExpiresAt: exp.Format(time.RFC3339)})
}

func (s *srv) auditEnrollKey(r *http.Request, tok store.APIToken, status string) {
	name := tok.Name
	if name == "" {
		name = "-"
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.st.RecordAPIAudit(ctx, tok.ID, name, "enroll", enrollKeyAction, status); err != nil {
		fmt.Fprintf(s.log, "spm-server: api audit: %s\n", err)
	}
}

func writeEnrollKeyUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="spm-enroll"`)
	writeJSON(w, http.StatusUnauthorized, "unauthorized")
}
