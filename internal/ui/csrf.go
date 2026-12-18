package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const csrfCookie = "spm_csrf"

func (u *UI) csrfAnon(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !u.originOK(r) || !u.anonCSRF(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (u *UI) csrfSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !u.originOK(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !tokenEqual(sessionFrom(r.Context()).CSRF, r.Form.Get("csrf")) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (u *UI) anonCSRF(r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	c, err := r.Cookie(csrfCookie)
	if err != nil {
		return false
	}
	return tokenEqual(c.Value, r.Form.Get("csrf"))
}

func (u *UI) issueCSRF(w http.ResponseWriter) (string, error) {
	token, err := newCSRF()
	if err != nil {
		return "", err
	}
	u.setCookie(w, csrfCookie, token, int((30 * time.Minute).Seconds()))
	return token, nil
}

func (u *UI) originOK(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	if u.publicHost != "" {
		return strings.EqualFold(parsed.Scheme, "https") && strings.EqualFold(parsed.Host, u.publicHost)
	}
	return strings.EqualFold(parsed.Host, r.Host)
}

// ParsePublicURL checks SPM_PUBLIC_URL. An empty value means unset.
// A set value must be https, with a host, and no user, query, fragment, or path.
func ParsePublicURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") || !strings.EqualFold(parsed.Scheme, "https") {
		return "", errors.New("SPM_PUBLIC_URL must be an https URL with a host and no user, query, fragment, or path")
	}
	return parsed.Host, nil
}

func tokenEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func newCSRF() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
