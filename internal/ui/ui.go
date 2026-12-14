// Package ui is the server-rendered login shell. Fleet pages are later.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

//go:embed page.html
var files embed.FS

const (
	sessionCookie = "spm_session"
	csrfCookie    = "spm_csrf"
)

// UI serves login, logout, and the one-time password pages.
type UI struct {
	st       *store.Store
	tmpl     *template.Template
	insecure bool
}

// New parses templates. insecureCookies omits the Secure flag for plain HTTP tests.
func New(st *store.Store, insecureCookies bool) *UI {
	return &UI{
		st:       st,
		tmpl:     template.Must(template.ParseFS(files, "page.html")),
		insecure: insecureCookies,
	}
}

// Mount registers the UI routes. API routes are not registered here.
func (u *UI) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", u.requireAuth(u.home))
	mux.HandleFunc("GET /login", u.loginForm)
	mux.HandleFunc("POST /login", u.csrfAnon(u.login))
	mux.HandleFunc("POST /logout", u.requireAuth(u.csrfSession(u.logout)))
	mux.HandleFunc("GET /setup/{token}", u.setupForm)
	mux.HandleFunc("POST /setup/{token}", u.csrfAnon(u.setup))
	mux.HandleFunc("GET /reset/{token}", u.resetForm)
	mux.HandleFunc("POST /reset/{token}", u.csrfAnon(u.reset))
}

type page struct {
	Title   string
	Body    string
	Error   string
	CSRF    string
	User    string
	AskName bool
}

func (u *UI) loginForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := u.session(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	csrf, err := u.issueCSRF(w)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.render(w, http.StatusOK, page{Title: "Log in", Body: "login-body", CSRF: csrf}, "login")
}

func (u *UI) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id, err := u.st.Login(r.Context(), r.Form.Get("username"), r.Form.Get("password"))
	if errors.Is(err, store.ErrLocked) {
		u.render(w, http.StatusTooManyRequests, page{Title: "Log in", Body: "login-body", Error: "Too many attempts. Try again later."}, "login")
		return
	}
	if err != nil {
		csrf, _ := u.issueCSRF(w)
		u.render(w, http.StatusUnauthorized, page{Title: "Log in", Body: "login-body", CSRF: csrf, Error: "Invalid username or password."}, "login")
		return
	}
	cookie, _, err := u.st.CreateSession(r.Context(), id)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.setCookie(w, sessionCookie, cookie, int(store.SessionTTL.Seconds()))
	u.setCookie(w, csrfCookie, "", -1)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (u *UI) home(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	u.render(w, http.StatusOK, page{Title: "spm", Body: "home-body", User: sess.Name, CSRF: sess.CSRF}, "home")
}

func (u *UI) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = u.st.DeleteSession(r.Context(), c.Value)
	}
	u.setCookie(w, sessionCookie, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (u *UI) setupForm(w http.ResponseWriter, r *http.Request) {
	u.passwordForm(w, r, "Create admin", true)
}

func (u *UI) resetForm(w http.ResponseWriter, r *http.Request) {
	u.passwordForm(w, r, "Reset password", false)
}

func (u *UI) passwordForm(w http.ResponseWriter, r *http.Request, title string, askName bool) {
	csrf, err := u.issueCSRF(w)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.render(w, http.StatusOK, page{Title: title, Body: "password-body", CSRF: csrf, AskName: askName}, "password")
}

func (u *UI) setup(w http.ResponseWriter, r *http.Request) {
	u.savePassword(w, r, true, func(ctx context.Context, name, hash string) error {
		return u.st.RedeemSetup(ctx, r.PathValue("token"), name, hash)
	})
}

func (u *UI) reset(w http.ResponseWriter, r *http.Request) {
	u.savePassword(w, r, false, func(ctx context.Context, _, hash string) error {
		return u.st.RedeemReset(ctx, r.PathValue("token"), hash)
	})
}

func (u *UI) savePassword(w http.ResponseWriter, r *http.Request, askName bool, save func(context.Context, string, string) error) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	password := r.Form.Get("password")
	if password != r.Form.Get("confirm") {
		u.again(w, "Passwords do not match.", askName)
		return
	}
	if err := auth.AcceptPassword(password); err != nil {
		u.again(w, err.Error(), askName)
		return
	}
	hash, err := auth.Hash(password)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	name := r.Form.Get("username")
	if err := save(r.Context(), name, hash); err != nil {
		if errors.Is(err, store.ErrBadCode) || errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		u.again(w, err.Error(), askName)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (u *UI) again(w http.ResponseWriter, msg string, askName bool) {
	csrf, _ := u.issueCSRF(w)
	title := "Reset password"
	if askName {
		title = "Create admin"
	}
	u.render(w, http.StatusBadRequest, page{Title: title, Body: "password-body", CSRF: csrf, AskName: askName, Error: msg}, "password")
}

func (u *UI) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := u.session(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, sess)))
	}
}

func (u *UI) csrfAnon(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		c, err := r.Cookie(csrfCookie)
		if err != nil || !tokenEqual(c.Value, r.Form.Get("csrf")) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (u *UI) csrfSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		sess := sessionFrom(r.Context())
		if !tokenEqual(sess.CSRF, r.Form.Get("csrf")) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

type sessionKey struct{}

func sessionFrom(ctx context.Context) store.Session {
	sess, _ := ctx.Value(sessionKey{}).(store.Session)
	return sess
}

func (u *UI) session(r *http.Request) (store.Session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return store.Session{}, false
	}
	sess, err := u.st.LookupSession(r.Context(), c.Value)
	if err != nil {
		return store.Session{}, false
	}
	return sess, true
}

func (u *UI) issueCSRF(w http.ResponseWriter) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", err
	}
	u.setCookie(w, csrfCookie, token, int((30 * time.Minute).Seconds()))
	return token, nil
}

func (u *UI) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !u.insecure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (u *UI) render(w http.ResponseWriter, code int, p page, name string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = u.tmpl.ExecuteTemplate(w, name, p)
}

func tokenEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func newToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
