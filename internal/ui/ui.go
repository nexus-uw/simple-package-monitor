// Package ui is the server-rendered login shell. Fleet pages are later.
package ui

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"net/http"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

//go:embed page.html
var files embed.FS

const sessionCookie = "spm_session"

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
	mux.HandleFunc("POST /login", u.login)
	mux.HandleFunc("POST /logout", u.requireAuth(u.logout))
	mux.HandleFunc("GET /setup/{token}", u.setupForm)
	mux.HandleFunc("POST /setup/{token}", u.setup)
	mux.HandleFunc("GET /reset/{token}", u.resetForm)
	mux.HandleFunc("POST /reset/{token}", u.reset)
}

type page struct {
	Title   string
	Body    string
	Error   string
	User    string
	AskName bool
}

func (u *UI) loginForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := u.session(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	u.render(w, http.StatusOK, page{Title: "Log in"}, "login")
}

func (u *UI) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id, err := u.st.Login(r.Context(), r.Form.Get("username"), r.Form.Get("password"))
	if err != nil {
		u.render(w, http.StatusUnauthorized, page{Title: "Log in", Error: "Invalid username or password."}, "login")
		return
	}
	cookie, err := u.st.CreateSession(r.Context(), id)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.setCookie(w, sessionCookie, cookie, int(store.SessionTTL.Seconds()))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (u *UI) home(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	u.render(w, http.StatusOK, page{Title: "spm", User: sess.Name}, "home")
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
	u.render(w, http.StatusOK, page{Title: title, AskName: askName}, "password")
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
	title := "Reset password"
	if askName {
		title = "Create admin"
	}
	u.render(w, http.StatusBadRequest, page{Title: title, AskName: askName, Error: msg}, "password")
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
