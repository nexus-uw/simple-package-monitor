// Package ui is the server-rendered login shell. Fleet pages are later.
package ui

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/lifecycle"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

//go:embed page.html
var files embed.FS

const sessionCookie = "spm_session"

// UI serves login, logout, and the one-time password pages.
type UI struct {
	st         *store.Store
	tmpl       *template.Template
	agents     AgentPolicy
	log        io.Writer
	now        func() time.Time
	locks      *gate
	publicHost string
}

// New parses templates. Session cookies are always Secure.
// agents decides when an agent version is outdated or unsupported.
// publicHost is the browser host from SPM_PUBLIC_URL. Empty uses the request Host.
func New(st *store.Store, agents AgentPolicy, log io.Writer, publicHost string) *UI {
	if log == nil {
		log = io.Discard
	}
	u := &UI{
		st:         st,
		tmpl:       template.Must(template.ParseFS(files, "page.html")),
		agents:     agents,
		log:        log,
		now:        time.Now,
		publicHost: publicHost,
	}
	u.locks = newGate(func() time.Time { return u.now() })
	return u
}

// Mount registers the UI routes. API routes are not registered here.
func (u *UI) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", u.requireAuth(u.home))
	mux.HandleFunc("GET /hosts/new", u.requireAuth(u.addHostForm))
	mux.HandleFunc("POST /hosts/new", u.requireAuth(u.csrfSession(u.addHost)))
	mux.HandleFunc("GET /hosts/{name}", u.requireAuth(u.host))
	mux.HandleFunc("POST /hosts/{name}/revoke", u.requireAuth(u.csrfSession(u.revoke)))
	mux.HandleFunc("GET /tokens", u.requireAuth(u.tokensPage))
	mux.HandleFunc("POST /tokens", u.requireAuth(u.csrfSession(u.createToken)))
	mux.HandleFunc("POST /tokens/{id}/revoke", u.requireAuth(u.csrfSession(u.revokeToken)))
	mux.HandleFunc("GET /login", u.loginForm)
	mux.HandleFunc("POST /login", u.csrfAnon(u.login))
	mux.HandleFunc("POST /logout", u.requireAuth(u.csrfSession(u.logout)))
	mux.HandleFunc("GET /setup/{token}", u.setupForm)
	mux.HandleFunc("POST /setup/{token}", u.csrfAnon(u.setup))
	mux.HandleFunc("GET /reset/{token}", u.resetForm)
	mux.HandleFunc("POST /reset/{token}", u.csrfAnon(u.reset))
}

type page struct {
	Title         string
	Body          string
	Error         string
	User          string
	AskName       bool
	CSRF          string
	Rows          []Row
	Agents        AgentSummary
	Host          HostPage
	Trend         Trend
	Code          string
	Blurb         string
	KEVBanner     string
	RiskSummary   []RiskSummaryItem
	Tokens        []TokenRow
	NewToken      string
	NewTokenName  string
	NewTokenScope string
}

func (u *UI) loginForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := u.session(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	tok, err := u.issueCSRF(w)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.render(w, http.StatusOK, page{Title: "Log in", CSRF: tok}, "login")
}

func (u *UI) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.Form.Get("username"))
	ip := clientIP(r)
	cleared, err := u.st.LoginCleared(r.Context(), name)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.locks.noteClear(name, cleared)
	if u.locks.blocked(u.locks.users, name) || u.locks.blocked(u.locks.ips, ip) {
		u.badLogin(w)
		return
	}
	id, err := u.st.Login(r.Context(), name, r.Form.Get("password"))
	if err != nil {
		if !errors.Is(err, store.ErrBadPassword) {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if u.locks.fail(u.locks.users, name, userFailLimit) {
			fmt.Fprintf(u.log, "spm-server: login locked for %s\n", oneLine(name))
		}
		if u.locks.fail(u.locks.ips, ip, ipFailLimit) {
			fmt.Fprintf(u.log, "spm-server: login locked for client %s\n", oneLine(ip))
		}
		u.badLogin(w)
		return
	}
	u.locks.reset(u.locks.users, name)
	u.locks.reset(u.locks.ips, ip)
	cookie, _, err := u.st.CreateSession(r.Context(), id)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.setCookie(w, sessionCookie, cookie, int(store.SessionTTL.Seconds()))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (u *UI) badLogin(w http.ResponseWriter) {
	tok, _ := u.issueCSRF(w)
	u.render(w, http.StatusUnauthorized, page{Title: "Log in", CSRF: tok, Error: "Invalid username or password."}, "login")
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	if s == "" {
		return "-"
	}
	return s
}

func (u *UI) home(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	hosts, err := u.st.ListFleet(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	if u.now != nil {
		now = u.now()
	}
	trend, err := u.loadTrend(r.Context(), "", now)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	latest := u.agents.EffectiveLatest(fleetAgentVersions(hosts))
	rows := BuildFleet(hosts, now, u.agents, latest)
	u.render(w, http.StatusOK, page{
		Title:       "Fleet",
		User:        sess.Name,
		CSRF:        sess.CSRF,
		Rows:        rows,
		Agents:      agentSummary(rows, latest),
		Trend:       trend,
		KEVBanner:   KEVBanner(rows),
		RiskSummary: BuildRiskSummary(rows),
	}, "home")
}

func (u *UI) host(w http.ResponseWriter, r *http.Request) {
	view, err := u.st.HostViewByName(r.Context(), r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	if u.now != nil {
		now = u.now()
	}
	pageHost := HostPage{
		Name:         view.Name,
		DisplayName:  view.Name,
		OS:           view.OS,
		Arch:         view.Arch,
		AgentVersion: view.AgentVersion,
		Reported:     view.Reported,
		Reboot:       view.Reboot,
		ErrorCount:   view.ErrorCount,
		HostType:     HostTypeLabel(view.Environment, view.Virtualization),
	}
	if view.Hostname != "" {
		pageHost.DisplayName = view.Hostname
	}
	if !view.Reported {
		pageHost.LastReport = "never"
	} else {
		pageHost.LastReport = relative(now.Sub(view.LastSeen))
		if !view.LastSeen.After(now.Add(-store.StaleAfter)) {
			pageHost.Stale = true
		}
		if view.AgentVersion != "" {
			latest, err := u.latestForHost(r, view.AgentVersion)
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			pageHost.AgentStatus = u.agents.status(view.AgentVersion, latest)
			pageHost.AgentBadge = agentBadge(pageHost.AgentStatus, latest)
			if pageHost.AgentStatus != "" {
				pageHost.LatestAgentVersion = latest
			}
		}
	}
	pageHost.Unattended = unattendedText(view)
	if view.Reported {
		pageHost.Lifecycle = LifecycleBadge(view.OSInfo, now)
	}
	groups := map[string]bool{}
	for _, p := range view.Packages {
		holdReason := report.EffectiveHoldReason(p.Installed, p.HeldBack, p.HoldReason)
		groups[pkgGroupLabel(holdReason)] = true
	}
	pageHost.ShowPkgGroups = len(groups) > 1
	lastGroup := ""
	for _, p := range view.Packages {
		holdReason := report.EffectiveHoldReason(p.Installed, p.HeldBack, p.HoldReason)
		sec := "no"
		actionableSec := p.Security && p.Installed != ""
		if actionableSec {
			sec = "yes"
		}
		hp := HostPkg{
			Name:       p.Name,
			Installed:  p.Installed,
			Candidate:  p.Candidate,
			Security:   sec,
			HoldReason: holdReason,
			HoldBadge:  holdBadge(holdReason),
		}
		if pageHost.ShowPkgGroups {
			g := pkgGroupLabel(holdReason)
			if g != lastGroup {
				hp.GroupStart = g
				lastGroup = g
			}
		}
		if actionableSec && !p.Checked.IsZero() {
			hp.Severity = SeverityBadge(p.Severity)
			hp.CVEs = CVELinks(p.CVEs)
			if p.KEV {
				hp.KEV = true
				hp.KEVBadge = kevBadge(1)
			}
		}
		pageHost.Packages = append(pageHost.Packages, hp)
	}
	pageHost.RiskBanner = buildHostRiskBanner(pageHost)
	trend, err := u.loadTrend(r.Context(), view.Name, now)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.render(w, http.StatusOK, page{
		Title: pageHost.DisplayName,
		CSRF:  sessionFrom(r.Context()).CSRF,
		Host:  pageHost,
		Trend: trend,
	}, "host")
}

// expandOrigins fills in the ${distro_id} and ${distro_codename}
// placeholders that agents store verbatim from apt-config dump, using the
// host's OS info. Older agents do not send a codename, so it is looked up
// from the OS id and version. Placeholders that cannot be resolved are left
// as they are, and duplicates created by expansion are dropped.
func expandOrigins(origins []string, os store.OSInfo) []string {
	out := make([]string, 0, len(origins))
	seen := map[string]struct{}{}
	for _, o := range origins {
		o = lifecycle.ExpandDistroVars(o, os.OSID, os.OSVersionID, os.OSCodename)
		if _, ok := seen[o]; ok {
			continue
		}
		seen[o] = struct{}{}
		out = append(out, o)
	}
	return out
}

// latestForHost returns the effective latest agent version for the host page.
// When the policy is not explicit, it also looks at every host in the fleet.
func (u *UI) latestForHost(r *http.Request, version string) (string, error) {
	reported := []string{version}
	if !u.agents.LatestExplicit {
		hosts, err := u.st.ListFleet(r.Context())
		if err != nil {
			return "", err
		}
		reported = append(reported, fleetAgentVersions(hosts)...)
	}
	return u.agents.EffectiveLatest(reported), nil
}

func unattendedText(v store.HostView) string {
	if !v.UUKnown {
		return "not reported"
	}
	if !v.UUInstalled {
		return "not installed"
	}
	if !v.UUEnabled {
		return "installed, off"
	}
	reboot := "no"
	if v.UUReboot {
		reboot = "yes"
	}
	text := "enabled, automatic reboot " + reboot
	if v.UUOrigins != "" {
		origins := expandOrigins(strings.Split(v.UUOrigins, "\n"), v.OSInfo)
		text += ", origins " + strings.Join(origins, ", ")
	}
	return text
}

func (u *UI) loadTrend(ctx context.Context, hostName string, now time.Time) (Trend, error) {
	since := now.UTC().AddDate(0, 0, -(trendDays - 1))
	days, err := u.st.TrendDays(ctx, since, hostName)
	if err != nil {
		return Trend{}, err
	}
	samples, open, err := u.st.SecurityPatchTimes(ctx, since, hostName)
	if err != nil {
		return Trend{}, err
	}
	return BuildTrend(days, samples, open), nil
}

func (u *UI) revoke(w http.ResponseWriter, r *http.Request) {
	if r.Form.Get("confirm") != "yes" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	err := u.st.RevokeHost(r.Context(), r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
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
	tok, err := u.issueCSRF(w)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.render(w, http.StatusOK, page{Title: title, AskName: askName, CSRF: tok}, "password")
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
	tok, _ := u.issueCSRF(w)
	u.render(w, http.StatusBadRequest, page{Title: title, AskName: askName, CSRF: tok, Error: msg}, "password")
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
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (u *UI) render(w http.ResponseWriter, code int, p page, name string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = u.tmpl.ExecuteTemplate(w, name, p)
}
