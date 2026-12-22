package readapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/api"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

type ctxKey struct{}

// Handler serves the read-only JSON API and optional MCP endpoint.
type Handler struct {
	svc        *Service
	st         *store.Store
	limiter    *Limiter
	log        io.Writer
	publicHost string
	version    string
	mcpEnabled bool
}

// Options configures Handler.
type Options struct {
	Status     func(string) string
	Log        io.Writer
	PublicHost string
	Version    string
	MCPEnabled bool
	Limiter    *Limiter
	// FleetLatest, when set, makes version_status follow the UI's fleet-max
	// fallback instead of Status.
	FleetLatest *FleetLatestPolicy
}

// NewHandler creates a Handler backed by st.
func NewHandler(st *store.Store, opts Options) *Handler {
	log := opts.Log
	if log == nil {
		log = io.Discard
	}
	lim := opts.Limiter
	if lim == nil {
		lim = NewLimiter(defaultRatePerSec, defaultBurst)
	}
	ver := opts.Version
	if ver == "" {
		ver = "0.0.0-dev"
	}
	svc := NewService(st, opts.Status)
	if opts.FleetLatest != nil {
		svc.UseFleetLatest(*opts.FleetLatest)
	}
	return &Handler{
		svc:        svc,
		st:         st,
		limiter:    lim,
		log:        log,
		publicHost: opts.PublicHost,
		version:    ver,
		mcpEnabled: opts.MCPEnabled,
	}
}

// Service returns the underlying shared query service.
func (h *Handler) Service() *Service {
	return h.svc
}

// Mount registers the read-only JSON API routes under /api/v1/ and, when
// enabled, the Streamable HTTP MCP endpoint at /mcp.
func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET "+api.V1+"summary", h.apiRoute("GET /api/v1/summary", h.handleSummary))
	mux.HandleFunc("GET "+api.V1+"hosts", h.apiRoute("GET /api/v1/hosts", h.handleListHosts))
	mux.HandleFunc("GET "+api.V1+"hosts/{host}", h.apiRoute("GET /api/v1/hosts/{host}", h.handleGetHost))
	mux.HandleFunc("GET "+api.V1+"security/pending", h.apiRoute("GET /api/v1/security/pending", h.handlePendingSecurity))
	mux.HandleFunc("GET "+api.V1+"trends", h.apiRoute("GET /api/v1/trends", h.handleTrends))
	if h.mcpEnabled {
		mux.Handle("/mcp", h.mcpHandler())
	}
}

func (h *Handler) apiRoute(action string, fn func(http.ResponseWriter, *http.Request) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := h.authenticate(w, r)
		if !ok {
			return
		}
		if !h.limiter.Allow(tok.ID) {
			h.audit(r.Context(), tok, "api", action, "rate_limited")
			writeRateLimited(w)
			return
		}
		status := fn(w, r.WithContext(withToken(r.Context(), tok)))
		h.audit(r.Context(), tok, "api", action, status)
	}
}

func (h *Handler) handleSummary(w http.ResponseWriter, r *http.Request) string {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := h.svc.FleetSummary(ctx)
	if err != nil {
		return h.writeServiceErr(w, err)
	}
	writeJSONOK(w, out)
	return "ok"
}

func (h *Handler) handleListHosts(w http.ResponseWriter, r *http.Request) string {
	q := r.URL.Query()
	var filter HostFilter
	var err error
	if filter.Stale, err = parseOptionalBool(q.Get("stale"), "stale"); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return "bad_request"
	}
	if filter.Security, err = parseOptionalBool(q.Get("security"), "security"); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return "bad_request"
	}
	if filter.Reboot, err = parseOptionalBool(q.Get("reboot"), "reboot"); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return "bad_request"
	}
	if filter.KEV, err = parseOptionalBool(q.Get("kev"), "kev"); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return "bad_request"
	}
	if filter.Limit, err = parseOptionalInt(q.Get("limit"), "limit"); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return "bad_request"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := h.svc.ListHosts(ctx, filter)
	if err != nil {
		return h.writeServiceErr(w, err)
	}
	writeJSONOK(w, out)
	return "ok"
}

func (h *Handler) handleGetHost(w http.ResponseWriter, r *http.Request) string {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := h.svc.GetHost(ctx, r.PathValue("host"))
	if err != nil {
		return h.writeServiceErr(w, err)
	}
	writeJSONOK(w, out)
	return "ok"
}

func (h *Handler) handlePendingSecurity(w http.ResponseWriter, r *http.Request) string {
	limit, err := parseOptionalInt(r.URL.Query().Get("limit"), "limit")
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return "bad_request"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := h.svc.ListPendingSecurity(ctx, limit)
	if err != nil {
		return h.writeServiceErr(w, err)
	}
	writeJSONOK(w, out)
	return "ok"
}

func (h *Handler) handleTrends(w http.ResponseWriter, r *http.Request) string {
	q := r.URL.Query()
	days, err := parseOptionalInt(q.Get("days"), "days")
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return "bad_request"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := h.svc.GetTrends(ctx, days, q.Get("host"))
	if err != nil {
		return h.writeServiceErr(w, err)
	}
	writeJSONOK(w, out)
	return "ok"
}

func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) (store.APIToken, bool) {
	raw, ok := bearerToken(r)
	if !ok {
		writeUnauthorized(w)
		return store.APIToken{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	tok, err := h.st.AuthenticateAPIToken(ctx, raw, store.APITokenScopeRead)
	if err != nil {
		writeUnauthorized(w)
		return store.APIToken{}, false
	}
	return tok, true
}

func (h *Handler) audit(ctx context.Context, tok store.APIToken, surface, action, status string) {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := h.st.RecordAPIAudit(actx, tok.ID, tok.Name, surface, action, status); err != nil {
		fmt.Fprintf(h.log, "spm-server: api audit: %s\n", err)
	}
}

func (h *Handler) writeServiceErr(w http.ResponseWriter, err error) string {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSONErr(w, http.StatusNotFound, "not_found", "host not found")
		return "not_found"
	case errors.Is(err, store.ErrAmbiguousHost):
		writeJSONErr(w, http.StatusConflict, "ambiguous_host", "multiple hosts share that hostname; use the unique host name")
		return "bad_request"
	case errors.Is(err, ErrBadInput):
		writeJSONErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return "bad_request"
	default:
		fmt.Fprintf(h.log, "spm-server: read api: %s\n", err)
		writeJSONErr(w, http.StatusInternalServerError, "internal_error", "internal error")
		return "error"
	}
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="spm-api"`)
	writeJSONErr(w, http.StatusUnauthorized, "unauthorized",
		"A read-only API bearer token is required. Mint one with `spm-server token add --name <name> --scope read` or in the web UI at /tokens, then send it in the `Authorization: Bearer <token>` header.")
}

func writeRateLimited(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeJSONErr(w, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded; retry shortly")
}

func writeJSONOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONErr(w http.ResponseWriter, code int, errCode, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{Error: errCode, Message: msg})
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const prefix = "bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	tok := strings.TrimSpace(h[len(prefix):])
	if tok == "" || strings.Contains(tok, " ") || len(tok) > 256 {
		return "", false
	}
	return tok, true
}

func parseOptionalBool(raw, name string) (*bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return nil, fmt.Errorf("%s must be true or false", name)
	}
	return &v, nil
}

func parseOptionalInt(raw, name string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	return v, nil
}

func withToken(ctx context.Context, tok store.APIToken) context.Context {
	return context.WithValue(ctx, ctxKey{}, tok)
}

func tokenFrom(ctx context.Context) (store.APIToken, bool) {
	tok, ok := ctx.Value(ctxKey{}).(store.APIToken)
	return tok, ok
}
