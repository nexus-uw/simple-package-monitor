// Package server is the plain-HTTP API for spm-server.
// TLS is terminated by a reverse proxy. This package stores reports and
// enrolls hosts. It does not serve HTML.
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

	"github.com/nexus-uw/simple-package-monitor/internal/api"
	"github.com/nexus-uw/simple-package-monitor/internal/buildinfo"
	"github.com/nexus-uw/simple-package-monitor/internal/push"
	"github.com/nexus-uw/simple-package-monitor/internal/readapi"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
	"github.com/nexus-uw/simple-package-monitor/internal/ui"
)

// MaxReportBytes is the largest accepted report body.
const MaxReportBytes = 1 << 20

const maxEnrollBytes = 4 << 10

// New returns the HTTP handler. log receives operational lines and no secrets.
// Session cookies are always Secure.
func New(st *store.Store, pol Policy, log io.Writer) http.Handler {
	return NewPublic(st, pol, log, "")
}

// NewPublic is New with the browser host from SPM_PUBLIC_URL.
// An empty publicHost compares CSRF Origin to the request Host.
func NewPublic(st *store.Store, pol Policy, log io.Writer, publicHost string) http.Handler {
	return NewWithOptions(st, pol, log, publicHost, false)
}

// NewWithOptions is NewPublic with optional MCP endpoint mounting.
func NewWithOptions(st *store.Store, pol Policy, log io.Writer, publicHost string, mcpEnabled bool) http.Handler {
	if log == nil {
		log = io.Discard
	}
	s := &srv{st: st, pol: pol, log: log, enrollLimiter: readapi.NewLimiter(0, 0)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST "+api.V1+"report", s.report)
	mux.HandleFunc("POST "+api.V1+"enroll", s.enroll)
	mux.HandleFunc("POST "+api.V1+"enroll-keys", s.enrollKey)
	statusFn := func(version string) string {
		label, err := Status(version, pol)
		if err != nil {
			return ""
		}
		return label
	}
	readapi.NewHandler(st, readapi.Options{
		Status:     statusFn,
		Log:        log,
		PublicHost: publicHost,
		Version:    buildinfo.Version,
		MCPEnabled: mcpEnabled,
		FleetLatest: &readapi.FleetLatestPolicy{
			Latest:         pol.Latest,
			Min:            pol.Min,
			LatestExplicit: pol.LatestExplicit,
		},
	}).Mount(mux)
	ui.New(st, ui.AgentPolicy{
		Latest:         pol.Latest,
		Min:            pol.Min,
		LatestExplicit: pol.LatestExplicit,
	}, log, publicHost).Mount(mux)
	return mux
}

type srv struct {
	st  *store.Store
	pol Policy
	log io.Writer
	// enrollLimiter rate-limits enrollment-key minting per API token, with
	// the same limits as the read API.
	enrollLimiter *readapi.Limiter
}

func (s *srv) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	if err := s.st.Ping(ctx); err != nil {
		fmt.Fprintf(s.log, "spm-server: healthz: %s\n", err)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func (s *srv) report(w http.ResponseWriter, r *http.Request) {
	token, ok := bearer(r)
	if !ok {
		fmt.Fprintf(s.log, "spm-server: report rejected: unauthorized\n")
		writeJSON(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	host, err := s.st.Authenticate(ctx, token)
	if err != nil {
		fmt.Fprintf(s.log, "spm-server: report rejected: unauthorized\n")
		writeJSON(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !isJSON(ct) {
		writeJSON(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	body, err := readLimit(w, r.Body, MaxReportBytes)
	if err != nil {
		writeReadErr(w, err)
		return
	}
	rep, err := decodeReport(body)
	if err != nil {
		var vErr *validationError
		if errors.As(err, &vErr) {
			s.writeVersion(w, r.Header.Get("User-Agent"), rep.AgentVersion)
			writeJSON(w, http.StatusUnprocessableEntity, vErr.Error())
			return
		}
		writeJSON(w, http.StatusBadRequest, "invalid json")
		return
	}
	s.writeVersion(w, r.Header.Get("User-Agent"), rep.AgentVersion)
	seen := seenFromUA(r.Header.Get("User-Agent"))
	if err := s.st.SaveReport(ctx, host.ID, rep, body, seen); err != nil {
		fmt.Fprintf(s.log, "spm-server: store report for %s: %s\n", host.Name, err)
		writeJSON(w, http.StatusInternalServerError, "internal error")
		return
	}
	fmt.Fprintf(s.log, "spm-server: stored report for %s\n", host.Name)
	w.WriteHeader(http.StatusAccepted)
}

func (s *srv) enroll(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); ct != "" && !isJSON(ct) {
		writeJSON(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	body, err := readLimit(w, r.Body, maxEnrollBytes)
	if err != nil {
		writeReadErr(w, err)
		return
	}
	var req struct {
		Name string `json:"name"`
		Code string `json:"code"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, "invalid json")
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, "invalid json")
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Code) == "" {
		writeJSON(w, http.StatusUnprocessableEntity, "name and code are required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	token, err := s.st.Enroll(ctx, strings.TrimSpace(req.Name), req.Code)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrBadCode):
			writeJSON(w, http.StatusUnauthorized, "enroll code is invalid or expired")
		case errors.Is(err, store.ErrExists):
			writeJSON(w, http.StatusConflict, "host already exists")
		case errors.Is(err, store.ErrBadName):
			writeJSON(w, http.StatusUnprocessableEntity, "invalid host name")
		default:
			fmt.Fprintf(s.log, "spm-server: enroll: %s\n", err)
			writeJSON(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	fmt.Fprintf(s.log, "spm-server: enrolled %s\n", strings.TrimSpace(req.Name))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(struct {
		Name  string `json:"name"`
		Token string `json:"token"`
	}{Name: strings.TrimSpace(req.Name), Token: token})
}

func (s *srv) writeVersion(w http.ResponseWriter, ua, bodyVersion string) {
	version := bodyVersion
	if v, _, _, _, ok := push.ParseUserAgent(ua); ok {
		version = v
	}
	if version == "" {
		return
	}
	status, err := Status(version, s.pol)
	if err != nil || status == "" {
		return
	}
	w.Header().Set("X-SPM-Agent-Status", status)
	if s.pol.Latest != "" {
		w.Header().Set("X-SPM-Latest-Version", s.pol.Latest)
	}
}

func seenFromUA(ua string) store.Seen {
	_, osID, versionID, arch, ok := push.ParseUserAgent(ua)
	if !ok {
		return store.Seen{}
	}
	return store.Seen{OSID: osID, OSVersionID: versionID, Arch: arch}
}

type validationError struct{ msg string }

func (e *validationError) Error() string { return e.msg }

func decodeReport(body []byte) (report.Report, error) {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	var rep report.Report
	if err := dec.Decode(&rep); err != nil {
		return rep, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return rep, errors.New("trailing json")
	}
	if err := validateReport(rep); err != nil {
		return rep, err
	}
	return rep, nil
}

func validateReport(rep report.Report) error {
	if err := report.Validate(rep); err != nil {
		return &validationError{msg: err.Error()}
	}
	if strings.TrimSpace(rep.Host.Hostname) == "" {
		return &validationError{msg: "hostname is empty"}
	}
	seen := make(map[string]struct{}, len(rep.Apt.Packages))
	for _, p := range rep.Apt.Packages {
		key := p.Name + "\x00" + p.Arch
		if _, ok := seen[key]; ok {
			return &validationError{msg: "duplicate package " + p.Name + " " + p.Arch}
		}
		seen[key] = struct{}{}
	}
	return nil
}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const prefix = "bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(h[len(prefix):])
	if token == "" || strings.Contains(token, " ") || len(token) > 256 {
		return "", false
	}
	return token, true
}

func isJSON(ct string) bool {
	media, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(media), "application/json")
}

func readLimit(w http.ResponseWriter, body io.Reader, n int64) ([]byte, error) {
	r := http.MaxBytesReader(w, io.NopCloser(body), n)
	buf, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return buf, nil
}

func writeReadErr(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeJSON(w, http.StatusRequestEntityTooLarge, "body exceeds size limit")
		return
	}
	writeJSON(w, http.StatusBadRequest, "invalid body")
}

func writeJSON(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: msg})
}
