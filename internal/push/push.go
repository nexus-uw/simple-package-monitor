// Package push sends a report to the server over HTTPS.
//
// The client uses the system trust store. There is no skip-verify switch
// and no custom CA file. http URLs are refused. The bearer token is sent
// only in the Authorization header and is stripped from errors.
package push

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/api"
	"github.com/nexus-uw/simple-package-monitor/internal/buildinfo"
)

// retryAfter is the delay before each attempt. The first attempt is immediate.
// Tests replace this with short delays.
var retryAfter = []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second}

// NewHTTPSClient returns a client that verifies certificates with the
// system trust store and does not follow redirects (a redirect could send
// the bearer token to another host, including one that is not https).
func NewHTTPSClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if transport.TLSClientConfig != nil {
		// DefaultTransport's TLS config is nil. If a future Go version
		// sets one, keep verification on and do not install private roots.
		clone := transport.TLSClientConfig.Clone()
		clone.InsecureSkipVerify = false
		clone.RootCAs = nil
		transport.TLSClientConfig = clone
	}
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.ExpectContinueTimeout = 1 * time.Second
	return &http.Client{
		Transport: transport,
		Timeout:   60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Endpoint checks that serverURL is an https origin and returns the ingest URL.
func Endpoint(serverURL string) (string, error) {
	u, err := Origin(serverURL)
	if err != nil {
		return "", err
	}
	u.Path = api.V1 + "report"
	return u.String(), nil
}

// Origin checks that serverURL is an https origin with no path, query, or user info.
func Origin(serverURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || u.Host == "" {
		return nil, errors.New("server URL must be an https origin")
	}
	if u.User != nil {
		return nil, errors.New("server URL must not contain user info")
	}
	switch u.Scheme {
	case "https":
	case "http":
		return nil, errors.New("refusing http URL; the server must be https")
	default:
		return nil, errors.New("server URL must use https")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("server URL must not include a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("server URL must not include a query or fragment")
	}
	u.Path = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

// Result is the non-fatal part of a push. Warnings are already safe to log:
// they do not contain the bearer token.
type Result struct {
	Warnings []string
}

// UserAgent is the header sent with a report.
// version is the agent semver. An empty OS id or arch becomes "unknown".
// An empty version_id is omitted, so the form is still "(<os id> <version_id>; <arch>)"
// when the distro has a version.
func UserAgent(version, osID, versionID, arch string) string {
	if osID == "" {
		osID = "unknown"
	}
	if arch == "" {
		arch = "unknown"
	}
	if versionID == "" {
		return fmt.Sprintf("spm-agent/%s (%s; %s)", version, osID, arch)
	}
	return fmt.Sprintf("spm-agent/%s (%s %s; %s)", version, osID, versionID, arch)
}

// Post sends body to the ingest endpoint with a bearer token.
// userAgent is sent as User-Agent; an empty value uses spm-agent/<build version>.
// A nil client uses NewHTTPSClient. Success is HTTP 202 only.
// Network errors and 408/429/5xx are retried. 410 Gone is not retried.
// The token is never included in an error or a warning.
func Post(ctx context.Context, client *http.Client, serverURL, token, userAgent string, body []byte) (Result, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Result{}, errors.New("host token is empty")
	}
	endpoint, err := Endpoint(serverURL)
	if err != nil {
		return Result{}, err
	}
	if client == nil {
		client = NewHTTPSClient()
	}
	if userAgent == "" {
		userAgent = UserAgent(buildinfo.Version, "", "", "")
	}
	var last error
	var warns []string
	for _, delay := range retryAfter {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return Result{Warnings: warns}, redact(ctx.Err(), token)
			case <-timer.C:
			}
		}
		status, hdr, err := postOnce(ctx, client, endpoint, token, userAgent, body)
		if err != nil {
			last = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		warns = headerWarnings(hdr, token)
		if status == http.StatusAccepted {
			return Result{Warnings: warns}, nil
		}
		if status == http.StatusGone {
			return Result{Warnings: warns}, redact(errors.New("this agent's API version was removed; upgrade the spm-agent package"), token)
		}
		last = fmt.Errorf("server returned HTTP %d", status)
		if !retryStatus(status) {
			return Result{Warnings: warns}, redact(last, token)
		}
	}
	return Result{Warnings: warns}, redact(last, token)
}

func postOnce(ctx context.Context, client *http.Client, endpoint, token, userAgent string, body []byte) (int, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	// The design response is a bare status code. Do not read a body into
	// the error path; a hostile server could echo the token there.
	return resp.StatusCode, resp.Header.Clone(), nil
}

func headerWarnings(h http.Header, token string) []string {
	if h == nil {
		return nil
	}
	var out []string
	status := clip(h.Get("X-SPM-Agent-Status"))
	latest := clip(h.Get("X-SPM-Latest-Version"))
	switch status {
	case "":
	case "outdated":
		msg := "server says this agent is outdated; upgrade the spm-agent package"
		if latest != "" {
			msg += "; latest is " + latest
		}
		out = append(out, msg)
	case "unsupported":
		msg := "server says this agent is unsupported; upgrade the spm-agent package"
		if latest != "" {
			msg += "; latest is " + latest
		}
		out = append(out, msg)
	default:
		out = append(out, "server sent unrecognized X-SPM-Agent-Status: "+status)
	}
	if d := clip(h.Get("Deprecation")); d != "" {
		out = append(out, "server sent Deprecation: "+d)
	}
	if s := clip(h.Get("Sunset")); s != "" {
		out = append(out, "server sent Sunset: "+s)
	}
	for i, w := range out {
		out[i] = redactString(w, token)
	}
	return out
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

func redactString(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[redacted]")
}

func retryStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func redact(err error, token string) error {
	if err == nil {
		return nil
	}
	return errors.New(redactString(err.Error(), token))
}
