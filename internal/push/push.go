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
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || u.Host == "" {
		return "", errors.New("server URL must be an https origin")
	}
	if u.User != nil {
		return "", errors.New("server URL must not contain user info")
	}
	switch u.Scheme {
	case "https":
	case "http":
		return "", errors.New("refusing http URL; the server must be https")
	default:
		return "", errors.New("server URL must use https")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("server URL must not include a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("server URL must not include a query or fragment")
	}
	u.Path = "/api/v1/report"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// Post sends body to the ingest endpoint with a bearer token.
// A nil client uses NewHTTPSClient. Success is HTTP 202 only.
// Network errors and 408/429/5xx are retried. The token is never included
// in a returned error.
func Post(ctx context.Context, client *http.Client, serverURL, token string, body []byte) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("host token is empty")
	}
	endpoint, err := Endpoint(serverURL)
	if err != nil {
		return err
	}
	if client == nil {
		client = NewHTTPSClient()
	}
	var last error
	for _, delay := range retryAfter {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return redact(ctx.Err(), token)
			case <-timer.C:
			}
		}
		status, err := postOnce(ctx, client, endpoint, token, body)
		if err != nil {
			last = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if status == http.StatusAccepted {
			return nil
		}
		last = fmt.Errorf("server returned HTTP %d", status)
		if !retryStatus(status) {
			return redact(last, token)
		}
	}
	return redact(last, token)
}

func postOnce(ctx context.Context, client *http.Client, endpoint, token string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "spm-agent/"+buildinfo.Version)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	// The design response is a bare status code. Do not read a body into
	// the error path; a hostile server could echo the token there.
	return resp.StatusCode, nil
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
	msg := err.Error()
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[redacted]")
	}
	return errors.New(msg)
}
