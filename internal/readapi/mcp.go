package readapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

// MCPEnabled parses SPM_MCP_ENABLED (or MCP_ENABLED when SPM_MCP_ENABLED is
// unset). The endpoint is off by default.
func MCPEnabled(getenv func(string) string) (bool, error) {
	if getenv == nil {
		return false, nil
	}
	key := "SPM_MCP_ENABLED"
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		key = "MCP_ENABLED"
		raw = strings.TrimSpace(getenv(key))
	}
	if raw == "" {
		return false, nil
	}
	switch strings.ToLower(raw) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false (got %q)", key, raw)
	}
}

type emptyInput struct{}

type listHostsInput struct {
	Stale    *bool `json:"stale,omitempty" jsonschema:"Filter by stale status"`
	Security *bool `json:"security,omitempty" jsonschema:"Filter by whether the host has pending security updates"`
	Reboot   *bool `json:"reboot,omitempty" jsonschema:"Filter by whether the host requires a reboot"`
	KEV      *bool `json:"kev,omitempty" jsonschema:"Filter by whether the host has pending CISA KEV updates"`
	Limit    int   `json:"limit,omitempty" jsonschema:"Maximum number of hosts to return (1-500, default 100)"`
}

type getHostInput struct {
	Host string `json:"host" jsonschema:"Host name or unambiguous hostname"`
}

type listPendingSecurityInput struct {
	Limit int `json:"limit,omitempty" jsonschema:"Maximum number of updates to return (1-500, default 100)"`
}

type getTrendsInput struct {
	Days int    `json:"days,omitempty" jsonschema:"Number of UTC days to include (1-90, default 90)"`
	Host string `json:"host,omitempty" jsonschema:"Optional host name or hostname; omit for fleet-wide trends"`
}

func boolPtr(v bool) *bool { return &v }

func (h *Handler) newMCPServer() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{
		Name:    "simple-package-monitor",
		Version: h.version,
	}, nil)

	ro := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		IdempotentHint:  true,
		DestructiveHint: boolPtr(false),
		OpenWorldHint:   boolPtr(false),
	}

	mcp.AddTool(s, &mcp.Tool{
		Name:        "fleet_summary",
		Description: "Return fleet-wide counts of hosts, pending security updates, CISA KEV hosts, reboots, stale hosts, pending hosts, and outdated/unsupported agents.",
		Annotations: ro,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, Summary, error) {
		out, err := h.svc.FleetSummary(ctx)
		h.auditMCP(ctx, "fleet_summary", err)
		return nil, out, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_hosts",
		Description: "List monitored hosts with OS lifecycle, pending/security/KEV counts, reboot, staleness, and agent version status. Supports optional boolean filters and limit.",
		Annotations: ro,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listHostsInput) (*mcp.CallToolResult, HostList, error) {
		out, err := h.svc.ListHosts(ctx, HostFilter{
			Stale:    in.Stale,
			Security: in.Security,
			Reboot:   in.Reboot,
			KEV:      in.KEV,
			Limit:    in.Limit,
		})
		h.auditMCP(ctx, "list_hosts", err)
		return nil, out, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_host",
		Description: "Return detailed status and pending packages (including hold_reason, CVE severity, and CISA KEV flags) for a single host by name or unambiguous hostname.",
		Annotations: ro,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in getHostInput) (*mcp.CallToolResult, HostDetail, error) {
		out, err := h.svc.GetHost(ctx, in.Host)
		h.auditMCP(ctx, "get_host", err)
		return nil, out, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_pending_security",
		Description: "List pending security package updates across the fleet ordered worst-first (CISA KEV, severity, oldest first_seen).",
		Annotations: ro,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listPendingSecurityInput) (*mcp.CallToolResult, PendingSecurityList, error) {
		out, err := h.svc.ListPendingSecurity(ctx, in.Limit)
		h.auditMCP(ctx, "list_pending_security", err)
		return nil, out, err
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_trends",
		Description: "Return daily patching trend rows and time-to-patch percentiles (median and p90 days) for the fleet or a single host.",
		Annotations: ro,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in getTrendsInput) (*mcp.CallToolResult, TrendsResult, error) {
		out, err := h.svc.GetTrends(ctx, in.Days, in.Host)
		h.auditMCP(ctx, "get_trends", err)
		return nil, out, err
	})

	return s
}

func (h *Handler) auditMCP(ctx context.Context, tool string, err error) {
	tok, ok := tokenFrom(ctx)
	if !ok {
		return
	}
	status := "ok"
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			status = "not_found"
		case errors.Is(err, ErrBadInput), errors.Is(err, store.ErrAmbiguousHost):
			status = "bad_request"
		default:
			status = "error"
		}
	}
	h.audit(ctx, tok, "mcp", tool, status)
}

func (h *Handler) mcpHandler() http.Handler {
	mcpSrv := h.newMCPServer()
	inner := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return mcpSrv
	}, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		JSONResponse:               true,
		DisableLocalhostProtection: true,
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.mcpHostOriginOK(r) {
			writeJSONErr(w, http.StatusForbidden, "forbidden", "invalid Host or Origin header")
			return
		}
		tok, ok := h.authenticate(w, r)
		if !ok {
			return
		}
		if !h.limiter.Allow(tok.ID) {
			h.audit(r.Context(), tok, "mcp", "request", "rate_limited")
			writeRateLimited(w)
			return
		}
		inner.ServeHTTP(w, r.WithContext(withToken(r.Context(), tok)))
	})
}

// mcpHostOriginOK enforces DNS rebinding protection on /mcp:
//   - When SPM_PUBLIC_URL (publicHost) is configured, r.Host is not checked,
//     because SPM_PUBLIC_URL exists for reverse proxies that rewrite Host to an
//     internal/upstream hostname (as with the UI's Origin check). If
//     X-Forwarded-Host is present, its first comma-separated value must equal
//     publicHost, and any Origin header must be https://<publicHost>.
//   - Otherwise, any Origin header must match the request Host.
func (h *Handler) mcpHostOriginOK(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if h.publicHost != "" {
		if xfh := r.Header.Get("X-Forwarded-Host"); strings.TrimSpace(xfh) != "" {
			first := strings.TrimSpace(strings.Split(xfh, ",")[0])
			if !strings.EqualFold(first, h.publicHost) {
				return false
			}
		}
		if origin == "" {
			return true
		}
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host == "" {
			return false
		}
		return strings.EqualFold(parsed.Scheme, "https") && strings.EqualFold(parsed.Host, h.publicHost)
	}
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	return strings.EqualFold(parsed.Host, r.Host)
}
