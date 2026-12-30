// Command spm-server is the plain-HTTP server. TLS is terminated by a
// reverse proxy (Caddy or nginx). It stores reports in SQLite and enrolls
// hosts. There is no HTML UI.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/alert"
	"github.com/nexus-uw/simple-package-monitor/internal/buildinfo"
	"github.com/nexus-uw/simple-package-monitor/internal/readapi"
	"github.com/nexus-uw/simple-package-monitor/internal/server"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
	"github.com/nexus-uw/simple-package-monitor/internal/ui"
	"github.com/nexus-uw/simple-package-monitor/internal/vuln"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr, ctx)
	stop()
	os.Exit(code)
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	if len(args) == 0 {
		return serve(ctx, getenv, listenAddr(getenv), stderr)
	}
	switch args[0] {
	case "--version", "-version":
		if len(args) != 1 {
			usage(stderr)
			return 2
		}
		fmt.Fprintln(stdout, buildinfo.Version)
		return 0
	case "healthcheck":
		if len(args) != 1 {
			usage(stderr)
			return 2
		}
		return healthcheck(ctx, getenv, stderr)
	case "help", "-h", "--help":
		usage(stderr)
		return 0
	case "host":
		return hostCmd(args[1:], getenv, stdout, stderr, ctx)
	case "enroll-code":
		return enrollCode(args[1:], getenv, stdout, stderr, ctx)
	case "user":
		return userCmd(args[1:], getenv, stdout, stderr, ctx)
	case "token":
		return tokenCmd(args[1:], getenv, stdout, stderr, ctx)
	case "ntfy-test":
		return ntfyTest(args[1:], getenv, stdout, stderr, ctx)
	default:
		fmt.Fprintf(stderr, "spm-server: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "Usage: spm-server [--version|healthcheck]\n")
	fmt.Fprintf(w, "       spm-server host add <name>\n")
	fmt.Fprintf(w, "       spm-server host revoke <name>\n")
	fmt.Fprintf(w, "       spm-server host list\n")
	fmt.Fprintf(w, "       spm-server enroll-code\n")
	fmt.Fprintf(w, "       spm-server user add <name>\n")
	fmt.Fprintf(w, "       spm-server user reset-password <name>\n")
	fmt.Fprintf(w, "       spm-server token add --name <name> [--scope read|enroll]\n")
	fmt.Fprintf(w, "       spm-server token list\n")
	fmt.Fprintf(w, "       spm-server token revoke <name-or-id>\n")
	fmt.Fprintf(w, "       spm-server ntfy-test\n\n")
	fmt.Fprintf(w, "Serves plain HTTP. A reverse proxy terminates TLS.\n")
	fmt.Fprintf(w, "SPM_LISTEN_ADDR is the listen address (default :8080).\n")
	fmt.Fprintf(w, "SPM_DATA_DIR is the SQLite directory (default /data).\n")
	fmt.Fprintf(w, "SPM_LATEST_AGENT_VERSION defaults to this binary's version.\n")
	fmt.Fprintf(w, "SPM_MIN_AGENT_VERSION is unset, so every semver is supported.\n")
	fmt.Fprintf(w, "SPM_NTFY_URL is an https ntfy topic. Unset disables alerts.\n")
	fmt.Fprintf(w, "SPM_NTFY_TOKEN is an optional bearer token and is not logged.\n")
	fmt.Fprintf(w, "SPM_ALERT_STALE_HOURS defaults to 12. SPM_ALERT_PATCH_DAYS defaults to 7.\n")
	fmt.Fprintf(w, "ROLLUP_RETENTION_DAYS defaults to 400 and must be at least 90.\n")
	fmt.Fprintf(w, "SPM_PUBLIC_URL is the https browser origin when a proxy rewrites Host.\n")
	fmt.Fprintf(w, "SPM_VULN_SYNC defaults to on: OSV.dev severity and CISA KEV lookups. Set off when offline.\n")
	fmt.Fprintf(w, "SPM_MCP_ENABLED (or MCP_ENABLED) defaults to off. Set true to expose /mcp.\n\n")
	fmt.Fprintf(w, "  spm-server --version       print the version and exit\n")
	fmt.Fprintf(w, "  spm-server healthcheck     GET local /healthz and exit 0 on 200 ok\n")
	fmt.Fprintf(w, "  spm-server host add <name> print a one-time host token\n")
	fmt.Fprintf(w, "  spm-server host revoke <name>  revoke that host's token\n")
	fmt.Fprintf(w, "  spm-server enroll-code     print a one-time enroll code\n")
	fmt.Fprintf(w, "  spm-server user add        create an admin and print a reset URL\n")
	fmt.Fprintf(w, "  spm-server user reset-password  print a one-time reset URL\n")
	fmt.Fprintf(w, "  spm-server ntfy-test       send one test message to SPM_NTFY_URL\n")
}

func listenAddr(getenv func(string) string) string {
	if v := strings.TrimSpace(getenv("SPM_LISTEN_ADDR")); v != "" {
		return v
	}
	return ":8080"
}

func dataDir(getenv func(string) string) string {
	if v := strings.TrimSpace(getenv("SPM_DATA_DIR")); v != "" {
		return v
	}
	return "/data"
}

func serve(ctx context.Context, getenv func(string) string, addr string, stderr io.Writer) int {
	publicHost, err := ui.ParsePublicURL(getenv("SPM_PUBLIC_URL"))
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	st, err := store.Open(dataDir(getenv))
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	defer st.Close()
	if err := logSetup(ctx, st, getenv, stderr); err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	pol, err := server.PolicyFromEnv(getenv, buildinfo.Version)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	if err := alert.Start(ctx, st, getenv, stderr); err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	keep, err := store.RollupKeepDays(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	store.StartTrends(ctx, st, keep, stderr)
	vulnSync, err := vuln.Enabled(getenv("SPM_VULN_SYNC"))
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	if vulnSync {
		vuln.Start(ctx, st, stderr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	mcpEnabled, err := readapi.MCPEnabled(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	return serveListener(ctx, ln, stderr, server.NewWithOptions(st, pol, stderr, publicHost, mcpEnabled))
}

func serveListener(ctx context.Context, ln net.Listener, stderr io.Writer, h http.Handler) int {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	fmt.Fprintf(stderr, "spm-server: listening on %s\n", ln.Addr().String())

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "spm-server: %s\n", err)
			return 1
		}
		return 0
	case <-ctx.Done():
	}

	fmt.Fprintf(stderr, "spm-server: shutting down\n")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		fmt.Fprintf(stderr, "spm-server: shutdown: %s\n", err)
		return 1
	}
	return 0
}

func healthcheck(ctx context.Context, getenv func(string) string, stderr io.Writer) int {
	url, err := healthURL(listenAddr(getenv))
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: healthcheck: %s\n", err)
		return 1
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: healthcheck: %s\n", err)
		return 1
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: healthcheck: %s\n", err)
		return 1
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: healthcheck: %s\n", err)
		return 1
	}
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
		fmt.Fprintf(stderr, "spm-server: healthcheck: %s %q\n", resp.Status, strings.TrimSpace(string(body)))
		return 1
	}
	return 0
}

// healthURL is the local /healthz URL for addr. A wildcard listen address
// is probed via the loopback interface, which is what Docker's HEALTHCHECK
// can reach without curl.
func healthURL(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}
