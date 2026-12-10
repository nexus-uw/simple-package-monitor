// Command spm-server is the plain-HTTP server. TLS is terminated by a
// reverse proxy (Caddy or nginx). This milestone only serves GET /healthz;
// there is no database, ingest, or UI yet.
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

	"github.com/nexus-uw/simple-package-monitor/internal/buildinfo"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr, ctx)
	stop()
	os.Exit(code)
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	if len(args) == 0 {
		return serve(ctx, listenAddr(getenv), stderr)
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
	default:
		fmt.Fprintf(stderr, "spm-server: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "Usage: spm-server [--version|healthcheck]\n\n")
	fmt.Fprintf(w, "Serves plain HTTP. A reverse proxy terminates TLS.\n")
	fmt.Fprintf(w, "SPM_LISTEN_ADDR is the listen address (default :8080).\n\n")
	fmt.Fprintf(w, "  spm-server --version    print the version and exit\n")
	fmt.Fprintf(w, "  spm-server healthcheck  GET local /healthz and exit 0 on 200 ok\n")
}

func listenAddr(getenv func(string) string) string {
	if v := strings.TrimSpace(getenv("SPM_LISTEN_ADDR")); v != "" {
		return v
	}
	return ":8080"
}

func newMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/", http.NotFound)
	return mux
}

func handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	// TODO: ping the database (SELECT 1 with a short timeout) once SQLite is wired in.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func serve(ctx context.Context, addr string, stderr io.Writer) int {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	return serveListener(ctx, ln, stderr)
}

func serveListener(ctx context.Context, ln net.Listener, stderr io.Writer) int {
	srv := &http.Server{
		Handler:           newMux(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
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
