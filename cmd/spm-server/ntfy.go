package main

import (
	"context"
	"fmt"
	"io"

	"github.com/nexus-uw/simple-package-monitor/internal/alert"
)

func ntfyTest(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	if len(args) != 0 {
		usage(stderr)
		return 2
	}
	cfg, err := alert.ConfigFromEnv(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	if cfg.URL == "" {
		fmt.Fprintf(stderr, "spm-server: SPM_NTFY_URL is unset\n")
		return 1
	}
	err = alert.Publish(ctx, cfg, alert.Message{
		Title:    "spm ntfy test",
		Priority: "default",
		Tags:     "test_tube",
		Body:     "spm ntfy test",
	})
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	fmt.Fprintln(stderr, "spm-server: sent ntfy test")
	return 0
}
