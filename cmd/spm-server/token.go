package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func tokenCmd(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "add":
		return tokenAdd(args[1:], getenv, stdout, stderr, ctx)
	case "list":
		if len(args) != 1 {
			usage(stderr)
			return 2
		}
		return tokenList(getenv, stdout, stderr, ctx)
	case "revoke":
		if len(args) != 2 {
			usage(stderr)
			return 2
		}
		return tokenRevoke(args[1], getenv, stderr, ctx)
	default:
		fmt.Fprintf(stderr, "spm-server: unknown token subcommand %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func tokenAdd(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	fs := flag.NewFlagSet("token add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "token name")
	scope := fs.String("scope", store.APITokenScopeRead, "token scope (read or enroll)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*name) == "" {
		fmt.Fprintf(stderr, "Usage: spm-server token add --name <name> [--scope read|enroll]\n")
		return 2
	}
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	plain, meta, err := st.CreateAPIToken(ctx, *name, *scope)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrBadName):
			fmt.Fprintf(stderr, "spm-server: invalid token name %q\n", *name)
		case errors.Is(err, store.ErrBadScope):
			fmt.Fprintf(stderr, "spm-server: unsupported token scope %q (supported: \"read\", \"enroll\")\n", *scope)
		case errors.Is(err, store.ErrTokenExists):
			fmt.Fprintf(stderr, "spm-server: token %q already exists\n", *name)
		default:
			fmt.Fprintf(stderr, "spm-server: %s\n", err)
		}
		return 1
	}
	fmt.Fprintf(stderr, "spm-server: created %s token %s (id %d); copy it now, it will not be shown again\n", meta.Scope, meta.Name, meta.ID)
	fmt.Fprintln(stdout, plain)
	return 0
}

func tokenList(getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	tokens, err := st.ListAPITokens(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	for _, t := range tokens {
		status := "active"
		if !t.RevokedAt.IsZero() {
			status = "revoked"
		}
		lastUsed := "-"
		if !t.LastUsedAt.IsZero() {
			lastUsed = t.LastUsedAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(stdout, "%d\t%s\t%s\t%s\t%s\t%s\n",
			t.ID, t.Name, t.Scope, status, t.CreatedAt.UTC().Format(time.RFC3339), lastUsed)
	}
	return 0
}

func tokenRevoke(nameOrID string, getenv func(string) string, stderr io.Writer, ctx context.Context) int {
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	if err := st.RevokeAPIToken(ctx, nameOrID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintf(stderr, "spm-server: active token %q not found\n", nameOrID)
			return 1
		}
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "spm-server: revoked token %s\n", nameOrID)
	return 0
}
