package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func hostCmd(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	if len(args) == 2 && args[0] == "add" {
		return hostAdd(args[1], getenv, stdout, stderr, ctx)
	}
	if len(args) == 2 && args[0] == "revoke" {
		return hostRevoke(args[1], getenv, stdout, stderr, ctx)
	}
	if len(args) == 1 && args[0] == "list" {
		return hostList(getenv, stdout, stderr, ctx)
	}
	usage(stderr)
	return 2
}

func hostAdd(name string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	token, err := st.AddHost(ctx, name)
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fmt.Fprintf(stderr, "spm-server: host %q already exists\n", name)
			return 1
		}
		if errors.Is(err, store.ErrBadName) {
			fmt.Fprintf(stderr, "spm-server: invalid host name %q\n", name)
			return 1
		}
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "spm-server: enrolled %s; the token is printed once\n", name)
	fmt.Fprintln(stdout, token)
	return 0
}

func hostRevoke(name string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	err := st.RevokeHost(ctx, name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintf(stderr, "spm-server: host %q not found\n", name)
			return 1
		}
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "spm-server: revoked %s\n", name)
	return 0
}

func hostList(getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	hosts, err := st.ListHosts(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	for _, h := range hosts {
		seen := "-"
		if !h.LastSeen.IsZero() {
			seen = h.LastSeen.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\t%s\n", h.Name, seen, h.AgentVersion, h.OSID, h.OSVersionID, h.Arch)
	}
	return 0
}

func enrollCode(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	if len(args) != 0 {
		usage(stderr)
		return 2
	}
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	enroll, err := st.CreateEnrollCode(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "spm-server: enroll code expires in %s and works once\n", store.EnrollTTL)
	fmt.Fprintln(stdout, enroll)
	return 0
}

func openCLIStore(getenv func(string) string, stderr io.Writer) (*store.Store, int) {
	st, err := store.Open(dataDir(getenv))
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return nil, 1
	}
	return st, 0
}

func tokenOnStream(stream, token string) bool {
	return token != "" && strings.Contains(stream, token)
}
