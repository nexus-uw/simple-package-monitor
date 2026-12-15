package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func userCmd(args []string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	if len(args) == 2 && args[0] == "add" {
		return userAdd(args[1], getenv, stdout, stderr, ctx)
	}
	if len(args) == 2 && args[0] == "reset-password" {
		return userReset(args[1], getenv, stdout, stderr, ctx)
	}
	usage(stderr)
	return 2
}

func userAdd(name string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	if !store.ValidName(name) {
		fmt.Fprintf(stderr, "spm-server: invalid user name %q\n", name)
		return 1
	}
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	hash, err := auth.Hash(randomPassword())
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	if err := st.AddUser(ctx, name, hash); err != nil {
		if errors.Is(err, store.ErrExists) {
			fmt.Fprintf(stderr, "spm-server: user %q already exists\n", name)
			return 1
		}
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	token, err := st.CreateResetToken(ctx, name)
	if err != nil {
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "spm-server: user %s created; the reset URL is printed once and expires in %s\n", name, store.SetupTTL)
	fmt.Fprintln(stdout, resetURL(getenv, token))
	return 0
}

func userReset(name string, getenv func(string) string, stdout, stderr io.Writer, ctx context.Context) int {
	st, code := openCLIStore(getenv, stderr)
	if st == nil {
		return code
	}
	defer st.Close()
	if !store.ValidName(name) {
		fmt.Fprintf(stderr, "spm-server: invalid user name %q\n", name)
		return 1
	}
	if err := st.ClearLoginLock(ctx, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintf(stderr, "spm-server: user %q not found\n", name)
			return 1
		}
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	token, err := st.CreateResetToken(ctx, name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintf(stderr, "spm-server: user %q not found\n", name)
			return 1
		}
		if errors.Is(err, store.ErrBadName) {
			fmt.Fprintf(stderr, "spm-server: invalid user name %q\n", name)
			return 1
		}
		fmt.Fprintf(stderr, "spm-server: %s\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "spm-server: reset URL for %s is printed once and expires in %s\n", name, store.SetupTTL)
	fmt.Fprintln(stdout, resetURL(getenv, token))
	return 0
}

func logSetup(ctx context.Context, st *store.Store, getenv func(string) string, stderr io.Writer) error {
	token, created, err := st.EnsureSetupToken(ctx)
	if err != nil || !created {
		return err
	}
	fmt.Fprintf(stderr, "spm-server: no admin yet; open %s within %s\n", setupURL(getenv, token), store.SetupTTL)
	return nil
}

func setupURL(getenv func(string) string, token string) string {
	return publicURL(getenv, "/setup/"+token)
}

func resetURL(getenv func(string) string, token string) string {
	return publicURL(getenv, "/reset/"+token)
}

func publicURL(getenv func(string) string, path string) string {
	base := strings.TrimRight(strings.TrimSpace(getenv("SPM_PUBLIC_URL")), "/")
	if base == "" {
		return path
	}
	return base + path
}

func randomPassword() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "spm-unusable-password"
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}
