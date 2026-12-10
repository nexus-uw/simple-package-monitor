package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf, 0); code != 0 {
		t.Fatalf("version exit %d stderr %s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) == "" {
		t.Fatal("empty version")
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, &out, &errBuf, 0); code != 0 {
		t.Fatalf("help exit %d", code)
	}
	if !strings.Contains(errBuf.String(), "--dump") {
		t.Fatalf("help missing --dump: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(nil, &out, &errBuf, 0); code != 2 {
		t.Fatalf("no-args exit %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--dump", "extra"}, &out, &errBuf, 0); code != 2 {
		t.Fatalf("extra arg exit %d", code)
	}
	if out.Len() != 0 {
		t.Fatalf("usage wrote stdout: %s", out.String())
	}
}

func TestDumpPrintsSchemaJSON(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("process is root")
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"--dump"}, &out, &errBuf, os.Geteuid()); code != 0 {
		t.Fatalf("exit %d stderr %s", code, errBuf.String())
	}
	if !strings.HasPrefix(out.String(), "{\n") {
		t.Fatalf("stdout is not JSON:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "\"schema_version\": 1") {
		t.Fatalf("stdout:\n%s", out.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("stderr %s", errBuf.String())
	}
}

func TestDumpRefusesRoot(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--dump"}, &out, &errBuf, 0); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if out.Len() != 0 {
		t.Fatalf("root dump wrote stdout: %s", out.String())
	}
	if !strings.Contains(errBuf.String(), "refusing to run as root") {
		t.Fatalf("stderr %s", errBuf.String())
	}
	// --version is still allowed for root; it does not collect.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--version"}, &out, &errBuf, 0); code != 0 {
		t.Fatalf("version as root exit %d", code)
	}
}
