// Package config reads /etc/spm/agent.conf.
//
// The file is mode 0640 root:spm. enroll (a later milestone) writes
// server_url and token. This parser accepts comments and blank lines.
package config

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// DefaultPath is the packaged configuration file.
const DefaultPath = "/etc/spm/agent.conf"

// MaxSize is how much of the config file the agent will read.
const MaxSize = 64 * 1024

// File is the agent configuration. Token is a secret; callers must not log it.
type File struct {
	ServerURL string
	Token     string
}

// Load reads path. Missing keys are left empty; the caller decides whether
// that is an error. Unknown keys are rejected so a typo cannot drop the token.
func Load(path string) (File, error) {
	f, err := os.Open(path)
	if err != nil {
		return File{}, fmt.Errorf("open agent config: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return File{}, err
	}
	if info.Size() > MaxSize {
		return File{}, fmt.Errorf("agent config is larger than %d bytes", MaxSize)
	}
	return Parse(io.LimitReader(f, MaxSize+1))
}

// Parse reads the key=value format. Values are not included in errors.
func Parse(r io.Reader) (File, error) {
	sc := bufio.NewScanner(r)
	var out File
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return File{}, fmt.Errorf("agent config: line %d is not key=value", lineNo)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		val = unquote(val)
		switch key {
		case "server_url":
			out.ServerURL = val
		case "token":
			out.Token = val
		default:
			return File{}, fmt.Errorf("agent config: unknown key %q", key)
		}
	}
	if err := sc.Err(); err != nil {
		return File{}, err
	}
	return out, nil
}

func unquote(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}
