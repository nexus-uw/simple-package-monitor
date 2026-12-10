package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	const text = `
# comment
server_url = https://updates.example.com
token = "super-secret-token"

`
	got, err := Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerURL != "https://updates.example.com" || got.Token != "super-secret-token" {
		t.Fatalf("%+v", got)
	}
}

func TestParseUnknownKeyOmitsValue(t *testing.T) {
	_, err := Parse(strings.NewReader("token = super-secret-token\nnope = super-secret-token\n"))
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "super-secret-token") {
		t.Fatalf("token leaked: %v", err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.conf")
	if err := os.WriteFile(path, []byte("server_url=https://updates.example.com\ntoken=abc\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerURL != "https://updates.example.com" || got.Token != "abc" {
		t.Fatalf("%+v", got)
	}
}
