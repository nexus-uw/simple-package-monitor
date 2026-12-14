package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Save writes server_url and token atomically. The file mode is 0600.
// The owner is the user who runs this process. The token is not included in errors.
func Save(path string, f File) error {
	if strings.TrimSpace(f.ServerURL) == "" || strings.TrimSpace(f.Token) == "" {
		return errors.New("server URL and token are required")
	}
	if strings.ContainsAny(f.ServerURL, "\r\n") || strings.ContainsAny(f.Token, "\r\n") {
		return errors.New("config value contains a newline")
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".agent.conf-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.WriteString("server_url=" + f.ServerURL + "\ntoken=" + f.Token + "\n"); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}
