package config

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// ChownFile sets the owner and group of the config file. Tests replace it.
var ChownFile = os.Chown

// SPMGroup returns the numeric id of the spm group. Tests replace it.
var SPMGroup = lookupSPMGroup

func lookupSPMGroup() (int, error) {
	g, err := user.LookupGroup("spm")
	if err != nil {
		return 0, errors.New("group spm does not exist; install the spm-agent package")
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, errors.New("group spm does not exist; install the spm-agent package")
	}
	return gid, nil
}

// Save writes server_url and token atomically as root:spm mode 0640.
// The spm user can read the file and cannot modify it. The token is not
// included in errors.
func Save(path string, f File) error {
	if strings.TrimSpace(f.ServerURL) == "" || strings.TrimSpace(f.Token) == "" {
		return errors.New("server URL and token are required")
	}
	if strings.ContainsAny(f.ServerURL, "\r\n") || strings.ContainsAny(f.Token, "\r\n") {
		return errors.New("config value contains a newline")
	}
	gid, err := SPMGroup()
	if err != nil {
		return err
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
	if _, err := tmp.WriteString("server_url=" + f.ServerURL + "\ntoken=" + f.Token + "\n"); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ChownFile(tmpName, 0, gid); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}
