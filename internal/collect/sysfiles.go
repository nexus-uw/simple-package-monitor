package collect

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// newestListMtime is the newest regular file under /var/lib/apt/lists.
// The lock file and the partial download directory are not package lists.
func newestListMtime(root string) (time.Time, error) {
	dir := root
	var newest time.Time
	found := false
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "partial" && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "lock" || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		mt := info.ModTime()
		if !found || mt.After(newest) {
			newest = mt
			found = true
		}
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	if !found {
		return time.Time{}, fmt.Errorf("no list files")
	}
	return newest.UTC().Truncate(time.Second), nil
}

// rebootState reads the flag file and the optional package list.
// required is true when the flag file exists. A missing pkgs file leaves
// the package list empty.
func rebootState(flagPath, pkgsPath string) (required bool, packages []string, err error) {
	packages = []string{}
	_, statErr := os.Stat(flagPath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return false, packages, nil
		}
		return false, packages, statErr
	}
	data, readErr := readFileString(pkgsPath, maxRebootPkgs)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			return true, packages, nil
		}
		return true, packages, readErr
	}
	return true, rebootPackages(data), nil
}

func rebootPackages(data string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	if out == nil {
		return []string{}
	}
	return out
}

// readFileString reads a whole small file. The files the agent opens
// (os-release, machine-id, uptime, dpkg status) are bounded; refuse anything
// larger than max so a substituted path cannot force a huge allocation.
func readFileString(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() > max {
		return "", fmt.Errorf("file larger than %d bytes", max)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return "", err
	}
	if int64(len(b)) > max {
		return "", fmt.Errorf("file larger than %d bytes", max)
	}
	return string(b), nil
}
