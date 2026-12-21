package server

import (
	"fmt"
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/semver"
)

// Policy decides the X-SPM-Agent-Status header for a report.
// Latest empty means the server does not mark agents outdated.
// Min empty means every semver is supported.
type Policy struct {
	Latest string
	Min    string
	// LatestExplicit is true when SPM_LATEST_AGENT_VERSION was set.
	// When false, Latest is this binary's version and the UI may raise the
	// latest agent version to the newest agent version any host reports.
	LatestExplicit bool
}

// PolicyFromEnv reads SPM_LATEST_AGENT_VERSION and SPM_MIN_AGENT_VERSION.
// An unset latest version defaults to self, which is the server binary's version.
func PolicyFromEnv(getenv func(string) string, self string) (Policy, error) {
	latest, err := versionEnv(getenv, "SPM_LATEST_AGENT_VERSION", self)
	if err != nil {
		return Policy{}, err
	}
	min, err := versionEnv(getenv, "SPM_MIN_AGENT_VERSION", "")
	if err != nil {
		return Policy{}, err
	}
	_, explicit := lookup(getenv, "SPM_LATEST_AGENT_VERSION")
	return Policy{Latest: latest, Min: min, LatestExplicit: explicit}, nil
}

func versionEnv(getenv func(string) string, key, fallback string) (string, error) {
	v, ok := lookup(getenv, key)
	if !ok {
		v = fallback
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if !semver.Valid(v) {
		return "", fmt.Errorf("%s %q is not valid semver", key, v)
	}
	return v, nil
}

func lookup(getenv func(string) string, key string) (string, bool) {
	if getenv == nil {
		return "", false
	}
	v := getenv(key)
	if strings.TrimSpace(v) == "" && v == "" {
		return "", false
	}
	// Distinguish unset from a blank value: both are empty from os.Getenv.
	// A blank value is invalid semver and rejected by versionEnv when the
	// key is present as whitespace. os.Getenv cannot tell them apart, so
	// whitespace-only is treated as unset and the fallback applies.
	if strings.TrimSpace(v) == "" {
		return "", false
	}
	return v, true
}

// Status returns "", "outdated", or "unsupported".
// Unsupported wins when version is older than Min.
// A version equal to Latest, or newer, has no status.
func Status(version string, pol Policy) (string, error) {
	if pol.Min != "" {
		c, err := semver.Compare(version, pol.Min)
		if err != nil {
			return "", err
		}
		if c < 0 {
			return "unsupported", nil
		}
	}
	if pol.Latest != "" {
		c, err := semver.Compare(version, pol.Latest)
		if err != nil {
			return "", err
		}
		if c < 0 {
			return "outdated", nil
		}
	}
	return "", nil
}
