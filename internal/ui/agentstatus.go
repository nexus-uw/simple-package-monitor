package ui

import (
	"fmt"

	"github.com/nexus-uw/simple-package-monitor/internal/semver"
)

// AgentPolicy is the agent version policy the UI reports against.
// Latest empty means agents are never marked outdated.
// Min empty means every semver is supported.
// LatestExplicit is true when SPM_LATEST_AGENT_VERSION was set. When it is
// false, Latest is the server binary's own version, and the UI uses the
// newest valid agent version any host reports if that is newer.
type AgentPolicy struct {
	Latest         string
	Min            string
	LatestExplicit bool
}

// EffectiveLatest returns the agent version the UI treats as latest.
// An explicit SPM_LATEST_AGENT_VERSION is used as is. Otherwise it is the
// newer of Latest and the newest valid version in reported.
func (p AgentPolicy) EffectiveLatest(reported []string) string {
	latest := p.Latest
	if p.LatestExplicit || latest == "" || !semver.Valid(latest) {
		return latest
	}
	for _, v := range reported {
		if v == "" || !semver.Valid(v) {
			continue
		}
		if c, err := semver.Compare(v, latest); err == nil && c > 0 {
			latest = v
		}
	}
	return latest
}

// status returns "", "outdated", or "unsupported" for version against latest.
// Unsupported wins over outdated.
func (p AgentPolicy) status(version, latest string) string {
	if version == "" || !semver.Valid(version) {
		return ""
	}
	if p.Min != "" {
		if c, err := semver.Compare(version, p.Min); err == nil && c < 0 {
			return "unsupported"
		}
	}
	if latest != "" {
		if c, err := semver.Compare(version, latest); err == nil && c < 0 {
			return "outdated"
		}
	}
	return ""
}

// AgentBadge is the styled outdated or unsupported label next to an agent version.
type AgentBadge struct {
	Label string
	Class string
	Title string
}

func agentBadge(status, latest string) AgentBadge {
	if status == "" {
		return AgentBadge{}
	}
	b := AgentBadge{Label: status, Class: "warn"}
	if status == "unsupported" {
		b.Class = "bad"
	}
	b.Title = "Upgrade with sudo apt update && sudo apt install spm-agent"
	if latest != "" {
		b.Title = "Latest agent is " + latest + "; upgrade with sudo apt update && sudo apt install spm-agent"
	}
	return b
}

// AgentSummary is the fleet banner counting agents that need an upgrade.
type AgentSummary struct {
	Text  string
	Class string
}

func agentSummary(rows []Row, latest string) AgentSummary {
	outdated, unsupported := 0, 0
	for _, r := range rows {
		switch r.AgentStatus {
		case "outdated":
			outdated++
		case "unsupported":
			unsupported++
		}
	}
	if outdated+unsupported == 0 {
		return AgentSummary{}
	}
	agents := func(n int) string {
		if n == 1 {
			return "1 agent"
		}
		return fmt.Sprintf("%d agents", n)
	}
	var text string
	switch {
	case unsupported > 0 && outdated > 0:
		text = agents(unsupported) + " unsupported, " + fmt.Sprintf("%d", outdated) + " out of date"
	case unsupported > 0:
		text = agents(unsupported) + " unsupported"
	default:
		text = agents(outdated) + " out of date"
	}
	if latest != "" {
		text += " (latest " + latest + ")"
	}
	class := "warn"
	if unsupported > 0 {
		class = "bad"
	}
	return AgentSummary{Text: text + ". Upgrade with sudo apt update && sudo apt install spm-agent.", Class: class}
}
