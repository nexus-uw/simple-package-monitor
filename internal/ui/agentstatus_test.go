package ui_test

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/server"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
	"github.com/nexus-uw/simple-package-monitor/internal/ui"
)

// agentFleet starts a TLS server with pol, adds one host per name and agent
// version, logs in, and returns a logged-in client.
func agentFleet(t *testing.T, pol server.Policy, agents map[string]string) (*httptest.Server, *http.Client) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	for name, version := range agents {
		token, err := st.AddHost(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if version == "" {
			continue
		}
		host, err := st.Authenticate(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		rep := report.New(version, time.Now().UTC())
		rep.Host.Hostname = name + ".example"
		if err := st.SaveReport(ctx, host.ID, rep, []byte("{}"), store.Seen{}); err != nil {
			t.Fatal(err)
		}
	}
	ts := httptest.NewTLSServer(server.New(st, pol, io.Discard))
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{"username": {"ada"}, "password": {"correct horse battery"}}))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %d", resp.StatusCode)
	}
	return ts, client
}

// agentCell returns the Agent column HTML for the fleet row linking to host.
func agentCell(t *testing.T, page, host string) string {
	t.Helper()
	i := strings.Index(page, "href=\"/hosts/"+host+"\"")
	if i < 0 {
		t.Fatalf("no row for %s\n%s", host, page)
	}
	rest := page[i:]
	end := strings.Index(rest, "</tr>")
	cells := strings.Split(rest[:end], "<td>")
	// Host, OS, Type, Last report, Pending, Security, Unattended, Agent, stale.
	if len(cells) < 9 {
		t.Fatalf("row for %s has %d cells\n%s", host, len(cells), rest[:end])
	}
	return cells[7]
}

var calloutRe = regexp.MustCompile("<p class=\"callout[^\"]*\">([^<]*)</p>")

func callout(page string) string {
	m := calloutRe.FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return m[1]
}

func TestEffectiveLatest(t *testing.T) {
	reported := []string{"0.1.0~git30.aaa", "", "not-a-version", "0.1.0~git45.bbb"}
	cases := []struct {
		name string
		pol  ui.AgentPolicy
		want string
	}{
		{"unset uses newest fleet agent", ui.AgentPolicy{Latest: "0.0.0-dev+abc"}, "0.1.0~git45.bbb"},
		{"unset keeps newer server", ui.AgentPolicy{Latest: "0.1.0~git48.ccc"}, "0.1.0~git48.ccc"},
		{"explicit is exact", ui.AgentPolicy{Latest: "0.1.0~git40.ddd", LatestExplicit: true}, "0.1.0~git40.ddd"},
		{"explicit older than fleet is exact", ui.AgentPolicy{Latest: "0.0.0-dev+abc", LatestExplicit: true}, "0.0.0-dev+abc"},
		{"empty latest stays disabled", ui.AgentPolicy{}, ""},
	}
	for _, c := range cases {
		if got := c.pol.EffectiveLatest(reported); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFleetFlagsOlderRollingAgent(t *testing.T) {
	// spm-server built from an older image reports 0.0.0-dev; one host has a newer agent.
	ts, client := agentFleet(t, server.Policy{Latest: "0.0.0-dev+0123456789ab"}, map[string]string{
		"lagging": "0.1.0~git30.aaa",
		"newest":  "0.1.0~git45.bbb",
		"quiet":   "",
	})
	page := readAll(t, get(t, client, ts.URL+"/"))
	lag := agentCell(t, page, "lagging")
	if !strings.Contains(lag, "<span class=\"badge agent warn\" title=\"Latest agent is 0.1.0~git45.bbb; upgrade with sudo apt update &amp;&amp; sudo apt install spm-agent\">outdated</span>") {
		t.Errorf("lagging cell %q", lag)
	}
	if got := agentCell(t, page, "newest"); strings.Contains(got, "badge") {
		t.Errorf("newest cell %q", got)
	}
	if got := callout(page); !strings.HasPrefix(got, "1 agent out of date (latest 0.1.0~git45.bbb)") {
		t.Errorf("callout %q\n%s", got, page)
	}
	if !strings.Contains(page, "<p class=\"callout warn\">") {
		t.Errorf("callout class\n%s", page)
	}
	if strings.Index(page, "class=\"callout") > strings.Index(page, "<table>\n<tr><th>Host</th>") {
		t.Errorf("callout not above table\n%s", page)
	}

	detail := readAll(t, get(t, client, ts.URL+"/hosts/lagging"))
	if !strings.Contains(detail, "Agent 0.1.0~git30.aaa <span class=\"badge agent warn\"") ||
		!strings.Contains(detail, ">outdated</span> (latest 0.1.0~git45.bbb)") ||
		!strings.Contains(detail, "sudo apt install spm-agent") {
		t.Errorf("detail\n%s", detail)
	}
	newest := readAll(t, get(t, client, ts.URL+"/hosts/newest"))
	if strings.Contains(newest, "outdated") || strings.Contains(newest, "(latest") {
		t.Errorf("newest detail\n%s", newest)
	}
	for _, body := range []string{page, detail} {
		if strings.Contains(body, "<script") {
			t.Errorf("script tag\n%s", body)
		}
	}
}

func TestFleetServerNewerThanAgents(t *testing.T) {
	ts, client := agentFleet(t, server.Policy{Latest: "0.1.0~git48.ccc"}, map[string]string{
		"a": "0.1.0~git30.aaa",
		"b": "0.1.0~git45.bbb",
		"c": "0.1.0~git48.ccc",
		"d": "0.1.0~git48.eee",
	})
	page := readAll(t, get(t, client, ts.URL+"/"))
	for _, h := range []string{"a", "b"} {
		if got := agentCell(t, page, h); !strings.Contains(got, ">outdated</span>") {
			t.Errorf("%s cell %q", h, got)
		}
	}
	for _, h := range []string{"c", "d"} {
		if got := agentCell(t, page, h); strings.Contains(got, "badge") {
			t.Errorf("%s cell %q", h, got)
		}
	}
	if got := callout(page); !strings.HasPrefix(got, "2 agents out of date (latest 0.1.0~git48.ccc)") {
		t.Errorf("callout %q", got)
	}
}

func TestFleetExplicitLatestWins(t *testing.T) {
	ts, client := agentFleet(t, server.Policy{Latest: "0.1.0~git30.aaa", LatestExplicit: true}, map[string]string{
		"a": "0.1.0~git30.aaa",
		"b": "0.1.0~git45.bbb",
	})
	page := readAll(t, get(t, client, ts.URL+"/"))
	for _, h := range []string{"a", "b"} {
		if got := agentCell(t, page, h); strings.Contains(got, "badge") {
			t.Errorf("%s cell %q", h, got)
		}
	}
	if got := callout(page); got != "" {
		t.Errorf("callout %q", got)
	}

	ts, client = agentFleet(t, server.Policy{Latest: "0.1.0", LatestExplicit: true}, map[string]string{
		"a": "0.1.0~git30.aaa",
		"b": "0.1.0~git45.bbb",
	})
	page = readAll(t, get(t, client, ts.URL+"/"))
	if got := callout(page); !strings.HasPrefix(got, "2 agents out of date (latest 0.1.0)") {
		t.Errorf("callout %q", got)
	}
}

func TestFleetUnsupportedBannerAndBadge(t *testing.T) {
	ts, client := agentFleet(t, server.Policy{Latest: "0.1.0~git45.bbb", Min: "0.1.0~git40.ccc"}, map[string]string{
		"ancient": "0.1.0~git30.aaa",
		"behind":  "0.1.0~git42.ddd",
		"current": "0.1.0~git45.bbb",
	})
	page := readAll(t, get(t, client, ts.URL+"/"))
	if got := agentCell(t, page, "ancient"); !strings.Contains(got, "<span class=\"badge agent bad\"") || !strings.Contains(got, ">unsupported</span>") {
		t.Errorf("ancient cell %q", got)
	}
	if got := agentCell(t, page, "behind"); !strings.Contains(got, ">outdated</span>") {
		t.Errorf("behind cell %q", got)
	}
	if got := callout(page); !strings.HasPrefix(got, "1 agent unsupported, 1 out of date (latest 0.1.0~git45.bbb)") {
		t.Errorf("callout %q", got)
	}
	if !strings.Contains(page, "<p class=\"callout bad\">") {
		t.Errorf("callout class\n%s", page)
	}
	detail := readAll(t, get(t, client, ts.URL+"/hosts/ancient"))
	if !strings.Contains(detail, "<span class=\"badge agent bad\"") || !strings.Contains(detail, ">unsupported</span> (latest 0.1.0~git45.bbb)") {
		t.Errorf("ancient detail\n%s", detail)
	}
}

func TestFleetAllCurrentNoBanner(t *testing.T) {
	ts, client := agentFleet(t, server.Policy{Latest: "0.1.0~git45.bbb"}, map[string]string{
		"a": "0.1.0~git45.bbb",
		"b": "0.1.0~git45.ccc",
	})
	page := readAll(t, get(t, client, ts.URL+"/"))
	body := page[strings.Index(page, "<body>"):]
	if strings.Contains(body, "callout") || strings.Contains(body, "outdated") || strings.Contains(body, "out of date") {
		t.Errorf("unexpected banner or badge\n%s", page)
	}
}

func TestAgentBadgeDarkCSS(t *testing.T) {
	ts, client := agentFleet(t, server.Policy{Latest: "0.1.0~git45.bbb"}, map[string]string{"a": "0.1.0~git30.aaa"})
	page := readAll(t, get(t, client, ts.URL+"/"))
	dark := strings.Index(page, "@media (prefers-color-scheme: dark)")
	if dark < 0 {
		t.Fatalf("no dark media query\n%s", page)
	}
	for _, sel := range []string{".agent.warn", ".agent.bad", ".callout"} {
		if !strings.Contains(page[:dark], sel) {
			t.Errorf("light CSS missing %s", sel)
		}
		if !strings.Contains(page[dark:], sel) {
			t.Errorf("dark CSS missing %s", sel)
		}
	}
	if strings.Contains(page, "<script") {
		t.Errorf("script tag\n%s", page)
	}
}
