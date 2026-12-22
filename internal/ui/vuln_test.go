package ui_test

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
	"github.com/nexus-uw/simple-package-monitor/internal/ui"
)

func TestVulnSeverityAndKEVRendered(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	add := func(name string, pkgs ...report.Package) {
		token, err := st.AddHost(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		host, err := st.Authenticate(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		rep := report.New("1.0.0", time.Now().UTC())
		rep.Host.Hostname = name
		rep.Host.OS = report.OS{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}
		rep.Apt.Packages = pkgs
		if err := st.SaveReport(ctx, host.ID, rep, []byte("{}"), store.Seen{}); err != nil {
			t.Fatal(err)
		}
	}
	sec := func(name, installed string) report.Package {
		return report.Package{Name: name, Arch: "amd64", Installed: installed, Candidate: installed + "+1", Security: true, Origin: "Ubuntu:24.04/noble-security"}
	}
	add("kevhost", sec("libssl3t64", "3.0.13-0ubuntu3.1"), sec("curl", "8.5.0-2ubuntu10"))
	add("medhost", sec("zlib1g", "1.3"))
	add("plain", sec("bash", "5.2"))

	now := time.Now().UTC()
	for _, v := range []store.PkgVuln{
		{Ecosystem: "Ubuntu:24.04:LTS", PkgName: "libssl3t64", InstalledVersion: "3.0.13-0ubuntu3.1", MaxSeverity: "critical", KEV: true,
			CVEs: []store.VulnCVE{
				{ID: "UBUNTU-CVE-2024-5535", CVE: "CVE-2024-5535", Severity: "critical", KEV: true, URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-5535"},
				{ID: "UBUNTU-CVE-2024-13176", CVE: "CVE-2024-13176", Severity: "medium", URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-13176"},
			}, FetchedAt: now},
		{Ecosystem: "Ubuntu:24.04:LTS", PkgName: "curl", InstalledVersion: "8.5.0-2ubuntu10", MaxSeverity: "low",
			CVEs: []store.VulnCVE{{ID: "USN-7000-1", CVE: "USN-7000-1", Severity: "low", URL: "https://osv.dev/vulnerability/USN-7000-1"}}, FetchedAt: now},
		{Ecosystem: "Ubuntu:24.04:LTS", PkgName: "zlib1g", InstalledVersion: "1.3", MaxSeverity: "medium",
			CVEs: []store.VulnCVE{{ID: "UBUNTU-CVE-2025-1", CVE: "CVE-2025-0001", Severity: "medium", URL: "javascript:alert(1)"}}, FetchedAt: now},
	} {
		if err := st.SavePkgVuln(ctx, v); err != nil {
			t.Fatal(err)
		}
	}

	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{"username": {"ada"}, "password": {"correct horse battery"}}))
	resp.Body.Close()

	fleet := readAll(t, get(t, client, ts.URL+"/"))
	for _, want := range []string{
		`<p class="banner kev" role="alert">1 host has a known exploited vulnerability (CISA KEV)`,
		`<span class="sev critical"`,
		`<span class="sev kev"`,
		`<span class="sev medium"`,
		`.sev.kev { background: #b42318;`,
		`prefers-color-scheme: dark`,
	} {
		if !strings.Contains(fleet, want) {
			t.Errorf("fleet missing %q\n%s", want, fleet)
		}
	}
	if strings.Contains(fleet, "<script") {
		t.Error("fleet has a script tag")
	}
	// KEV host sorts above the medium host, which sorts above the unchecked host.
	ik, im, ip := strings.Index(fleet, "/hosts/kevhost"), strings.Index(fleet, "/hosts/medhost"), strings.Index(fleet, "/hosts/plain")
	if !(ik < im && im < ip) {
		t.Errorf("order kev=%d med=%d plain=%d\n%s", ik, im, ip, fleet)
	}

	detail := readAll(t, get(t, client, ts.URL+"/hosts/kevhost"))
	for _, want := range []string{
		`<span class="sev critical"`,
		`<span class="sev kev"`,
		`<span class="sev low"`,
		`<a href="https://nvd.nist.gov/vuln/detail/CVE-2024-5535" rel="noopener noreferrer" class="kev-cve"`,
		`<a href="https://nvd.nist.gov/vuln/detail/CVE-2024-13176" rel="noopener noreferrer">CVE-2024-13176</a>`,
		`<a href="https://osv.dev/vulnerability/USN-7000-1" rel="noopener noreferrer">USN-7000-1</a>`,
	} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail missing %q\n%s", want, detail)
		}
	}
	if strings.Contains(detail, "<script") || strings.Contains(detail, "banner kev") {
		t.Errorf("detail unexpected content\n%s", detail)
	}
	zlib := readAll(t, get(t, client, ts.URL+"/hosts/medhost"))
	if strings.Contains(zlib, "javascript:") || !strings.Contains(zlib, "CVE-2025-0001") {
		t.Errorf("unsafe URL rendered or CVE missing\n%s", zlib)
	}
	if strings.Contains(zlib, "sev kev") {
		t.Errorf("medhost should not show KEV\n%s", zlib)
	}
}

func TestKEVBannerText(t *testing.T) {
	if got := ui.KEVBanner([]ui.Row{{}, {}}); got != "" {
		t.Errorf("banner = %q", got)
	}
	if got := ui.KEVBanner([]ui.Row{{KEVCount: 2}, {KEVCount: 1}}); !strings.HasPrefix(got, "2 hosts have") {
		t.Errorf("banner = %q", got)
	}
}

func TestFleetSortKEVAndSeverity(t *testing.T) {
	rows := ui.BuildFleet([]store.FleetHost{
		{Name: "many", Security: 9, Pending: 9},
		{Name: "high", Security: 1, Pending: 1, MaxSeverity: "high", Checked: true},
		{Name: "kev", Security: 1, Pending: 1, MaxSeverity: "low", KEVCount: 1, Checked: true},
		{Name: "crit", Security: 1, Pending: 1, MaxSeverity: "critical", Checked: true},
	}, time.Now(), ui.AgentPolicy{}, "")
	var got []string
	for _, r := range rows {
		got = append(got, r.Name)
	}
	if strings.Join(got, ",") != "kev,crit,high,many" {
		t.Errorf("order = %v", got)
	}
}
