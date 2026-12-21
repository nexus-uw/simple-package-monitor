package vuln

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

type fakeFeeds struct {
	osvCalls   atomic.Int32
	kevCalls   atomic.Int32
	indexCalls atomic.Int32
	osvStatus  atomic.Int32
	kevStatus  atomic.Int32
	queries    chan map[string]any
}

func gz(s string) []byte {
	var b strings.Builder
	_ = b
	var buf writerBuf
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	return buf.b
}

type writerBuf struct{ b []byte }

func (w *writerBuf) Write(p []byte) (int, error) { w.b = append(w.b, p...); return len(p), nil }

func (f *fakeFeeds) server(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/query", func(w http.ResponseWriter, r *http.Request) {
		f.osvCalls.Add(1)
		var q map[string]any
		_ = json.NewDecoder(r.Body).Decode(&q)
		if f.queries != nil {
			f.queries <- q
		}
		if st := f.osvStatus.Load(); st != 0 && st != 200 {
			http.Error(w, "boom", int(st))
			return
		}
		if ver, _ := q["version"].(string); strings.Contains(ver, "0ubuntu3.5") || strings.Contains(ver, "deb12u1") && strings.HasPrefix(ver, "3.0.15") {
			// The candidate version is fixed for every fake record.
			fmt.Fprint(w, `{}`)
			return
		}
		pkg, _ := q["package"].(map[string]any)
		name, _ := pkg["name"].(string)
		eco, _ := pkg["ecosystem"].(string)
		switch {
		case eco == "Ubuntu:24.04:LTS" && name == "openssl":
			fmt.Fprint(w, `{"vulns":[
			 {"id":"UBUNTU-CVE-2024-13176","upstream":["CVE-2024-13176"],
			  "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},{"type":"Ubuntu","score":"low"}],
			  "affected":[{"package":{"name":"openssl","ecosystem":"Ubuntu:24.04:LTS"},"ecosystem_specific":{"ubuntu_priority":"medium"}}]},
			 {"id":"UBUNTU-CVE-2024-5535","upstream":["CVE-2024-5535"],
			  "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			  "affected":[{"package":{"name":"openssl","ecosystem":"Ubuntu:24.04:LTS"},"ecosystem_specific":{"ubuntu_priority":"low"}}]},
			 {"id":"USN-7264-1","related":[],"upstream":["CVE-2024-13176"],"affected":[{"package":{"name":"openssl","ecosystem":"Ubuntu:24.04:LTS"}}]}
			]}`)
		case eco == "Debian:12" && name == "openssl":
			fmt.Fprint(w, `{"vulns":[
			 {"id":"DEBIAN-CVE-2023-5678","upstream":["CVE-2023-5678"],
			  "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}],
			  "affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ecosystem_specific":{"urgency":"not yet assigned"}}]},
			 {"id":"DEBIAN-CVE-2024-0001","upstream":["CVE-2024-0001"],
			  "affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ecosystem_specific":{"urgency":"high"}}]},
			 {"id":"DEBIAN-CVE-2020-0002","upstream":["CVE-2020-0002"],"withdrawn":"2021-01-01",
			  "affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ecosystem_specific":{"urgency":"high"}}]}
			]}`)
		default:
			fmt.Fprint(w, `{}`)
		}
	})
	mux.HandleFunc("GET /kev.json", func(w http.ResponseWriter, r *http.Request) {
		f.kevCalls.Add(1)
		if st := f.kevStatus.Load(); st != 0 && st != 200 {
			http.Error(w, "boom", int(st))
			return
		}
		fmt.Fprint(w, `{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-5535","dateAdded":"2026-01-01"}]}`)
	})
	index := func(w http.ResponseWriter, r *http.Request) {
		f.indexCalls.Add(1)
		_, _ = w.Write(gz("Package: libssl3t64\nSource: openssl\nVersion: 3.0.13-0ubuntu3.1\n\nPackage: openssl\nVersion: 3.0.13\n\nPackage: libssl3\nSource: openssl\n\n"))
	}
	mux.HandleFunc("GET /ubuntu/dists/", index)
	mux.HandleFunc("GET /debian/dists/", index)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func seedHost(t *testing.T, st *store.Store, name string, os report.OS, pkgs ...report.Package) {
	t.Helper()
	ctx := context.Background()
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
	rep.Host.OS = os
	rep.Apt.Packages = pkgs
	for _, p := range pkgs {
		rep.Apt.PendingCount++
		if p.Security {
			rep.Apt.SecurityCount++
		}
	}
	if err := st.SaveReport(ctx, host.ID, rep, []byte("{}"), store.Seen{}); err != nil {
		t.Fatal(err)
	}
}

func newSyncer(t *testing.T, st *store.Store, srv *httptest.Server, now func() time.Time) *Syncer {
	return New(st, Options{
		OSVURL: srv.URL, KEVURL: srv.URL + "/kev.json",
		DebianURL: srv.URL + "/debian", UbuntuURL: srv.URL + "/ubuntu", PortsURL: srv.URL + "/ubuntu",
		Now: now, Log: io.Discard,
	})
}

func TestSyncUbuntuBinaryKEVAndTTL(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ubuntu := report.OS{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}
	libssl := report.Package{Name: "libssl3t64", Arch: "amd64", Installed: "3.0.13-0ubuntu3.1", Candidate: "3.0.13-0ubuntu3.5", Security: true, Origin: "Ubuntu:24.04/noble-security"}
	openssl := report.Package{Name: "openssl", Arch: "amd64", Installed: "3.0.13-0ubuntu3.1", Candidate: "3.0.13-0ubuntu3.5", Security: true, Origin: "Ubuntu:24.04/noble-security"}
	seedHost(t, st, "u1", ubuntu, libssl)
	seedHost(t, st, "u2", ubuntu, openssl)

	f := &fakeFeeds{queries: make(chan map[string]any, 10)}
	srv := f.server(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	s := newSyncer(t, st, srv, func() time.Time { return now })
	s.RunOnce(ctx)

	// Two hosts share (source openssl, version): one OSV query.
	// One query for the installed version and one for the candidate.
	if got := f.osvCalls.Load(); got != 2 {
		t.Fatalf("osv calls = %d, want 1", got)
	}
	q := <-f.queries
	pkg := q["package"].(map[string]any)
	if pkg["name"] != "openssl" || pkg["ecosystem"] != "Ubuntu:24.04:LTS" || q["version"] != "3.0.13-0ubuntu3.1" {
		t.Fatalf("query = %v", q)
	}
	if f.kevCalls.Load() != 1 {
		t.Fatalf("kev calls = %d", f.kevCalls.Load())
	}

	fleet, err := st.ListFleet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(fleet) != 2 {
		t.Fatalf("fleet = %d", len(fleet))
	}
	for _, h := range fleet {
		if h.MaxSeverity != "medium" || h.KEVCount != 1 || h.CriticalCount != 0 {
			t.Errorf("%s: severity %q kev %d critical %d", h.Name, h.MaxSeverity, h.KEVCount, h.CriticalCount)
		}
	}
	view, err := st.HostViewByName(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	p := view.Packages[0]
	if p.Name != "libssl3t64" || p.Severity != "medium" || !p.KEV {
		t.Fatalf("pkg = %+v", p)
	}
	if len(p.CVEs) != 2 {
		t.Fatalf("cves = %+v", p.CVEs)
	}
	if p.CVEs[0].CVE != "CVE-2024-5535" || !p.CVEs[0].KEV || p.CVEs[0].URL != "https://nvd.nist.gov/vuln/detail/CVE-2024-5535" {
		t.Errorf("first cve = %+v", p.CVEs[0])
	}
	// Ubuntu priority medium beats CVSS low for CVE-2024-13176.
	if p.CVEs[1].CVE != "CVE-2024-13176" || p.CVEs[1].Severity != "medium" {
		t.Errorf("second cve = %+v", p.CVEs[1])
	}

	// Fresh cache: nothing refetched.
	s.RunOnce(ctx)
	if f.osvCalls.Load() != 2 || f.kevCalls.Load() != 1 {
		t.Fatalf("refetched while fresh: osv %d kev %d", f.osvCalls.Load(), f.kevCalls.Load())
	}
	// After 6h packages refresh, KEV stays cached until 24h.
	now = now.Add(6*time.Hour + time.Minute)
	s.RunOnce(ctx)
	if f.osvCalls.Load() != 4 || f.kevCalls.Load() != 1 {
		t.Fatalf("after 6h: osv %d kev %d", f.osvCalls.Load(), f.kevCalls.Load())
	}
	now = now.Add(18 * time.Hour)
	s.RunOnce(ctx)
	if f.kevCalls.Load() != 2 {
		t.Fatalf("after 24h: kev %d", f.kevCalls.Load())
	}
}

func TestSyncDebianUrgency(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seedHost(t, st, "d1", report.OS{ID: "debian", VersionID: "12"},
		report.Package{Name: "libssl3", Arch: "amd64", Installed: "3.0.11-1~deb12u2", Candidate: "3.0.15-1~deb12u1", Security: true, Origin: "Debian:12/bookworm-security"},
		report.Package{Name: "bash", Arch: "amd64", Installed: "5.2", Candidate: "5.2.1"})
	f := &fakeFeeds{}
	srv := f.server(t)
	newSyncer(t, st, srv, nil).RunOnce(ctx)
	view, err := st.HostViewByName(ctx, "d1")
	if err != nil {
		t.Fatal(err)
	}
	var ssl, bash store.HostPkg
	for _, p := range view.Packages {
		switch p.Name {
		case "libssl3":
			ssl = p
		case "bash":
			bash = p
		}
	}
	if ssl.Severity != "high" || ssl.KEV || len(ssl.CVEs) != 2 {
		t.Fatalf("libssl3 = %+v", ssl)
	}
	if bash.Severity != "" || len(bash.CVEs) != 0 {
		t.Fatalf("non-security bash enriched: %+v", bash)
	}
	if f.osvCalls.Load() != 2 {
		t.Fatalf("osv calls = %d", f.osvCalls.Load())
	}
}

func TestSyncUpstreamFailuresKeepCache(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seedHost(t, st, "u1", report.OS{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"},
		report.Package{Name: "openssl", Arch: "amd64", Installed: "3.0.13-0ubuntu3.1", Candidate: "3.0.13-0ubuntu3.5", Security: true, Origin: "Ubuntu:24.04/noble-security"})
	f := &fakeFeeds{}
	srv := f.server(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	s := newSyncer(t, st, srv, func() time.Time { return now })
	s.RunOnce(ctx)
	before, err := st.HostViewByName(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if before.Packages[0].Severity != "medium" || !before.Packages[0].KEV {
		t.Fatalf("before = %+v", before.Packages[0])
	}

	f.osvStatus.Store(500)
	f.kevStatus.Store(503)
	now = now.Add(25 * time.Hour)
	s.RunOnce(ctx) // must not panic
	after, err := st.HostViewByName(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if after.Packages[0].Severity != "medium" || !after.Packages[0].KEV || len(after.Packages[0].CVEs) != 2 {
		t.Fatalf("cache lost after failure: %+v", after.Packages[0])
	}
	if f.kevCalls.Load() != 2 {
		t.Fatalf("kev calls = %d", f.kevCalls.Load())
	}
	// Failed KEV sync is retried on the next run.
	f.kevStatus.Store(200)
	f.osvStatus.Store(200)
	s.RunOnce(ctx)
	if f.kevCalls.Load() != 3 {
		t.Fatalf("kev retry calls = %d", f.kevCalls.Load())
	}
}

func TestSyncKEVUpdateReflagsCache(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seedHost(t, st, "d1", report.OS{ID: "debian", VersionID: "12"},
		report.Package{Name: "openssl", Arch: "amd64", Installed: "3.0.11-1~deb12u2", Candidate: "3.0.15-1~deb12u1", Security: true, Origin: "Debian:12/bookworm-security"})
	// Store a summary before any KEV data exists.
	if err := st.SavePkgVuln(ctx, store.PkgVuln{
		Ecosystem: "Debian:12", PkgName: "openssl", InstalledVersion: "3.0.11-1~deb12u2", MaxSeverity: "high",
		CVEs:      []store.VulnCVE{{ID: "DEBIAN-CVE-2024-0001", CVE: "CVE-2024-0001", Severity: "high", URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"}},
		FetchedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceKEV(ctx, []store.KEVEntry{{CVEID: "cve-2024-0001", DateAdded: "2026-02-02"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, err := st.ApplyKEV(ctx); err != nil || n != 1 {
		t.Fatalf("apply kev = %d, %v", n, err)
	}
	view, err := st.HostViewByName(ctx, "d1")
	if err != nil {
		t.Fatal(err)
	}
	if !view.Packages[0].KEV || !view.Packages[0].CVEs[0].KEV {
		t.Fatalf("not reflagged: %+v", view.Packages[0])
	}
	set, err := st.KEVSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set["CVE-2024-0001"]; !ok {
		t.Fatalf("kev set = %v", set)
	}
	fleet, err := st.ListFleet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(fleet) != 1 || fleet[0].KEVCount != 1 || fleet[0].MaxSeverity != "high" || fleet[0].HighCount != 1 {
		t.Fatalf("fleet = %+v", fleet)
	}
}

func TestFixedByCandidateDropsStillAffected(t *testing.T) {
	installed := []Record{{ID: "A"}, {ID: "B"}, {ID: "C"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q map[string]any
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q["version"] == "2" {
			fmt.Fprint(w, `{"vulns":[{"id":"B"}]}`)
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := New(st, Options{OSVURL: srv.URL})
	got := s.fixedByCandidate(context.Background(), "Debian:12", "openssl", []*target{{version: "1", candidate: "2"}}, installed)
	if len(got) != 2 || got[0].ID != "A" || got[1].ID != "C" {
		t.Fatalf("fixed = %+v", got)
	}
	// Disagreeing candidates keep the installed list.
	got = s.fixedByCandidate(context.Background(), "Debian:12", "openssl", []*target{{version: "1", candidate: "2"}, {version: "1", candidate: "3"}}, installed)
	if len(got) != 3 {
		t.Fatalf("disagree = %+v", got)
	}
}
