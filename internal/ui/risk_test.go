package ui_test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestFleetRiskClarityAndHostHoldBadges(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	add := func(name string, reboot bool, pkgs ...report.Package) {
		tok, err := st.AddHost(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		h, err := st.Authenticate(ctx, tok)
		if err != nil {
			t.Fatal(err)
		}
		rep := report.New("1.0.0", time.Now().UTC())
		rep.Host.Hostname = name + ".example.com"
		rep.Host.OS = report.OS{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}
		rep.RebootRequired.Required = reboot
		rep.Apt.Packages = pkgs
		rep.Apt.PendingCount = len(pkgs)
		sec := 0
		for _, p := range pkgs {
			if p.Security {
				sec++
			}
		}
		rep.Apt.SecurityCount = sec
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SaveReport(ctx, h.ID, rep, raw, store.Seen{OSID: "ubuntu", OSVersionID: "24.04"}); err != nil {
			t.Fatal(err)
		}
	}

	add("sec-01", false,
		report.Package{Name: "openssl", Arch: "amd64", Installed: "3.0.1", Candidate: "3.0.2", Security: true, Origin: "Ubuntu:24.04/noble-security"},
	)
	add("reboot-01", true)
	add("calm-01", false,
		report.Package{Name: "curl", Arch: "amd64", Installed: "8.5.0", Candidate: "8.5.1", Origin: "Ubuntu:24.04/noble-updates"},
		report.Package{Name: "fwupd", Arch: "amd64", Installed: "1.9.10", Candidate: "1.9.20", HeldBack: true, HoldReason: report.HoldKeptBack, Origin: "Ubuntu:24.04/noble-updates"},
		report.Package{Name: "pkg-held", Arch: "amd64", Installed: "2.0", Candidate: "2.1", HeldBack: true, HoldReason: report.HoldManual},
		report.Package{Name: "pkg-phased", Arch: "amd64", Installed: "3.0", Candidate: "3.1", HeldBack: true, HoldReason: report.HoldPhased},
		report.Package{Name: "libnewdep1", Arch: "amd64", Installed: "", Candidate: "1.0-1", Security: true, Origin: "Ubuntu:24.04/noble-security"},
	)

	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{"username": {"ada"}, "password": {"correct horse battery"}}))
	resp.Body.Close()

	fleet := readAll(t, get(t, client, ts.URL+"/"))
	for _, want := range []string{
		`class="risk-summary"`,
		`<th>Risk</th>`,
		`Security updates</span>`,
		`Reboot needed</span>`,
		`>OK</span>`,
		`prefers-color-scheme: dark`,
	} {
		if !strings.Contains(fleet, want) {
			t.Errorf("fleet missing %q\n%s", want, fleet)
		}
	}
	if strings.Contains(fleet, "<script") {
		t.Error("fleet contains script tag")
	}
	// At-risk hosts sort ahead of OK host.
	iSec, iReb, iCalm := strings.Index(fleet, "/hosts/sec-01"), strings.Index(fleet, "/hosts/reboot-01"), strings.Index(fleet, "/hosts/calm-01")
	if !(iSec < iReb && iReb < iCalm) {
		t.Errorf("order sec=%d reboot=%d calm=%d", iSec, iReb, iCalm)
	}

	detail := readAll(t, get(t, client, ts.URL+"/hosts/calm-01"))
	for _, want := range []string{
		`No installed security updates pending`,
		`Installed upgrades`,
		`Kept back / held / phased`,
		`New dependencies (not installed)`,
		`<span class="hold new-dep"`,
		`<span class="hold kept-back"`,
		`<span class="hold held"`,
		`<span class="hold phased"`,
		`(new)</span> -&gt; 1.0-1`,
	} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail missing %q\n%s", want, detail)
		}
	}
	if strings.Contains(detail, "<script") || strings.Contains(detail, ">yes<") {
		t.Errorf("unexpected script or yes security cell in calm-01 detail\n%s", detail)
	}
}
