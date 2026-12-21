package ui_test

import (
	"context"
	"html"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/auth"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
	"github.com/nexus-uw/simple-package-monitor/internal/ui"
)

func TestHostInfoRendered(t *testing.T) {
	ts, client, st := testServer(t)
	ctx := context.Background()
	hash, err := auth.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(ctx, "ada", hash); err != nil {
		t.Fatal(err)
	}
	hosts := []struct {
		name string
		os   report.OS
		env  string
		virt string
	}{
		{"noble", report.OS{ID: "ubuntu", VersionID: "24.04", PrettyName: "Ubuntu 24.04.4 LTS", VersionCodename: "noble"}, "vm", "kvm"},
		{"box", report.OS{ID: "debian", VersionID: "13", PrettyName: "Debian GNU/Linux 13 (trixie)", VersionCodename: "trixie"}, "container", "lxc"},
		{"old", report.OS{ID: "debian", VersionID: "11", PrettyName: "Debian GNU/Linux 11 (bullseye)", VersionCodename: "bullseye"}, "bare-metal", ""},
	}
	for _, h := range hosts {
		token, err := st.AddHost(ctx, h.name)
		if err != nil {
			t.Fatal(err)
		}
		host, err := st.Authenticate(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		rep := report.New("1.0.0", time.Now().UTC())
		rep.Host.Hostname = h.name
		rep.Host.OS = h.os
		rep.Host.Environment = h.env
		rep.Host.Virtualization = h.virt
		if err := st.SaveReport(ctx, host.ID, rep, []byte("{}"), store.Seen{}); err != nil {
			t.Fatal(err)
		}
	}
	resp := post(t, client, ts.URL+"/login", withCSRF(t, client, ts.URL+"/login", url.Values{"username": {"ada"}, "password": {"correct horse battery"}}))
	resp.Body.Close()

	now := time.Now()
	fleet := readAll(t, get(t, client, ts.URL+"/"))
	for _, h := range hosts {
		badge := ui.LifecycleBadge(store.OSInfo{OSID: h.os.ID, OSVersionID: h.os.VersionID, OSCodename: h.os.VersionCodename, OSPretty: h.os.PrettyName}, now)
		if badge.Label == "" {
			t.Fatalf("no badge for %s", h.name)
		}
		for _, want := range []string{h.os.PrettyName, ">" + ui.HostTypeLabel(h.env, h.virt) + "<", ">" + html.EscapeString(badge.Label) + "<"} {
			if !strings.Contains(fleet, want) {
				t.Errorf("fleet missing %q\n%s", want, fleet)
			}
		}
		detail := readAll(t, get(t, client, ts.URL+"/hosts/"+h.name))
		for _, want := range []string{"Host type: " + ui.HostTypeLabel(h.env, h.virt), ">" + html.EscapeString(badge.Label) + "<"} {
			if !strings.Contains(detail, want) {
				t.Errorf("detail %s missing %q\n%s", h.name, want, detail)
			}
		}
	}
	if !strings.Contains(fleet, "<th>OS</th><th>Type</th>") {
		t.Errorf("fleet headers\n%s", fleet)
	}
	if strings.Contains(fleet, "<script") {
		t.Errorf("fleet has script")
	}
}
