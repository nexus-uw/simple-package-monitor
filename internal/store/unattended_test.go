package store

import (
	"context"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestUnattendedGrace(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	now := time.Now().UTC()
	auto := mustHost(t, st, "auto")
	manual := mustHost(t, st, "manual")
	old := mustHost(t, st, "old")
	bare := mustHost(t, st, "bare")
	saveSec(t, st, auto, &report.Unattended{Installed: true, Enabled: true, Origins: []string{"origin=Debian"}, AutomaticReboot: true})
	saveSec(t, st, manual, &report.Unattended{Installed: true, Enabled: false, Origins: []string{}})
	saveSec(t, st, old, nil)
	saveSec(t, st, bare, &report.Unattended{Installed: false, Origins: []string{}})

	young := now.Add(-time.Hour).UnixMilli()
	aged := now.Add(-UnattendedGrace - time.Hour).UnixMilli()
	if _, err := st.db.Exec(`UPDATE packages SET first_seen = ? WHERE host_id = ?`, young, auto); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE packages SET first_seen = ? WHERE host_id = ?`, aged, manual); err != nil {
		t.Fatal(err)
	}
	// manual's package is old; the grace does not apply because upgrades are off.
	// Give manual a young first_seen too so only the enabled flag differs.
	if _, err := st.db.Exec(`UPDATE packages SET first_seen = ? WHERE host_id = ?`, young, manual); err != nil {
		t.Fatal(err)
	}

	fleet, err := st.ListFleet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]FleetHost{}
	for _, h := range fleet {
		by[h.Name] = h
	}
	if by["auto"].Security != 0 || by["auto"].Unattended != "" {
		t.Fatalf("auto %+v", by["auto"])
	}
	if by["manual"].Security != 1 || by["manual"].Unattended != "off" {
		t.Fatalf("manual %+v", by["manual"])
	}
	if by["old"].Security != 1 || by["old"].Unattended != "" {
		t.Fatalf("old agent %+v", by["old"])
	}
	if by["bare"].Security != 1 || by["bare"].Unattended != "not installed" {
		t.Fatalf("bare %+v", by["bare"])
	}

	if _, err := st.db.Exec(`UPDATE packages SET first_seen = ? WHERE host_id = ?`, aged, auto); err != nil {
		t.Fatal(err)
	}
	hosts, err := st.AlertHosts(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, h := range hosts {
		seen[h.Name] = len(h.SecuritySince)
	}
	if seen["auto"] != 1 {
		t.Fatalf("aged auto still counts: %+v", seen)
	}
	if _, err := st.db.Exec(`UPDATE packages SET first_seen = ? WHERE host_id = ?`, young, auto); err != nil {
		t.Fatal(err)
	}
	hosts, err = st.AlertHosts(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	seen = map[string]int{}
	for _, h := range hosts {
		seen[h.Name] = len(h.SecuritySince)
	}
	if seen["auto"] != 0 || seen["manual"] != 1 || seen["old"] != 1 {
		t.Fatalf("grace %+v", seen)
	}

	view, err := st.HostViewByName(ctx, "auto")
	if err != nil || !view.UUKnown || !view.UUEnabled || !view.UUInstalled || view.UUOrigins != "origin=Debian" {
		t.Fatalf("view %+v %v", view, err)
	}
	plain, err := st.HostViewByName(ctx, "old")
	if err != nil || plain.UUKnown {
		t.Fatalf("old view %+v %v", plain, err)
	}
}

func saveSec(t *testing.T, st *Store, hostID int64, uu *report.Unattended) {
	t.Helper()
	rep := report.New("1.0.0", time.Now().UTC())
	rep.Host.Hostname = "h"
	rep.Apt.Packages = []report.Package{{
		Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "security",
	}}
	rep.Apt.PendingCount = 1
	rep.Apt.SecurityCount = 1
	rep.Unattended = uu
	if err := st.SaveReport(context.Background(), hostID, rep, []byte(`{}`), Seen{}); err != nil {
		t.Fatal(err)
	}
}
