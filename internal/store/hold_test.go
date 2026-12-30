package store

import (
	"context"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestStoreExcludesUninstalledDepsFromSecurityAndBackfillsHoldReason(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHost(ctx, "web-01"); err != nil {
		t.Fatal(err)
	}
	host, err := st.HostByName(ctx, "web-01")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an older agent that marks an uninstalled new dependency security=true.
	when := time.Now().UTC().Add(-48 * time.Hour)
	rep := report.New("0.9.0", when)
	rep.Host.Hostname = "web-01.example.com"
	rep.Host.OS = report.OS{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}
	rep.Apt.PendingCount = 4
	rep.Apt.SecurityCount = 1
	rep.Apt.Packages = []report.Package{
		{Name: "libnewdep1", Arch: "amd64", Installed: "", Candidate: "1.0-1", Security: true, Origin: "Ubuntu:24.04/noble-security"},
		{Name: "fwupd", Arch: "amd64", Installed: "1.9.10", Candidate: "1.9.20", Security: false, HeldBack: true, Origin: "Ubuntu:24.04/noble-updates"},
		{Name: "pkg-held", Arch: "amd64", Installed: "2.0", Candidate: "2.1", Security: false, HeldBack: true, HoldReason: report.HoldManual},
		{Name: "pkg-phased", Arch: "amd64", Installed: "3.0", Candidate: "3.1", Security: false, HeldBack: true, HoldReason: report.HoldPhased},
	}
	if err := st.saveReport(ctx, host.ID, rep, []byte(`{"errors":[]}`), Seen{OSID: "ubuntu", OSVersionID: "24.04"}, when); err != nil {
		t.Fatal(err)
	}

	// Verify server-side normalization on ingest.
	pkgs, err := st.Packages(ctx, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]report.Package{}
	for _, p := range pkgs {
		byName[p.Name] = p
	}
	if byName["libnewdep1"].Security || byName["libnewdep1"].HoldReason != report.HoldNewDep {
		t.Errorf("libnewdep1 = %+v", byName["libnewdep1"])
	}
	if byName["fwupd"].HoldReason != report.HoldKeptBack {
		t.Errorf("fwupd = %+v", byName["fwupd"])
	}
	if byName["pkg-held"].HoldReason != report.HoldManual {
		t.Errorf("pkg-held = %+v", byName["pkg-held"])
	}
	if byName["pkg-phased"].HoldReason != report.HoldPhased {
		t.Errorf("pkg-phased = %+v", byName["pkg-phased"])
	}

	fleet, err := st.ListFleet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(fleet) != 1 || fleet[0].Security != 0 || fleet[0].NewDep != 1 || fleet[0].HeldBack != 3 {
		t.Fatalf("fleet = %+v", fleet)
	}

	// Verify daily rollup did not record the uninstalled dependency as security.
	days, err := st.TrendDays(ctx, when.AddDate(0, 0, -1), "web-01")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range days {
		if d.Security != 0 {
			t.Errorf("daily security = %d on %s, want 0", d.Security, d.Day)
		}
	}

	// Now simulate a legacy row written before migration 12 (security=1, installed='').
	if _, err := st.db.ExecContext(ctx, `ALTER TABLE packages DROP COLUMN hold_reason`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `ALTER TABLE enroll_codes DROP COLUMN bound_name`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version >= 12`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE packages SET security = 1 WHERE name = 'libnewdep1'`); err != nil {
		t.Fatal(err)
	}
	st.Close()

	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	alertHosts, err := st.AlertHosts(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(alertHosts) != 1 || len(alertHosts[0].SecuritySince) != 0 {
		t.Errorf("alertHosts = %+v, want no SecuritySince", alertHosts)
	}
	pendingSec, err := st.ListPendingSecurity(ctx)
	if err != nil || len(pendingSec) != 0 {
		t.Errorf("ListPendingSecurity = %+v, %v", pendingSec, err)
	}
	pendingSecUpd, err := st.ListPendingSecurityUpdates(ctx)
	if err != nil || len(pendingSecUpd) != 0 {
		t.Errorf("ListPendingSecurityUpdates = %+v, %v", pendingSecUpd, err)
	}
	view, err := st.HostViewByName(ctx, "web-01")
	if err != nil {
		t.Fatal(err)
	}
	foundNewDep := false
	for _, p := range view.Packages {
		if p.Name == "libnewdep1" {
			foundNewDep = true
			if p.Security || p.HoldReason != report.HoldNewDep {
				t.Errorf("migrated view libnewdep1 = %+v", p)
			}
		}
	}
	if !foundNewDep {
		t.Fatal("missing libnewdep1 after migration")
	}
}
