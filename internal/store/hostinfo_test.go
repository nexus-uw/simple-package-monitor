package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestHostInfoRoundTripAndMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	token, err := st.AddHost(ctx, "vm1")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.0.0", host.CreatedAt)
	rep.Host.Hostname = "vm1"
	rep.Host.Environment = "vm"
	rep.Host.Virtualization = "kvm"
	rep.Host.OS = report.OS{ID: "ubuntu", VersionID: "24.04", PrettyName: "Ubuntu 24.04.4 LTS", VersionCodename: "noble"}
	if err := st.SaveReport(ctx, host.ID, rep, []byte("{}"), Seen{OSID: "ubuntu", OSVersionID: "24.04"}); err != nil {
		t.Fatal(err)
	}
	check := func(st *Store) {
		t.Helper()
		v, err := st.HostViewByName(ctx, "vm1")
		if err != nil {
			t.Fatal(err)
		}
		if v.Environment != "vm" || v.Virtualization != "kvm" || v.OSCodename != "noble" ||
			v.OSPretty != "Ubuntu 24.04.4 LTS" || v.OSID != "ubuntu" || v.OSVersionID != "24.04" {
			t.Fatalf("view %+v", v.OSInfo)
		}
		fleet, err := st.ListFleet(ctx)
		if err != nil || len(fleet) != 1 {
			t.Fatalf("fleet %v %v", fleet, err)
		}
		if fleet[0].OSInfo != v.OSInfo {
			t.Fatalf("fleet %+v view %+v", fleet[0].OSInfo, v.OSInfo)
		}
	}
	check(st)

	// Simulate an older database without the new columns, then migrate.
	for _, col := range []string{"host_environment", "host_virtualization", "os_version_codename", "os_pretty_name"} {
		if _, err := st.db.Exec("ALTER TABLE hosts DROP COLUMN " + col); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec("ALTER TABLE packages DROP COLUMN hold_reason"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("ALTER TABLE enroll_codes DROP COLUMN bound_name"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("DELETE FROM schema_migrations WHERE version >= ?", 9); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = Open(filepath.Clean(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, err := st.HostViewByName(ctx, "vm1")
	if err != nil {
		t.Fatal(err)
	}
	if v.Environment != "" || v.OSCodename != "" || v.OSID != "ubuntu" {
		t.Fatalf("after migration %+v", v.OSInfo)
	}
	// The next report from a new agent fills the columns again.
	if err := st.SaveReport(ctx, host.ID, rep, []byte("{}"), Seen{}); err != nil {
		t.Fatal(err)
	}
	check(st)

	// An older agent that omits the new fields clears nothing else.
	old := report.New("0.9.0", host.CreatedAt)
	old.Host.Hostname = "vm1"
	if err := st.SaveReport(ctx, host.ID, old, []byte("{}"), Seen{OSID: "ubuntu", OSVersionID: "24.04"}); err != nil {
		t.Fatal(err)
	}
	v, err = st.HostViewByName(ctx, "vm1")
	if err != nil {
		t.Fatal(err)
	}
	if v.Environment != "" || v.OSID != "ubuntu" || v.OSVersionID != "24.04" {
		t.Fatalf("old agent %+v", v.OSInfo)
	}
}
