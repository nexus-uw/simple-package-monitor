package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestHostViewPackagesAndRevoked(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.0.0", time.Now().UTC())
	rep.Host.Hostname = "web1.example"
	rep.Host.OS.PrettyName = "Debian GNU/Linux 12"
	rep.RebootRequired.Required = true
	rep.Apt.Packages = []report.Package{
		{Name: "bash", Arch: "amd64", Installed: "1", Candidate: "2", Origin: "Debian:12/bookworm"},
		{Name: "zlib", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "Debian:12/bookworm-security"},
		{Name: "apt", Arch: "amd64", Installed: "1", Candidate: "3", Security: true, Origin: "Debian:12/bookworm-security"},
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveReport(ctx, host.ID, rep, raw, Seen{OSID: "debian", OSVersionID: "12", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	got, err := st.HostViewByName(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Reported || !got.Reboot || got.OS != "Debian GNU/Linux 12" || got.Arch != "amd64" {
		t.Fatalf("%+v", got)
	}
	var names []string
	for _, p := range got.Packages {
		names = append(names, p.Name)
	}
	if len(names) != 3 || names[0] != "apt" || names[1] != "zlib" || names[2] != "bash" {
		t.Fatalf("order %v", names)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE host_tokens SET revoked_at = ? WHERE host_id = ?`, time.Now().UnixMilli(), host.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.HostViewByName(ctx, "web1"); err != ErrNotFound {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := st.HostViewByName(ctx, "missing"); err != ErrNotFound {
		t.Fatalf("missing: %v", err)
	}
}

func TestRevokeAndReenroll(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	old, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authenticate(ctx, old); err != ErrNotFound {
		t.Fatalf("old token %v", err)
	}
	if _, err := st.HostViewByName(ctx, "web1"); err != ErrNotFound {
		t.Fatalf("view %v", err)
	}
	fleet, err := st.ListFleet(ctx)
	if err != nil || len(fleet) != 0 {
		t.Fatalf("fleet %+v %v", fleet, err)
	}
	if err := st.RevokeHost(ctx, "web1"); err != ErrNotFound {
		t.Fatalf("again %v", err)
	}
	if err := st.RevokeHost(ctx, "missing"); err != ErrNotFound {
		t.Fatalf("missing %v", err)
	}
	fresh, err := st.AddHost(ctx, "web1")
	if err != nil || fresh == old {
		t.Fatalf("re-add %q %v", fresh, err)
	}
	if host, err := st.Authenticate(ctx, fresh); err != nil || host.Name != "web1" {
		t.Fatalf("new token %+v %v", host, err)
	}
	if _, err := st.AddHost(ctx, "web1"); err != ErrExists {
		t.Fatalf("active duplicate %v", err)
	}
	if err := st.RevokeHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	code, err := st.CreateEnrollCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := st.Enroll(ctx, "web1", code)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authenticate(ctx, enrolled); err != nil {
		t.Fatal(err)
	}
}
