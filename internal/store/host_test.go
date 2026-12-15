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
