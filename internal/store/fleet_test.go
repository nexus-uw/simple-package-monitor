package store

import (
	"context"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestListFleetSkipsRevoked(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	if _, err := st.AddHost(ctx, "live"); err != nil {
		t.Fatal(err)
	}
	revokedToken, err := st.AddHost(ctx, "gone")
	if err != nil {
		t.Fatal(err)
	}
	gone, err := st.Authenticate(ctx, revokedToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE host_tokens SET revoked_at = ? WHERE host_id = ?`, time.Now().UnixMilli(), gone.ID); err != nil {
		t.Fatal(err)
	}
	live, err := st.HostByName(ctx, "live")
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("1.2.3", time.Now().UTC())
	rep.Host.Hostname = "live.example"
	rep.Apt.Packages = []report.Package{
		{Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "Debian:12/bookworm-security"},
		{Name: "bash", Arch: "amd64", Installed: "1", Candidate: "2", Origin: "Debian:12/bookworm"},
	}
	if err := st.SaveReport(ctx, live.ID, rep, []byte(`{}`), Seen{}); err != nil {
		t.Fatal(err)
	}
	got, err := st.ListFleet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "live" || got[0].Hostname != "live.example" || got[0].Pending != 2 || got[0].Security != 1 || got[0].LastSeen.IsZero() {
		t.Fatalf("%+v", got)
	}
}
