package store

import (
	"context"
	"testing"
	"time"
)

func TestPackageFirstSeen(t *testing.T) {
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
	if _, err := st.AddHost(ctx, "quiet"); err != nil {
		t.Fatal(err)
	}
	rep := sampleReport("1.0.0")
	rep.Host.Hostname = "grok"
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}); err != nil {
		t.Fatal(err)
	}
	first := pendingByName(t, st, host.ID)
	if first["openssl"].FirstSeen.IsZero() || !first["openssl"].Security || first["bash"].FirstSeen.IsZero() {
		t.Fatalf("%+v", first)
	}
	time.Sleep(20 * time.Millisecond)
	rep.Apt.Packages[0].Installed = "3.0.0-1"
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}); err != nil {
		t.Fatal(err)
	}
	again := pendingByName(t, st, host.ID)
	if !again["openssl"].FirstSeen.Equal(first["openssl"].FirstSeen) || !again["bash"].FirstSeen.Equal(first["bash"].FirstSeen) {
		t.Fatalf("kept %+v want %+v", again, first)
	}
	time.Sleep(20 * time.Millisecond)
	rep.Apt.Packages[0].Candidate = "3.0.2"
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}); err != nil {
		t.Fatal(err)
	}
	changed := pendingByName(t, st, host.ID)
	if !changed["openssl"].FirstSeen.After(first["openssl"].FirstSeen) {
		t.Fatalf("candidate change did not reset %s", changed["openssl"].FirstSeen)
	}
	if !changed["bash"].FirstSeen.Equal(first["bash"].FirstSeen) {
		t.Fatal("bash clock moved")
	}
	rep.Apt.Packages = rep.Apt.Packages[1:]
	rep.Apt.SecurityCount = 0
	rep.Apt.PendingCount = 1
	if err := st.SaveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}); err != nil {
		t.Fatal(err)
	}
	left := pendingByName(t, st, host.ID)
	if _, ok := left["openssl"]; ok || !left["bash"].FirstSeen.Equal(first["bash"].FirstSeen) {
		t.Fatalf("after upgrade %+v", left)
	}
	hosts, err := st.AlertHosts(ctx, time.Now())
	if err != nil || len(hosts) != 1 || hosts[0].Name != "web1" || len(hosts[0].SecuritySince) != 0 {
		t.Fatalf("alert hosts %+v %v", hosts, err)
	}
	if err := st.RevokeHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	hosts, err = st.AlertHosts(ctx, time.Now())
	if err != nil || len(hosts) != 0 {
		t.Fatalf("revoked %+v %v", hosts, err)
	}
}

func pendingByName(t *testing.T, st *Store, hostID int64) map[string]Pending {
	t.Helper()
	rows, err := st.Pending(context.Background(), hostID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Pending{}
	for _, p := range rows {
		out[p.Name] = p
	}
	return out
}
