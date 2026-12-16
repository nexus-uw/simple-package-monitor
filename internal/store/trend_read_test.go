package store

import (
	"context"
	"testing"
	"time"
)

func TestTrendReadFleetAndHost(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	a := mustHost(t, st, "web1")
	b := mustHost(t, st, "db1")
	insertDaily(t, st, a, "2026-06-01", 2, 1, 1, 0)
	insertDaily(t, st, b, "2026-06-01", 0, 0, 0, 1)
	insertDaily(t, st, a, "2026-06-02", 4, 2, 0, 0)
	insertDaily(t, st, a, "2020-01-01", 9, 9, 0, 0)
	since := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	days, err := st.TrendDays(ctx, since, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(days) != 2 || days[0].Day != "2026-06-01" || days[0].Pending != 2 || days[0].Security != 1 || days[0].Patched != 1 || days[0].Reboot != 1 || days[0].Stale != 1 || days[0].Hosts != 2 {
		t.Fatalf("fleet day1 %+v", days)
	}
	if days[1].Pending != 4 || days[1].Security != 2 || days[1].Patched != 0 || days[1].Hosts != 1 || days[1].Reboot != 0 || days[1].Stale != 0 {
		t.Fatalf("fleet day2 %+v", days[1])
	}
	one, err := st.TrendDays(ctx, since, "web1")
	if err != nil || len(one) != 2 || one[0].Pending != 2 || one[0].Hosts != 1 || one[0].Patched != 0 {
		t.Fatalf("host %+v %v", one, err)
	}
	if missing, err := st.TrendDays(ctx, since, "nope"); err != nil || len(missing) != 0 {
		t.Fatalf("missing %+v %v", missing, err)
	}

	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	insertLife(t, st, a, "openssl", "2", 1, start, start.Add(2*24*time.Hour))
	insertLife(t, st, a, "sudo", "2", 1, start, start.Add(10*24*time.Hour))
	insertLife(t, st, a, "bash", "2", 0, start, start.Add(24*time.Hour))
	insertLife(t, st, a, "old", "1", 1, start.Add(-40*24*time.Hour), start.Add(-35*24*time.Hour))
	if _, err := st.db.ExecContext(ctx, `
		INSERT INTO update_lifecycle(host_id, package, candidate_version, security, first_seen_at, last_seen_at)
		VALUES (?, 'glibc', '3', 1, ?, ?)`, a, start.UnixMilli(), start.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	got, open, err := st.SecurityPatchTimes(ctx, since, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if open != 1 || len(got) != 2 || got[0] != 2 && got[1] != 2 || got[0] != 10 && got[1] != 10 {
		t.Fatalf("times %v open %d", got, open)
	}
}

func mustHost(t *testing.T, st *Store, name string) int64 {
	t.Helper()
	token, err := st.AddHost(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	return host.ID
}

func insertDaily(t *testing.T, st *Store, hostID int64, day string, pending, security, reboot, stale int) {
	t.Helper()
	_, err := st.db.Exec(`
		INSERT INTO host_daily(host_id, day, pending_count, security_count, reboot_required, stale)
		VALUES (?, ?, ?, ?, ?, ?)`, hostID, day, pending, security, reboot, stale)
	if err != nil {
		t.Fatal(err)
	}
}

func insertLife(t *testing.T, st *Store, hostID int64, name, cand string, security int, first, resolved time.Time) {
	t.Helper()
	_, err := st.db.Exec(`
		INSERT INTO update_lifecycle(host_id, package, candidate_version, security, first_seen_at, last_seen_at, resolved_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		hostID, name, cand, security, first.UnixMilli(), resolved.UnixMilli(), resolved.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
}
