package store

import (
	"context"
	"database/sql"
	"io"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func TestTrendIngestAndStale(t *testing.T) {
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
	day1 := time.Date(2026, 6, 1, 20, 0, 0, 0, time.UTC)
	lists := day1.Add(-5 * time.Hour)
	rep := report.New("1.0.0", day1)
	rep.Host.Hostname = "web1"
	rep.RebootRequired.Required = true
	rep.Apt.ListsUpdatedAt = &lists
	rep.Apt.Packages = []report.Package{
		{Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "security"},
		{Name: "bash", Arch: "amd64", Installed: "1", Candidate: "2", Origin: "updates"},
	}
	rep.Apt.PendingCount = 2
	rep.Apt.SecurityCount = 1
	if err := st.saveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}, day1); err != nil {
		t.Fatal(err)
	}
	daily := dailyRow(t, st, host.ID, "2026-06-01")
	if daily.pending != 2 || daily.security != 1 || daily.reboot != 1 || daily.stale != 0 || daily.lists != 5 {
		t.Fatalf("daily %+v", daily)
	}
	openssl := lifeRowOf(t, st, host.ID, "openssl", "2")
	bash := lifeRowOf(t, st, host.ID, "bash", "2")
	if openssl.resolved.Valid || bash.resolved.Valid {
		t.Fatal("resolved on first report")
	}
	if openssl.first != pkgFirst(t, st, host.ID, "openssl") || bash.first != pkgFirst(t, st, host.ID, "bash") {
		t.Fatal("lifecycle first_seen_at is not packages.first_seen")
	}

	later := day1.Add(time.Hour)
	rep.Apt.Packages[0].Installed = "1.1"
	rep.Apt.ListsUpdatedAt = ptrTime(later.Add(-2 * time.Hour))
	if err := st.saveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}, later); err != nil {
		t.Fatal(err)
	}
	again := lifeRowOf(t, st, host.ID, "openssl", "2")
	if again.first != openssl.first || again.last <= openssl.last || again.resolved.Valid {
		t.Fatalf("rereport %+v", again)
	}
	if pkgFirst(t, st, host.ID, "openssl") != openssl.first {
		t.Fatal("alert first_seen moved")
	}
	if daily := dailyRow(t, st, host.ID, "2026-06-01"); daily.lists != 2 || daily.pending != 2 {
		t.Fatalf("upsert %+v", daily)
	}

	day2 := time.Date(2026, 6, 2, 2, 0, 0, 0, time.UTC)
	rep.Apt.Packages = []report.Package{
		{Name: "bash", Arch: "amd64", Installed: "1", Candidate: "3", Origin: "updates"},
	}
	rep.Apt.PendingCount = 1
	rep.Apt.SecurityCount = 0
	rep.RebootRequired.Required = false
	rep.Apt.ListsUpdatedAt = nil
	if err := st.saveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}, day2); err != nil {
		t.Fatal(err)
	}
	if !lifeRowOf(t, st, host.ID, "openssl", "2").resolved.Valid {
		t.Fatal("openssl not resolved")
	}
	if !lifeRowOf(t, st, host.ID, "bash", "2").resolved.Valid {
		t.Fatal("old bash candidate not resolved")
	}
	next := lifeRowOf(t, st, host.ID, "bash", "3")
	if next.resolved.Valid || next.first != pkgFirst(t, st, host.ID, "bash") {
		t.Fatalf("new candidate %+v", next)
	}
	if d := dailyRow(t, st, host.ID, "2026-06-02"); d.pending != 1 || d.security != 0 || d.reboot != 0 || d.stale != 0 || d.listsOK {
		t.Fatalf("day2 %+v", d)
	}

	// A stale host's next report must not close lifecycle rows.
	staleAt := day2.Add(StaleAfter + time.Hour)
	rep.Apt.Packages = nil
	rep.Apt.PendingCount = 0
	if err := st.saveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}, staleAt); err != nil {
		t.Fatal(err)
	}
	if lifeRowOf(t, st, host.ID, "bash", "3").resolved.Valid {
		t.Fatal("stale report resolved a pending update")
	}
}

func TestTrendFillAndRetention(t *testing.T) {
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
	goneTok, err := st.AddHost(ctx, "gone")
	if err != nil {
		t.Fatal(err)
	}
	gone, err := st.Authenticate(ctx, goneTok)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rep := report.New("1.0.0", day)
	rep.Apt.Packages = []report.Package{
		{Name: "openssl", Arch: "amd64", Installed: "1", Candidate: "2", Security: true, Origin: "security"},
	}
	rep.Apt.PendingCount = 1
	rep.Apt.SecurityCount = 1
	rep.RebootRequired.Required = true
	if err := st.saveReport(ctx, host.ID, rep, []byte(`{}`), Seen{}, day); err != nil {
		t.Fatal(err)
	}
	if err := st.saveReport(ctx, gone.ID, rep, []byte(`{}`), Seen{}, day); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeHost(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `
		INSERT INTO host_daily(host_id, day, pending_count, security_count, reboot_required, stale)
		VALUES (?, '2024-01-01', 9, 9, 0, 0)`, host.ID); err != nil {
		t.Fatal(err)
	}
	oldResolved := day.AddDate(0, 0, -500).UnixMilli()
	if _, err := st.db.ExecContext(ctx, `
		INSERT INTO update_lifecycle(host_id, package, candidate_version, security, first_seen_at, last_seen_at, resolved_at)
		VALUES (?, 'oldpkg', '1', 0, ?, ?, ?)`, host.ID, oldResolved, oldResolved, oldResolved); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `
		INSERT INTO reports(host_id, reported_at, received_at, agent_version, schema_version, body)
		VALUES (?, ?, ?, '1.0.0', 1, '{}')`, host.ID, day.Add(-20*24*time.Hour).UnixMilli(), day.Add(-20*24*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	next := day.Add(24 * time.Hour)
	if err := st.MaintainTrends(ctx, next, 400); err != nil {
		t.Fatal(err)
	}
	filled := dailyRow(t, st, host.ID, "2026-06-02")
	if filled.stale != 1 || filled.pending != 1 || filled.security != 1 || filled.reboot != 1 {
		t.Fatalf("stale fill %+v", filled)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT day FROM host_daily WHERE host_id = ? AND day = '2026-06-02'`, gone.ID).Scan(new(string)); err != sql.ErrNoRows {
		t.Fatalf("revoked host filled: %v", err)
	}
	if lifeRowOf(t, st, host.ID, "openssl", "2").resolved.Valid {
		t.Fatal("fill resolved a pending update")
	}
	var n int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_daily WHERE day = '2024-01-01'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("old daily %d %v", n, err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM update_lifecycle WHERE package = 'oldpkg'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("old lifecycle %d %v", n, err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM update_lifecycle WHERE host_id = ? AND package = 'openssl' AND resolved_at IS NULL`, host.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("open lifecycle %d %v", n, err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reports WHERE received_at < ?`, day.UnixMilli()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("old reports %d %v", n, err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reports WHERE host_id = ?`, host.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("kept reports %d %v", n, err)
	}
	// A day that already has a report is not replaced by the stale fill.
	if err := st.MaintainTrends(ctx, day, 400); err != nil {
		t.Fatal(err)
	}
	if d := dailyRow(t, st, host.ID, "2026-06-01"); d.stale != 0 || d.pending != 1 {
		t.Fatalf("report day overwritten %+v", d)
	}
}

func TestRollupKeepDays(t *testing.T) {
	n, err := RollupKeepDays(func(string) string { return "" })
	if err != nil || n != 400 {
		t.Fatalf("%d %v", n, err)
	}
	n, err = RollupKeepDays(func(k string) string {
		if k == "ROLLUP_RETENTION_DAYS" {
			return "90"
		}
		return ""
	})
	if err != nil || n != 90 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := RollupKeepDays(func(k string) string {
		if k == "ROLLUP_RETENTION_DAYS" {
			return "89"
		}
		return ""
	}); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestTrendMigrationKeepsExistingRows(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	token, err := st.AddHost(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveReport(ctx, host.ID, sampleReport("1.0.0"), []byte(`{}`), Seen{}); err != nil {
		t.Fatal(err)
	}
	for _, col := range []string{"uu_known", "uu_installed", "uu_enabled", "uu_reboot", "uu_origins",
		"host_environment", "host_virtualization", "os_version_codename", "os_pretty_name"} {
		if _, err := st.db.Exec(`ALTER TABLE hosts DROP COLUMN ` + col); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`ALTER TABLE packages DROP COLUMN hold_reason`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`ALTER TABLE enroll_codes DROP COLUMN bound_name`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DELETE FROM schema_migrations WHERE version >= ?`, 8); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Authenticate(ctx, token); err != nil {
		t.Fatal(err)
	}
	n, err := st.ReportCount(ctx, host.ID)
	if err != nil || n != 1 {
		t.Fatalf("reports %d %v", n, err)
	}
	pkgs, err := st.Packages(ctx, host.ID)
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("packages %+v %v", pkgs, err)
	}
	var known int
	if err := st.db.QueryRow(`SELECT uu_known FROM hosts WHERE id = ?`, host.ID).Scan(&known); err != nil || known != 0 {
		t.Fatalf("uu_known %d %v", known, err)
	}
}

func TestTrendLoopStops(t *testing.T) {
	st := openStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		runTrends(ctx, st, 400, io.Discard)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop")
	}
}

type daily struct {
	pending, security, reboot, stale, lists int
	listsOK                                 bool
}

func dailyRow(t *testing.T, st *Store, hostID int64, day string) daily {
	t.Helper()
	var d daily
	var lists sql.NullInt64
	err := st.db.QueryRow(`
		SELECT pending_count, security_count, reboot_required, stale, lists_age_hours
		FROM host_daily WHERE host_id = ? AND day = ?`, hostID, day).
		Scan(&d.pending, &d.security, &d.reboot, &d.stale, &lists)
	if err != nil {
		t.Fatal(err)
	}
	d.listsOK = lists.Valid
	if lists.Valid {
		d.lists = int(lists.Int64)
	}
	return d
}

type lifeGot struct {
	first, last int64
	resolved    sql.NullInt64
}

func lifeRowOf(t *testing.T, st *Store, hostID int64, name, cand string) lifeGot {
	t.Helper()
	var g lifeGot
	err := st.db.QueryRow(`
		SELECT first_seen_at, last_seen_at, resolved_at FROM update_lifecycle
		WHERE host_id = ? AND package = ? AND candidate_version = ?`, hostID, name, cand).
		Scan(&g.first, &g.last, &g.resolved)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func pkgFirst(t *testing.T, st *Store, hostID int64, name string) int64 {
	t.Helper()
	var n int64
	if err := st.db.QueryRow(`SELECT first_seen FROM packages WHERE host_id = ? AND name = ?`, hostID, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func ptrTime(t time.Time) *time.Time { return &t }
