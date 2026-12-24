package readapi

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestGetHostExposesHoldReasonAndFiltersNewDeps(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.AddHost(ctx, "db-01"); err != nil {
		t.Fatal(err)
	}
	host, err := st.HostByName(ctx, "db-01")
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("0.9.0", time.Now().UTC())
	rep.Host.Hostname = "db-01.example.com"
	rep.Host.OS = report.OS{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}
	rep.Apt.Packages = []report.Package{
		{Name: "libnewdep1", Arch: "amd64", Installed: "", Candidate: "1.0-1", Security: true, Origin: "Ubuntu:24.04/noble-security"},
		{Name: "fwupd", Arch: "amd64", Installed: "1.9.10", Candidate: "1.9.20", HeldBack: true},
		{Name: "pkg-held", Arch: "amd64", Installed: "2.0", Candidate: "2.1", HeldBack: true, HoldReason: report.HoldManual},
		{Name: "pkg-phased", Arch: "amd64", Installed: "3.0", Candidate: "3.1", HeldBack: true, HoldReason: report.HoldPhased},
	}
	rep.Apt.PendingCount = len(rep.Apt.Packages)
	rep.Apt.SecurityCount = 1
	if err := st.SaveReport(ctx, host.ID, rep, []byte("{}"), store.Seen{OSID: "ubuntu", OSVersionID: "24.04"}); err != nil {
		t.Fatal(err)
	}

	svc := NewService(st, nil)
	detail, err := svc.GetHost(ctx, "db-01")
	if err != nil {
		t.Fatal(err)
	}
	if detail.SecurityCount != 0 {
		t.Errorf("SecurityCount = %d, want 0", detail.SecurityCount)
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Packages []map[string]any `json:"packages"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, p := range parsed.Packages {
		name, _ := p["name"].(string)
		reason, _ := p["hold_reason"].(string)
		reasons[name] = reason
		if sec, _ := p["security"].(bool); sec {
			t.Errorf("package %s unexpectedly security=true", name)
		}
	}
	want := map[string]string{
		"libnewdep1": "new_dep",
		"fwupd":      "kept_back",
		"pkg-held":   "held",
		"pkg-phased": "phased",
	}
	for name, w := range want {
		if reasons[name] != w {
			t.Errorf("%s hold_reason = %q, want %q", name, reasons[name], w)
		}
	}
}
