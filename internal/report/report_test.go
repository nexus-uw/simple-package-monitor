package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWriteRoundTrip(t *testing.T) {
	when := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	lists := time.Date(2026, 12, 10, 6, 12, 3, 0, time.UTC)
	r := New("0.1.0", when)
	r.Host = Host{
		Hostname:      "web1",
		MachineIDHash: "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		OS: OS{
			ID:         "debian",
			VersionID:  "13",
			PrettyName: "Debian GNU/Linux 13 (trixie)",
		},
	}
	r.UptimeSeconds = 1234567
	r.Kernel = Kernel{Running: "6.12.48+deb13-amd64", NewestInstalled: "6.12.57+deb13-amd64"}
	r.RebootRequired = RebootRequired{Required: true, Packages: []string{"linux-image-amd64"}}
	r.Apt = Apt{
		ListsUpdatedAt: &lists,
		PendingCount:   1,
		SecurityCount:  1,
		Packages: []Package{{
			Name:      "openssl",
			Arch:      "amd64",
			Installed: "3.5.1-1",
			Candidate: "3.5.4-1~deb13u1",
			Security:  true,
			Origin:    "Debian-Security:13/stable-security",
		}},
	}

	if err := Validate(r); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Write(&buf, r); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if !strings.Contains(text, `"schema_version": 1`) {
		t.Fatalf("missing schema version:\n%s", text)
	}
	if strings.Contains(text, "0001-01-01") {
		t.Fatalf("zero timestamp leaked:\n%s", text)
	}

	var got Report
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if err := Validate(got); err != nil {
		t.Fatal(err)
	}
	if !got.ReportedAt.Equal(when) {
		t.Fatalf("reported_at = %s", got.ReportedAt)
	}
	if got.Apt.ListsUpdatedAt == nil || !got.Apt.ListsUpdatedAt.Equal(lists) {
		t.Fatalf("lists_updated_at = %v", got.Apt.ListsUpdatedAt)
	}
	if got.Apt.Packages[0].Name != "openssl" || !got.Apt.Packages[0].Security {
		t.Fatalf("package = %+v", got.Apt.Packages[0])
	}
}

func TestEmptySlicesEncodeAsArrays(t *testing.T) {
	r := New("0.1.0", time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC))
	var buf bytes.Buffer
	if err := Write(&buf, r); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["machine_id_hash"]; ok {
		t.Fatal("empty machine_id_hash should be omitted")
	}
	apt := raw["apt"].(map[string]any)
	if _, ok := apt["lists_updated_at"]; ok {
		t.Fatal("missing lists_updated_at should be omitted")
	}
	if err := Validate(r); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"errors": []`, `"packages": []`} {
		if !strings.Contains(buf.String(), key) {
			t.Fatalf("missing %s in %s", key, buf.String())
		}
	}
}

func TestValidateRejectsBadAgentVersion(t *testing.T) {
	r := New("v1.2.3", time.Now().UTC())
	if err := Validate(r); err == nil {
		t.Fatal("expected invalid semver to fail")
	}
}

func TestValidateRejectsInconsistentCounts(t *testing.T) {
	r := New("0.1.0", time.Now().UTC())
	r.Apt.Packages = []Package{{Name: "openssl", Candidate: "1", Security: true, Origin: "Debian-Security:12/stable-security"}}
	r.Apt.PendingCount = 0
	r.Apt.SecurityCount = 0
	if err := Validate(r); err == nil {
		t.Fatal("expected inconsistent counts to fail")
	}
}

func TestOlderAgentReportWithoutHostInfo(t *testing.T) {
	const body = `{
  "schema_version": 1,
  "agent_version": "0.1.0",
  "reported_at": "2026-12-10T16:00:00Z",
  "host": {"hostname": "web1", "os": {"id": "debian", "version_id": "13", "pretty_name": "Debian GNU/Linux 13 (trixie)"}},
  "uptime_seconds": 1,
  "kernel": {"running": "a", "newest_installed": "a"},
  "reboot_required": {"required": false, "packages": []},
  "apt": {"pending_count": 0, "security_count": 0, "packages": []},
  "errors": []
}`
	var r Report
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatal(err)
	}
	if err := Validate(r); err != nil {
		t.Fatal(err)
	}
	if r.Host.Environment != "" || r.Host.Virtualization != "" || r.Host.OS.VersionCodename != "" {
		t.Fatalf("unexpected host info %+v", r.Host)
	}
	var buf bytes.Buffer
	plain := New("0.1.0", r.ReportedAt)
	if err := Write(&buf, plain); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"environment", "virtualization", "version_codename"} {
		if strings.Contains(buf.String(), field) {
			t.Fatalf("empty %s should be omitted: %s", field, buf.String())
		}
	}
}
