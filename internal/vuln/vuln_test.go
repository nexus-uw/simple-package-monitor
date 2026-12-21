package vuln

import (
	"math"
	"strings"
	"testing"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

func TestEcosystem(t *testing.T) {
	for _, tc := range []struct{ id, ver, want string }{
		{"debian", "12", "Debian:12"},
		{"debian", "13", "Debian:13"},
		{"Debian", "12.11", "Debian:12"},
		{"ubuntu", "22.04", "Ubuntu:22.04:LTS"},
		{"ubuntu", "24.04", "Ubuntu:24.04:LTS"},
		{"ubuntu", "26.04", "Ubuntu:26.04:LTS"},
		{"ubuntu", "20.04", "Ubuntu:20.04:LTS"},
		{"ubuntu", "24.10", "Ubuntu:24.10"},
		{"ubuntu", "25.04", "Ubuntu:25.04"},
		{"ubuntu", "25.10", "Ubuntu:25.10"},
		{"ubuntu", "26.10", "Ubuntu:26.10"},
		{"fedora", "41", ""},
		{"debian", "sid", ""},
		{"ubuntu", "", ""},
	} {
		if got := store.Ecosystem(tc.id, tc.ver); got != tc.want {
			t.Errorf("Ecosystem(%q, %q) = %q, want %q", tc.id, tc.ver, got, tc.want)
		}
	}
}

func TestCVSS3Base(t *testing.T) {
	for _, tc := range []struct {
		vec  string
		want float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 5.3},
		{"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 4.6},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
		{"CVSS:3.1/AV:N/AC:L", -1},
	} {
		if got := cvss3Base(tc.vec); math.Abs(got-tc.want) > 0.05 {
			t.Errorf("cvss3Base(%s) = %v, want %v", tc.vec, got, tc.want)
		}
	}
	for vec, want := range map[string]string{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    "critical",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N":                    "high",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L":                    "medium",
		"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N":                    "low",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": "",
		"9.1": "critical",
		"7.0": "high",
		"4.0": "medium",
		"0.1": "low",
	} {
		if got := cvssSeverity(vec); got != want {
			t.Errorf("cvssSeverity(%s) = %q, want %q", vec, got, want)
		}
	}
}

func TestEnabled(t *testing.T) {
	for v, want := range map[string]bool{"": true, "on": true, "1": true, "true": true, "off": false, "0": false, "false": false, "OFF": false, "no": false} {
		got, err := Enabled(v)
		if err != nil || got != want {
			t.Errorf("Enabled(%q) = %v, %v; want %v", v, got, err, want)
		}
	}
	if _, err := Enabled("maybe"); err == nil {
		t.Error("Enabled(maybe) should fail")
	}
}

func TestParseKEV(t *testing.T) {
	entries, err := ParseKEV([]byte(`{"title":"CISA Catalog","count":2,"vulnerabilities":[
		{"cveID":"CVE-2024-3094","dateAdded":"2024-03-29","knownRansomwareCampaignUse":"Unknown"},
		{"cveID":"cve-2021-44228","dateAdded":"2021-12-10"},
		{"cveID":""}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].CVEID != "CVE-2024-3094" || entries[0].DateAdded != "2024-03-29" {
		t.Fatalf("entries = %+v", entries)
	}
	if _, err := ParseKEV([]byte(`{"oops":1}`)); err == nil {
		t.Error("missing list should fail")
	}
	if _, err := ParseKEV([]byte(`not json`)); err == nil {
		t.Error("bad json should fail")
	}
}

func TestScanSources(t *testing.T) {
	idx := "Package: libssl3t64\nSource: openssl (3.0.13-0ubuntu3.5)\nVersion: 3.0.13-0ubuntu3.5\n\nPackage: openssl\nVersion: 3.0.13\n\nPackage: bash\nVersion: 5\n"
	remaining := map[string]bool{"libssl3t64": true, "openssl": true, "missing": true}
	found := map[string]string{}
	scanSources(strings.NewReader(idx), remaining, found)
	if found["libssl3t64"] != "openssl" || found["openssl"] != "openssl" {
		t.Fatalf("found = %v", found)
	}
	if _, ok := found["bash"]; ok {
		t.Fatal("unexpected bash")
	}
	if !remaining["missing"] {
		t.Fatal("missing should remain")
	}
}
