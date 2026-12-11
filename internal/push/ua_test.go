package push

import "testing"

func TestParseUserAgent(t *testing.T) {
	cases := []struct {
		in                       string
		version, osID, versionID string
		arch                     string
		ok                       bool
	}{
		{"spm-agent/1.2.3 (ubuntu 24.04; amd64)", "1.2.3", "ubuntu", "24.04", "amd64", true},
		{"spm-agent/0.0.0-dev+abc (debian 12; arm64)", "0.0.0-dev+abc", "debian", "12", "arm64", true},
		{"spm-agent/1.2.3 (debian; amd64)", "1.2.3", "debian", "", "amd64", true},
		{"spm-agent/1.2.3 (ubuntu 24.04; amd64)", "1.2.3", "ubuntu", "24.04", "amd64", true},
		{"other/1.2.3 (ubuntu 24.04; amd64)", "", "", "", "", false},
		{"spm-agent/v1.2.3 (ubuntu 24.04; amd64)", "", "", "", "", false},
		{"spm-agent/1.2.3", "", "", "", "", false},
		{"", "", "", "", "", false},
	}
	for _, tc := range cases {
		ver, id, vid, arch, ok := ParseUserAgent(tc.in)
		if ok != tc.ok || ver != tc.version || id != tc.osID || vid != tc.versionID || arch != tc.arch {
			t.Fatalf("ParseUserAgent(%q) = %q %q %q %q %v", tc.in, ver, id, vid, arch, ok)
		}
	}
}

func TestParseUserAgentRoundTrip(t *testing.T) {
	ua := UserAgent("1.4.0", "ubuntu", "24.04", "amd64")
	ver, id, vid, arch, ok := ParseUserAgent(ua)
	if !ok || ver != "1.4.0" || id != "ubuntu" || vid != "24.04" || arch != "amd64" {
		t.Fatalf("round trip %q -> %q %q %q %q %v", ua, ver, id, vid, arch, ok)
	}
	ua = UserAgent("0.0.0-dev", "debian", "", "arm64")
	ver, id, vid, arch, ok = ParseUserAgent(ua)
	if !ok || ver != "0.0.0-dev" || id != "debian" || vid != "" || arch != "arm64" {
		t.Fatalf("round trip empty version_id %q -> %q %q %q %q %v", ua, ver, id, vid, arch, ok)
	}
}
