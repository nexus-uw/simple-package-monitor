package semver

import "testing"

func TestValid(t *testing.T) {
	ok := []string{
		"0.0.0",
		"0.1.0",
		"1.2.3",
		"0.0.0-dev",
		"0.0.0-dev+abcdef",
		"1.2.3-rc.1",
		"1.2.3+build.1",
		"1.2.3-rc.1+build.01",
		"10.20.30",
	}
	bad := []string{
		"",
		"v1.2.3",
		"1.2",
		"1.2.3.4",
		"01.2.3",
		"1.02.3",
		"1.2.03",
		"1.2.3-",
		"1.2.3+",
		"1.2.3-01",
		"1.2.3-rc..1",
		"1.2.3-rc_1",
		"1.2.3+build_1",
		"1.2.3 ",
	}
	for _, s := range ok {
		if !Valid(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range bad {
		if Valid(s) {
			t.Errorf("accepted %q", s)
		}
	}
}
