package semver

import "testing"

func TestCompare(t *testing.T) {
	// Precedence examples from SemVer 2.0.0 section 11, plus build metadata.
	ordered := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
		"2.0.0",
		"2.1.0",
		"2.1.1",
	}
	for i := range ordered {
		for j := range ordered {
			got, err := Compare(ordered[i], ordered[j])
			if err != nil {
				t.Fatalf("Compare(%q, %q): %v", ordered[i], ordered[j], err)
			}
			want := cmpInt(i, j)
			if got != want {
				t.Fatalf("Compare(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	eq, err := Compare("1.2.3+aaa", "1.2.3+bbb")
	if err != nil || eq != 0 {
		t.Fatalf("build metadata Compare = %d, %v", eq, err)
	}
	dev, err := Compare("0.0.0-dev+aaa", "0.0.0-dev+bbb")
	if err != nil || dev != 0 {
		t.Fatalf("dev build Compare = %d, %v", dev, err)
	}
	if _, err := Compare("nope", "1.0.0"); err == nil {
		t.Fatal("expected error")
	}
}

func TestDebianGitVersion(t *testing.T) {
	if !Valid("0.1.0~git9.abc1234") || Valid("0.1.0~git01.abc1234") || Valid("0.1.0~git9.ABC") {
		t.Fatal("valid")
	}
	older, err := Compare("0.1.0~git9.aaa1111", "0.1.0~git10.bbb2222")
	if err != nil || older != -1 {
		t.Fatalf("count order %d %v", older, err)
	}
	pre, err := Compare("0.1.0~git10.aaa1111", "0.1.0")
	if err != nil || pre != -1 {
		t.Fatalf("before release %d %v", pre, err)
	}
	same, err := Compare("0.1.0~git10.aaa1111", "0.1.0~git10.ccc3333")
	if err != nil || same != 0 {
		t.Fatalf("sha ignored %d %v", same, err)
	}
}
