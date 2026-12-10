package debver

import (
	"os/exec"
	"testing"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.1", "1.0", 1},
		{"1.0", "1.0-1", -1},
		{"1.0-1", "1.0-2", -1},
		{"1.0-1ubuntu1", "1.0-1ubuntu2", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0", "1.0+b1", -1},
		{"1.0a", "1.0+", -1},
		{"7", "10", -1},
		{"1.0-9", "1.0-10", -1},
		{"01", "1", 0},
		{"1:1.0", "2.0", 1},
		{"1:1.0", "1:1.0", 0},
		{"2:1.0-1", "1:9.0-1", 1},
		{"6.8.0-45-generic", "6.8.0-51-generic", -1},
		{"6.8.0-45-generic", "6.8.0-45-generic", 0},
		{"6.12.48+deb13-amd64", "6.12.57+deb13-amd64", -1},
		{"5.15.0-25-generic", "6.8.0-45-generic", -1},
		{"6.1.128-1", "6.1.129-1", -1},
		{"6.8.0-45.45", "6.8.0-51.52", -1},
		{"1:10.0p1-7", "1:10.0p1-7+deb13u1", -1},
		{"", "", 0},
		// A lone zero collapses to empty once leading zeros are stripped.
		{"0", "", 0},
	}
	for _, tc := range cases {
		got := Compare(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		// Antisymmetry, including equality.
		back := Compare(tc.b, tc.a)
		if back != -tc.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tc.b, tc.a, back, -tc.want)
		}
	}
}

func TestCompareMatchesDpkg(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg not installed")
	}
	// Empty is not a version dpkg will compare. TestCompare covers it.
	versions := []string{
		"0", "1", "1.0", "1.0-0", "1.0-1", "1.0-9", "1.0-10",
		"1.0~rc1", "1.0+b1", "1.0a", "1.0+", "7", "10", "01",
		"1:1.0", "2.0", "2:1.0-1", "1:9.0-1",
		"6.8.0-45-generic", "6.8.0-51-generic", "6.8.0-45-lowlatency",
		"6.12.48+deb13-amd64", "6.12.57+deb13-amd64",
		"5.15.0-25-generic", "6.1.128-1", "6.1.129-1",
		"6.8.0-45.45", "6.8.0-51.52",
		"1:10.0p1-7", "1:10.0p1-7+deb13u1",
		"3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.19",
		"3.0.15-1~deb12u1", "3.0.16-1~deb12u1",
	}
	for _, a := range versions {
		for _, b := range versions {
			got := Compare(a, b)
			want := dpkgCompare(t, a, b)
			if got != want {
				t.Errorf("Compare(%q, %q) = %d, dpkg = %d", a, b, got, want)
			}
		}
	}
}

func dpkgCompare(t *testing.T, a, b string) int {
	t.Helper()
	// dpkg --compare-versions exits 0 when the relation holds and 1 when it does not.
	rel := func(op string) bool {
		t.Helper()
		cmd := exec.Command("dpkg", "--compare-versions", a, op, b)
		err := cmd.Run()
		if err == nil {
			return true
		}
		if _, ok := err.(*exec.ExitError); ok {
			return false
		}
		t.Fatalf("dpkg --compare-versions %q %s %q: %v", a, op, b, err)
		return false
	}
	switch {
	case rel("eq"):
		return 0
	case rel("lt"):
		return -1
	case rel("gt"):
		return 1
	default:
		t.Fatalf("dpkg could not order %q and %q", a, b)
		return 0
	}
}
