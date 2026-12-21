package collect

import "testing"

func TestParseOSRelease(t *testing.T) {
	const data = `
# comment
NAME="Debian GNU/Linux"
ID=debian
VERSION_ID="13"
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
EMPTY=
`
	id, ver, pretty, _ := parseOSRelease(data)
	if id != "debian" || ver != "13" || pretty != "Debian GNU/Linux 13 (trixie)" {
		t.Fatalf("got %q %q %q", id, ver, pretty)
	}
}

func TestParseOSReleaseSingleQuotes(t *testing.T) {
	id, ver, pretty, _ := parseOSRelease("ID='ubuntu'\nVERSION_ID='22.04'\nPRETTY_NAME='Ubuntu 22.04 LTS'\n")
	if id != "ubuntu" || ver != "22.04" || pretty != "Ubuntu 22.04 LTS" {
		t.Fatalf("got %q %q %q", id, ver, pretty)
	}
}

func TestParseUptime(t *testing.T) {
	got, err := parseUptime("120.33 450.17\n")
	if err != nil || got != 120 {
		t.Fatalf("got %d err %v", got, err)
	}
	if _, err := parseUptime(""); err == nil {
		t.Fatal("expected error")
	}
}
