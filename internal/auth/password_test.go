package auth

import "testing"

func TestHashAndVerify(t *testing.T) {
	hash, err := Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(hash, "correct horse battery") {
		t.Fatal("expected match")
	}
	if Verify(hash, "wrong password!!") {
		t.Fatal("expected mismatch")
	}
	if Verify("not-a-hash", "correct horse battery") {
		t.Fatal("expected invalid hash to fail")
	}
	other, err := Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if hash == other {
		t.Fatal("expected a unique salt")
	}
}
