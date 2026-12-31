package githubapi

import "testing"

func TestBoundedOutput(t *testing.T) {
	var out boundedOutput
	if _, err := out.Write(make([]byte, MaxResponse)); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write([]byte("x")); err == nil || out.buf.Len() != MaxResponse {
		t.Fatal("accepted overflow across writes")
	}
}
