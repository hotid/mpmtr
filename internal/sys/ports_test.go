package sys

import (
	"strings"
	"testing"
)

// A malformed ip_local_port_range is an error with the line in it, not
// silent zero bounds: a wrong range would change which ports mpmtr must
// stay out of.
func TestParsePortRange(t *testing.T) {
	lo, hi, err := ParsePortRange("32768\t60999\n")
	if err != nil || lo != 32768 || hi != 60999 {
		t.Fatalf("good range: %d %d %v", lo, hi, err)
	}
	if lo, hi, err = ParsePortRange("1024 65535"); err != nil || lo != 1024 || hi != 65535 {
		t.Fatalf("full range: %d %d %v", lo, hi, err)
	}
	for _, s := range []string{"", "32768", "32768 60999 1", "a b", "0 70000", "60000 1000"} {
		_, _, err := ParsePortRange(s)
		if err == nil {
			t.Errorf("%q: no error", s)
			continue
		}
		if !strings.Contains(err.Error(), "ip_local_port_range") {
			t.Errorf("%q: error does not name the setting: %v", s, err)
		}
	}
}
