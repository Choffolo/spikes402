package version

import "testing"

func TestString(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v0.6.0"
	if got := String(); got != "v0.6.0" {
		t.Fatalf("String() = %q", got)
	}
	for _, bad := range []string{"", "dev", "v1 bad", "<x>"} {
		Version = bad
		// Test binaries have no module version: the fallback is "dev".
		if got := String(); got != "dev" {
			t.Fatalf("Version %q: String() = %q, want dev", bad, got)
		}
	}
}
