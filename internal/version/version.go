// Package version is the wall's own version, reported to Drover and on
// /.spikes402/wall-status.
package version

import (
	"runtime/debug"
	"strings"
)

// Version is set at build time from the release tag:
//
//	go build -ldflags "-X github.com/Choffolo/spikes402/internal/version.Version=v0.6.0"
//
// It stays "dev" for local builds without a tag.
var Version = "dev"

// String returns the build version. Without one, it falls back to the
// module version Go records for `go install ...@vX.Y.Z`, then to "dev".
func String() string {
	if v := clean(Version); v != "" && v != "dev" {
		return v
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := clean(bi.Main.Version); v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}

// clean keeps only characters Drover accepts in a version and caps the
// length, so a bad build flag cannot break registration.
func clean(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 64 {
		return ""
	}
	for _, r := range v {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '-' || r == '_'
		if !ok {
			return ""
		}
	}
	return v
}
