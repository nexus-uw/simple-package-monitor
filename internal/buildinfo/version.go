// Package buildinfo holds the version stamped into both binaries at link time.
package buildinfo

// Version is the semver stamped into both binaries with -ldflags -X.
// The Makefile sets it from the git tag vX.Y.Z, or 0.0.0-dev+<sha>.
// This default is what `go build` without ldflags produces.
var Version = "0.0.0-dev"
