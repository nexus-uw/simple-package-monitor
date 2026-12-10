// Package buildinfo holds the version stamped into both binaries at link time.
package buildinfo

// Version is the agent/server version reported in schema v1.
// The Makefile overrides it with -X at build time.
var Version = "0.1.0"
