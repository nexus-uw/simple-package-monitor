// Command spm-agent prints a read-only Debian/Ubuntu package status report.
//
// This milestone only implements --dump. There is no network client, no
// enrollment, and no way for a server to send the agent a command.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/nexus-uw/simple-package-monitor/internal/buildinfo"
	"github.com/nexus-uw/simple-package-monitor/internal/collect"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Geteuid()))
}

func run(args []string, stdout, stderr io.Writer, euid int) int {
	fs := flag.NewFlagSet("spm-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dump := fs.Bool("dump", false, "print a schema v1 report as JSON and exit")
	version := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: spm-agent --dump\n\n")
		fmt.Fprintf(stderr, "Collect read-only Debian/Ubuntu package status and print schema v1 JSON.\n")
		fmt.Fprintf(stderr, "Runs as a normal user. Simulates upgrades with apt-get -s and does not\n")
		fmt.Fprintf(stderr, "change package state or refresh package lists.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *version {
		fmt.Fprintln(stdout, buildinfo.Version)
		return 0
	}
	if !*dump || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if euid == 0 {
		fmt.Fprintln(stderr, "spm-agent: refusing to run as root; package checks are read-only and run as an unprivileged user")
		return 1
	}

	rep := collect.Collect(context.Background(), collect.Options{AgentVersion: buildinfo.Version})
	if err := report.Write(stdout, rep); err != nil {
		fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
		return 1
	}
	if err := report.Validate(rep); err != nil {
		fmt.Fprintf(stderr, "spm-agent: report failed validation: %s\n", err.Error())
		return 1
	}
	return 0
}
