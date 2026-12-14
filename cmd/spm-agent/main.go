// Command spm-agent collects a read-only Debian/Ubuntu package report.
//
// --dump prints the report. run posts it over HTTPS. There is no
// server-to-agent command channel, and the process refuses to run as root.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/buildinfo"
	"github.com/nexus-uw/simple-package-monitor/internal/collect"
	"github.com/nexus-uw/simple-package-monitor/internal/config"
	"github.com/nexus-uw/simple-package-monitor/internal/push"
	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Geteuid()))
}

func run(args []string, stdout, stderr io.Writer, euid int) int {
	if len(args) > 0 && args[0] == "run" {
		return runPush(args[1:], stdout, stderr, euid)
	}
	if len(args) > 0 && args[0] == "enroll" {
		return runEnroll(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("spm-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dump := fs.Bool("dump", false, "print a schema v1 report as JSON and exit")
	version := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: spm-agent --dump\n")
		fmt.Fprintf(stderr, "       spm-agent run [--config %s]\n", config.DefaultPath)
		fmt.Fprintf(stderr, "       spm-agent enroll --server https://host --code CODE\n\n")
		fmt.Fprintf(stderr, "Collect read-only Debian/Ubuntu package status.\n")
		fmt.Fprintf(stderr, "Runs as a normal user. Simulates upgrades with apt-get -s and does not\n")
		fmt.Fprintf(stderr, "change package state or refresh package lists.\n")
		fmt.Fprintf(stderr, "run posts the report over HTTPS. The timer stays disabled until enroll.\n\n")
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
	rep := collectReport()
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

func runPush(args []string, stdout, stderr io.Writer, euid int) int {
	fs := flag.NewFlagSet("spm-agent run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultPath, "path to agent.conf")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: spm-agent run [--config %s]\n\n", config.DefaultPath)
		fmt.Fprintf(stderr, "Collect a report and POST it to server_url over HTTPS.\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if euid == 0 {
		fmt.Fprintln(stderr, "spm-agent: refusing to run as root; package checks are read-only and run as an unprivileged user")
		return 1
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
		return 1
	}
	if err := checkPushConfig(cfg); err != nil {
		fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
		return 1
	}
	rep := collectReport()
	if err := report.Validate(rep); err != nil {
		fmt.Fprintf(stderr, "spm-agent: report failed validation: %s\n", err.Error())
		return 1
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ua := push.UserAgent(buildinfo.Version, rep.Host.OS.ID, rep.Host.OS.VersionID, runtime.GOARCH)
	res, err := push.Post(ctx, nil, cfg.ServerURL, cfg.Token, ua, buf.Bytes())
	for _, warning := range res.Warnings {
		fmt.Fprintf(stderr, "spm-agent: warning: %s\n", warning)
	}
	if err != nil {
		fmt.Fprintf(stderr, "spm-agent: %s\n", err.Error())
		return 1
	}
	fmt.Fprintln(stdout, "posted report")
	return 0
}

func checkPushConfig(cfg config.File) error {
	if cfg.Token == "" {
		return errors.New("host token is empty; the timer stays off until this host is enrolled")
	}
	_, err := push.Endpoint(cfg.ServerURL)
	return err
}

func collectReport() report.Report {
	return collect.Collect(context.Background(), collect.Options{AgentVersion: buildinfo.Version})
}
