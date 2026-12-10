# simple-package-monitor

`spm` reports pending Debian and Ubuntu package updates. A host agent collects read-only status and, in later milestones, pushes it to a small self-hosted server. The agent does not install, upgrade, or remove packages, and there is no server-to-agent command channel.

**Status: pre-alpha.** This tree is milestone M1, the agent collector. Packaging, enrollment, ingest, and the HTML UI are not built yet.

## Build

Go 1.27.5 or newer. cgo is disabled.

```
make build
make test
```

`make build` writes `bin/spm-agent` and `bin/spm-server`. `spm-server` is a stub until the ingest milestone; it does not listen.

```
make build GOARCH=amd64
make build GOARCH=arm64
```

## Agent

`spm-agent --dump` prints one schema v1 JSON report to stdout. It refuses to run as root.

The report includes pending upgrades from `apt-get -s upgrade` (a simulation: package state is unchanged and package lists are not refreshed), whether each upgrade comes from a suite ending in `-security`, reboot-required state, OS release, the running and newest installed kernel, and the newest mtime under `/var/lib/apt/lists`. `apt-daily.timer` is what refreshes those lists.

## Test

`make test` runs the unit tests. The upgrade parser is checked against captured `apt-get -s upgrade` output from Debian 12, Debian 13, Ubuntu 22.04, and Ubuntu 24.04.

`scripts/container-dump.sh bin/spm-agent` runs `--dump` as a non-root user in those four images and checks that the JSON is schema v1. CI runs that, plus `go vet`, `govulncheck`, and linux/amd64 and linux/arm64 builds.

## Layout

Planned shape, once later milestones land. M1 stops at the agent:

```mermaid
flowchart LR
  T[systemd timer] --> A["spm-agent .deb<br/>unprivileged user"]
  A -- "POST /api/v1/report<br/>HTTPS + host token" --> P["Reverse proxy<br/>TLS, public cert"]
  P -- "plain HTTP" --> S[spm-server]
  S --> D[(SQLite)]
```

## License

MIT. See [LICENSE](LICENSE).
