# simple-package-monitor

`spm` reports pending Debian and Ubuntu package updates. A host agent collects read-only status and, in later milestones, pushes it to a small self-hosted server. The agent does not install, upgrade, or remove packages, and there is no server-to-agent command channel.

**Status: pre-alpha.** This tree is milestone M1, the agent collector, plus a server image that serves `GET /healthz`. Packaging, enrollment, ingest, and the HTML UI are not built yet.

## Build

Go 1.27.5 or newer. cgo is disabled.

```
make build
make test
```

`make build` writes `bin/spm-agent` and `bin/spm-server`. `spm-server` listens for `GET /healthz` (plain HTTP, default `:8080`, override with `SPM_LISTEN_ADDR`). Ingest and the HTML UI are later milestones.

```
make build GOARCH=amd64
make build GOARCH=arm64
```

## Agent

`spm-agent --dump` prints one schema v1 JSON report to stdout. It refuses to run as root.

The report includes pending upgrades from `apt-get -s upgrade` (a simulation: package state is unchanged and package lists are not refreshed), whether each upgrade comes from a suite ending in `-security`, reboot-required state, OS release, the running and newest installed kernel, and the newest mtime under `/var/lib/apt/lists`. `apt-daily.timer` is what refreshes those lists.

## Test

`make test` runs the unit tests. The upgrade parser is checked against captured `apt-get -s upgrade` output from Debian 12, Debian 13, Ubuntu 22.04, and Ubuntu 24.04.

`scripts/container-dump.sh bin/spm-agent` runs `--dump` as a non-root user in those four images and checks that the JSON is schema v1. CI runs that, plus `go vet`, `govulncheck`, linux/amd64 and linux/arm64 binaries, and a server image build for both architectures.

## Docker

The server image speaks plain HTTP and must be fronted by Caddy or nginx for TLS. Do not publish port 8080 on a public interface.

```
docker build -t spm-server .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true -p 127.0.0.1:8080:8080 -v spm-data:/data spm-server
```

`GET /healthz` returns `200` and `ok`. The image `HEALTHCHECK` runs `spm-server healthcheck` (no curl in the image). SQLite will use `/data` (uid 65532); for a bind mount, `chown 65532:65532` that directory.

```
docker compose up --build -d
```

`docker-compose.yml` binds `127.0.0.1:8080`, keeps a read-only root filesystem, drops all capabilities, and sets `no-new-privileges`. Pushes to `master` publish `ghcr.io/nexus-uw/simple-package-monitor` with tags `master` and `sha-<short>`.

## Layout

Planned shape, once later milestones land. The server container is plain HTTP behind the proxy:

```mermaid
flowchart LR
  T[systemd timer] --> A["spm-agent .deb<br/>unprivileged user"]
  A -- "POST /api/v1/report<br/>HTTPS + host token" --> P["Reverse proxy<br/>TLS, public cert"]
  P -- "plain HTTP" --> S[spm-server]
  S --> D[(SQLite)]
```

## License

MIT. See [LICENSE](LICENSE).
