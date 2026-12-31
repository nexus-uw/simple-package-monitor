# simple-package-monitor

`spm` reports pending Debian and Ubuntu package updates. A host agent collects read-only status and, in later milestones, pushes it to a small self-hosted server. The agent does not install, upgrade, or remove packages, and there is no server-to-agent command channel.

**Status: pre-alpha.** The agent can enroll against the server and post reports. The fleet page is not built yet.

## Build

Go 1.27.5 or newer. cgo is disabled.

```
make build
make test
```

`make build` writes `bin/spm-agent` and `bin/spm-server`. `spm-server` listens for plain HTTP (default `:8080`, override with `SPM_LISTEN_ADDR`) and stores data under `SPM_DATA_DIR` (default `/data`). `SPM_PUBLIC_URL`, when set, is the `https://` origin browsers use; it must have a host and no user, query, fragment, or path. Setup links use it, and CSRF compares `Origin` to it when a proxy rewrites `Host`. The database driver is `modernc.org/sqlite`, which builds without cgo. With no admin user, startup logs a one-time setup URL. `spm-server user add` and `user reset-password` print reset URLs. `/setup`, `/reset`, and `/login` set the password and the session. Signed-in `/` lists enrolled hosts, worst first. `/hosts/<name>` shows that host's pending packages. See [docs/server.md](docs/server.md).

`make deb` writes `dist/spm-agent_<version>_amd64.deb` and the arm64 package with `dpkg-deb`. `<version>` is the git tag `vX.Y.Z` without the `v`, or `0.0.0-dev+<commit>` when that commit is not tagged. The package adds the `spm` system user, `/etc/spm/agent.conf` (0640 `root:spm`), and systemd timers that are not enabled until enroll. Versioning rules are in [docs/versioning.md](docs/versioning.md).

```
make build GOARCH=amd64
make build GOARCH=arm64
```

## Agent

`spm-agent --dump` prints one schema v1 JSON report to stdout. It refuses to run as root.

`spm-agent run` reads `/etc/spm/agent.conf` and POSTs that report to `https://<server>/api/v1/report` with the host bearer token. It refuses `http://` URLs, verifies TLS with the system trust store, and does not log the token.

## Install and enroll

On the server:

```
spm-server enroll-code
# or for docker compose
docker compose exec spm /spm-server enroll-code
```

Prints a one-time code. It expires in 15 minutes.

On the agent host, as root. Use the host architecture (`amd64` or `arm64`). Pushes to `master` publish a rolling pre-release. Those direct downloads stay available. A signed apt repository is also published to the `apt-repo` branch once the archive signing key is configured; see [docs/apt-repo.md](docs/apt-repo.md).

```
arch=$(dpkg --print-architecture)
base=https://github.com/nexus-uw/simple-package-monitor/releases/download/master
cd /tmp
curl -fLO "${base}/spm-agent_master_${arch}.deb"
curl -fLO "${base}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install "/tmp/spm-agent_master_${arch}.deb"
sudo spm-agent enroll --server https://spm.example --code CODE
```

Or better yet install it using the apt repo

```
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://raw.githubusercontent.com/nexus-uw/simple-package-monitor/apt-repo/spm-archive.gpg | sudo tee /etc/apt/keyrings/spm-archive.gpg >/dev/null
sudo chmod 0644 /etc/apt/keyrings/spm-archive.gpg
sudo tee /etc/apt/sources.list.d/spm.sources >/dev/null <<'EOF'
Types: deb
URIs: https://raw.githubusercontent.com/nexus-uw/simple-package-monitor/apt-repo
Suites: master
Components: main
Signed-By: /etc/apt/keyrings/spm-archive.gpg
EOF
sudo apt update
sudo apt install spm-agent
sudo spm-agent enroll --server https://spm.example --code CODE
```

A distro release upgrade (e.g. `do-release-upgrade`) disables third-party apt sources; to re-enable this one, rewrite the `spm.sources` file above, remove any old `/etc/apt/sources.list.d/spm.list`, and run `sudo apt update && sudo apt install --only-upgrade spm-agent` (hosts still using `spm.list` should switch to `spm.sources` the same way).

`enroll` refuses an `http://` URL, checks the server certificate with the system trust store, and writes `/etc/spm/agent.conf` as `root:spm` mode 0640 so the `spm` user can read it but not change it. It fails if the `spm` group is missing. It does not print the host token. It then enables and starts `spm-agent.timer`, which runs `spm-agent run` as the unprivileged user `spm` every 6 hours (plus up to 30 minutes of random delay), and enables `spm-agent-boot.timer`, which runs it once 2 to 3 minutes after each boot. After enabling the timers, `enroll` queues the first report with `systemctl start --no-block spm-agent.service` and exits without waiting for it. If that fails, it prints a warning and still exits successfully, since the host is enrolled and the timers are on. `--no-systemd` skips the timers and the first report, for a test or a container. When the package is configured on an enrolled host, for example by an upgrade, `postinst` enables `spm-agent-boot.timer` and schedules one report about a minute later with a transient `systemd-run` timer, so the server sees the new agent version soon after. The package creates the `spm` user and group and `/etc/spm` as `root:spm` mode 0750. The rolling package version is `0.1.0~git<count>.<sha>`, which apt treats as an upgrade of an older master build and as older than `0.1.0`. Set `SPM_LATEST_AGENT_VERSION=0.1.0` to mark every rolling agent outdated, or set it to a specific `0.1.0~git<count>.<sha>` to require that commit count. `SPM_MIN_AGENT_VERSION` uses the same comparison.

The report includes pending changes from `apt-get -s upgrade`, packages that only `apt-get -s dist-upgrade` would change (`held_back`, with `hold_reason` of `kept_back` or `new_dep`), and manually held or phased packages with newer candidates (`apt-mark showhold` / `dpkg --get-selections` and `apt-cache policy`, with `hold_reason` of `held` or `phased`). All commands are read-only: package state is unchanged and package lists are not refreshed. Installed changes include whether they come from a suite ending in `-security`; uninstalled new dependencies (`installed == ""`) are never marked as security updates. The report also includes reboot-required state, OS release, the running and newest installed kernel, and the newest mtime under `/var/lib/apt/lists`. `apt-daily.timer` is what refreshes those lists.

## Debug the agent

Run these on the monitored host.

```
systemctl status spm-agent.timer
systemctl list-timers spm-agent.timer
systemctl status spm-agent.service
journalctl -u spm-agent.service -n 50 --no-pager
sudo systemctl start spm-agent.service
journalctl -u spm-agent.service -n 20 --no-pager
sudo stat -c '%a %U:%G %n' /etc/spm /etc/spm/agent.conf
sudo grep -c '^token=.' /etc/spm/agent.conf
sudo systemctl enable --now spm-agent.timer
```

The timer should be `enabled` and `active (waiting)` on an enrolled host. `spm-agent.service` is a oneshot, so it is `inactive (dead)` between runs unless the last run failed. `systemctl start spm-agent.service` runs one check-in now; the journal shows the result. `/etc/spm` should be `750 root:spm` and `/etc/spm/agent.conf` `640 root:spm`. `grep -c` prints `1` when enroll has written a token, without printing the token. If the timer is disabled on an enrolled host, the last command enables and starts it again.

The `.deb` installs an AppArmor profile at `/etc/apparmor.d/spm-agent`. Only `spm-agent.service` applies it, so `sudo spm-agent enroll` stays unconfined. The profile is in complain mode: accesses outside its allow-list are logged, not blocked. On the monitored host, check for those after a few timer runs:

```
sudo journalctl -k --grep='apparmor=.*spm-agent'
sudo dmesg | grep apparmor | grep spm-agent
```

In complain mode they show as `apparmor="ALLOWED"`. When none are unexpected, `sudo aa-enforce /etc/apparmor.d/spm-agent` switches the profile to enforcing.

## Host type and OS lifecycle

Each report includes `host.environment` (`bare-metal`, `vm`, `container`, or `unknown`), `host.virtualization` (for example `kvm` or `lxc`), and `host.os.version_codename`. Older agents omit these fields. The dashboard shows the host type and an OS lifecycle badge (`Up to date`, `Upgradable -> 26.04 LTS`, `Maintenance`, `EOL`, or `Rolling`) from a release table built into the server for Debian and Ubuntu.

## Security severity and CISA KEV

`spm-server` looks up pending security updates on OSV.dev and marks CVEs that are in the CISA Known Exploited Vulnerabilities catalog. The agent stays offline apart from pushing reports. Results are cached in SQLite: new or stale packages are checked about every 6 hours, and the KEV catalog is refreshed daily. The fleet page shows each host's highest severity and a KEV badge, with a banner when any host has a pending KEV. The host page lists severity, KEV, and CVE links for each security update. Lookups are on by default; set `SPM_VULN_SYNC=off` on an offline or air-gapped server. A failed lookup is logged and retried later.

OSV.dev indexes Debian and Ubuntu by source package, so the server maps reported binary package names to source names with the distribution's `Packages.gz` indexes (deb.debian.org, archive.ubuntu.com, or ports.ubuntu.com) and caches that mapping. All feed requests use HTTPS. A pending package is matched against its installed version, and CVEs that still affect the candidate version are dropped, so the list is what the update fixes. The distribution's own rating (Ubuntu priority, Debian urgency) is used when present; otherwise the CVSS v3 score is mapped to critical, high, medium, or low. The host page lists up to 12 CVE links per package.

## Read-only API and MCP

Mint a read-only API token in the web UI at `/tokens` or on the server:

```
spm-server token add --name reader --scope read
spm-server token list
spm-server token revoke reader
```

The token is shown once (only its SHA-256 hash is stored) and authenticates read-only endpoints via `Authorization: Bearer <token>` (UI session cookies and agent host tokens are not accepted):

- `GET /api/v1/summary`
- `GET /api/v1/hosts` (`?stale=true&security=true&reboot=true&kev=true&limit=50`)
- `GET /api/v1/hosts/{host}`
- `GET /api/v1/security/pending` (`?limit=50`)
- `GET /api/v1/trends` (`?days=90&host=...`)

An optional read-only Streamable HTTP MCP endpoint is available at `/mcp` when `SPM_MCP_ENABLED=true` (or `MCP_ENABLED=true`) is set on the server. It is off by default and exposes only five read-only tools (`fleet_summary`, `list_hosts`, `get_host`, `list_pending_security`, `get_trends`). Example client configuration:

```json
{
  "mcpServers": {
    "spm": {
      "url": "https://spm.example.com/mcp",
      "headers": {
        "Authorization": "Bearer spm_ro_YOUR_TOKEN"
      }
    }
  }
}
```

## Test

`make test` runs the unit tests. The upgrade parser is checked against captured `apt-get -s upgrade` output from Debian 12, Debian 13, Ubuntu 22.04, and Ubuntu 24.04.

`scripts/container-dump.sh bin/spm-agent` runs `--dump` as a non-root user in those four images and checks that the JSON is schema v1. CI runs that, plus `go vet`, `govulncheck`, linux/amd64 and linux/arm64 binaries, and a server image build for both architectures.

## Docker

The server image speaks plain HTTP and must be fronted by Caddy or nginx for TLS. Do not publish port 8080 on a public interface.

```
docker build --build-arg VERSION="$(sh scripts/version.sh)" -t spm-server .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true -p 127.0.0.1:8080:8080 -v spm-data:/data spm-server
```

`GET /healthz` returns `200` and `ok` when SQLite answers, and `503` when it does not. The image `HEALTHCHECK` runs `spm-server healthcheck` (no curl in the image). The database file is `/data/spm.db` (uid 65532); **for a bind mount, `chown 65532:65532` that directory**.

```
docker run --rm -e SPM_DATA_DIR=/data -v spm-data:/data spm-server host add web1
```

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
