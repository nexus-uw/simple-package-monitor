# Server

`spm-server` speaks plain HTTP. Put Caddy or nginx in front of it for TLS. The database is SQLite, file `spm.db` in `SPM_DATA_DIR` (default `/data`), opened with `modernc.org/sqlite` so the binary stays cgo-free. The module pulls in its own dependencies (`modernc.org/libc` and others); this repo does not import any other third-party module.

## Enrollment

```
spm-server host add web1
```

Prints a bearer token once. Only the SHA-256 hash is stored. Put the token in the agent's `token=` line. `spm-server host revoke web1` sets `revoked_at` on that host's tokens. The host leaves the fleet until `host add` or enroll uses the name again, which issues a new token on the same row. `spm-server host list` prints names, last seen, agent version, and the OS and arch from the User-Agent. It does not print tokens.

`spm-server enroll-code` prints a code that works once and expires after 15 minutes. On the agent host, `spm-agent enroll --server https://<host> --code <code>` exchanges it and writes the host token. The response of `POST /api/v1/enroll` is `201` and `{"name","token"}`. `spm-agent enroll --code-file PATH` reads the code from a file instead, or from standard input with `--code-file -`, which keeps it out of the process list.

### Enrollment keys from the API

Automation can mint enrollment keys without a login. Create a token with scope `enroll` on the server, in the web UI at `/tokens` or with `spm-server token add --name builder --scope enroll`. It starts with `spm_enroll_`, only its SHA-256 hash is stored, and it can be revoked like a read token. It is accepted only by `POST /api/v1/enroll-keys`; the read-only JSON API and `/mcp` reject it, and read tokens are rejected by `POST /api/v1/enroll-keys`.

```
curl -sS -X POST https://spm.example.com/api/v1/enroll-keys \
  -H "Authorization: Bearer $SPM_ENROLL_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"web2"}'
```

`201` returns `{"hostname","code","expires_at"}`. The key works once, expires after 15 minutes, and enrolls only a host named `hostname`, through the same `POST /api/v1/enroll` that `spm-agent enroll` uses. If a host with that name already exists, active or revoked, minting returns `409` and creates no key. If the host appears after the key was minted, redeeming it returns `409` and leaves the existing host and its token unchanged; a revoked host is not re-enrolled this way. Re-enrolling a revoked host stays a manual step with `enroll-code`, the Add host page, or `host add`. Redeeming with a different name returns `401` and does not use up the key. The claim is a single conditional update inside the enrollment transaction, so concurrent redemptions of one key enroll at most one host.

The endpoint is rate-limited per token like the read API (60 req/min, burst 20; `429` with `Retry-After`), every response has `Cache-Control: no-store`, each call is recorded in `api_audit_log`, and neither the key nor the bearer token is logged. Missing, invalid, revoked, or wrong-scope tokens get `401`.

## POST /api/v1/report

Bearer auth. The body is schema v1 JSON, at most 1 MiB. Success is `202` with an empty body, which is what `spm-agent run` accepts. Missing or invalid required fields (including `schema_version` other than 1, an empty hostname, or a bad count) is `422`. Malformed JSON is `400`. An oversized body is `413`. A bad token is `401`.

The server keeps every report body and replaces that host's current package rows. Packages with an empty `installed` version (newly pulled-in dependencies) are never stored or counted as actionable security updates, even when sent by older agents, and receive `hold_reason: "new_dep"` when omitted. It records `agent_version` from the report, OS id, version, and arch from `User-Agent: spm-agent/<version> (<os id> <version id>; <arch>)`, and `last_seen`. An optional `unattended_upgrades` object records whether that package is installed on the agent host, whether `APT::Periodic::Unattended-Upgrade` and `APT::Periodic::Update-Package-Lists` are both on, which origins it may install, and whether it reboots automatically. The agent reads this with `apt-config dump` and the dpkg status file. It does not read `/var/log/unattended-upgrades`. A report without the object is still schema 1. When the object says unattended-upgrades is enabled, a security update whose `first_seen` is under 24 hours old is left out of the fleet security count and the not-patching alert. `first_seen` is when this server first stored the update, so the 6-hour timer can make it look up to about 6 hours younger than it is. The fleet page marks hosts where unattended-upgrades is off or not installed. The host page shows the setting.

Version headers follow [versioning.md](versioning.md). `410` is not returned while `/api/v1/` is the current API.

## Environment

| Variable | Default |
| --- | --- |
| `SPM_LISTEN_ADDR` | `:8080` |
| `SPM_DATA_DIR` | `/data` |
| `SPM_LATEST_AGENT_VERSION` | this binary's version |
| `SPM_MIN_AGENT_VERSION` | unset (every semver is supported) |
| `SPM_PUBLIC_URL` | unset; setup and reset URLs are paths, and CSRF uses the request Host. When set, an `https://` origin for those URLs and for CSRF |
| `SPM_NTFY_URL` | unset; ntfy alerts stay off |
| `SPM_NTFY_TOKEN` | unset; sent as `Authorization: Bearer` when set, and never logged |
| `SPM_ALERT_STALE_HOURS` | 12, the same window the fleet uses for stale hosts |
| `SPM_ALERT_PATCH_DAYS` | 7 |
| `ROLLUP_RETENTION_DAYS` | 400, and never below 90 |
| `SPM_VULN_SYNC` | on; set `off` to stop OSV.dev and CISA KEV lookups |
| `SPM_MCP_ENABLED` | off (alias `MCP_ENABLED`); set `true` to expose the read-only `/mcp` Streamable HTTP endpoint |

`GET /healthz` runs `SELECT 1` with a one-second timeout. `200` and `ok` means the database answered.

## Alerts

Set `SPM_NTFY_URL` to an https topic, such as `https://ntfy.sh/mytopic`. An `http://` URL is rejected at startup. Every 15 minutes, and once at startup, spm-server checks each non-revoked host that has reported. It posts once when the host's last report is older than the stale window, and once when that clears. It posts once when a security update has been pending for more than `SPM_ALERT_PATCH_DAYS`, and once when that clears. The pending clock is the report's receive time and stays with that package and candidate version until the package is upgraded or the candidate changes. A failed post is retried on the next check. `spm-server ntfy-test` sends one test message.

## Patching trends

Each accepted report upserts that host's `host_daily` row for the UTC day it was received: pending and security counts, reboot, and apt list age in hours. The same report writes `update_lifecycle`, one row per package name and candidate version. `first_seen_at` is the `packages.first_seen` value the not-patching alert already uses. A candidate missing from a later report gets `resolved_at`, unless the host was already stale, so a gap is not counted as patching. Once a day, hosts that have reported before but not today get a stale `host_daily` row copied from their previous day. Daily rows and resolved lifecycle rows are kept for `ROLLUP_RETENTION_DAYS` (default 400, minimum 90). Raw reports are kept for 14 days. The fleet page and each host page chart the last 90 days from these tables.

## Admin users

Passwords are argon2id (`golang.org/x/crypto/argon2`). When the `users` table is empty, startup logs a one-time `/setup/<token>` URL that expires in 30 minutes. The token is stored as a SHA-256 hash. A restart does not print it again until that token expires.

```
spm-server user add ada
spm-server user reset-password ada
```

Each command prints a one-time `/reset/<token>` URL. Open that path, or the startup `/setup/<token>` path, to set a password. Then use `/login`. The session cookie is always `HttpOnly`, `SameSite=Strict`, and `Secure`. UI form posts send a CSRF token; `/api/v1/report` and `/api/v1/enroll` stay on bearer tokens. Five failed logins in 15 minutes lock that username for 15 minutes, and 30 failures from one client address do the same. Both counters are in memory for this process. The login page still says `Invalid username or password.` `spm-server user reset-password` clears that user's lock.

## Read-only API tokens, JSON API, and MCP

Read-only API tokens can be created and revoked in the web UI at `/tokens` or via the CLI on the server:

```
spm-server token add --name reader --scope read
spm-server token list
spm-server token revoke reader
```

Read tokens use the `spm_ro_` prefix and enrollment-key tokens use `spm_enroll_`; only the SHA-256 hash is stored in `api_tokens`. The scopes are `read` and `enroll`. Every authenticated JSON API or MCP call is rate-limited per token (60 req/min, burst 20) and recorded in `api_audit_log`.

Read-only JSON endpoints (require `Authorization: Bearer <token>`; UI cookies and agent host tokens are rejected):

- `GET /api/v1/summary`
- `GET /api/v1/hosts` (`?stale=true&security=true&reboot=true&kev=true&limit=50`)
- `GET /api/v1/hosts/{host}` (matches host `name`, or `hostname` if unambiguous; each package includes `held_back` and optional `hold_reason`: `new_dep`, `kept_back`, `held`, or `phased`)
- `GET /api/v1/security/pending` (`?limit=50`)
- `GET /api/v1/trends` (`?days=90&host=...`)

When `SPM_MCP_ENABLED=true` (or `MCP_ENABLED=true`) is set, `/mcp` serves a stateless Streamable HTTP MCP endpoint backed by the same read-only query layer with five read-only tools (`fleet_summary`, `list_hosts`, `get_host`, `list_pending_security`, `get_trends`). When disabled, `/mcp` returns `404`. When `SPM_PUBLIC_URL` is set, `/mcp` does not check the request `Host`, because a reverse proxy may rewrite it to an internal hostname. It rejects a request with `403` if `X-Forwarded-Host` is present and its first value is not the `SPM_PUBLIC_URL` host, or if `Origin` is present and is not the `SPM_PUBLIC_URL` origin. When `SPM_PUBLIC_URL` is unset, it rejects cross-origin requests where `Origin` does not match `Host` with `403`.

## Deferred

Token rotation, the agent `enroll` subcommand, ingest of anything but schema v1, and the fleet and host pages.
