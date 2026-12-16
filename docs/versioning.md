# Versions

Agent and server versions are semver `MAJOR.MINOR.PATCH`. A git tag `vX.Y.Z` on the built commit is that version, injected with `-ldflags -X`. A master build is `0.1.0~git<commit count>.<short sha>`: older than `0.1.0`, and a higher commit count is newer. Any other commit is `0.0.0-dev+<commit sha>`. `spm-agent --version` and `spm-server --version` print the stamped string, and the `.deb` `Version` field uses the same string.

Reports keep `schema_version: 1` and `agent_version` (the semver above). The ingest prefix is `/api/v1/`. The client sends:

```
User-Agent: spm-agent/<version> (<os id> <version_id>; <arch>)
```

## Compatibility

Changes on `/api/v1/` are additive only: new JSON fields, new optional headers. Receivers ignore fields they do not know. Removing or redefining a field is a breaking change and needs `/api/v2/`. The optional `unattended_upgrades` object is one of those fields, so `schema_version` stays 1. A report without it is still valid.

The old prefix stays up for a deprecation window. During it the server can send:

- `Deprecation` and `Sunset`, the standard HTTP headers
- `X-SPM-Agent-Status: outdated` or `unsupported`
- `X-SPM-Latest-Version`, when a newer package exists

`outdated` and `unsupported` are warnings. The agent still treats HTTP 202 as success. When that API version is removed, the server returns `410 Gone`. The agent logs that this API version was removed and that the package should be upgraded, and exits non-zero.

The server compares the `User-Agent` version, or `agent_version` in the report when the header does not parse. `SPM_LATEST_AGENT_VERSION` defaults to the server binary's own version. `SPM_MIN_AGENT_VERSION` defaults to unset, so every semver is supported. A version older than the minimum gets `X-SPM-Agent-Status: unsupported`. A version older than latest, and not below the minimum, gets `outdated`. `X-SPM-Latest-Version` is set with either status. The report is still stored and the response is 202. This server still serves `/api/v1/`, so it does not return 410.
