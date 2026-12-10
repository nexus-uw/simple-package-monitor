# Versions

Agent and server versions are semver `MAJOR.MINOR.PATCH`. A git tag `vX.Y.Z` on the built commit is that version, injected with `-ldflags -X`. Any other commit is `0.0.0-dev+<commit sha>`. Both forms are valid semver. `spm-agent --version` and `spm-server --version` print it, and the `.deb` `Version` field uses the same string.

Reports keep `schema_version: 1` and `agent_version` (the semver above). The ingest prefix is `/api/v1/`. The client sends:

```
User-Agent: spm-agent/<version> (<os id> <version_id>; <arch>)
```

## Compatibility

Changes on `/api/v1/` are additive only: new JSON fields, new optional headers. Receivers ignore fields they do not know. Removing or redefining a field is a breaking change and needs `/api/v2/`.

The old prefix stays up for a deprecation window. During it the server can send:

- `Deprecation` and `Sunset`, the standard HTTP headers
- `X-SPM-Agent-Status: outdated` or `unsupported`
- `X-SPM-Latest-Version`, when a newer package exists

`outdated` and `unsupported` are warnings. The agent still treats HTTP 202 as success. When that API version is removed, the server returns `410 Gone`. The agent logs that this API version was removed and that the package should be upgraded, and exits non-zero.
