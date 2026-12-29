# CLI-02 — VEX kinds and lockfile digests

Both the embedded CLI and the portal change.

- `GET /api/v1/policy` already returns `suppressions[].vexKind`. The CLI uses it for the approved disposition, defaulting missing or unknown values to `risk-accepted`. A cached suppression without a kind invalidates the entire cache entry and its ETag.
- `POST /api/v1/scans` now receives `localSuppressions[].kind` from the CLI and, where available, `packages[].hashes` with `algorithm` and lowercase hex `content`. The CLI merges validated lockfile digests per package version and sends at most eight distinct values, strongest algorithm first. Both fields already exist on the server.
- `POST /api/v1/policy/sync` accepts optional `rules[].kind` and optional `reasonType`. If neither is supplied the reason is `Temporary`. Unknown or conflicting values return HTTP 400 with the offending field before any requests are created. The CLI sends only `kind` on both writes.

## Compatibility

Older CLIs can continue sending `reasonType` to this portal. A new CLI needs the updated sync endpoint for repository rules because earlier portals required `reasonType`. No dual write or retry with the old format is provided. CLI report schemas and offline scan rules are unchanged.
