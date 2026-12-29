# AI review intelligent code context (AI-11)

Both the portal and embedded CLI extend the [AI review pipeline contract](2026-12-28-ai-pr-security-review.md) and [coverage extension](2026-12-29-ai-review-coverage.md). Routes, authentication and response status codes stay the same.

## Preflight and upload

`GET /api/v1/projects/{slug}/pr-reviews/config` adds optional fields describing whether intelligent code context is enabled for the project and its byte/entry caps:

```json
{
  "codeContextEnabled": true,
  "maxContextBytes": 16384,
  "maxContextEntries": 10
}
```

`codeContextEnabled` is `true` only when both the global `allowCodeContext` ceiling and the project `includeCodeContext` opt-in are enabled.

When `codeContextEnabled` is `true`, the CLI may attach an optional `codeContext` array to `POST /api/v1/projects/{slug}/pr-reviews` and an optional `codeContextOmitted` integer inside `coverage`:

```json
{
  "coverage": {
    "filesChanged": 3,
    "filesUnavailable": 0,
    "filesFiltered": 0,
    "filesNonProduction": 0,
    "filesOutOfScope": 0,
    "filesEligible": 3,
    "addedPackagesOmitted": 0,
    "codeContextOmitted": 1
  },
  "codeContext": [
    {
      "path": "src/Controllers/OrdersController.cs",
      "kind": "EnclosingMethod",
      "symbol": "ExportOrder",
      "startLine": 24,
      "endLine": 68,
      "content": "..."
    }
  ]
}
```

### Validation & security rules

- `kind` must be one of `EnclosingMethod`, `ClassDeclaration`, or `SecurityHelper`.
- `startLine >= 1` and `endLine >= startLine`; `content` must be non-empty and free of NUL characters; `symbol` is optional (max 200 characters).
- Paths must be safe relative POSIX paths without traversal, control characters, or excluded artifacts (`.env*`, private keys, lockfiles, docs, binaries, generated files, `.git/`). `EnclosingMethod` and `ClassDeclaration` paths must match a file in `files[]`. `SecurityHelper` paths must additionally be outside test/dev-only directories and files.
- Total entries must not exceed `maxContextEntries` and total UTF-8 content bytes must not exceed `maxContextBytes`.
- Submitting non-empty `codeContext` when code context is disabled returns HTTP `400`.
- Both the CLI and portal scrub secret patterns before byte budgeting / prompting. The portal never persists code context content in PostgreSQL or logs; only aggregate counts (`codeContextEntriesIncluded`, `codeContextEntriesOmitted`, `codeContextBytes`) are persisted on `ai_reviews`.
- Code context is wrapped inside the same per-request random untrusted delimiter as the diff and included in token reservations and cache identity. Findings remain restricted to changed diff hunks in `files[]` (findings on helper files or outside submitted diff hunks are discarded).

## Compatibility

- **Old CLI with new portal** — `codeContext` and `coverage.codeContextOmitted` are optional. An older CLI ignores the new config fields and omits both; the portal records unknown (`null`) code context counts and preserves prior behavior.
- **New CLI with old portal** — An absent or `false` `codeContextEnabled` field means the CLI collects and sends no `codeContext` and omits `codeContextOmitted` from `coverage`.
- Disabled review, standalone scanning, offline behavior, policy sync and advisory exit codes are unchanged.
