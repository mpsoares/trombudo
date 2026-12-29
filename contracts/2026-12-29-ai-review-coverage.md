# AI review coverage (AI-09)

Both the portal and embedded CLI extend the [AI review pipeline contract](2026-12-28-ai-pr-security-review.md). The routes, authentication and response status codes stay the same.

## Preflight and upload

`GET /api/v1/projects/{slug}/pr-reviews/config` adds `supportsReviewCoverage: true`. When set, the CLI includes an optional aggregate `coverage` object on `POST /api/v1/projects/{slug}/pr-reviews`. This example covers a diff where three files were submitted and one was over budget.

```json
{
  "filesSkippedByBudget": 1,
  "coverage": {
    "filesChanged": 9,
    "filesUnavailable": 1,
    "filesFiltered": 1,
    "filesNonProduction": 2,
    "filesOutOfScope": 1,
    "filesEligible": 4,
    "addedPackagesOmitted": 0
  }
}
```

All seven counts are required when the object is present. Use nonnegative 32-bit integers. Each changed file gets one outcome in this order.

1. Unavailable includes binary or unusable patches, no text hunks and unsafe paths.
2. Filtered includes ignored artifacts, documentation and generated files.
3. Non-production includes tests, development-only components and paths excluded by component rules.
4. Out of scope includes general changes excluded by the configured hotspot and dependency scope.
5. Eligible is the file count before the CLI budget. It equals the submitted `files` length plus `filesSkippedByBudget`.

The changed count equals the sum of those five categories. `addedPackagesOmitted` separately counts added package records beyond the 500-entry limit. Inconsistent or incomplete reports return HTTP 400. The report contains no paths, source, package names or credentials.

The CLI may send `files: []` with coverage in either scope. It sends no package list entries in that case. The portal records a zero-token skipped review, with `no_files_fit_budget` if every eligible file exceeded the limits or `no_security_relevant_changes` otherwise. Counts do not change the prompt or result cache key.

## Compatibility

- **Old CLI with new portal** — The object is optional. Unreported counts stay unknown. Empty files without coverage remain restricted to `HotspotsAndDepsOnly`.
- **New CLI with old portal** — An absent or false capability means the CLI omits the object and retains the original empty-upload rules. It still prints counts locally.
- Disabled review, standalone scanning, offline behavior, policy sync and advisory exit codes are unchanged.
