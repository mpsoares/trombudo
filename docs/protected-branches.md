# Protected branches and scan warnings

A portal project has **one shared baseline** for its current inventory and findings. Protect the branches that may replace it. These settings apply to portal ingestion and have no effect on Git push permissions.

## Set the branches

An Admin can set the default branch in the project form and inspect the protected list in `/admin/projects`. To add other branches, supply `protectedBranches` in `POST /api/v1/projects` or `PUT /api/v1/projects/{id}`. For example, create a project with two branches eligible to update the baseline.

```json
{
  "slug": "shop-api",
  "name": "Shop API",
  "defaultBranch": "main",
  "protectedBranches": ["main", "release/1.x"]
}
```

Names are trimmed, deduplicated and matched exactly, including case. Use literal names. The request accepts up to 20 distinct nonblank names of at most 200 characters each. The portal always includes the default branch first.

When editing, read `GET /api/v1/projects/{id}` first and preserve the name, default branch and other metadata you want to keep in the `PUT`. Omitting `protectedBranches` keeps the stored list and adds the default branch. Pass `[]` to protect only the default branch. When changing defaults, send the desired list explicitly to remove the old branch.

## Did the scan update the baseline?

Check `defaultBranchUpdated` in the [upload response](scan-upload.md). Despite the field name, `true` means the scan qualified to update the baseline. The project configuration stays under Admin control.

| Upload | Outcome |
| --- | --- |
| First protected scan or one at least as recent as the latest scan on any currently protected branch (Active Scans do not count) | `true`. The portal processes the new baseline. |
| Older protected scan | `false`. The scan is recorded in history. |
| Unprotected scan | `false`. History and last scan time can advance. Its local suppressions still become pending requests. If no protected scan exists, the response warns that the project has no baseline. |

The portal uses `scannedAt`, capped at the server's current time, or the current time if omitted. If `release/1.x` ran at 10:00 UTC and a delayed `main` upload reports 09:55 UTC, the release inventory remains current.

A client-supplied `defaultBranch` only seeds a newly created project (otherwise it defaults to `main`). A different value on an existing project produces a warning. Fix the CI setting or edit the project.

## Interpret warnings

For otherwise valid uploads the portal reports unfamiliar enum values in `warnings[]`. Check for skipped records even after a `201`.

| Unknown value in | What the portal does |
| --- | --- |
| `source` | Uses `CI` |
| `findings[].severity` | Uses `Unknown` |
| `findings[].type` | Skips that finding and holds unlisted unresolved findings open as unconfirmed on a baseline update |
| `localSuppressions[].targetType` | Skips that local rule |

Malformed JSON, missing required fields and invalid reachability data can still return `400`. Correct the input and rescan. [Partial, failed, filtered or split assessments](assessment-metadata.md) also hold unlisted findings open. A failed assessment preserves the previous inventory even when `defaultBranchUpdated` is true.
