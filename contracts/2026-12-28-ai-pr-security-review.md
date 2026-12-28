# Opt-in PR review pipeline contract

AI-01 adds two portal endpoints. Both require a global or matching project `X-Api-Key`. A key scoped elsewhere receives 403. A global key asking for an unknown project receives 404. Neither endpoint creates projects.

## Preflight

`GET /api/v1/projects/{slug}/pr-reviews/config` returns `enabled`, `scopeMode`, `maxDiffBytes`, `maxFilesPerReview`, `componentOverrides` (path and classification), and `vulnerablePackages` (ecosystem and name). Send no code if disabled or unavailable. The two scopes are `AllProdChanges` and `HotspotsAndDepsOnly`.

## Upload

`POST /api/v1/projects/{slug}/pr-reviews` accepts JSON. This example uses synthetic input.

```json
{
  "provider": "AzureDevOps",
  "pullRequestId": "123",
  "repositoryId": "repository-id",
  "repositoryName": "example",
  "sourceBranch": "topic",
  "targetBranch": "main",
  "commitSha": "0123456789abcdef0123456789abcdef01234567",
  "filesSkippedByBudget": 0,
  "addedPackages": [{"ecosystem":"nuget","name":"Example","version":"1.0.0"}],
  "files": [{"path":"A.cs","componentKind":"DotnetProject","priorityBucket":"ScaLinked","diffHunks":"@@ -1 +1 @@\n+using Example;"}]
}
```

Provider values are `AzureDevOps`, `GitHub` and `Unknown`. PR ID and repository fields are optional, as are added packages and component kind. Buckets are `ScaLinked`, `SecurityHotspot` and `General`. Submit each path once, with its scrubbed unified diff as a string. The portal computes the hash. An empty file list is allowed in restricted scope.

* 202 returns `reviewId`, `status: Queued`, `reviewUrl` and `warnings`.
* 200 returns the same fields with `CachedHit` or `Skipped` and `findingsCount`.
* 400 signals a validation failure. 403 includes `ai_review_disabled` when either opt-in is missing. 429 includes `ai_review_queue_full` or `ai_review_quota_exceeded` in the ProblemDetails `code`.

## Compatibility

AI-02 implements the CLI consumer in `cli/src/Tromba.Core/Portal/PortalReview.cs`. Only the explicit `ai-review` command calls these routes. It ignores extra response fields, requires a valid enabled configuration before collecting code, and reports failed requests and network failures as warnings with exit 0. An older portal's 404 stops preflight without an upload. Existing CLI versions never call these routes. Scans, policy sync, offline behavior and CI gates are unchanged.
