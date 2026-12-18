# Spec: Regenerate the Frontend API Client (`FE-01`)

> **Status:** `planned`

## 1. Objective

`frontend/src/api/schema.d.ts` is the TypeScript view of the backend's OpenAPI document. It is **generated, never hand-edited** (`AGENTS.md`: contract-first frontend). Two backend tasks changed the API after the file was last generated, so it is stale. Regenerate it from current `main` so the UI can use the new fields and endpoints.

This task changes **only the generated file**. It adds no UI.

## 2. Why now

The committed `schema.d.ts` predates `ING-01` and `BG-01`. A dry-run against `main` (`9d5de7a`, 2026-12-18) shows the regenerated file is **purely additive**: about 390 lines added, 0 removed. Existing frontend code should keep compiling.

| Source | New in the OpenAPI document |
| :--- | :--- |
| `ING-01` | `POST /api/v1/projects/{slug}/reachability` with `ReachabilityUploadItem` and `ReachabilityUploadResponse`. |
| `ING-01` | `warnings[]` on the scan response (`CreateScanResponse`) and on the reachability upload response. |
| `ING-01` | `protectedBranches` on create/update project requests and the project list and detail responses. |
| `ING-01` | `analyzedAt` and `sourceRevision` on a finding's reachability object. |
| `BG-01` | Admin job endpoints: `GET /api/v1/admin/jobs`, `GET /api/v1/admin/jobs/runs`, `POST /api/v1/admin/jobs/{jobName}/run` (`JobDashboard`, `JobRun`, `JobSummary`). |
| `BG-01` | Admin outbox endpoints: `GET /api/v1/admin/outbox/dead-letter`, `POST /api/v1/admin/outbox/{id}/retry` (`DeadLetter`, `DeadLetterPage`, `OutboxCounts`). |

If the diff you get is not additive, or includes things not listed here, another backend change landed in between. Check `git log` on `backend/` before you accept it.

## 3. Scope

* **Allowed:** `frontend/src/api/schema.d.ts` (regenerated), your row and the `openapi-client` lock in `plan/TODO.md`.
* **Forbidden:** hand-editing `schema.d.ts`; any UI, route or component change; `backend/**`; unrelated refactors.
* If `npm run typecheck` fails because of the regeneration (not expected, since the change is additive), fix only the call sites it names. If the fix is more than a type tweak, **stop and ask**.

## 4. Steps

1. **Sync and claim.**
   * `git fetch origin && git pull --ff-only origin main`.
   * Create branch `feat/fe-01-regenerate-api-client` in its own worktree (`plan/WORKFLOW.md`).
   * In `plan/TODO.md`: set your `FE-01` row (`Status: [~]`, `Branch`, `Owner`) and claim `openapi-client` under Active Locks. Commit that on the branch.
2. **Make sure a backend built from `main` serves OpenAPI.**
   * The generator reads `http://localhost:5080/openapi/v1.json`. That is the Docker UAT backend, which also runs `main` (see `plan/WORKFLOW.md`, section 4).
   * Check it is current. It must list the new path:
     ```powershell
     (Invoke-RestMethod http://localhost:5080/openapi/v1.json).paths.PSObject.Properties.Name | Select-String 'reachability|admin/jobs'
     ```
     You should see `/api/v1/projects/{slug}/reachability` and the `/api/v1/admin/jobs...` paths.
   * If it is missing or stale, redeploy from the **main checkout** (not from a second worktree, because the container names are fixed):
     ```powershell
     docker compose up -d --build --wait backend frontend
     ```
     Keep the data volumes. Never run `docker compose down -v`.
   * To read the document from elsewhere, set `OPENAPI_URL` (for example `$env:OPENAPI_URL = 'http://127.0.0.1:5080/openapi/v1.json'`). A 404 means the backend is not running in the Development environment, where OpenAPI is exposed.
3. **Regenerate.** From `frontend/` in your worktree (a new worktree has no `node_modules`):
   ```powershell
   npm ci
   npm run gen:api
   ```
   `scripts/gen-api.mjs` runs `openapi-typescript` and re-adds the `AUTO-GENERATED` banner on line 1.
4. **Review the diff.** `git diff --stat -- src/api/schema.d.ts` should show only additions, matching section 2. If it deletes or rewrites existing lines, find out why before going on.
5. **Verify.** From `frontend/`:
   ```powershell
   npm run typecheck
   npm run build
   ```
   Both must pass. CI runs the rest.
6. **Land it.**
   * Commit: `chore(frontend): regenerate API client for ING-01 and BG-01`.
   * Release the `openapi-client` lock and set `FE-01` to `[x]` in `plan/TODO.md`.
   * Open a PR (put the verification output in the PR description, not in `TODO.md`).
   * After merge, delete the branch and remove the worktree.

## 5. Acceptance Criteria

* `schema.d.ts` contains `/api/v1/projects/{slug}/reachability`, the admin jobs and outbox paths, `warnings`, `protectedBranches`, `analyzedAt` and `sourceRevision` as listed in section 2.
* The file was produced by `npm run gen:api`. It begins with the `AUTO-GENERATED` banner, has no manual edits, and the diff is additive.
* `npm run typecheck` and `npm run build` pass.
* No file other than `schema.d.ts` and `plan/TODO.md` changed. The `openapi-client` lock is released.

## 6. Out of scope (possible follow-ups, not created)

These need their own tasks and, for the UI ones, their own frontend route lock:

* Show and edit `protectedBranches` in project settings.
* Show reachability `analyzedAt` and `sourceRevision` on finding details.
* Admin pages for background jobs, job history and the outbox dead-letter queue.

`warnings[]` on the scan response goes back to the uploading client (the CLI), so there is no portal UI for it.
