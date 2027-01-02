# Create a project before the first scan

For normal CI onboarding, have an Admin create the project, then give the pipeline a **project-scoped key**. By default, the bundled CLI skips upload when the portal reports an unknown slug. Check the slug before trying to create anything.

## Create in the portal

1. Open **Admin Console → Repositories & Projects** (`/admin/projects`) and choose **New Project**. Set the repository's slug, name and default branch. See [projects and product groups](projects.md).
2. Alternatively, as an Admin, send `POST /api/v1/projects` with a JSON body like `{"slug":"shop-api","name":"Shop API","defaultBranch":"main"}`. A duplicate slug returns `409`.
3. Create a [pipeline key](scan-upload.md) scoped to the project. Set `TROMBA_PORTAL_PROJECT=shop-api` or pass `--portal-project shop-api`. Upload a scan of a [protected branch](protected-branches.md) and check the commit and inventory.

In a monorepo, pass `--portal-project` explicitly for each sub-project scan. A local directory name or CI repository variable can select a different slug than intended. A protected branch upload to an existing project can replace its entire inventory. If the project represents the whole repository, scan the whole repository for that baseline.

## Create during an upload

Use a **global API key** only when the pipeline is meant to provision a project. Send `createProject: true` in the [scan request](scan-upload.md). For example, this first upload creates a project and records a scan of its default branch.

```json
{
  "projectSlug": "shop-api",
  "projectName": "Shop API",
  "defaultBranch": "main",
  "branch": "main",
  "commitSha": "1a2b3c4",
  "createProject": true,
  "packages": [{ "ecosystem": "npm", "name": "lodash", "version": "4.17.21" }],
  "findings": []
}
```

With the bundled CLI, run `tromba scan . --portal-project shop-api --portal-create-project` for the first upload. Alternatively, set `TROMBA_PORTAL_CREATE_PROJECT=true` for that run only. The CLI prints a link to the new project on stderr when the portal confirms creation. With older clients that lack this flag, create the project in the portal first.

A `201` response includes `projectCreated`. When true, the portal used the normalized slug as the name if none was supplied, defaulted the branch to `main` if omitted, and protected the default branch. The [audit log](suppression-review.md) records `Project.Created` with the API key principal, key ID and `Source` of `scan-ingest`. Switch to a project-scoped key for routine uploads.

When the project already exists, an authorized upload returns `projectCreated: false` regardless of the flag. Inspect `defaultBranchUpdated` separately to see whether the scan advanced the baseline.

## From an SBOM

Teams that produce CycloneDX (1.4–1.6) or SPDX (2.2, 2.3 or 3.0) JSON SBOMs can either create the project in the portal first and upload to `POST /api/v1/projects/{id}/sbom-imports` (Admin), or provision a project on first import via `POST /api/v1/sbom-imports` with a global API key and `createProject=true`. `Ingestion:ImplicitProjectCreation` never applies to SBOM imports; an unknown slug without `createProject=true` always returns `404` (`code: "project_not_found"`). Projects created via SBOM import write a `Project.Created` audit row with `Source: "sbom-import"`. See [Import an SBOM](sbom-import.md).

## Diagnose an upload failure

| Response | Meaning and action |
| --- | --- |
| `404` with `code: "project_not_found"` | Check `projectSlug` in the problem details. The portal trims and lowercases it. Correct the slug or create the project. No project, scan, package or audit record was written. |
| `403` | A scoped key can upload only to its own existing project. Asking to create a project cannot expand that scope. |
| `409 Duplicate project` | Another upload raced to create the same slug and the retry also conflicted. Verify the project and retry the upload against the existing slug. |

Run `tromba doctor . --portal-project shop-api` to check the slug without uploading. If policy lookup reports a missing project, the bundled CLI identifies the slug source, skips upload and uses global policy for the local scan. With `--portal-strict` it stops before scanning with exit code `2` and `PORTAL_PROJECT_NOT_FOUND`. The same error applies if the project disappears before upload. See [CLI portal options](../cli/docs/configuration.md#tromba-portal).

An older CLI can still fetch global policy after a project policy lookup returns `404`. That fallback does not authorize creation. With the default settings, the upload then produces an HTTP 404 warning, or exit code `2` (`PORTAL_UPLOAD_ERROR`) in strict mode.

## Temporary compatibility for older clients

`Ingestion:ImplicitProjectCreation` defaults to `false`. If older pipelines cannot be migrated immediately, set `Ingestion__ImplicitProjectCreation=true` on the API host and restart it. This temporarily allows **any global key** to create a missing project when `createProject` is absent or null. Each implicit creation adds a deprecation warning to `warnings[]` and the API log. Explicit `false` still blocks creation, and scoped keys still cannot create.

Review the audit log for unexpected slugs, provision the intended projects or upgrade the clients, then remove the override and restart the API. The compatibility setting is deprecated.
