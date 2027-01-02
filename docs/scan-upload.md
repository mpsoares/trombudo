# Connect CI to the portal

Use a project-scoped API key to fetch the effective policy before a scan and upload the result afterwards. The CLI evaluates the gate on the runner. The portal keeps the scan history and uses the [protected branch baseline](protected-branches.md) for ongoing analysis. If your repository already generates CycloneDX or SPDX JSON SBOMs instead of running the CLI, see [Import an SBOM](sbom-import.md).

## Create and rotate a key

1. [Create the project](projects.md) and copy its slug. As an Admin, open **Admin Console → Access & Identity** (`/admin/access`), create a pipeline key for that project and choose its lifetime. The form proposes 90 days, so plan to rotate the key before then: an expired key gets `401`. The list flags active keys that never expire or have 14 days or less left. The API still accepts keys without `expiresAt`.
2. Copy the secret when it appears and store it as a masked CI secret named `TROMBA_API_KEY`. The portal retains a hash. The list shows the prefix, scope, expiry and last use. A lost secret requires a replacement.
3. Set `TROMBA_PORTAL_URL` to the portal base URL reachable from the runner. Set `TROMBA_PORTAL_PROJECT` to the exact slug. Run from the repository root with the actual branch and revision available to the CLI. A proxy in front of the portal must accept bodies up to 32 MB, as the bundled nginx does; many refuse more than 1 MB with a `413`.

```sh
tromba scan . --portal-strict
```

Use `--portal-branch` only when the detected branch needs correcting. With strict mode, a policy sync or upload failure exits with code `2`. Without strict mode the CLI can continue with a warning and cached or local policy. Verify that the expected commit appears in **Scan History & Diffs**.

To rotate a key in place, select **Rotate** on any active or expired key in **Admin Console → Access & Identity** or **Project → Settings & Onboarding**, choose the new lifetime, and immediately update CI with the new secret (the previous secret stops working immediately; revoked keys cannot be rotated). If you need zero-downtime overlap while updating CI, create a separate replacement key first, verify an upload, and revoke the old key afterwards. Admins can also manage keys via `GET` or `POST /api/v1/api-keys`, `POST /api/v1/api-keys/{id}/rotate`, and `POST /api/v1/api-keys/{id}/revoke`.

### Keys for a vendor

A key has a scope. `Full` is the default and is for your own pipelines. `VendorIngest` is for a vendor: it can only [send SBOMs](sbom-import.md#sboms-from-a-vendor) for one third-party project, and every other request gets `403`. Create one with **Mint Vendor Push Key** in the project's **Settings & Onboarding**, or with `"scope": "VendorIngest"` and a `projectId` in `POST /api/v1/api-keys`. Never give a vendor a `Full` key: it can read your license rules and suppressions.

## Policy sync

Pipeline calls use `X-Api-Key`. Every signed-in user can also read policy. `GET /api/v1/policy?project=shop-api` returns `200` with `licenseRules` and `suppressions`. A project rule overrides the global rule for the same SPDX ID. Both scopes contribute approved, unexpired [suppressions](suppression-review.md).

Cache the response and its `ETag` together for that scope. Send the tag in `If-None-Match` on the next request. On `304` reuse the cached body. A global key can omit `project` for the global policy. A project key must specify its own slug.

**Check the slug before uploading.** For an unknown project, policy lookup with a global key returns `404`. Even if the CLI falls back to global policy, the upload requires [explicit project creation](project-creation.md) by default. A project key cannot create a project or access another slug.

## Upload and verify

`POST /api/v1/scans` requires a pipeline API key and `Content-Type: application/json`. Supply `projectSlug`, `branch` and `commitSha`. Send the complete package inventory and findings for that revision. A client that sends no `components` cannot clear a whole ecosystem: if it reports no packages for one the baseline has, those packages stay and their findings are held open as unconfirmed, with a warning. See [partial scans](monorepo-components.md#partial-scans--legacy-refusal). Use the [assessment fields](assessment-metadata.md) to describe incomplete results.

A scan can add a KEV flag or refresh an EPSS score, but not clear them. The CLI sends neither unless you run it with `--enrich kev,epss`, so an upload without them leaves the values the portal already has.

This example illustrates the request shape on an unprotected feature branch.

```json
{
  "projectSlug": "shop-api",
  "branch": "feature/cart",
  "commitSha": "1a2b3c4",
  "source": "CI",
  "packages": [
    { "ecosystem": "npm", "name": "lodash", "version": "4.17.21", "isTransitive": false }
  ],
  "findings": []
}
```

On `201 Created`, record `scanId` and `projectId`, check `projectCreated` and `defaultBranchUpdated` and inspect `warnings` and `summary`. See [upload warnings](protected-branches.md) and the [contract sources](../contracts/README.md).

| Response | Check |
| --- | --- |
| `400` | Read the problem details and validation errors. Check JSON, required fields and package coordinates. |
| `401` | Check that the runner sent the correct, active key and that it has not expired or been revoked. |
| `403` | Check the key's project scope and the slug sent in the policy query or upload. |
| `404` | Check `projectSlug` in the `project_not_found` response and [create the project](project-creation.md) if needed. |
| `409` | A duplicate slug conflict persisted after one retry. Check the project before resubmitting. |
| `415` | Send the scan as JSON with the correct content type. |
