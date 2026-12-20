# Explicit project creation on scan upload (CLI-03)

The CLI now sends a boolean `createProject` on every `POST /api/v1/scans`. It defaults to `false`. Only `--portal-create-project` or a truthy `TROMBA_PORTAL_CREATE_PROJECT` enables it. A `201` with `projectCreated: true` prints a confirmation and project link. An absent field means `false`.

A project policy `404` prevents upload unless creation was requested. Global policy still applies to local scans. An upload `404` with ProblemDetails `code: "project_not_found"` produces the same warning and includes sanitized detail, without retry. Strict mode exits `2` with `PORTAL_PROJECT_NOT_FOUND`. Other upload `404` responses retain generic error handling. Policy and reachability endpoints and report/config schemas are unchanged.

## Compatibility

For an unknown slug with a global key, assuming policy lookup can reach the portal, the combinations behave as follows.

| CLI | Portal | Without opt-in | With opt-in |
| --- | --- | --- | --- |
| Older | Older | Creates implicitly | Flag unavailable |
| Older | ING-02, default | Upload warns on HTTP 404. Strict mode exits 2 with `PORTAL_UPLOAD_ERROR` | Flag unavailable. Create in the portal first |
| Older | ING-02, `Ingestion:ImplicitProjectCreation=true` | Creates implicitly with a deprecation warning | Flag unavailable |
| CLI-03 | Older | A policy 404 blocks the upload. The old server ignores `createProject` | Creates implicitly. The response lacks `projectCreated` |
| CLI-03 | ING-02 | Skips upload on a policy 404. Strict mode exits 2 with `PORTAL_PROJECT_NOT_FOUND` | Creates and audits the project, returning `projectCreated: true` |

Existing projects still accept authorized scans. Scoped keys cannot create projects. If lookup is unavailable, an older portal can still create implicitly on a successful fallback upload. Upgrade the [portal](2026-12-20-explicit-project-creation-portal.md) to enforce explicit creation on the server.
