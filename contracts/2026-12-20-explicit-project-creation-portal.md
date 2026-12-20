# Explicit project creation on scan upload (ING-02)

**Portal change to `POST /api/v1/scans`.** The optional nullable boolean `createProject` controls creation for a missing slug. Global keys can opt in with `true`. Explicit `false` always denies creation. Omitted or null follows `Ingestion:ImplicitProjectCreation` (default `false`). The temporary legacy path adds a deprecation warning. Scoped keys keep the existing `403` for missing or unauthorized projects.

- `201` includes `projectCreated`. Only the creating request returns `true` and records `Project.Created`. Existing projects accept authorized scans with any flag value.
- `404` returns ProblemDetails with `code: "project_not_found"` and the normalized `projectSlug`. No scan data is persisted.
- `409` returns ProblemDetails titled `Duplicate project` if the slug conflict repeats after one retry.

Policy lookup and reachability upload are unchanged. The CLI side is a separate task (CLI-03). The table describes unknown slugs with a global key and successful policy lookup fallback where applicable.

| CLI | Portal | Without opt-in | With opt-in |
| --- | --- | --- | --- |
| Older | Older | Creates implicitly | Flag unavailable |
| Older | ING-02, default | Upload warns on HTTP 404. Strict mode exits 2 with `PORTAL_UPLOAD_ERROR` | Flag unavailable. Pre-create the project |
| Older | ING-02, legacy setting enabled | Creates implicitly with a warning | Flag unavailable |
| CLI-03 (planned) | Older | Client skips upload when lookup reports a missing project. The old server ignores the new field | Creates implicitly. The client treats absent `projectCreated` as false |
| CLI-03 (planned) | ING-02 | Client skips upload for a known miss. Strict mode exits 2 with `PORTAL_PROJECT_NOT_FOUND` | Creates explicitly with audit and `projectCreated: true` |

See the [onboarding and migration guide](../docs/project-creation.md).
