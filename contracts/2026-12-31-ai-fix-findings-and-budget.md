# AI Fix branch matching and budget preflight (AI-17)

This updates the semantics of two [AI Fix endpoints](2026-12-31-ai-assisted-fix.md). Authentication, JSON shapes and HTTP status codes stay unchanged.

- `GET /api/v1/projects/{slug}/ai-fix/findings` matches a branch with or without the leading `refs/heads/`. The rest of the name must match exactly, including case and slashes. Existing reviews need no migration. An older Portal still requires the exact stored name. Explicit finding IDs remain available.
- `GET /api/v1/ai-fix/budget` counts pending and committed usage once per request. In addition to existing provider and quota checks, `hasBudget` is false when either remaining monthly balance is at or below `maxOutputTokens`. Older clients can honor this flag. The updated CLI also checks the balances when connected to an older Portal. Only proposal admission checks the complete prompt cost.

Local diff proposals can include multiple excerpts for the same path. Each consumes one existing `files` slot. The CLI reports omitted hunks locally.
