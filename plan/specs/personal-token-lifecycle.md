# Personal token handling and revocation (`AUTH-05`)

Status: planned
Scope: `[backend]` `[frontend]` `[docs]`
Depends on: AUTH-04 ([AI-assisted fix](ai-assisted-fix.md))
Locks: `route:/account`, `route:/admin` if editing the Admin dialog
Contract impact: none

**Baseline (2026-12-31)** — `main` at `bf62efd`.

## Objective and scope

Keep the one-time token visible only while needed and make revocation audit records reliable. Limit changes to `backend/src/TrombaPortal.Api/Auth/`, the frontend account token page and Admin token dialog, affected tests and [local auth docs](../../docs/local-auth.md). Preserve existing permissions, expiry, API responses and storage schema.

## Rules and acceptance tests

1. **One-time value (AUTH-R01).** Pass the created token directly to dialog state. Return no secret from the creation mutation and clear the value on dismissal. With a dummy token, assert that the mutation result contains no raw token and reopening the dialog never restores it.
2. **Automatic revocation (AUTH-R02).** During account disablement, Admin reset or password-link reset, write one `UserPat.Revoked` event per active token in the same transaction. Keep `tokenId`, `targetUserId` and `revokedByAdmin`, and record the reason. In `UserPatAuthTests`, check affected IDs, attribution and absence of raw tokens. Skip expired and previously revoked tokens.
3. **Clipboard (AUTH-R03).** Show success only after the clipboard write resolves. If unavailable or rejected, keep the token visible and offer manual copying.
4. **Concurrent revocation (AUTH-R04).** Only the first transition to revoked may set attribution and write the audit event. Preserve idempotent 204 responses and existing ownership checks. Race owner and Admin revocation in `UserPatAuthTests` and assert one event matching the saved actor.
5. **UI coverage (AUTH-R05).** Exercise the actual create, copy, dismiss and revoke interactions. Cover clipboard success, rejection and absence, dismissal by Done or Escape, updated token status and Admin active count. Use dummy values only. Keep the existing validation tests.

## As Built

Pending implementation.
