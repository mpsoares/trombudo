# Locale and residency (`OP-07`)

Status: partial
Scope: `[operator]` `[backend]` `[frontend]` `[infra]` `[docs]`
Depends on: OP-CLOUD, OP-02
Locks: openapi-client, route:/admin
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Apply regional defaults and show actual hosting locations.

## 2. Scope

Limit changes to locale and residency within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Support English and pt-PT, IANA time zones, regional formats and display currency. User preference overrides tenant default for personal output. Use tenant defaults for shared reports and email. Store UTC and keep quota periods unchanged. Track hosting, backup and AI processing regions separately. Never infer them from language.

## 4. Data, endpoints and jobs

Extend the existing versioned policy with optional locale defaults and three independent owner-verified region labels. Missing labels mean unknown. GET /api/v1/auth/config exposes only formatting defaults. Personal overrides are scoped to the signed-in user in this browser. No new endpoint, table, job or portal callback. Use the existing policy revision checks and preserve every non-locale field.

## 7. UI, access and audit

Owner configures defaults. Display verified and unknown regions separately. A locale edit cannot move data or change billing currency.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Test Portuguese and English reports, emails, DST and fallback.
2. Changing language leaves storage, provider region and budget unchanged.

## As built

Schema 1 accepts optional regional defaults (en-GB or pt-PT, IANA zone,
EUR/GBP/USD) and owner-verified region labels. Missing labels are unknown.
Personal overrides live in the current browser and apply to common date
formatters. Shared HTML, interactive HTML and PDF reports localize generation
metadata. Notification templates use tenant preferences. Machine exports,
resource placement, prices and UTC quota periods are unchanged.

Full translation of technical tables, interactive controls and the portal
interface remains outside this increment. Display currency is demonstrated
in the preference preview. There is no FX conversion of denominated amounts,
automatic provider discovery or cross-device preference synchronization.
