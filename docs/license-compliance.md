# License compliance evidence

The portal shows more about a package's license than the license name: what you owe when you ship it (**obligations**), which curation rule decided its license (**curation**), and the upstream **LICENSE** and **NOTICE** text, in one cross-project view and in the Third-Party Notices report. The portal works out the obligations from the license itself. Curation and texts appear only when a scan uploads them, which the Tromba CLI does not do yet.

**This is evidence, not enforcement.** It never changes a finding, score, SLA, alert, ticket rule or license policy decision. Policies on the same page still decide Approved, Review required and Denied from the license name alone.

## Three separate questions

| Question | Answered by | Effect |
| --- | --- | --- |
| Which license does the package have? | The package itself, or an **identification rule** when it declares none | None on its own |
| May it be used? | A **package decision**, else the **license policy**. A new policy has no preselected decision. The API needs a `decision` of `Approved`, `ReviewRequired` or `Denied` and a `reason` of 3 to 1,000 characters (also when changing or deleting a policy); without them it is refused with a `400` | Only *Denied* stops a build |
| Has someone audited it? | A **package decision** only | None on the build |

A new package with an approved license, such as MIT, is therefore allowed and still waits under **Package approvals**. Vulnerabilities are a fourth question: approving a package never hides or accepts one.

**Pipelines need a CLI release that asks the portal** (`CLI-05`: Tromba 0.36.0 or later). With it, a denied package fails the build and every other package builds; `cli/docs/configuration.md` has the details. With an older CLI, package decisions and identified licenses are recorded and shown in the portal, but pipelines still gate only on denied licenses that packages declare. A denied package still builds, and approving a package does not unblock a build that fails on a denied license. To unblock it with an older CLI, approve a [suppression](suppression-review.md) with target type `License` for that project; it has an expiry date. For projects fed by SBOM imports the portal evaluates everything itself, so there both already create license findings.

**When the CLI cannot ask the portal**, its scan does not know about package decisions, or about licenses that come from an identification rule or the package registry. A finding for such a denial therefore stays open, or suppressed while an approved suppression covers it, as long as the denial is in force and the scan still contains the package. Revoking the denial, approving the package for the project or removing the package resolves it with the next scan. A dev-only package that a pipeline skips with `--ignore-dev-in-policy` keeps an existing finding too, because the portal still denies it. Use `--portal-strict` in pipelines so that a build stops instead of continuing without the check.

## Identify licenses by package name

Vendors such as DevExpress ship packages without a usable license, so they show as `UNKNOWN`. A License Auditor, Auditor or Admin adds one rule under **License Policies**, tab **Identification rules**:

1. Choose **Add rule** and enter the ecosystem and a pattern, for example `nuget` and `DevExpress.*`.
2. Enter the license ID, for example `LicenseRef-DevExpress`, a category and a reason. Use `LicenseRef-` and a name for a license that has no SPDX ID.
3. Choose **Preview** to see which packages would change, then **Save rule**.
4. Under **Policies**, approve or deny that license ID if no policy covers it yet.

- The rule covers packages already stored and every package a later scan brings.
- It only fills in a **missing** license (empty, `UNKNOWN`, `NOASSERTION` or `NONE`). A license that the project's own scan or the package registry reports always wins, and so do `UNLICENSED` and `SEE LICENSE IN ...`. A rule does beat a license that only another project reported.
- `*` and `?` work after the first part of the name. NuGet names ignore case, npm names do not. A version is optional: one exact version, or numbers ending in `.*`.
- When several rules match, the most specific one is used: exact name, then exact version, then the longer version, then the longer pattern.
- The category is information for reviewers. It decides nothing.
- Deleting a rule returns its packages to how they were. To change a rule, delete it and add it again.

Every license list, report and SBOM export uses the identified license. The project's **Dependencies** list gives its source as `portal-rule`.

## Approve or deny packages

**License Policies**, tab **Package approvals**, lists every package active projects use. All packages start as **Waiting**. Everyone can look, and a License Auditor, Auditor or Admin can decide. An [e-mail](email.md#tell-reviewers) tells them about new licenses that no rule approves or denies (permission **Undecided**), but not about every waiting package. They can decide:

- on selected packages, or on everything the filters show;
- for these versions only, or for all versions, future ones included. Another version with a different license than the ones you chose still waits;
- by pattern, with **Decide by pattern**, for example to approve `nuget:DevExpress.*`.

After editing a package or license search, press **Search** and wait for the results before selecting or deciding on packages. Check the project slug in the filter and confirmation dialog, especially when projects share a name.

If a review conflicts with a more recent change, close the dialog and check the refreshed list before deciding again. For a pattern, choose **Preview** again to check the new matches. After a policy change, reopening **Package approvals** refreshes the permission results. If a removal empties the final page, the list returns to the last available page.

Rules:

- A decision applies to all projects or to one. A project's decision comes before one for all projects. In the same scope a denial comes before an approval.
- A package decision comes before the license policy, so approving a package can allow a denied license. The portal says how many packages that concerns before you approve.
- An approval remembers the licenses it was given for. When a package turns up with another license, the approval does not apply and the package waits again. Adding or deleting an identification rule can cause this too, so add identification rules before approving. A scan that finds no license keeps the known one and changes nothing. A denial applies whatever the license is.
- A new decision for the same packages and scope replaces the old one. Replaced and revoked decisions stay visible with **Show replaced and revoked**, and every change is in the audit log.

**Who evaluates license policies:** For repositories scanned with the Tromba CLI (`Source == CI`), the CLI evaluates the synced license policy on the runner and uploads license findings with the scan. A CLI with the package check asks the portal per package instead and uploads its denials. For projects fed by [SBOM imports](sbom-import.md) (`Source == SbomImport`), the portal's `LicenseEvaluation` background job evaluates the effective global and project rules with CLI-equivalent SPDX expression semantics and reconciles `License` findings automatically after imports and policy or suppression changes.

## License policy reasons and Decision register

Every addition, change, and removal of a license policy requires a **reason** (3 to 1,000 characters after trimming). The policy stores the reason of its latest change and displays it in **License Policies** (`"Not recorded"` for policies created before reasons were required). Every action also records the reason in `AuditLogs` (`LicensePolicy.Created`, `LicensePolicy.Updated`, `LicensePolicy.Deleted`), and `DELETE /api/v1/license-policies/{id}` expects `{ "reason": "..." }` in the JSON request body (never in the URL). The reason is never included in `GET /api/v1/policy` synced to CI pipelines.

License Auditors, Auditors and Admins can export the complete **Decision register** (all package decisions, license policies, and license identification rules — both in force and ended, including decisions whose project was deleted) as printable HTML, CSV, or JSON from **Reports → License & Compliance** (`GET /api/v1/reports/decisions/register`). Suppressions stay in the separate Risk-Acceptance Register. Missing historical values read `"Not recorded"` and unreadable audit entries appear as `"Details could not be read"` rather than being skipped. See [Reporting Workspace](reporting.md) for filters and role rules.

## What you see

Open **License Policies** and switch to the **Inventory & curation** tab.

- **Summary cards:** packages in scope, curation conflicts, reviews overdue, rules expired, and how many packages have an uploaded LICENSE or NOTICE text. Counts are project-package pairs, so a package used by three projects counts three times. The conflict and overdue cards are shortcuts that set the matching filter.
- **Obligation chips** with the number of packages each applies to. Click one to filter. Hover for the meaning.
- **Filters:** project, package or project name, license, obligation, curation status and **Review overdue**.
- **Table:** license (with the detected license and where it came from when a rule changed it), obligation chips, curation status chips, and buttons that open the upstream LICENSE or NOTICE text. A row with a curation rule expands to show the rule, the catalog, the dates and the reviewer's reason, author and reference.
- An empty obligations cell means that the license asks for nothing, for example `0BSD`. An empty curation cell means that the scan reported no curation rule.

### Obligations

| Id | Meaning |
| --- | --- |
| `attribution` | Reproduce the copyright notice and license text in distributions and third-party notices. |
| `include-notice` | Preserve the upstream NOTICE file attributions, as Apache-2.0 requires. |
| `disclose-source` | Make the source code, and any modifications, available. Applies to copyleft licenses. |
| `dynamic-linking` | Allow the library to be relinked or replaced by the user (LGPL). |
| `network-copyleft` | Provide source to users who interact with the software over a network (AGPL, SSPL). |
| `commercial-review` | Source-available, non-OSI or vendor-specific terms. Legal review needed before use or redistribution. |
| `manual-review` | License metadata is missing or not recognised. Someone has to look at the package. |

The set is closed. The authoritative wording comes from `GET /api/v1/licenses/obligations`.

**Where they come from:** the portal derives them from the license it shows for the package, each time it is read. A new identification rule or a license found in the package registry therefore counts at once, for every project and for SBOM imports, without a rescan. Obligations that a scan uploads for a package are used instead of the derived ones.

- `A OR B` takes the choice with the lightest duties; `A AND B` adds the duties up. An exception (`WITH ...`) does not remove duties.
- A missing or unrecognised license gives `manual-review`. `UNLICENSED` and `SEE LICENSE IN ...` give `commercial-review` and `manual-review`.
- A `LicenseRef-` name, for example from an identification rule, gives `commercial-review` only: someone already named the license.

This is a guide based on the license name, not legal advice.

### Curation statuses

| Status | Meaning |
| --- | --- |
| Curated | A curation rule filled in a missing or unknown license. |
| Preserved | The package's own declaration already matched the rule, so it was kept. |
| Conflict | Two rules of equal priority disagreed, or the declared license differs from the rule. The detected license was kept and **needs a decision**. |
| Overdue | The rule's `review_by` date had passed when the CLI scanned, so the rule was not applied. |
| Expired | The rule's `expires` date had passed when the CLI scanned, so the rule was not applied. |

**Overdue and expired are also worked out live.** `review_by` and `expires` are stored as dates. A rule that was fine at scan time shows **Review overdue since ...** or **Rule expired ...** as soon as the date passes, without waiting for a rescan. Both are inclusive UTC calendar dates: a rule is overdue the day *after* its `review_by` date. The **Review overdue** filter and the summary card use today's date, not the scan date.

## Third-Party Notices report

The Markdown and HTML reports have these sections. A section without content is left out.

- **Compliance Obligations:** each obligation, how many packages it applies to and what it means.
- **Open License Reviews:** packages with a curation conflict, a review that is overdue today, or an expired rule, with the status and dates. **Reason, author and reference are never printed**, because the report is meant to be handed to customers or auditors.
- An **Obligations** column in the component tables.
- **Upstream NOTICE Text** and **License Text Appendix:** each distinct text appears once with every package it applies to. Uploaded text is escaped in HTML and fenced with a backtick run longer than any inside it in Markdown, so it can never become markup.

## Upload contract

`POST /api/v1/scans` packages take these optional fields. Everything is optional, so an older CLI keeps working.

| Field | Type | Notes |
| --- | --- | --- |
| `licenseSource` | string | Where the license came from (`lockfile`, `nuspec`, `node_modules`, `license-file`, `registry`, `config`, `yarn-cache`, ...). Free text, bounded. |
| `obligations` | string[] | From the closed set above. Case and `_` or `-` are normalised. At most 32 entries. Duplicates are dropped and the list is stored in canonical order. |
| `curation` | object | See below. |
| `licenseText` | string | The upstream LICENSE text. |
| `noticeText` | string | The upstream NOTICE text. |

`curation`: `status` (`curated`, `preserved`, `conflict`, `overdue`, `expired`, required when the object is present), `detectedLicense`, `detectedSource`, `package` (the matching rule), `version`, `catalog`, `replacement`, `when` (`unknown-only` or `always`), `reason`, `author`, `reference`, `reviewBy` and `expires` (`YYYY-MM-DD`).

The response gains `licenseTextsOmitted`: how many texts were left out (see limits).

### Strict where it protects data, bounded where it does not

- An unknown obligation, status or `when`, or a date that is not `YYYY-MM-DD`, is a **400** that names the field (for example `Packages[3].Obligations[1]`). Nothing from that upload is stored. A wrong value is a bug in the sender and silently dropping it would hide a compliance duty.
- Free-text fields (`reason`, `author`, `reference`, rule, catalog and so on) are **cut to a limit, never rejected**, so a verbose note can never fail a scan upload.
- If the CLI ever adds an obligation the portal does not know, the whole upload is rejected until the portal is updated. Mapping unknown values to `manual-review` would avoid that. This is left open for the owner.

### Texts

- The portal computes the **SHA-256** itself, over the text after normalisation (NUL characters removed, CRLF and CR turned into LF, BOM and trailing whitespace trimmed, invalid UTF-16 replaced). A client cannot send a hash that points at someone else's text, and the same licence with Windows or Unix line endings stores once.
- Each distinct text is stored **once** in `license_texts`, however many packages and projects use it. The link to a text is kept on **each project's own dependency row**, not on the shared package, so one project's upload can never change which text another project's report prints. `license_texts` itself is content-addressed: a row can only ever hold the text its hash was computed from.
- Limits: **256 KiB per text** and **8 MiB per upload**. A text over a limit is **left out, never truncated**, because a half licence text is worse than none. The scan still succeeds and `licenseTextsOmitted` says how many were skipped. When the upload budget is hit, texts are kept in a stable order (by ecosystem, name and version), so the same upload always keeps the same ones.
- Texts follow the same rule as the rest of the evidence: an inventory update **replaces** them, and an update that sends none clears the project's links. The stored text rows stay, so re-sending the same text is free.
- Texts are not garbage-collected.

### When evidence is replaced

Obligations, curation and text links belong to a project's dependencies. A [protected branch scan](protected-branches.md) that replaces the inventory also replaces this evidence. An inventory update without evidence clears it, and the obligations are derived from the license again. If one upload lists the same package twice, obligations are combined and the curation that needs the most attention wins (conflict, then expired, then overdue, then curated, then preserved), so combining never makes a package look better than either entry did.

## API

All endpoints need at least the **Dev** role; creating, deciding, previewing and deleting need **License Auditor**, **Auditor** or **Admin** (see [roles](local-auth.md#roles)). Evidence, including the curation reason, author and reference, is readable by every signed-in role, like suppression justifications. Only the notices report hides those fields.

| Endpoint | Purpose |
| --- | --- |
| `GET`, `POST /api/v1/license-identification-rules`, `DELETE .../{id}`, `POST .../preview` | Identification rules. |
| `GET /api/v1/package-approvals`, `POST .../review` | The approval list and bulk decisions. A review sends the `reviewToken` of the list, or of each chosen package, and gets a 409 when licenses or decisions changed since. |
| `GET`, `POST /api/v1/package-decisions`, `DELETE .../{id}`, `POST .../preview` | Decisions by pattern, history with `includeHistory=true`, revoke. Creating one sends the `reviewToken` of its preview. |
| `POST /api/v1/policy/packages?project=<slug>` | For the CLI, also with an API key: may these packages be used? See `contracts/`. |
| `GET /api/v1/licenses/inventory` | Paged cross-project list. Filters: `projectId`, `ecosystem`, `license`, `obligation`, `curation` (`none`, `curated`, `preserved`, `conflict`, `overdue`, `expired`), `reviewOverdue`, `search`, `page`, `pageSize` (max 200). An unknown `obligation` or `curation` is a 400, not an empty list. |
| `GET /api/v1/licenses/inventory/summary` | The summary cards. Optional `projectId`. |
| `GET /api/v1/licenses/obligations` | The closed obligation set with meanings. |
| `GET /api/v1/license-texts/{sha256}` | One stored text. 400 for a malformed hash, 404 when unknown. Clients must render it as plain text. |

## Not ingested

The CLI's curation diagnostics (unused rule patterns) and its `AdditionalEvidence` list are not stored. Only per-package evidence is.

## Until the CLI sends it

The CLI does not send these fields yet (decision `B2`). Until it does, obligations are derived in the portal and curation and texts stay empty.
