# Suppression taxonomy and rule status

A suppression is a time-bound exception for a CVE, a package or a license. The portal and the Tromba CLI describe the *reason* for one in different words. This page is the one table that maps them, and explains the extra status the Suppression Register shows for each rule.

## One taxonomy, two spellings

| Portal `ReasonType` | CLI VEX `kind` | What it asserts |
| --- | --- | --- |
| `FalsePositive` | `false-positive` | The advisory does not apply to this package. |
| `NotExploitable` | `not-affected` | The package is affected on paper, but the vulnerable code cannot be exploited here. |
| `Mitigated` | `mitigated` | A compensating control protects against exploitation. |
| `Temporary` | `risk-accepted` | The risk is knowingly accepted for a limited time. |

The table lives in one place on the server (`SuppressionTaxonomy`) and is served at `GET /api/v1/suppressions/taxonomy`. The reason selects in the UI read it from there, so the labels cannot drift from the API.

Where the kind shows up:

- **Policy sync** (`GET /api/v1/policy`): every rule carries `reasonType` and `vexKind`.
- **Repository sync** (`POST /api/v1/policy/sync`): each rule accepts `kind`, `reasonType`, or both when they agree. A bad value rejects the whole request and identifies the field, for example `rules[1].kind`.
- **Suppression API**: every `SuppressionResponse` has `vexKind` next to `reasonType`.
- **CLI upload** (`POST /api/v1/scans`, `localSuppressions[]`): a rule may state its reason as `reasonType` (`FalsePositive`, `NotExploitable`, `Mitigated`, `Temporary`) or as `kind` (`false-positive`, `not-affected`, `mitigated`, `risk-accepted`). If both are sent they must agree.
- **Register export** (`GET /api/v1/reports/suppressions/register`): CSV and HTML include the kind.

### Strict by design

The taxonomy is closed. On upload, an unknown `kind`, an unknown `reasonType` (including a number or a list), or a `kind` that contradicts the `reasonType` is rejected with a **400** that names the field (for example `LocalSuppressions[1].Kind`). Nothing from that upload is imported. The portal never guesses, because a wrong guess would turn "we accept this risk for now" into "this is not a problem".

If a rule arrives with **neither** a reason nor a kind, it is imported as `Temporary` (`risk-accepted`), the weakest claim. Before this change a missing reason silently became `FalsePositive`, the strongest. A reason value the portal does not know maps to `risk-accepted` for the same reason.

Imported rules still arrive as **Pending** and need [somebody who can decide on them](suppression-review.md#who-decides) to approve them. Until then they [do not hide the finding](suppression-review.md#submit-a-request).

## Rule status in the Suppression Register

The portal works out three facts about every rule from the findings it already holds. This is read-only information. **It never changes a finding, a score, an SLA date, an alert, a ticket or a policy decision.**

| Status | Meaning |
| --- | --- |
| **Expired** | The rule's expiry date has passed (and it was not rejected). It no longer suppresses anything. The portal never sets the `Expired` status itself, so expiry is read from the date. |
| **Unmatched** | No current finding matches the rule. |
| **Overrides policy gate** | The rule currently covers at least one finding that a typical policy gate fails on: **Critical or High severity, or a CISA KEV finding**. A request still waiting for review shows **Would override policy gate**, so the reviewer sees it before approving. |

### An unmatched rule is not proof that it is safe to remove

The portal matches against its current findings. Check these possibilities before removing an unmatched rule.

- The finding appears only on another branch outside the [current baseline](protected-branches.md) or in a different scan source.
- The rule uses another ID for the same advisory, such as a GHSA alias, and the portal found the vulnerability itself. It learns the other IDs when a CLI scan lists the finding.
- The finding was fixed, but the rule is still needed for the next release or an older supported branch.

Treat *Unmatched* as "worth a look", not "delete me". The UI says so next to the filter and in the tooltip.

### How a rule is matched

- Only `Approved` and `Pending` rules are evaluated. A rejected rule gets no status.
- Findings that are `Resolved` are ignored. `Open` and `Suppressed` findings count.
- **Scope:** a project rule only sees findings of its own project. A global rule sees every project.
- **CVE** rules match a vulnerability finding's id or any other ID of the same advisory, **License** rules match a license finding's id (an SPDX id), both ignoring case.
- **Package** rules accept `name`, `name@version`, `ecosystem:name` and `ecosystem:name@version`. The version is split at the last `@`, so scoped npm names such as `@angular/core@17.0.0` work. A rule with a version only matches that version.
- **Expired** rules are still matched, so the register can say how many findings they *used to* cover. They never count as overriding the gate.

### What "overrides the gate" does and does not say

It is a flag for reviewers, not a copy of any one project's policy. Projects set their own gates, so "Critical, High or KEV" is the portal's common denominator. The CLI's own `belowSeverityFilter` (a finding hidden by a severity filter but kept because it fails the policy gate) is a CLI display flag. The CLI does not upload it, and the portal does not ingest it.

## Filters and API

`GET /api/v1/suppressions` takes three extra filters, which combine with the existing ones:

| Query | Returns |
| --- | --- |
| `expiredOnly=true` | Rules past their expiry date, not rejected. |
| `unmatchedOnly=true` | Rules with status *Unmatched*. |
| `gateOverridesOnly=true` | Rules that override, or would override, the policy gate. |

The last two need every candidate rule evaluated before paging. If more than 2,000 rules match the other filters the API answers **400** ("narrow them") rather than returning a truncated list. Each item and `GET /api/v1/suppressions/{id}` carries an `evaluation` object: `isExpired`, `match` (`Matched`, `Unmatched` or `NotEvaluated`), `matchedFindings`, `gateFindings`, `overridesPolicyGate`.

The register CSV keeps its first twelve columns and appends `VexKind,Expired,Match,MatchedFindings,OverridesPolicyGate`.

The old **Expired** option in the status filter matched nothing (the status is never written) and was replaced by **Rule state → Expired rules**.

## For the CLI

For an approved suppression the CLI reads `vexKind` directly. A missing or unrecognized kind in a fresh policy becomes `risk-accepted`. If a cached suppression lacks `vexKind`, the CLI discards the cached policy and fetches again without its ETag. Other cached policies remain available during an outage.

Both `tromba scan` and `tromba sync` send repository rules with `kind` alone. A rule without a kind defaults to `risk-accepted`. Approval requirements and build gates stay the same.
