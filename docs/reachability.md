# Reachability

The Tromba CLI can run static reachability analysis (`--reachability`). For each vulnerability it decides whether first-party code actually reaches the vulnerable code. The portal stores that verdict next to the finding and lets you filter by it, so a team can start with what is most likely to matter.

**A verdict is information only.** It never changes severity, SLA dates, overdue status, the health score, alerts, ticket rules or policy. In particular, an `unreachable` KEV finding is still a KEV finding: it stays in SLA tracking and alerts exactly as before. Static analysis can be wrong, and a known exploited vulnerability is never treated as lower risk because of it.

## What you see

| Verdict | Meaning |
| --- | --- |
| Reachable | A path from first-party code to the vulnerable code was found. |
| Package reachable | First-party code uses the package, but the vulnerable symbol could not be ruled in or out. |
| Reachability unknown | The analysis could not decide. |
| Unreachable | No path was found. Shown in neutral grey on purpose, never green. |
| *(no badge)* | **Not analysed.** There is no stored verdict for this finding. This is different from unknown. |

- **Project Findings** and the **Findings Triage Inbox** show the verdict as a badge and have a **reachability filter**: each verdict, **Not analysed**, and **Hide unreachable** (everything except unreachable, including findings that were never analysed).
- The **finding details drawer** shows the verdict, how precisely it was reached (down to the vulnerable symbol, or only that the package is used), the vulnerable symbols considered, and the **call chain and evidence** the CLI recorded.
- The triage presets (**KEV & Unpatched**, **Overdue SLA** and the rest) clear the reachability filter, so a preset never hides a finding that a leftover filter would. Choose a reachability filter after the preset if you want both.
- The triage CSV export has a `Reachability` column. Findings with no verdict export as `NotAnalysed`.

## How verdicts are stored

- One verdict per finding. The CLI also records a verdict per location (for example per project in a monorepo). The portal keeps the rollup the CLI computes per finding, where **reachable beats package-reachable, which beats unknown, which beats unreachable**. Per-location verdicts are not stored.
- A [baseline update](protected-branches.md) stores the verdict for each reported finding that carries one. Unprotected scans leave stored verdicts alone.
- When a reported finding has no new verdict, the portal keeps the previous verdict for the same commit and clears it for a different revision. A separate `POST /api/v1/projects/{slug}/reachability` can supply verdicts for the current revision without replacing inventory.
- If one upload lists the same finding twice, the verdicts are combined with the same ranking. A copy with no verdict counts as unknown, so combining can never make a finding look safer.
- `evidence` and `symbols` are free text from the CLI. They are bounded rather than rejected, so a verbose analysis can never fail a scan upload: at most 10 evidence lines of 500 characters, 25 symbols of 200 characters, and a reason of 500 characters. Longer text is cut with an ellipsis, and duplicates are dropped.

## API

Scan upload, `POST /api/v1/scans`. Each finding takes an optional `reachability` object that matches the CLI report schema 1.4.0, so the CLI maps its `reachability` field across unchanged:

```json
{
  "ecosystem": "npm",
  "packageName": "lodash",
  "packageVersion": "4.17.20",
  "type": "Vulnerability",
  "externalId": "CVE-2021-23337",
  "severity": "High",
  "reachability": {
    "status": "reachable",
    "level": "symbol",
    "symbols": ["template"],
    "evidence": ["src/render.ts:18 render() -> lodash template()"],
    "reason": null
  }
}
```

- `status` is required when `reachability` is present: `reachable`, `package-reachable`, `unreachable` or `unknown`. `PackageReachable` style names are accepted too. Anything else is a 400 naming `Findings[n].Reachability.Status`.
- `level` is optional: `symbol` or `package`. Anything else is a 400.
- `evidence` is the human-readable call chain the CLI reports. It is what the TODO calls `CallChain`.
- Leaving the object out supplies no new verdict.

Reading:

| Request | Result |
| --- | --- |
| `GET /api/v1/projects/{id}/findings?reachability=` | Filters one project's findings |
| `GET /api/v1/findings?reachability=` | Filters the triage inbox |
| `GET /api/v1/projects/{id}/scans/{scanId}/diff` | New and resolved findings carry the verdict their scan uploaded; verdicts uploaded later are not added |

`reachability` is a comma-separated list of `reachable`, `package-reachable`, `unknown`, `unreachable` and `not-analysed`. Any other value is a 400, never a silent "show everything". Both endpoints return a `reachability` object on each finding (`status`, `level`, `symbols`, `evidence`, `reason`), or `null` when not analysed. Everyone who can read findings can read verdicts, and nothing about permissions changed.

## Sending verdicts from the CLI

`tromba scan --reachability --portal-url ...` uploads each finding's rollup in the shape above (CLI-02a, in the CLI release after 0.31.0). Details for CLI users are in the CLI's `docs/reachability.md`.

- A scan **without** `--reachability` sends no verdict. Run analysis for each new revision to keep the verdict current.
- `--hide-unreachable` and `--ignore-unreachable-in-policy` are local only. The portal still receives unreachable findings and filters on its side.
- Findings suppressed in the repository are analysed too, because they stay open in the portal until someone [approves the request](suppression-review.md).

## Operations

Migration `AddFindingReachability` adds five nullable columns to `findings`. It changes no existing row, so every existing finding is "not analysed". There is no new setting.
