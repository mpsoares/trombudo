# Scanning many repositories: `tromba org`

```
tromba org <repos-dir | repos-file> --output-dir <dir> [scan options] [--parallel <n>] [--keep-runs <n>] [--no-diff] [--json]
```

The repositories argument comes first.

## Input

| Input | Meaning |
| --- | --- |
| `repos-dir` | every immediate, non-hidden subfolder is a repository (e.g. a folder of git clones); `node_modules`, `bin`, `obj`, `packages` and the output folder are skipped |
| `repos-file` | one repository per line: `<path>` or `<name>=<path>`, relative to the file; `#` comments |

Tromba does not clone: check repositories out first (CI checkout steps, a `git clone` loop). No credentials pass through Tromba.

```
tromba org C:\src\repos --output-dir org-report --enrich all --parallel 4
```

## Output (`--output-dir`)

| File | Content |
| --- | --- |
| `index.html` | self-contained dashboard: org totals with deltas vs the previous run, trend chart (findings, critical+high, KEV), repositories ordered by risk with sparklines, vulnerable package versions shared by 2+ repositories |
| `org-summary.json` | the same data, machine-readable (`--json` prints it to stdout) |
| `history.json` | one entry per run, last `--keep-runs` (default 52) |
| `repos/<name>/report.json` | latest scan with its display filters |
| `repos/<name>/last-complete-report.json` | all active findings from the last complete assessment, used for comparisons |
| `repos/<name>/report.html` | remediation plan per repository |

- Each repository is scanned with the shared scan options plus its own `.tromba/config.yaml`.
- Each repository uses its last complete, full report as the baseline. A failed or partial assessment leaves that file intact. `--no-diff` disables comparison for the current run. The org command manages baselines automatically and rejects `--baseline`.
- `--parallel` (1–16, default 2) bounds concurrent scans. A failing repository is reported and never stops the others. Repositories with no NuGet/npm inputs (and no applicable managed findings/errors) are listed as empty and do not fail the run.
- Managed Trivy filesystem checks (`--trivy secrets,iac`) are supported per repository under the same concurrency budget. Infrastructure-only repositories with blocking IaC or secret findings fail org policy (`exit 1`); a failed or incomplete managed check in any repository yields `exit 2` and preserves that repository's previous `last-complete-report.json`. Container image flags (`--trivy containers`, `--image`, `--image-tar`) are rejected explicitly in `org`. Historical trend lines in `history.json` track native dependency findings only; per-repository managed status appears in the `Managed` column and `org-summary.json`.
- Repositories share the per-user disk cache, so a package version is looked up once across all of them.

**Trends in CI** depend on persisting the output folder between scheduled runs. Retain `history.json` and `repos/*/last-complete-report.json`. An unreadable `history.json` aborts the run.

## Exit codes

| Exit | Meaning |
| --- | --- |
| `0` | every repository passed |
| `1` | at least one repository failed its policy |
| `2` | usage error, or at least one repository could not be scanned completely |
