# Package health signals

Supply-chain risks that vulnerability advisories miss. Off by default.

```
tromba scan . --health all --fail-on-health malicious,deprecated
```

| Flag | Config (`health:`) | Effect |
| --- | --- | --- |
| `--health all\|none\|<checks>` | `checks: [...]` | run checks (comma-separated) |
| `--fail-on-health <checks>` | `fail_on: [...]` | signal kinds that fail the policy; enables those checks |
| `--abandoned-after <days>` | `abandoned_after_days: 730` | abandonment threshold (default 730) |

`--ignore-dev-in-policy` also exempts dev-only packages from health gates.

## Checks

| Check | Source | Signal |
| --- | --- | --- |
| `malicious` | OSV `MAL-` advisories (OpenSSF malicious packages) | package published as malware. These findings are always **critical**, with or without `--health`; the signal adds remediation guidance (remove, rotate credentials). |
| `deprecated` | nuget.org registration / npm registry | deprecated version, with reason, message and alternative package when published. Critical-bug deprecations are high, others medium. |
| `unlisted` | nuget.org registration / npm registry | NuGet unlisted version, npm unpublished version |
| `abandoned` | nuget.org registration / npm registry | no release for `--abandoned-after` days; **direct dependencies only** |
| `typosquat` | offline | name equal to a well-known popular package after folding case and `-_.`, or one edit away (names ≥ 5 chars) |

- `deprecated`, `unlisted` and `abandoned` query nuget.org and registry.npmjs.org per package name (kept in the per-user disk cache). Packages unknown to the public registry (private feeds) are skipped silently; other registry failures make the assessment partial (`REGISTRY_METADATA_ERROR`, exit 2).
- Signals appear once per package version with the projects using it, in `table`, `markdown`, `action-md`, `pr-comment`, `html`, as SARIF rules `tromba/health/<kind>` and as the CycloneDX property `tromba:health`.
- Not covered: archived source repositories, maintainer changes, install scripts.
