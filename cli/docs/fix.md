# Applying fixes: `tromba fix`

```
tromba fix [target] [scan options] [--apply | --verify] [--max-upgrade patch|minor|major] [--no-transitive] [--json]
```

| Mode | Effect |
| --- | --- |
| *(default)* | Dry run: scans, plans, prints every edit as a unified diff plus the commands `--verify` would run. Nothing is written. |
| `--apply` | Writes the edits. Lockfiles are not regenerated: run restore / install afterwards. |
| `--verify` | Writes the edits, then `dotnet restore --force-evaluate` + `dotnet build --no-restore` per affected project and a lockfile-only update per npm/pnpm/yarn root, then re-scans. Verification requires a complete re-scan (`assessmentStatus == complete`), confirmed assessment of every targeted project, disappearance of every occurrence of each fixed package@version (except locations listed as manual), and zero advisories affecting the upgraded versions. Any failure, timeout, missing tool or cancellation restores every edited file, lockfile and restore output and exits 1. |

Scan options (`--source`, `--config`, `--prod-only`, `--exclude-test-projects`, `--min-severity`, `--kev-only`, ...) select the findings to fix exactly as for `tromba scan`. Report output options are rejected.

Examples:

```
tromba fix . --min-severity high
```

```
tromba fix . --verify --max-upgrade minor --verify-timeout 20m
```

## Scope

- Only findings with a published fixed version, and only up to `--max-upgrade` (default `minor`). Versions are only raised.
- `--no-transitive` limits edits to direct references.
- Anything that cannot be edited safely is listed as a manual item instead: version ranges / floating versions, conditionally defined MSBuild properties, non-registry specs, `packages.config`, UTF-16 files, inherited references with no declaration found.

## What gets edited

| Case | Edit |
| --- | --- |
| NuGet direct | `Version` / `VersionOverride` of the `PackageReference` in the `.csproj` or `Directory.Build.props/targets`; a `$(Property)` version edits that property's single definition; a version-less reference under CPM edits the `PackageVersion` in `Directory.Packages.props` |
| NuGet transitive, CPM | add / raise a `PackageVersion` and set `CentralPackageTransitivePinningEnabled=true` if unset; if it is explicitly `false`, add a version-less `PackageReference` instead |
| NuGet transitive, no CPM | add `<PackageReference Include="…" Version="…" />` to each project that resolves the vulnerable version, unless it reaches it only through a `ProjectReference` to a project this plan already fixes (the pin flows to it; it is still restored and verified) |
| npm / pnpm / yarn direct | the `package.json` spec, keeping its shape (`^`, `~`, exact, `>=`, `npm:` aliases, workspace member manifests) |
| npm transitive | `overrides["name@<vulnerable>"]` |
| pnpm transitive | `pnpm.overrides["name@<vulnerable>"]` (manual when `pnpm-workspace.yaml` declares overrides) |
| yarn transitive | `resolutions["name"]` (only when a single version is installed) |

Edits change only the version text or insert one line: BOM, line endings, indentation, comments and key order are preserved. A file that changed on disk after planning aborts the run before any write.

## Verification commands

For npm, pnpm and Yarn, verification checks the version that the updated lockfile resolves for each targeted direct dependency, including aliases and workspace members. For example, if `^1.1.0` resolves to `1.2.0`, an active advisory on `1.2.0` triggers rollback even if another alias already used that version. A missing resolution or a version below the planned minimum also triggers rollback.

| Ecosystem | Command (no shell, fixed arguments) |
| --- | --- |
| NuGet | `dotnet restore --force-evaluate`, `dotnet build --no-restore` |
| npm | `npm install --package-lock-only --ignore-scripts` |
| pnpm | `pnpm install --lockfile-only --ignore-scripts` |
| Yarn Berry | `yarn install --mode=update-lockfile` |
| Yarn classic | `yarn install --ignore-scripts` |

Not rolled back on failure: build outputs (`bin/`) and Yarn classic `node_modules`.

Tromba does not create branches or commits; do that in your script or pipeline.

## Exit codes

| Exit | Meaning |
| --- | --- |
| `0` | plan printed, or edits applied (and verified) |
| `1` | `--verify` failed; all changes rolled back |
| `2` | usage or operational error; nothing written |

## Limit edits to private feed versions

Run `tromba fix . --check-feeds` after [configuring Azure Artifacts](azure-devops.md#check-approved-versions-before-restore). The plan keeps published advisory fixes separate from eligible feed versions. It checks up to 12 ordered alternatives per package against the selected advisory sources. A candidate must satisfy all applicable advisory ranges and upgrade limits. Missing or uncertain alternatives require manual review.

`--apply` rechecks planned versions immediately before writing. Refresh lockfiles and rerun `tromba feeds check .` afterwards. `--verify` also checks the actual refreshed graph and rolls back if any resulting package is absent or unverified. Restore tools use their own configured credentials. Keep the CI restore private-only.

## AI-assisted local auto-fix (`--ai`)

Pass `--ai` or `--ai-scope <upgrades|security|all>` for opt-in local developer remediation.

- **Explicit approval & mandatory `--verify`:** `--apply` without `--verify` is refused when AI is active. Preview mode never writes files or executes build/test tools. In `--verify` mode every AI source patch is printed as a unified diff and requires interactive approval before files are written or commands execute (no `--yes` bypass).
- **Source-file allowlist & limits:** AI may only patch existing source files (`.cs`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts`, `.razor`, `.cshtml`, `.vue`) using exact unique non-overlapping anchors inside submitted excerpts, capped at 8 distinct files and 400 changed lines per phase. Manifests, lockfiles, `.env*`, `.github/`, symlinks, path traversal, and file creation are always blocked.
- **Provider routing:** Route through Tromba Portal using `TROMBA_PORTAL_URL` + `TROMBA_USER_TOKEN` (`tromba_pat_*`; pipeline `TROMBA_API_KEY` is rejected) or directly to an OpenAI-compatible endpoint (`--ai-endpoint` / `TROMBA_AI_ENDPOINT` + `--ai-model` / `TROMBA_AI_MODEL`, optional `TROMBA_AI_API_KEY`). Non-loopback `http://` and HTTP redirects are rejected; there is never a silent fallback between providers.
- **Independent phase rollback:** In `--ai-scope all --verify`, Phase 1 (`upgrades`) is verified and committed before Phase 2 (`security`) begins; if Phase 2 fails or is declined, Phase 2 rolls back while the verified Phase 1 upgrade stays intact. Concurrent external edits are preserved and explicitly reported as incomplete rollback.
- **Verification checks.** Every affected project needs a build. Detected .NET tests are built before execution. Missing optional tests are reported as skipped. An incomplete dependency assessment, a newly vulnerable transitive dependency or an empty repair after failed checks causes phase rollback. An edit saved during approval stops the write.
- **Manual security review:** Verified security edits prove compilation/tests only and always emit a manual security review notice; findings are never closed automatically.
- **TUI parity:** Configure run-only AI options in `F3` under **AI Fix (per run)** (never saved to `.tromba/config.yaml`; raw credentials never displayed) and run **AI fix preview (dry-run)…** or **AI fix + verify (apply with rollback)…** from the Results `Space` Actions menu.
