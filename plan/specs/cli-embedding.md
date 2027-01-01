# Spec: Embedded Tromba CLI (`MONO-01`)

Status: built

## 1. Objective

Develop the Tromba CLI and the Portal in one repository so a change to the Portal/CLI contract (`POST /api/v1/scans`, `GET /api/v1/policy`, reachability upload, report schemas) can be made, reviewed and tested together. This replaces the earlier plan to keep the CLI in a separate repository.

## 2. Decisions

* The CLI lives in `cli/`. The Portal (`backend/`, `frontend/`, `deploy/`) never references it, and the reverse. They meet over HTTP and the JSON schemas in `cli/schemas/`.
* `cli/` is a **one-way pull** of `https://github.com/mpsoares/tromba`. Backporting is not our job; contract changes are recorded in `contracts/` instead.
* The whole upstream tree is kept, including `site/`, `ci/`, `Formula/`, `bucket/`, `Dockerfile` and `.github/`. Upstream changes `Formula/` and `bucket/` on every release, so deleting them would make every later pull conflict. `cli/.github/` is inert because GitHub only runs root workflows.
* The CLI is released from this repository (`CLI-REL-HERE`, section 7). Its documentation, screenshots, sample reports, and `--help` reference are published inside the unified `website/` VitePress site at `https://tromba.dev/cli/` (`CLI-SITE-UNIFIED`).

## 3. Import Record

| | |
| :--- | :--- |
| Source | `https://github.com/mpsoares/tromba`, branch `main` |
| Upstream commit | `7ce4d1673b2033194926db3b30f2d31e4a3bc8a8` (2026-12-18, CLI `0.33.1`) |
| Method | `git subtree add --prefix=cli <url> main --squash` (the squash commit carries the `git-subtree-split` trailer) |
| Tree check | `git rev-parse HEAD:cli` equals the upstream tree `201c4d35cd9e53a0b743a8a4e75609df78b29bc1` (423 files) |
| Build and tests | Release build with 0 warnings; 1034 of 1034 tests passed from `cli/` (SDK `10.0.405`, Windows) |

## 4. Pulling Upstream Changes (Optional)

From a clean worktree on a task branch:

```powershell
git subtree pull --prefix=cli https://github.com/mpsoares/tromba.git main --squash
```

Once `cli/` has local edits, expect conflicts in those files; resolve them deliberately and record the new upstream commit in the PR description. A pull is our choice and never required.

**History rules.** The import is a true merge commit (`abd427f`) of a parentless squash commit (`06c2ad1`) that holds the CLI at the repository root.
* Merge the pull request that adds it, and any later subtree pull, with **Create a merge commit**. A squash-merge breaks the merge base that the next pull relies on; a rebase-merge replays the root commit and adds the CLI's `src/` and workflows at the top level of the repository.
* Never rebase a branch that contains a subtree merge. Update it with `git merge origin/main`.

## 5. CI

`.github/workflows/cli-ci.yml` builds and tests `cli/` on Ubuntu and Windows when `cli/**` or `contracts/**` change. `ci.yml` (Portal) is unchanged and runs on every pull request, so a CLI-only pull request also runs the Portal pipeline.

## 6. Locks

`cli-flags`, `portal-contract` (both halves of the contract) and `report-schema`. Definitions: `plan/WORKFLOW.md`, section 2.

## 7. Releases

Status of this section: built (`CLI-11`).

**Decision (`CLI-REL-HERE`, 2026-12-28): the CLI is released from this repository.** It replaces the decision of 2026-12-19 (`CLI-REL`) to release only from upstream `mpsoares/tromba`. Per owner decision (`CLI-REL-CHANNELS`, 2026-12-28), releases publish **GitHub Releases only** (NativeAOT archives, `.nupkg`, CycloneDX SBOM, `SHA256SUMS`, and build/SBOM attestations) and leave upstream `mpsoares/tromba` untouched for now.

What `CLI-11` implements:

1. **Own tags:** `release-images.yml` publishes portal images and Helm charts on `v*` tags only. `.github/workflows/cli-release.yml` listens on `cli-v[0-9]+.[0-9]+.[0-9]+*` tags (and manual `workflow_dispatch`), so a CLI tag never builds or publishes portal images.
2. **Version:** upstream's last release is `0.39.0` (2026-12-25). The first release from here should be higher (for example `cli-v0.40.0`), so `tromba update` sees it as newer.
3. **Release job:** `.github/workflows/cli-release.yml` (adapted from the inert `cli/.github/workflows/release.yml`, with `working-directory: cli`) triggers only on `cli-v*` tags or manual `workflow_dispatch` (dry-run by default; `publish=true` + `version` to publish). It builds and tests in Release, builds Windows (`win-x64`, `win-arm64`) and Linux (`linux-x64`, `linux-arm64`, glibc 2.27 sysroot) NativeAOT archives, packs `.nupkg`, self-scans `cli/src` with OSV+KEV to emit `SHA256SUMS` and CycloneDX SBOM, signs GitHub build-provenance and SBOM attestations, and publishes GitHub Release `cli-v<version>` (`--latest=false` on stable CLI releases so portal releases keep the repository `latest` badge).
4. **Update check:** `UpdateCommand` queries `https://api.github.com/repos/mpsoares/trombudo/releases?per_page=100` (following `Link: rel="next"` up to 5 pages if needed), ignores portal `v*` releases, drafts and prereleases, picks the highest stable `cli-v*` SemVer, and prints `mpsoares/trombudo` / `cli-v<version>` upgrade commands.
5. **Links:** `cli/README.md`, `cli/docs/azure-devops.md`, `cli/docs/releasing.md`, `cli/docs/configuration.md`, `docs/ai-pr-review.md`, `cli/ci/package-manifests.sh`, `cli/ci/azure-pipelines/tromba-scan.yml`, `cli/ci/azure-pipelines/azure-pipelines.example.yml`, `cli/Directory.Build.props` (`RepositoryUrl`), `cli/Dockerfile` (`org.opencontainers.image.source`), `DoctorCommand`, and `AdvisoryHttp` (`UserAgent`) point to `mpsoares/trombudo` and `cli-v<version>`.
6. **Later pulls:** the changed files will conflict in a subtree pull (section 4). Keep this repository's version.
