# Spec: Embedded Tromba CLI (`MONO-01`)

Status: partial

## 1. Objective

Develop the Tromba CLI and the Portal in one repository so a change to the Portal/CLI contract (`POST /api/v1/scans`, `GET /api/v1/policy`, reachability upload, report schemas) can be made, reviewed and tested together. This replaces the earlier plan to keep the CLI in a separate repository.

## 2. Decisions

* The CLI lives in `cli/`. The Portal (`backend/`, `frontend/`, `deploy/`) never references it, and the reverse. They meet over HTTP and the JSON schemas in `cli/schemas/`.
* `cli/` is a **one-way pull** of `https://github.com/mpsoares/tromba`. Backporting is not our job; contract changes are recorded in `contracts/` instead.
* The whole upstream tree is kept, including `site/`, `ci/`, `Formula/`, `bucket/`, `Dockerfile` and `.github/`. Upstream changes `Formula/` and `bucket/` on every release, so deleting them would make every later pull conflict. `cli/.github/` is inert because GitHub only runs root workflows.
* The CLI is released from this repository (`CLI-REL-HERE`, section 7; not built yet). The website stays upstream.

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

Status of this section: planned (`CLI-11`). Until it is built, nothing here publishes the CLI and users get it from upstream.

**Decision (`CLI-REL-HERE`, 2026-12-28): the CLI is released from this repository.** It replaces the decision of 2026-12-19 (`CLI-REL`) to release only from upstream `mpsoares/tromba`.

What `CLI-11` has to respect:

1. **Own tags:** `release-images.yml` publishes the portal images on every `v*` tag. CLI tags are `cli-v<version>`, which that filter does not match.
2. **Version:** upstream's last release is `0.39.0` (2026-12-25). The first release from here is higher, so `tromba update` and package managers see it as newer.
3. **Release job:** a root workflow for `cli/`, based on `cli/.github/workflows/release.yml`, which stays inert. It releases on a tag or by hand, not on every push to `main`, because most pushes here change only the portal. It builds, tests, and publishes the same archives with `SHA256SUMS` and attestation.
4. **Update check:** `UpdateCommand` asks for `releases/latest` of `mpsoares/tromba`. It must look here, and pick the highest `cli-v` release instead of `latest`, which may be a portal release.
5. **Links:** the install guides, `cli/ci/package-manifests.sh`, the Azure Pipelines templates, `RepositoryUrl` and the image label point to upstream and change to this repository. A pipeline that uses the template from `mpsoares/tromba` keeps working with the old version until its owner changes it.
6. **Later pulls:** the changed files will conflict in a subtree pull (section 4). Keep this repository's version.

Open for the owner in `CLI-11`: which channels are published besides the GitHub release (Scoop, Homebrew, NuGet, winget, container image), and whether upstream gets a last release that points here.
