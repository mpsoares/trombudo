# Spec: Embedded Tromba CLI (`MONO-01`)

Status: built

## 1. Objective

Develop the Tromba CLI and the Portal in one repository so a change to the Portal/CLI contract (`POST /api/v1/scans`, `GET /api/v1/policy`, reachability upload, report schemas) can be made, reviewed and tested together. This replaces the earlier plan to keep the CLI in a separate repository.

## 2. Decisions

* The CLI lives in `cli/`. The Portal (`backend/`, `frontend/`, `deploy/`) never references it, and the reverse. They meet over HTTP and the JSON schemas in `cli/schemas/`.
* `cli/` is a **one-way pull** of `https://github.com/mpsoares/tromba`. Backporting is not our job; contract changes are recorded in `contracts/` instead.
* The whole upstream tree is kept, including `site/`, `ci/`, `Formula/`, `bucket/`, `Dockerfile` and `.github/`. Upstream changes `Formula/` and `bucket/` on every release, so deleting them would make every later pull conflict. `cli/.github/` is inert because GitHub only runs root workflows.
* Releases, packaging, the container image and the website stay upstream (section 7). Nothing here publishes the CLI.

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

**Decision (2026-12-19): the CLI is released only from upstream `mpsoares/tromba`.** This repository has no CLI release, tag, package or container job and must not get one. A change made in `cli/` reaches users only after someone ports it to upstream by hand; until then it is unreleased. Version numbers, tags and packaging are upstream's.

The upstream `docs/` pages that describe releasing and the Azure Pipelines templates are kept as imported and describe upstream.
