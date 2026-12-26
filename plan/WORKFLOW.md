# Agent Workflow & Guardrails

Rules for what to read and verify live in `AGENTS.md`. This file is the process.

## 1. Git & Worktrees

* Always run `git fetch origin && git pull --ff-only origin main` before starting.
* Use **one branch per task** (`feat/<id>-<slug>`) and **one worktree per active writing agent** (max 2–3 in parallel).
* Merge pull requests one at a time. Keep rebases short against `origin/main`, except on a branch that contains a `git subtree` merge: merge `origin/main` into it instead, and merge its pull request with **Create a merge commit** (`plan/specs/cli-embedding.md`).
* **No orphan WIP:** commit on your branch before ending a session or handing off. Never leave staged or untracked work on `main`.
* Delete the branch and remove the worktree right after merge.

## 2. Locks (Avoid Collisions)

* Claim a lock in `plan/TODO.md` (Active Locks table) before editing its surface, and release it in the PR that merges the change.
  * `migrations`: EF Core migrations, `TrombaDbContextModelSnapshot.cs`, **and** `backend/src/Modules/Integrations/Persistence/BackgroundJobs.sql` (`job_runs` and the outbox columns are created there, outside EF).
  * `openapi-client`: `frontend/src/api/schema.d.ts`.
  * `cli-flags`: `cli/src/Tromba.Cli/ArgParser.cs`, `CliApp.cs`, CLI options and env var mappings.
  * `portal-contract`: **both halves** of the Portal/CLI contract: `cli/src/Tromba.Core/Portal/**` and the endpoints and DTOs of every HTTP surface listed in `contracts/README.md`.
  * `report-schema`: JSON/SARIF report schema and serialization models (`cli/schemas/`, the CLI report models).
  * `route:<path>` (ad hoc): a frontend route and its feature folder, for example `route:/admin` (`frontend/src/features/admin/**`). Add a row to the Active Locks table when you claim it and remove the row when you release it.
* Do not run two writing agents on the same backend module, frontend route, or `openapi-client` in parallel.
* Reviewers/auditors are strictly **read-only**.

## 3. Docs Discipline

Update these in the same PR as the change. Skip a row only if its trigger did not happen.

| If your change… | Update |
| :--- | :--- |
| changes behavior a user or operator sees (UI, settings, endpoints, env vars) | `docs/<feature>.md`, and the index `docs/README.md` for a new page |
| builds, finishes or abandons a spec | the spec's `Status:` header (`planned \| partial \| built \| cut`) and an "As built" note for anything that differs |
| adds a module, table, auth mode or job | `plan/ARCHITECTURE.md` |
| changes the task's state | your row in `plan/TODO.md` (`Status`, `Branch`, `Owner`) only |
| changes a Portal/CLI contract (section 7) | a diff note in `contracts/` |

* Every spec declares `Status:` on the line after its title. A task that adds tables, endpoints or jobs needs a spec first (short is fine). New specs start from `plan/specs/_TEMPLATE.md` and keep its header lines (`Status`, `Scope`, `Depends on`, `Locks`, `Contract impact`).
* A spec's `Status:` describes the spec; the `plan/TODO.md` row describes the task. Keep both true: a task closed with work left out sets its spec to `partial` and names the gaps under As Built.
* A new owner decision goes in `plan/DECISIONS.md` (one line, dated), not in `plan/TODO.md` or a spec.
* Do **not** append progress logs, test outputs, or review notes to `plan/TODO.md`. Put them in PR descriptions or commit messages.

## 4. Verification

* Run the commands in `AGENTS.md` ("Verification Required"); let CI run the full suite.
* Use a disposable PostgreSQL database for automated tests (never assume UAT state is clean).
* After validated portal changes, keep local UAT current with `docker compose up -d --build --wait backend frontend` (preserve data volumes, no real tokens in dev). Run it from the **main checkout** only: the compose container names are fixed, so running it from a worktree replaces the shared stack with that branch.

## 5. Definition of Done

A task row becomes `[x]` only when all of these hold:

1. The acceptance criteria of its spec are met, or the spec says what was left out.
2. Verification in section 4 passed on the branch.
3. Docs Discipline (section 3) is done, including any lock released.
4. The work is committed in logical commits and the PR description says what changed and how it was verified.

After merge, move the row out of Active & Next Tasks into a one-line entry under Completed Milestones in `plan/TODO.md`.

## 6. Handoff

Stopping before Done is fine; leave the repo in a state the next agent can resume:

1. Commit and push the branch. Keep your row `[~]` with `Branch` and `Owner`.
2. Put this in the PR description (or the final message if there is no PR):
   * **Done:** what works now.
   * **Verified:** commands run and their result.
   * **Not done:** open items, in order.
   * **Watch out:** locks held, decisions needed, anything surprising.
3. Release locks you no longer need.

## 7. Monorepo Scopes & Contracts

* **Portal work** touches `backend/**`, `frontend/**`, `operator/**`, `deploy/**`. **CLI work** touches `cli/**`. A task that needs both is two tasks with a shared `portal-contract` lock, or one task that holds it.
* `cli/` is a one-way pull of `mpsoares/tromba` (`plan/specs/cli-embedding.md`). Do not open upstream pull requests from here, and do not edit files under `cli/` just to match upstream formatting.
* A change to any surface listed in `contracts/README.md` (today: `POST /api/v1/scans`, `GET /api/v1/policy`, `POST /api/v1/projects/{slug}/reachability`, `cli/schemas/*.json`) needs a short note in `contracts/` (what changed, which side, compatibility). Adding a new CLI-facing endpoint is itself a contract change: add its row to that table in the same PR. Prefer optional fields and tolerant readers; keep the CLI's offline and fallback behavior working.
* Before pushing CLI changes, run the CLI verification commands in `AGENTS.md` (the same build and test that `cli-ci.yml` runs).
