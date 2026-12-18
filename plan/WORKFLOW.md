# Agent Workflow & Guardrails

Rules for what to read and verify live in `AGENTS.md`. This file is the process.

## 1. Git & Worktrees

* Always run `git fetch origin && git pull --ff-only origin main` before starting.
* Use **one branch per task** (`feat/<id>-<slug>`) and **one worktree per active writing agent** (max 2–3 in parallel).
* Merge pull requests one at a time. Keep rebases short against `origin/main`.
* **No orphan WIP:** commit on your branch before ending a session or handing off. Never leave staged or untracked work on `main`.
* Delete the branch and remove the worktree right after merge.

## 2. Locks (Avoid Collisions)

* Claim a lock in `plan/TODO.md` (Active Locks table) before editing its surface, and release it in the PR that merges the change.
  * `migrations`: EF Core migrations, `TrombaDbContextModelSnapshot.cs`, **and** `backend/src/Modules/Integrations/Persistence/BackgroundJobs.sql` (`job_runs` and the outbox columns are created there, outside EF).
  * `openapi-client`: `frontend/src/api/schema.d.ts`.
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

* Every spec declares `Status:` on the line after its title. A task that adds tables, endpoints or jobs needs a spec first (short is fine).
* Do **not** append progress logs, test outputs, or review notes to `plan/TODO.md`. Put them in PR descriptions or commit messages.

## 4. Verification

* Run the commands in `AGENTS.md` ("Verification Required"); let CI run the full suite.
* Use a disposable PostgreSQL database for automated tests (never assume UAT state is clean).
* After validated portal changes, keep local UAT current with `docker compose up -d --build --wait backend frontend` (preserve data volumes, no real tokens in dev).

## 5. Definition of Done

A task row becomes `[x]` only when all of these hold:

1. The acceptance criteria of its spec are met, or the spec says what was left out.
2. Verification in section 4 passed on the branch.
3. Docs Discipline (section 3) is done, including any lock released.
4. The work is committed in logical commits and the PR description says what changed and how it was verified.

## 6. Handoff

Stopping before Done is fine; leave the repo in a state the next agent can resume:

1. Commit and push the branch. Keep your row `[~]` with `Branch` and `Owner`.
2. Put this in the PR description (or the final message if there is no PR):
   * **Done:** what works now.
   * **Verified:** commands run and their result.
   * **Not done:** open items, in order.
   * **Watch out:** locks held, decisions needed, anything surprising.
3. Release locks you no longer need.
