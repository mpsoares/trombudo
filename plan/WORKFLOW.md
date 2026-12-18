# Agent Workflow & Guardrails

1. **Git & Worktrees**

   * Always run `git fetch origin && git pull --ff-only origin main` before starting.
   * Use **one branch per task** (`feat/<id>-<slug>`) and **one worktree per active writing agent** (max 2–3 in parallel).
   * **No orphan WIP:** commit on your branch before ending a session or handing off.
   * Delete the branch and remove the worktree right after merge.

2. **Locks (Avoid Collisions)**

   * Before editing EF Core migrations or `TrombaDbContextModelSnapshot.cs`, claim `migrations` in `plan/TODO.md`.
   * Do not run two writing agents on the same backend module, frontend route, or `openapi-client` in parallel.
   * Reviewers/auditors are strictly **read-only**.

3. **Docs Discipline**

   * Update only your task row in `plan/TODO.md` (`Status`, `Branch`, `Owner`).
   * Do **not** append multi-line progress logs, test outputs, or review notes to `plan/TODO.md`. Put those in PR descriptions or commit messages.
   * Every spec must declare `Status: planned | partial | built | cut` at the top.

4. **Verification**

   * Locally run only the affected test class + `npm run typecheck` / `npm run build`; let CI run the full suite.
   * Use a disposable PostgreSQL database for automated tests (never assume UAT state is clean).
   * After validated portal changes, keep local UAT current with `docker compose up -d --build --wait backend frontend` (preserve data volumes, no real tokens in dev).