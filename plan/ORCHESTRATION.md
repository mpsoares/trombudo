# ORCHESTRATION.md — Running Parallel AI Agents

## 1. Golden Rule: Avoid Merge Conflicts
Run Phase 0 (`P0-01` to `P0-05`) sequentially with a single agent so the foundation, migrations, and OpenAPI pipeline are rock-solid.
Once Phase 0 is merged to `main`, split work into **parallel tracks using `git worktree`** so agents never collide on the same files:

```bash
git worktree add ../tromba-backend  -b feat/p1-backend
git worktree add ../tromba-frontend -b feat/p1-frontend
```

## 2. Folder Ownership Matrix
| Agent Role | Allowed Paths | Forbidden Paths |
| :--- | :--- | :--- |
| **Backend Agent** | `backend/**`, `TODO.md` | `frontend/**` |
| **Frontend Agent** | `frontend/**`, `TODO.md` | `backend/**` |
| **Infra / Docs Agent** | `deploy/**`, `docker-compose.yml`, `*.md` | `backend/src/**`, `frontend/src/**` |

## 3. The Contract Handoff (Backend -> Frontend)
Whenever the Backend Agent finishes an endpoint task (e.g., `P1-02`):
1. Backend Agent merges to `main` (or exports updated `openapi.json`).
2. Frontend Agent pulls `main` and runs `npm run gen:api`.
3. Frontend Agent builds the UI strictly against the generated TypeScript types.

## 4. Starter Prompts for Your Agents

### Phase 0 Bootstrap Prompt (Single Agent)
> Read `AGENTS.md`, `ARCHITECTURE.md`, and `TODO.md`.
> Execute tasks `P0-01` through `P0-04` in order. Keep the implementation strictly KISS—no MediatR, no over-abstraction.
> Run `dotnet build` and `dotnet test` after each task, update `TODO.md`, and stop if you hit any ambiguity.

### Phase 1 Backend Agent Prompt (Worktree: `feat/p1-backend`)
> Read `AGENTS.md`, `ARCHITECTURE.md`, and `TODO.md`.
> You are the **Backend Agent**. Only modify files under `backend/` and `TODO.md`.
> Claim and implement `P1-01` and `P1-02`. Write integration tests using a real PostgreSQL container (or local docker-compose DB) to verify SBOM upsert and Finding deduplication. Run `dotnet test` before marking tasks `[x]`.

### Phase 1 Frontend Agent Prompt (Worktree: `feat/p1-frontend`)
> Read `AGENTS.md`, `ARCHITECTURE.md`, and `TODO.md`.
> You are the **Frontend Agent**. Only modify files under `frontend/` and `TODO.md`.
> First run `npm run gen:api` to sync with the latest OpenAPI spec. Then claim and implement `P1-06` and `P1-07` using shadcn/ui components and TanStack Query. Run `npm run typecheck && npm run build` before marking tasks `[x]`.
