# AGENTS.md — Tromba Portal

Rules for every agent and human working in this repository. Process (git, locks, definition of done, handoff) lives in `plan/WORKFLOW.md`; do not restate it elsewhere.

## Project Overview
Tromba Portal is the centralized web platform for the **Tromba** dependency/license scanner CLI.
It stores scan results and full package inventories (SBOMs), manages centralized license policies and suppressions, and runs continuous active vulnerability scanning and alerting.

## Repo Boundaries
- **Portal:** `backend/`, `frontend/`, `deploy/`. **CLI:** `cli/`, the Tromba CLI, embedded as a one-way pull of `mpsoares/tromba` (record and pull procedure: `plan/specs/cli-embedding.md`).
- Never reference `cli/` projects from `backend/` or `frontend/`, or the reverse. The two sides meet only over HTTP (`POST /api/v1/scans`, `GET /api/v1/policy`, `POST /api/v1/projects/{slug}/reachability`) and the JSON schemas in `cli/schemas/`.
- Backporting to upstream `mpsoares/tromba` is not our job. When a contract changes, leave a diff note in `contracts/` (rules: `plan/WORKFLOW.md`, section 7).

## Tech Stack (Strict)
- **Backend:** ASP.NET Core Web API (.NET 10), Minimal APIs or lightweight endpoints, Entity Framework Core, PostgreSQL.
- **Frontend:** React, Vite, TypeScript (strict mode), Tailwind CSS, shadcn/ui, TanStack Query.
- **API Contract:** OpenAPI generated from .NET backend -> TypeScript client generated via `openapi-typescript`.
- **Auth:** `AUTH_MODE` = `Local` (portal-owned accounts, cookie session), `EntraId` (OIDC/JWT; browser login deferred), `Hybrid`, or `Dev` (loopback-only). Hashed API Keys (`X-Api-Key`) for CI/CD pipelines work in every mode. See `docs/local-auth.md`.
- **Local Infra:** Docker Compose (PostgreSQL + Backend + Frontend).

## Engineering Principles
1. **KISS:** Prefer straightforward, readable code over premature abstractions, CQRS/MediatR boilerplate, or unnecessary microservices.
2. **Modular Monolith:** Keep backend modules (`Ingestion`, `Governance`, `Scanning`, `Integrations`) separated by folders and interfaces. Do not bypass module boundaries with cross-module DB joins unless documented in `plan/ARCHITECTURE.md`.
3. **Contract-First Frontend:** Never manually type or guess backend DTOs in TypeScript. Always regenerate the client from the backend OpenAPI spec.
4. **No Silent Failures:** Pipeline ingestion and policy sync must return clear HTTP status codes and structured error responses (`ProblemDetails`).

## Source of Truth
When sources disagree, the higher one wins. Fix the lower one in the same change; if the code itself looks wrong, stop and ask.
1. **Code and tests on `main`.**
2. **`plan/specs/*.md`** — intent and acceptance for a task. The `Status:` header in each spec is its only status.
3. **`docs/*.md`** — how shipped behavior works for operators and users. Index: `docs/README.md`.
4. **`plan/ARCHITECTURE.md`** — structure, module boundaries, data model overview.
5. **`plan/TODO.md`** — live task status and locks only. It never holds specs, logs or decisions' details.

## Agent Rules & Guardrails
- **Read Before Writing:** This file, `plan/WORKFLOW.md`, `plan/TODO.md`, `plan/ARCHITECTURE.md`, and the spec named in your task row, before modifying code.
- **Ambiguity Gatekeeper:** If a task has conflicting requirements or missing domain details affecting security, auth, or data loss, STOP and ask before writing code.
- **Scope Discipline:** Only touch files within your assigned task's scope (`[backend]`, `[frontend]`, `[infra]`). Do not refactor unrelated code.
- **Task Tracking:** Update only your task row in `plan/TODO.md` (`Status`, `Branch`, `Owner`). Never dump logs, test outputs, or review narratives into `TODO.md` (put those in PR descriptions or commit messages).

## Verification Required
- **Backend:** run `dotnet build` and the affected test class (CI runs the full test suite).
- **Frontend:** run `npm run typecheck` and `npm run build` (regenerate API client only if OpenAPI changed).
- **CLI (`cli/`):** from `cli/` run `dotnet build -c Release` and the affected tests, for example `dotnet test -c Release --no-build --filter "FullyQualifiedName~DoctorTests"`. CI runs the full suite (`.github/workflows/cli-ci.yml`).
- **Infra/compose:** run `docker compose config -q`.
- **UAT:** after validated portal changes, run `docker compose up -d --build --wait backend frontend` (preserve data volumes; never `down -v`).
