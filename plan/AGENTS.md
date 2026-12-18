# AGENTS.md — Tromba Portal

## Project Overview
Tromba Portal is the centralized web platform for the **Tromba** dependency/license scanner CLI.
It stores scan results and full package inventories (SBOMs), manages centralized license policies and suppressions, and runs continuous active vulnerability scanning and alerting.

## Tech Stack (Strict)
- **Backend:** ASP.NET Core Web API (.NET 10), Minimal APIs or lightweight endpoints, Entity Framework Core, PostgreSQL.
- **Frontend:** React, Vite, TypeScript (strict mode), Tailwind CSS, shadcn/ui, TanStack Query.
- **API Contract:** OpenAPI generated from .NET backend -> TypeScript client generated via `openapi-typescript`.
- **Auth:** Microsoft Entra ID (OIDC/JWT) for users (when registered); hashed API Keys (`X-Api-Key`) for CI/CD pipelines.
- **Local Infra:** Docker Compose (PostgreSQL + Backend + Frontend).

## Engineering Principles
1. **KISS:** Prefer straightforward, readable code over premature abstractions, CQRS/MediatR boilerplate, or unnecessary microservices.
2. **Modular Monolith:** Keep backend modules (`Ingestion`, `Governance`, `Scanning`, `Integrations`) separated by folders and interfaces. Do not bypass module boundaries with cross-module DB joins unless documented in `ARCHITECTURE.md`.
3. **Contract-First Frontend:** Never manually type or guess backend DTOs in TypeScript. Always regenerate the client from the backend OpenAPI spec.
4. **No Silent Failures:** Pipeline ingestion and policy sync must return clear HTTP status codes and structured error responses (`ProblemDetails`).

## Agent Rules & Guardrails
- **Read Before Writing:** Follow `plan/WORKFLOW.md`, `plan/TODO.md`, `ARCHITECTURE.md`, and the relevant spec in `plan/specs/` before modifying code.
- **Ambiguity Gatekeeper:** If a task has conflicting requirements or missing domain details affecting security, auth, or data loss, STOP and ask before writing code.
- **Scope Discipline:** Only touch files within your assigned task's scope (`[backend]`, `[frontend]`, `[infra]`). Do not refactor unrelated code.
- **Git, Worktrees & Locks:** Start with `git fetch origin && git pull --ff-only origin main`. Never leave uncommitted WIP at session end. Claim locks in `plan/TODO.md` before editing `migrations` (`TrombaDbContextModelSnapshot.cs`) or `openapi-client` (`frontend/src/api/schema.d.ts`).
- **Task Tracking:** Update only your task row in `plan/TODO.md` (`Status`, `Branch`, `Owner`). Never dump logs, test outputs, or review narratives into `TODO.md` (put those in PR descriptions or commit messages).

## Verification Required
- **Backend:** run `dotnet build` and the affected test class (CI runs the full test suite).
- **Frontend:** run `npm run typecheck` and `npm run build` (regenerate API client only if OpenAPI changed).
- **Infra/compose:** run `docker compose config -q`.
- **UAT:** after validated portal changes, run `docker compose up -d --build --wait backend frontend` (preserve data volumes).
