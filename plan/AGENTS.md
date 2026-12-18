# AGENTS.md — Tromba Portal

## Project Overview
Tromba Portal is the centralized web platform for the **Tromba** dependency/license scanner CLI.
It stores scan results and full package inventories (SBOMs), manages centralized license policies and suppressions, and (in Phase 2) runs continuous active vulnerability scanning with Azure DevOps and Microsoft Teams integrations.

## Tech Stack (Strict)
- **Backend:** ASP.NET Core Web API (.NET 10), Minimal APIs or lightweight endpoints, Entity Framework Core, PostgreSQL.
- **Frontend:** React, Vite, TypeScript (strict mode), Tailwind CSS, shadcn/ui, TanStack Query.
- **API Contract:** OpenAPI generated from .NET backend -> TypeScript client generated via `orval` or `openapi-typescript`.
- **Auth:** Microsoft Entra ID (OIDC/JWT) for users; hashed API Keys (`X-Api-Key`) for CI/CD pipelines.
- **Local Infra:** Docker Compose (PostgreSQL + Backend + Frontend).

## Engineering Principles
1. **KISS (Keep It Simple, Stupid):** Prefer straightforward, readable code over premature abstractions, CQRS/MediatR boilerplate, or unnecessary microservices.
2. **Modular Monolith:** Keep backend modules (`Ingestion`, `Governance`, `Scanning`, `Integrations`) separated by folders and interfaces. Do not bypass module boundaries with cross-module DB joins unless explicitly documented in `ARCHITECTURE.md`.
3. **Contract-First Frontend:** NEVER manually type or guess backend DTOs in TypeScript. Always regenerate the client from the backend OpenAPI spec.
4. **No Silent Failures:** Pipeline ingestion and policy sync must have clear HTTP status codes and structured error responses (`ProblemDetails`).

## Agent Rules & Guardrails
- **Read Before Writing:** Always inspect `ARCHITECTURE.md`, `TODO.md`, and relevant existing files before modifying code.
- **Ambiguity Gatekeeper:** If a task in `TODO.md` has conflicting requirements or missing domain details that would force a guess on security, auth, or data loss, STOP and ask the user before writing code.
- **Scope Discipline:** Only touch files within your assigned task's scope (`[backend]`, `[frontend]`, `[infra]`). Do not refactor unrelated code.
- **Verification Required:** Before marking any task `[x]` in `TODO.md`, you MUST run:
  - Backend: `dotnet build` and `dotnet test`
  - Frontend: `npm run typecheck` and `npm run build`
- **Task Tracking:**
  - Claim a task in `TODO.md` by changing `[ ]` to `[~]` and adding your agent/branch tag.
  - Mark `[x]` only after tests/builds pass.
  - Add brief implementation notes under the task if you introduced a new env var, migration, or endpoint.
