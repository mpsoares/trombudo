---
title: Documentation Overview
description: Complete platform documentation for Tromba CLI and Tromba Portal — architecture, local UAT setup, authentication, AI Review guardrails, badges, and operations.
---

# Tromba Documentation

Welcome to the official documentation for **Tromba** — the software supply chain security platform combining the **Tromba CLI** (for local and CI/CD scanning) with the self-hosted **Tromba Portal** (for SBOM/VEX governance, vulnerability triage, opt-in AI PR security review, and EU CRA / NIS2 compliance readiness).

::: tip Live Demo & Synthetic Scenarios
Screenshots across this documentation and the [Scenario Tutorials](/tutorials/) were captured from a live Tromba Portal instance showcasing two real open-source repositories (**Trombudo** / Tromba Portal and **tromba** / Tromba CLI) alongside four clearly labeled synthetic demo projects (`acme-payments-api`, `northwind-web-portal`, `contoso-worker-svc`, and `eu-grid-telemetry`).
:::

## Explore the Documentation

| Section | What You Will Learn |
| :--- | :--- |
| [Architecture & Model A Isolation](/docs/architecture) | Modular monolith design (`.NET 10`, PostgreSQL, React), CLI/Portal contract surfaces, background jobs, PostgreSQL Outbox, and single-tenant Model A Kubernetes isolation. |
| [Getting Started & Local UAT](/docs/getting-started) | Install the Tromba CLI, launch the local Docker Compose UAT stack (`http://127.0.0.1:5173`), run your first scan, or import a CycloneDX/SPDX JSON SBOM. |
| [Authentication & RBAC](/docs/authentication) | Configure `AUTH_MODE=Local`, `Hybrid`, `EntraId`, or loopback-only `Dev`, manage five fine-grained roles, four-eyes suppression approvals, and scoped `X-Api-Key` pipeline credentials. |
| [AI Review & Guardrails](/docs/ai-review) | Configure OpenAI-compatible, Azure OpenAI, or local Ollama providers; enforce `MetadataOnly` or `FlaggedSnippets` retention, secret scrubbing, bounded code context, precision tracking, and model benchmarks. |
| [Live README Status Badges](/docs/badges) | Enable per-project token-protected SVG badges (`health`, `findings`, `licenses`) with safe caching, constant-time token checks, and zero-leakage README Markdown. |
| [Security, Operations & Compliance](/docs/security-operations) | Protect ASP.NET Core Data Protection keys, run zero-downtime company backups, configure OpenTelemetry tracing/metrics, and align operational workflows with GDPR, EU CRA, and NIS2. |
| [Editions & Roadmap](/docs/editions-and-roadmap) | Compare Free / Self-Hosted (MIT), Cloud (SaaS), and Enterprise capabilities, licensing commitments, and high-level platform roadmap. |

## Looking for Standalone CLI Docs?

Using the MIT-licensed **Tromba CLI** locally or in CI without a portal? Head to the [Tromba CLI Documentation](/cli/) for the [15-minute CLI Tutorial](/cli/tutorial), configuration guides (`tromba fix`, `tromba licenses`, `tromba org`, reachability, Azure DevOps), [live `--help` Command Reference](/cli/reference), and [Interactive Sample Reports](/cli/samples).

## Ready for Hands-On Walkthroughs?

Follow the seven screenshot-backed [Scenario Tutorials](/tutorials/) to walk step-by-step through onboarding, AI Review setup, reachability + KEV/EPSS triage, license gating, EU CRA compliance, README badges, and portfolio management.
