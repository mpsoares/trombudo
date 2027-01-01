# Trombudo (Tromba Portal)

Centralized web platform for the [Tromba](https://github.com/mpsoares/tromba) dependency and license scanner CLI. Trombudo stores scan results and full package inventories (SBOMs), manages centralized license policies and four-eyes suppressions, runs continuous active vulnerability scanning and SLA tracking, supports opt-in AI PR security review and developer AI-assisted fixes, and helps teams prepare EU CRA / NIS2 compliance evidence.

- **Website & documentation:** <https://tromba.dev>
- **Demo portal:** <https://portal.tromba.dev>
- **Editions & roadmap:** [docs/editions-and-roadmap.md](docs/editions-and-roadmap.md)
- **Tromba CLI:** [cli/README.md](cli/README.md) (embedded copy of [mpsoares/tromba](https://github.com/mpsoares/tromba))

## Quick Start (Local Docker Compose)

```bash
cp .env.example .env
docker compose up -d --build
```

The portal UI runs at `http://127.0.0.1:5173` and the API at `http://127.0.0.1:5000`. See [docs/local-auth.md](docs/local-auth.md) and [docs/scan-upload.md](docs/scan-upload.md) for authentication and CI pipeline onboarding.

## Portal Documentation

The full index of shipped portal guides lives in [docs/README.md](docs/README.md). Key references:

| Guide | Covers |
| :--- | :--- |
| [docs/editions-and-roadmap.md](docs/editions-and-roadmap.md) | Licensing model, Self-Hosted (MIT) vs. Cloud & Enterprise comparison, and high-level roadmap |
| [docs/README.md](docs/README.md) | Complete index of portal user and operator guides |
| [docs/scan-upload.md](docs/scan-upload.md) | Pipeline API keys, policy sync, and scan upload |
| [docs/local-auth.md](docs/local-auth.md) | Local accounts, sign-in modes, user administration, and audit actions |
| [docs/reporting.md](docs/reporting.md) | `/reports` workspace, PDF/HTML/CSV/JSON/NOTICE artifacts, and retention |
| [docs/ai-pr-review.md](docs/ai-pr-review.md) | Opt-in AI PR security review, guardrails, triage, and benchmarks |
| [docs/about.md](docs/about.md) | Discreet `/about` page, versions, enabled modules, MIT license, and third-party notices |
| [deploy/helm/README.md](deploy/helm/README.md) | Kubernetes Helm deployment (one isolated portal and database per company) |

## License

The core portal code in this repository is currently released under the [MIT License](LICENSE).

**Note on future editions:** While the [Tromba CLI](https://github.com/mpsoares/tromba) is and will remain open-source under the MIT License, future cloud-hosted, multi-tenant, or enterprise governance features of Trombudo may be offered under a commercial license or as a managed service. Existing MIT-licensed releases will remain MIT.
