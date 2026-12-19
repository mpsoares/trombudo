# Contributing

## Build and test

Requires the .NET 10 SDK (`global.json`).

```
dotnet build -c Release && dotnet test -c Release --no-build
```

Run the CLI from source:

```
dotnet run --project src/Tromba.Cli -- scan . --no-tui
```

Native binary, as released (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`; NativeAOT, built on the target OS, needs the C++ toolchain: MSVC on Windows, clang on Linux):

```
dotnet publish src/Tromba.Cli -c Release -r win-x64 -p:PublishAot=true -o out
```

Release Linux binaries link against a glibc 2.27 sysroot so they run on older distros than the build host (`ci/aot-sysroot.sh x64|arm64`, then add `-p:SysRoot=/crossrootfs/<arch> -p:LinkerFlavor=lld`; `linux-arm64` cross-compiles from x64 this way). A self-contained single-file (JIT) build still works anywhere the SDK runs: `dotnet publish src/Tromba.Cli -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o out`.

Trim/AOT warnings are errors (`TreatWarningsAsErrors` covers ILLink and ILC). CI publishes AOT and trimmed builds for every release RID and runs `ci/aot-parity.sh`, which requires byte-identical output from the JIT, AOT and trimmed builds across 33 offline scenarios, including reachability over a real built app. Run it locally after changes that touch reflection, JSON or IL reading:

```
dotnet build src/Tromba.Cli -c Release -o out/jit && dotnet publish src/Tromba.Cli -c Release -r linux-x64 -p:PublishAot=true -o out/aot && ci/aot-parity.sh "dotnet out/jit/tromba.dll" out/aot/tromba
```

.NET tool package:

```
dotnet pack src/Tromba.Cli -c Release -o artifacts && dotnet tool install -g Tromba --add-source artifacts
```

Container image: `docker build -t tromba .` (NativeAOT binary on chiseled Ubuntu, non-root; `docker buildx build --platform linux/amd64,linux/arm64` cross-compiles both without QEMU).

## Layout

| Path | Content |
| --- | --- |
| `src/Tromba.Core` | discovery, inventory parsers (NuGet, npm, pnpm, Yarn, packages.config), advisory providers, enrichment, cache, config, finding engine and policy, renderers, reachability, health, fix planner, org scan |
| `src/Tromba.Cli` | `tromba` executable: argument parsing, commands, interactive UI (`Tui/`), exit codes |
| `tests/Tromba.Tests` | xUnit v3 on Microsoft.Testing.Platform; fixtures under `Fixtures/` |
| `schemas/` | published JSON schemas for the report and the config file |
| `ci/azure-pipelines/` | Azure Pipelines steps template and examples |

## Rules the code base relies on

- **No runtime package dependencies.** BCL only: source-generated `System.Text.Json`, `System.Xml.Linq` with DTDs prohibited, in-house YAML subset parser, hand-written CLI parser.
- **Tests are offline.** No network, no subprocesses: HTTP providers run against an in-process handler and the default test transport throws on any request; the restore runner used by tests refuses to start a process.
- **Deterministic output.** Ordinal comparisons (culture-sensitive string APIs are build errors), invariant formatting, LF newlines, UTF-8 without BOM, stable sorts.
- **Scans never mutate the target** and never execute build tools or package managers (except the opt-in `--allow-restore` and `tromba fix --verify`).
- **Warnings are errors** (`TreatWarningsAsErrors`, latest analyzers). CI builds and tests on Windows and Linux.
- Report JSON changes must keep `schemas/report.v1.schema.json` valid; tests validate every JSON report against it.

## Pull requests

One topic per PR against `main`. Include tests for behaviour changes and update the user docs (`README.md`, `docs/`) when flags, config keys or output change.

## Releasing

See [docs/releasing.md](docs/releasing.md).

## Known gaps

- Azure DevOps integration not yet validated against a live organization.
- No GitHub Action wrapper.
- npm reachability does not follow imports into `node_modules`.
- `tromba fix`: no branch/commit creation, no `packages.config` edits.
- `tromba org`: no repository discovery from GitHub / Azure DevOps APIs.
- No container base-image scanning.
