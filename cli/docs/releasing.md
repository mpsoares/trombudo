# Releasing the Tromba CLI

[`.github/workflows/cli-release.yml`](../../.github/workflows/cli-release.yml) builds, tests, self-scans, attests and publishes the embedded CLI (`cli/`) as a GitHub Release on `mpsoares/trombudo`.

## Tag isolation & versioning

- CLI releases use `cli-v<version>` tags (for example `cli-v0.40.0`).
- Portal image and Helm chart releases (`.github/workflows/release-images.yml`) listen only on `v*` tags, so pushing `cli-v<version>` never builds or publishes portal images or charts.
- The CLI release workflow does **not** run on pushes to `main`. It runs only when a `cli-v<version>` tag is pushed or when triggered manually via `workflow_dispatch`.
- Upstream `mpsoares/tromba`'s last release was `0.39.0`; the first release published from this repository should be higher (for example `cli-v0.40.0`) so `tromba update` sees it as newer.
- The release version is passed as `-p:Version`, so `tromba --version`, the report `toolVersion`, and the `.nupkg` version all match. Local builds report `<Version>` from `cli/Directory.Build.props`.

## Release stages

| Stage | Output | Publishes? |
| --- | --- | --- |
| `windows-binaries` | NativeAOT `tromba-<v>-win-{x64,arm64}.zip` | no (workflow artifact) |
| `build` | Release build + full test suite, `Tromba.<v>.nupkg`, Linux NativeAOT `tromba-<v>-linux-{x64,arm64}.tar.gz` (glibc 2.27 sysroot) | no |
| self-scan | Tromba scans `cli/src` with OSV + KEV, fails on high/critical/KEV, writes `tromba-<v>.self-scan.json`, `tromba-<v>.cdx.json` (CycloneDX SBOM) and `SHA256SUMS` | no |
| attest | GitHub build-provenance attestation (SLSA v1, Sigstore) for `.nupkg` and binary archives; SBOM attestation for `.nupkg` | attestations (when publishing) |
| `github-release` | GitHub Release `cli-v<version>` with all archives, `.nupkg`, SBOM, self-scan report and `SHA256SUMS` (uses `--latest=false` for stable CLI releases so Portal releases keep the repository's `latest` pointer; `--prerelease` for `-pre` tags) | yes |

Only GitHub Releases are published from this repository. Scoop, Homebrew, NuGet.org, winget and CLI container publishing are not enabled (`CLI-11`).

## Cut a release

Push a `cli-v<version>` tag on the target commit:

```bash
git tag cli-v0.40.0
git push origin cli-v0.40.0
```

Or run manually from GitHub Actions (*Actions → Release CLI → Run workflow*):

```bash
# Dry run (builds, tests, self-scans and uploads dist artifact without publishing a release)
gh workflow run cli-release.yml -R mpsoares/trombudo

# Publish cli-v0.40.0 directly from the selected branch
gh workflow run cli-release.yml -R mpsoares/trombudo -f version=0.40.0 -f publish=true
```

## Verify artifacts

```bash
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify tromba-0.40.0-win-x64.zip --repo mpsoares/trombudo
```

## Internal feed (Azure Artifacts)

[`cli/ci/azure-pipelines/publish-to-azure-artifacts.yml`](../ci/azure-pipelines/publish-to-azure-artifacts.yml) builds, tests and pushes the `.nupkg` to an internal feed if consumers prefer `toolVersion` + `toolFeed` over downloading the native release archive.
