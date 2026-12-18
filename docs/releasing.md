# Releasing

[`release.yml`](../.github/workflows/release.yml) releases **every push to `main`**. A manually pushed `vX.Y.Z[-pre]` tag still releases that exact version.

## Versioning

[`ci/next-version.sh`](../ci/next-version.sh) takes the latest stable `vX.Y.Z` tag reachable from the commit and reads the [Conventional Commits](https://www.conventionalcommits.org/) since it, including PR titles and bodies in merge commits:

| Commits since the last tag | Bump |
| --- | --- |
| `type!:` subject or `BREAKING CHANGE:` footer | minor while `0.x` (major from 1.0 on) |
| `feat:` / `feat(scope):` | minor |
| anything else | patch |

- `[skip release]` in the head commit message skips that push. Its commits count toward the next release.
- No new commits since the last tag means no release.
- `1.0.0` is an explicit decision: run the workflow manually with `bump: major`.
- Runs are serialized (`concurrency: release`), so back-to-back merges get consecutive versions.
- The tag is created by the release step with `GITHUB_TOKEN`. Such tag pushes do not trigger workflows, so nothing runs twice. If any stage fails, no tag or release is created, and the next push includes those commits.

Manual runs (*Actions > release > Run workflow*): `bump: dry-run` (default) builds and uploads artifacts only, with version `0.0.0-ci.<run>`, no attestations and no release. `auto`, `patch`, `minor` and `major` release immediately from the selected commit.

| Stage | Output | Publishes? |
| --- | --- | --- |
| build | tests, `Tromba.<v>.nupkg`, NativeAOT `tromba-<v>-{linux,win}-{x64,arm64}` archives (Windows ones from the `windows-binaries` job; Linux ones against a glibc 2.27 sysroot), `SHA256SUMS` | no |
| self-scan | Tromba scans its own `src/` inventory with OSV + KEV, fails on high/critical/KEV, writes `tromba-<v>.self-scan.json` and the CycloneDX SBOM `tromba-<v>.cdx.json` | no |
| attest | GitHub build-provenance attestation (SLSA v1, Sigstore) for the nupkg and archives; SBOM attestation for the nupkg | attestations only (public transparency log) |
| github-release | published release `vX.Y.Z` with all assets and generated notes (marked latest; pre-release for `-pre` tags); creates the tag | yes |
| packages | Scoop manifest `bucket/tromba.json` and Homebrew formula `Formula/tromba.rb` regenerated from `SHA256SUMS` and committed to `main` (stable versions only, never downgraded); winget manifests as an artifact | commit to `main` |
| winget | `wingetcreate submit` opens a PR on `microsoft/winget-pkgs`; skipped while an earlier `mpsoares.Tromba` PR there is still open | only if `vars.WINGET_PUBLISH == 'true'` |
| nuget | `dotnet nuget push` via NuGet.org trusted publishing (OIDC, 1 h key, no stored API key) | only if `vars.NUGET_PUBLISH == 'true'` |
| container | `ghcr.io/mpsoares/tromba:<v>` and `:<major>.<minor>`, linux/amd64+arm64, BuildKit provenance (`mode=max`) and SBOM, plus a GitHub attestation pushed to the registry | only if `vars.CONTAINER_PUBLISH == 'true'` |

The computed version is passed as `-p:Version`, and `tromba --version`, the report's `toolVersion` and the package version all follow it. Local builds report the `<Version>` in `Directory.Build.props`.

## One-time setup (owner)

1. NuGet.org: reserve/own the `Tromba` package id; *Trusted Publishing* > add policy: owner `mpsoares`, repository `tromba`, workflow `release.yml`, environment `nuget-org`.
2. GitHub > Settings > Environments > `nuget-org`: required reviewer (every push becomes an approval). Deployment branches and tags: allow branch `main` (automatic releases) and tags `v*` (manual tags). A tag-only rule blocks the automatic releases.
3. Secret `NUGET_USER` (NuGet.org profile name, not email) in that environment.
4. Variables: `NUGET_PUBLISH=true`, `CONTAINER_PUBLISH=true` when each channel should go live.
5. After the first container push: ghcr package visibility (user-owned packages start private).

## Package managers

[`ci/package-manifests.sh`](../ci/package-manifests.sh) writes every manifest from a release's version and `SHA256SUMS`; a platform appears once the release ships its archive.

| Channel | Source of truth | Update path | Owner setup |
| --- | --- | --- | --- |
| Scoop | `bucket/tromba.json` in this repository (the repository is the bucket) | `packages` job commits it on each stable release | none |
| Homebrew | `Formula/tromba.rb` in this repository (tapped by URL) | `packages` job commits it on each stable release | none |
| winget | `mpsoares.Tromba` in `microsoft/winget-pkgs` | `winget` job runs `wingetcreate submit` with the generated manifests (`winget-manifests` artifact) | see below |

The `packages` commit is `chore(packaging): ... [skip release]`, pushed with `GITHUB_TOKEN` (no workflow runs on it). If `main` gets branch protection, allow `github-actions[bot]` to push or the job fails after the release is already published; the release itself is unaffected.

### winget one-time setup (owner)

1. Classic PAT with `public_repo` scope on the account that will own the winget-pkgs fork. Fine-grained tokens cannot open the cross-fork PR.
2. Repository secret `WINGET_TOKEN` = that PAT; repository variable `WINGET_PUBLISH=true`.
3. The first PR adds a new package: sign the Microsoft CLA when the bot asks, and expect manual moderation (days). Later versions are validated automatically and usually merge within hours.
4. Set the secret and variable before the next merge to `main`: that release's `winget` job submits the first version. Nothing earlier needs to be submitted.
5. While any `mpsoares.Tromba` PR is open on `microsoft/winget-pkgs`, the `winget` job skips its version (job summary says which PR). The first release after that PR merges submits its own version; nothing is queued.

Validate or install a release's winget manifests locally from its run's artifact (local manifests need `winget settings --enable LocalManifestFiles` once, as administrator):

```
gh run download <run-id> -R mpsoares/tromba -n winget-manifests -D %TEMP%\tromba-winget && winget validate %TEMP%\tromba-winget && winget install --manifest %TEMP%\tromba-winget
```

### Verify manifests locally

```
scoop bucket add tromba https://github.com/mpsoares/tromba && scoop install tromba/tromba && tromba --version
```

```
brew tap mpsoares/tromba https://github.com/mpsoares/tromba && brew install mpsoares/tromba/tromba && brew test mpsoares/tromba/tromba
```

## Cut a release

Merge to `main`. To force a bump without a matching commit, or to release from a manual run:

```
gh workflow run release.yml -R mpsoares/tromba -f bump=minor
```

Dry run:

```
gh workflow run release.yml -R mpsoares/tromba
```

## Verify artifacts

```
gh attestation verify tromba-X.Y.Z-win-x64.zip --repo mpsoares/tromba
```

```
gh attestation verify oci://ghcr.io/mpsoares/tromba:X.Y.Z --repo mpsoares/tromba
```

```
docker buildx imagetools inspect ghcr.io/mpsoares/tromba:X.Y.Z --format "{{ json .SBOM }}"
```

## SBOM scope

- `tromba-<v>.cdx.json` describes Tromba's NuGet inventory (zero runtime package dependencies today). It does not enumerate the .NET runtime embedded in self-contained binaries.
- The image SBOM (BuildKit/Syft) covers the chiseled base image packages and the binary.

## Internal feed (Azure Artifacts)

Until NuGet.org is enabled, [`ci/azure-pipelines/publish-to-azure-artifacts.yml`](../ci/azure-pipelines/publish-to-azure-artifacts.yml) builds, tests and pushes the tool package to an internal feed; consumers set `toolFeed` in the scan template.
