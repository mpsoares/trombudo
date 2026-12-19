# Site

Source of <https://mpsoares.github.io/tromba>: a landing page plus the repository docs rendered as HTML. `.github/workflows/pages.yml` builds and deploys it on every push to `main` that touches `docs/`, `README.md`, `site/`, `assets/brand/` or the CLI.

| Path | Content |
| --- | --- |
| `build.mjs` | the generator: `README.md` + `docs/*.md` (navigation in `NAV`), CLI reference from `--help`, samples page, landing page. Fails on broken internal links. |
| `src/` | landing page body (`index.html`), stylesheet, the small script for copy buttons and tabs |
| `demo/` | the demo workspace every screenshot and sample is produced from: `shop/` (.NET + npm), `org/` (more repositories for the dashboard), `advisories/` (real OSV records for those packages, so captures are offline and repeatable) |
| `capture/` | `capture.sh` regenerates `assets/screens/` and `samples/`: drives the real binary in a pseudo-terminal, renders the output with xterm.js and screenshots reports with Playwright |
| `assets/screens/`, `samples/` | generated, committed |

Docs live in `docs/`; the site only renders them. Write links between docs as relative `.md` links and images as paths into the repository (`../site/assets/screens/x.png`): both work on GitHub and are rewritten for the site.

## Build locally

```
cd site && npm ci && node build.mjs
```

Open `site/_site/index.html`. Without `--help-dir` the CLI reference page shows a placeholder; the workflow passes the real help text.

## Regenerate screenshots and samples

After UI or report changes (needs the .NET 10 SDK, Node, Python 3 and Playwright with Chromium, on Linux):

```
site/capture/capture.sh
```

To refresh the advisory snapshot after changing demo dependencies, replace `demo/advisories/{nuget,npm}` with the OSV records (from `https://osv-vulnerabilities.storage.googleapis.com/<NuGet|npm>/all.zip`) that match the demo's package versions.
