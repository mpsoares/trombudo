#!/usr/bin/env bash
# Regenerates site/assets/screens/*.png and site/samples/ from the demo workspace in site/demo.
# Needs: .NET 10 SDK, Node 20+, Python 3, Playwright with Chromium (npm i -g playwright && npx playwright install chromium),
# and network access to api.nuget.org, registry.npmjs.org and fonts.googleapis.com (restore + screenshot font).
# Advisories come from the committed OSV snapshot in site/demo/advisories, so scans are offline and repeatable.
# usage: site/capture/capture.sh            (WORK=/tmp/demo by default; it is wiped)
# The binary is stamped with VERSION (default: the latest vX.Y.Z tag), so samples show a released version.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITE="$(dirname "$HERE")"
REPO="$(dirname "$SITE")"
WORK="${WORK:-/tmp/demo}"
OUT="$SITE/assets/screens"
SAMPLES="$SITE/samples"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 TROMBA_NO_CACHE=1
unset NO_COLOR

rm -rf "$WORK" && mkdir -p "$WORK/bin" "$WORK/vt" "$WORK/repos"
(cd "$HERE" && npm ci --no-audit --no-fund --silent)

VERSION="${VERSION:-$(git -C "$REPO" describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null | sed 's/^v//')}"
echo "== build tromba ${VERSION:-(no tag found: project default version)}"
dotnet publish "$REPO/src/Tromba.Cli" -c Release -o "$WORK/bin" --nologo -v quiet -p:PublishAot=false ${VERSION:+-p:Version="$VERSION"} >/dev/null
T="$WORK/bin/tromba"
ADV="$WORK/osv-snapshot"
cp -r "$SITE/demo/advisories" "$ADV"

echo "== demo workspace"
cp -r "$SITE/demo/shop" "$WORK/repos/shop"
for r in billing storefront docs-site; do cp -r "$SITE/demo/org/$r" "$WORK/repos/$r"; done
restore() { find "$1" -name '*.csproj' -print0 | xargs -0 -r -n1 dotnet restore --nologo -v quiet >/dev/null; }
restore "$WORK/repos/shop"; restore "$WORK/repos/billing"

drive() { # drive <name> <cols> <rows> <script-json> <cwd> -- cmd...
  local name="$1" cols="$2" rows="$3" script="$4" cwd="$5"; shift 6
  printf '%s' "$script" > "$WORK/vt/$name.json"
  (cd "$cwd" && python3 -I "$HERE/pty-drive.py" "$cols" "$rows" "$WORK/vt/$name.json" "$WORK/vt" -- "$@")
}

SHOP="$WORK/repos/shop"
echo "== terminal captures"
drive cli 124 60 '[{"wait":4,"snap":"cli-table"}]' "$SHOP" -- \
  "$T" scan . --no-tui --source "local:$ADV" --view compact --limit 14 --max-width 122
drive fix 124 120 '[{"wait":4,"snap":"fix-dry-run"}]' "$SHOP" -- \
  "$T" fix . --source "local:$ADV"
drive tui 128 36 '[
  {"wait":2.5,"snap":"tui-config"},
  {"keys":"\r","wait":4,"snap":"tui-results"},
  {"keys":"\u001b[B\r","wait":1,"snap":"tui-detail"},
  {"keys":"\u001b\u001b[By","wait":1,"snap":"tui-why"},
  {"keys":"\u001b","wait":0.5},
  {"keys":"/axios\r","wait":1,"snap":"tui-search"},
  {"keys":"x3","wait":1,"snap":"tui-licenses"},
  {"keys":"?","wait":1,"snap":"tui-help"}
]' "$SHOP" -- "$T" tui . --source "local:$ADV" --licenses

cat > "$WORK/vt/jobs.json" <<JSON
[
  {"vt":"$WORK/vt/cli-table.vt","cols":124,"rows":60,"showRows":40,"out":"$OUT/cli-table.png","title":"tromba scan . --view compact"},
  {"vt":"$WORK/vt/fix-dry-run.vt","cols":124,"rows":120,"showRows":44,"out":"$OUT/fix-dry-run.png","title":"tromba fix ."},
  {"vt":"$WORK/vt/tui-config.vt","cols":128,"rows":36,"out":"$OUT/tui-config.png","title":"tromba"},
  {"vt":"$WORK/vt/tui-results.vt","cols":128,"rows":36,"out":"$OUT/tui-results.png","title":"tromba"},
  {"vt":"$WORK/vt/tui-detail.vt","cols":128,"rows":36,"out":"$OUT/tui-detail.png","title":"tromba"},
  {"vt":"$WORK/vt/tui-why.vt","cols":128,"rows":36,"out":"$OUT/tui-why.png","title":"tromba — dependency paths (why)"},
  {"vt":"$WORK/vt/tui-search.vt","cols":128,"rows":36,"out":"$OUT/tui-search.png","title":"tromba"},
  {"vt":"$WORK/vt/tui-licenses.vt","cols":128,"rows":36,"out":"$OUT/tui-licenses.png","title":"tromba"},
  {"vt":"$WORK/vt/tui-help.vt","cols":128,"rows":36,"out":"$OUT/tui-help.png","title":"tromba"}
]
JSON
node "$HERE/render-vt.js" "$WORK/vt/jobs.json"

echo "== reports"
rm -rf "$SAMPLES" && mkdir -p "$SAMPLES"
(cd "$SHOP" && "$T" scan . --no-tui --source "local:$ADV" --licenses --html-interactive \
  --format html --output "$SAMPLES/report.html" \
  --emit action-md="$SAMPLES/action-plan.md" --emit sarif="$SAMPLES/report.sarif" \
  --emit json="$SAMPLES/report.json" --emit cyclonedx-json="$SAMPLES/sbom.cdx.json" || [ $? -eq 1 ])
(cd "$SHOP" && "$T" licenses . --format html --html-interactive --output "$SAMPLES/licenses.html" \
  --emit notices="$SAMPLES/THIRD-PARTY-NOTICES.txt" || [ $? -eq 1 ])

echo "== suppression register"
cp -r "$SHOP" "$WORK/repos-suppressed"
SOON_DATE="$(date -u -d '+14 days' '+%Y-%m-%d' 2>/dev/null || python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=14)).strftime("%Y-%m-%d"))')"
mkdir -p "$WORK/repos-suppressed/.tromba"
cat > "$WORK/repos-suppressed/.tromba/suppressions.yaml" <<YAML
suppressions:
  - id: CVE-2023-28155
    package: npm:request
    kind: risk-accepted
    reason: "No fixed version; replacement tracked in SHOP-142"
    author: "platform-team@example.com"
    expires: "2027-03-31"
  - id: GHSA-5crp-9r3c-p9vr
    package: nuget:Newtonsoft.Json
    kind: mitigated
    reason: "MaxDepth configured on JsonSerializerSettings pending upgrade"
    author: "api-team@example.com"
    expires: "$SOON_DATE"
  - id: CVE-2021-23337
    package: npm:lodash
    kind: risk-accepted
    reason: "Legacy storefront helper scheduled for removal"
    author: "web-team@example.com"
    expires: "2025-12-31"
  - id: CVE-2020-9999
    package: nuget:Legacy.XmlParser
    kind: not-affected
    reason: "Old package removed after migration"
    author: "platform-team@example.com"
    expires: "2027-06-30"
YAML
(cd "$WORK/repos-suppressed" && "$T" scan . --no-tui --source "local:$ADV" --html-interactive \
  --format suppressions-html --output "$SAMPLES/suppressions.html" || [ $? -eq 1 ])

echo "== PR comment against a baseline (a branch that upgrades lodash and express)"
cp -r "$SHOP" "$WORK/repos-pr-shop"
(cd "$WORK/repos-pr-shop/web" && npm pkg set dependencies.lodash=4.18.0 dependencies.express=4.21.2 && npm install --package-lock-only --ignore-scripts --no-audit --no-fund --silent)
(cd "$WORK/repos-pr-shop" && "$T" scan . --no-tui --source "local:$ADV" --baseline "$SAMPLES/report.json" --format pr-comment --output "$SAMPLES/pr-comment.md" || [ $? -eq 1 ])

echo "== org dashboard (three runs so the trend has history)"
ORG="$WORK/org-report"
org() { "$T" org "$WORK/repos" --output-dir "$ORG" --source "local:$ADV" >/dev/null || [ $? -eq 1 ]; }
org; sleep 1
# run 2: billing upgrades Newtonsoft.Json and SqlClient
sed -i 's/"Newtonsoft.Json" Version="12.0.1"/"Newtonsoft.Json" Version="13.0.3"/; s/"Microsoft.Data.SqlClient" Version="5.1.0"/"Microsoft.Data.SqlClient" Version="5.1.3"/' "$WORK/repos/billing/src/Billing/Billing.csproj"
restore "$WORK/repos/billing"; org; sleep 1
# run 3: storefront upgrades lodash and express
(cd "$WORK/repos/storefront" && npm pkg set dependencies.lodash=4.18.0 dependencies.express=4.21.2 && npm install --package-lock-only --ignore-scripts --no-audit --no-fund --silent)
org
mkdir -p "$SAMPLES/org" && cp -r "$ORG/index.html" "$ORG/repos" "$SAMPLES/org/"
find "$SAMPLES/org/repos" -name '*.json' -delete

cat > "$WORK/pages.json" <<JSON
[
  {"html":"$SAMPLES/report.html","out":"$OUT/html-report.png","width":1280,"height":900},
  {"html":"$SAMPLES/licenses.html","out":"$OUT/licenses-html.png","width":1280,"height":900},
  {"html":"$SAMPLES/suppressions.html","out":"$OUT/suppressions-html.png","width":1280,"height":900},
  {"html":"$SAMPLES/org/index.html","out":"$OUT/org-dashboard.png","width":1280,"height":900}
]
JSON
node "$HERE/shoot-pages.js" "$WORK/pages.json"
echo "done: $OUT, $SAMPLES"
