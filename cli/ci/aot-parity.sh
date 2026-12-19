#!/usr/bin/env bash
# Differential check: runs the same offline scenarios through a reference build (JIT, framework-dependent) and a
# candidate build (trimmed and/or NativeAOT) and fails if any output or exit code differs.
#
#   ci/aot-parity.sh <reference-cmd> <candidate-cmd> [<candidate-cmd>...]
#   ci/aot-parity.sh "dotnet out/jit/tromba.dll" out/aot/tromba out/trim/tromba
#   PARITY_KEEP=<dir> keeps every scenario's output (for CI artifacts / debugging).
#
# Needs: bash, jq, the .NET SDK (to build the reachability sample app) and access to api.nuget.org (one restore).
# Scan timestamps and durations are masked; everything else must match byte for byte.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: $0 <reference-cmd> <candidate-cmd>..." >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
root=$(mktemp -d)
if command -v cygpath >/dev/null; then
  # Git Bash on Windows: hand native executables C:/... paths and stop MSYS from rewriting arguments.
  repo=$(cygpath -m "$repo"); root=$(cygpath -m "$root"); export MSYS_NO_PATHCONV=1
fi
fixtures="$repo/tests/Tromba.Tests/Fixtures"
trap 'if [ -n "${PARITY_KEEP:-}" ]; then mkdir -p "$PARITY_KEEP" && cp -r "$root"/. "$PARITY_KEEP"/; fi; rm -rf "$root"' EXIT
export NO_COLOR=1 TROMBA_NO_CACHE=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

# Scenarios run from a scratch directory, so make every existing relative path in the commands absolute
# ("dotnet out/jit/tromba.dll" -> "dotnet /abs/out/jit/tromba.dll").
absolutize() {
  local w out=()
  for w in $1; do
    if [ -e "$w" ] && [ "${w#/}" = "$w" ]; then
      w="$(cd "$(dirname "$w")" && pwd)/$(basename "$w")"
      command -v cygpath >/dev/null && w=$(cygpath -m "$w")
    fi
    out+=("$w")
  done
  echo "${out[*]}"
}
cmds=()
for c in "$@"; do cmds+=("$(absolutize "$c")"); done
set -- "${cmds[@]}"

# --- reachability sample: a real built app over a real NuGet package, plus an npm source tree -------------------
sample="$root/sample"
mkdir -p "$sample/app" "$sample/advisories" "$sample/web/src"
cat > "$sample/app/App.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><NuGetAudit>false</NuGetAudit></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
    <PackageReference Include="Humanizer.Core" Version="2.14.1" />
  </ItemGroup>
</Project>
EOF
cat > "$sample/app/Program.cs" <<'EOF'
var o = Newtonsoft.Json.JsonConvert.DeserializeObject<int[]>("[1,2]");
System.Console.WriteLine(o!.Length);
EOF
dotnet build "$sample/app" -c Release -v q -nologo >/dev/null
osv() { # id package ecosystem symbol...
  local id=$1 pkg=$2 eco=$3; shift 3
  local syms; syms=$(printf '%s\n' "$@" | jq -R . | jq -sc 'map(select(length>0))')
  jq -n --arg id "$id" --arg pkg "$pkg" --arg eco "$eco" --argjson syms "$syms" '{
    id:$id, modified:"2024-01-01T00:00:00Z", summary:$id,
    severity:[{type:"CVSS_V3", score:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
    affected:[{package:{ecosystem:$eco, name:$pkg},
               ranges:[{type:(if $eco=="npm" then "SEMVER" else "ECOSYSTEM" end), events:[{introduced:"0"},{fixed:"99.0.0"}]}]}
              + (if ($syms|length)>0 then {ecosystem_specific:{affected_functions:$syms}} else {} end)]}' > "$sample/advisories/$id.json"
}
osv ADV-NJ-REACHED Newtonsoft.Json NuGet Newtonsoft.Json.JsonConvert.DeserializeObject
osv ADV-NJ-UNUSED Newtonsoft.Json NuGet Newtonsoft.Json.Linq.JToken.Parse
osv ADV-NJ-PKG Newtonsoft.Json NuGet
osv GHSA-5crp-9r3c-p9vr Newtonsoft.Json NuGet # no symbols in the record: exercises the built-in symbol map
osv ADV-HUMANIZER Humanizer.Core NuGet
osv ADV-LODASH lodash npm template
osv ADV-MS ms npm
cp "$fixtures/mixed/web/package.json" "$fixtures/mixed/web/package-lock.json" "$sample/web/"
printf "import { template } from 'lodash';\nexport const t = template('<%%= x %%>');\n" > "$sample/web/src/index.js"
echo '{"ADV-HUMANIZER": {"package": "Humanizer.Core", "symbols": ["Humanizer.StringHumanizeExtensions.Humanize"]}}' > "$sample/symbols.json"

# --- scenarios ---------------------------------------------------------------------------------------------------
run_all() { # <cmd> <dest>: fixed work/out paths so absolute paths in outputs match across builds
  local cmd=$1 out="$root/out" work="$root/work" n=0
  rm -rf "$out" && mkdir -p "$out"
  rm -rf "$work" && cp -r "$fixtures/mixed" "$work" && cp -r "$sample" "$work/sample"
  run() { n=$((n + 1)); local f; f=$(printf '%s/%02d' "$out" "$n")
    (cd "$work" && set +e; $cmd "$@" >"$f.out" 2>"$f.err"; echo "exit=$? :: $*" >"$f.code"); }
  local src="local:$fixtures/advisories"
  for fmt in table json markdown action-md pr-comment html sarif csv cyclonedx-json; do
    run scan . --source "$src" --format "$fmt" --fail-on high --no-color --view detailed --show-coverage all
  done
  run scan . --source "$src" --format json --output "$out/report.json" --emit sarif="$out/report.sarif" --emit html="$out/report.html"
  printf 'suppressions:\n  - id: CVE-2021-23337\n    reason: parity\n    expires: "2099-01-01"\n' > "$out/suppressions.yaml"
  printf 'suppressions_file: suppressions.yaml\n' > "$out/audit.yaml"
  run scan . --source "$src" --config "$out/audit.yaml" --format suppressions-html --html-interactive --emit html="$out/interactive.html"
  run licenses web --format html --html-interactive
  printf 'licenses:\n  overrides_file: catalog.yaml\n  fail_on: [proprietary]\n' > "$out/curation.yaml"
  printf 'tiers:\n  LicenseRef-Parity: proprietary\noverrides:\n  - package: "npm:left-*"\n    license: LicenseRef-Parity\n    reason: parity\n' > "$out/catalog.yaml"
  run licenses web --config "$out/curation.yaml" --format json --emit html="$out/curation.html" --html-interactive
  run licenses web --config "$out/curation.yaml" --suggest-overrides
  run scan . --source "$src" --format pr-comment --baseline "$out/report.json"
  run scan web --source "$src" --severity critical --format pr-comment --emit full:json="$out/baseline.json"
  run scan web --source "$src" --format json --baseline "$out/baseline.json" --fail-on-new-only
  run scan . --source "$src" --split-by service --output-dir "$out/split-md"
  run scan . --source "$src" --format html --split-by package --output-dir "$out/split-html"
  run scan . --source "$src" --group-by package --sort severity --min-severity medium --prod-only --no-color
  run scan . --source "$src" --ecosystem nuget --exclude-package 'npm:*' --format json --fail-on-unknown
  run scan . --source "$src" --deny-license MIT --format json
  run init . -o "$out/config.yaml"
  run scan . --source "$src" --config "$out/config.yaml" --format json
  run cache info --cache-dir "$out/cache" --format json
  run fix . --source "$src" --json
  run fix . --source "$src" --max-upgrade major
  run scan sample --source "local:$sample/advisories" --reachability --format json --fail-on none
  run scan sample --source "local:$sample/advisories" --reachability --reachability-symbols "$sample/symbols.json" --sort reachability --no-color --fail-on none
  run scan sample --source "local:$sample/advisories" --hide-unreachable --ignore-unreachable-in-policy --format sarif
  mkdir -p "$work/org/a" "$work/org/b" && cp -r "$work/web" "$work/org/a/" && cp -r "$work/src" "$work/org/b/"
  run org org --output-dir "$out/org" --source "$src" --fail-on none
  run --help
  run scan --help
  # Exercise feed JSON and incomplete coverage without any credentials or network.
  unset TROMBA_NUGET_FEED TROMBA_NPM_FEED TROMBA_NUGET_TOKEN TROMBA_NPM_TOKEN
  run feeds check web --json
  run scan web --source "$src" --check-feeds --format json --emit feeds-csv="$out/feeds.csv"
  run doctor --help
  # doctor always probes endpoints and checks for updates: a refusing proxy keeps it offline and deterministic.
  https_proxy=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 no_proxy= NO_PROXY= run doctor . --json
  run doctor --trivy --trivy-path "$root/nonexistent-trivy" --json
  mv "$out" "$2"
}

mask() { # timestamps, durations, temp paths
  find "$1" -type f -print0 | xargs -0 sed -i -E \
    -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z/<ts>/g' \
    -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}( UTC)?/<ts>/g' \
    -e 's/"(durationMs|elapsedMs|durationSeconds)": ?[0-9.]+/"\1":0/g' \
    -e 's/urn:uuid:[0-9a-f-]{36}/urn:uuid:<uuid>/g' \
    -e 's/\([0-9]+\.[0-9]+s\)/(<dur>)/g' \
    -e 's/[0-9]+(\.[0-9]+)?(ms| s)\b/<dur>/g'
}

run_all "$1" "$root/ref"
mask "$root/ref"
if ! grep -q '"reachable"' "$root"/ref/*.out; then
  echo "reference build produced no 'reachable' verdict; sample is broken. Reachability scenario output:" >&2
  for f in "$root"/ref/*.code; do grep -q -- '--reachability --format json' "$f" || continue
    cat "$f" >&2; head -c 4000 "${f%.code}.out" >&2; echo >&2; head -c 2000 "${f%.code}.err" >&2
  done
  ls -R "$root/sample" | head -60 >&2
  exit 1
fi
status=0
shift
for cand in "$@"; do
  name=$(basename "${cand%% *}")-$RANDOM
  run_all "$cand" "$root/$name"
  mask "$root/$name"
  if diff -r "$root/ref" "$root/$name" >"$root/$name.diff"; then
    echo "PASS  $cand  ($(ls "$root/ref"/*.code | wc -l) scenarios identical to reference)"
  else
    echo "FAIL  $cand differs from reference:" >&2
    head -200 "$root/$name.diff" >&2
    status=1
  fi
done
exit $status
