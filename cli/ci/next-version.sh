#!/usr/bin/env bash
# Decides the version (and whether to release) for release.yml. Prints key=value lines for $GITHUB_OUTPUT:
#   version=0.4.2  tag=v0.4.2  release=true|false  reason=<text>
#
# Inputs (environment):
#   EVENT     push | workflow_dispatch
#   REF_TYPE  branch | tag
#   REF_NAME  e.g. main or v0.4.2
#   BUMP      workflow_dispatch input: dry-run (default) | auto | patch | minor | major
#   RUN_NUMBER  used for dry-run versions (0.0.0-ci.N)
#
# Versioning (SemVer from the latest stable vX.Y.Z tag reachable from HEAD, Conventional Commits since it):
#   breaking change ("type!:" subject or "BREAKING CHANGE" footer) -> major, but minor while the version is 0.x
#   feat: / feat(scope):                                            -> minor
#   anything else                                                   -> patch
# A push whose head commit says [skip release], or with no commits since the last tag, does not release.
set -euo pipefail

out() { printf '%s\n' "$@"; }
semver='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'

if [ "${REF_TYPE:-}" = "tag" ]; then
  v="${REF_NAME#v}"
  printf '%s' "$v" | grep -Eq "$semver" || { echo "::error::not a SemVer tag: $REF_NAME" >&2; exit 1; }
  out "version=$v" "tag=$REF_NAME" "release=true" "reason=tag push"
  exit 0
fi

bump=${BUMP:-}
if [ "${EVENT:-}" = "workflow_dispatch" ] && { [ -z "$bump" ] || [ "$bump" = "dry-run" ]; }; then
  out "version=0.0.0-ci.${RUN_NUMBER:-0}" "tag=" "release=false" "reason=dry run"
  exit 0
fi

last=$(git tag --list 'v[0-9]*' --merged HEAD --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || true)
if [ -n "$(git tag --points-at HEAD --list 'v[0-9]*')" ]; then
  out "version=0.0.0-ci.${RUN_NUMBER:-0}" "tag=" "release=false" "reason=HEAD is already tagged"
  exit 0
fi
if [ "${EVENT:-}" = "push" ] && git log -1 --format=%B HEAD | grep -qiF '[skip release]'; then
  out "version=0.0.0-ci.${RUN_NUMBER:-0}" "tag=" "release=false" "reason=[skip release] in head commit"
  exit 0
fi

if [ -n "$last" ]; then
  range="$last..HEAD"
  IFS=. read -r major minor patch <<<"${last#v}"
else
  range="HEAD"
  major=0 minor=0 patch=0
fi
if [ "$(git rev-list --count "$range")" = "0" ]; then
  out "version=0.0.0-ci.${RUN_NUMBER:-0}" "tag=" "release=false" "reason=no commits since $last"
  exit 0
fi

if [ -z "$bump" ] || [ "$bump" = "auto" ]; then
  msgs=$(git log --format='%B%n--END--' "$range")
  if printf '%s\n' "$msgs" | grep -Eq '^[a-z]+(\([^)]*\))?!:|^BREAKING[ -]CHANGE:'; then
    bump=major
  elif printf '%s\n' "$msgs" | grep -Eq '^feat(\([^)]*\))?:'; then
    bump=minor
  else
    bump=patch
  fi
fi
# Pre-1.0: a breaking change bumps the minor version (0.x semantics); 1.0.0 is an explicit decision (BUMP=major from 0.x).
if [ "$bump" = "major" ] && [ "$major" = "0" ] && [ "${BUMP:-auto}" = "auto" ]; then bump=minor; fi
case "$bump" in
  major) major=$((major + 1)); minor=0; patch=0 ;;
  minor) minor=$((minor + 1)); patch=0 ;;
  patch) patch=$((patch + 1)) ;;
  *) echo "::error::unknown bump: $bump" >&2; exit 1 ;;
esac
v="$major.$minor.$patch"
out "version=$v" "tag=v$v" "release=true" "reason=$bump bump since ${last:-start of history}"
