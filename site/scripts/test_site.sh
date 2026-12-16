#!/usr/bin/env bash
#
# Regression tests for site/scripts/build_site.sh and site/scripts/publish_site.sh.
#
# The publish flow is exercised against scratch bare repositories, so nothing
# touches GitHub. Each case pins a defect found in review (PR #29) or a
# behaviour the site depends on.
#
# Usage:
#   site/scripts/test_site.sh            # all cases
#   site/scripts/test_site.sh bootstrap  # only cases whose name matches
#
# Needs Go (a program is built once and reused as a stand-in binary) and git.
# The suite itself is tested: it is run by the "Test" workflow too.
set -euo pipefail

readonly REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly BUILD="${REPO_ROOT}/site/scripts/build_site.sh"
readonly PUBLISH="${REPO_ROOT}/site/scripts/publish_site.sh"
readonly FILTER="${1:-}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

failures=0
pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
# Deliberately outside "set -e": a failing check must not abort the suite.
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi || true; }

# A usable program is needed; build once, reuse it as the stand-in binary for
# every release (these tests are about the publishing logic, not the WASM code).
"${BUILD}" --out "${work}/prog" v0.0.1-demo >/dev/null || { echo "cannot build a program"; exit 1; }
program="$(mktemp)"
cp "${work}/prog/app.wasm" "${program}"

# release_tree DIR VERSION -> a build tree for VERSION holding the stand-in
# binary; prints DIR. Call it in a command substitution: it runs a subshell.
release_tree() {
  local dest="$1" v="$2"
  mkdir -p "${dest}/${v}"
  cp "${program}" "${dest}/${v}/app.wasm"
  "${BUILD}" --no-build --out "${dest}" "${v}" >/dev/null
  printf '%s' "${dest}"
}

# seed BRANCH_REPO VERSION... -> a gh-pages branch holding those versions
seed() {
  local repo="$1" stage
  stage="$(mktemp -d "${work}/seed.XXXXXX")"
  git -C "${stage}" init -q
  git -C "${stage}" checkout -q -B gh-pages
  for v in "${@:2}"; do
    mkdir -p "${stage}/${v}"
    cp "${program}" "${stage}/${v}/app.wasm"
  done
  git -C "${stage}" add -A
  git -C "${stage}" -c user.name=t -c user.email=t@t commit -q -m seed
  git -C "${stage}" push -q "${repo}" gh-pages
}

# published BRANCH_REPO DIR -> checkout gh-pages into DIR
published() {
  git clone -q "$1" "$2" && git -C "$2" checkout -q gh-pages
}

want() { [[ -z "${FILTER}" || "$1" == *"${FILTER}"* ]]; }

# record RESULT -> remembers a (non-fatal) assertion outcome; avoids `!` in
# eval strings, which reads "exit status 2" from a rejected signal as success.
record() {
  if eval "$2"; then
    pass "$1"
  else
    fail "$1"
    [[ -n "${3:-}" ]] && cat "$3" 2>/dev/null
  fi
}

# --- bootstrap: no gh-pages yet; --previous names a version that is not there -
if want bootstrap; then
  echo "== bootstrap (no gh-pages, --previous v0.0.1-demo)"
  repo="${work}/bootstrap.git"; git init -q --bare "${repo}"
  b1="$(release_tree "${work}/b1" v1.0.0)" || exit 1
  # The workflow's fixed list must not abort the first publish.
  if BAFFO_PAGES_REPOSITORY="${repo}" "${PUBLISH}" --version v1.0.0 \
       --previous v0.0.1-demo --out "${work}/b1" >"${work}/b1.log" 2>&1; then
    pass "publish succeeds (exit 0)"
  else
    fail "publish succeeds (exit 0)"; cat "${work}/b1.log"
  fi
  check "warns about the unknown previous version" "grep -q \"warning: 'v0.0.1-demo' is not published\" '${work}/b1.log'"
  check "gh-pages branch is created" "git ls-remote --exit-code --heads '${repo}' gh-pages >/dev/null 2>&1"
  published "${repo}" "${work}/b1-tree" >/dev/null 2>&1
  check "root carries the new build" "cmp -s '${program}' '${work}/b1-tree/app.wasm'"
  check "v1.0.0/ carries it too" "cmp -s '${program}' '${work}/b1-tree/v1.0.0/app.wasm'"
  check "manifest latest = v1.0.0" "grep -q '\"latest\": \"v1.0.0\"' '${work}/b1-tree/versions.json'"
fi

# --- older versions are the branch's binaries, never the new build ------------
if want carryover; then
  echo "== carryover (existing gh-pages: v0.0.1-demo, v1.0.0; publishing v1.1.0)"
  repo="${work}/carry.git"; git init -q --bare "${repo}"
  seed "${repo}" v0.0.1-demo v1.0.0
  c1="$(release_tree "${work}/c1" v1.1.0)" || exit 1
  if BAFFO_PAGES_REPOSITORY="${repo}" "${PUBLISH}" --version v1.1.0 \
       --previous "v0.0.1-demo v1.0.0" --out "${work}/c1" >"${work}/c1.log" 2>&1; then
    pass "publish succeeds"
  else
    fail "publish succeeds"; cat "${work}/c1.log"
  fi
  published "${repo}" "${work}/c1-tree" >/dev/null 2>&1
  check "v0.0.1-demo/app.wasm comes from the branch" "cmp -s '${program}' '${work}/c1-tree/v0.0.1-demo/app.wasm'"
  check "v1.0.0/app.wasm comes from the branch" "cmp -s '${program}' '${work}/c1-tree/v1.0.0/app.wasm'"
  check "the new build is not written under an old version" "cmp -s '${work}/prog/app.wasm' '${work}/c1-tree/v0.0.1-demo/app.wasm'"
  check "root carries the new build" "cmp -s '${work}/prog/app.wasm' '${work}/c1-tree/app.wasm'"
fi

# --- an explicit --previous never hides versions the branch holds -------------
if want union; then
  echo "== union (branch holds v1.0.0 and v1.1.0; workflow passes only v1.1.0)"
  repo="${work}/union.git"; git init -q --bare "${repo}"
  seed "${repo}" v1.0.0 v1.1.0
  u1="$(release_tree "${work}/u1" v1.2.0)" || exit 1
  BAFFO_PAGES_REPOSITORY="${repo}" "${PUBLISH}" --version v1.2.0 \
    --previous v1.1.0 --keep 5 --out "${work}/u1" >"${work}/u1.log" 2>&1
  published "${repo}" "${work}/u1-tree" >/dev/null 2>&1
  check "v1.0.0 is still on the branch" "[[ -d '${work}/u1-tree/v1.0.0' ]]"
  check "v1.0.0 is still listed in versions.json" \
    "python3 -c 'import json,sys; sys.exit(0 if \"v1.0.0\" in json.load(open(sys.argv[1]))[\"versions\"] else 1)' '${work}/u1-tree/versions.json'"
  check "v1.0.0 is still on the all-versions page" "grep -q 'v1.0.0/index.html' '${work}/u1-tree/versions/index.html'"
fi

# --- picker keeps only the latest --keep older versions ------------------------
if want keep; then
  echo "== keep (branch holds v1.0.0 v1.1.0 v1.2.0; --keep 2)"
  repo="${work}/keep.git"; git init -q --bare "${repo}"
  seed "${repo}" v1.0.0 v1.1.0 v1.2.0
  k1="$(release_tree "${work}/k1" v1.3.0)" || exit 1
  BAFFO_PAGES_REPOSITORY="${repo}" "${PUBLISH}" --version v1.3.0 \
    --keep 2 --out "${work}/k1" >"${work}/k1.log" 2>&1
  published "${repo}" "${work}/k1-tree" >/dev/null 2>&1
  check "publish succeeds" "grep -q 'published v1.3.0' '${work}/k1.log' || cat '${work}/k1.log' >&2"
  listed="$(python3 -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["versions"]))' "${work}/k1-tree/versions.json")"
  check "picker lists only v1.1.0 and v1.2.0" "[[ '${listed}' == 'v1.1.0 v1.2.0' ]]"
  check "all-versions page still lists all four" \
    "[[ \$(grep -cE '<li[ >]' '${work}/k1-tree/versions/index.html') -eq 4 ]]"
fi

# --- version validation is anchored, in both scripts --------------------------
if want validation; then
  echo "== validation (vX.Y.Z with an optional [A-Za-z0-9._-] identifier)"
  for v in v1.2.3 v0.0.1-demo; do
    if "${BUILD}" --out "${work}/validation" "${v}" >"${work}/validation.log" 2>&1; then
      pass "build accepts ${v}"
    else
      fail "build accepts ${v}"; cat "${work}/validation.log"
    fi
  done
  # Not tags: a prefix glued to other words, a path, markup, a short version.
  for v in v1.2.3rc/x 'v1.2.3<script>' v1.2; do
    accepts="'${BUILD}' --out '${work}/validation' '${v}' >'${work}/validation.log' 2>&1"
    record "build rejects ${v}" "! ${accepts}" "${work}/validation.log"
    accepts="'${PUBLISH}' --version '${v}' --out '${work}/validation' >'${work}/validation.log' 2>&1"
    record "publish rejects ${v}" "! ${accepts}" "${work}/validation.log"
  done
  # Anchoring: a suffix outside the allowed identifier is refused.
  accepts="'${BUILD}' --out '${work}/validation' 'v1.2.3<bad>' >'${work}/validation.log' 2>&1"
  record "build anchors the version expression" "! ${accepts}" "${work}/validation.log"
fi

# --- build output holds the release being cut, and nothing else ---------------
if want output; then
  echo "== output (only the release being cut)"
  check "no versions.json from build" "[[ ! -e '${work}/prog/versions.json' ]]"
  check "no versions/ index from build" "[[ ! -e '${work}/prog/versions/index.html' ]]"
  check "no login.html at the root from build" "[[ ! -e '${work}/prog/login.html' ]]"
  check "version directory holds login.html" "[[ -f '${work}/prog/v0.0.1-demo/login.html' ]]"
  record "build refuses a previous-version argument" \
    "! '${BUILD}' --no-build --out '${work}/prog' v1.2.3 v1.2.2 >/dev/null 2>&1"
fi

echo
if [[ ${failures} -eq 0 ]]; then
  echo "all checks passed"
else
  echo "${failures} check(s) failed"
  exit 1
fi
