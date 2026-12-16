#!/usr/bin/env bash
#
# Publish a freshly built site tree to the gh-pages branch, keeping every
# previously published version (carried over verbatim) and adding the new one.
#
# Usage:
#   site/scripts/publish_site.sh --version VERSION [--previous LIST] [--keep N]
#                                [--out DIR] [--no-push]
#
# VERSION    tag being released; it must already have been built into
#            DIR/VERSION/ by scripts/build_site.sh.
# --previous LIST
#            versions the site served before this tag, oldest first (e.g.
#            "v0.0.1-demo"). They only pin the ordering of the picker; every
#            version actually present on gh-pages is still carried over and
#            listed. Entries not on the branch (e.g. during bootstrapping) are
#            skipped with a warning, never invented.
# --keep N   how many of the older versions to list in the picker (default 2:
#            the latest plus two earlier). Older versions stay reachable via
#            the "all versions" page.
# --out DIR  built site tree (default dist/gh-pages).
# --no-push  do everything except the git push (dry run, for local testing).
#
# It runs inside actions/checkout (which limits the transient GITHUB_TOKEN to
# the triggering branch), so the gh-pages branch is read over authenticated
# HTTPS and the push goes to the checkout's origin remote.
#
# Produces, at the root of the published tree:
#
#   index.html  app.wasm  wasm_exec.js  style.css  favicon.ico   the new release
#   VERSION/                     the new release, self-contained
#   <older version>/             carried over byte-identical from gh-pages
#   versions.json                { latest, versions } for the picker
#   versions/index.html          human-readable list of every version
#   .nojekyll
#
# Versions are never rebuilt from git history: old tags may not compile under
# the current Go, and only what GitHub Pages serves is authoritative.
set -euo pipefail

readonly REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# A release tag: vX.Y.Z, optionally followed by an identifier made of
# [A-Za-z0-9._-] (e.g. v0.0.1-demo). Mirrors build_site.sh.
readonly VERSION_RE='^v[0-9]+\.[0-9]+\.[0-9]+([A-Za-z0-9._-]+)?$'

version=""
keep=2
out_dir="${REPO_ROOT}/dist/gh-pages"
push=1
previous_arg=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)  version="$2"; shift 2 ;;
    --previous) previous_arg="$2"; shift 2 ;;
    --keep)     keep="$2"; shift 2 ;;
    --out)      out_dir="$2"; shift 2 ;;
    --no-push)  push=0; shift ;;
    -h|--help)  sed -n '2,22p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *)          echo "error: unknown argument '$1'" >&2; exit 1 ;;
  esac
done

[[ -z "${version}" ]] && echo "error: --version is required" >&2 && exit 1
[[ "${version}" =~ ${VERSION_RE} ]] || { echo "error: '${version}' does not look like a version (vX.Y.Z)" >&2; exit 1; }
[[ -d "${out_dir}/${version}" ]] || { echo "error: ${out_dir}/${version} missing; run build_site.sh first" >&2; exit 1; }

repository="$(git -C "${REPO_ROOT}" config --get remote.origin.url)"
# BAFFO_PAGES_REPOSITORY exists so the publish can be exercised locally
# against a scratch remote; CI always derives it from the checkout.
repository="${BAFFO_PAGES_REPOSITORY:-$repository}"
if [[ "${repository}" =~ ^[A-Za-z][A-Za-z0-9+.-]*:// ]] \
   || [[ "${repository}" =~ ^[^/]+@[^/]+: ]] \
   || [[ "${repository}" == *github.com[:/]* ]]; then
  # A remote (git@github.com:owner/repo, https://host/owner/repo, ...):
  # read it over authenticated HTTPS and push to the checkout's origin.
  repository="${repository#git@github.com:}"
  repository="${repository#https://github.com/}"
  repository="${repository%.git}"
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    token_url="https://x-access-token:${GITHUB_TOKEN}@github.com/${repository}"
  else
    token_url="${repository}"
  fi
  remote="${BAFFO_PAGES_REMOTE:-origin}"
else
  # A local repository (used by the tests): read and write it in place.
  token_url="${repository}"
  remote="${repository}"
fi
publish_dir="${REPO_ROOT}/dist/gh-pages-publish"

echo "==> preparing gh-pages for ${version} (${repository})"

rm -rf "${publish_dir}"
mkdir -p "${publish_dir}"

# The publish repository always exists, even on a fresh repository: the branch
# is created by the push below (HEAD:gh-pages) when it does not exist yet.
git -C "${publish_dir}" init -q

# --- Discover: every version already published on gh-pages ---------------------
# Only directories that carry a built program are real versions; anything else
# that happens to look like vX.Y.Z on the branch is not one. The branch is the
# only source of the older versions' binaries.
published=()

if git ls-remote --exit-code --heads "${token_url}" gh-pages >/dev/null 2>&1; then
  git -C "${publish_dir}" fetch -q --depth 1 "${token_url}" gh-pages
  git -C "${publish_dir}" checkout -q -f FETCH_HEAD

  # Drop the latest-at-root copies and generated indexes: all regenerated below.
  rm -rf "${publish_dir}/index.html" "${publish_dir}/app.wasm" "${publish_dir}/wasm_exec.js" \
         "${publish_dir}/style.css" "${publish_dir}/favicon.ico" "${publish_dir}/versions.json" \
         "${publish_dir}/versions"

  while IFS= read -r been; do
    [[ "${been}" =~ ${VERSION_RE} ]] && [[ -f "${publish_dir}/${been}/app.wasm" ]] && published+=("${been}")
  done < <(ls -1 "${publish_dir}")

  # Versioned sort (v0.10.0 after v0.9.0), not plain lexical.
  if [[ ${#published[@]} -gt 1 ]]; then
    mapfile -t published < <(printf '%s\n' "${published[@]}" | sort -V)
  fi
else
  echo "==> gh-pages does not exist yet: this publish bootstraps it"
fi

# --- Order: the explicit list pins the picker, it never hides versions ---------
# (Copilot review #29 flagged that an explicit --previous dropped versions that
# were actually published; the branch listing is now always preserved.)
if [[ -n "${previous_arg}" ]]; then
  wanted=()
  read -r -a wanted <<< "${previous_arg}"
  older=()
  for been in "${wanted[@]}"; do
    [[ "${been}" =~ ${VERSION_RE} ]] || { echo "error: '${been}' does not look like a version (vX.Y.Z)" >&2; exit 1; }
    [[ "${been}" == "${version}" ]] && { echo "error: '${been}' is both current and previous" >&2; exit 1; }
    found=0
    for on_branch in "${published[@]}"; do
      [[ "${on_branch}" == "${been}" ]] && found=1
    done
    if [[ ${found} -eq 1 ]]; then
      older+=("${been}")
    else
      echo "warning: '${been}' is not published on gh-pages (yet); skipping it in the picker ordering" >&2
    fi
  done

  # Every version present on the branch is kept: pinned ones first (in the
  # given order), then whatever else the branch holds, oldest to newest.
  ordered=()
  for been in "${older[@]}"; do
    ordered+=("${been}")
  done
  for on_branch in "${published[@]}"; do
    [[ "${on_branch}" == "${version}" ]] && continue
    skip=0
    for been in "${ordered[@]}"; do
      [[ "${been}" == "${on_branch}" ]] && skip=1
    done
    [[ ${skip} -eq 0 ]] && ordered+=("${on_branch}")
  done
  published=("${ordered[@]}")
fi

for been in "${published[@]}"; do
  [[ "${been}" == "${version}" ]] && { echo "error: '${been}' is both current and previous" >&2; exit 1; }
done

echo "==> published versions carried over: ${published[*]:-none}"

# --- Compose: the new release on top of the versions the branch holds ----------
cp "${out_dir}/index.html" "${out_dir}/style.css" "${out_dir}/favicon.ico" \
   "${out_dir}/app.wasm" "${out_dir}/wasm_exec.js" "${out_dir}/.nojekyll" "${publish_dir}/"
cp -R "${out_dir}/${version}" "${publish_dir}/"

# Older versions are taken verbatim from the branch: the only authoritative
# source. build_site.sh never creates them, so there is nothing to overwrite.
for been in "${published[@]}"; do
  [[ -d "${publish_dir}/${been}" ]] || { echo "error: '${been}' has no directory in the publish tree" >&2; exit 1; }
  [[ -f "${publish_dir}/${been}/app.wasm" ]] || { echo "error: '${been}' has no app.wasm in the publish tree" >&2; exit 1; }
done

# --- Recompute the manifest from what the branch will actually contain ----------
versions=()
for been in "${published[@]}"; do
  [[ "${been}" == "${version}" ]] && continue
  [[ -d "${publish_dir}/${been}" ]] && versions+=("${been}")
done
versions+=("${version}")

# list = picker contents (oldest first, latest last), all = every version
last=$((${#versions[@]} - 1))
carried=("${versions[@]:0:${last}}")
if (( ${#carried[@]} <= keep )); then
  pick_versions=("${carried[@]}")
else
  pick_versions=("${carried[@]:$(( ${#carried[@]} - keep ))}")
fi

{
  printf '{\n  "latest": "%s",\n  "versions": [' "${version}"
  sep=""
  for v in "${pick_versions[@]}"; do
    [[ -z "${v}" ]] && continue
    printf '%s"%s"' "${sep}" "${v}"
    sep=", "
  done
  printf ']\n}\n'
} > "${publish_dir}/versions.json"

mkdir -p "${publish_dir}/versions"
{
  cat <<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <link rel="icon" href="../favicon.ico">
  <title>Baffo - all versions</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #1e1e1e; color: #d4d4d4; padding: 2rem; }
    h1 { color: #fff; }
    ol { line-height: 1.8; }
    a { color: #4ec9b0; }
    li.latest { font-weight: bold; }
  </style>
</head>
<body>
  <h1>Baffo - all versions</h1>
  <p><a href="../index.html">Open the latest version</a></p>
  <ol>
HTML
  for v in "${versions[@]}"; do
    class=""
    [[ "${v}" == "${version}" ]] && class=' class="latest"'
    printf '    <li%s><a href="../%s/index.html">%s</a></li>\n' "${class}" "${v}" "${v}"
  done
  cat <<'HTML'
  </ol>
</body>
</html>
HTML
} > "${publish_dir}/versions/index.html"

cat "${publish_dir}/versions.json"

# --- Push ----------------------------------------------------------------------
[[ ${push} -eq 0 ]] && echo "==> dry run: not pushing" && exit 0

# BAFFO_PAGES_REMOTE exists for local dry runs; CI pushes to the checkout's
# own origin (the transient GITHUB_TOKEN is scoped to this repository).
[[ "${token_url}" =~ ^[A-Za-z][A-Za-z0-9+.-]*:// ]] && remote="${BAFFO_PAGES_REMOTE:-origin}"

cd "${publish_dir}"
git add -A
git -c user.name="baffo-ci" -c user.email="baffo-ci@users.noreply.github.com" \
    commit -q -m "Publish ${version} to GitHub Pages"
# HEAD:gh-pages creates the branch on the first publish (no local gh-pages
# branch exists in this repository), and force-keeps the tree flat.
git push -q --force "${remote}" HEAD:gh-pages
echo "==> published ${version} to gh-pages"
