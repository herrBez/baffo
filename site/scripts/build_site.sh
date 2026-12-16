#!/usr/bin/env bash
#
# Build the Baffo WASM playground into a publish-ready GitHub Pages tree.
#
# Usage:
#   site/scripts/build_site.sh [--out DIR] [--no-build] VERSION [PREVIOUS_VERSION ...]
#
#   VERSION            the version being published (its tag name, e.g. v1.27.5)
#   PREVIOUS_VERSION   one or more already-published versions to carry over,
#                      e.g. v0.0.1-demo or v1.26.0
#   --out DIR          output directory (default: dist/gh-pages)
#   --no-build         reuse an existing binary instead of (re)building it:
#                      site/scripts/build_site.sh --no-build v1.27.5 v0.0.1-demo
#                      (reuses ${out}/VERSION/app.wasm or ${out}/app.wasm)
#
# Layout produced (the gh-pages branch root):
#
#   index.html                 latest version: the frontend from site/
#   style.css  favicon.ico     static assets
#   app.wasm   wasm_exec.js    compiled program of the latest version
#   versions.json              { latest, versions } manifest for the picker
#   .nojekyll                  do not run Jekyll (it would drop vX.Y.Z/ dots.. it is safe
#                              anyway, but this also skips a pointless build)
#   vX.Y.Z/                    one directory per published version
#     index.html               the frontend from site/ (assets are relative)
#     style.css  favicon.ico
#     app.wasm   wasm_exec.js
#     login.html               the page served from a version directory; it simply
#                              reloads vX.Y.Z/index.html - GitHub Pages serves
#                              index.html for the directory URL anyway.
#   versions/                  human-readable list of every published version
#
# Every asset reference in index.html is relative, so each version directory is
# self-contained.
set -euo pipefail

readonly REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly SITE_DIR="${REPO_ROOT}/site"

out_dir="${REPO_ROOT}/dist/gh-pages"
build=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)     out_dir="$2"; shift 2 ;;
    --no-build) build=0; shift ;;
    -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *)         break ;;
  esac
done

if [[ $# -lt 1 ]]; then
  echo "error: VERSION is required (e.g. $0 v1.27.5)" >&2
  exit 1
fi

version="$1"; shift
previous=("$@")

if [[ ! "${version}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+ ]]; then
  echo "error: version '${version}' does not look like a tag (vX.Y.Z)" >&2
  exit 1
fi

echo "==> publishing ${version} (previous: ${previous[*]:-none}) into ${out_dir}"

# A previous version may not be repeated, and cannot collide with the new one.
declare -A seen=()
for v in "${previous[@]}"; do
  [[ -n "${seen[$v]:-}" ]] && echo "error: version '${v}' listed twice" >&2 && exit 1
  seen[$v]=1
done
[[ -n "${seen[$version]:-}" ]] && echo "error: version '${version}' listed both as current and previous" >&2 && exit 1

# --- Stage: build the program -------------------------------------------------
stage="$(mktemp -d)"
trap 'rm -rf "${stage}"' EXIT

build_assets() {
  local dest="$1"
  local goroot wasm_exec

  goroot="$(go env GOROOT)"
  # Go 1.24+ ships it in GOROOT/lib/wasm; older releases used GOROOT/misc/wasm.
  # The copy must come from the toolchain that built app.wasm: an import-object
  # mismatch between the two breaks the page at runtime.
  wasm_exec="${goroot}/lib/wasm/wasm_exec.js"
  [[ -f "${wasm_exec}" ]] || wasm_exec="${goroot}/misc/wasm/wasm_exec.js"
  if [[ ! -f "${wasm_exec}" ]]; then
    echo "error: wasm_exec.js not found in ${goroot}: the toolchain in use is not a Go distribution." >&2
    echo "       go.mod pins 'toolchain go1.27.5', so install that exact distribution" >&2
    echo "       (in CI: actions/setup-go with go-version matching go.mod)." >&2
    exit 1
  fi

  mkdir -p "${dest}"
  cp "${SITE_DIR}/index.html" "${SITE_DIR}/style.css" "${SITE_DIR}/favicon.ico" "${dest}/"

  if [[ ${build} -eq 1 ]]; then
    echo "==> building app.wasm (${version})"
    ( cd "${REPO_ROOT}" && GOOS=js GOARCH=wasm CGO_ENABLED=0 \
      go build -trimpath -ldflags="-s -w -X main.Version=${version}" -o "${dest}/app.wasm" ./cmd/baffo )
  else
    # --no-build: reuse a binary already prepared in the output tree.
    if [[ -f "${out_dir}/${version}/app.wasm" ]]; then
      echo "==> reusing ${out_dir}/${version}/app.wasm"
      cp "${out_dir}/${version}/app.wasm" "${dest}/app.wasm"
    elif [[ -f "${out_dir}/app.wasm" ]]; then
      echo "==> reusing ${out_dir}/app.wasm"
      cp "${out_dir}/app.wasm" "${dest}/app.wasm"
    else
      echo "error: --no-build given but no app.wasm found in ${out_dir} or ${out_dir}/${version}" >&2
      exit 1
    fi
  fi

  cp "${wasm_exec}" "${dest}/wasm_exec.js"
  chmod u+w "${dest}/wasm_exec.js"
}

# Versioned directories are self-contained, so a version also gets its own copy
# of the frontend/assets and a bootstrap page that simply reloads index.html.
# GitHub Pages serves index.html for /vX.Y.Z/ anyway; login.html exists so the
# directory can also be opened directly, deterministically.
assemble() {
  local dest="$1"

  mkdir -p "${dest}"
  cp -R "${SITE_DIR}/index.html" "${SITE_DIR}/style.css" "${SITE_DIR}/favicon.ico" "${dest}/"
  cp "${stage}/app.wasm" "${stage}/wasm_exec.js" "${dest}/"
  chmod u+w "${dest}/app.wasm" "${dest}/wasm_exec.js"
  : > "${dest}/.nojekyll"

  cat > "${dest}/login.html" <<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="refresh" content="0; url=index.html">
  <title>Baffo</title>
</head>
<body>
  <p>Loading Baffo&hellip; <a href="index.html">continue</a></p>
</body>
</html>
HTML
}

build_assets "${stage}"
assemble "${out_dir}"

for v in "${previous[@]}"; do
  assemble "${out_dir}/${v}"
done
assemble "${out_dir}/${version}"

# --- Manifest ------------------------------------------------------------------
versions=("${previous[@]}" "${version}")
{
  printf '{\n'
  printf '  "latest": "%s",\n' "${version}"
  printf '  "versions": ['
  first=1
  for v in "${versions[@]}"; do
    [[ ${first} -eq 1 ]] && first=0 || printf ', '
    printf '"%s"' "${v}"
  done
  printf ']\n}\n'
} > "${out_dir}/versions.json"

# --- Human-readable listing ------------------------------------------------------
mkdir -p "${out_dir}/versions"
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
    class=""; [[ "${v}" == "${version}" ]] && class=' class="latest"'
    printf '    <li%s><a href="../%s/index.html">%s</a></li>\n' "${class}" "${v}" "${v}"
  done
  cat <<'HTML'
  </ol>
</body>
</html>
HTML
} > "${out_dir}/versions/index.html"

echo "==> done: ${out_dir}"
ls -l "${out_dir}"
