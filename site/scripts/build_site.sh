#!/usr/bin/env bash
#
# Build the Baffo WASM playground for one release.
#
# Usage:
#   site/scripts/build_site.sh [--out DIR] [--no-build] VERSION
#
#   VERSION     the version being built (its tag name, e.g. v1.27.5)
#   --out DIR   output directory (default: dist/gh-pages)
#   --no-build  reuse an existing binary instead of (re)building it:
#               site/scripts/build_site.sh --no-build v1.27.5
#               (reuses ${out}/VERSION/app.wasm or ${out}/app.wasm)
#
# Produces, for the release being cut:
#
#   DIR/app.wasm  DIR/wasm_exec.js    the compiled program and its runtime glue
#   DIR/index.html  DIR/style.css  DIR/favicon.ico   the frontend from site/
#   DIR/VERSION/                      the same tree, self-contained
#   DIR/VERSION/login.html            page a version directory is opened with; it
#                                     reloads VERSION/index.html (GitHub Pages
#                                     serves index.html for the directory URL anyway)
#   DIR/.nojekyll                     skip Jekyll: the tree is served as-is
#
# Only the release being cut is assembled here. Versions already published are
# NOT created from this output: their authoritative binaries only exist on the
# gh-pages branch, and placeholders built from the current release would serve
# the new code under an old URL. publish_site.sh carries them over from the
# branch and composes versions.json and the versions/ index from what the
# branch actually ends up containing.
#
# Every asset reference in index.html is relative, so each version directory is
# self-contained.
set -euo pipefail

readonly REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly SITE_DIR="${REPO_ROOT}/site"
# A release tag: vX.Y.Z, optionally followed by an identifier made of
# [A-Za-z0-9._-] (e.g. v0.0.1-demo). Mirrors publish_site.sh.
readonly VERSION_RE='^v[0-9]+\.[0-9]+\.[0-9]+([A-Za-z0-9._-]+)?$'

out_dir="${REPO_ROOT}/dist/gh-pages"
build=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)      out_dir="$2"; shift 2 ;;
    --no-build) build=0; shift ;;
    -h|--help)  sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *)          break ;;
  esac
done

if [[ $# -lt 1 ]]; then
  echo "error: VERSION is required (e.g. $0 v1.27.5)" >&2
  exit 1
fi

version="$1"; shift
if [[ $# -gt 0 ]]; then
  echo "error: unexpected argument(s): $* (previous versions are carried over by publish_site.sh)" >&2
  exit 1
fi

if [[ ! "${version}" =~ ${VERSION_RE} ]]; then
  echo "error: version '${version}' does not look like a tag (vX.Y.Z, e.g. v1.27.5 or v0.0.1-demo)" >&2
  exit 1
fi

echo "==> building ${version} into ${out_dir}"

# --- Stage: the program ---------------------------------------------------------
stage="$(mktemp -d)"
trap 'rm -rf "${stage}"' EXIT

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
cp "${wasm_exec}" "${stage}/wasm_exec.js"
chmod u+w "${stage}/wasm_exec.js"

if [[ ${build} -eq 1 ]]; then
  echo "==> building app.wasm (${version})"
  ( cd "${REPO_ROOT}" && GOOS=js GOARCH=wasm CGO_ENABLED=0 \
    go build -trimpath -ldflags="-s -w -X main.Version=${version}" -o "${stage}/app.wasm" ./cmd/baffo )
else
  # --no-build: reuse a binary already prepared in the output tree.
  if [[ -f "${out_dir}/${version}/app.wasm" ]]; then
    echo "==> reusing ${out_dir}/${version}/app.wasm"
    cp "${out_dir}/${version}/app.wasm" "${stage}/app.wasm"
  elif [[ -f "${out_dir}/app.wasm" ]]; then
    echo "==> reusing ${out_dir}/app.wasm"
    cp "${out_dir}/app.wasm" "${stage}/app.wasm"
  else
    echo "error: --no-build given but no app.wasm found in ${out_dir} or ${out_dir}/${version}" >&2
    exit 1
  fi
fi

# --- Assemble the release ---------------------------------------------------------
# Versioned directories are self-contained: the frontend, the program and its
# runtime glue side by side, plus a bootstrap page that reloads index.html.
assemble() {
  local dest="$1" with_login="$2"

  mkdir -p "${dest}"
  cp "${SITE_DIR}/index.html" "${SITE_DIR}/style.css" "${SITE_DIR}/favicon.ico" "${dest}/"
  cp "${stage}/app.wasm" "${stage}/wasm_exec.js" "${dest}/"
  chmod u+w "${dest}/app.wasm" "${dest}/wasm_exec.js"
  : > "${dest}/.nojekyll"
  [[ "${with_login}" != "yes" ]] && return 0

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

assemble "${out_dir}" no
assemble "${out_dir}/${version}" yes

echo "==> done: ${out_dir} (${version})"

