#!/usr/bin/env bash
# Build a self-contained static site for either the release or master channel.
# BAFFO_CHANNEL=release|master|bootstrap (default: release)
# BAFFO_VERSION overrides the version displayed by the page (default: dev).
# BAFFO_COMMIT overrides the commit displayed by the page (default: Git HEAD).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out_dir="${repo_root}/dist/site"
version="${BAFFO_VERSION:-dev}"
channel="${BAFFO_CHANNEL:-release}"

if [[ -n "${BAFFO_COMMIT:-}" ]]; then
  commit="${BAFFO_COMMIT}"
else
  commit="$(git -C "${repo_root}" rev-parse HEAD 2>/dev/null || printf 'unknown')"
fi

if [[ $# -ne 0 ]]; then
  printf 'Usage: %s\n' "${0##*/}" >&2
  exit 2
fi

case "${channel}" in
  release)
    release_href="./"
    master_href="master/"
    channel_label="Latest release"
    ;;
  master)
    release_href="../"
    master_href="./"
    channel_label="Master preview"
    ;;
  bootstrap)
    release_href="./"
    master_href="master/"
    channel_label="Bootstrap (master)"
    ;;
  *)
    printf 'error: BAFFO_CHANNEL must be release or master, got %s\n' "${channel}" >&2
    exit 2
    ;;
esac

rm -rf -- "${out_dir}"
mkdir -p "${out_dir}"

goroot="$(go env GOROOT)"
if [[ -f "${goroot}/lib/wasm/wasm_exec.js" ]]; then
  wasm_exec="${goroot}/lib/wasm/wasm_exec.js"
elif [[ -f "${goroot}/misc/wasm/wasm_exec.js" ]]; then
  wasm_exec="${goroot}/misc/wasm/wasm_exec.js"
else
  printf 'error: wasm_exec.js was not found in %s\n' "${goroot}" >&2
  exit 1
fi

printf 'Building Baffo %s (%s) for js/wasm\n' "${version}" "${channel}"
(
  cd "${repo_root}"
  GOOS=js GOARCH=wasm CGO_ENABLED=0 \
    go build -trimpath -ldflags="-s -w -X main.Version=${version}" \
    -o "${out_dir}/app.wasm" ./cmd/baffo
)

sed \
  -e "s|__RELEASE_HREF__|${release_href}|g" \
  -e "s|__MASTER_HREF__|${master_href}|g" \
  -e "s|__CHANNEL_LABEL__|${channel_label}|g" \
  "${repo_root}/site/index.html" > "${out_dir}/index.html"
cp "${repo_root}/site/style.css" \
  "${repo_root}/site/app.js" \
  "${repo_root}/site/favicon.svg" \
  "${out_dir}/"
cp "${wasm_exec}" "${out_dir}/wasm_exec.js"
printf '%s\n' "${version}" > "${out_dir}/version.txt"
printf '%s\n' "${commit}" > "${out_dir}/commit.txt"
# Toolchain files can be read-only; the publish step must be able to overwrite them.
chmod u+w "${out_dir}/app.wasm" "${out_dir}/wasm_exec.js"
: > "${out_dir}/.nojekyll"

printf 'Static site written to %s\n' "${out_dir}"
