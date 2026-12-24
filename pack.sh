#!/usr/bin/env bash
set -euo pipefail
umask 077

export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../.." && pwd)}"
GO_ROOT="${REPO_ROOT}/src/zteplus"
VERIFY_PY="${PLUGIN_DIR}/tools/verify_rpkg.py"
if [[ ! -f "${VERIFY_PY}" ]]; then
  VERIFY_PY="${REPO_ROOT}/tools/verify_rpkg.py"
fi
OUT_PKG="${1:-${PWD}/home-dns-1.0.1-arm64.rpkg}"
SIGN_KEY="${RPKG_KEY:-${RPKG_SIGN_KEY:-}}"
PUB_KEY="${RPKG_PUB:-${RPKG_PUB_KEY:-}}"
PYTHON="$(command -v python3)"

command -v xz >/dev/null 2>&1 || { echo "pack.sh: xz is required" >&2; exit 1; }

scratch="$(mktemp -d)"
trap 'rm -rf -- "${scratch}"' EXIT

(
  cd "${GO_ROOT}"
  go build -trimpath -buildvcs=false -o "${scratch}/rpkg" ./cmd/rpkg
)
(
  cd "${PLUGIN_DIR}"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
    -ldflags="-s -w" -o "${scratch}/home-dns" ./cmd/home-dns
)

xz -9e --lzma2=dict=2MiB --check=crc32 -c "${scratch}/home-dns" > "${scratch}/home-dns.xz"

pack_args=(
  pack
  -manifest "${PLUGIN_DIR}/manifest.json"
  -format tar
  -asset "bin/run.sh=${PLUGIN_DIR}/bin/run.sh"
  -asset "bin/home-dns.xz=${scratch}/home-dns.xz"
  -asset "scripts/status.sh=${PLUGIN_DIR}/scripts/status.sh"
  -asset "README.md=${PLUGIN_DIR}/README.md"
  -out "${OUT_PKG}"
)
if [[ -n "${SIGN_KEY}" ]]; then
  pack_args+=(-key "${SIGN_KEY}")
fi

"${scratch}/rpkg" "${pack_args[@]}" > "${scratch}/packed.json"

verify_args=(verify -in "${OUT_PKG}")
py_args=("${VERIFY_PY}" --in "${OUT_PKG}")
if [[ -n "${PUB_KEY}" ]]; then
  verify_args+=(-pub "${PUB_KEY}")
  py_args+=(--pub "${PUB_KEY}")
fi

"${scratch}/rpkg" "${verify_args[@]}" > "${scratch}/verified.json"
cmp "${scratch}/packed.json" "${scratch}/verified.json"
env -i HOME="${scratch}" PATH='' "${PYTHON}" -I -B -S "${py_args[@]}" > "${scratch}/py-verified.json"

pkg_bytes="$(wc -c < "${OUT_PKG}" | tr -d ' ')"
xz_bytes="$(wc -c < "${scratch}/home-dns.xz" | tr -d ' ')"
raw_bytes="$(wc -c < "${scratch}/home-dns" | tr -d ' ')"
echo "Packed ${OUT_PKG} (${pkg_bytes} B; raw=${raw_bytes} B, xz=${xz_bytes} B) — Go & Python verified."
