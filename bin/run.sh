#!/bin/sh
set -eu

SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
PKG_DIR="${RPKG_PKG_DIR:-$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)}"
DATA_DIR="${RPKG_DATA_DIR:-$PKG_DIR/data}"
RUN_DIR="${RPKG_RUNTIME_DIR:-/tmp/zteplus-home-dns}"
LAN_IP="${RPKG_LAN_IP:-192.168.5.1}"
HOST_DNS_PORT="${RPKG_DNS_PORT:-1054}"
HTTP_ADDR="127.0.0.1:${RPKG_ADMIN_PORT:-9118}"
DNS_ADDR="127.0.0.1:${RPKG_PLUGIN_DNS_PORT:-1056}"

SRC="${PKG_DIR}/bin/home-dns.xz"
DST="${RUN_DIR}/home-dns"
STAMP="${RUN_DIR}/home-dns.stamp"

mkdir -p "${RUN_DIR}" "${DATA_DIR}"

# 1. Prefer RPKG v1.1 requires_pkg runtime binary (zteplus-box).
if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has home-dns >/dev/null 2>&1; then
  export GOMEMLIMIT="${GOMEMLIMIT:-20MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"
  exec "$RPKG_DEP_BIN" home-dns \
    --http "${HTTP_ADDR}" \
    --dns "${DNS_ADDR}" \
    --data-dir "${DATA_DIR}" \
    --lan-ip "${LAN_IP}" \
    --host-dns-port "${HOST_DNS_PORT}" \
    --host-upstream-dns "${RPKG_UPSTREAM_DNS:-}"
fi
# 2. Prefer compact host binary with built-in pure-stdlib applets.
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has home-dns >/dev/null 2>&1; then
  export GOMEMLIMIT="${GOMEMLIMIT:-20MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"
  exec "$RPKG_BUILTIN_BOX" --applet home-dns \
    --http "${HTTP_ADDR}" \
    --dns "${DNS_ADDR}" \
    --data-dir "${DATA_DIR}" \
    --lan-ip "${LAN_IP}" \
    --host-dns-port "${HOST_DNS_PORT}" \
    --host-upstream-dns "${RPKG_UPSTREAM_DNS:-}"
fi
# 3. Prefer host-provided shared multi-call binary.
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has home-dns >/dev/null 2>&1; then
  export GOMEMLIMIT="${GOMEMLIMIT:-20MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"
  exec "$RPKG_SHARED_BOX" home-dns \
    --http "${HTTP_ADDR}" \
    --dns "${DNS_ADDR}" \
    --data-dir "${DATA_DIR}" \
    --lan-ip "${LAN_IP}" \
    --host-dns-port "${HOST_DNS_PORT}" \
    --host-upstream-dns "${RPKG_UPSTREAM_DNS:-}"
fi

# 4. Standalone fallback: decompress bin/home-dns.xz into tmpfs.
if [ ! -f "${SRC}" ]; then
  echo "home-dns: missing payload ${SRC} (thin-shell package requires zteplus-box runtime or ZTEPlus v2.1+ built-in runtime)" >&2
  exit 1
fi

# Without a working checksum applet always unpack the current payload.
calc_stamp() {
  for sum in sha256sum cksum md5sum; do
    if line="$("$sum" < "$1" 2>/dev/null)" && [ -n "$line" ]; then
      printf '%s\n' "${line%% *}"
      return 0
    fi
  done
}

try_xz() {
  "$@" "$SRC" > "$TMP" 2>/dev/null && [ -s "$TMP" ]
}

decompress_xz() {
  try_xz xzcat || try_xz xz -dc || try_xz unxz -c ||
    try_xz busybox xzcat || try_xz /lxc/lxclower/bin/busybox xzcat ||
    try_xz /bin/busybox xzcat
}

WANT_STAMP="$(calc_stamp "$SRC")"
CUR_STAMP=""
if [ -f "$STAMP" ]; then
  IFS= read -r CUR_STAMP < "$STAMP" || CUR_STAMP=""
fi

if [ -z "$WANT_STAMP" ] || [ ! -x "$DST" ] || [ ! -s "$DST" ] || [ "$CUR_STAMP" != "$WANT_STAMP" ]; then
  TMP="${DST}.tmp.$$"
  rm -f "$TMP"
  if ! decompress_xz; then
    rm -f "$TMP"
    echo "home-dns: unable to decompress ${SRC}" >&2
    exit 1
  fi
  chmod 0755 "$TMP"
  mv -f "$TMP" "$DST"
  printf '%s\n' "$WANT_STAMP" > "${STAMP}.tmp.$$"
  mv -f "${STAMP}.tmp.$$" "$STAMP"
fi

exec "${DST}" \
  --http "${HTTP_ADDR}" \
  --dns "${DNS_ADDR}" \
  --data-dir "${DATA_DIR}" \
  --lan-ip "${LAN_IP}" \
  --host-dns-port "${HOST_DNS_PORT}" \
  --host-upstream-dns "${RPKG_UPSTREAM_DNS:-}"
