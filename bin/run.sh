#!/bin/sh
set -eu

SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
PKG_DIR="${RPKG_PKG_DIR:-$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)}"
DATA_DIR="${RPKG_DATA_DIR:-$PKG_DIR/data}"
RUN_DIR="${RPKG_RUNTIME_DIR:-/tmp/zteplus-home-dns}"
LAN_IP="${RPKG_LAN_IP:-192.168.5.1}"
HOST_DNS_PORT="${RPKG_DNS_PORT:-1054}"

SRC="${PKG_DIR}/bin/home-dns.xz"
DST="${RUN_DIR}/home-dns"
STAMP="${RUN_DIR}/home-dns.stamp"

mkdir -p "${RUN_DIR}" "${DATA_DIR}"

if [ ! -f "${SRC}" ]; then
  echo "home-dns: missing compressed binary ${SRC}" >&2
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
  --http 127.0.0.1:9118 \
  --dns 127.0.0.1:1056 \
  --data-dir "${DATA_DIR}" \
  --lan-ip "${LAN_IP}" \
  --host-dns-port "${HOST_DNS_PORT}" \
  --host-upstream-dns "${RPKG_UPSTREAM_DNS:-}"
