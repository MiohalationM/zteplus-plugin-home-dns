#!/bin/sh
set -eu

HTTP_ADDR="127.0.0.1:${RPKG_ADMIN_PORT:-9118}"

if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has home-dns >/dev/null 2>&1; then
  exec "$RPKG_DEP_BIN" home-dns --status --http "${HTTP_ADDR}"
fi
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has home-dns >/dev/null 2>&1; then
  exec "$RPKG_BUILTIN_BOX" --applet home-dns --status --http "${HTTP_ADDR}"
fi
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has home-dns >/dev/null 2>&1; then
  exec "$RPKG_SHARED_BOX" home-dns --status --http "${HTTP_ADDR}"
fi

BIN="${RPKG_RUNTIME_DIR:-/tmp/zteplus-home-dns}/home-dns"
if [ ! -x "${BIN}" ]; then
  echo "home-dns: 服务尚未运行，请先启动插件" >&2
  exit 1
fi
exec "${BIN}" --status --http "${HTTP_ADDR}"
