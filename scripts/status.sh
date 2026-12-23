#!/bin/sh
set -eu

BIN="${RPKG_RUNTIME_DIR:-/tmp/zteplus-home-dns}/home-dns"
if [ ! -x "${BIN}" ]; then
  echo "home-dns: 服务尚未运行，请先启动插件" >&2
  exit 1
fi
exec "${BIN}" --status --http 127.0.0.1:9118
