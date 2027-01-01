#!/bin/sh
# scripts/entrypoint.sh —— PUID/PGID/UMASK 通用降权入口（Alpine 使用 su-exec）
# 说明：镜像内默认 1000:1000 + UMASK=002；Unraid/NAS 可在 Compose 覆盖为 99:100
set -eu

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
UMASK="${UMASK:-002}"
APP_DIRS="${APP_DIRS:-/app/data}"

umask "$UMASK"

# 已由 USER / Compose user: 以非 root 启动 → 仅保证目录存在，直接透传
if [ "$(id -u)" -ne 0 ]; then
  for d in $APP_DIRS; do
    mkdir -p "$d" 2>/dev/null || true
  done
  exec "$@"
fi

if [ "$PUID" = "0" ]; then
  echo "[entrypoint] ERROR: 禁止以 root (PUID=0) 运行，请设置 PUID>=1（如 1000 或 Unraid 的 99）" >&2
  exit 1
fi

for d in $APP_DIRS; do
  mkdir -p "$d"
  current_owner="$(stat -c '%u:%g' "$d" 2>/dev/null || echo '')"
  if [ "$current_owner" != "${PUID}:${PGID}" ]; then
    echo "[entrypoint] 修正目录属主: $d (${current_owner:-unknown} -> ${PUID}:${PGID})"
    chown -R "${PUID}:${PGID}" "$d"
  fi
done

if command -v su-exec >/dev/null 2>&1; then
  exec su-exec "${PUID}:${PGID}" "$@"
elif command -v setpriv >/dev/null 2>&1; then
  exec setpriv --reuid="$PUID" --regid="$PGID" --clear-groups "$@"
else
  echo "[entrypoint] ERROR: 缺少降权工具 (su-exec / setpriv)" >&2
  exit 1
fi
