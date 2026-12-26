#!/usr/bin/env bash
set -euo pipefail
check="${1:-ready}"
case "$check" in
  live) endpoint="/api/v1/health/live" ;;
  ready) endpoint="/api/v1/health/ready" ;;
  *) echo "unknown health check: $check" >&2; exit 2 ;;
esac
exec 3<>/dev/tcp/127.0.0.1/8080
printf 'GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' "$endpoint" >&3
status_line="$(timeout 2 head -n 1 <&3 | tr -d '\r')"
[[ "$status_line" == "HTTP/1.1 200"* ]] || { echo "$status_line" >&2; exit 1; }
