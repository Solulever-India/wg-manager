#!/usr/bin/env bash
set -euo pipefail
SYNC=${WGM_SYNC_COMMAND:-/usr/local/bin/wg-sync}
case "${SSH_ORIGINAL_COMMAND:-}" in
  check) exec sudo -n "$SYNC" --check ;;
  apply) exec sudo -n "$SYNC" ;;
  *) echo "allowed commands: check, apply" >&2; exit 2 ;;
esac
