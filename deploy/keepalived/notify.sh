#!/bin/sh
# keepalived notify script: notify.sh <TYPE> <NAME> <STATE> [PRIORITY]
# Forwards the VRRP state to warren (metrics + ntfy alert).
set -u
STATE="${3:-${1:-UNKNOWN}}"
WARREN="${WARREN_BIN:-/usr/local/bin/warren}"
CONFIG="${WARREN_CONFIG:-/etc/warren}"
case "$STATE" in
  MASTER|BACKUP|FAULT|STOP) ;;
  *) logger -t warren-notify "ignoring state $STATE"; exit 0 ;;
esac
"$WARREN" -c "$CONFIG" notify-state "$STATE" || logger -t warren-notify "notify-state $STATE failed"
exit 0
