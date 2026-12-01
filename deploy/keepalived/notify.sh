#!/bin/sh
# keepalived notify script: notify.sh <TYPE> <NAME> <STATE> [PRIORITY]
# Forwards the VRRP state to splitdns (metrics + ntfy alert).
set -u
STATE="${3:-${1:-UNKNOWN}}"
SPLITDNS="${SPLITDNS_BIN:-/usr/local/bin/splitdns}"
CONFIG="${SPLITDNS_CONFIG:-/etc/splitdns}"
case "$STATE" in
  MASTER|BACKUP|FAULT|STOP) ;;
  *) logger -t splitdns-notify "ignoring state $STATE"; exit 0 ;;
esac
"$SPLITDNS" -c "$CONFIG" notify-state "$STATE" || logger -t splitdns-notify "notify-state $STATE failed"
exit 0
