#!/bin/sh
# keepalived health check: a real DNS query against the local splitdns.
# Exit 0 = healthy. Usage: check_dns.sh [name] [server] [port]
# NOERROR with an answer (e.g. a rewrite) or NXDOMAIN (blocked) both prove the
# pipeline answered. SERVFAIL, REFUSED and timeouts fail the check.
set -eu
NAME="${1:-${SPLITDNS_CHECK_NAME:-splitdns-health.asdf.cafe}}"
SERVER="${2:-127.0.0.1}"
PORT="${3:-53}"

out="$(dig +tries=1 +time=2 +noall +comments +answer -p "$PORT" @"$SERVER" "$NAME" A 2>/dev/null)" || exit 1
status="$(printf '%s\n' "$out" | sed -n 's/.*status: \([A-Z]*\).*/\1/p')"
answers="$(printf '%s\n' "$out" | grep -Ec '^[^;].*[[:space:]]IN[[:space:]]' || true)"
case "$status" in
  NOERROR) [ "${answers:-0}" -gt 0 ] ;;
  NXDOMAIN) exit 0 ;;
  *) exit 1 ;;
esac
