#!/bin/sh
# ModSecurity keeps its own open descriptor across Nginx reloads.
# Keep two archives. Defer a busy file instead of truncating a changing copy.
set -eu
cd /var/log/modsec
limit=${AUDIT_MAX_BYTES:-8388608}
case "$limit" in ''|*[!0-9]*|0*) echo "Invalid AUDIT_MAX_BYTES" >&2; exit 1;; esac
test -f audit.log || exit 0
before=$(stat -c %s audit.log)
[ "$before" -ge "$limit" ] || exit 0
umask 077
trap 'rm -f .audit.copy' EXIT
cp audit.log .audit.copy
[ "$(stat -c %s .audit.copy)" = "$before" ] || exit 0
[ "$(stat -c %s audit.log)" = "$before" ] || exit 0
: > audit.log
if [ -f audit.log.1 ]; then mv -f audit.log.1 audit.log.2; fi
mv .audit.copy audit.log.1
