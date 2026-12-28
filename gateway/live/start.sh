#!/bin/sh
set -eu
cd /policy
mkdir -p /tmp/live
(
    cd /etc/modsecurity.d/owasp-crs/rules
    awk -f /opt/live/catalog.awk REQUEST-920-* REQUEST-941-* REQUEST-942-* REQUEST-949-* > /var/log/modsec/.rules.tmp
    mv /var/log/modsec/.rules.tmp /var/log/modsec/rules.tsv
)
build_policy() (
    set -eu
    mkdir -p /tmp/build
    awk -f /opt/live/render.awk "$1" >/tmp/build/rules.conf || exit 1
    read -r rev mode score <"$1"
    export WAF_RULE_ENGINE="$mode" CRS_PARANOIA_LEVEL=1 CRS_INBOUND_ANOMALY_THRESHOLD="$score" CRS_OUTBOUND_ANOMALY_THRESHOLD=4
    {
        envsubst < /opt/live/main.conf.template
        echo
        envsubst < /opt/live/crs.conf.template
        echo
        echo 'SecRule REQUEST_FILENAME "@streq /health" "id:1000211,phase:1,t:none,pass,nolog,ctl:auditEngine=Off"'
        cat /tmp/build/rules.conf
    } >/tmp/build/main.conf
    {
        echo "set \$live_id \$request_id-$rev-$score;"
        echo "modsecurity_transaction_id \$request_id-$rev-$score;"
        echo 'add_header X-Request-ID $live_id always;'
        echo "add_header X-Policy $rev always;"
    } >/tmp/build/revision.conf
    cp /tmp/build/*.conf /tmp/live/
)
if [ ! -s active ]; then echo '0000000000000001 On 5' >active; fi
build_policy active
cp /tmp/build/rules.conf installed
if [ -e candidate ]; then mv candidate rejected; fi
rotate-audit
(
    while sleep 60; do rotate-audit || echo 'Log rotation failed' >&2; done
) </dev/null &
(
    while sleep 1; do
        [ -s pending ] || continue
        mv pending candidate || continue
        read -r rev mode score <candidate
        if build_policy candidate && nginx -t && nginx -s reload; then
            for i in 1 2 3 4 5 6 7 8 9 10; do
                sleep 0.3
                if curl -fsS -D - -o /dev/null --max-time 1 http://localhost/health | tr -d '\r' | grep -Fxq "X-Policy: $rev"; then
                    cp /tmp/build/rules.conf installed
                    mv candidate active
                    continue 2
                fi
            done
        fi
        build_policy active
        nginx -t && nginx -s reload
        mv candidate rejected
    done
) </dev/null &
