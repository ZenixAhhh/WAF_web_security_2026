#!/bin/sh
set -eu

WAF_RULE_ENGINE="${WAF_RULE_ENGINE:-DetectionOnly}"
WAF_PROFILE="${WAF_PROFILE:-c0_baseline}"
CRS_PARANOIA_LEVEL="${CRS_PARANOIA_LEVEL:-1}"
CRS_INBOUND_ANOMALY_THRESHOLD="${CRS_INBOUND_ANOMALY_THRESHOLD:-5}"
CRS_OUTBOUND_ANOMALY_THRESHOLD="${CRS_OUTBOUND_ANOMALY_THRESHOLD:-4}"

export WAF_RULE_ENGINE CRS_PARANOIA_LEVEL CRS_INBOUND_ANOMALY_THRESHOLD CRS_OUTBOUND_ANOMALY_THRESHOLD

case "$WAF_RULE_ENGINE" in On|DetectionOnly) ;; *) echo "Invalid engine" >&2; exit 1;; esac
case "$CRS_PARANOIA_LEVEL" in 1|2|3|4) ;; *) echo "Invalid paranoia level" >&2; exit 1;; esac
for n in "$CRS_INBOUND_ANOMALY_THRESHOLD" "$CRS_OUTBOUND_ANOMALY_THRESHOLD"; do
    case "$n" in ''|*[!0-9]*|0*) echo "Invalid threshold" >&2; exit 1;; esac
done
RUNTIME_DIR="/tmp/wafbench-modsec"
mkdir -p "${RUNTIME_DIR}"

envsubst '${WAF_RULE_ENGINE}' \
    < /etc/modsecurity.d/templates/main.conf.template \
    > "${RUNTIME_DIR}/main.conf"

envsubst '${CRS_PARANOIA_LEVEL} ${CRS_INBOUND_ANOMALY_THRESHOLD} ${CRS_OUTBOUND_ANOMALY_THRESHOLD}' \
    < /etc/modsecurity.d/templates/crs.conf.template \
    > "${RUNTIME_DIR}/crs.conf"

case "${WAF_PROFILE}" in
    c1_tuned|C1|c1)
        cp /etc/modsecurity.d/rules/exclusions_c1.conf "${RUNTIME_DIR}/active_exclusions.conf"
        ;;
    juiceshop_c1)
        cp /etc/modsecurity.d/rules/exclusions_juiceshop_c1.conf "${RUNTIME_DIR}/active_exclusions.conf"
        ;;
    wordpress_c1)
        cp /etc/modsecurity.d/rules/exclusions_wordpress_c1.conf "${RUNTIME_DIR}/active_exclusions.conf"
        ;;
    c0_baseline|C0|c0)
        cp /etc/modsecurity.d/rules/exclusions_c0.conf "${RUNTIME_DIR}/active_exclusions.conf"
        ;;
    *) echo "Invalid WAF_PROFILE" >&2; exit 1;;
esac

chmod 0644 "${RUNTIME_DIR}/main.conf" "${RUNTIME_DIR}/crs.conf" "${RUNTIME_DIR}/active_exclusions.conf"
