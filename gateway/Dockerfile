FROM owasp/modsecurity-crs:nginx-alpine@sha256:ca3f39c5032186456ee9ada762977e43ab6351b2409119234da24d0bb8f5cdfe

USER root

# Copy Nginx proxy template and ModSecurity templates/rule profiles
COPY nginx.conf /etc/nginx/templates/conf.d/default.conf.template
COPY modsec/main.conf.template /etc/modsecurity.d/templates/main.conf.template
COPY modsec/crs.conf.template /etc/modsecurity.d/templates/crs.conf.template
COPY modsec/rules/custom.conf /etc/modsecurity.d/rules/custom.conf
COPY modsec/rules/classroom.conf /etc/modsecurity.d/rules/classroom.conf
COPY modsec/rules/exclusions_c0.conf /etc/modsecurity.d/rules/exclusions_c0.conf
COPY modsec/rules/exclusions_c1.conf /etc/modsecurity.d/rules/exclusions_c1.conf
COPY rotate-audit.sh /usr/local/bin/rotate-audit
COPY entrypoint-wafbench.sh /docker-entrypoint.d/95-wafbench-config.sh

# Include rendered ModSecurity configs and custom rules in modsecurity-override template
RUN echo "Include /tmp/wafbench-modsec/main.conf" >> /etc/nginx/templates/modsecurity.d/modsecurity-override.conf.template && \
    echo "Include /tmp/wafbench-modsec/crs.conf" >> /etc/nginx/templates/modsecurity.d/modsecurity-override.conf.template && \
    echo "Include /etc/modsecurity.d/rules/custom.conf" >> /etc/nginx/templates/modsecurity.d/modsecurity-override.conf.template && \
    echo "Include /etc/modsecurity.d/rules/classroom.conf" >> /etc/nginx/templates/modsecurity.d/modsecurity-override.conf.template && \
    echo "Include /tmp/wafbench-modsec/active_exclusions.conf" >> /etc/nginx/templates/modsecurity.d/modsecurity-override.conf.template && \
    chmod 0755 /usr/local/bin/rotate-audit /docker-entrypoint.d/95-wafbench-config.sh && \
    mkdir -p /var/log/modsec /tmp/wafbench-modsec && \
    chown -R nginx:nginx /var/log/modsec /tmp/wafbench-modsec && \
    chmod 0755 /var/log/modsec /tmp/wafbench-modsec

USER nginx

EXPOSE 80
