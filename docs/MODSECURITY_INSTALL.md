# Native Linux (Ubuntu / Debian) Installation Guide: ModSecurity v3 + Nginx + OWASP CRS v4

This guide walks through installing **ModSecurity v3 (`libmodsecurity3`)**, the **`ModSecurity-nginx`** dynamic connector module, and the **OWASP Core Rule Set (CRS) v4** directly on Ubuntu 22.04 / 24.04 (without Docker).

> For the fastest live-demo setup using Docker Compose, see [README.md](../README.md).

---

## 1. Install Nginx and Build Dependencies

```bash
sudo apt update
sudo apt install -y \
  nginx git curl build-essential autoconf automake libtool pkg-config \
  libcurl4-openssl-dev libgeoip-dev liblmdb-dev libpcre2-dev \
  libxml2-dev libyajl-dev zlib1g-dev libxslt1-dev libgd-dev \
  libmodsecurity3 libmodsecurity-dev
```

Check your installed Nginx version (you will compile the connector against this exact version):

```bash
nginx -v
# Example output: nginx version: nginx/1.24.0 (Ubuntu)
```

*(Optional: If your distro package for `libmodsecurity3` is older than you want, build it from source from `https://github.com/owasp-modsecurity/ModSecurity` using `./build.sh && ./configure && make -j$(nproc) && sudo make install`.)*

---

## 2. Build the `ModSecurity-nginx` Dynamic Connector Module

```bash
cd /tmp
NGINX_VER=$(nginx -v 2>&1 | sed 's|.*/||; s| .*||')

# Download matching Nginx source and the ModSecurity-nginx connector
curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
tar -xzf "nginx-${NGINX_VER}.tar.gz"
git clone --depth 1 https://github.com/owasp-modsecurity/ModSecurity-nginx.git

# Compile dynamic module with --with-compat so it matches the distro Nginx binary
cd "nginx-${NGINX_VER}"
./configure --with-compat --add-dynamic-module=../ModSecurity-nginx
make modules

# Install the compiled module
sudo mkdir -p /etc/nginx/modules
sudo cp objs/ngx_http_modsecurity_module.so /etc/nginx/modules/
```

---

## 3. Load the Module in `/etc/nginx/nginx.conf`

Add the `load_module` directive at the **very top** of `/etc/nginx/nginx.conf` (before the `events { ... }` block):

```nginx
load_module /etc/nginx/modules/ngx_http_modsecurity_module.so;
```

Verify Nginx recognizes the module:

```bash
sudo nginx -t
```

---

## 4. Configure ModSecurity and JSON Audit Logging

Create the configuration and log directories:

```bash
sudo mkdir -p /etc/nginx/modsec /var/log/modsec
sudo chown www-data:www-data /var/log/modsec
sudo chmod 0755 /var/log/modsec
```

Download the recommended base configuration and `unicode.mapping`:

```bash
sudo curl -fsSL https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/v3/master/modsecurity.conf-recommended \
  -o /etc/nginx/modsec/modsecurity.conf
sudo curl -fsSL https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/v3/master/unicode.mapping \
  -o /etc/nginx/modsec/unicode.mapping
```

Create `/etc/nginx/modsec/main.conf` (enabling `DetectionOnly` initially, JSON request body parsing, and serial JSON audit logging):

```apache
Include /etc/nginx/modsec/modsecurity.conf

# Start in DetectionOnly; switch to "On" once verified
SecRuleEngine DetectionOnly

# Enable JSON body inspection (matches this lab's rule 1000005)
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
    "id:1000005,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"

# Serial JSON Audit Logging
SecAuditEngine On
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABFHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog /var/log/modsec/audit.log
SecAuditLogFileMode 0644

# Include OWASP CRS v4 setup, rules, custom rules, and optional exclusions
Include /etc/nginx/modsec/coreruleset/crs-setup.conf
Include /etc/nginx/modsec/coreruleset/rules/*.conf
Include /etc/nginx/modsec/custom.conf
# Include /etc/nginx/modsec/exclusions_c1.conf
```

---

## 5. Install OWASP Core Rule Set (CRS) v4

```bash
sudo git clone --depth 1 --branch v4.0.0 https://github.com/coreruleset/coreruleset.git \
  /etc/nginx/modsec/coreruleset
sudo cp /etc/nginx/modsec/coreruleset/crs-setup.conf.example \
  /etc/nginx/modsec/coreruleset/crs-setup.conf
```

Copy this repository's custom SSRF rule (`1000001`) and optional C1 exclusion rule (`1000100`):

```bash
sudo cp gateway/modsec/rules/custom.conf /etc/nginx/modsec/custom.conf
sudo cp gateway/modsec/rules/exclusions_c1.conf /etc/nginx/modsec/exclusions_c1.conf
```

To explicitly set Paranoia Level 1 and Inbound Anomaly Threshold 5, ensure `/etc/nginx/modsec/coreruleset/crs-setup.conf` contains:

```apache
SecAction \
    "id:900000,\
    phase:1,\
    nolog,\
    pass,\
    t:none,\
    setvar:tx.blocking_paranoia_level=1,\
    setvar:tx.detection_paranoia_level=1,\
    setvar:tx.inbound_anomaly_score_threshold=5,\
    setvar:tx.outbound_anomaly_score_threshold=4"
```

---

## 6. Enable ModSecurity in an Nginx Reverse Proxy Server Block

Create `/etc/nginx/sites-available/waf-demo.conf`:

```nginx
server {
    listen 8080;
    server_name localhost;

    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsec/main.conf;

    location / {
        proxy_pass http://127.0.0.1:8001;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Request-ID $http_x_request_id;
    }
}
```

Enable the site, validate, and reload Nginx:

```bash
sudo ln -sf /etc/nginx/sites-available/waf-demo.conf /etc/nginx/sites-enabled/waf-demo.conf
sudo nginx -t
sudo systemctl reload nginx
```

---

## 7. Verify Installation & Switch to Blocking Mode

1. Test an XSS probe in `DetectionOnly` mode (should return backend status while logging a CRS match):
   ```bash
   curl -i "http://127.0.0.1:8080/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
   sudo tail -n 10 /var/log/modsec/audit.log | python3 scripts/audit_parser.py --stdin
   ```

2. Switch to Blocking mode by changing `SecRuleEngine DetectionOnly` to `SecRuleEngine On` in `/etc/nginx/modsec/main.conf`:
   ```bash
   sudo sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/nginx/modsec/main.conf
   sudo nginx -t && sudo systemctl reload nginx
   ```

3. Re-test the XSS probe — ModSecurity should now return `HTTP 403 Forbidden`:
   ```bash
   curl -i "http://127.0.0.1:8080/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
   ```

4. Optional: parse the full audit log at any time with the bundled helper:
   ```bash
   sudo python3 scripts/audit_parser.py --file /var/log/modsec/audit.log
   ```
