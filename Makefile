# ==============================================================================
# Lightweight ModSecurity WAF Lab Makefile
# ==============================================================================

SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c
COMPOSE := docker compose
PYTHON := python3

.PHONY: observe tuning rehearse verify help up down restart status reset mode-detection mode-blocking profile-c0 profile-c1 reload-waf logs audit-log demo present test clean

LIVE := docker compose -p websec-live -f compose.live.yaml
.PHONY: live live-stop live-status live-logs

help:
	@echo "WebSec | Interactive ModSecurity"
	@echo "  make live           - Start or update the inspector on http://localhost:18181"
	@echo "  make live-status    - Show notebook, gateway and console health"
	@echo "  make live-logs      - Follow service logs"
	@echo "  make live-stop      - Stop the inspector and preserve notes, rules and logs"
	@echo "======================================================================"
	@echo "Lightweight ModSecurity WAF Lab - Infrastructure & Demo Control"
	@echo "======================================================================"
	@echo "  make up             - Launch the 4 core containers in background"
	@echo "  make down           - Stop all containers while preserving volumes"
	@echo "  make restart        - Restart all running containers"
	@echo "  make status         - Show container status and health checks"
	@echo "  make reset          - Reset demo DB fixture"
	@echo "  make mode-detection - Switch waf-gateway to WAF_RULE_ENGINE=DetectionOnly"
	@echo "  make mode-blocking  - Switch waf-gateway to WAF_RULE_ENGINE=On"
	@echo "  make profile-c0     - Switch waf-gateway to WAF_PROFILE=c0_baseline"
	@echo "  make profile-c1     - Switch waf-gateway to WAF_PROFILE=c1_tuned"
	@echo "  make verify         - Compare live gateway files with .env"
	@echo "  make reload-waf     - Recreate waf-gateway from .env configuration"
	@echo "  make logs           - Stream live logs from all containers"
	@echo "  make tuning         - Optional C0/C1 false-positive comparison"
	@echo "  make observe        - Follow recent classroom events in another terminal"
	@echo "  make audit-log      - Show last 20 parsed ModSecurity JSON audit events"
	@echo "  make demo           - Run the XSS and SQLi classroom checks without pauses"
	@echo "  make rehearse       - Run the lesson plus C0/C1 tuning without pauses"
	@echo "  make present        - Interactive ModSecurity lesson with live rule evidence"
	@echo "  make test           - Run lightweight unit and corpus validation tests"
	@echo "  make clean          - Stop and remove all containers, networks, and volumes"
	@echo "======================================================================"

up:
	@echo "[+] Starting ModSecurity WAF lab (4 containers)..."
	$(PYTHON) scripts/init_lab.py
	$(PYTHON) scripts/gateway.py up

down:
	@echo "[-] Stopping ModSecurity WAF lab..."
	$(COMPOSE) down

restart:
	@echo "[*] Restarting containers..."
	$(PYTHON) scripts/gateway.py restart

status:
	@echo "[*] Container status and health checks:"
	$(COMPOSE) ps

reset:
	@echo "[*] Triggering application fixture reset..."
	@$(PYTHON) scripts/reset_fixture.py

mode-detection mode-blocking profile-c0 profile-c1 reload-waf verify:
	@$(PYTHON) scripts/gateway.py $@


logs:
	$(COMPOSE) logs -f

audit-log:
	$(COMPOSE) exec -T waf-gateway tail -n 20 /var/log/modsec/audit.log | $(PYTHON) scripts/audit_parser.py --stdin

demo:
	@$(PYTHON) scripts/present_demo.py --no-pause

rehearse:
	@$(PYTHON) scripts/present_demo.py --tuning --no-pause

present:
	@$(PYTHON) scripts/present_demo.py

tuning:
	@$(PYTHON) scripts/present_demo.py --step 4

observe:
	@watch -t -n 2 'docker compose exec -T waf-gateway tail -n 100 /var/log/modsec/audit.log | $(PYTHON) scripts/audit_parser.py --stdin --classroom'

test:
	pytest -v

clean:
	@echo "[!] Purging all containers, volumes, and networks..."
	$(COMPOSE) down -v --remove-orphans

live:
	$(LIVE) up -d --build --wait --wait-timeout 120
	$(LIVE) exec -T gateway nginx -t
	@echo "Inspector   http://localhost:18181"
	@echo "Notebook    http://localhost:18180"

live-stop:
	$(LIVE) down

live-status:
	$(LIVE) ps

live-logs:
	$(LIVE) logs --tail 30 -f

.PHONY: docs-admin
docs-admin:
	@echo "New password for admin (revokes earlier Docs sessions)"
	@$(LIVE) exec -T notebook python -B docs_auth.py
