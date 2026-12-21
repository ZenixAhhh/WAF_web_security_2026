# ==============================================================================
# Lightweight ModSecurity WAF Lab Makefile
# ==============================================================================

SHELL := /bin/bash
COMPOSE := docker compose
PYTHON := python3

.PHONY: help up down restart status reset mode-detection mode-blocking profile-c0 profile-c1 reload-waf logs audit-log demo present test clean

help:
	@echo "======================================================================"
	@echo "Lightweight ModSecurity WAF Lab - Infrastructure & Demo Control"
	@echo "======================================================================"
	@echo "  make up             - Launch the 4 core containers in background"
	@echo "  make down           - Stop all containers while preserving volumes"
	@echo "  make restart        - Restart all running containers"
	@echo "  make status         - Show container status and health checks"
	@echo "  make reset          - Reset demo DB fixture (POST 127.0.0.1:8001/health/reset)"
	@echo "  make mode-detection - Switch waf-gateway to WAF_RULE_ENGINE=DetectionOnly"
	@echo "  make mode-blocking  - Switch waf-gateway to WAF_RULE_ENGINE=On"
	@echo "  make profile-c0     - Switch waf-gateway to WAF_PROFILE=c0_baseline"
	@echo "  make profile-c1     - Switch waf-gateway to WAF_PROFILE=c1_tuned"
	@echo "  make reload-waf     - Recreate waf-gateway from .env configuration"
	@echo "  make logs           - Stream live logs from all containers"
	@echo "  make audit-log      - Show last 20 parsed ModSecurity JSON audit events"
	@echo "  make demo           - Run smoke corpus against waf-gateway with audit correlation"
	@echo "  make present        - Run interactive 4-act live presentation demo"
	@echo "  make test           - Run lightweight unit and corpus validation tests"
	@echo "  make clean          - Stop and remove all containers, networks, and volumes"
	@echo "======================================================================"

up:
	@echo "[+] Starting ModSecurity WAF lab (4 containers)..."
	$(PYTHON) scripts/init_lab.py
	$(COMPOSE) up -d --build --wait --wait-timeout 120

down:
	@echo "[-] Stopping ModSecurity WAF lab..."
	$(COMPOSE) down

restart:
	@echo "[*] Restarting containers..."
	$(COMPOSE) restart

status:
	@echo "[*] Container status and health checks:"
	$(COMPOSE) ps

reset:
	@echo "[*] Triggering application fixture reset (POST 127.0.0.1:8001/health/reset)..."
	@$(PYTHON) scripts/reset_fixture.py

define set_env_key
	@$(PYTHON) -c 'import pathlib, re, shutil; p = pathlib.Path(".env"); ex = pathlib.Path(".env.example"); (not p.exists() and ex.exists()) and shutil.copy(ex, p); txt = p.read_text(encoding="utf-8") if p.exists() else ""; pat = re.compile(r"^$(1)=.*$$", re.M); new = pat.sub("$(1)=$(2)", txt) if pat.search(txt) else (txt.rstrip("\n") + "\n$(1)=$(2)\n").lstrip("\n"); p.write_text(new, encoding="utf-8")'
endef

mode-detection:
	@echo "[*] Activating WAF mode: DetectionOnly"
	$(call set_env_key,WAF_RULE_ENGINE,DetectionOnly)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] DetectionOnly mode activated."

mode-blocking:
	@echo "[*] Activating WAF mode: Blocking (On)"
	$(call set_env_key,WAF_RULE_ENGINE,On)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] Blocking mode activated."

profile-c0:
	@echo "[*] Activating WAF profile: c0_baseline"
	$(call set_env_key,WAF_PROFILE,c0_baseline)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] C0 Baseline profile activated."

profile-c1:
	@echo "[*] Activating WAF profile: c1_tuned"
	$(call set_env_key,WAF_PROFILE,c1_tuned)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] C1 Tuned profile activated."

reload-waf:
	@echo "[*] Recreating waf-gateway from .env configuration..."
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway

logs:
	$(COMPOSE) logs -f

audit-log:
	$(COMPOSE) exec -T waf-gateway tail -n 20 /var/log/modsec/audit.log | $(PYTHON) scripts/audit_parser.py --stdin

demo:
	$(PYTHON) scripts/demo_waf.py --mode waf --docker-audit

present:
	$(PYTHON) scripts/present_demo.py

test:
	pytest -v

clean:
	@echo "[!] Purging all containers, volumes, and networks..."
	$(COMPOSE) down -v --remove-orphans
