# ==============================================================================
# WAFBench Automation Makefile
# ==============================================================================

SHELL := /bin/bash
COMPOSE := docker compose
PYTHON := python3

.PHONY: help up down restart status reset mode-detection mode-blocking profile-c0 profile-c1 reload-waf logs test clean

help:
	@echo "======================================================================"
	@echo "WAFBench CLI - Infrastructure & Experimentation Control"
	@echo "======================================================================"
	@echo "  make up             - Launch all 7 services in docker-compose (background)"
	@echo "  make down           - Stop all services while preserving data volumes"
	@echo "  make restart        - Restart all running services"
	@echo "  make status         - Inspect container status and healthcheck results"
	@echo "  make reset          - Trigger fixture reset: POST 127.0.0.1:8001/health/reset"
	@echo "  make mode-detection - Recreate waf-gateway with WAF_RULE_ENGINE=DetectionOnly"
	@echo "  make mode-blocking  - Recreate waf-gateway with WAF_RULE_ENGINE=On"
	@echo "  make profile-c0     - Recreate waf-gateway with WAF_PROFILE=c0_baseline"
	@echo "  make profile-c1     - Recreate waf-gateway with WAF_PROFILE=c1_tuned"
	@echo "  make reload-waf     - Recreate waf-gateway cleanly from .env configuration"
	@echo "  make logs           - Stream live logs from all containers"
	@echo "  make test           - Execute automated 3-state test harness"
	@echo "  make clean          - Remove all containers, volumes, and data volumes"
	@echo "======================================================================"

up:
	@echo "[+] Starting WAFBench laboratory (7 microservices)..."
	$(PYTHON) scripts/init_lab.py
	$(COMPOSE) up -d --build --wait --wait-timeout 120

down:
	@echo "[-] Stopping WAFBench laboratory..."
	$(COMPOSE) down

restart:
	@echo "[*] Restarting services..."
	$(COMPOSE) restart

status:
	@echo "[*] Service status and health checks:"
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
	@echo "[OK] DetectionOnly mode successfully activated."

mode-blocking:
	@echo "[*] Activating WAF mode: Blocking (On)"
	$(call set_env_key,WAF_RULE_ENGINE,On)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] Blocking mode successfully activated."

profile-c0:
	@echo "[*] Activating WAF profile: c0_baseline"
	$(call set_env_key,WAF_PROFILE,c0_baseline)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] C0 Baseline profile successfully activated."

profile-c1:
	@echo "[*] Activating WAF profile: c1_tuned"
	$(call set_env_key,WAF_PROFILE,c1_tuned)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] C1 Tuned profile successfully activated."

reload-waf:
	@echo "[*] Recreating waf-gateway from declarative environment configuration..."
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway

logs:
	$(COMPOSE) logs -f

test:
	@echo "[*] Executing test runner..."
	$(PYTHON) runner/test.py

clean:
	@echo "[!] Purging all containers, volumes, and networks..."
	$(COMPOSE) down -v --remove-orphans
