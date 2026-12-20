#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Turnkey Full 3-State M3 White-Box & GoTestWAF Execution Script (Requires sudo)
# Runs C0 vs C1 across Reference Express (232 cases), OWASP Juice Shop (24 cases),
# and WordPress CMS (24 cases), plus local GoTestWAF v0.5.8 & 4-Tier Ablation.
# Usage:
#   cd /home/hackertit/CODE_PROJECT/WAF/WAF_USTH
#   sudo ./scripts/run_full_docker_benchmarks.sh
# ==============================================================================

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

OUT_ROOT="runner/results/defense_2026"
mkdir -p "$OUT_ROOT"

echo "[1/5] Building and verifying core 7-service WAFBench laboratory..."
python3 scripts/init_lab.py
docker compose up -d --build --wait --wait-timeout 120

echo "[2/5] Running Reference Express 232-case 3-State Benchmarks (C0 & C1, 3 reps)..."
python3 runner/test.py --target lab_express --profile c0_baseline --reps 3 --output-prefix express_c0_232_v2
python3 runner/test.py --target lab_express --profile c1_tuned --reps 3 --output-prefix express_c1_232_v2
./wafbench ablation --csv runner/results/express_c0_232_v2.csv --target lab_express
./wafbench ablation --csv runner/results/express_c1_232_v2.csv --target lab_express

echo "[3/5] Running OWASP Juice Shop 24-case 3-State Benchmarks (C0 & juiceshop_c1)..."
docker compose -f docker-compose.yml -f docker-compose.targets.yml --profile juiceshop up -d --wait --wait-timeout 120 juiceshop
python3 runner/test.py --target juiceshop --profile c0_baseline --reps 3 --output-prefix juiceshop_c0_24
python3 runner/test.py --target juiceshop --profile juiceshop_c1 --reps 3 --output-prefix juiceshop_c1_24
./wafbench ablation --csv runner/results/juiceshop_c0_24.csv --target juiceshop
./wafbench ablation --csv runner/results/juiceshop_c1_24.csv --target juiceshop
docker compose -f docker-compose.yml -f docker-compose.targets.yml --profile juiceshop stop juiceshop

echo "[4/5] Running WordPress CMS 24-case 3-State Benchmarks (C0 & wordpress_c1)..."
docker compose -f docker-compose.yml -f docker-compose.targets.yml --profile wordpress up -d --wait --wait-timeout 120 wp-db wordpress
python3 runner/test.py --target wordpress --profile c0_baseline --reps 3 --output-prefix wordpress_c0_24
python3 runner/test.py --target wordpress --profile wordpress_c1 --reps 3 --output-prefix wordpress_c1_24
./wafbench ablation --csv runner/results/wordpress_c0_24.csv --target wordpress
./wafbench ablation --csv runner/results/wordpress_c1_24.csv --target wordpress
docker compose -f docker-compose.yml -f docker-compose.targets.yml --profile wordpress stop wordpress wp-db

echo "[5/5] Restoring Reference Express C0 DetectionOnly & Running Benign HAR Replay..."
BACKEND_HOST=vulnerable-app BACKEND_PORT=3000 WAF_RULE_ENGINE=DetectionOnly WAF_PROFILE=c0_baseline \
  docker compose up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
./wafbench benign-replay --capture corpus/benign_har/realistic_dev_browsing.har --gateway http://127.0.0.1:8080 --host localhost

echo "[OK] Full 3-state empirical suite completed. Results stored under runner/results/."
