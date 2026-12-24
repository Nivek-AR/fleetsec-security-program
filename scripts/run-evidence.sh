#!/usr/bin/env bash
# Faithful local evidence run for blocks 1-2 (see README, "Evidencia local").
#
#   1. brings the compose stack up (vulnerable 18001, secure 18002, sims 18080..18082)
#   2. runs the PoC suite once to generate driver-access traffic (V-08 needs real logs)
#   3. dumps the real container logs
#   4. dumps logs after a clean restart and runs the full V-01..V-13 matrix with those logs and writes local/results/poc-matrix.json
#   5. runs the legitimate-flow tests against Secure
#   6. validates every CVSS v3.1 vector against its reference score
#   7. proves the single Gitleaks allowlist entry hides only the synthetic V-10 value
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RESULTS="local/results"
LOGS="local/logs"
mkdir -p "$RESULTS" "$LOGS"

if [ -z "${FLEETPAY_API_KEY:-}" ]; then
  export FLEETPAY_API_KEY="$(grep -o 'fpk_live_[0-9a-f]\{32\}' src/FleetSec.Api.Vulnerable/FleetPay.cs | head -1)"
fi

echo "== 1/8 docker compose up --build"
docker compose up -d --build

for port in 18001 18002; do
  ready=0
  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${port}/api/v1/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" -ne 1 ]; then
    echo "service on port ${port} did not become healthy" >&2
    exit 1
  fi
done

echo "== 2/8 warm-up pass (generates traffic so the real logs contain driver access)"
# full suite including V-08 so both apps really log a driver-record read; the missing log file in
# this pass is expected (the logs are dumped afterwards) and does not abort the script
python poc/run_pocs.py >/dev/null || true

echo "== 3/8 restart the APIs for a clean state (fresh seed DB and lockout counters)"
docker compose restart vulnerable secure >/dev/null
for port in 18001 18002; do
  ready=0
  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${port}/api/v1/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" -ne 1 ]; then
    echo "service on port ${port} did not become healthy after restart" >&2
    exit 1
  fi
done

echo "== 4/8 dump the real container logs"
docker compose logs --no-log-prefix vulnerable > "$LOGS/vulnerable.log"
docker compose logs --no-log-prefix secure > "$LOGS/secure.log"

echo "== 5/8 full V-01..V-13 matrix (Vulnerable vs Secure)"
python poc/run_pocs.py \
  --logs-vulnerable "$LOGS/vulnerable.log" \
  --logs-secure "$LOGS/secure.log" \
  --json-output "$RESULTS/poc-matrix.json" | tee "$RESULTS/poc-matrix.txt"

echo "== 6/8 legitimate flows against Secure"
python poc/tests/legit_flows.py \
  --base-url http://127.0.0.1:18002 \
  --expect-service FleetSec.Api.Secure \
  --json-output "$RESULTS/legit-flows.json" | tee "$RESULTS/legit-flows.txt"

echo "== 7/8 CVSS v3.1 validation"
python poc/verify_cvss.py | tee "$RESULTS/cvss-validation.txt"

echo "== 8/8 Gitleaks: the single allowlist entry hides only the synthetic V-10 value"
GITLEAKS="${GITLEAKS:-local/tools/gitleaks.exe}"
if [ -x "$GITLEAKS" ]; then
  echo "-- without config: must find the synthetic value (gitleaks exits 1 when it finds something)"
  set +e
  "$GITLEAKS" dir src --no-banner --redact --verbose --log-level error > "$RESULTS/gitleaks-without-config.txt" 2>&1
  bare=$?
  set -e
  echo "gitleaks exit=${bare}"; head -6 "$RESULTS/gitleaks-without-config.txt"

  echo "-- with .gitleaks.toml: must find nothing (exit 0)"
  set +e
  "$GITLEAKS" dir src --config .gitleaks.toml --no-banner --redact --log-level error > "$RESULTS/gitleaks-with-config.txt" 2>&1
  configured=$?
  set -e
  echo "gitleaks exit=${configured}"; cat "$RESULTS/gitleaks-with-config.txt"

  echo "-- with config, a DIFFERENT secret must still be flagged (exception is not a blanket allowlist)"
  mkdir -p local/tmp/gitleaks-probe
  printf 'string api_key = "9f2c7a41d8e64b0fa3c5d1e7b8a2c4d6";\n' > local/tmp/gitleaks-probe/probe.cs
  set +e
  "$GITLEAKS" dir local/tmp/gitleaks-probe --config .gitleaks.toml --no-banner --redact --verbose --log-level error > "$RESULTS/gitleaks-other-secret.txt" 2>&1
  other=$?
  set -e
  echo "gitleaks exit=${other}"; head -6 "$RESULTS/gitleaks-other-secret.txt"

  if [ "$bare" -ne 1 ] || [ "$configured" -ne 0 ] || [ "$other" -ne 1 ]; then
    echo "Gitleaks evidence unexpected: bare=${bare} configured=${configured} other=${other}" >&2
    exit 1
  fi
else
  echo "gitleaks binary not found at $GITLEAKS; install it in block 3"
fi

echo
echo "Evidence written to ${RESULTS}/ and ${LOGS}/"
