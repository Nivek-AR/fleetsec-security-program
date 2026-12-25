#!/usr/bin/env bash
# Faithful local evidence run for blocks 1-2 (review round).
#
#   1. brings the compose stack up with one command (no exports, no repository secrets)
#   2. warm-up pass so the real container logs contain a driver-record read (V-08)
#   3. restarts the APIs for a clean seed DB and clean rate-limit counters, then dumps the logs
#   4. runs every proof and writes clean, reviewable outputs into evidence/ (committed):
#      commit, date, command and exit code on each file
#   5. raw container logs stay in local/logs (never committed: the vulnerable build writes PII)
#
# Host ports (loopback only): vulnerable 18001, secure 18002, vulnerable fleetpay-sim 18081,
# dynamodb-local 18000. Only the two fixed-map edge proxies publish them; workloads are on
# internal networks with no host route.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RESULTS="local/results"
LOGS="local/logs"
EVIDENCE="evidence"
mkdir -p "$RESULTS" "$LOGS" "$EVIDENCE"
rm -f "$EVIDENCE"/*.txt

COMMIT="$(git rev-parse --short HEAD)"
STEP_FAILURES=0

run_step() {
  local name="$1"
  local expected="$2"
  shift 2
  local out="$EVIDENCE/$name.txt"
  local tmp="$out.tmp"
  {
    echo "# command: $*"
    echo "# date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# commit: ${COMMIT}"
    echo "# exit_code: pending"
    echo
  } > "$tmp"
  set +e
  "$@" >> "$tmp" 2>&1
  local code=$?
  set -e
  sed "s|^# exit_code: .*|# exit_code: ${code}|" "$tmp" > "$out"
  rm -f "$tmp"
  if [ "$code" -ne "$expected" ]; then
    echo "STEP FAILED: ${name} (exit ${code}, expected ${expected})"
    tail -25 "$out" || true
    STEP_FAILURES=$((STEP_FAILURES + 1))
  else
    echo "ok: ${name} (exit ${code})"
  fi
}

wait_healthy() {
  local port
  for port in 18001 18002; do
    local ready=0
    for _ in $(seq 1 90); do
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
}

echo "== 1/6 docker compose up --build (one command, clean environment)"
docker compose down >/dev/null 2>&1 || true
env -u FLEETPAY_API_KEY -u JWT_SIGNING_KEY -u FLEETPAY_API_KEY_FILE -u JWT_SIGNING_KEY_FILE \
  -u AUTH_ACCOUNT_HMAC_KEY -u AUTH_ACCOUNT_HMAC_KEY_FILE -u AUTH_ACCOUNT_HMAC_KEY_URL \
  -u TRUSTED_PROXIES -u TRUSTED_PROXY_NETWORKS \
  docker compose up -d --build >/dev/null
wait_healthy

echo "== 2/6 warm-up pass (generates driver access so the real logs contain it)"
python poc/run_pocs.py >/dev/null 2>&1 || true

echo "== 3/6 clean restart and real log dump (logs stay in local/logs, never committed)"
docker compose restart vulnerable secure >/dev/null
wait_healthy
docker compose logs --no-log-prefix vulnerable > "$LOGS/vulnerable.log"
docker compose logs --no-log-prefix secure > "$LOGS/secure.log"

echo "== 4/6 evidence steps -> ${EVIDENCE}/"
run_step "poc-matrix" 0 python poc/run_pocs.py \
  --logs-vulnerable "$LOGS/vulnerable.log" \
  --logs-secure "$LOGS/secure.log" \
  --json-output "$RESULTS/poc-matrix.json"
run_step "legit-flows" 0 python poc/tests/legit_flows.py --json-output "$RESULTS/legit-flows.json"
run_step "cvss-validation" 0 python poc/verify_cvss.py
run_step "password-cost" 0 python poc/tests/password_cost.py --json-output "$RESULTS/password-cost.json"
run_step "regression-redirects-v13" 0 python poc/tests/regression_redirects.py --json-output "$RESULTS/regression-redirects.json"
run_step "regression-ssrf-redirects-v03" 0 python poc/tests/regression_ssrf_redirects.py --json-output "$RESULTS/regression-ssrf.json"
run_step "regression-logging-v08" 0 python poc/tests/regression_logging.py --json-output "$RESULTS/regression-logging.json"
run_step "secure-hardening-check" 0 python poc/tests/secure_hardening_check.py --json-output "$RESULTS/hardening.json"
run_step "secure-startup-jwt-key" 0 python poc/tests/secure_startup.py --json-output "$RESULTS/startup.json"
run_step "regression-rate-limit-v07" 0 python poc/tests/regression_rate_limit.py --json-output "$RESULTS/regression-rate-limit.json"
run_step "regression-client-ip" 0 python poc/tests/regression_client_ip.py --json-output "$RESULTS/regression-client-ip.json"
run_step "isolation-zones" 0 python poc/tests/regression_isolation.py --json-output "$RESULTS/isolation.json"
run_step "host-isolation" 0 python poc/tests/host_isolation.py --json-output "$RESULTS/host-isolation.json"
run_step "v10-zones" 0 python poc/tests/regression_v10_zones.py --json-output "$RESULTS/v10-zones.json"
run_step "exposure-check" 0 python poc/tests/exposure_check.py --json-output "$RESULTS/exposure.json"
run_step "gitleaks-without-config" 1 local/tools/gitleaks.exe dir src --no-banner --redact --verbose --log-level error
run_step "gitleaks-with-config" 0 local/tools/gitleaks.exe dir src --config .gitleaks.toml --no-banner --redact --log-level error
mkdir -p local/tmp/gitleaks-probe
printf 'string api_key = "9f2c7a41d8e64b0fa3c5d1e7b8a2c4d6";\n' > local/tmp/gitleaks-probe/probe.cs
run_step "gitleaks-other-secret" 1 local/tools/gitleaks.exe dir local/tmp/gitleaks-probe --config .gitleaks.toml --no-banner --redact --verbose --log-level error
python poc/tests/make_gitleaks_path_probe.py >/dev/null
run_step "gitleaks-same-value-other-path" 1 local/tools/gitleaks.exe dir local/tmp/gitleaks-same-value --config .gitleaks.toml --no-banner --redact --verbose --log-level error
run_step "dotnet-restore-locked" 0 bash -c "dotnet restore src/FleetSec.Api.Vulnerable/FleetSec.Api.Vulnerable.csproj --locked-mode && dotnet restore src/FleetSec.Api.Secure/FleetSec.Api.Secure.csproj --locked-mode && dotnet restore lab/FleetSec.Sims/FleetSec.Sims.csproj --locked-mode && dotnet restore lab/FleetSec.Secrets/FleetSec.Secrets.csproj --locked-mode && dotnet restore lab/FleetSec.EdgeProxy/FleetSec.EdgeProxy.csproj --locked-mode && dotnet restore tests/FleetSec.Api.Secure.Tests/FleetSec.Api.Secure.Tests.csproj --locked-mode"
run_step "dotnet-test-secure" 0 env DYNAMODB_SERVICE_URL=http://127.0.0.1:18000 \
  dotnet test tests/FleetSec.Api.Secure.Tests/FleetSec.Api.Secure.Tests.csproj -v q --nologo

echo "== 5/6 lab setup check (proves clean shutdown, fresh in-memory keys; leaves stack up)"
run_step "lab-setup-check" 0 python poc/tests/lab_setup_check.py --json-output "$RESULTS/lab-setup.json"

echo "== 6/6 secret hygiene scan over evidence/results/logs and live containers"
run_step "secret-leak-check" 0 python poc/tests/secret_leak_check.py --json-output "$RESULTS/secret-leak.json"

echo "== stop the lab"
docker compose down >/dev/null 2>&1 || true

echo
if [ "$STEP_FAILURES" -ne 0 ]; then
  echo "Evidence run FAILED: ${STEP_FAILURES} step(s) failed"
  exit 1
fi
echo "Evidence run PASS: every step produced the expected exit code; outputs in ${EVIDENCE}/"
