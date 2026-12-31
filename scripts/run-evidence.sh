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
GENERATED_EVIDENCE=(
  poc-matrix
  legit-flows
  cvss-validation
  password-cost
  regression-redirects-v13
  regression-ssrf-redirects-v03
  regression-logging-v08
  regression-users-duplicate
  secure-hardening-check
  secure-startup-jwt-key
  regression-rate-limit-v07
  regression-startup-readiness
  regression-client-ip
  isolation-zones
  host-isolation
  v10-zones
  exposure-check
  gitleaks-without-config
  gitleaks-with-config
  gitleaks-other-secret
  gitleaks-same-value-other-path
  gitleaks-aws-key
  gitleaks-jwt
  gitleaks-db-password
  dotnet-restore-locked
  dotnet-test-secure
  lab-setup-check
  secret-leak-check
)
mkdir -p "$RESULTS" "$LOGS" "$EVIDENCE"
for name in "${GENERATED_EVIDENCE[@]}"; do
  rm -f "$EVIDENCE/${name}.txt" "$EVIDENCE/${name}.txt.tmp"
done

COMMIT="$(git rev-parse HEAD)"
STEP_FAILURES=0
docker volume ls -q | LC_ALL=C sort -u > "$RESULTS/volumes-before.txt"

run_step() {
  local name="$1"
  local expected="$2"
  shift 2
  case " ${GENERATED_EVIDENCE[*]} " in
    *" $name "*) ;;
    *) echo "ERROR: run_step ${name} is not in GENERATED_EVIDENCE" >&2; exit 1 ;;
  esac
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

wait_http_ready() {
  local label="$1"
  local url="$2"
  local max_attempts="${3:-120}"
  local attempt
  for attempt in $(seq 1 "$max_attempts"); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: ${label} did not become ready at ${url} within $((max_attempts / 2)) s" >&2
  docker compose logs --tail=40 secure dynamodb-local dynamodb-init >&2 || true
  exit 1
}

wait_healthy() {
  wait_http_ready "vulnerable" "http://127.0.0.1:18001/api/v1/health"
  wait_http_ready "secure ready endpoint" "http://127.0.0.1:18002/api/v1/health/ready"
}

wait_container_healthy() {
  local name="$1"
  local max_attempts="${2:-120}"
  local attempt status
  for attempt in $(seq 1 "$max_attempts"); do
    status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$name" 2>/dev/null || true)"
    if [ "$status" = "healthy" ]; then
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: container ${name} did not become healthy within $((max_attempts / 2)) s (last status: ${status:-unknown})" >&2
  docker logs --tail=40 "$name" >&2 || true
  exit 1
}

wait_initializer() {
  local attempt status exit_code
  for attempt in $(seq 1 120); do
    status="$(docker inspect -f '{{.State.Status}}' fleetsec-dynamodb-init 2>/dev/null || true)"
    if [ "$status" = "exited" ]; then
      exit_code="$(docker inspect -f '{{.State.ExitCode}}' fleetsec-dynamodb-init)"
      if [ "$exit_code" = "0" ]; then
        return 0
      fi
      echo "ERROR: dynamodb-init exited with code ${exit_code}" >&2
      docker logs --tail=40 fleetsec-dynamodb-init >&2 || true
      exit 1
    fi
    sleep 0.5
  done
  echo "ERROR: dynamodb-init did not finish within 60 s (last status: ${status:-unknown})" >&2
  docker logs --tail=40 fleetsec-dynamodb-init >&2 || true
  exit 1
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

echo "== 3/6 dump warm-up logs, reset clean DynamoDB table and restart APIs"
docker compose logs --no-log-prefix vulnerable > "$LOGS/vulnerable.log"
docker compose logs --no-log-prefix secure > "$LOGS/secure.log"
docker compose stop secure vulnerable >/dev/null
docker compose restart dynamodb-local >/dev/null
wait_container_healthy fleetsec-dynamodb-local
docker compose rm -sf dynamodb-init >/dev/null 2>&1 || true
docker compose up -d --no-deps dynamodb-init >/dev/null
wait_initializer
docker compose start secure vulnerable >/dev/null
wait_healthy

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
run_step "regression-users-duplicate" 0 python poc/tests/regression_users_duplicate.py --json-output "$RESULTS/regression-users-duplicate.json"
run_step "secure-hardening-check" 0 python poc/tests/secure_hardening_check.py --json-output "$RESULTS/hardening.json"
run_step "secure-startup-jwt-key" 0 python poc/tests/secure_startup.py --json-output "$RESULTS/startup.json"
run_step "regression-rate-limit-v07" 0 python poc/tests/regression_rate_limit.py --json-output "$RESULTS/regression-rate-limit.json"
run_step "regression-startup-readiness" 0 python poc/tests/regression_startup_readiness.py --json-output "$RESULTS/regression-startup-readiness.json"
run_step "regression-client-ip" 0 python poc/tests/regression_client_ip.py --json-output "$RESULTS/regression-client-ip.json"
run_step "isolation-zones" 0 python poc/tests/regression_isolation.py --json-output "$RESULTS/isolation.json"
run_step "host-isolation" 0 python poc/tests/host_isolation.py --json-output "$RESULTS/host-isolation.json"
run_step "v10-zones" 0 python poc/tests/regression_v10_zones.py --json-output "$RESULTS/v10-zones.json"
run_step "exposure-check" 0 python poc/tests/exposure_check.py --json-output "$RESULTS/exposure.json"
run_step "gitleaks-without-config" 1 local/tools/gitleaks.exe dir src --no-banner --redact --verbose --log-level error
run_step "gitleaks-with-config" 0 local/tools/gitleaks.exe dir src --config .gitleaks.toml --no-banner --redact --log-level error
mkdir -p local/tmp/gitleaks-probe
printf 'string api_key = "9f2c7a41d8e64b0fa3c5d1e7b8a2c4d6";\n' > local/tmp/gitleaks-probe/probe.cs  # gitleaks:allow synthetic negative probe; see .github/security/suppressions.json
run_step "gitleaks-other-secret" 1 local/tools/gitleaks.exe dir local/tmp/gitleaks-probe --config .gitleaks.toml --no-banner --redact --verbose --log-level error
python poc/tests/make_gitleaks_path_probe.py >/dev/null
run_step "gitleaks-same-value-other-path" 1 local/tools/gitleaks.exe dir local/tmp/gitleaks-same-value --config .gitleaks.toml --no-banner --redact --verbose --log-level error
run_step "gitleaks-aws-key" 1 python poc/tests/gitleaks_synthetic_probe.py --kind aws-key --gitleaks local/tools/gitleaks.exe
run_step "gitleaks-jwt" 1 python poc/tests/gitleaks_synthetic_probe.py --kind jwt --gitleaks local/tools/gitleaks.exe
run_step "gitleaks-db-password" 1 python poc/tests/gitleaks_synthetic_probe.py --kind db-password --gitleaks local/tools/gitleaks.exe
run_step "dotnet-restore-locked" 0 bash -c "dotnet restore src/FleetSec.Api.Vulnerable/FleetSec.Api.Vulnerable.csproj --locked-mode && dotnet restore src/FleetSec.Api.Secure/FleetSec.Api.Secure.csproj --locked-mode && dotnet restore lab/FleetSec.Sims/FleetSec.Sims.csproj --locked-mode && dotnet restore lab/FleetSec.Secrets/FleetSec.Secrets.csproj --locked-mode && dotnet restore lab/FleetSec.EdgeProxy/FleetSec.EdgeProxy.csproj --locked-mode && dotnet restore lab/FleetSec.DynamoInit/FleetSec.DynamoInit.csproj --locked-mode && dotnet restore tests/FleetSec.Api.Secure.Tests/FleetSec.Api.Secure.Tests.csproj --locked-mode"
run_step "dotnet-test-secure" 0 env DYNAMODB_SERVICE_URL=http://127.0.0.1:18000 \
  dotnet test tests/FleetSec.Api.Secure.Tests/FleetSec.Api.Secure.Tests.csproj -v q --nologo

echo "== 5/6 lab setup check (proves clean shutdown, fresh in-memory keys; leaves stack up)"
run_step "lab-setup-check" 0 python poc/tests/lab_setup_check.py --json-output "$RESULTS/lab-setup.json"

echo "== 6/6 secret hygiene scan over evidence/results/logs and live containers"
run_step "secret-leak-check" 0 python poc/tests/secret_leak_check.py --json-output "$RESULTS/secret-leak.json"

echo "== stop the lab"
docker compose down >/dev/null 2>&1 || true

echo "== verify no new Docker volumes remain"
docker volume ls -q | LC_ALL=C sort -u > "$RESULTS/volumes-after.txt"
NEW_VOLUMES="$(LC_ALL=C comm -13 "$RESULTS/volumes-before.txt" "$RESULTS/volumes-after.txt")"
if [ -n "$NEW_VOLUMES" ]; then
  echo "ERROR: new Docker volume(s) remain after docker compose down:"
  printf '%s\n' "$NEW_VOLUMES"
  STEP_FAILURES=$((STEP_FAILURES + 1))
else
  echo "ok: no new Docker volumes remain"
fi

echo
FINAL_EXIT=0
if [ "$STEP_FAILURES" -ne 0 ]; then
  echo "Evidence run FAILED: ${STEP_FAILURES} step(s) failed"
  FINAL_EXIT=1
else
  echo "Evidence run PASS: every step produced the expected exit code; outputs in ${EVIDENCE}/"
fi

if [ -n "${EVIDENCE_RUN_LABEL:-}" ]; then
  RUN_DIR="${EVIDENCE}/runs/${EVIDENCE_RUN_LABEL}"
  rm -rf "$RUN_DIR"
  mkdir -p "$RUN_DIR"
  for name in "${GENERATED_EVIDENCE[@]}"; do
    cp "${EVIDENCE}/${name}.txt" "$RUN_DIR"/
  done
  SCENARIO_F="$(python -c 'import json, sys
try:
    items = json.load(open(sys.argv[1], encoding="utf-8"))
    item = next(x for x in items if x.get("case", "").startswith("two replicas share the IP+account rate-limit state"))
    print(("PASS" if item.get("ok") else "FAIL") + " " + str(item.get("detail", "")))
except Exception as exc:
    print("FAIL scenario F result unavailable: " + type(exc).__name__)
' "${RESULTS}/regression-rate-limit.json")"
  {
    echo "# run: ${EVIDENCE_RUN_LABEL}"
    echo "# command: EVIDENCE_RUN_LABEL=${EVIDENCE_RUN_LABEL} bash scripts/run-evidence.sh"
    echo "# date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# commit: ${COMMIT}"
    echo "# scenario_f: ${SCENARIO_F}"
    echo "# exit_code: ${FINAL_EXIT}"
  } > "${RUN_DIR}/summary.txt"
fi

exit "$FINAL_EXIT"
