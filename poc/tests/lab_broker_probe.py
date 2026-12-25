"""Helpers to probe the secure-zone mTLS secrets broker from inside containers.

The scripts run inside a container with bash + openssl (provided by the lab images) and never
write secret values into the repository, evidence files or Docker configuration. The consumer
private key is generated inside the container and stays in its ephemeral /dev/shm; only the
public-key CSR is sent to the broker. The broker signs it with its in-memory CA and the client
then uses the signed certificate for mTLS. Private keys are removed on exit.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

PROBE_IMAGE = "fleetsec-lab-secure"
SECURE_ZONE = "fleetsec-secure-zone"
VULNERABLE_ZONE = "fleetsec-vulnerable-zone"


@dataclass
class BrokerProbeResult:
    enroll_status: int | None
    get_status: int | None
    body: str
    raw_error: str = ""


PROBE_TEMPLATE = r'''
set -u
tmp="$(mktemp -d /dev/shm/probe.XXXXXX 2>/dev/null || mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
exec 3<>/dev/tcp/secrets-broker/8090 || { echo "HTTP_CA_FAILED"; exit 0; }
printf 'GET /ca HTTP/1.1\r\nHost: secrets-broker\r\nConnection: close\r\n\r\n' >&3
cat <&3 | tr -d '\r' | sed -n '/-----BEGIN CERTIFICATE-----/,$p' > "$tmp/ca.pem"
exec 3<&- 3>&-
if [ ! -s "$tmp/ca.pem" ]; then echo "HTTP_CA_FAILED"; exit 0; fi

openssl req -new -newkey rsa:2048 -nodes -keyout "$tmp/client.key" -out "$tmp/client.csr" -subj "/CN=__CSR_CN__" >/dev/null 2>&1 || { echo "HTTP_KEYGEN_FAILED"; exit 0; }

if [ "__DO_ENROLL__" = "1" ]; then
  printf 'POST /enroll HTTP/1.1\r\nHost: secrets-broker\r\nContent-Type: application/x-pem-file\r\nContent-Length: %s\r\nConnection: close\r\n\r\n' "$(wc -c < "$tmp/client.csr")" > "$tmp/enroll.req"
  cat "$tmp/client.csr" >> "$tmp/enroll.req"
  timeout 15 openssl s_client -connect secrets-broker:8443 -servername secrets-broker -CAfile "$tmp/ca.pem" -verify_return_error -quiet < "$tmp/enroll.req" > "$tmp/enroll.out" 2>/dev/null || true
  printf '===ENROLL===\n'; cat "$tmp/enroll.out" 2>/dev/null || true
  sed -n '/-----BEGIN CERTIFICATE-----/,$p' "$tmp/enroll.out" > "$tmp/client.crt" 2>/dev/null || true
fi

if [ "__USE_SELF_SIGNED__" = "1" ]; then
  openssl req -x509 -new -key "$tmp/client.key" -out "$tmp/selfsigned.crt" -days 1 -subj "/CN=__CSR_CN__" >/dev/null 2>&1 || { echo "HTTP_SELFSIGNED_FAILED"; exit 0; }
  CERT_ARGS="-cert $tmp/selfsigned.crt -key $tmp/client.key"
elif [ -s "$tmp/client.crt" ]; then
  CERT_ARGS="-cert $tmp/client.crt -key $tmp/client.key"
else
  CERT_ARGS=""
fi

if [ -n "__SECRET_NAME__" ]; then
  printf 'GET /secrets/__SECRET_NAME__ HTTP/1.1\r\nHost: secrets-broker\r\nConnection: close\r\n\r\n' > "$tmp/get.req"
  timeout 15 openssl s_client -connect secrets-broker:8443 -servername secrets-broker -CAfile "$tmp/ca.pem" -verify_return_error -quiet $CERT_ARGS < "$tmp/get.req" > "$tmp/get.out" 2>/dev/null || true
  printf '===GET===\n'; cat "$tmp/get.out" 2>/dev/null || true
fi
'''


def _parse_http_response(text: str) -> tuple[int | None, str]:
    text = text.replace("\r\n", "\n").lstrip("\n")
    if "\n\n" in text:
        head, body = text.split("\n\n", 1)
    else:
        head, body = text, ""
    first = next((line.strip() for line in head.splitlines() if line.strip()), "")
    parts = first.split()
    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        try:
            return int(parts[1]), body.strip()
        except ValueError:
            pass
    return None, ""


def _run_probe(
    command: list[str],
    input_text: str,
    timeout: int = 60,
) -> BrokerProbeResult:
    proc = subprocess.run(
        command,
        input=input_text.encode("utf-8"),
        capture_output=True,
        timeout=timeout,
    )
    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace") if proc.stderr else ""
    enroll_status = None
    get_status = None
    body = ""
    if "===ENROLL===" in out:
        enroll_part = out.split("===ENROLL===", 1)[1]
        enroll_raw = enroll_part.split("===GET===", 1)[0]
        enroll_status, _ = _parse_http_response(enroll_raw)
    if "===GET===" in out:
        get_raw = out.split("===GET===", 1)[1]
        get_status, body = _parse_http_response(get_raw)
    return BrokerProbeResult(enroll_status, get_status, body, err[:200])


def _script(
    secret_name: str,
    *,
    do_enroll: bool,
    with_cert: bool,
    csr_cn: str,
    self_signed_get: bool,
) -> str:
    return (
        PROBE_TEMPLATE.replace("__DO_ENROLL__", "1" if do_enroll else "0")
        .replace("__USE_SELF_SIGNED__", "1" if self_signed_get else "0")
        .replace("__CSR_CN__", csr_cn)
        .replace("__SECRET_NAME__", secret_name)
    )


def probe_inside_container(
    container: str,
    secret_name: str = "",
    *,
    do_enroll: bool = True,
    with_cert: bool = True,
    csr_cn: str = "fleetsec-lab-consumer",
    self_signed_get: bool = False,
) -> BrokerProbeResult:
    script = _script(
        secret_name,
        do_enroll=do_enroll,
        with_cert=with_cert,
        csr_cn=csr_cn,
        self_signed_get=self_signed_get,
    )
    return _run_probe(
        ["docker", "exec", "-i", container, "bash", "-s"],
        script,
    )


def probe_from_untrusted_container(
    secret_name: str,
    *,
    network: str = SECURE_ZONE,
    ip: str = "203.0.113.190",
    do_enroll: bool = True,
    with_cert: bool = True,
    csr_cn: str = "fleetsec-lab-consumer",
    self_signed_get: bool = False,
) -> BrokerProbeResult:
    script = _script(
        secret_name,
        do_enroll=do_enroll,
        with_cert=with_cert,
        csr_cn=csr_cn,
        self_signed_get=self_signed_get,
    )
    return _run_probe(
        [
            "docker", "run", "--rm", "--network", network, "--ip", ip,
            "--entrypoint", "bash", "-i", PROBE_IMAGE, "-s",
        ],
        script,
        timeout=90,
    )
