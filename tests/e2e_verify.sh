#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="/tmp/aegis-e2e"
API_PORT="18080"
API_URL="http://127.0.0.1:${API_PORT}"
DAEMON_PID=""

if [[ -x "${ROOT_DIR}/target/release/aegiscore" ]]; then
    DAEMON_BIN="${ROOT_DIR}/target/release/aegiscore"
elif [[ -x "${ROOT_DIR}/target/release/aegis-daemon" ]]; then
    DAEMON_BIN="${ROOT_DIR}/target/release/aegis-daemon"
else
    echo "ERROR: Missing release daemon binary in ${ROOT_DIR}/target/release/" >&2
    exit 1
fi

if [[ -x "${ROOT_DIR}/target/release/aegisctl" ]]; then
    CLI_BIN="${ROOT_DIR}/target/release/aegisctl"
elif [[ -x "${ROOT_DIR}/target/release/aegis-cli" ]]; then
    CLI_BIN="${ROOT_DIR}/target/release/aegis-cli"
else
    echo "ERROR: Missing release CLI binary in ${ROOT_DIR}/target/release/" >&2
    exit 1
fi

cleanup() {
    local exit_code=$?
    if [[ "${exit_code}" -ne 0 ]] && [[ -f "${WORK_DIR}/daemon.stdout.log" ]]; then
        echo "" >&2
        echo "=== Daemon log tail ===" >&2
        tail -n 50 "${WORK_DIR}/daemon.stdout.log" >&2 || true
    fi
    if [[ -n "${DAEMON_PID}" ]] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
        kill -TERM "${DAEMON_PID}" 2>/dev/null || true
        for _ in $(seq 1 20); do
            if ! kill -0 "${DAEMON_PID}" 2>/dev/null; then
                break
            fi
            sleep 0.25
        done
        if kill -0 "${DAEMON_PID}" 2>/dev/null; then
            kill -9 "${DAEMON_PID}" 2>/dev/null || true
        fi
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete element inet aegiscore blocklist_v4 '{ 198.51.100.42 }' 2>/dev/null || true
        nft delete element inet aegiscore blocklist_v4 '{ 203.0.113.99 }' 2>/dev/null || true
    fi
    rm -rf "${WORK_DIR}"
    exit "${exit_code}"
}
trap cleanup EXIT

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/watched" "${WORK_DIR}/rules" "${WORK_DIR}/parsers"
cp -f "${ROOT_DIR}"/aegis-rules/rules/*.yaml "${WORK_DIR}/rules/"
cp -f "${ROOT_DIR}"/aegis-rules/parsers/*.yaml "${WORK_DIR}/parsers/"
: > "${WORK_DIR}/auth.log"

cat > "${WORK_DIR}/aegiscore.toml" <<EOF
mode = "standalone"

[api]
listen_addr = "127.0.0.1:${API_PORT}"
cors_origins = ["*"]

[ingestion]
log_paths = ["${WORK_DIR}/auth.log"]
journal_units = []
fim_paths = ["${WORK_DIR}/watched"]
network_interfaces = []
docker = false
containerd = false

[detection]
rules_dir = "${WORK_DIR}/rules"
parsers_dir = "${WORK_DIR}/parsers"
enable_anomaly = true
anomaly_window = 300
max_buckets = 10000
bucket_ttl = 3600

[enforcement]
ebpf_enabled = true
fallback_order = ["nftables", "iptables"]

[enforcement.bouncers]

[ui]
enabled = true
listen_addr = "127.0.0.1:${API_PORT}"

[logging]
level = "info"
format = "json"
file = "${WORK_DIR}/aegiscore.log"
max_size = 10485760
max_files = 3

[storage]
enabled = true
path = "${WORK_DIR}/state.redb"
max_alerts = 500
EOF

echo "=== Starting daemon: ${DAEMON_BIN} --mode standalone --config ${WORK_DIR}/aegiscore.toml ==="
"${DAEMON_BIN}" --mode standalone --config "${WORK_DIR}/aegiscore.toml" >"${WORK_DIR}/daemon.stdout.log" 2>&1 &
DAEMON_PID=$!

for i in $(seq 1 60); do
    if curl -fsS "${API_URL}/api/v1/health" >/dev/null 2>&1; then
        break
    fi
    if ! kill -0 "${DAEMON_PID}" 2>/dev/null; then
        echo "ERROR: Daemon exited prematurely. Log:" >&2
        cat "${WORK_DIR}/daemon.stdout.log" >&2
        exit 1
    fi
    sleep 0.25
done

if ! curl -fsS "${API_URL}/api/v1/health" >/dev/null 2>&1; then
    echo "ERROR: Daemon API did not become ready on ${API_URL}" >&2
    cat "${WORK_DIR}/daemon.stdout.log" >&2
    exit 1
fi

echo ""
echo "=== Test 1: CLI & Web UI Health ==="
STATUS_OUT="$("${CLI_BIN}" --api-url "${API_URL}" status)"
echo "${STATUS_OUT}"
UI_CODE="$(curl -s -o "${WORK_DIR}/ui.html" -w "%{http_code}" "${API_URL}/")"
echo "Web UI HTTP Status: ${UI_CODE}"
if [[ "${UI_CODE}" != "200" ]] || ! grep -q "AegisCore Dashboard" "${WORK_DIR}/ui.html"; then
    echo "FAIL: Web UI did not return HTTP 200 with dashboard HTML" >&2
    exit 1
fi
echo "PASS: Test 1 (CLI status & Web UI HTTP 200)"

echo ""
echo "=== Test 2: SSH Brute-Force -> Alert & Auto-Ban ==="
for n in $(seq 1 10); do
    echo "Dec 16 23:00:0${n} e2e-host sshd[1234]: Failed password for invalid user admin from 198.51.100.42 port 5432${n} ssh2" >> "${WORK_DIR}/auth.log"
done
sleep 1.5

ALERTS_OUT="$("${CLI_BIN}" --api-url "${API_URL}" alerts)"
echo "Alerts after SSH brute-force:"
echo "${ALERTS_OUT}"
if ! echo "${ALERTS_OUT}" | grep -q "198.51.100.42"; then
    echo "FAIL: Expected SSH brute-force alert for 198.51.100.42" >&2
    exit 1
fi

DECISIONS_OUT="$("${CLI_BIN}" --api-url "${API_URL}" decisions list)"
echo "Decisions after SSH brute-force:"
echo "${DECISIONS_OUT}"
if ! echo "${DECISIONS_OUT}" | grep -q "198.51.100.42"; then
    echo "FAIL: Expected auto-ban decision for 198.51.100.42" >&2
    exit 1
fi
echo "PASS: Test 2 (SSH brute-force alert & auto-ban)"

echo ""
echo "=== Test 3: WAF Inline Attack Blocking ==="
SQLI_CODE="$(curl -s -o "${WORK_DIR}/sqli.json" -w "%{http_code}" -G "${API_URL}/waf" --data-urlencode "q=' OR 1=1--")"
echo "SQLi HTTP Status: ${SQLI_CODE} ($(cat "${WORK_DIR}/sqli.json"))"
if [[ "${SQLI_CODE}" != "403" ]]; then
    echo "FAIL: Expected HTTP 403 for SQLi payload, got ${SQLI_CODE}" >&2
    exit 1
fi

XSS_CODE="$(curl -s -o "${WORK_DIR}/xss.json" -w "%{http_code}" -X POST "${API_URL}/waf" -d "<script>alert(1)</script>")"
echo "XSS HTTP Status: ${XSS_CODE} ($(cat "${WORK_DIR}/xss.json"))"
if [[ "${XSS_CODE}" != "403" ]]; then
    echo "FAIL: Expected HTTP 403 for XSS payload, got ${XSS_CODE}" >&2
    exit 1
fi

CLEAN_CODE="$(curl -s -o "${WORK_DIR}/clean.json" -w "%{http_code}" "${API_URL}/waf?q=hello")"
echo "Clean request HTTP Status: ${CLEAN_CODE} ($(cat "${WORK_DIR}/clean.json"))"
if [[ "${CLEAN_CODE}" != "200" ]]; then
    echo "FAIL: Expected HTTP 200 for clean request, got ${CLEAN_CODE}" >&2
    exit 1
fi
echo "PASS: Test 3 (WAF SQLi=403, XSS=403, Clean=200)"

echo ""
echo "=== Test 4: File Integrity Monitoring ==="
echo "root:x:0:0:root:/root:/bin/bash" > "${WORK_DIR}/watched/passwd"
echo "attacker:x:0:0:root:/root:/bin/bash" >> "${WORK_DIR}/watched/passwd"
sleep 1.5

FIM_ALERTS_OUT="$("${CLI_BIN}" --api-url "${API_URL}" alerts)"
echo "Alerts after FIM change:"
echo "${FIM_ALERTS_OUT}"
if ! echo "${FIM_ALERTS_OUT}" | grep -q "File Integrity Change" || ! echo "${FIM_ALERTS_OUT}" | grep -q "${WORK_DIR}/watched/passwd"; then
    echo "FAIL: Expected FIM alert for ${WORK_DIR}/watched/passwd" >&2
    exit 1
fi
echo "PASS: Test 4 (FIM alert detected)"

echo ""
echo "=== Test 5: Manual Block/Unblock ==="
BLOCK_OUT="$("${CLI_BIN}" --api-url "${API_URL}" block 203.0.113.99)"
echo "${BLOCK_OUT}"
AFTER_BLOCK="$("${CLI_BIN}" --api-url "${API_URL}" decisions list)"
if ! echo "${AFTER_BLOCK}" | grep -q "203.0.113.99"; then
    echo "FAIL: 203.0.113.99 not listed after block" >&2
    exit 1
fi

UNBLOCK_OUT="$("${CLI_BIN}" --api-url "${API_URL}" unblock 203.0.113.99)"
echo "${UNBLOCK_OUT}"
AFTER_UNBLOCK="$("${CLI_BIN}" --api-url "${API_URL}" decisions list)"
if echo "${AFTER_UNBLOCK}" | grep -q "203.0.113.99"; then
    echo "FAIL: 203.0.113.99 still listed after unblock" >&2
    exit 1
fi
echo "PASS: Test 5 (Manual block & unblock)"

echo ""
echo "=== Test 6: Forensic Context & Restart Persistence (redb) ==="
ALERTS_JSON="$(curl -s "${API_URL}/api/v1/alerts")"
if ! echo "${ALERTS_JSON}" | grep -q '"site":"sshd"' || ! echo "${ALERTS_JSON}" | grep -q '"users":"admin ('; then
    echo "FAIL: Expected forensic site/users metadata in alerts JSON: ${ALERTS_JSON}" >&2
    exit 1
fi

kill -TERM "${DAEMON_PID}"
wait "${DAEMON_PID}" 2>/dev/null || true

"${DAEMON_BIN}" --mode standalone --config "${WORK_DIR}/aegiscore.toml" >"${WORK_DIR}/daemon2.stdout.log" 2>&1 &
DAEMON_PID=$!

for i in $(seq 1 60); do
    if curl -fsS "${API_URL}/api/v1/health" >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
done
sleep 1

RESTORED_ALERTS="$("${CLI_BIN}" --api-url "${API_URL}" alerts)"
RESTORED_DECISIONS="$("${CLI_BIN}" --api-url "${API_URL}" decisions list)"
if ! echo "${RESTORED_ALERTS}" | grep -q "198.51.100.42"; then
    echo "FAIL: Alerts did not persist across restart" >&2
    exit 1
fi
if ! echo "${RESTORED_DECISIONS}" | grep -q "198.51.100.42"; then
    echo "FAIL: Active decision 198.51.100.42 did not persist across restart" >&2
    exit 1
fi
if command -v nft >/dev/null 2>&1 && ! nft list table inet aegiscore 2>/dev/null | grep -q "198.51.100.42"; then
    echo "FAIL: Persisted block 198.51.100.42 was not re-enforced in nftables after restart" >&2
    exit 1
fi
echo "PASS: Test 6 (Forensic metadata & redb restart persistence)"

echo ""
echo "ALL 6 E2E TESTS PASSED!"
