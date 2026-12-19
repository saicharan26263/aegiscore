#!/usr/bin/env bash
# AegisCore Installer for Linux (systemd)
# Builds and installs aegis-daemon, aegisctl, rules, config, and systemd unit.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKIP_BUILD=false
FORCE_CONFIG=false

for arg in "$@"; do
    case "$arg" in
        --skip-build)
            SKIP_BUILD=true
            ;;
        --force-config)
            FORCE_CONFIG=true
            ;;
        -h|--help)
            cat <<'EOF'
Usage: sudo ./install.sh [OPTIONS]

Options:
  --skip-build     Use already-built target/release binaries instead of compiling
  --force-config   Overwrite existing /etc/aegiscore/aegiscore.toml (backs up old)
  -h, --help       Show this help
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 1
            ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Please run as root (e.g., sudo ./install.sh)" >&2
    exit 1
fi

find_cargo_bin() {
    if [[ -n "${SUDO_USER:-}" ]]; then
        local user_home
        user_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6 || true)"
        if [[ -n "${user_home}" && -x "${user_home}/.cargo/bin/cargo" ]]; then
            echo "${user_home}/.cargo/bin/cargo"
            return 0
        fi
    fi
    if [[ -x "/root/.cargo/bin/cargo" ]]; then
        echo "/root/.cargo/bin/cargo"
        return 0
    fi
    if command -v cargo >/dev/null 2>&1; then
        command -v cargo
        return 0
    fi
    return 1
}

if [[ "${SKIP_BUILD}" != "true" ]]; then
    if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
        echo "ERROR: C compiler (gcc/cc) not found (needed for native crates such as lz4-sys)." >&2
        echo "Install build tools first: apt install -y build-essential pkg-config (Debian/Ubuntu) | dnf groupinstall -y 'Development Tools' (Fedora/RHEL) | pacman -S base-devel (Arch)" >&2
        exit 1
    fi
    CARGO_BIN="$(find_cargo_bin || true)"
    if [[ -z "${CARGO_BIN}" ]]; then
        echo "ERROR: Rust/Cargo not found. Install Rust first: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
        exit 1
    fi
    CARGO_VER="$("${CARGO_BIN}" --version | awk '{print $2}')"
    CARGO_MINOR="$(echo "${CARGO_VER}" | cut -d. -f2 || echo 0)"
    CARGO_MAJOR="$(echo "${CARGO_VER}" | cut -d. -f1 || echo 0)"
    if [[ "${CARGO_MAJOR}" -eq 1 && "${CARGO_MINOR}" -lt 78 ]]; then
        echo "ERROR: Cargo ${CARGO_VER} at ${CARGO_BIN} is too old (requires >= 1.78 for Cargo.lock v4)." >&2
        echo "Install/update modern Rust via rustup: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
        exit 1
    fi
    echo "==> Building release binaries via ${CARGO_BIN} (${CARGO_VER})..."
    CARGO_DIR="$(dirname "${CARGO_BIN}")"
    if [[ -n "${SUDO_USER:-}" ]] && [[ "${CARGO_DIR}" != "/root/.cargo/bin" ]] && [[ -w "${ROOT_DIR}" ]] && [[ ! -e "${ROOT_DIR}/target" || -w "${ROOT_DIR}/target" ]]; then
        sudo -u "${SUDO_USER}" env "PATH=${CARGO_DIR}:${PATH}" bash -c "cd '${ROOT_DIR}' && cargo build --workspace --release"
    else
        (cd "${ROOT_DIR}" && PATH="${CARGO_DIR}:${PATH}" cargo build --workspace --release)
    fi
fi

DAEMON_BIN="${ROOT_DIR}/target/release/aegis-daemon"
CLI_BIN="${ROOT_DIR}/target/release/aegisctl"
if [[ ! -x "${DAEMON_BIN}" || ! -x "${CLI_BIN}" ]]; then
    echo "ERROR: Release binaries not found in ${ROOT_DIR}/target/release/." >&2
    exit 1
fi

echo "==> Installing binaries to /usr/local/bin..."
systemctl stop aegiscore.service 2>/dev/null || true
install -m 0755 "${DAEMON_BIN}" /usr/local/bin/aegis-daemon
install -m 0755 "${CLI_BIN}" /usr/local/bin/aegisctl

echo "==> Creating directories and installing rules/parsers..."
mkdir -p /etc/aegiscore/rules /etc/aegiscore/parsers /var/lib/aegiscore /var/log/aegiscore
cp -f "${ROOT_DIR}"/aegis-rules/rules/*.yaml /etc/aegiscore/rules/
cp -f "${ROOT_DIR}"/aegis-rules/parsers/*.yaml /etc/aegiscore/parsers/

if [[ ! -f /etc/aegiscore/aegiscore.toml || "${FORCE_CONFIG}" == "true" ]]; then
    if [[ -f /etc/aegiscore/aegiscore.toml ]]; then
        cp -f /etc/aegiscore/aegiscore.toml "/etc/aegiscore/aegiscore.toml.bak.$(date +%s)"
    fi
    install -m 0644 "${ROOT_DIR}/aegiscore.toml" /etc/aegiscore/aegiscore.toml
else
    echo "==> Keeping existing /etc/aegiscore/aegiscore.toml (pass --force-config to replace)"
fi

echo "==> Installing systemd service..."
install -m 0644 "${ROOT_DIR}/aegiscore.service" /etc/systemd/system/aegiscore.service
systemctl daemon-reload
systemctl reset-failed aegiscore.service 2>/dev/null || true
systemctl enable --now aegiscore.service

sleep 2
echo "==> Service status:"
systemctl status aegiscore.service --no-pager || true
echo ""
echo "==> Runtime environment check:"
if [[ -f /var/log/auth.log || -f /var/log/syslog || -f /var/log/secure || -f /var/log/messages ]]; then
    echo "  Log source : plain-text system logs detected"
elif command -v journalctl >/dev/null 2>&1; then
    echo "  Log source : systemd-journald automatic stream (no rsyslog required)"
else
    echo "  Log source : waiting for configured log_paths"
fi
if command -v nft >/dev/null 2>&1; then
    echo "  Firewall   : nftables active backend ready"
elif command -v iptables >/dev/null 2>&1; then
    echo "  Firewall   : iptables fallback backend ready"
else
    echo "  Firewall   : WARNING - neither nft nor iptables found; install nftables or iptables for active IP blocking"
fi
echo ""
echo "Installation complete!"
echo "  Dashboard: http://127.0.0.1:8080"
echo "  CLI check: aegisctl status && aegisctl peers"
