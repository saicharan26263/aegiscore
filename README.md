# AegisCore 🛡️

**Next-Generation Open-Source IDS/IPS/WAF/EDR Engine**

AegisCore combines the strengths of CrowdSec (behavioral log analysis, decoupled detection/remediation, collaborative threat intelligence) while eliminating every limitation — adding kernel-level eBPF/XDP packet dropping, host File Integrity Monitoring, lightweight Deep Packet Inspection, peer-to-peer multi-node decision syncing, and a built-in self-hosted Web UI — **with zero paywalls**.

## 🎯 Design Principles

| Principle | Implementation |
|-----------|----------------|
| **Extreme Efficiency** | Rust + tokio async runtime, zero GC pauses, static single-binary |
| **Universal Compatibility** | Runs on ARMv6/128MB RAM to modern x86_64/ARM64 servers |
| **Unified Architecture** | Single binary: `standalone` / `sensor` / `brain` / `bouncer` modes |
| **Detect Anywhere, Enforce Everywhere** | Logs + FIM + Network → Single Engine → eBPF/nftables/Cloud/WAF |

---

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                              AEGISCORE DAEMON (Single Binary)                        │
├─────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                      │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐             │
│  │   INGESTION  │  │  DETECTION   │  │  ENFORCEMENT │  │     P2P      │             │
│  │   MODULE     │──│   ENGINE     │──│   MODULE     │──│   MESH       │             │
│  └──────────────┘  └──────────────┘  └──────────────┘  └──────────────┘             │
│        │                  │                  │                  │                    │
│        ▼                  ▼                  ▼                  ▼                    │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │                         LOCAL STATE STORE (sled / redb / SQLite)             │   │
│  │  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐    │   │
│  │  │ Events  │ │ Alerts  │ │Decisions│ │ Buckets │ │  Rules  │ │  Peers  │    │   │
│  │  └─────────┘ └─────────┘ └─────────┘ └─────────┘ └─────────┘ └─────────┘    │   │
│  └──────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                      │
└─────────────────────────────────────────────────────────────────────────────────────┘
                                    │
        ┌───────────────────────────┼───────────────────────────┐
        ▼                           ▼                           ▼
┌───────────────┐           ┌───────────────┐           ┌───────────────┐
│   eBPF/XDP    │           │  FALLBACK     │           │  APP/EDGE     │
│   (Kernel)    │           │  (nftables/   │           │  BOUNCERS     │
│   Wire-speed  │           │   iptables/   │           │  (Nginx/      │
│   drop        │           │   pf/WFP)     │           │   Cloudflare/ │
└───────────────┘           └───────────────┘           │   AWS WAF)    │
                                                        └───────────────┘

┌─────────────────────────────────────────────────────────────────────────────────────┐
│                            EMBEDDED WEB UI (HTMX + Alpine.js)                       │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐   │
│  │  Dashboard  │ │  Decisions  │ │   Alerts    │ │   Rules     │ │   Peers     │   │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 📦 Crate Structure

```
aegiscore/
├── aegis-common/      # Core data models (SecurityEvent, Alert, Decision, Rules)
├── aegis-daemon/      # Main daemon: ingestion, detection, enforcement orchestration
├── aegis-ebpf/        # eBPF/XDP programs + userspace managers
├── aegis-waf/         # HTTP/WAF module (OWASP CRS, virtual patching)
├── aegis-p2p/         # libp2p gossip mesh for threat intel sharing
├── aegis-ui/          # Embedded web dashboard (rust-embed + HTMX/Alpine.js)
├── aegis-cli/         # aegisctl CLI (status, decisions, rules, explain)
├── aegis-rules/       # Default rules & parsers (YAML)
└── build.sh           # Cross-compilation build script
```

---

## 🚀 Quick Start

### Prerequisites

- **Rust 1.75+** (via `rustup`)
- **Linux kernel 4.18+** for eBPF/XDP (fallback to nftables/iptables on older kernels)
- **Clang/LLVM** for eBPF compilation
- **Optional**: `aarch64-linux-gnu-gcc`, `arm-linux-gnueabihf-gcc` for cross-compilation

### Build

```bash
# Clone and build for native architecture
git clone https://github.com/aegiscore/aegiscore
cd aegiscore
chmod +x build.sh
./build.sh

# Cross-compile for multiple architectures
./build.sh -a x86_64-unknown-linux-gnu,aarch64-unknown-linux-gnu,armv7-unknown-linux-gnueabihf

# Build with all features
./build.sh -f "ebpf,waf,p2p,ui"

# Debug build
./build.sh -m debug
```

### Install

```bash
# From built artifacts
sudo tar -xzf target/aegiscore-dist/aegiscore-x86_64-unknown-linux-gnu.tar.gz -C /usr/local/bin/
sudo cp aegiscore.service /etc/systemd/system/
sudo cp aegiscore.toml /etc/aegiscore/

# Create user and directories
sudo useradd -r -s /bin/false aegiscore
sudo mkdir -p /etc/aegiscore/{rules,parsers} /var/lib/aegiscore /var/log/aegiscore
sudo chown -R aegiscore:aegiscore /etc/aegiscore /var/lib/aegiscore /var/log/aegiscore

# Install default rules
cp aegis-rules/rules/*.yaml /etc/aegiscore/rules/
cp aegis-rules/parsers/*.yaml /etc/aegiscore/parsers/
```

### Run

```bash
# Start service
sudo systemctl daemon-reload
sudo systemctl enable --now aegiscore

# Check status
sudo systemctl status aegiscore
sudo journalctl -u aegiscore -f

# Access dashboard
open http://127.0.0.1:8080
```

---

## 🎮 CLI Usage (`aegisctl`)

```bash
# System status
aegisctl status

# Metrics (Prometheus format)
aegisctl metrics

# List active blocks
aegisctl decisions

# Block an IP
aegisctl block 192.168.1.100 --action drop --reason "Suspicious activity" --duration 3600

# Block a CIDR
aegisctl block 192.168.1.0/24 --action tarpit

# Remove a block
aegisctl unblock <decision-id>

# View alerts
aegisctl alerts --limit 100 --severity high

# View rules
aegisctl rules --enabled

# View anomalies
aegisctl anomalies

# View P2P peers
aegisctl peers

# View config
aegisctl config

# Dry-run log analysis (explain)
aegisctl explain --line "Failed password for root from 192.168.1.50 port 22"

# Generate shell completions
aegisctl completions bash > /etc/bash_completion.d/aegisctl
aegisctl completions zsh > ~/.zsh/completions/_aegisctl
```

---

## 📝 Configuration

See `aegiscore.toml` for full configuration. Key sections:

```toml
mode = "standalone"  # standalone, sensor, brain, bouncer

[api]
listen_addr = "127.0.0.1:8080"
# auth_token = "secure-token"

[ingestion]
log_paths = ["/var/log/nginx", "/var/log/auth.log"]
fim_paths = ["/etc/passwd", "/etc/shadow", "/var/www"]
network_interfaces = ["eth0"]

[detection]
rules_dir = "/etc/aegiscore/rules"
max_buckets = 100000
enable_anomaly = true

[enforcement]
ebpf_enabled = true
fallback_order = ["nftables", "iptables"]

[p2p]
listen_addr = "/ip4/0.0.0.0/tcp/9000"
bootstrap_peers = ["/ip4/x.x.x.x/tcp/9000/p2p/12D3KooW..."]

[ui]
enabled = true
listen_addr = "127.0.0.1:8080"
```

---

## 📋 Rule Format (YAML)

```yaml
id: "ssh-bruteforce"
name: "SSH Brute Force Detection"
description: "Detects repeated failed SSH login attempts"
category: "authentication"
severity: "high"
capacity: 10              # Max events before trigger
leak_speed: 0.0167        # Events per second leaked (1/min)
group_by:
  - "source_ip"           # Grouping keys
filter:
  type: "and"
  exprs:
    - type: "category"
      value: "authentication"
    - type: "contains"
      field: "message"
      value: "Failed password"
distinct:                 # Optional: track unique values
  field: "user_id"
  threshold: 5
  window: 300
actions:
  - "drop"                # drop, reject, tarpit, challenge, alert, allow
duration: 3600            # Seconds (0 = permanent)
enabled: true
metadata:
  mitre_technique: "T1110.001"
```

---

## 🔧 Advanced Features

### eBPF/XDP Wire-Speed Filtering

```bash
# Check kernel support
uname -r  # Must be >= 4.18

# Load XDP program (auto-detected by daemon)
# Attaches to NIC driver, drops packets BEFORE sk_buff allocation
# ~10M pps per core on modern hardware
```

### File Integrity Monitoring (FIM)

```toml
[ingestion]
fim_paths = [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/etc/ssh/sshd_config", "/root/.ssh/authorized_keys",
    "/var/www", "/etc/crontab"
]
```
Uses `fanotify` (modern) with `inotify` fallback. Detects: create, modify, delete, rename, attribute changes.

### Process Execution Monitoring

```bash
# Hooks into execve via eBPF tracepoints
# Detects: reverse shells, unauthorized cron jobs, rootkit behavior
# Captures: pid, ppid, uid, exe, args, env, cwd
```

### P2P Threat Intelligence

```toml
[p2p]
listen_addr = "/ip4/0.0.0.0/tcp/9000"
bootstrap_peers = ["/ip4/1.2.3.4/tcp/9000/p2p/12D3KooW..."]
enable_mdns = true
enable_kad = true
topic = "aegiscore-threats"
```
- Encrypted gossip mesh (Noise + libp2p)
- Automatic decision sync across fleet
- No central SaaS dependency
- Supports community feeds (FireHOL, AbuseIPDB, Spamhaus, Tor exits)

### Anomaly Detection (Zero-Config)

Built-in statistical anomaly detection using EWMA + Z-score:
- Rolling window baselines (no manual thresholds)
- Detects spikes in 4xx/5xx, bandwidth, failed logins
- Configurable sensitivity (`z_score_threshold: 3.0`)

---

## 📊 Metrics & Monitoring

Prometheus metrics at `http://127.0.0.1:9090/metrics`:

```
aegiscore_events_processed_total
aegiscore_alerts_generated_total
aegiscore_decisions_active
aegiscore_ebpf_packets_dropped_total
aegiscore_waf_requests_blocked_total
aegiscore_fim_events_total
aegiscore_process_events_total
aegiscore_p2p_peers_connected
```

---

## 🏗️ Development

### Running Tests

```bash
# Unit tests
cargo test --workspace

# Integration tests (require root for eBPF)
sudo cargo test --workspace -- --ignored
```

### Adding Rules

```bash
# Create rule YAML in /etc/aegiscore/rules/
# Reload via API or SIGHUP
curl -X POST http://127.0.0.1:8080/api/v1/rules/reload
```

### Building eBPF Programs

```bash
cd aegis-ebpf
cargo build --target bpfel-unknown-none -Z build-std=core,alloc -Z build-std-features=compiler-builtins-mem
```

---

## 📖 API Reference

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/health` | GET | Health check |
| `/api/v1/stats` | GET | System statistics |
| `/api/v1/decisions` | GET | List decisions |
| `/api/v1/decisions` | POST | Create decision |
| `/api/v1/decisions/:id` | DELETE | Remove decision |
| `/api/v1/alerts` | GET | List alerts |
| `/api/v1/rules` | GET | List rules |
| `/api/v1/rules` | POST | Create rule |
| `/api/v1/metrics` | GET | Prometheus metrics |
| `/api/v1/peers` | GET | List P2P peers |
| `/api/v1/config` | GET | Get configuration |
| `/ws` | WS | Real-time updates |

---

## 🛡️ Security Considerations

- **Least Privilege**: Runs as non-root user `aegiscore` with minimal capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`, `CAP_PERFMON`)
- **Systemd Hardening**: `ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`
- **eBPF Safety**: All BPF programs verified by kernel verifier; no arbitrary code execution
- **P2P Encryption**: All mesh traffic encrypted via Noise protocol
- **Audit Trail**: All decisions logged with full context

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure `cargo test --workspace` passes
5. Submit PR with detailed description

---

## 📄 License

MIT OR Apache-2.0

---

## 🙏 Acknowledgments

- **CrowdSec** — Inspiration for behavioral detection architecture
- **aya-rs** — Excellent eBPF framework for Rust
- **libp2p** — P2P networking stack
- **OWASP CRS** — Web application attack signatures
- **Rust Community** — For making systems programming safe and fast

---

**AegisCore** — *Your infrastructure's immune system.* 🛡️