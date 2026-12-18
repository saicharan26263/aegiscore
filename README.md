# AegisCore 🛡️

**Next-Generation Open-Source IDS / IPS / WAF / EDR Engine in Rust**

AegisCore unifies behavioral log analysis, real-time File Integrity Monitoring (FIM), an inline HTTP Web Application Firewall (WAF), statistical anomaly detection, decentralized peer-to-peer threat sharing, automated `nftables`/`iptables` firewall blocking, a full CLI (`aegisctl`), and a zero-dependency embedded Web Dashboard in a fast, memory-safe Rust workspace.

---

## ✨ What AegisCore Can Do

### 1. Real-Time Log Ingestion & Behavioral Detection (`aegis-daemon`)
- **Live Log Tailing:** Watches files and directories (`/var/log/auth.log`, `/var/log/syslog`, `/var/log/nginx`, `/var/log/apache2`) via `inotify`, starting from EOF for existing logs and position `0` for newly created files while ignoring compressed archives (`.gz`, `.xz`, `.bz2`, `.zst`, `.zip`).
- **Automatic Field Extraction:** Parses source IPv4/IPv6 addresses, usernames (`user_id` across `sshd`, `sudo`, and `pam_unix`), HTTP methods/paths/status codes, and syslog auth facility categorization.
- **Leaky-Bucket Engine + Cached Regex:** Evaluates YAML behavioral rules in real time with per-key leaky buckets (`source_ip`, `user_id`, `path`, etc.), cooldowns (automatically cleared on explicit operator `unblock`), LRU eviction, distinct-value tracking, and thread-safe cached regexes.

### 2. Multi-Stage Kill-Chain Correlation & 10 Built-In MITRE ATT&CK Rules (`aegis-rules`)
| Rule / Scenario ID | Type | Severity | Action | MITRE ATT&CK | What It Detects |
|---|---|---|---|---|---|
| `ssh-bruteforce` | Rule | High | Drop (`3600s`) | `T1110.001` | Repeated failed SSH logins from the same IP (`10` attempts) |
| `http-4xx-flood` | Rule | Medium | Tarpit (`1800s`) | `T1595.001` | Web probing across `50+` distinct paths returning `4xx` |
| `port-scan` | Rule | Medium | Drop (`3600s`) | `T1595.001` | Connection probes across `15+` distinct ports |
| `http-sql-injection` | Rule | Critical | Drop (`86400s`) | `T1190` | SQL injection attempts in HTTP URIs / bodies |
| `http-xss` | Rule | High | Drop (`86400s`) | `T1059.007` | Cross-Site Scripting payloads in HTTP requests |
| `reverse-shell-c2` | Rule | Critical | Drop (`86400s`) | `T1059` | Immediate trigger on `/dev/tcp/`, `bash -i`, `nc -e`, Python socket shells, `curl/wget \| sh`, `mkfifo /tmp/` |
| `privesc-sudo-tamper` | Rule | Critical | Drop / Alert | `T1548`, `T1098` | `sudo` auth failures (`authentication failure`, `incorrect password attempts`, `user NOT in sudoers`) or FIM tampering on `/etc/sudoers`, `/etc/passwd`, `/etc/shadow`, `authorized_keys` |
| `persistence-implant` | Rule | High | Alert | `T1053.003`, `T1543.002` | FIM modifications inside `/etc/crontab`, `/etc/cron.d`, `/etc/systemd/system`, `/root/.ssh` |
| `distributed-password-spray` | Rule | High | Alert | `T1110.003` | Groups failed auth attempts by `user_id` (`8` within a minute window) across distinct botnet IPs |
| `killchain-recon-to-exploit` | Scenario | Critical | Drop (`86400s`) | `TA0043`, `TA0001`, `TA0002` | Two-stage chain: Stage 1 recon (`port-scan` / `http-4xx-flood`) -> Stage 2 exploit/brute-force from same IP within `900s` |

### 3. Automated Firewall Enforcement (`aegis-ebpf` & `EnforcementManager`)
- **Kernel `nftables` & `iptables` Enforcement:** Maintains `table inet aegiscore` sets (`blocklist_v4`, `blocklist_v6`, `blocklist_cidr_v4`, `blocklist_cidr_v6`) and falls back to `iptables`/`ipset` if configured.
- **Safety Allowlisting:** Built-in protection ensuring loopback addresses (`127.0.0.1/32`, `::1/128`) and configured `[enforcement].allowlist` CIDRs can never be blocked.
- **TTL Expiry & Instant Unblock:** Expired blocks are automatically evicted; explicit unblocking via CLI or Web UI immediately removes the kernel firewall rule and clears bucket cooldowns.

### 4. Inline Web Application Firewall (`aegis-waf`)
- Inspects HTTP requests hitting `/waf` and UI routes across URI, query args, headers, and body (including URL percent-decoding) for SQL Injection, XSS, Path Traversal (`../`, `..\`), Command Injection, and custom regex patterns, returning HTTP `403 Forbidden` JSON responses and raising alerts.

### 5. Real-Time File Integrity Monitoring (FIM)
- Watches critical system directories and files (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/root/.ssh`, `/var/www`, `/etc/crontab`, `/etc/cron.d`, `/etc/systemd/system`) via `inotify` for create, modify, and delete events.

### 6. Statistical Anomaly Detection, P2P Mesh & Threat Feeds
- **Zero-Config Anomaly Detection:** Tracks EWMA mean, standard deviation, and Z-score baselines on `events_per_sec` and `events_ingested`.
- **Decentralized P2P Sharing (`aegis-p2p`):** Uses `libp2p` (TCP, Noise encryption, Yamux, Gossipsub, Kademlia DHT, mDNS, and Ed25519 signature verification) to share threat decisions and banlists across nodes.
- **Threat Feed Ingestor:** Supports pulling FireHOL, Spamhaus DROP/EDROP, Tor exit nodes, or plain IP/CIDR blocklists when `[threat_feeds]` is configured.

### 7. Self-Contained Web Dashboard (`aegis-ui`) & CLI (`aegisctl`)
- **Embedded Web UI (`http://127.0.0.1:8080/`):** Zero external CDN dependencies (pure vanilla JS + HiDPI Canvas 2D charts), live WebSocket (`/ws`) telemetry updates, interactive Block/Unblock IP/CIDR modal, rule/alert/decision search & filters, anomaly metric cards, P2P peer inspection, and runtime settings editor.
- **Prometheus Metrics:** Exposed at `/api/v1/metrics` (and optional standalone listener on `:9090` when free).

---

## 🏗️ Workspace & Architecture

```text
aegiscore/
├── aegis-common/        # Shared event, alert, decision, rule, scenario, and config models
├── aegis-daemon/        # Main daemon (ingestion, detection, WAF integration, enforcement, REST/WS API)
├── aegis-ebpf/          # Kernel enforcement manager (nftables/iptables fallback + Aya XDP/BPF scaffolding)
├── aegis-waf/           # HTTP WAF engine (SQLi, XSS, path traversal, command injection, URL decoding)
├── aegis-p2p/           # libp2p gossip mesh + Noise + Kademlia + Ed25519 decision sharing
├── aegis-ui/            # Self-contained embedded Web Dashboard served via rust-embed
├── aegis-cli/           # aegisctl CLI client binary
├── aegis-rules/         # Default YAML rules, multi-stage scenarios, and log parser configs
├── tests/e2e_verify.sh  # Isolated end-to-end verification suite
├── aegiscore.toml       # Default daemon configuration
├── aegiscore.service    # Systemd unit file
├── build.sh             # Multi-architecture release build script
└── install.sh           # Automated Linux systemd build & install script
```

---

## 🚀 Quick Start (Linux / systemd)

### Prerequisites
- **OS:** Linux with `systemd` and `nftables` (or `iptables`)
- **Toolchain:** Rust toolchain (`rustup` / `cargo`), `git`, `curl`, `build-essential`, `pkg-config`

```bash
# Ubuntu / Debian / Kali Linux prerequisites
sudo apt update
sudo apt install -y git curl build-essential pkg-config nftables
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

### Automated Build & Install
```bash
git clone https://github.com/saicharan26263/aegiscore.git
cd aegiscore
sudo ./install.sh
```

`install.sh` compiles the release binaries (`aegis-daemon` and `aegisctl`), installs them to `/usr/local/bin/`, copies rules and parsers to `/etc/aegiscore/`, installs `/etc/aegiscore/aegiscore.toml` (preserving existing config unless `--force-config` is passed), and enables/starts `aegiscore.service`.

*(Note: AegisCore's default API/UI listens on `127.0.0.1:8080`. If another service such as CrowdSec is using port `8080`, stop/disable it first or change `api.listen_addr` in `/etc/aegiscore/aegiscore.toml`.)*

### Verify Installation
```bash
sudo systemctl status aegiscore.service --no-pager
aegisctl status
aegisctl rules list
sudo nft list table inet aegiscore
```

Open the Web Dashboard at `http://127.0.0.1:8080/` (or forward it over SSH: `ssh -L 8080:127.0.0.1:8080 user@host`).

---

## 🎮 CLI Usage (`aegisctl`)

```bash
# Daemon status & telemetry
aegisctl status
aegisctl metrics
aegisctl anomalies
aegisctl config

# View rules & security alerts
aegisctl rules list
aegisctl alerts list --limit 50 --severity high

# Manage firewall decisions
aegisctl decisions list
aegisctl block 198.51.100.42 --action drop --reason "Manual block" --duration 3600
aegisctl block 203.0.113.0/24 --action tarpit
aegisctl unblock 198.51.100.42       # Accepts IP, CIDR, UUID prefix, or full UUID

# View P2P cluster peers
aegisctl peers

# Shell completions
aegisctl completions bash | sudo tee /etc/bash_completion.d/aegisctl >/dev/null
```

---

## 📝 Configuration & Rule Formats

Default config lives at [`aegiscore.toml`](aegiscore.toml) (`/etc/aegiscore/aegiscore.toml`). Key defaults:
- `mode = "standalone"` (`standalone`, `sensor`, `brain`, `bouncer`)
- `[api]` / `[ui]` bound to `127.0.0.1:8080`
- `[enforcement]` configured with `fallback_order = ["nftables", "iptables"]` and safety `allowlist = ["127.0.0.1/32", "::1/128"]`
- `[ingestion]` tails logs (`nginx`, `apache2`, `auth.log`, `syslog`) and monitors critical FIM paths

### Behavioral Rule Example (`aegis-rules/rules/*.yaml`)
```yaml
id: "ssh-bruteforce"
name: "SSH Brute Force Detection"
description: "Detects repeated failed SSH login attempts from the same source IP"
category: "authentication"
severity: "high"
capacity: 10
leak_speed: 0.016666666666666666
group_by:
  - "source_ip"
filter:
  type: "and"
  exprs:
    - type: "category"
      value: "authentication"
    - type: "contains"
      field: "message"
      value: "Failed password"
actions:
  - "drop"
duration: 3600
enabled: true
metadata:
  mitre_technique: "T1110.001"
```

### Multi-Stage Scenario Example (`killchain-recon-to-exploit.yaml`)
```yaml
id: "killchain-recon-to-exploit"
name: "Multi-Stage Kill Chain: Recon to Exploit"
description: "Correlates Stage 1 reconnaissance followed by Stage 2 exploitation within 900 seconds"
stages:
  - name: "reconnaissance"
    rule_id: "port-scan|http-4xx-flood"
    requires: []
    window: 900
  - name: "exploitation"
    rule_id: "ssh-bruteforce|http-sql-injection|http-xss|reverse-shell-c2|privesc-sudo-tamper"
    requires: ["reconnaissance"]
    window: 900
window: 900
actions:
  - "drop"
duration: 86400
enabled: true
```

---

## 📖 REST & WebSocket API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/v1/health` | `GET` | Service health check |
| `/api/v1/stats`, `/api/v1/status` | `GET` | Active blocks, alert totals/categories, `events_processed`, `events_per_sec`, anomalies, WAF blocks, rules, uptime |
| `/api/v1/decisions` | `GET`, `POST` | List decisions (newest first) or create manual IP/CIDR/target decision |
| `/api/v1/decisions/:id` | `GET`, `DELETE` | Inspect or remove a decision (clears `nftables` entry & bucket cooldown) |
| `/api/v1/alerts` | `GET` | List generated security alerts (newest first) |
| `/api/v1/rules` | `GET`, `POST` | List loaded behavioral rules + multi-stage scenarios, or add a rule |
| `/api/v1/rules/:id` | `GET`, `DELETE` | Inspect or remove a rule/scenario |
| `/api/v1/anomalies` | `GET` | Statistical baseline & Z-score metrics |
| `/api/v1/metrics` | `GET` | Prometheus exposition metrics (`text/plain; version=0.0.4`) |
| `/api/v1/peers` | `GET` | Connected `libp2p` mesh peers |
| `/api/v1/config` | `GET`, `PUT` | View or update runtime daemon configuration |
| `/waf`, `/waf/*path` | `ANY` | Inline HTTP WAF inspection endpoint (`403` on match, `200` when clean) |
| `/ws` | `WS` | Real-time 1-second JSON telemetry stream |

---

## 🧪 Testing & Verification

```bash
# Workspace compile check (0 warnings) & unit/integration tests
cargo check --workspace --all-targets
cargo test --workspace

# Live isolated E2E attack suite (API, Web UI, SSH brute-force, WAF 403, FIM, block/unblock)
./tests/e2e_verify.sh
```

---

## 🛡️ Security & Current Implementation Scope

- **Systemd Service Model ([`aegiscore.service`](aegiscore.service)):** Runs with `ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=/var/lib/aegiscore /var/log/aegiscore /etc/aegiscore`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`, and scoped capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_RESOURCE`, `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_CHOWN`, `CAP_FOWNER`) so the daemon can manage kernel `nftables` sets and inspect privileged logs (`/var/log/apache2`, `/etc/shadow`, `/root/.ssh`).
- **Implementation Notes / Roadmap:**
  - Precompiled eBPF/XDP ELF bytecode (`OUT_DIR`) is not bundled during standard Cargo builds; `EbpfManager` automatically delegates network blocking to kernel `nftables`/`iptables` via `FallbackManager`.
  - Systemd journal collection (`sd-journal`), syslog UDP/TCP sockets, Docker/containerd log collectors, `aegisctl explain`, and external Nginx/Cloudflare HTTP bouncer clients are currently scaffolded stubs.

---

## 📄 License

Dual-licensed under **MIT OR Apache-2.0**.
