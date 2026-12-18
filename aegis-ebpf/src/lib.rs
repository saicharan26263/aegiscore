//! eBPF/XDP userspace management for AegisCore
//! Handles loading, attaching, and managing eBPF programs

use aegis_common::{
    BouncerType, Decision, DecisionAction, DecisionTarget, EnforcementResult,
};
use anyhow::{Context, Result};
use dashmap::DashMap;
use futures::future::BoxFuture;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{info, warn};

#[cfg(feature = "userspace")]
use aya::{
    maps::{lpm_trie::{Key as LpmKey, LpmTrie}, HashMap as EbpfHashMap},
    programs::Xdp,
    Ebpf,
};
#[cfg(feature = "userspace")]
use aya_log::EbpfLogger;

#[derive(Debug, Clone)]
struct BlockEntry {
    decision_id: uuid::Uuid,
    expires_at: Option<Instant>,
    action: DecisionAction,
    reason: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct CidrKey {
    prefix: u8,
    addr: IpAddr,
}

#[derive(Debug, Default)]
pub struct EbpfStats {
    pub packets_processed: std::sync::atomic::AtomicU64,
    pub packets_dropped: std::sync::atomic::AtomicU64,
    pub packets_passed: std::sync::atomic::AtomicU64,
    pub map_updates: std::sync::atomic::AtomicU64,
    pub map_errors: std::sync::atomic::AtomicU64,
    pub last_error: parking_lot::Mutex<Option<String>>,
}

impl EbpfStats {
    pub fn record_drop(&self) {
        self.packets_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn record_pass(&self) {
        self.packets_passed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn record_processed(&self) {
        self.packets_processed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn record_map_update(&self) {
        self.map_updates.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn record_map_error(&self, err: String) {
        self.map_errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *self.last_error.lock() = Some(err);
    }
    pub fn get(&self) -> (u64, u64, u64, u64, u64, Option<String>) {
        (
            self.packets_processed.load(std::sync::atomic::Ordering::Relaxed),
            self.packets_dropped.load(std::sync::atomic::Ordering::Relaxed),
            self.packets_passed.load(std::sync::atomic::Ordering::Relaxed),
            self.map_updates.load(std::sync::atomic::Ordering::Relaxed),
            self.map_errors.load(std::sync::atomic::Ordering::Relaxed),
            self.last_error.lock().clone(),
        )
    }
}

/// Fallback enforcement manager (nftables/iptables/pf/WFP)
#[derive(Debug)]
pub struct FallbackManager {
    current_backend: parking_lot::RwLock<Option<BouncerType>>,
    backends: Vec<BouncerType>,
    nftables: Option<NftablesBackend>,
    iptables: Option<IpTablesBackend>,
    pf: Option<PfBackend>,
    wfp: Option<WfpBackend>,
}

impl FallbackManager {
    pub fn new(backends: Vec<BouncerType>) -> Result<Self> {
        let nftables = if backends.contains(&BouncerType::Nftables) {
            Some(NftablesBackend::new()?)
        } else {
            None
        };
        let iptables = if backends.contains(&BouncerType::IpTables) {
            Some(IpTablesBackend::new()?)
        } else {
            None
        };
        let pf = if backends.contains(&BouncerType::Pf) {
            Some(PfBackend::new()?)
        } else {
            None
        };
        let wfp = if backends.contains(&BouncerType::WindowsWfp) {
            Some(WfpBackend::new()?)
        } else {
            None
        };

        Ok(Self {
            current_backend: parking_lot::RwLock::new(None),
            backends,
            nftables,
            iptables,
            pf,
            wfp,
        })
    }

    pub async fn process_decision(&self, decision: &Decision) -> Result<EnforcementResult> {
        if matches!(decision.action, DecisionAction::Allow) {
            self.remove_decision(decision).await?;
            return Ok(EnforcementResult {
                bouncer_id: "fallback".to_string(),
                bouncer_type: (*self.current_backend.read()).unwrap_or(BouncerType::Nftables),
                success: true,
                applied_at: chrono::Utc::now(),
                error: None,
                details: HashMap::new(),
            });
        }
        let is_loopback_target = match &decision.target {
            DecisionTarget::Ip { ip } => ip.is_loopback(),
            DecisionTarget::Cidr { cidr } => cidr
                .parse::<ipnet::IpNet>()
                .map(|net| net.addr().is_loopback())
                .unwrap_or(false),
            _ => false,
        };
        if matches!(decision.action, DecisionAction::Alert) || is_loopback_target {
            return Ok(EnforcementResult {
                bouncer_id: "fallback-noop".to_string(),
                bouncer_type: (*self.current_backend.read()).unwrap_or(BouncerType::Nftables),
                success: true,
                applied_at: chrono::Utc::now(),
                error: None,
                details: HashMap::new(),
            });
        }

        let current_backend = *self.current_backend.read();
        if let Some(backend) = current_backend {
            if let Some(result) = self.apply_with_backend(backend, decision).await? {
                return Ok(result);
            }
        }

        for backend in &self.backends {
            if let Some(result) = self.apply_with_backend(*backend, decision).await? {
                *self.current_backend.write() = Some(*backend);
                return Ok(result);
            }
        }

        Err(anyhow::anyhow!("No enforcement backend available"))
    }

    async fn apply_with_backend(
        &self,
        backend: BouncerType,
        decision: &Decision,
    ) -> Result<Option<EnforcementResult>> {
        let fut = match backend {
            BouncerType::Nftables => self.nftables.as_ref().map(|b| Box::pin(b.process_decision(decision)) as BoxFuture<'_, Result<EnforcementResult>>),
            BouncerType::IpTables => self.iptables.as_ref().map(|b| Box::pin(b.process_decision(decision)) as BoxFuture<'_, Result<EnforcementResult>>),
            BouncerType::Pf => self.pf.as_ref().map(|b| Box::pin(b.process_decision(decision)) as BoxFuture<'_, Result<EnforcementResult>>),
            BouncerType::WindowsWfp => self.wfp.as_ref().map(|b| Box::pin(b.process_decision(decision)) as BoxFuture<'_, Result<EnforcementResult>>),
            _ => None,
        };

        if let Some(fut) = fut {
            match fut.await {
                Ok(r) => return Ok(Some(r)),
                Err(e) => {
                    warn!("Backend {:?} failed: {}", backend, e);
                }
            }
        }
        Ok(None)
    }

    pub async fn remove_decision(&self, decision: &Decision) -> Result<()> {
        for backend in &self.backends {
            match backend {
                BouncerType::Nftables => {
                    if let Some(b) = &self.nftables {
                        let _ = b.remove(decision).await;
                    }
                }
                BouncerType::IpTables => {
                    if let Some(b) = &self.iptables {
                        let _ = b.remove(decision).await;
                    }
                }
                BouncerType::Pf => {
                    if let Some(b) = &self.pf {
                        let _ = b.remove(decision).await;
                    }
                }
                BouncerType::WindowsWfp => {
                    if let Some(b) = &self.wfp {
                        let _ = b.remove(decision).await;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub async fn sync_blocklist(&self, ips: &[IpAddr], cidrs: &[ipnet::IpNet]) -> Result<()> {
        let current = *self.current_backend.read();
        if let Some(backend) = current {
            match backend {
                BouncerType::Nftables => {
                    if let Some(b) = &self.nftables {
                        b.sync(ips, cidrs).await?;
                    }
                }
                BouncerType::IpTables => {
                    if let Some(b) = &self.iptables {
                        b.sync(ips, cidrs).await?;
                    }
                }
                BouncerType::Pf => {
                    if let Some(b) = &self.pf {
                        b.sync(ips, cidrs).await?;
                    }
                }
                BouncerType::WindowsWfp => {
                    if let Some(b) = &self.wfp {
                        b.sync(ips, cidrs).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// nftables backend
#[derive(Debug)]
struct NftablesBackend {
    table_name: String,
    set_name_v4: String,
    set_name_v6: String,
    set_name_cidr_v4: String,
    set_name_cidr_v6: String,
}

impl NftablesBackend {
    fn new() -> Result<Self> {
        let backend = Self {
            table_name: "aegiscore".to_string(),
            set_name_v4: "blocklist_v4".to_string(),
            set_name_v6: "blocklist_v6".to_string(),
            set_name_cidr_v4: "blocklist_cidr_v4".to_string(),
            set_name_cidr_v6: "blocklist_cidr_v6".to_string(),
        };
        backend.ensure_setup()?;
        Ok(backend)
    }

    fn ensure_setup(&self) -> Result<()> {
        let cmds = format!(
            "nft add table inet {0} 2>/dev/null || true\n\
            nft add set inet {0} {1} '{{ type ipv4_addr; flags interval; }}' 2>/dev/null || true\n\
            nft add set inet {0} {2} '{{ type ipv6_addr; flags interval; }}' 2>/dev/null || true\n\
            nft add set inet {0} {3} '{{ type ipv4_addr; flags interval; }}' 2>/dev/null || true\n\
            nft add set inet {0} {4} '{{ type ipv6_addr; flags interval; }}' 2>/dev/null || true\n\
            nft add chain inet {0} input '{{ type filter hook input priority 0; policy accept; }}' 2>/dev/null || true\n\
            (nft list chain inet {0} input 2>/dev/null | grep -q '@{1}' || nft add rule inet {0} input ip saddr @{1} drop 2>/dev/null) || true\n\
            (nft list chain inet {0} input 2>/dev/null | grep -q '@{2}' || nft add rule inet {0} input ip6 saddr @{2} drop 2>/dev/null) || true\n\
            (nft list chain inet {0} input 2>/dev/null | grep -q '@{3}' || nft add rule inet {0} input ip saddr @{3} drop 2>/dev/null) || true\n\
            (nft list chain inet {0} input 2>/dev/null | grep -q '@{4}' || nft add rule inet {0} input ip6 saddr @{4} drop 2>/dev/null) || true\n",
            self.table_name,
            self.set_name_v4,
            self.set_name_v6,
            self.set_name_cidr_v4,
            self.set_name_cidr_v6,
        );
        std::process::Command::new("sh").arg("-c").arg(&cmds).status()?;
        Ok(())
    }

    async fn process_decision(&self, decision: &Decision) -> Result<EnforcementResult> {
        let (set_name, elem) = match &decision.target {
            DecisionTarget::Ip { ip } => match ip {
                IpAddr::V4(ip) => (self.set_name_v4.clone(), ip.to_string()),
                IpAddr::V6(ip) => (self.set_name_v6.clone(), ip.to_string()),
            },
            DecisionTarget::Cidr { cidr } => {
                let net: ipnet::IpNet = cidr.parse()?;
                match net {
                    ipnet::IpNet::V4(_) => (self.set_name_cidr_v4.clone(), cidr.clone()),
                    ipnet::IpNet::V6(_) => (self.set_name_cidr_v6.clone(), cidr.clone()),
                }
            }
            _ => return Err(anyhow::anyhow!("Unsupported target for nftables")),
        };

        let cmd = format!(
            "nft add element inet {} {} {{ {} }}",
            self.table_name, set_name, elem
        );
        let status = std::process::Command::new("sh").arg("-c").arg(&cmd).status()?;
        if !status.success() {
            anyhow::bail!("nft add element failed with status {}", status);
        }

        Ok(EnforcementResult {
            bouncer_id: "nftables".to_string(),
            bouncer_type: BouncerType::Nftables,
            success: true,
            applied_at: chrono::Utc::now(),
            error: None,
            details: HashMap::new(),
        })
    }

    async fn remove(&self, decision: &Decision) -> Result<()> {
        let (set_name, elem) = match &decision.target {
            DecisionTarget::Ip { ip } => match ip {
                IpAddr::V4(ip) => (self.set_name_v4.clone(), ip.to_string()),
                IpAddr::V6(ip) => (self.set_name_v6.clone(), ip.to_string()),
            },
            DecisionTarget::Cidr { cidr } => {
                let net: ipnet::IpNet = cidr.parse()?;
                match net {
                    ipnet::IpNet::V4(_) => (self.set_name_cidr_v4.clone(), cidr.clone()),
                    ipnet::IpNet::V6(_) => (self.set_name_cidr_v6.clone(), cidr.clone()),
                }
            },
            _ => return Ok(()),
        };

        let cmd = format!(
            "nft delete element inet {} {} {{ {} }} 2>/dev/null || true",
            self.table_name, set_name, elem
        );
        let _ = std::process::Command::new("sh").arg("-c").arg(&cmd).status();
        Ok(())
    }

    async fn sync(&self, ips: &[IpAddr], cidrs: &[ipnet::IpNet]) -> Result<()> {
        let mut v4_ips = Vec::new();
        let mut v6_ips = Vec::new();
        let mut v4_cidrs = Vec::new();
        let mut v6_cidrs = Vec::new();

        for ip in ips {
            match ip {
                IpAddr::V4(ip) => v4_ips.push(ip.to_string()),
                IpAddr::V6(ip) => v6_ips.push(ip.to_string()),
            }
        }
        for cidr in cidrs {
            match cidr {
                ipnet::IpNet::V4(_) => v4_cidrs.push(cidr.to_string()),
                ipnet::IpNet::V6(_) => v6_cidrs.push(cidr.to_string()),
            }
        }

        let flush_and_add = |set: &str, elements: &[String]| -> Result<()> {
            if elements.is_empty() {
                let cmd = format!("nft flush set inet {} {}", self.table_name, set);
                std::process::Command::new("sh").arg("-c").arg(&cmd).status()?;
                return Ok(());
            }
            let elems = elements.join(", ");
            let cmd = format!(
                "nft flush set inet {} {} && nft add element inet {} {{ {} }}",
                self.table_name, set, self.table_name, elems
            );
            std::process::Command::new("sh").arg("-c").arg(&cmd).status()?;
            Ok(())
        };

        flush_and_add(&self.set_name_v4, &v4_ips)?;
        flush_and_add(&self.set_name_v6, &v6_ips)?;
        flush_and_add(&self.set_name_cidr_v4, &v4_cidrs)?;
        flush_and_add(&self.set_name_cidr_v6, &v6_cidrs)?;
        Ok(())
    }
}

/// iptables/ipset backend
#[derive(Debug)]
struct IpTablesBackend {
    set_name_v4: String,
    set_name_v6: String,
}

impl IpTablesBackend {
    fn new() -> Result<Self> {
        let backend = Self {
            set_name_v4: "aegiscore_block_v4".to_string(),
            set_name_v6: "aegiscore_block_v6".to_string(),
        };
        backend.ensure_setup()?;
        Ok(backend)
    }

    fn ensure_setup(&self) -> Result<()> {
        let cmds = format!(
            r#"
            if command -v ipset >/dev/null 2>&1; then
                ipset create {} hash:ip family inet 2>/dev/null || true
                ipset create {} hash:ip family inet6 2>/dev/null || true
                iptables -C INPUT -m set --match-set {} src -j DROP 2>/dev/null || iptables -I INPUT -m set --match-set {} src -j DROP 2>/dev/null || true
                ip6tables -C INPUT -m set --match-set {} src -j DROP 2>/dev/null || ip6tables -I INPUT -m set --match-set {} src -j DROP 2>/dev/null || true
            fi
            "#,
            self.set_name_v4,
            self.set_name_v6,
            self.set_name_v4, self.set_name_v4,
            self.set_name_v6, self.set_name_v6,
        );
        std::process::Command::new("sh").arg("-c").arg(&cmds).status()?;
        Ok(())
    }

    async fn process_decision(&self, decision: &Decision) -> Result<EnforcementResult> {
        let (set_name, elem) = match &decision.target {
            DecisionTarget::Ip { ip } => match ip {
                IpAddr::V4(ip) => (self.set_name_v4.clone(), ip.to_string()),
                IpAddr::V6(ip) => (self.set_name_v6.clone(), ip.to_string()),
            },
            DecisionTarget::Cidr { cidr } => {
                let net: ipnet::IpNet = cidr.parse()?;
                let set_name = match net {
                    ipnet::IpNet::V4(_) => format!("{}_cidr", self.set_name_v4),
                    ipnet::IpNet::V6(_) => format!("{}_cidr", self.set_name_v6),
                };
                let _ = std::process::Command::new("ipset")
                    .args(["create", &format!("{}_cidr", self.set_name_v4), "hash:net", "family", "inet"])
                    .status();
                let _ = std::process::Command::new("ipset")
                    .args(["create", &format!("{}_cidr", self.set_name_v6), "hash:net", "family", "inet6"])
                    .status();
                (set_name, cidr.clone())
            }
            _ => return Err(anyhow::anyhow!("Unsupported target for ipset")),
        };

        std::process::Command::new("ipset")
            .args(["add", &set_name, &elem])
            .status()?;

        Ok(EnforcementResult {
            bouncer_id: "ipset".to_string(),
            bouncer_type: BouncerType::IpTables,
            success: true,
            applied_at: chrono::Utc::now(),
            error: None,
            details: HashMap::new(),
        })
    }

    async fn remove(&self, decision: &Decision) -> Result<()> {
        let (set_name, elem) = match &decision.target {
            DecisionTarget::Ip { ip } => match ip {
                IpAddr::V4(ip) => (self.set_name_v4.clone(), ip.to_string()),
                IpAddr::V6(ip) => (self.set_name_v6.clone(), ip.to_string()),
            },
            DecisionTarget::Cidr { cidr } => {
                let net: ipnet::IpNet = cidr.parse()?;
                let set_name = match net {
                    ipnet::IpNet::V4(_) => format!("{}_cidr", self.set_name_v4),
                    ipnet::IpNet::V6(_) => format!("{}_cidr", self.set_name_v6),
                };
                (set_name, cidr.clone())
            },
            _ => return Ok(()),
        };

        let _ = std::process::Command::new("ipset")
            .args(["del", &set_name, &elem])
            .status();
        Ok(())
    }

    async fn sync(&self, ips: &[IpAddr], cidrs: &[ipnet::IpNet]) -> Result<()> {
        let _ = std::process::Command::new("ipset").args(["flush", &self.set_name_v4]).status();
        let _ = std::process::Command::new("ipset").args(["flush", &self.set_name_v6]).status();
        let _ = std::process::Command::new("ipset").args(["flush", &format!("{}_cidr", self.set_name_v4)]).status();
        let _ = std::process::Command::new("ipset").args(["flush", &format!("{}_cidr", self.set_name_v6)]).status();

        for ip in ips {
            let set_name = match ip {
                IpAddr::V4(_) => &self.set_name_v4,
                IpAddr::V6(_) => &self.set_name_v6,
            };
            std::process::Command::new("ipset")
                .args(["add", set_name, &ip.to_string()])
                .status()?;
        }
        for cidr in cidrs {
            let set_name = match cidr {
                ipnet::IpNet::V4(_) => format!("{}_cidr", self.set_name_v4),
                ipnet::IpNet::V6(_) => format!("{}_cidr", self.set_name_v6),
            };
            std::process::Command::new("ipset")
                .args(["add", &set_name, &cidr.to_string()])
                .status()?;
        }
        Ok(())
    }
}

/// pf backend (FreeBSD/OpenBSD)
#[derive(Debug)]
struct PfBackend;

impl PfBackend {
    fn new() -> Result<Self> {
        Ok(Self)
    }

    async fn process_decision(&self, decision: &Decision) -> Result<EnforcementResult> {
        let (_set_name, elem) = match &decision.target {
            DecisionTarget::Ip { ip } => ("blocklist", ip.to_string()),
            DecisionTarget::Cidr { cidr } => ("blocklist", cidr.to_string()),
            _ => return Err(anyhow::anyhow!("Unsupported target for pf")),
        };

        let cmd = format!(
            "pfctl -t blocklist -T add {} 2>/dev/null || echo '{}' | pfctl -t blocklist -T add -f -",
            elem, elem
        );
        std::process::Command::new("sh").arg("-c").arg(&cmd).status()?;

        Ok(EnforcementResult {
            bouncer_id: "pf".to_string(),
            bouncer_type: BouncerType::Pf,
            success: true,
            applied_at: chrono::Utc::now(),
            error: None,
            details: HashMap::new(),
        })
    }

    async fn remove(&self, decision: &Decision) -> Result<()> {
        let (_set_name, elem) = match &decision.target {
            DecisionTarget::Ip { ip } => ("blocklist", ip.to_string()),
            DecisionTarget::Cidr { cidr } => ("blocklist", cidr.to_string()),
            _ => return Ok(()),
        };

        let cmd = format!("pfctl -t blocklist -T delete {}", elem);
        let _ = std::process::Command::new("sh").arg("-c").arg(&cmd).status();
        Ok(())
    }

    async fn sync(&self, ips: &[IpAddr], cidrs: &[ipnet::IpNet]) -> Result<()> {
        let _ = std::process::Command::new("pfctl").args(["-t", "blocklist", "-T", "flush"]).status();
        for ip in ips {
            let _ = std::process::Command::new("pfctl").args(["-t", "blocklist", "-T", "add", &ip.to_string()]).status();
        }
        for cidr in cidrs {
            let _ = std::process::Command::new("pfctl").args(["-t", "blocklist", "-T", "add", &cidr.to_string()]).status();
        }
        Ok(())
    }
}

/// Windows Filtering Platform backend
#[derive(Debug)]
struct WfpBackend;

impl WfpBackend {
    fn new() -> Result<Self> {
        Ok(Self)
    }

    async fn process_decision(&self, decision: &Decision) -> Result<EnforcementResult> {
        let (_set_name, elem) = match &decision.target {
            DecisionTarget::Ip { ip } => ("blocklist", ip.to_string()),
            DecisionTarget::Cidr { cidr } => ("blocklist", cidr.to_string()),
            _ => return Err(anyhow::anyhow!("Unsupported target for WFP")),
        };

        let cmd = format!("netsh advfirewall firewall add rule name=\"AegisCore Block {}\" dir=in action=block remoteip={}", elem, elem);
        std::process::Command::new("cmd").args(["/C", &cmd]).status()?;

        Ok(EnforcementResult {
            bouncer_id: "wfp".to_string(),
            bouncer_type: BouncerType::WindowsWfp,
            success: true,
            applied_at: chrono::Utc::now(),
            error: None,
            details: HashMap::new(),
        })
    }

    async fn remove(&self, decision: &Decision) -> Result<()> {
        let (_set_name, elem) = match &decision.target {
            DecisionTarget::Ip { ip } => ("blocklist", ip.to_string()),
            DecisionTarget::Cidr { cidr } => ("blocklist", cidr.to_string()),
            _ => return Ok(()),
        };

        let cmd = format!("netsh advfirewall firewall delete rule name=\"AegisCore Block {}\"", elem);
        let _ = std::process::Command::new("cmd").args(["/C", &cmd]).status();
        Ok(())
    }

    async fn sync(&self, ips: &[IpAddr], cidrs: &[ipnet::IpNet]) -> Result<()> {
        for ip in ips {
            let _ = std::process::Command::new("cmd").args(["/C", &format!("netsh advfirewall firewall add rule name=\"AegisCore Block {}\" dir=in action=block remoteip={}", ip, ip)]).status();
        }
        for cidr in cidrs {
            let _ = std::process::Command::new("cmd").args(["/C", &format!("netsh advfirewall firewall add rule name=\"AegisCore Block {}\" dir=in action=block remoteip={}", cidr, cidr)]).status();
        }
        Ok(())
    }
}

/// eBPF manager for XDP packet filtering
#[derive(Debug)]
pub struct EbpfManager {
    #[cfg(feature = "userspace")]
    bpf: Arc<tokio::sync::RwLock<Option<Ebpf>>>,
    interface: String,
    blocklist_v4: Arc<DashMap<Ipv4Addr, BlockEntry>>,
    blocklist_v6: Arc<DashMap<Ipv6Addr, BlockEntry>>,
    blocklist_cidr_v4: Arc<DashMap<CidrKey, BlockEntry>>,
    blocklist_cidr_v6: Arc<DashMap<CidrKey, BlockEntry>>,
    stats: Arc<EbpfStats>,
    fallback_manager: Arc<FallbackManager>,
    decision_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Decision>>>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

impl EbpfManager {
    /// Create new eBPF manager
    pub fn new(
        interface: String,
        fallback_backends: Vec<BouncerType>,
        decision_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Decision>>>,
    ) -> Result<Self> {
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);

        Ok(Self {
            #[cfg(feature = "userspace")]
            bpf: Arc::new(tokio::sync::RwLock::new(None)),
            interface,
            blocklist_v4: Arc::new(DashMap::new()),
            blocklist_v6: Arc::new(DashMap::new()),
            blocklist_cidr_v4: Arc::new(DashMap::new()),
            blocklist_cidr_v6: Arc::new(DashMap::new()),
            stats: Arc::new(EbpfStats::default()),
            fallback_manager: Arc::new(FallbackManager::new(fallback_backends)?),
            decision_rx,
            shutdown_tx,
        })
    }

    /// Start the eBPF manager
    pub async fn start(&self) -> Result<()> {
        #[cfg(feature = "userspace")]
        {
            if let Err(e) = self.load_and_attach().await {
                warn!("XDP attach unavailable ({}); continuing with fallback enforcement", e);
            }
        }

        let decision_rx = self.decision_rx.clone();
        let blocklist_v4 = self.blocklist_v4.clone();
        let blocklist_v6 = self.blocklist_v6.clone();
        let blocklist_cidr_v4 = self.blocklist_cidr_v4.clone();
        let blocklist_cidr_v6 = self.blocklist_cidr_v6.clone();
        let stats = self.stats.clone();
        let fallback = self.fallback_manager.clone();
        #[cfg(feature = "userspace")]
        let bpf = self.bpf.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut decision_rx = decision_rx.lock().await;
            loop {
                tokio::select! {
                    Some(decision) = decision_rx.recv() => {
                        if let Err(e) = Self::process_decision_static(
                            &decision,
                            &blocklist_v4,
                            &blocklist_v6,
                            &blocklist_cidr_v4,
                            &blocklist_cidr_v6,
                            &stats,
                            &fallback,
                            #[cfg(feature = "userspace")]
                            &bpf,
                        ).await {
                            warn!("Failed to apply decision {}: {}", decision.id, e);
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });

        self.start_cleanup_task().await;
        self.start_sync_task().await;

        info!("eBPF manager started on interface {}", self.interface);
        Ok(())
    }

    #[cfg(feature = "userspace")]
    async fn load_and_attach(&self) -> Result<()> {
        let bpf_bytes = if let Ok(out_dir) = std::env::var("OUT_DIR") {
            std::fs::read(format!("{}/xdp_drop", out_dir)).ok()
        } else {
            None
        };

        let mut bpf = if let Some(bytes) = bpf_bytes {
            aya::Ebpf::load(&bytes)?
        } else {
            anyhow::bail!("No compiled eBPF bytecode found in OUT_DIR");
        };

        if let Err(e) = EbpfLogger::init(&mut bpf) {
            warn!("Failed to initialize eBPF logger: {}", e);
        }

        let program: &mut Xdp = bpf.program_mut("xdp_drop").unwrap().try_into()?;
        program.load()?;

        program.attach(&self.interface, Default::default())
            .context("Failed to attach XDP program")?;

        let _blocklist_v4: EbpfHashMap<_, u32, BlockEntryBpf> = EbpfHashMap::try_from(bpf.map_mut("BLOCKLIST_V4").unwrap())?;
        let _blocklist_v6: EbpfHashMap<_, u128, BlockEntryBpf> = EbpfHashMap::try_from(bpf.map_mut("BLOCKLIST_V6").unwrap())?;
        let _blocklist_cidr_v4: LpmTrie<_, LpmTrieKeyV4, BlockEntryBpf> = LpmTrie::try_from(bpf.map_mut("BLOCKLIST_CIDR_V4").unwrap())?;
        let _blocklist_cidr_v6: LpmTrie<_, LpmTrieKeyV6, BlockEntryBpf> = LpmTrie::try_from(bpf.map_mut("BLOCKLIST_CIDR_V6").unwrap())?;

        *self.bpf.write().await = Some(bpf);

        info!("XDP program loaded and attached to {}", self.interface);
        Ok(())
    }

    async fn process_decision_static(
        decision: &Decision,
        blocklist_v4: &DashMap<Ipv4Addr, BlockEntry>,
        blocklist_v6: &DashMap<Ipv6Addr, BlockEntry>,
        blocklist_cidr_v4: &DashMap<CidrKey, BlockEntry>,
        blocklist_cidr_v6: &DashMap<CidrKey, BlockEntry>,
        stats: &EbpfStats,
        fallback: &FallbackManager,
        #[cfg(feature = "userspace")]
        bpf: &Arc<tokio::sync::RwLock<Option<Ebpf>>>,
    ) -> Result<()> {
        if matches!(decision.action, DecisionAction::Alert) {
            return Ok(());
        }

        if matches!(decision.action, DecisionAction::Allow) {
            match &decision.target {
                DecisionTarget::Ip { ip } => match ip {
                    IpAddr::V4(ip) => {
                        blocklist_v4.remove(ip);
                        stats.record_map_update();
                    }
                    IpAddr::V6(ip) => {
                        blocklist_v6.remove(ip);
                        stats.record_map_update();
                    }
                },
                DecisionTarget::Cidr { cidr } => {
                    if let Ok(net) = cidr.parse::<ipnet::IpNet>() {
                        let key = CidrKey {
                            prefix: net.prefix_len(),
                            addr: net.addr(),
                        };
                        match net {
                            ipnet::IpNet::V4(_) => {
                                blocklist_cidr_v4.remove(&key);
                            }
                            ipnet::IpNet::V6(_) => {
                                blocklist_cidr_v6.remove(&key);
                            }
                        }
                        stats.record_map_update();
                    }
                }
                _ => {}
            }
            #[cfg(feature = "userspace")]
            {
                if let Some(bpf) = &mut *bpf.write().await {
                    Self::update_ebpf_maps(bpf, decision).await?;
                }
            }
            let _ = fallback.remove_decision(decision).await;
            return Ok(());
        }

        let entry = BlockEntry {
            decision_id: decision.id,
            expires_at: decision.expires_at.map(|dt| {
                let now = chrono::Utc::now();
                let duration = dt.signed_duration_since(now);
                Instant::now() + Duration::from_secs(duration.num_seconds().max(0) as u64)
            }),
            action: decision.action,
            reason: decision.reason.clone(),
        };

        match &decision.target {
            DecisionTarget::Ip { ip } => match ip {
                IpAddr::V4(ip) => {
                    blocklist_v4.insert(*ip, entry.clone());
                    stats.record_map_update();
                }
                IpAddr::V6(ip) => {
                    blocklist_v6.insert(*ip, entry.clone());
                    stats.record_map_update();
                }
            },
            DecisionTarget::Cidr { cidr } => {
                let net: ipnet::IpNet = cidr.parse()?;
                let key = CidrKey {
                    prefix: net.prefix_len(),
                    addr: net.addr(),
                };
                match net {
                    ipnet::IpNet::V4(_) => {
                        blocklist_cidr_v4.insert(key, entry.clone());
                    }
                    ipnet::IpNet::V6(_) => {
                        blocklist_cidr_v6.insert(key, entry.clone());
                    }
                }
                stats.record_map_update();
            }
            _ => {}
        }

        #[cfg(feature = "userspace")]
        {
            if let Some(bpf) = &mut *bpf.write().await {
                Self::update_ebpf_maps(bpf, decision).await?;
            }
        }

        let _ = fallback.process_decision(decision).await;

        Ok(())
    }

    #[cfg(feature = "userspace")]
    async fn update_ebpf_maps(bpf: &mut Ebpf, decision: &Decision) -> Result<()> {
        use std::str::FromStr;

        let expires_at = decision
            .expires_at
            .map(|t| t.timestamp().max(0) as u64)
            .unwrap_or(0);
        let action_code = match decision.action {
            DecisionAction::Allow => 0,
            DecisionAction::Drop | DecisionAction::Reject => 1,
            DecisionAction::Tarpit => 2,
            DecisionAction::Challenge => 3,
            _ => 1,
        };
        let entry = BlockEntryBpf {
            decision_id: *decision.id.as_bytes(),
            expires_at,
            action: action_code,
            _pad: [0; 7],
        };

        let is_remove = matches!(decision.action, DecisionAction::Allow);

        match &decision.target {
            DecisionTarget::Ip { ip } => match ip {
                IpAddr::V4(v4) => {
                    if let Some(map) = bpf.map_mut("BLOCKLIST_V4") {
                        let mut m: EbpfHashMap<_, u32, BlockEntryBpf> = EbpfHashMap::try_from(map)?;
                        let key = u32::from_be_bytes(v4.octets());
                        if is_remove {
                            let _ = m.remove(&key);
                        } else {
                            m.insert(key, entry, 0)?;
                        }
                    }
                }
                IpAddr::V6(v6) => {
                    if let Some(map) = bpf.map_mut("BLOCKLIST_V6") {
                        let mut m: EbpfHashMap<_, u128, BlockEntryBpf> = EbpfHashMap::try_from(map)?;
                        let key = u128::from_be_bytes(v6.octets());
                        if is_remove {
                            let _ = m.remove(&key);
                        } else {
                            m.insert(key, entry, 0)?;
                        }
                    }
                }
            },
            DecisionTarget::Cidr { cidr } => {
                if let Ok(net) = ipnet::IpNet::from_str(cidr) {
                    match net {
                        ipnet::IpNet::V4(v4net) => {
                            if let Some(map) = bpf.map_mut("BLOCKLIST_CIDR_V4") {
                                let mut m: LpmTrie<_, LpmTrieKeyV4, BlockEntryBpf> = LpmTrie::try_from(map)?;
                                let key = LpmKey::new(
                                    v4net.prefix_len() as u32,
                                    LpmTrieKeyV4 {
                                        prefix_len: v4net.prefix_len() as u32,
                                        addr: u32::from_be_bytes(v4net.addr().octets()),
                                    },
                                );
                                if is_remove {
                                    let _ = m.remove(&key);
                                } else {
                                    m.insert(&key, entry, 0)?;
                                }
                            }
                        }
                        ipnet::IpNet::V6(v6net) => {
                            if let Some(map) = bpf.map_mut("BLOCKLIST_CIDR_V6") {
                                let mut m: LpmTrie<_, LpmTrieKeyV6, BlockEntryBpf> = LpmTrie::try_from(map)?;
                                let key = LpmKey::new(
                                    v6net.prefix_len() as u32,
                                    LpmTrieKeyV6 {
                                        prefix_len: v6net.prefix_len() as u32,
                                        addr: v6net.addr().octets(),
                                    },
                                );
                                if is_remove {
                                    let _ = m.remove(&key);
                                } else {
                                    m.insert(&key, entry, 0)?;
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn start_cleanup_task(&self) {
        let blocklist_v4 = self.blocklist_v4.clone();
        let blocklist_v6 = self.blocklist_v6.clone();
        let blocklist_cidr_v4 = self.blocklist_cidr_v4.clone();
        let blocklist_cidr_v6 = self.blocklist_cidr_v6.clone();
        let fallback = self.fallback_manager.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let now = Instant::now();
                        Self::cleanup_expired(&blocklist_v4, now, &fallback).await;
                        Self::cleanup_expired(&blocklist_v6, now, &fallback).await;
                        Self::cleanup_expired(&blocklist_cidr_v4, now, &fallback).await;
                        Self::cleanup_expired(&blocklist_cidr_v6, now, &fallback).await;
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    async fn cleanup_expired<K: std::hash::Hash + Eq + Send + Sync + Clone + 'static>(
        map: &DashMap<K, BlockEntry>,
        now: Instant,
        _fallback: &FallbackManager,
    ) {
        let expired: Vec<K> = map
            .iter()
            .filter_map(|entry| {
                if entry.value().expires_at.map_or(false, |exp| exp <= now) {
                    Some(entry.key().clone())
                } else {
                    None
                }
            })
            .collect();

        for key in expired {
            if let Some((_, entry)) = map.remove(&key) {
                tracing::debug!(
                    "Expired block entry {} ({:?}): {}",
                    entry.decision_id,
                    entry.action,
                    entry.reason
                );
            }
        }
    }

    async fn start_sync_task(&self) {
        let blocklist_v4 = self.blocklist_v4.clone();
        let blocklist_v6 = self.blocklist_v6.clone();
        let blocklist_cidr_v4 = self.blocklist_cidr_v4.clone();
        let blocklist_cidr_v6 = self.blocklist_cidr_v6.clone();
        let fallback = self.fallback_manager.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let ips: Vec<IpAddr> = blocklist_v4.iter()
                            .map(|e| IpAddr::V4(*e.key()))
                            .chain(blocklist_v6.iter().map(|e| IpAddr::V6(*e.key())))
                            .collect();
                        let cidrs: Vec<ipnet::IpNet> = {
                            let v4: Vec<ipnet::IpNet> = blocklist_cidr_v4.iter()
                                .map(|e| {
                                    let key = e.key();
                                    ipnet::IpNet::new(key.addr, key.prefix).unwrap()
                                })
                                .collect();
                            let v6: Vec<ipnet::IpNet> = blocklist_cidr_v6.iter()
                                .map(|e| {
                                    let key = e.key();
                                    ipnet::IpNet::new(key.addr, key.prefix).unwrap()
                                })
                                .collect();
                            v4.into_iter().chain(v6).collect()
                        };
                        let _ = fallback.sync_blocklist(&ips, &cidrs).await;
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    /// Get current statistics
    pub fn stats(&self) -> (u64, u64, u64, u64, u64, Option<String>) {
        self.stats.get()
    }

    /// Get current blocklist size
    pub fn blocklist_size(&self) -> (usize, usize, usize, usize) {
        (
            self.blocklist_v4.len(),
            self.blocklist_v6.len(),
            self.blocklist_cidr_v4.len(),
            self.blocklist_cidr_v6.len(),
        )
    }

    /// Shutdown the manager
    pub async fn shutdown(&self) -> Result<()> {
        self.shutdown_tx.send(())?;
        #[cfg(feature = "userspace")]
        {
            if let Some(_bpf) = self.bpf.write().await.take() {
                // Detach XDP program
            }
        }
        Ok(())
    }
}

// BPF-side data structures (must match userspace)
#[repr(C)]
#[derive(Debug, Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct BlockEntryBpf {
    decision_id: [u8; 16],
    expires_at: u64,
    action: u8,
    _pad: [u8; 7],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct LpmTrieKeyV4 {
    prefix_len: u32,
    addr: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct LpmTrieKeyV6 {
    prefix_len: u32,
    addr: [u8; 16],
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for BlockEntryBpf {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for LpmTrieKeyV4 {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for LpmTrieKeyV6 {}

/// Check if eBPF is supported on this system
pub fn is_ebpf_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(version) = std::fs::read_to_string("/proc/version") {
            if let Some(ver_str) = version.split_whitespace().nth(2) {
                if let Ok(major) = ver_str.split('.').next().unwrap_or("0").parse::<u32>() {
                    if major >= 4 {
                        return true;
                    }
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Get recommended fallback backends for current platform
pub fn recommended_fallbacks() -> Vec<BouncerType> {
    #[cfg(target_os = "linux")]
    {
        vec![BouncerType::Nftables, BouncerType::IpTables]
    }
    #[cfg(target_os = "freebsd")]
    {
        vec![BouncerType::Pf]
    }
    #[cfg(target_os = "openbsd")]
    {
        vec![BouncerType::Pf]
    }
    #[cfg(target_os = "windows")]
    {
        vec![BouncerType::WindowsWfp]
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd", target_os = "windows")))]
    {
        vec![]
    }
}