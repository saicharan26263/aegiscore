//! AegisCore P2P Module - Decentralized threat intelligence sharing
//! Full libp2p implementation with gossipsub, Kademlia DHT, mDNS LAN discovery,
//! Noise encryption, Ed25519 message signing, and trusted-peer pinning.

use aegis_common::{Decision, DecisionAction, DecisionScope, DecisionSource, DecisionTarget, PeerInfo};
use anyhow::{Context, Result};
use base64::Engine;
use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use futures::StreamExt;
use ipnet::IpNet;
use libp2p::{
    core::upgrade,
    dns,
    gossipsub::{self, Behaviour as GossipsubBehaviour, IdentTopic, MessageAuthenticity, ValidationMode},
    identify::{self, Behaviour as IdentifyBehaviour},
    identity::{ed25519 as libp2p_ed25519, Keypair, PublicKey as Libp2pPublicKey},
    kad::{self, store::MemoryStore, Behaviour as KadBehaviour, Event as KadEvent},
    mdns,
    multiaddr::Protocol,
    noise::Config as NoiseConfig,
    ping::{self, Behaviour as PingBehaviour},
    swarm::{behaviour::toggle::Toggle, Config as SwarmConfig, NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, Swarm, Transport,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::time::interval;
use tracing::{debug, info, warn};
use uuid::Uuid;

const HEARTBEAT_TOPIC: &str = "aegiscore-heartbeat";
const SYNC_TOPIC: &str = "aegiscore-sync";
const LAN_BEACON_MAGIC: &str = "aegiscore-lan-v1";
const MAX_LOCAL_DECISIONS: usize = 5000;
const LAN_REDIAL_TTL_SECS: u64 = 180;

/// P2P message types with cryptographic signing
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
enum P2pMessage {
    Decision {
        decision: Decision,
        signature: Vec<u8>,
        signer: Vec<u8>,
    },
    DecisionBatch {
        decisions: Vec<Decision>,
        signature: Vec<u8>,
        signer: Vec<u8>,
    },
    SyncRequest {
        peer_id: String,
        signature: Vec<u8>,
        signer: Vec<u8>,
    },
    SyncResponse {
        decisions: Vec<Decision>,
        signature: Vec<u8>,
        signer: Vec<u8>,
    },
    Heartbeat {
        peer_info: PeerInfo,
        signature: Vec<u8>,
        signer: Vec<u8>,
    },
    Banlist {
        ips: Vec<String>,
        cidrs: Vec<String>,
        signature: Vec<u8>,
        signer: Vec<u8>,
    },
}

/// Signed message wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedMessage {
    payload: Vec<u8>,
    signature: Vec<u8>,
    signer: Vec<u8>,
    timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LanBeaconPayload {
    magic: String,
    topic: String,
    tcp_port: u16,
}

enum SwarmCommand {
    Publish { topic: String, data: Vec<u8> },
    Dial(Multiaddr),
    LanPeerDiscovered { peer_id: PeerId, addr: Multiaddr },
}

/// Network behaviour combining gossipsub, Kademlia, identify, ping, and optional mDNS
#[derive(NetworkBehaviour)]
#[behaviour(out_event = "P2pEvent")]
struct P2pBehaviour {
    gossipsub: GossipsubBehaviour,
    kad: KadBehaviour<MemoryStore>,
    identify: IdentifyBehaviour,
    ping: PingBehaviour,
    mdns: Toggle<mdns::tokio::Behaviour>,
}

#[derive(Debug)]
enum P2pEvent {
    Gossipsub(gossipsub::Event),
    Kad(KadEvent),
    Identify(identify::Event),
    Ping(ping::Event),
    Mdns(mdns::Event),
}

impl From<gossipsub::Event> for P2pEvent {
    fn from(e: gossipsub::Event) -> Self {
        P2pEvent::Gossipsub(e)
    }
}
impl From<KadEvent> for P2pEvent {
    fn from(e: KadEvent) -> Self {
        P2pEvent::Kad(e)
    }
}
impl From<identify::Event> for P2pEvent {
    fn from(e: identify::Event) -> Self {
        P2pEvent::Identify(e)
    }
}
impl From<ping::Event> for P2pEvent {
    fn from(e: ping::Event) -> Self {
        P2pEvent::Ping(e)
    }
}
impl From<mdns::Event> for P2pEvent {
    fn from(e: mdns::Event) -> Self {
        P2pEvent::Mdns(e)
    }
}

/// P2P Manager with full libp2p implementation
pub struct P2pManager {
    config: P2pConfig,
    swarm: Arc<Mutex<Option<Swarm<P2pBehaviour>>>>,
    cmd_tx: mpsc::Sender<SwarmCommand>,
    cmd_rx: Arc<Mutex<Option<mpsc::Receiver<SwarmCommand>>>>,
    local_peer_id: PeerId,
    listen_addrs: Arc<RwLock<Vec<Multiaddr>>>,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    known_peers: Arc<DashMap<PeerId, PeerInfo>>,
    peer_remote_addrs: Arc<DashMap<PeerId, Vec<Multiaddr>>>,
    mdns_peers: Arc<DashMap<PeerId, Instant>>,
    trusted_peer_ids: Arc<HashSet<PeerId>>,
    local_decisions: Arc<DashMap<Uuid, Decision>>,
    decision_tx: mpsc::Sender<Decision>,
    decision_rx: Arc<Mutex<mpsc::Receiver<Decision>>>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
    stats: Arc<P2pStats>,
    topic: IdentTopic,
    bootstrap_peers: Vec<Multiaddr>,
    pending_verification: Arc<DashMap<String, Instant>>,
}

#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub listen_addr: String,
    pub bootstrap_peers: Vec<String>,
    pub enable_mdns: bool,
    pub enable_kad: bool,
    pub topic: String,
    pub private_key: Option<String>,
    pub trusted_peers: Vec<String>,
    pub key_file: Option<String>,
    pub verification_timeout_secs: u64,
}

#[derive(Debug, Default)]
pub struct P2pStats {
    pub peers_connected: std::sync::atomic::AtomicUsize,
    pub decisions_sent: std::sync::atomic::AtomicU64,
    pub decisions_received: std::sync::atomic::AtomicU64,
    pub sync_requests: std::sync::atomic::AtomicU64,
    pub bytes_sent: std::sync::atomic::AtomicU64,
    pub bytes_received: std::sync::atomic::AtomicU64,
    pub messages_verified: std::sync::atomic::AtomicU64,
    pub messages_rejected: std::sync::atomic::AtomicU64,
}

impl P2pStats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

impl P2pManager {
    /// Create a new P2P manager with optional persisted identity and peer pinning.
    pub async fn new(config: P2pConfig, decision_tx: mpsc::Sender<Decision>) -> Result<Self> {
        let (_decision_tx_internal, decision_rx) = mpsc::channel(1000);
        let (cmd_tx, cmd_rx) = mpsc::channel(1024);
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(4);

        let signing_key = load_or_create_signing_key(
            config.private_key.as_deref(),
            config.key_file.as_deref(),
        )?;
        let verifying_key = signing_key.verifying_key();
        let local_peer_id = PeerId::from(Keypair::ed25519_from_bytes(signing_key.to_bytes())?.public());

        let mut bootstrap_peers = Vec::new();
        let mut trusted_set = HashSet::new();

        for raw in &config.bootstrap_peers {
            match raw.parse::<Multiaddr>() {
                Ok(addr) => {
                    if let Some(peer_id) = extract_peer_id(&addr) {
                        trusted_set.insert(peer_id);
                    }
                    bootstrap_peers.push(addr);
                }
                Err(e) => {
                    warn!("Ignoring invalid P2P bootstrap_peers entry '{}': {}", raw, e);
                }
            }
        }

        for raw_peer in &config.trusted_peers {
            match raw_peer.trim().parse::<PeerId>() {
                Ok(peer_id) => {
                    trusted_set.insert(peer_id);
                }
                Err(e) => {
                    warn!("Ignoring invalid P2P trusted_peers entry '{}': {}", raw_peer, e);
                }
            }
        }

        let topic = IdentTopic::new(&config.topic);

        Ok(Self {
            config,
            swarm: Arc::new(Mutex::new(None)),
            cmd_tx,
            cmd_rx: Arc::new(Mutex::new(Some(cmd_rx))),
            local_peer_id,
            listen_addrs: Arc::new(RwLock::new(Vec::new())),
            signing_key,
            verifying_key,
            known_peers: Arc::new(DashMap::new()),
            peer_remote_addrs: Arc::new(DashMap::new()),
            mdns_peers: Arc::new(DashMap::new()),
            trusted_peer_ids: Arc::new(trusted_set),
            local_decisions: Arc::new(DashMap::new()),
            decision_tx,
            decision_rx: Arc::new(Mutex::new(decision_rx)),
            shutdown_tx,
            stats: P2pStats::new(),
            topic,
            bootstrap_peers,
            pending_verification: Arc::new(DashMap::new()),
        })
    }

    /// Start libp2p transport, gossipsub subscriptions, peer dialing, and background tasks.
    pub async fn start(&self) -> Result<()> {
        let mut swarm = self.build_swarm().await?;

        let listen_addr: Multiaddr = self.config.listen_addr.parse()?;
        swarm.listen_on(listen_addr.clone())?;
        info!("P2P listening on {}", listen_addr);

        for addr in &self.bootstrap_peers {
            if let Some(peer_id) = extract_peer_id(addr) {
                let dial_addr = strip_p2p_suffix(addr);
                swarm.behaviour_mut().kad.add_address(&peer_id, dial_addr);
                swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
            }
            if let Err(e) = swarm.dial(addr.clone()) {
                warn!("Failed initial dial to bootstrap peer {}: {}", addr, e);
            }
        }

        swarm.behaviour_mut().gossipsub.subscribe(&self.topic)?;
        swarm.behaviour_mut().gossipsub.subscribe(&IdentTopic::new(HEARTBEAT_TOPIC))?;
        swarm.behaviour_mut().gossipsub.subscribe(&IdentTopic::new(SYNC_TOPIC))?;

        if self.config.enable_kad && !self.bootstrap_peers.is_empty() {
            if let Err(e) = swarm.behaviour_mut().kad.bootstrap() {
                debug!("Kademlia bootstrap deferred: {}", e);
            }
        }

        *self.swarm.lock().await = Some(swarm);

        self.start_event_loop().await;
        self.start_heartbeat().await;
        self.start_decision_processor().await;
        self.start_cleanup_task().await;
        self.start_lan_beacon().await;

        info!(
            "P2P manager started on peer {} (mdns={}, kad={}, trusted_peers={})",
            self.local_peer_id,
            self.config.enable_mdns,
            self.config.enable_kad,
            self.trusted_peer_ids.len()
        );
        Ok(())
    }

    async fn build_swarm(&self) -> Result<Swarm<P2pBehaviour>> {
        let keypair = Keypair::ed25519_from_bytes(self.signing_key.to_bytes())?;

        let tcp_transport = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));
        let dns_tcp = dns::tokio::Transport::system(tcp_transport)
            .context("Failed to initialize DNS transport")?;
        let transport = dns_tcp
            .upgrade(upgrade::Version::V1)
            .authenticate(NoiseConfig::new(&keypair)?)
            .multiplex(yamux::Config::default())
            .boxed();

        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(Duration::from_secs(2))
            .mesh_outbound_min(0)
            .mesh_n_low(1)
            .mesh_n(2)
            .mesh_n_high(6)
            .validation_mode(ValidationMode::Strict)
            .message_id_fn(|msg| {
                let hash = blake3::hash(&msg.data);
                gossipsub::MessageId::from(hash.as_bytes().to_vec())
            })
            .build()
            .context("Failed to build gossipsub config")?;

        let gossipsub = GossipsubBehaviour::new(
            MessageAuthenticity::Signed(Keypair::ed25519_from_bytes(self.signing_key.to_bytes())?),
            gossipsub_config,
        )
        .map_err(|e| anyhow::anyhow!("{:?}", e))?;

        let store = MemoryStore::new(self.local_peer_id);
        let mut kad = KadBehaviour::new(self.local_peer_id, store);
        kad.set_mode(Some(kad::Mode::Server));

        let identify = IdentifyBehaviour::new(
            identify::Config::new("/aegiscore/1.0.0".to_string(), keypair.public())
                .with_interval(Duration::from_secs(30)),
        );

        let ping = PingBehaviour::new(
            ping::Config::new()
                .with_interval(Duration::from_secs(20))
                .with_timeout(Duration::from_secs(10)),
        );

        let mdns = if self.config.enable_mdns {
            let mdns_cfg = mdns::Config {
                ttl: Duration::from_secs(45),
                query_interval: Duration::from_secs(15),
                enable_ipv6: false,
            };
            match mdns::tokio::Behaviour::new(mdns_cfg, self.local_peer_id) {
                Ok(behaviour) => Toggle::from(Some(behaviour)),
                Err(e) => {
                    warn!("mDNS discovery unavailable ({}), continuing without mDNS", e);
                    Toggle::from(None)
                }
            }
        } else {
            Toggle::from(None)
        };

        let behaviour = P2pBehaviour {
            gossipsub,
            kad,
            identify,
            ping,
            mdns,
        };

        let swarm = Swarm::new(
            transport,
            behaviour,
            self.local_peer_id,
            SwarmConfig::with_tokio_executor(),
        );
        Ok(swarm)
    }

    async fn start_event_loop(&self) {
        let swarm_holder = self.swarm.clone();
        let cmd_rx_holder = self.cmd_rx.clone();
        let cmd_tx = self.cmd_tx.clone();
        let local_peer_id = self.local_peer_id;
        let listen_addrs = self.listen_addrs.clone();
        let known_peers = self.known_peers.clone();
        let peer_remote_addrs = self.peer_remote_addrs.clone();
        let mdns_peers = self.mdns_peers.clone();
        let trusted_peer_ids = self.trusted_peer_ids.clone();
        let local_decisions = self.local_decisions.clone();
        let decision_tx = self.decision_tx.clone();
        let stats = self.stats.clone();
        let pending_verification = self.pending_verification.clone();
        let bootstrap_peers = self.bootstrap_peers.clone();
        let main_topic = self.topic.to_string();
        let shutdown_rx = self.shutdown_tx.subscribe();
        let signing_key = self.signing_key.clone();
        let mut connected_peers: HashSet<PeerId> = HashSet::new();
        let mut recent_lan_peers: HashMap<PeerId, (Multiaddr, Instant)> = HashMap::new();
        let mut recent_dial_attempts: HashMap<Multiaddr, Instant> = HashMap::new();

        tokio::spawn(async move {
            let mut swarm = match swarm_holder.lock().await.take() {
                Some(s) => s,
                None => return,
            };
            let mut cmd_rx = match cmd_rx_holder.lock().await.take() {
                Some(r) => r,
                None => return,
            };

            let mut reconnect_tick = interval(Duration::from_secs(10));
            let mut shutdown_rx = shutdown_rx;

            loop {
                tokio::select! {
                    event = swarm.select_next_some() => {
                        match event {
                            SwarmEvent::NewListenAddr { address, .. } => {
                                let mut guard = listen_addrs.write().await;
                                if !guard.contains(&address) {
                                    guard.push(address.clone());
                                }
                                info!("P2P listening address active: {}/p2p/{}", address, local_peer_id);
                            }
                            SwarmEvent::ExpiredListenAddr { address, .. } => {
                                let mut guard = listen_addrs.write().await;
                                guard.retain(|a| a != &address);
                            }
                            SwarmEvent::Behaviour(P2pEvent::Gossipsub(gossipsub::Event::Message {
                                propagation_source: peer_id,
                                message_id: _,
                                message,
                            })) => {
                                stats.bytes_received.fetch_add(message.data.len() as u64, Ordering::Relaxed);
                                if let Err(e) = Self::handle_gossipsub_message(
                                    message,
                                    peer_id,
                                    local_peer_id,
                                    &known_peers,
                                    &peer_remote_addrs,
                                    &mdns_peers,
                                    &trusted_peer_ids,
                                    &local_decisions,
                                    &decision_tx,
                                    &stats,
                                    &pending_verification,
                                    &signing_key,
                                    &cmd_tx,
                                ).await {
                                    warn!("Failed to handle gossipsub message from {}: {}", peer_id, e);
                                }
                            }
                            SwarmEvent::Behaviour(P2pEvent::Gossipsub(gossipsub::Event::Subscribed {
                                peer_id,
                                topic,
                            })) => {
                                if topic == IdentTopic::new(&main_topic).hash() {
                                    let _ = Self::send_sync_request(&cmd_tx, local_peer_id, &signing_key);
                                    debug!("Peer {} subscribed to threat topic, requested sync", peer_id);
                                }
                            }
                            SwarmEvent::Behaviour(P2pEvent::Mdns(mdns::Event::Discovered(list))) => {
                                let mut by_peer: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
                                for (peer_id, addr) in list {
                                    if peer_id == local_peer_id {
                                        continue;
                                    }
                                    mdns_peers.insert(peer_id, Instant::now());
                                    swarm.behaviour_mut().kad.add_address(&peer_id, addr.clone());
                                    let mut entry = peer_remote_addrs.entry(peer_id).or_default();
                                    if !entry.contains(&addr) {
                                        entry.push(addr.clone());
                                    }
                                    by_peer.entry(peer_id).or_default().push(addr);
                                }
                                for (peer_id, addrs) in by_peer {
                                    let prioritized = prioritize_dial_addrs(&addrs);
                                    if let Some(best) = prioritized.first() {
                                        let dial_addr = with_peer_suffix(best, peer_id);
                                        recent_lan_peers.insert(peer_id, (dial_addr.clone(), Instant::now()));
                                        if !connected_peers.contains(&peer_id)
                                            && can_dial_now(&mut recent_dial_attempts, &dial_addr)
                                        {
                                            info!("mDNS discovered peer {} at {}", peer_id, dial_addr);
                                            let _ = swarm.dial(dial_addr);
                                        }
                                    }
                                }
                            }
                            SwarmEvent::Behaviour(P2pEvent::Mdns(mdns::Event::Expired(list))) => {
                                for (peer_id, _addr) in list {
                                    if !connected_peers.contains(&peer_id) {
                                        mdns_peers.remove(&peer_id);
                                    }
                                }
                            }
                            SwarmEvent::Behaviour(P2pEvent::Kad(KadEvent::RoutingUpdated { peer, .. })) => {
                                debug!("Kademlia routing updated for peer {}", peer);
                            }
                            SwarmEvent::Behaviour(P2pEvent::Identify(identify::Event::Received { peer_id, info })) => {
                                if peer_id == local_peer_id {
                                    continue;
                                }
                                let addrs: Vec<String> = info.listen_addrs.iter().map(|a| a.to_string()).collect();
                                for a in &info.listen_addrs {
                                    swarm.behaviour_mut().kad.add_address(&peer_id, a.clone());
                                    let mut remote_list = peer_remote_addrs.entry(peer_id).or_default();
                                    if !remote_list.contains(a) {
                                        remote_list.push(a.clone());
                                    }
                                }
                                if let Some(best_lan) = prioritize_dial_addrs(&info.listen_addrs)
                                    .into_iter()
                                    .find(is_local_multiaddr)
                                {
                                    recent_lan_peers.insert(
                                        peer_id,
                                        (with_peer_suffix(&best_lan, peer_id), Instant::now()),
                                    );
                                }
                                known_peers
                                    .entry(peer_id)
                                    .and_modify(|existing| {
                                        if !addrs.is_empty() {
                                            existing.addresses = addrs.clone();
                                        }
                                        existing.version = info.agent_version.clone();
                                        existing.last_seen = chrono::Utc::now();
                                    })
                                    .or_insert_with(|| PeerInfo {
                                        peer_id: peer_id.to_string(),
                                        addresses: addrs,
                                        version: info.agent_version,
                                        last_seen: chrono::Utc::now(),
                                        decisions_shared: 0,
                                        decisions_received: 0,
                                        trust_score: 1.0,
                                    });
                                stats.peers_connected.store(connected_peers.len(), Ordering::Relaxed);
                            }
                            SwarmEvent::Behaviour(P2pEvent::Ping(ping_event)) => {
                                debug!("P2P ping event: {:?}", ping_event);
                            }
                            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                                if peer_id == local_peer_id {
                                    continue;
                                }
                                let remote_addr = endpoint.get_remote_address().clone();
                                {
                                    let mut entry = peer_remote_addrs.entry(peer_id).or_default();
                                    if !entry.contains(&remote_addr) {
                                        entry.push(remote_addr.clone());
                                    }
                                }
                                connected_peers.insert(peer_id);
                                if trusted_peer_ids.is_empty() || trusted_peer_ids.contains(&peer_id) {
                                    swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                                }
                                if endpoint.is_dialer()
                                    && is_local_multiaddr(&remote_addr)
                                    && is_usable_remote_multiaddr(&remote_addr)
                                {
                                    let dial_addr = with_peer_suffix(&remote_addr, peer_id);
                                    recent_lan_peers.insert(peer_id, (dial_addr, Instant::now()));
                                }
                                known_peers
                                    .entry(peer_id)
                                    .and_modify(|existing| {
                                        let s = remote_addr.to_string();
                                        if !existing.addresses.contains(&s) {
                                            existing.addresses.push(s);
                                        }
                                        existing.last_seen = chrono::Utc::now();
                                    })
                                    .or_insert_with(|| PeerInfo {
                                        peer_id: peer_id.to_string(),
                                        addresses: vec![remote_addr.to_string()],
                                        version: "aegiscore".to_string(),
                                        last_seen: chrono::Utc::now(),
                                        decisions_shared: 0,
                                        decisions_received: 0,
                                        trust_score: 1.0,
                                    });
                                stats.peers_connected.store(connected_peers.len(), Ordering::Relaxed);
                                info!("Connected to P2P peer {} ({})", peer_id, remote_addr);

                                let _ = Self::publish_heartbeat_via_cmd(&cmd_tx, local_peer_id, &signing_key);
                                let _ = Self::send_sync_request(&cmd_tx, local_peer_id, &signing_key);
                            }
                            SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                                if num_established == 0 {
                                    connected_peers.remove(&peer_id);
                                    swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                                    known_peers.remove(&peer_id);
                                    peer_remote_addrs.remove(&peer_id);
                                    if let Some((_, seen_at)) = recent_lan_peers.get_mut(&peer_id) {
                                        *seen_at = Instant::now();
                                    }
                                    stats.peers_connected.store(connected_peers.len(), Ordering::Relaxed);
                                    info!("Disconnected from P2P peer {}", peer_id);
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(cmd) = cmd_rx.recv() => {
                        match cmd {
                            SwarmCommand::Publish { topic, data } => {
                                let ident = IdentTopic::new(&topic);
                                let len = data.len() as u64;
                                match swarm.behaviour_mut().gossipsub.publish(ident, data) {
                                    Ok(_) => {
                                        stats.bytes_sent.fetch_add(len, Ordering::Relaxed);
                                        if topic != HEARTBEAT_TOPIC && topic != SYNC_TOPIC {
                                            stats.decisions_sent.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    Err(e) => {
                                        debug!("Gossipsub publish on {} skipped: {:?}", topic, e);
                                    }
                                }
                            }
                            SwarmCommand::Dial(addr) => {
                                if let Err(e) = swarm.dial(addr.clone()) {
                                    debug!("Failed to dial {}: {}", addr, e);
                                }
                            }
                            SwarmCommand::LanPeerDiscovered { peer_id, addr } => {
                                if peer_id == local_peer_id {
                                    continue;
                                }
                                let base_addr = strip_p2p_suffix(&addr);
                                mdns_peers.insert(peer_id, Instant::now());
                                swarm.behaviour_mut().kad.add_address(&peer_id, base_addr.clone());

                                let already_known_addr = peer_remote_addrs
                                    .get(&peer_id)
                                    .map(|list| list.contains(&base_addr))
                                    .unwrap_or(false);
                                if !already_known_addr {
                                    let mut entry = peer_remote_addrs.entry(peer_id).or_default();
                                    entry.retain(|a| a != &base_addr);
                                    entry.insert(0, base_addr);
                                }
                                recent_lan_peers.insert(peer_id, (addr.clone(), Instant::now()));

                                if (!connected_peers.contains(&peer_id) || !already_known_addr)
                                    && can_dial_now(&mut recent_dial_attempts, &addr)
                                {
                                    info!("LAN discovery dialing peer {} at {}", peer_id, addr);
                                    let _ = swarm.dial(addr);
                                }
                            }
                        }
                    }
                    _ = reconnect_tick.tick() => {
                        for addr in &bootstrap_peers {
                            let already_connected = extract_peer_id(addr)
                                .map(|pid| connected_peers.contains(&pid))
                                .unwrap_or(false);
                            if !already_connected && can_dial_now(&mut recent_dial_attempts, addr) {
                                debug!("Attempting reconnect to bootstrap peer {}", addr);
                                let _ = swarm.dial(addr.clone());
                            }
                        }

                        recent_lan_peers.retain(|_, (_, seen_at)| {
                            seen_at.elapsed() < Duration::from_secs(LAN_REDIAL_TTL_SECS)
                        });
                        recent_dial_attempts.retain(|_, dialed_at| {
                            dialed_at.elapsed() < Duration::from_secs(60)
                        });
                        for (peer_id, (addr, _)) in &recent_lan_peers {
                            if !connected_peers.contains(peer_id)
                                && can_dial_now(&mut recent_dial_attempts, addr)
                            {
                                debug!("Attempting reconnect to LAN peer {} at {}", peer_id, addr);
                                let _ = swarm.dial(addr.clone());
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_gossipsub_message(
        message: gossipsub::Message,
        from_peer: PeerId,
        local_peer_id: PeerId,
        known_peers: &DashMap<PeerId, PeerInfo>,
        peer_remote_addrs: &DashMap<PeerId, Vec<Multiaddr>>,
        mdns_peers: &DashMap<PeerId, Instant>,
        trusted_peer_ids: &HashSet<PeerId>,
        local_decisions: &DashMap<Uuid, Decision>,
        decision_tx: &mpsc::Sender<Decision>,
        stats: &Arc<P2pStats>,
        pending_verification: &DashMap<String, Instant>,
        signing_key: &SigningKey,
        cmd_tx: &mpsc::Sender<SwarmCommand>,
    ) -> Result<()> {
        let (signed_msg, signer_peer_id) = match verify_signed_envelope(&message.data, 300) {
            Ok(Some(res)) => res,
            Ok(None) => {
                stats.messages_rejected.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            Err(e) => {
                stats.messages_rejected.fetch_add(1, Ordering::Relaxed);
                warn!("Rejected malformed/invalid message from peer {}: {}", from_peer, e);
                return Ok(());
            }
        };

        if signer_peer_id == local_peer_id {
            return Ok(());
        }

        let msg_id = blake3::hash(&signed_msg.payload).to_hex().to_string();
        if pending_verification.contains_key(&msg_id) {
            return Ok(());
        }

        pending_verification.insert(msg_id, Instant::now());
        stats.messages_verified.fetch_add(1, Ordering::Relaxed);

        let p2p_msg: P2pMessage = serde_json::from_slice(&signed_msg.payload)
            .context("Failed to deserialize inner message")?;

        match p2p_msg {
            P2pMessage::Decision { decision, .. } => {
                if !is_authorized_peer(
                    signer_peer_id,
                    from_peer,
                    trusted_peer_ids,
                    mdns_peers,
                    peer_remote_addrs,
                ) {
                    stats.messages_rejected.fetch_add(1, Ordering::Relaxed);
                    warn!(
                        "Rejected decision from untrusted peer {} (forwarder {})",
                        signer_peer_id, from_peer
                    );
                    return Ok(());
                }
                Self::accept_remote_decision(
                    decision,
                    from_peer,
                    known_peers,
                    local_decisions,
                    decision_tx,
                    stats,
                );
            }
            P2pMessage::DecisionBatch { decisions, .. } => {
                if !is_authorized_peer(
                    signer_peer_id,
                    from_peer,
                    trusted_peer_ids,
                    mdns_peers,
                    peer_remote_addrs,
                ) {
                    stats.messages_rejected.fetch_add(1, Ordering::Relaxed);
                    warn!("Rejected decision batch from untrusted peer {}", signer_peer_id);
                    return Ok(());
                }
                for decision in decisions {
                    Self::accept_remote_decision(
                        decision,
                        from_peer,
                        known_peers,
                        local_decisions,
                        decision_tx,
                        stats,
                    );
                }
            }
            P2pMessage::SyncRequest { .. } => {
                if !is_authorized_peer(
                    signer_peer_id,
                    from_peer,
                    trusted_peer_ids,
                    mdns_peers,
                    peer_remote_addrs,
                ) {
                    return Ok(());
                }
                let now_utc = chrono::Utc::now();
                let decisions: Vec<Decision> = local_decisions
                    .iter()
                    .map(|e| e.value().clone())
                    .filter(|d| d.expires_at.map_or(true, |exp| exp > now_utc))
                    .collect();
                if !decisions.is_empty() {
                    let response = P2pMessage::SyncResponse {
                        decisions,
                        signature: Vec::new(),
                        signer: Vec::new(),
                    };
                    let signed = Self::sign_message(&response, signing_key)?;
                    let data = serde_json::to_vec(&signed)?;
                    let _ = cmd_tx.try_send(SwarmCommand::Publish {
                        topic: SYNC_TOPIC.to_string(),
                        data,
                    });
                }
                stats.sync_requests.fetch_add(1, Ordering::Relaxed);
            }
            P2pMessage::SyncResponse { decisions, .. } => {
                if !is_authorized_peer(
                    signer_peer_id,
                    from_peer,
                    trusted_peer_ids,
                    mdns_peers,
                    peer_remote_addrs,
                ) {
                    stats.messages_rejected.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                for decision in decisions {
                    Self::accept_remote_decision(
                        decision,
                        from_peer,
                        known_peers,
                        local_decisions,
                        decision_tx,
                        stats,
                    );
                }
            }
            P2pMessage::Heartbeat { peer_info, .. } => {
                known_peers
                    .entry(from_peer)
                    .and_modify(|existing| {
                        existing.version = peer_info.version.clone();
                        existing.last_seen = chrono::Utc::now();
                        existing.decisions_shared = peer_info.decisions_shared;
                    })
                    .or_insert_with(|| PeerInfo {
                        peer_id: from_peer.to_string(),
                        addresses: peer_remote_addrs
                            .get(&from_peer)
                            .map(|v| v.iter().map(|a| a.to_string()).collect())
                            .unwrap_or(peer_info.addresses),
                        version: peer_info.version,
                        last_seen: chrono::Utc::now(),
                        decisions_shared: peer_info.decisions_shared,
                        decisions_received: 0,
                        trust_score: peer_info.trust_score,
                    });
            }
            P2pMessage::Banlist { ips, cidrs, .. } => {
                if !is_authorized_peer(
                    signer_peer_id,
                    from_peer,
                    trusted_peer_ids,
                    mdns_peers,
                    peer_remote_addrs,
                ) {
                    stats.messages_rejected.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                let now = chrono::Utc::now();
                for ip_str in &ips {
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        let target = DecisionTarget::Ip { ip };
                        if !is_safe_peer_target(&target) {
                            continue;
                        }
                        let decision = Decision {
                            id: Uuid::new_v4(),
                            alert_id: Uuid::nil(),
                            created_at: now,
                            expires_at: Some(now + chrono::Duration::hours(24)),
                            action: DecisionAction::Drop,
                            scope: DecisionScope::Ip,
                            target,
                            reason: format!("P2P banlist from peer {}", from_peer),
                            rule_id: "p2p-banlist".to_string(),
                            source: DecisionSource::Peer,
                            enforced: false,
                            enforcement_results: HashMap::new(),
                            metadata: HashMap::new(),
                        };
                        Self::accept_remote_decision(
                            decision,
                            from_peer,
                            known_peers,
                            local_decisions,
                            decision_tx,
                            stats,
                        );
                    }
                }
                for cidr in &cidrs {
                    if cidr.parse::<IpNet>().is_err() {
                        continue;
                    }
                    let target = DecisionTarget::Cidr { cidr: cidr.clone() };
                    if !is_safe_peer_target(&target) {
                        continue;
                    }
                    let decision = Decision {
                        id: Uuid::new_v4(),
                        alert_id: Uuid::nil(),
                        created_at: now,
                        expires_at: Some(now + chrono::Duration::hours(24)),
                        action: DecisionAction::Drop,
                        scope: DecisionScope::Cidr,
                        target,
                        reason: format!("P2P banlist from peer {}", from_peer),
                        rule_id: "p2p-banlist".to_string(),
                        source: DecisionSource::Peer,
                        enforced: false,
                        enforcement_results: HashMap::new(),
                        metadata: HashMap::new(),
                    };
                    Self::accept_remote_decision(
                        decision,
                        from_peer,
                        known_peers,
                        local_decisions,
                        decision_tx,
                        stats,
                    );
                }
            }
        }

        Ok(())
    }

    fn accept_remote_decision(
        mut decision: Decision,
        from_peer: PeerId,
        known_peers: &DashMap<PeerId, PeerInfo>,
        local_decisions: &DashMap<Uuid, Decision>,
        decision_tx: &mpsc::Sender<Decision>,
        stats: &Arc<P2pStats>,
    ) {
        if matches!(decision.action, DecisionAction::Allow) || !is_safe_peer_target(&decision.target) {
            return;
        }
        decision.source = DecisionSource::Peer;
        decision.enforced = false;

        if local_decisions.contains_key(&decision.id) {
            return;
        }
        trim_local_decisions_if_needed(local_decisions);
        local_decisions.insert(decision.id, decision.clone());

        if decision_tx.try_send(decision).is_ok() {
            stats.decisions_received.fetch_add(1, Ordering::Relaxed);
            if let Some(mut peer) = known_peers.get_mut(&from_peer) {
                peer.decisions_received += 1;
                peer.last_seen = chrono::Utc::now();
            }
        }
    }

    fn sign_payload_bytes(payload: Vec<u8>, signing_key: &SigningKey) -> SignedMessage {
        let signature = signing_key.sign(&payload);
        SignedMessage {
            payload,
            signature: signature.to_bytes().to_vec(),
            signer: signing_key.verifying_key().to_bytes().to_vec(),
            timestamp: chrono::Utc::now().timestamp(),
        }
    }

    fn sign_message(msg: &P2pMessage, signing_key: &SigningKey) -> Result<SignedMessage> {
        let payload = serde_json::to_vec(msg)?;
        Ok(Self::sign_payload_bytes(payload, signing_key))
    }

    async fn start_lan_beacon(&self) {
        if !self.config.enable_mdns {
            return;
        }
        let Some(tcp_port) = extract_tcp_port(&self.config.listen_addr).filter(|p| *p > 0) else {
            return;
        };

        let socket = match tokio::net::UdpSocket::bind(("0.0.0.0", tcp_port)).await {
            Ok(sock) => sock,
            Err(e) => {
                warn!("LAN UDP beacon disabled (bind UDP :{} failed: {})", tcp_port, e);
                return;
            }
        };
        if let Err(e) = socket.set_broadcast(true) {
            warn!("LAN UDP beacon disabled (SO_BROADCAST failed: {})", e);
            return;
        }

        let cmd_tx = self.cmd_tx.clone();
        let listen_addrs = self.listen_addrs.clone();
        let trusted_peer_ids = self.trusted_peer_ids.clone();
        let local_peer_id = self.local_peer_id;
        let signing_key = self.signing_key.clone();
        let topic = self.config.topic.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let mut broadcast_tick = interval(Duration::from_secs(10));
            let mut buf = [0u8; 2048];

            loop {
                tokio::select! {
                    _ = broadcast_tick.tick() => {
                        let beacon = LanBeaconPayload {
                            magic: LAN_BEACON_MAGIC.to_string(),
                            topic: topic.clone(),
                            tcp_port,
                        };
                        if let Ok(payload) = serde_json::to_vec(&beacon) {
                            let signed = Self::sign_payload_bytes(payload, &signing_key);
                            if let Ok(packet) = serde_json::to_vec(&signed) {
                                let addrs_snapshot = listen_addrs.read().await.clone();
                                for target in collect_lan_broadcast_targets(&addrs_snapshot, tcp_port) {
                                    let _ = socket.send_to(&packet, target).await;
                                }
                            }
                        }
                    }
                    recv_res = socket.recv_from(&mut buf) => {
                        let Ok((len, src_addr)) = recv_res else {
                            continue;
                        };
                        if !is_lan_discovery_source_ip(src_addr.ip()) {
                            continue;
                        }
                        let Ok(Some((signed, peer_id))) = verify_signed_envelope(&buf[..len], 60) else {
                            continue;
                        };
                        if peer_id == local_peer_id {
                            continue;
                        }
                        if !trusted_peer_ids.is_empty() && !trusted_peer_ids.contains(&peer_id) {
                            continue;
                        }
                        let Ok(beacon) = serde_json::from_slice::<LanBeaconPayload>(&signed.payload) else {
                            continue;
                        };
                        if beacon.magic != LAN_BEACON_MAGIC
                            || beacon.topic != topic
                            || beacon.tcp_port == 0
                        {
                            continue;
                        }
                        let dial_addr = build_peer_tcp_multiaddr(src_addr.ip(), beacon.tcp_port, peer_id);
                        let _ = cmd_tx.try_send(SwarmCommand::LanPeerDiscovered {
                            peer_id,
                            addr: dial_addr,
                        });
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    fn publish_heartbeat_via_cmd(
        cmd_tx: &mpsc::Sender<SwarmCommand>,
        local_peer_id: PeerId,
        signing_key: &SigningKey,
    ) -> Result<()> {
        let peer_info = PeerInfo {
            peer_id: local_peer_id.to_string(),
            addresses: Vec::new(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            last_seen: chrono::Utc::now(),
            decisions_shared: 0,
            decisions_received: 0,
            trust_score: 1.0,
        };
        let msg = P2pMessage::Heartbeat {
            peer_info,
            signature: Vec::new(),
            signer: Vec::new(),
        };
        let signed = Self::sign_message(&msg, signing_key)?;
        let data = serde_json::to_vec(&signed)?;
        let _ = cmd_tx.try_send(SwarmCommand::Publish {
            topic: HEARTBEAT_TOPIC.to_string(),
            data,
        });
        Ok(())
    }

    fn send_sync_request(
        cmd_tx: &mpsc::Sender<SwarmCommand>,
        local_peer_id: PeerId,
        signing_key: &SigningKey,
    ) -> Result<()> {
        let req = P2pMessage::SyncRequest {
            peer_id: local_peer_id.to_string(),
            signature: Vec::new(),
            signer: Vec::new(),
        };
        let signed = Self::sign_message(&req, signing_key)?;
        let data = serde_json::to_vec(&signed)?;
        let _ = cmd_tx.try_send(SwarmCommand::Publish {
            topic: SYNC_TOPIC.to_string(),
            data,
        });
        Ok(())
    }

    async fn publish_signed(&self, msg: P2pMessage, topic: &str) -> Result<()> {
        let signed = Self::sign_message(&msg, &self.signing_key)?;
        let data = serde_json::to_vec(&signed)?;
        self.cmd_tx
            .send(SwarmCommand::Publish {
                topic: topic.to_string(),
                data,
            })
            .await
            .map_err(|_| anyhow::anyhow!("P2P command channel closed"))?;
        Ok(())
    }

    async fn start_heartbeat(&self) {
        let cmd_tx = self.cmd_tx.clone();
        let local_peer_id = self.local_peer_id;
        let shutdown_rx = self.shutdown_tx.subscribe();
        let signing_key = self.signing_key.clone();
        let local_decisions = self.local_decisions.clone();
        let stats = self.stats.clone();

        tokio::spawn(async move {
            let mut interval = interval(Duration::from_secs(30));
            let mut shutdown_rx = shutdown_rx;

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let shared_count = stats.decisions_sent.load(Ordering::Relaxed);
                        let peer_info = PeerInfo {
                            peer_id: local_peer_id.to_string(),
                            addresses: Vec::new(),
                            version: env!("CARGO_PKG_VERSION").to_string(),
                            last_seen: chrono::Utc::now(),
                            decisions_shared: shared_count.max(local_decisions.len() as u64),
                            decisions_received: 0,
                            trust_score: 1.0,
                        };
                        let msg = P2pMessage::Heartbeat {
                            peer_info,
                            signature: Vec::new(),
                            signer: Vec::new(),
                        };
                        if let Ok(signed) = Self::sign_message(&msg, &signing_key) {
                            if let Ok(data) = serde_json::to_vec(&signed) {
                                let _ = cmd_tx.try_send(SwarmCommand::Publish {
                                    topic: HEARTBEAT_TOPIC.to_string(),
                                    data,
                                });
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    async fn start_decision_processor(&self) {
        let local_decisions = self.local_decisions.clone();
        let decision_rx = self.decision_rx.clone();
        let topic = self.topic.to_string();
        let signing_key = self.signing_key.clone();
        let cmd_tx = self.cmd_tx.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut decision_rx = decision_rx.lock().await;
            let mut shutdown_rx = shutdown_rx;

            loop {
                tokio::select! {
                    Some(decision) = decision_rx.recv() => {
                        if decision.source != DecisionSource::Peer
                            && local_decisions.insert(decision.id, decision.clone()).is_none()
                        {
                            let msg = P2pMessage::Decision {
                                decision,
                                signature: Vec::new(),
                                signer: Vec::new(),
                            };
                            if let Ok(signed) = Self::sign_message(&msg, &signing_key) {
                                if let Ok(data) = serde_json::to_vec(&signed) {
                                    let _ = cmd_tx.try_send(SwarmCommand::Publish {
                                        topic: topic.clone(),
                                        data,
                                    });
                                }
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    async fn start_cleanup_task(&self) {
        let pending_verification = self.pending_verification.clone();
        let local_decisions = self.local_decisions.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut interval = interval(Duration::from_secs(60));
            let mut shutdown_rx = shutdown_rx;

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let now = Instant::now();
                        pending_verification.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(300));
                        let now_utc = chrono::Utc::now();
                        local_decisions.retain(|_, d| d.expires_at.map_or(true, |exp| exp > now_utc));
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    /// Broadcast a locally created decision to the P2P mesh and store it for sync.
    pub async fn publish_decision(&self, decision: Decision) -> Result<()> {
        if decision.source == DecisionSource::Peer || matches!(decision.action, DecisionAction::Allow) {
            return Ok(());
        }
        trim_local_decisions_if_needed(&self.local_decisions);
        self.local_decisions.insert(decision.id, decision.clone());
        let msg = P2pMessage::Decision {
            decision,
            signature: Vec::new(),
            signer: Vec::new(),
        };
        let topic = self.topic.to_string();
        self.publish_signed(msg, &topic).await
    }

    /// Dial a peer multiaddr explicitly at runtime.
    pub async fn dial_multiaddr(&self, addr: &str) -> Result<()> {
        let parsed: Multiaddr = addr.parse().context("Invalid peer multiaddr")?;
        self.cmd_tx
            .send(SwarmCommand::Dial(parsed))
            .await
            .map_err(|_| anyhow::anyhow!("P2P command channel closed"))
    }

    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    pub async fn listen_addrs(&self) -> Vec<String> {
        self.listen_addrs
            .read()
            .await
            .iter()
            .map(|a| format!("{}/p2p/{}", a, self.local_peer_id))
            .collect()
    }

    pub fn topic(&self) -> &str {
        &self.config.topic
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    pub async fn get_peer_info(&self) -> Vec<PeerInfo> {
        self.known_peers.iter().map(|e| e.value().clone()).collect()
    }

    pub async fn get_stats(&self) -> P2pStatsSnapshot {
        P2pStatsSnapshot {
            peers_connected: self.stats.peers_connected.load(Ordering::Relaxed),
            decisions_sent: self.stats.decisions_sent.load(Ordering::Relaxed),
            decisions_received: self.stats.decisions_received.load(Ordering::Relaxed),
            sync_requests: self.stats.sync_requests.load(Ordering::Relaxed),
            bytes_sent: self.stats.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.stats.bytes_received.load(Ordering::Relaxed),
            messages_verified: self.stats.messages_verified.load(Ordering::Relaxed),
            messages_rejected: self.stats.messages_rejected.load(Ordering::Relaxed),
        }
    }

    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.shutdown_tx.send(());
        let mut swarm_guard = self.swarm.lock().await;
        if let Some(swarm) = swarm_guard.take() {
            drop(swarm);
        }
        Ok(())
    }
}

fn load_or_create_signing_key(private_key: Option<&str>, key_file: Option<&str>) -> Result<SigningKey> {
    if let Some(encoded) = private_key.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_signing_key_b64(encoded);
    }

    if let Some(path_str) = key_file.map(str::trim).filter(|s| !s.is_empty()) {
        let path = Path::new(path_str);
        if path.exists() {
            let contents = std::fs::read_to_string(path)
                .with_context(|| format!("Failed to read P2P key file {}", path.display()))?;
            return parse_signing_key_b64(contents.trim());
        }

        let signing_key = generate_random_signing_key();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create P2P key directory {}", parent.display()))?;
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(signing_key.to_bytes());
        std::fs::write(path, format!("{}\n", encoded))
            .with_context(|| format!("Failed to write P2P key file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        info!("Generated persistent P2P identity key at {}", path.display());
        return Ok(signing_key);
    }

    Ok(generate_random_signing_key())
}

fn generate_random_signing_key() -> SigningKey {
    let mut rng = rand::thread_rng();
    let mut key_bytes = [0u8; 32];
    rng.fill_bytes(&mut key_bytes);
    SigningKey::from_bytes(&key_bytes)
}

fn parse_signing_key_b64(encoded: &str) -> Result<SigningKey> {
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .context("Invalid base64 Ed25519 private key")?;
    if key_bytes.len() < 32 {
        anyhow::bail!("Invalid Ed25519 private key length");
    }
    let key_array: [u8; 32] = key_bytes[..32]
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid Ed25519 private key length"))?;
    Ok(SigningKey::from_bytes(&key_array))
}

fn extract_peer_id(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter().find_map(|proto| match proto {
        Protocol::P2p(peer_id) => Some(peer_id),
        _ => None,
    })
}

fn strip_p2p_suffix(addr: &Multiaddr) -> Multiaddr {
    addr.iter()
        .filter(|proto| !matches!(proto, Protocol::P2p(_)))
        .collect()
}

fn with_peer_suffix(addr: &Multiaddr, peer_id: PeerId) -> Multiaddr {
    if extract_peer_id(addr).is_some() {
        return addr.clone();
    }
    let mut out = addr.clone();
    out.push(Protocol::P2p(peer_id));
    out
}

fn verify_signed_envelope(data: &[u8], max_age_secs: i64) -> Result<Option<(SignedMessage, PeerId)>> {
    let signed_msg: SignedMessage = serde_json::from_slice(data)
        .context("Failed to deserialize signed message")?;

    let now = chrono::Utc::now().timestamp();
    if (now - signed_msg.timestamp).abs() > max_age_secs {
        return Ok(None);
    }

    let signer_bytes: [u8; 32] = signed_msg
        .signer
        .as_slice()
        .try_into()
        .context("Invalid signer key length")?;
    let verifying_key = VerifyingKey::from_bytes(&signer_bytes)
        .context("Invalid verifying key")?;

    let signature_bytes: [u8; 64] = signed_msg
        .signature
        .as_slice()
        .try_into()
        .context("Invalid signature length")?;
    let signature = Signature::from_bytes(&signature_bytes);

    if verifying_key.verify(&signed_msg.payload, &signature).is_err() {
        return Ok(None);
    }

    let libp2p_pub = Libp2pPublicKey::from(
        libp2p_ed25519::PublicKey::try_from_bytes(&signer_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid libp2p signer public key: {}", e))?,
    );
    Ok(Some((signed_msg, PeerId::from(libp2p_pub))))
}

fn extract_tcp_port(raw_multiaddr: &str) -> Option<u16> {
    let parsed: Multiaddr = raw_multiaddr.parse().ok()?;
    parsed.iter().find_map(|proto| match proto {
        Protocol::Tcp(port) => Some(port),
        _ => None,
    })
}

fn can_dial_now(attempts: &mut HashMap<Multiaddr, Instant>, addr: &Multiaddr) -> bool {
    match attempts.get(addr) {
        Some(prev) if prev.elapsed() < Duration::from_secs(8) => false,
        _ => {
            attempts.insert(addr.clone(), Instant::now());
            true
        }
    }
}

fn is_usable_remote_multiaddr(addr: &Multiaddr) -> bool {
    addr.iter().any(|proto| match proto {
        Protocol::Ip4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local(),
        Protocol::Ip6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
        Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) => true,
        _ => false,
    })
}

fn is_likely_virtual_bridge_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    a == 172 && (16..=31).contains(&b)
}

fn prioritize_dial_addrs(addrs: &[Multiaddr]) -> Vec<Multiaddr> {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for addr in addrs {
        if !is_usable_remote_multiaddr(addr) {
            continue;
        }
        let is_bridge = addr.iter().any(|proto| match proto {
            Protocol::Ip4(v4) => is_likely_virtual_bridge_v4(v4),
            _ => false,
        });
        if is_bridge {
            secondary.push(addr.clone());
        } else {
            primary.push(addr.clone());
        }
    }
    primary.extend(secondary);
    primary
}

fn collect_lan_broadcast_targets(listen_addrs: &[Multiaddr], port: u16) -> Vec<std::net::SocketAddr> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    let mut fallback_bridges = Vec::new();

    for addr in listen_addrs {
        for proto in addr.iter() {
            if let Protocol::Ip4(v4) = proto {
                if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() {
                    continue;
                }
                let [a, b, c, _] = v4.octets();
                let bcast = std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, 255)), port);
                if is_likely_virtual_bridge_v4(v4) {
                    fallback_bridges.push(bcast);
                } else if seen.insert(bcast) {
                    targets.push(bcast);
                }
            }
        }
    }

    if targets.is_empty() {
        for bcast in fallback_bridges {
            if seen.insert(bcast) {
                targets.push(bcast);
            }
        }
    }

    let global_bcast = std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port);
    if seen.insert(global_bcast) {
        targets.push(global_bcast);
    }
    targets
}

fn is_lan_discovery_source_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && is_local_ipv4(v4),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && is_local_ipv6(v6),
    }
}

fn build_peer_tcp_multiaddr(ip: IpAddr, tcp_port: u16, peer_id: PeerId) -> Multiaddr {
    let mut addr = Multiaddr::empty();
    match ip {
        IpAddr::V4(v4) => addr.push(Protocol::Ip4(v4)),
        IpAddr::V6(v6) => addr.push(Protocol::Ip6(v6)),
    }
    addr.push(Protocol::Tcp(tcp_port));
    addr.push(Protocol::P2p(peer_id));
    addr
}

fn is_local_multiaddr(addr: &Multiaddr) -> bool {
    addr.iter().any(|proto| match proto {
        Protocol::Ip4(v4) => is_local_ipv4(v4),
        Protocol::Ip6(v6) => is_local_ipv6(v6),
        _ => false,
    })
}

fn is_local_ipv4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_private() || v4.is_link_local()
}

fn is_local_ipv6(v6: Ipv6Addr) -> bool {
    let first = v6.segments()[0];
    let is_ula = (first & 0xfe00) == 0xfc00;
    let is_link_local = (first & 0xffc0) == 0xfe80;
    v6.is_loopback() || is_ula || is_link_local
}

fn is_authorized_peer(
    signer_peer_id: PeerId,
    from_peer: PeerId,
    trusted_peer_ids: &HashSet<PeerId>,
    mdns_peers: &DashMap<PeerId, Instant>,
    peer_remote_addrs: &DashMap<PeerId, Vec<Multiaddr>>,
) -> bool {
    if !trusted_peer_ids.is_empty() {
        return trusted_peer_ids.contains(&signer_peer_id);
    }
    if mdns_peers.contains_key(&from_peer) || mdns_peers.contains_key(&signer_peer_id) {
        return true;
    }
    peer_remote_addrs
        .get(&from_peer)
        .map(|addrs| addrs.iter().any(is_local_multiaddr))
        .unwrap_or(false)
}

fn is_safe_peer_target(target: &DecisionTarget) -> bool {
    match target {
        DecisionTarget::Ip { ip } => !ip.is_loopback() && !ip.is_unspecified(),
        DecisionTarget::Cidr { cidr } => match cidr.parse::<IpNet>() {
            Ok(net) => net.prefix_len() > 0 && !net.addr().is_loopback() && !net.addr().is_unspecified(),
            Err(_) => false,
        },
        _ => false,
    }
}

fn trim_local_decisions_if_needed(local_decisions: &DashMap<Uuid, Decision>) {
    if local_decisions.len() >= MAX_LOCAL_DECISIONS {
        if let Some(first_key) = local_decisions.iter().next().map(|e| *e.key()) {
            local_decisions.remove(&first_key);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pStatsSnapshot {
    pub peers_connected: usize,
    pub decisions_sent: u64,
    pub decisions_received: u64,
    pub sync_requests: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub messages_verified: u64,
    pub messages_rejected: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(listen_addr: &str, bootstrap_peers: Vec<String>, key_file: Option<String>) -> P2pConfig {
        P2pConfig {
            listen_addr: listen_addr.to_string(),
            bootstrap_peers,
            enable_mdns: false,
            enable_kad: false,
            topic: "aegiscore-threats-test".to_string(),
            private_key: None,
            trusted_peers: Vec::new(),
            key_file,
            verification_timeout_secs: 300,
        }
    }

    async fn wait_for_listen_addr(mgr: &P2pManager) -> String {
        for _ in 0..40 {
            let addrs = mgr.listen_addrs().await;
            if let Some(first) = addrs.first() {
                return first.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for P2P listen address");
    }

    #[tokio::test]
    async fn persistent_key_file_keeps_same_peer_id() {
        let dir = std::env::temp_dir().join(format!("aegis-p2p-key-{}", Uuid::new_v4()));
        let key_path = dir.join("p2p.key").display().to_string();

        let (tx1, _rx1) = mpsc::channel(16);
        let mgr1 = P2pManager::new(
            test_config("/ip4/127.0.0.1/tcp/0", vec![], Some(key_path.clone())),
            tx1,
        )
        .await
        .unwrap();

        let (tx2, _rx2) = mpsc::channel(16);
        let mgr2 = P2pManager::new(
            test_config("/ip4/127.0.0.1/tcp/0", vec![], Some(key_path)),
            tx2,
        )
        .await
        .unwrap();

        assert_eq!(mgr1.local_peer_id(), mgr2.local_peer_id());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn two_local_peers_connect_and_exchange_decision() {
        let (tx_a, _rx_a) = mpsc::channel(32);
        let (tx_b, mut rx_b) = mpsc::channel(32);

        let mgr_a = P2pManager::new(test_config("/ip4/127.0.0.1/tcp/0", vec![], None), tx_a)
            .await
            .unwrap();
        mgr_a.start().await.unwrap();
        let addr_a = wait_for_listen_addr(&mgr_a).await;

        let mgr_b = P2pManager::new(
            test_config("/ip4/127.0.0.1/tcp/0", vec![addr_a], None),
            tx_b,
        )
        .await
        .unwrap();
        mgr_b.start().await.unwrap();

        // Wait until both sides see each other as connected peers
        let mut paired = false;
        for _ in 0..50 {
            let peers_a = mgr_a.get_peer_info().await;
            let peers_b = mgr_b.get_peer_info().await;
            if !peers_a.is_empty() && !peers_b.is_empty() {
                paired = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(paired, "peers A and B should discover/connect to each other");

        // Give gossipsub subscription/mesh a brief moment to settle
        tokio::time::sleep(Duration::from_millis(300)).await;

        let decision = Decision {
            id: Uuid::new_v4(),
            alert_id: Uuid::new_v4(),
            created_at: chrono::Utc::now(),
            expires_at: Some(chrono::Utc::now() + chrono::Duration::minutes(10)),
            action: DecisionAction::Drop,
            scope: DecisionScope::Ip,
            target: DecisionTarget::Ip {
                ip: "198.51.100.77".parse().unwrap(),
            },
            reason: "p2p integration test".to_string(),
            rule_id: "test-rule".to_string(),
            source: DecisionSource::Local,
            enforced: false,
            enforcement_results: HashMap::new(),
            metadata: HashMap::new(),
        };

        mgr_a.publish_decision(decision.clone()).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("peer B should receive decision in time")
            .expect("decision channel open");

        assert_eq!(received.id, decision.id);
        assert_eq!(received.source, DecisionSource::Peer);
        assert_eq!(
            received.target,
            DecisionTarget::Ip {
                ip: "198.51.100.77".parse().unwrap()
            }
        );

        let _ = mgr_a.shutdown().await;
        let _ = mgr_b.shutdown().await;
    }

    #[tokio::test]
    async fn untrusted_peer_rejected_when_trusted_peers_pinned() {
        let (tx_a, mut rx_a) = mpsc::channel(32);
        let (tx_c, _rx_c) = mpsc::channel(32);

        let trusted_dummy: PeerId = Keypair::generate_ed25519().public().to_peer_id();
        let mut cfg_a = test_config("/ip4/127.0.0.1/tcp/0", vec![], None);
        cfg_a.trusted_peers = vec![trusted_dummy.to_string()];

        let mgr_a = P2pManager::new(cfg_a, tx_a).await.unwrap();
        mgr_a.start().await.unwrap();
        let addr_a = wait_for_listen_addr(&mgr_a).await;

        let mgr_c = P2pManager::new(
            test_config("/ip4/127.0.0.1/tcp/0", vec![addr_a], None),
            tx_c,
        )
        .await
        .unwrap();
        mgr_c.start().await.unwrap();

        tokio::time::sleep(Duration::from_millis(500)).await;

        let spoofed = Decision {
            id: Uuid::new_v4(),
            alert_id: Uuid::new_v4(),
            created_at: chrono::Utc::now(),
            expires_at: Some(chrono::Utc::now() + chrono::Duration::minutes(5)),
            action: DecisionAction::Drop,
            scope: DecisionScope::Ip,
            target: DecisionTarget::Ip {
                ip: "203.0.113.55".parse().unwrap(),
            },
            reason: "untrusted spoof".to_string(),
            rule_id: "spoof".to_string(),
            source: DecisionSource::Local,
            enforced: false,
            enforcement_results: HashMap::new(),
            metadata: HashMap::new(),
        };
        mgr_c.publish_decision(spoofed).await.unwrap();

        let res = tokio::time::timeout(Duration::from_millis(700), rx_a.recv()).await;
        assert!(res.is_err(), "untrusted peer decision must be rejected");

        let _ = mgr_a.shutdown().await;
        let _ = mgr_c.shutdown().await;
    }

    #[test]
    fn prioritize_dial_addrs_prefers_lan_over_loopback_and_docker() {
        let loop_addr: Multiaddr = "/ip4/127.0.0.1/tcp/9000".parse().unwrap();
        let docker_addr: Multiaddr = "/ip4/172.17.0.1/tcp/9000".parse().unwrap();
        let lan_addr: Multiaddr = "/ip4/10.0.0.222/tcp/9000".parse().unwrap();

        let ranked = prioritize_dial_addrs(&[loop_addr, docker_addr.clone(), lan_addr.clone()]);
        assert_eq!(ranked, vec![lan_addr, docker_addr]);
    }

    #[test]
    fn lan_broadcast_targets_skip_docker_when_lan_exists() {
        let addrs: Vec<Multiaddr> = vec![
            "/ip4/127.0.0.1/tcp/9000".parse().unwrap(),
            "/ip4/172.17.0.1/tcp/9000".parse().unwrap(),
            "/ip4/10.0.0.80/tcp/9000".parse().unwrap(),
        ];
        let targets = collect_lan_broadcast_targets(&addrs, 9000);
        assert!(targets.contains(&"10.0.0.255:9000".parse().unwrap()));
        assert!(targets.contains(&"255.255.255.255:9000".parse().unwrap()));
        assert!(!targets.contains(&"172.17.0.255:9000".parse().unwrap()));
    }

    #[test]
    fn signed_lan_beacon_roundtrip_verifies_peer_id() {
        let key = generate_random_signing_key();
        let expected_peer = PeerId::from(Keypair::ed25519_from_bytes(key.to_bytes()).unwrap().public());
        let payload = serde_json::to_vec(&LanBeaconPayload {
            magic: LAN_BEACON_MAGIC.to_string(),
            topic: "aegiscore-threats".to_string(),
            tcp_port: 9000,
        })
        .unwrap();
        let signed = P2pManager::sign_payload_bytes(payload, &key);
        let wire = serde_json::to_vec(&signed).unwrap();

        let (decoded, signer_peer) = verify_signed_envelope(&wire, 60).unwrap().unwrap();
        let beacon: LanBeaconPayload = serde_json::from_slice(&decoded.payload).unwrap();
        assert_eq!(signer_peer, expected_peer);
        assert_eq!(beacon.tcp_port, 9000);
        assert_eq!(beacon.topic, "aegiscore-threats");
    }
}
