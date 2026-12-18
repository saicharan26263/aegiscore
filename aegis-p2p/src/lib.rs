//! AegisCore P2P Module - Decentralized threat intelligence sharing
//! Full libp2p implementation with gossipsub, Kademlia DHT, Noise encryption, and Ed25519 message signing

use aegis_common::{Decision, DecisionAction, DecisionScope, DecisionSource, DecisionTarget, PeerInfo};
use anyhow::{Context, Result};
use base64::Engine;
use dashmap::DashMap;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey, Signature, Verifier};
use libp2p::{
    core::upgrade,
    gossipsub::{self, IdentTopic, MessageAuthenticity, ValidationMode},
    identity::Keypair,
    tcp, yamux,
    swarm::{NetworkBehaviour, SwarmEvent, Config as SwarmConfig},
    kad::{self, store::MemoryStore, Behaviour as KadBehaviour, Event as KadEvent},
    gossipsub::Behaviour as GossipsubBehaviour,
    identify::{self, Behaviour as IdentifyBehaviour},
    ping::{self, Behaviour as PingBehaviour},
    noise::Config as NoiseConfig,
    Multiaddr, PeerId, Swarm, Transport,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex};
use tokio::time::interval;
use tracing::{debug, info, warn};
use uuid::Uuid;
use futures::StreamExt;

// P2P message types with cryptographic signing
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
enum P2pMessage {
    Decision {
        decision: Decision,
        signature: Vec<u8>,
        signer: Vec<u8>, // Ed25519 public key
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
    payload: Vec<u8>,      // Serialized P2pMessage
    signature: Vec<u8>,    // Ed25519 signature
    signer: Vec<u8>,       // Ed25519 public key
    timestamp: i64,        // Unix timestamp
}

/// Network behaviour combining gossipsub, Kademlia, identify, and ping
#[derive(NetworkBehaviour)]
#[behaviour(out_event = "P2pEvent")]
struct P2pBehaviour {
    gossipsub: GossipsubBehaviour,
    kad: KadBehaviour<MemoryStore>,
    identify: IdentifyBehaviour,
    ping: PingBehaviour,
}

#[derive(Debug)]
enum P2pEvent {
    Gossipsub(gossipsub::Event),
    Kad(KadEvent),
    Identify(identify::Event),
    Ping(ping::Event),
}

impl From<gossipsub::Event> for P2pEvent {
    fn from(e: gossipsub::Event) -> Self { P2pEvent::Gossipsub(e) }
}
impl From<KadEvent> for P2pEvent {
    fn from(e: KadEvent) -> Self { P2pEvent::Kad(e) }
}
impl From<identify::Event> for P2pEvent {
    fn from(e: identify::Event) -> Self { P2pEvent::Identify(e) }
}
impl From<ping::Event> for P2pEvent {
    fn from(e: ping::Event) -> Self { P2pEvent::Ping(e) }
}

/// P2P Manager with full libp2p implementation
pub struct P2pManager {
    config: P2pConfig,
    swarm: Arc<Mutex<Option<Swarm<P2pBehaviour>>>>,
    local_peer_id: PeerId,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    known_peers: Arc<DashMap<PeerId, PeerInfo>>,
    local_decisions: Arc<DashMap<Uuid, Decision>>,
    decision_tx: mpsc::Sender<Decision>,
    decision_rx: Arc<Mutex<mpsc::Receiver<Decision>>>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
    stats: Arc<P2pStats>,
    topic: IdentTopic,
    bootstrap_peers: Vec<Multiaddr>,
    pending_verification: Arc<DashMap<String, Instant>>, // For deduplication
}

#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub listen_addr: String,
    pub bootstrap_peers: Vec<String>,
    pub enable_mdns: bool,
    pub enable_kad: bool,
    pub topic: String,
    pub private_key: Option<String>,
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
    pub async fn new(config: P2pConfig, decision_tx: mpsc::Sender<Decision>) -> Result<Self> {
        // Outbound decisions the manager publishes itself.
        let (_decision_tx_internal, decision_rx) = mpsc::channel(1000);
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);

        // Generate or load identity
        let (signing_key, verifying_key, local_peer_id) = if let Some(key_str) = &config.private_key {
            let key_bytes = base64::engine::general_purpose::STANDARD.decode(key_str)?;
            let key_array: [u8; 32] = key_bytes[..32].try_into().map_err(|_| anyhow::anyhow!("Invalid Ed25519 private key length"))?;
            let signing_key = SigningKey::from_bytes(&key_array);
            let verifying_key = signing_key.verifying_key();
            let peer_id = PeerId::from(Keypair::ed25519_from_bytes(signing_key.to_bytes())?.public());
            (signing_key, verifying_key, peer_id)
        } else {
            let mut rng = rand::thread_rng();
            let mut key_bytes = [0u8; 32];
            rng.fill_bytes(&mut key_bytes);
            let signing_key = SigningKey::from_bytes(&key_bytes);
            let verifying_key = signing_key.verifying_key();
            let peer_id = PeerId::from(Keypair::ed25519_from_bytes(signing_key.to_bytes())?.public());
            (signing_key, verifying_key, peer_id)
        };

        // Parse bootstrap peers
        let bootstrap_peers = config.bootstrap_peers.iter()
            .filter_map(|s| s.parse::<Multiaddr>().ok())
            .collect();

        let topic = IdentTopic::new(&config.topic);

        Ok(Self {
            config,
            swarm: Arc::new(Mutex::new(None)),
            local_peer_id,
            signing_key,
            verifying_key,
            known_peers: Arc::new(DashMap::new()),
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

    pub async fn start(&self) -> Result<()> {
        let mut swarm = self.build_swarm().await?;

        // Listen on configured address
        let listen_addr: Multiaddr = self.config.listen_addr.parse()?;
        swarm.listen_on(listen_addr.clone())?;
        info!("P2P listening on {}", listen_addr);

        // Connect to bootstrap peers
        for addr in &self.bootstrap_peers {
            if let Err(e) = swarm.dial(addr.clone()) {
                warn!("Failed to dial bootstrap peer {}: {}", addr, e);
            }
        }

        // Subscribe to gossipsub topic
        swarm.behaviour_mut().gossipsub.subscribe(&self.topic)?;

        // Start bootstrap for Kademlia
        if self.config.enable_kad {
            if let Err(e) = swarm.behaviour_mut().kad.bootstrap() {
                warn!("Kademlia bootstrap failed: {}", e);
            }
        }

        *self.swarm.lock().await = Some(swarm);

        // Start event loop
        self.start_event_loop().await;
        self.start_heartbeat().await;
        self.start_decision_processor().await;
        self.start_cleanup_task().await;

        info!("P2P manager started on peer {}", self.local_peer_id);
        Ok(())
    }

    async fn build_swarm(&self) -> Result<Swarm<P2pBehaviour>> {
        let keypair = Keypair::ed25519_from_bytes(self.signing_key.to_bytes())?;

        let transport = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true))
            .upgrade(upgrade::Version::V1)
            .authenticate(NoiseConfig::new(&keypair)?)
            .multiplex(yamux::Config::default())
            .boxed();

        // Gossipsub configuration with message signing
        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(Duration::from_secs(10))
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
        ).map_err(|e| anyhow::anyhow!("{:?}", e))?;

        // Kademlia DHT
        let store = MemoryStore::new(self.local_peer_id);
        let mut kad = KadBehaviour::new(self.local_peer_id, store);
        kad.set_mode(Some(kad::Mode::Server));

        // Identify
        let identify = IdentifyBehaviour::new(
            identify::Config::new("/aegiscore/1.0.0".to_string(), keypair.public())
                .with_interval(Duration::from_secs(30)),
        );

        // Ping
        let ping = PingBehaviour::new(ping::Config::new()
            .with_interval(Duration::from_secs(30))
            .with_timeout(Duration::from_secs(10)));

        let behaviour = P2pBehaviour {
            gossipsub,
            kad,
            identify,
            ping,
        };

        let swarm = Swarm::new(transport, behaviour, self.local_peer_id, SwarmConfig::with_tokio_executor());
        Ok(swarm)
    }

    async fn start_event_loop(&self) {
        let swarm = self.swarm.clone();
        let known_peers = self.known_peers.clone();
        let local_decisions = self.local_decisions.clone();
        let decision_tx = self.decision_tx.clone();
        let stats = self.stats.clone();
        let pending_verification = self.pending_verification.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();
        let swarm_mutex = self.swarm.clone();
        let signing_key = self.signing_key.clone();

        tokio::spawn(async move {
            let mut swarm = {
                let mut guard = swarm.lock().await;
                guard.take().unwrap()
            };

            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    event = swarm.select_next_some() => {
                        match event {
                            SwarmEvent::Behaviour(P2pEvent::Gossipsub(gossipsub::Event::Message {
                                propagation_source: peer_id,
                                message_id: _,
                                message,
                            })) => {
                                if let Err(e) = Self::handle_gossipsub_message(
                                    message,
                                    peer_id,
                                    &known_peers,
                                    &local_decisions,
                                    &decision_tx,
                                    &stats,
                                    &pending_verification,
                                    &signing_key,
                                    &swarm_mutex,
                                ).await {
                                    warn!("Failed to handle gossipsub message: {}", e);
                                }
                            }
                            SwarmEvent::Behaviour(P2pEvent::Kad(KadEvent::RoutingUpdated { peer, .. })) => {
                                debug!("Kademlia routing updated for peer {}", peer);
                            }
                            SwarmEvent::Behaviour(P2pEvent::Identify(identify::Event::Received { peer_id, info })) => {
                                let peer_info = PeerInfo {
                                    peer_id: peer_id.to_string(),
                                    addresses: info.listen_addrs.iter().map(|a| a.to_string()).collect(),
                                    version: info.agent_version,
                                    last_seen: chrono::Utc::now(),
                                    decisions_shared: 0,
                                    decisions_received: 0,
                                    trust_score: 1.0,
                                };
                                known_peers.insert(peer_id, peer_info);
                                stats.peers_connected.store(known_peers.len(), std::sync::atomic::Ordering::Relaxed);
                            }
                            SwarmEvent::Behaviour(P2pEvent::Ping(ping_event)) => {
                                debug!("P2P ping event: {:?}", ping_event);
                            }
                            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                                debug!("Connected to peer {}", peer_id);
                                stats.peers_connected.store(known_peers.len(), std::sync::atomic::Ordering::Relaxed);
                            }
                            SwarmEvent::ConnectionClosed { peer_id, .. } => {
                                debug!("Disconnected from peer {}", peer_id);
                                known_peers.remove(&peer_id);
                                stats.peers_connected.store(known_peers.len(), std::sync::atomic::Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
            // Put back the swarm (though we're shutting down)
            *swarm_mutex.lock().await = Some(swarm);
        });
    }

    async fn handle_gossipsub_message(
        message: gossipsub::Message,
        from_peer: PeerId,
        known_peers: &DashMap<PeerId, PeerInfo>,
        local_decisions: &DashMap<Uuid, Decision>,
        decision_tx: &mpsc::Sender<Decision>,
        stats: &Arc<P2pStats>,
        pending_verification: &DashMap<String, Instant>,
        signing_key: &SigningKey,
        swarm: &Arc<Mutex<Option<Swarm<P2pBehaviour>>>>,
    ) -> Result<()> {
        // Verify message signature
        let signed_msg: SignedMessage = serde_json::from_slice(&message.data)
            .context("Failed to deserialize signed message")?;

        // Check timestamp freshness (5 min window)
        let now = chrono::Utc::now().timestamp();
        if (now - signed_msg.timestamp).abs() > 300 {
            stats.messages_rejected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }

        // Check deduplication
        let msg_id = blake3::hash(&signed_msg.payload).to_hex().to_string();
        if pending_verification.contains_key(&msg_id) {
            return Ok(());
        }
        pending_verification.insert(msg_id.clone(), Instant::now());

        // Verify Ed25519 signature
        let signer_bytes: [u8; 32] = signed_msg.signer.as_slice().try_into()
            .context("Invalid signer key length")?;
        let verifying_key = VerifyingKey::from_bytes(&signer_bytes)
            .context("Invalid verifying key")?;
        
        let signature_bytes: [u8; 64] = signed_msg.signature.as_slice().try_into()
            .context("Invalid signature length")?;
        let signature = Signature::from_bytes(&signature_bytes);

        if verifying_key.verify(&signed_msg.payload, &signature).is_err() {
            stats.messages_rejected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            warn!("Invalid signature from peer {}", from_peer);
            return Ok(());
        }

        stats.messages_verified.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // Parse inner message
        let p2p_msg: P2pMessage = serde_json::from_slice(&signed_msg.payload)
            .context("Failed to deserialize inner message")?;

        match p2p_msg {
            P2pMessage::Decision { decision, .. } => {
                if !local_decisions.contains_key(&decision.id) {
                    local_decisions.insert(decision.id, decision.clone());
                    let _ = decision_tx.try_send(decision);
                    stats.decisions_received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            P2pMessage::DecisionBatch { decisions, .. } => {
                for decision in decisions {
                    if !local_decisions.contains_key(&decision.id) {
                        local_decisions.insert(decision.id, decision.clone());
                        let _ = decision_tx.try_send(decision);
                        stats.decisions_received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            P2pMessage::SyncRequest { .. } => {
                let decisions: Vec<Decision> = local_decisions.iter().map(|e| e.value().clone()).collect();
                let response = P2pMessage::SyncResponse { 
                    decisions, 
                    signature: Vec::new(),
                    signer: Vec::new(),
                };
                let signed = Self::sign_message(&response, &signing_key)?;
                let mut swarm_guard = swarm.lock().await;
                if let Some(swarm) = swarm_guard.as_mut() {
                    let _ = swarm.behaviour_mut().gossipsub.publish(
                        IdentTopic::new("aegiscore-sync"),
                        serde_json::to_vec(&signed)?,
                    );
                }
                stats.sync_requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            P2pMessage::SyncResponse { decisions, .. } => {
                for decision in decisions {
                    if !local_decisions.contains_key(&decision.id) {
                        local_decisions.insert(decision.id, decision.clone());
                        let _ = decision_tx.try_send(decision);
                        stats.decisions_received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            P2pMessage::Heartbeat { peer_info, .. } => {
                known_peers.insert(from_peer, peer_info);
            }
            P2pMessage::Banlist { ips, cidrs, .. } => {
                // Verified banlist from a trusted peer: turn every entry into a
                // decision and hand it to the enforcement pipeline.
                let now = chrono::Utc::now();
                for ip_str in &ips {
                    if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
                        let decision = Decision {
                            id: Uuid::new_v4(),
                            alert_id: Uuid::nil(),
                            created_at: now,
                            expires_at: Some(now + chrono::Duration::hours(24)),
                            action: DecisionAction::Drop,
                            scope: DecisionScope::Ip,
                            target: DecisionTarget::Ip { ip },
                            reason: format!("P2P banlist from peer {}", from_peer),
                            rule_id: "p2p-banlist".to_string(),
                            source: DecisionSource::Peer,
                            enforced: false,
                            enforcement_results: Default::default(),
                        };
                        if decision_tx.try_send(decision).is_ok() {
                            stats.decisions_received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                for cidr in &cidrs {
                    if cidr.parse::<ipnet::IpNet>().is_err() {
                        continue;
                    }
                    let decision = Decision {
                        id: Uuid::new_v4(),
                        alert_id: Uuid::nil(),
                        created_at: now,
                        expires_at: Some(now + chrono::Duration::hours(24)),
                        action: DecisionAction::Drop,
                        scope: DecisionScope::Cidr,
                        target: DecisionTarget::Cidr { cidr: cidr.clone() },
                        reason: format!("P2P banlist from peer {}", from_peer),
                        rule_id: "p2p-banlist".to_string(),
                        source: DecisionSource::Peer,
                        enforced: false,
                        enforcement_results: Default::default(),
                    };
                    if decision_tx.try_send(decision).is_ok() {
                        stats.decisions_received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        }

        Ok(())
    }

    fn sign_message(msg: &P2pMessage, signing_key: &SigningKey) -> Result<SignedMessage> {
        let payload = serde_json::to_vec(msg)?;
        let signature = signing_key.sign(&payload);
        Ok(SignedMessage {
            payload,
            signature: signature.to_bytes().to_vec(),
            signer: signing_key.verifying_key().to_bytes().to_vec(),
            timestamp: chrono::Utc::now().timestamp(),
        })
    }

    async fn publish_signed(&self, msg: P2pMessage, topic: &IdentTopic) -> Result<()> {
        let signed = Self::sign_message(&msg, &self.signing_key)?;
        let data = serde_json::to_vec(&signed)?;
        let mut swarm_guard = self.swarm.lock().await;
        if let Some(swarm) = swarm_guard.as_mut() {
            swarm.behaviour_mut().gossipsub.publish(topic.clone(), data.clone())?;
            self.stats.bytes_sent.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
            self.stats.decisions_sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    async fn start_heartbeat(&self) {
        let swarm = self.swarm.clone();
        let stats = self.stats.clone();
        let topic = IdentTopic::new("aegiscore-heartbeat");
        let local_peer_id = self.local_peer_id;
        let shutdown_rx = self.shutdown_tx.subscribe();
        let signing_key = self.signing_key.clone();

        tokio::spawn(async move {
            let mut interval = interval(Duration::from_secs(30));
            let mut shutdown_rx = shutdown_rx;
            
            loop {
                tokio::select! {
                    _ = interval.tick() => {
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
                        
                        if let Err(e) = Self::publish_signed_static(&msg, &topic, &signing_key, &swarm, &stats).await {
                            warn!("Failed to publish heartbeat: {}", e);
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    async fn publish_signed_static(msg: &P2pMessage, topic: &IdentTopic, signing_key: &SigningKey, swarm: &Arc<Mutex<Option<Swarm<P2pBehaviour>>>>, stats: &Arc<P2pStats>) -> Result<()> {
        let signed = Self::sign_message(msg, signing_key)?;
        let data = serde_json::to_vec(&signed)?;
        let mut swarm_guard = swarm.lock().await;
        if let Some(swarm) = swarm_guard.as_mut() {
            swarm.behaviour_mut().gossipsub.publish(topic.clone(), data.clone())?;
            stats.bytes_sent.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
            stats.decisions_sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    async fn start_decision_processor(&self) {
        let local_decisions = self.local_decisions.clone();
        let decision_rx = self.decision_rx.clone();
        let topic = self.topic.clone();
        let stats = self.stats.clone();
        let signing_key = self.signing_key.clone();
        let swarm = self.swarm.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut decision_rx = decision_rx.lock().await;
            let mut shutdown_rx = shutdown_rx;
            
            loop {
                tokio::select! {
                    Some(decision) = decision_rx.recv() => {
                        if local_decisions.insert(decision.id, decision.clone()).is_none() {
                            let msg = P2pMessage::Decision { 
                                decision, 
                                signature: Vec::new(),
                                signer: Vec::new(),
                            };
                            if let Err(e) = Self::publish_signed_static(&msg, &topic, &signing_key, &swarm, &stats).await {
                                warn!("Failed to publish decision: {}", e);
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
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut interval = interval(Duration::from_secs(60));
            let mut shutdown_rx = shutdown_rx;
            
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let now = Instant::now();
                        pending_verification.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(300));
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    pub async fn publish_decision(&self, decision: Decision) -> Result<()> {
        let msg = P2pMessage::Decision { 
            decision, 
            signature: Vec::new(),
            signer: Vec::new(),
        };
        self.publish_signed(msg, &self.topic).await
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    pub async fn get_peer_info(&self) -> Vec<PeerInfo> {
        self.known_peers.iter().map(|e| e.value().clone()).collect()
    }

    pub async fn get_stats(&self) -> P2pStatsSnapshot {
        P2pStatsSnapshot {
            peers_connected: self.stats.peers_connected.load(std::sync::atomic::Ordering::Relaxed),
            decisions_sent: self.stats.decisions_sent.load(std::sync::atomic::Ordering::Relaxed),
            decisions_received: self.stats.decisions_received.load(std::sync::atomic::Ordering::Relaxed),
            sync_requests: self.stats.sync_requests.load(std::sync::atomic::Ordering::Relaxed),
            bytes_sent: self.stats.bytes_sent.load(std::sync::atomic::Ordering::Relaxed),
            bytes_received: self.stats.bytes_received.load(std::sync::atomic::Ordering::Relaxed),
            messages_verified: self.stats.messages_verified.load(std::sync::atomic::Ordering::Relaxed),
            messages_rejected: self.stats.messages_rejected.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.shutdown_tx.send(())?;
        
        let mut swarm_guard = self.swarm.lock().await;
        if let Some(swarm) = swarm_guard.take() {
            // Properly shutdown the swarm - close all connections
            drop(swarm);
        }
        
        Ok(())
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