//! XDP program for wire-speed packet dropping
//! This runs in the kernel at the driver level (before sk_buff allocation)

use aya_ebpf::{
    bindings::{__u128, __u32, __u64, __u8},
    macros::{map, xdp},
    maps::{HashMap, LpmTrie},
    programs::XdpContext,
};
use aya_log_ebpf::info;
use core::mem;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlockEntry {
    pub decision_id: [u8; 16],
    pub expires_at: __u64,
    pub action: __u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LpmTrieKeyV4 {
    pub prefix_len: __u32,
    pub addr: __u32, // network byte order
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LpmTrieKeyV6 {
    pub prefix_len: __u32,
    pub addr: [u8; 16], // network byte order
}

// Maps for blocklists
#[map(name = "BLOCKLIST_V4")]
static mut BLOCKLIST_V4: HashMap<__u32, BlockEntry> = HashMap::with_max_entries(65536, 0);

#[map(name = "BLOCKLIST_V6")]
static mut BLOCKLIST_V6: HashMap<__u128, BlockEntry> = HashMap::with_max_entries(65536, 0);

#[map(name = "BLOCKLIST_CIDR_V4")]
static mut BLOCKLIST_CIDR_V4: LpmTrie<LpmTrieKeyV4, BlockEntry> = LpmTrie::with_max_entries(4096, 0);

#[map(name = "BLOCKLIST_CIDR_V6")]
static mut BLOCKLIST_CIDR_V6: LpmTrie<LpmTrieKeyV6, BlockEntry> = LpmTrie::with_max_entries(4096, 0);

// Statistics map
#[map(name = "XDP_STATS")]
static mut XDP_STATS: HashMap<__u32, __u64> = HashMap::with_max_entries(8, 0);

// Stats indices
const STATS_PACKETS: u32 = 0;
const STATS_DROPPED: u32 = 1;
const STATS_PASSED: u32 = 2;
const STATS_IPV4_LOOKUP: u32 = 3;
const STATS_IPV6_LOOKUP: u32 = 4;
const STATS_CIDR_V4_LOOKUP: u32 = 5;
const STATS_CIDR_V6_LOOKUP: u32 = 6;
const STATS_ERRORS: u32 = 7;

// Ethernet header
#[repr(C, packed)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    proto: __u16,
}

// IPv4 header
#[repr(C, packed)]
struct Ipv4Hdr {
    version_ihl: __u8,
    dscp_ecn: __u8,
    total_len: __u16,
    identification: __u16,
    flags_frag_offset: __u16,
    ttl: __u8,
    protocol: __u8,
    checksum: __u16,
    src_addr: __u32,
    dst_addr: __u32,
}

// IPv6 header
#[repr(C, packed)]
struct Ipv6Hdr {
    version_tc_flow: __u32,
    payload_len: __u16,
    next_header: __u8,
    hop_limit: __u8,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
}

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;

#[xdp(name = "xdp_drop")]
pub fn xdp_drop(ctx: XdpContext) -> i32 {
    // Increment packet counter
    increment_stat(STATS_PACKETS);

    let eth_hdr = match parse_eth_hdr(&ctx) {
        Some(hdr) => hdr,
        None => return xdp_action(XDP_PASS),
    };

    // Handle IPv4
    if eth_hdr.proto == ETH_P_IP.to_be() {
        increment_stat(STATS_IPV4_LOOKUP);
        if let Some(src_ip) = parse_ipv4_src(&ctx, &eth_hdr) {
            if is_blocked_ipv4(src_ip) {
                increment_stat(STATS_DROPPED);
                return xdp_action(XDP_DROP);
            }
        }
        // Check CIDR blocklist
        if let Some(src_ip) = parse_ipv4_src(&ctx, &eth_hdr) {
            if is_blocked_cidr_v4(src_ip) {
                increment_stat(STATS_DROPPED);
                return xdp_action(XDP_DROP);
            }
        }
    }
    // Handle IPv6
    else if eth_hdr.proto == ETH_P_IPV6.to_be() {
        increment_stat(STATS_IPV6_LOOKUP);
        if let Some(src_ip) = parse_ipv6_src(&ctx, &eth_hdr) {
            if is_blocked_ipv6(src_ip) {
                increment_stat(STATS_DROPPED);
                return xdp_action(XDP_DROP);
            }
        }
        // Check CIDR blocklist
        if let Some(src_ip) = parse_ipv6_src(&ctx, &eth_hdr) {
            if is_blocked_cidr_v6(src_ip) {
                increment_stat(STATS_DROPPED);
                return xdp_action(XDP_DROP);
            }
        }
    }

    increment_stat(STATS_PASSED);
    xdp_action(XDP_PASS)
}

fn parse_eth_hdr(ctx: &XdpContext) -> Option<EthHdr> {
    let ptr = ctx.data() as *const EthHdr;
    let end = ctx.data_end() as *const EthHdr;
    if ptr as usize + mem::size_of::<EthHdr>() > end as usize {
        return None;
    }
    Some(unsafe { *ptr })
}

fn parse_ipv4_src(ctx: &XdpContext, eth_hdr: &EthHdr) -> Option<__u32> {
    let ip_hdr_ptr = (ctx.data() as usize + mem::size_of::<EthHdr>()) as *const Ipv4Hdr;
    let end = ctx.data_end() as *const Ipv4Hdr;
    if ip_hdr_ptr as usize + mem::size_of::<Ipv4Hdr>() > end as usize {
        return None;
    }
    let ip_hdr = unsafe { *ip_hdr_ptr };
    // Verify version is 4
    if (ip_hdr.version_ihl >> 4) != 4 {
        return None;
    }
    Some(ip_hdr.src_addr)
}

fn parse_ipv6_src(ctx: &XdpContext, eth_hdr: &EthHdr) -> Option<[u8; 16]> {
    let ip_hdr_ptr = (ctx.data() as usize + mem::size_of::<EthHdr>()) as *const Ipv6Hdr;
    let end = ctx.data_end() as *const Ipv6Hdr;
    if ip_hdr_ptr as usize + mem::size_of::<Ipv6Hdr>() > end as usize {
        return None;
    }
    let ip_hdr = unsafe { *ip_hdr_ptr };
    // Verify version is 6
    if (ip_hdr.version_tc_flow >> 28) != 6 {
        return None;
    }
    Some(ip_hdr.src_addr)
}

fn is_blocked_ipv4(src_ip: __u32) -> bool {
    unsafe {
        if let Some(entry) = BLOCKLIST_V4.get(&src_ip) {
            if !is_expired(entry.expires_at) {
                return true;
            }
        }
    }
    false
}

fn is_blocked_ipv6(src_ip: [u8; 16]) -> bool {
    // Convert to u128 for hashmap lookup
    let key = u128::from_be_bytes(src_ip);
    unsafe {
        if let Some(entry) = BLOCKLIST_V6.get(&key) {
            if !is_expired(entry.expires_at) {
                return true;
            }
        }
    }
    false
}

fn is_blocked_cidr_v4(src_ip: __u32) -> bool {
    // LPM trie lookup for IPv4 CIDR
    let mut key = LpmTrieKeyV4 {
        prefix_len: 32,
        addr: src_ip,
    };
    unsafe {
        // Try exact match first (prefix_len = 32)
        if let Some(entry) = BLOCKLIST_CIDR_V4.get(&key) {
            if !is_expired(entry.expires_at) {
                increment_stat(STATS_CIDR_V4_LOOKUP);
                return true;
            }
        }
        // Try longer prefix matches (the LPM trie does this automatically)
        // We need to iterate through possible prefix lengths
        // For simplicity, we check a few common CIDR sizes
        for prefix in [24, 16, 8, 0] {
            key.prefix_len = prefix;
            if let Some(entry) = BLOCKLIST_CIDR_V4.get(&key) {
                if !is_expired(entry.expires_at) {
                    increment_stat(STATS_CIDR_V4_LOOKUP);
                    return true;
                }
            }
        }
    }
    false
}

fn is_blocked_cidr_v6(src_ip: [u8; 16]) -> bool {
    let mut key = LpmTrieKeyV6 {
        prefix_len: 128,
        addr: src_ip,
    };
    unsafe {
        if let Some(entry) = BLOCKLIST_CIDR_V6.get(&key) {
            if !is_expired(entry.expires_at) {
                increment_stat(STATS_CIDR_V6_LOOKUP);
                return true;
            }
        }
        for prefix in [64, 48, 32, 16, 0] {
            key.prefix_len = prefix;
            if let Some(entry) = BLOCKLIST_CIDR_V6.get(&key) {
                if !is_expired(entry.expires_at) {
                    increment_stat(STATS_CIDR_V6_LOOKUP);
                    return true;
                }
            }
        }
    }
    false
}

fn is_expired(expires_at: __u64) -> bool {
    if expires_at == 0 {
        return false; // Never expires
    }
    // Get current time (approximate)
    // In real implementation, would use bpf_ktime_get_ns()
    let now = unsafe { bpf_ktime_get_ns() };
    now >= expires_at
}

fn increment_stat(index: u32) {
    unsafe {
        let mut count = XDP_STATS.get(&index).copied().unwrap_or(0);
        count = count.saturating_add(1);
        let _ = XDP_STATS.insert(&index, &count, 0);
    }
}

fn xdp_action(action: i32) -> i32 {
    action
}

const XDP_DROP: i32 = 2;
const XDP_PASS: i32 = 1;

// External helper for getting time
extern "C" {
    fn bpf_ktime_get_ns() -> __u64;
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}