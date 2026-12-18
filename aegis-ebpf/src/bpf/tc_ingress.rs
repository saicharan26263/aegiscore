//! TC (Traffic Control) Ingress Filter
//! Alternative to XDP for kernels without XDP support or for more flexible filtering

use aya_ebpf::{
    bindings::{__u128, __u32, __u64, __u8, TC_ACT_OK, TC_ACT_SHOT},
    macros::{map, classifier},
    maps::{HashMap, LpmTrie},
    programs::TcContext,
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
    pub addr: __u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LpmTrieKeyV6 {
    pub prefix_len: __u32,
    pub addr: [u8; 16],
}

#[map(name = "BLOCKLIST_V4")]
static mut BLOCKLIST_V4: HashMap<__u32, BlockEntry> = HashMap::with_max_entries(65536, 0);

#[map(name = "BLOCKLIST_V6")]
static mut BLOCKLIST_V6: HashMap<__u128, BlockEntry> = HashMap::with_max_entries(65536, 0);

#[map(name = "BLOCKLIST_CIDR_V4")]
static mut BLOCKLIST_CIDR_V4: LpmTrie<LpmTrieKeyV4, BlockEntry> = LpmTrie::with_max_entries(4096, 0);

#[map(name = "BLOCKLIST_CIDR_V6")]
static mut BLOCKLIST_CIDR_V6: LpmTrie<LpmTrieKeyV6, BlockEntry> = LpmTrie::with_max_entries(4096, 0);

#[map(name = "TC_STATS")]
static mut TC_STATS: HashMap<__u32, __u64> = HashMap::with_max_entries(8, 0);

const STATS_PACKETS: u32 = 0;
const STATS_DROPPED: u32 = 1;
const STATS_PASSED: u32 = 2;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;

#[repr(C, packed)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    proto: __u16,
}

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

#[repr(C, packed)]
struct Ipv6Hdr {
    version_tc_flow: __u32,
    payload_len: __u16,
    next_header: __u8,
    hop_limit: __u8,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
}

#[classifier(name = "tc_ingress")]
pub fn tc_ingress(ctx: TcContext) -> i32 {
    increment_stat(STATS_PACKETS);

    let eth_hdr = match parse_eth_hdr(&ctx) {
        Some(hdr) => hdr,
        None => return TC_ACT_OK,
    };

    // Handle IPv4
    if eth_hdr.proto == ETH_P_IP.to_be() {
        if let Some(src_ip) = parse_ipv4_src(&ctx, &eth_hdr) {
            if is_blocked_ipv4(src_ip) {
                increment_stat(STATS_DROPPED);
                return TC_ACT_SHOT;
            }
        }
        if let Some(src_ip) = parse_ipv4_src(&ctx, &eth_hdr) {
            if is_blocked_cidr_v4(src_ip) {
                increment_stat(STATS_DROPPED);
                return TC_ACT_SHOT;
            }
        }
    }
    // Handle IPv6
    else if eth_hdr.proto == ETH_P_IPV6.to_be() {
        if let Some(src_ip) = parse_ipv6_src(&ctx, &eth_hdr) {
            if is_blocked_ipv6(src_ip) {
                increment_stat(STATS_DROPPED);
                return TC_ACT_SHOT;
            }
        }
        if let Some(src_ip) = parse_ipv6_src(&ctx, &eth_hdr) {
            if is_blocked_cidr_v6(src_ip) {
                increment_stat(STATS_DROPPED);
                return TC_ACT_SHOT;
            }
        }
    }

    increment_stat(STATS_PASSED);
    TC_ACT_OK
}

fn parse_eth_hdr(ctx: &TcContext) -> Option<EthHdr> {
    let data = ctx.data() as *const EthHdr;
    let data_end = ctx.data_end() as *const EthHdr;
    if data as usize + mem::size_of::<EthHdr>() > data_end as usize {
        return None;
    }
    Some(unsafe { *data })
}

fn parse_ipv4_src(ctx: &TcContext, _eth_hdr: &EthHdr) -> Option<__u32> {
    let ip_hdr_ptr = (ctx.data() as usize + mem::size_of::<EthHdr>()) as *const Ipv4Hdr;
    let data_end = ctx.data_end() as *const Ipv4Hdr;
    if ip_hdr_ptr as usize + mem::size_of::<Ipv4Hdr>() > data_end as usize {
        return None;
    }
    let ip_hdr = unsafe { *ip_hdr_ptr };
    if (ip_hdr.version_ihl >> 4) != 4 {
        return None;
    }
    Some(ip_hdr.src_addr)
}

fn parse_ipv6_src(ctx: &TcContext, _eth_hdr: &EthHdr) -> Option<[u8; 16]> {
    let ip_hdr_ptr = (ctx.data() as usize + mem::size_of::<EthHdr>()) as *const Ipv6Hdr;
    let data_end = ctx.data_end() as *const Ipv6Hdr;
    if ip_hdr_ptr as usize + mem::size_of::<Ipv6Hdr>() > data_end as usize {
        return None;
    }
    let ip_hdr = unsafe { *ip_hdr_ptr };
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
    let mut key = LpmTrieKeyV4 { prefix_len: 32, addr: src_ip };
    unsafe {
        if let Some(entry) = BLOCKLIST_CIDR_V4.get(&key) {
            if !is_expired(entry.expires_at) {
                return true;
            }
        }
        for prefix in [24, 16, 8, 0] {
            key.prefix_len = prefix;
            if let Some(entry) = BLOCKLIST_CIDR_V4.get(&key) {
                if !is_expired(entry.expires_at) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_blocked_cidr_v6(src_ip: [u8; 16]) -> bool {
    let mut key = LpmTrieKeyV6 { prefix_len: 128, addr: src_ip };
    unsafe {
        if let Some(entry) = BLOCKLIST_CIDR_V6.get(&key) {
            if !is_expired(entry.expires_at) {
                return true;
            }
        }
        for prefix in [64, 48, 32, 16, 0] {
            key.prefix_len = prefix;
            if let Some(entry) = BLOCKLIST_CIDR_V6.get(&key) {
                if !is_expired(entry.expires_at) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_expired(expires_at: __u64) -> bool {
    if expires_at == 0 {
        return false;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    now >= expires_at
}

fn increment_stat(index: u32) {
    unsafe {
        let mut count = TC_STATS.get(&index).copied().unwrap_or(0);
        count = count.saturating_add(1);
        let _ = TC_STATS.insert(&index, &count, 0);
    }
}

extern "C" {
    fn bpf_ktime_get_ns() -> __u64;
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}