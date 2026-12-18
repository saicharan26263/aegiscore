//! Process Execution Monitoring eBPF Program
//! Hooks into execve syscalls to detect suspicious process activity

use aya_ebpf::{
    bindings::{__u32, __u64, __u8},
    macros::{map, tracepoint},
    maps::{HashMap, PerfEventArray, RingBuf},
    programs::TracePointContext,
};
use aya_log_ebpf::info;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessEvent {
    pub timestamp: __u64,
    pub event_type: __u32,
    pub pid: __u32,
    pub ppid: __u32,
    pub uid: __u32,
    pub gid: __u32,
    pub cgroup_id: __u64,
    pub comm: [u8; 16],
    pub exe: [u8; 256],
    pub args: [u8; 512],
}

#[map(name = "PROCESS_EVENTS")]
static mut PROCESS_EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

#[map(name = "PROCESS_WATCHLIST")]
static mut PROCESS_WATCHLIST: HashMap<[u8; 256], __u8> = HashMap::with_max_entries(1024, 0);

// Event types
const PROC_EXEC: u32 = 1;
const PROC_EXIT: u32 = 2;
const PROC_FORK: u32 = 3;

#[tracepoint(name = "proc_exec")]
pub fn proc_exec(ctx: TracePointContext) -> u32 {
    // Hook into sched_process_exec tracepoint
    // This fires when a process executes a new program
    
    let pid = unsafe { bpf_get_current_pid_tgid() >> 32 } as u32;
    let ppid = 0; // Would need to get from task_struct
    let uid_gid = unsafe { bpf_get_current_uid_gid() };
    let uid = (uid_gid >> 32) as u32;
    let gid = uid_gid as u32;
    
    let mut event = ProcessEvent {
        timestamp: unsafe { bpf_ktime_get_ns() },
        event_type: PROC_EXEC,
        pid,
        ppid,
        uid,
        gid,
        cgroup_id: 0,
        comm: [0; 16],
        exe: [0; 256],
        args: [0; 512],
    };
    
    // Get comm
    unsafe { bpf_get_current_comm(event.comm.as_mut_ptr(), 16) };
    
    // Would read exe path and args from task_struct
    // For now, just submit event
    
    unsafe {
        let _ = PROCESS_EVENTS.output(&event, 0);
    }
    
    0
}

#[tracepoint(name = "proc_exit")]
pub fn proc_exit(ctx: TracePointContext) -> u32 {
    let pid = unsafe { bpf_get_current_pid_tgid() >> 32 } as u32;
    let uid_gid = unsafe { bpf_get_current_uid_gid() };
    let uid = (uid_gid >> 32) as u32;
    let gid = uid_gid as u32;
    
    let mut event = ProcessEvent {
        timestamp: unsafe { bpf_ktime_get_ns() },
        event_type: PROC_EXIT,
        pid,
        ppid: 0,
        uid,
        gid,
        cgroup_id: 0,
        comm: [0; 16],
        exe: [0; 256],
        args: [0; 512],
    };
    
    unsafe { bpf_get_current_comm(event.comm.as_mut_ptr(), 16) };
    
    unsafe {
        let _ = PROCESS_EVENTS.output(&event, 0);
    }
    
    0
}

#[tracepoint(name = "proc_fork")]
pub fn proc_fork(ctx: TracePointContext) -> u32 {
    let pid = unsafe { bpf_get_current_pid_tgid() >> 32 } as u32;
    let uid_gid = unsafe { bpf_get_current_uid_gid() };
    let uid = (uid_gid >> 32) as u32;
    let gid = uid_gid as u32;
    
    let mut event = ProcessEvent {
        timestamp: unsafe { bpf_ktime_get_ns() },
        event_type: PROC_FORK,
        pid,
        ppid: 0,
        uid,
        gid,
        cgroup_id: 0,
        comm: [0; 16],
        exe: [0; 256],
        args: [0; 512],
    };
    
    unsafe { bpf_get_current_comm(event.comm.as_mut_ptr(), 16) };
    
    unsafe {
        let _ = PROCESS_EVENTS.output(&event, 0);
    }
    
    0
}

extern "C" {
    fn bpf_ktime_get_ns() -> __u64;
    fn bpf_get_current_pid_tgid() -> __u64;
    fn bpf_get_current_uid_gid() -> __u64;
    fn bpf_get_current_comm(buf: *mut u8, size: u32) -> i32;
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}