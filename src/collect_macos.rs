//! Native zero-fork macOS metric collection.
//!
//! Uses direct Darwin/XNU syscalls (`sysctlbyname`, `sysctl` with
//! `IFMIB_IFALLDATA`, `host_statistics64`, `getfsstat`, `getloadavg`,
//! `gethostname`, `proc_listallpids`, `SIOCGIFAFLAG_IN6`) and direct plist
//! reading so `collect()` forks zero subprocesses per interval.

use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::mem::{self, offset_of};
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::RawFd;
use std::ptr;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::{busy_percent, epoch, net_rate, pick, reportable, round2, totals, Facts, Ifaces, Metrics};

// ------------------------------------------------------------ Darwin ABI ---

/// Minimum `vm_statistics64` count (in `integer_t` units) that includes
/// `wire_count`, `purgeable_count`, `compressor_page_count` and
/// `internal_page_count` (`HOST_VM_INFO64_REV1_COUNT` in `<mach/host_info.h>`,
/// supported since macOS 10.9).
const HOST_VM_INFO64_REV1_COUNT: libc::mach_msg_type_number_t = 38;

/// IANA / BSD interface types (`<net/if_types.h>`) excluded by default because
/// they are tunnels, loopbacks, or stacked over physical links.
const IFT_OTHER: u8 = 0x01; // utun*, generic virtual tunnels
const IFT_LOOP: u8 = 0x18; // lo*
const IFT_GIF: u8 = 0x37; // gif*
const IFT_STF: u8 = 0x39; // stf*
const IFT_L2VLAN: u8 = 0x87; // VLAN sub-interfaces
const IFT_IEEE8023ADLAG: u8 = 0x88; // LACP bond interfaces
const IFT_BRIDGE: u8 = 0xd1; // bridge*

/// `<netinet6/in6_var.h>`: `_IOWR('i', 73, struct in6_ifreq)`.
const SIOCGIFAFLAG_IN6: libc::c_ulong = 0xc120_6949;

/// IPv6 address flags from `<netinet6/in6_var.h>` marking addresses that
/// should be demoted behind stable addresses (matching Linux's `transient_v6`).
const IN6_IFF_TENTATIVE: i32 = 0x0002;
const IN6_IFF_DUPLICATED: i32 = 0x0004;
const IN6_IFF_DETACHED: i32 = 0x0008;
const IN6_IFF_DEPRECATED: i32 = 0x0010;
const IN6_IFF_TEMPORARY: i32 = 0x0080;
const IN6_IFF_OPTIMISTIC: i32 = 0x0200;
const IN6_IFF_CLAT46: i32 = 0x1000;
const TRANSIENT_IN6_FLAGS: i32 = IN6_IFF_TEMPORARY
    | IN6_IFF_DEPRECATED
    | IN6_IFF_TENTATIVE
    | IN6_IFF_DUPLICATED
    | IN6_IFF_DETACHED
    | IN6_IFF_OPTIMISTIC
    | IN6_IFF_CLAT46;

/// Payload union of Darwin's `struct in6_ifreq` (`<netinet6/in6_var.h>`).
/// Only `addr` (input) and `flags6` (output for `SIOCGIFAFLAG_IN6`) are read;
/// `_pad` preserves both the full 272-byte union size and the 8-byte C ABI
/// alignment expected by `<netinet6/in6_var.h>`.
#[repr(C)]
union In6IfreqU {
    addr: libc::sockaddr_in6,
    flags6: libc::c_int,
    _pad: [u64; 34],
}

/// Matches Darwin `<netinet6/in6_var.h>` `struct in6_ifreq` (288 bytes,
/// 8-byte aligned on both `aarch64-apple-darwin` and `x86_64-apple-darwin`).
#[repr(C)]
struct In6Ifreq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_ifru: In6IfreqU,
}

// Compile-time verification against Darwin SDK headers on both arm64 & x86_64.
const _: () = {
    assert!(mem::size_of::<libc::xsw_usage>() == 32);
    assert!(mem::align_of::<libc::xsw_usage>() == 8);
    assert!(offset_of!(libc::xsw_usage, xsu_total) == 0);
    assert!(offset_of!(libc::xsw_usage, xsu_avail) == 8);
    assert!(offset_of!(libc::xsw_usage, xsu_used) == 16);
    assert!(offset_of!(libc::xsw_usage, xsu_pagesize) == 24);
    assert!(offset_of!(libc::xsw_usage, xsu_encrypted) == 28);

    assert!(mem::size_of::<libc::if_data64>() == 128);
    assert!(mem::align_of::<libc::if_data64>() == 4);
    assert!(offset_of!(libc::if_data64, ifi_type) == 0);
    assert!(offset_of!(libc::if_data64, ifi_ibytes) == 64);
    assert!(offset_of!(libc::if_data64, ifi_obytes) == 72);

    assert!(mem::size_of::<libc::ifmibdata>() == 180);
    assert!(mem::align_of::<libc::ifmibdata>() == 4);
    assert!(offset_of!(libc::ifmibdata, ifmd_name) == 0);
    assert!(offset_of!(libc::ifmibdata, ifmd_flags) == 20);
    assert!(offset_of!(libc::ifmibdata, ifmd_data) == 52);

    assert!(mem::size_of::<In6IfreqU>() == 272);
    assert!(mem::align_of::<In6IfreqU>() == 8);
    assert!(mem::size_of::<In6Ifreq>() == 288);
    assert!(mem::align_of::<In6Ifreq>() == 8);
    assert!(offset_of!(In6Ifreq, ifr_name) == 0);
    assert!(offset_of!(In6Ifreq, ifr_ifru) == 16);

    assert!(
        offset_of!(libc::vm_statistics64, internal_page_count) + mem::size_of::<u32>()
            <= (HOST_VM_INFO64_REV1_COUNT as usize) * mem::size_of::<libc::integer_t>()
    );
};

/// Interface prefixes excluded on macOS by default: loopback, tunnels, Apple
/// peer-to-peer/internal links, bridges, VM networks, and packet-capture taps.
/// Kept duplicate-free; `src/collect.rs` reuses [`skip_iface`] in
/// `lends_address`/`reportable`.
const SKIP_IFACES: &[&str] = &[
    "lo",
    "utun",
    "awdl",
    "llw",
    "bridge",
    "vmenet",
    "vmnet",
    "anpi",
    "ap",
    "gif",
    "stf",
    "awq",
    "nan",
    "feth",
    "iptap",
    "pktap",
    "ipsec",
    "XHC",
    "wg",
    "tailscale",
    "tun",
    "tap",
];

/// Virtual, pseudo, FUSE, VM-shared, or network filesystem types excluded from
/// local disk totals even when mounted with `MNT_LOCAL`.
const SKIP_FSTYPES: &[&str] = &[
    "devfs", "autofs", "volfs", "nullfs", "synthfs", "fdesc", "tmpfs", "ramfs", "mtmfs", "smbfs", "nfs",
    "afpfs", "webdav", "cddafs", "macfuse", "osxfuse", "fusefs", "lifs", "virtiofs", "prl_fs",
];

/// System maintenance volumes that are never user storage even if mounted local.
const SKIP_SYSTEM_VOLUMES: &[&str] = &[
    "/System/Volumes/Preboot",
    "/System/Volumes/Recovery",
    "/System/Volumes/VM",
    "/System/Volumes/Update",
    "/System/Volumes/xarts",
    "/System/Volumes/iSCPreboot",
    "/System/Volumes/Hardware",
    "/System/Volumes/BaseSystem",
    "/System/Volumes/FieldService",
    "/Volumes/Recovery",
    "/Volumes/Preboot",
    "/private/var/vm",
];

fn has_unit_suffix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) fn skip_iface(name: &str) -> bool {
    SKIP_IFACES.iter().any(|&p| match p {
        "lo" => name == "lo" || has_unit_suffix(name, "lo"),
        "ap" => has_unit_suffix(name, "ap"),
        _ => name.starts_with(p),
    })
}

/// Stacked interfaces (bridges, bonds, VLAN children, PPPoE) whose bytes are
/// already accounted on the underlying physical link.
fn is_stacked(name: &str) -> bool {
    name.contains('.')
        || ["bond", "br", "vlan", "vmbr", "pppoe-", "bridge"].iter().any(|p| name.starts_with(p))
}

// --------------------------------------------------------------- Collector ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuSource {
    ProcessorInfo,
    HostStats,
}

pub struct Collector {
    ifaces: Ifaces,
    prev_cpu: Option<(CpuSource, (u64, u64))>,
    prev_net_at: Option<Instant>,
    prev_net: HashMap<String, (u64, u64)>,
    /// Static hardware/kernel values cached once at startup (`hw.memsize`,
    /// `hw.pagesize`, and the initial `kern.boottime` for a stable `boot_id`).
    mem_total: u64,
    page_size: u64,
    boot_stamp: String,
}

impl Default for Collector {
    fn default() -> Self {
        Self::new(Ifaces::default())
    }
}

impl Collector {
    pub fn new(ifaces: Ifaces) -> Self {
        let mem_total = sysctl_u64(c"hw.memsize").unwrap_or(0);
        let page_size = detect_page_size();
        let boot_stamp = sysctl_boottime().to_string();
        Self {
            ifaces,
            prev_cpu: None,
            prev_net_at: None,
            prev_net: HashMap::new(),
            mem_total,
            page_size,
            boot_stamp,
        }
    }

    /// The interfaces the traffic totals include at this moment.
    pub fn counted_ifaces(&self) -> Vec<String> {
        let ifaces = net_ifaces();
        self.counted(&ifaces).into_iter().map(|(name, ..)| name.to_owned()).collect()
    }

    fn counted<'a>(&self, ifaces: &'a [IfaceStat]) -> Vec<(&'a str, u64, u64)> {
        ifaces
            .iter()
            .filter(|iface| self.ifaces.counts_with(&iface.name, || default_counts_iface(iface)))
            .map(|iface| (iface.name.as_str(), iface.rx, iface.tx))
            .collect()
    }

    /// Memory, swap and disk totals for the first hello of a session.
    pub fn capacities(&self) -> [(&'static str, u64); 3] {
        let (swap_total, _) = swap_usage();
        let (disk_total, _) = disk_totals();
        [("mem_total", self.mem_total), ("swap_total", swap_total), ("disk_total", disk_total)]
    }

    pub fn facts(&self) -> Facts {
        let (ipv4, ipv6) = addresses();
        let (cpu_name, cpu_cores) = cpu_info();
        Facts {
            hostname: hostname(),
            os: os_pretty_name(),
            kernel: kernel_release(),
            arch: std::env::consts::ARCH.into(),
            virt: virtualization(),
            cpu_name,
            cpu_cores,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            ipv4,
            ipv6,
        }
    }

    pub fn collect(&mut self) -> Metrics {
        let mem_used = mem_used(self.mem_total, self.page_size);
        let (swap_total, swap_used) = swap_usage();
        let (disk_total, disk_used) = disk_totals();
        let ifaces = net_ifaces();
        let counted = self.counted(&ifaces);
        let (net_rx_total, net_tx_total) = totals(&counted);
        let boot_id = epoch(&self.boot_stamp, counted.iter().map(|(name, ..)| *name));
        let (net_rx, net_tx) = self.net_rate(&counted, Instant::now());
        let (tcp, udp) = conn_counts();

        Metrics {
            boot_id,
            iface: self.ifaces.spec().to_owned(),
            uptime: uptime(),
            cpu: self.cpu_percent(),
            load: load_avg(),
            mem_total: self.mem_total,
            mem_used,
            swap_total,
            swap_used,
            disk_total,
            disk_used,
            net_rx_total,
            net_tx_total,
            net_rx,
            net_tx,
            tcp,
            udp,
            procs: proc_count(),
        }
    }

    /// CPU busy share since the previous call. The first call has no baseline
    /// and reports 0 rather than a since-boot average. If the underlying Mach
    /// source switches between per-CPU widened ticks and host-wide ticks, the
    /// baseline is reset to prevent spurious spikes.
    fn cpu_percent(&mut self) -> f32 {
        let Some(sample) = cpu_jiffies() else {
            return 0.0;
        };
        self.cpu_percent_from_sample(sample)
    }

    fn cpu_percent_from_sample(&mut self, (source, now): (CpuSource, (u64, u64))) -> f32 {
        let pct = match self.prev_cpu {
            Some((prev_source, prev)) if prev_source == source => busy_percent(prev, now),
            _ => 0.0,
        };
        self.prev_cpu = Some((source, now));
        pct
    }

    pub(super) fn net_rate(&mut self, counted: &[(&str, u64, u64)], now: Instant) -> (u64, u64) {
        net_rate(&mut self.prev_net_at, &mut self.prev_net, counted, now)
    }
}

// --------------------------------------------------------------- sysctl ---

/// Reads a NUL-terminated string from `sysctlbyname(3)` without spawning a
/// subprocess.
fn sysctl_string(name: &CStr) -> Option<String> {
    let mut len: libc::size_t = 0;
    // SAFETY: `name` is a valid NUL-terminated C string; passing a null oldp
    // queries the required output buffer length without writing.
    if unsafe { libc::sysctlbyname(name.as_ptr(), ptr::null_mut(), &mut len, ptr::null_mut(), 0) } != 0
        || len == 0
    {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` is valid for writes of `len` bytes and `sysctlbyname`
    // updates `len` to the actual byte count written.
    if unsafe { libc::sysctlbyname(name.as_ptr(), buf.as_mut_ptr().cast(), &mut len, ptr::null_mut(), 0) }
        != 0
    {
        return None;
    }
    buf.truncate(len);
    while buf.last() == Some(&0) {
        buf.pop();
    }
    let text = String::from_utf8_lossy(&buf).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// Reads an unsigned 32-bit or 64-bit integer sysctl via `sysctlbyname(3)`.
/// Darwin exposes some integer keys as 4 bytes (`hw.ncpu`, `pcbcount`,
/// `kern.hv_vmm_present`) and others as 8 bytes (`hw.memsize`, `hw.pagesize`).
fn sysctl_u64(name: &CStr) -> Option<u64> {
    let mut buf = [0u8; 8];
    let mut len: libc::size_t = buf.len();
    // SAFETY: `name` is NUL-terminated and `buf` is valid for writes of 8 bytes.
    if unsafe { libc::sysctlbyname(name.as_ptr(), buf.as_mut_ptr().cast(), &mut len, ptr::null_mut(), 0) }
        != 0
    {
        return None;
    }
    match len {
        8 => Some(u64::from_ne_bytes(buf)),
        4 => Some(u64::from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]))),
        _ => None,
    }
}

fn detect_page_size() -> u64 {
    if let Some(ps) = sysctl_u64(c"hw.pagesize").filter(|&p| p > 0) {
        return ps;
    }
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions and returns the
    // page size or -1 on error.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as u64
    } else {
        4096
    }
}

/// Reads `kern.boottime` as a binary `libc::timeval` and returns boot epoch
/// seconds.
fn sysctl_boottime() -> u64 {
    // SAFETY: `libc::timeval` is a plain C struct of integers; all-zero is valid.
    let mut tv: libc::timeval = unsafe { mem::zeroed() };
    let mut len: libc::size_t = mem::size_of::<libc::timeval>();
    // SAFETY: `tv` is valid for writes of `len` bytes and `kern.boottime`
    // writes a `struct timeval`.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&mut tv as *mut libc::timeval).cast(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len >= mem::size_of::<libc::timeval>() && tv.tv_sec > 0 {
        tv.tv_sec as u64
    } else {
        0
    }
}

// -------------------------------------------------------- static facts ---

fn hostname() -> String {
    let mut buf = [0 as libc::c_char; 256];
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
    if unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len()) } == 0 {
        buf[buf.len() - 1] = 0;
        // SAFETY: `buf` is guaranteed NUL-terminated at or before the last byte.
        if let Ok(s) = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "unknown".into()
}

fn kernel_release() -> String {
    sysctl_string(c"kern.osrelease").unwrap_or_else(|| "unknown".into())
}

/// Reads the OS name and version directly from `SystemVersion.plist` (0 fork),
/// falling back to `sw_vers` or `"macOS"` only if the plist cannot be parsed.
fn os_pretty_name() -> String {
    if let Ok(xml) = fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist") {
        if let Some(pretty) = parse_system_version_plist(&xml) {
            return pretty;
        }
    }
    os_pretty_name_fallback()
}

/// Extracts `ProductName` and `ProductVersion` from Apple's XML
/// `SystemVersion.plist` without external dependencies.
fn parse_system_version_plist(xml: &str) -> Option<String> {
    let name = plist_string_value(xml, "ProductName").unwrap_or_default();
    let version = plist_string_value(xml, "ProductVersion").unwrap_or_default();
    match (name.is_empty(), version.is_empty()) {
        (true, true) => None,
        (false, true) => Some(name.to_owned()),
        (true, false) => Some(format!("macOS {version}")),
        (false, false) => Some(format!("{name} {version}")),
    }
}

fn plist_string_value<'a>(xml: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("<key>{key}</key>");
    let after_key = xml.split_once(&needle)?.1.trim_start();
    let after_open = after_key.strip_prefix("<string>")?;
    let value = after_open.split_once("</string>")?.0.trim();
    (!value.is_empty()).then_some(value)
}

fn os_pretty_name_fallback() -> String {
    let field = |flag: &str| -> String {
        std::process::Command::new("/usr/bin/sw_vers")
            .arg(flag)
            .env_remove("MONITOR_TOKEN")
            .env_remove("MONITOR_REGISTER_KEY")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    };
    let name = field("-productName");
    let version = field("-productVersion");
    let name = if name.is_empty() { "macOS".to_owned() } else { name };
    if version.is_empty() {
        name
    } else {
        format!("{name} {version}")
    }
}

fn cpu_info() -> (String, u32) {
    let name = sysctl_string(c"machdep.cpu.brand_string")
        .or_else(|| sysctl_string(c"machdep.cpu.model"))
        .unwrap_or_else(|| "Apple Silicon".into());
    let cores = sysctl_u64(c"hw.ncpu").filter(|&n| n > 0).map_or_else(
        || std::thread::available_parallelism().map_or(1, |n| n.get() as u32),
        |n| n.min(u32::MAX as u64) as u32,
    );
    (name, cores)
}

/// Checks `kern.hv_vmm_present`: 0 on bare metal (`"none"`), non-zero inside a
/// hypervisor guest, then inspects `hw.model` and `machdep.cpu.brand_string` to
/// identify common macOS VM platforms.
fn virtualization() -> String {
    if sysctl_u64(c"kern.hv_vmm_present").unwrap_or(0) == 0 {
        return "none".into();
    }
    let model = sysctl_string(c"hw.model").unwrap_or_default();
    let brand = sysctl_string(c"machdep.cpu.brand_string").unwrap_or_default();
    detect_vm_vendor(&model, &brand).into()
}

fn detect_vm_vendor(model: &str, cpu_brand: &str) -> &'static str {
    let combined = format!("{} {}", model.to_ascii_lowercase(), cpu_brand.to_ascii_lowercase());
    for (needle, vendor) in [
        ("vmware", "vmware"),
        ("parallels", "parallels"),
        ("virtualbox", "virtualbox"),
        ("vbox", "virtualbox"),
        ("qemu", "qemu"),
        ("kvm", "kvm"),
        ("virtualmac", "apple-vm"),
        ("apple", "apple-vm"),
    ] {
        if combined.contains(needle) {
            return vendor;
        }
    }
    "vm"
}

// --------------------------------------------------- CPU / load / procs ---

/// Returns a process-lifetime Mach host port send right without leaking user
/// references across intervals.
fn host_port() -> libc::mach_port_t {
    static HOST: OnceLock<libc::mach_port_t> = OnceLock::new();
    *HOST.get_or_init(|| {
        // SAFETY: `mach_host_self` takes no arguments and returns a valid send
        // right to the host name port for the lifetime of this process. Calling
        // it once avoids leaking Mach port user references on every poll.
        #[allow(deprecated)]
        unsafe {
            libc::mach_host_self()
        }
    })
}

/// RAII guard for a typed Mach VM buffer allocated into `mach_task_self()` by
/// kernel RPCs such as `host_processor_info`, guaranteeing `vm_deallocate` runs
/// on every exit path once all borrows of the buffer end.
struct MachVmGuard<T> {
    ptr: *mut T,
    len: usize,
}

impl<T> MachVmGuard<T> {
    /// # Safety
    /// `ptr` must be a non-null, properly aligned Mach VM allocation in
    /// `mach_task_self()` containing `len` initialized `T` values whose byte
    /// length fits in `isize` and `libc::vm_size_t`, with exclusive ownership
    /// transferred to this guard.
    unsafe fn from_raw(ptr: *mut T, len: usize) -> Self {
        Self { ptr, len }
    }

    fn as_slice(&self) -> &[T] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: `from_raw`'s safety contract guarantees `self.ptr` is valid
        // for `self.len` initialized `T` reads until `Drop`, and the returned
        // slice lifetime is bound to `&self`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl<T> Drop for MachVmGuard<T> {
    fn drop(&mut self) {
        let byte_len = self.len.saturating_mul(mem::size_of::<T>());
        if !self.ptr.is_null() && byte_len > 0 {
            // SAFETY: `self.ptr` and `byte_len` match the Mach VM region owned
            // exclusively by `self`, and `&mut self` ensures no borrows exist.
            unsafe {
                #[allow(deprecated)]
                let task = libc::mach_task_self();
                libc::vm_deallocate(task, self.ptr as libc::vm_address_t, byte_len as libc::vm_size_t);
            }
        }
    }
}

/// `(source, (total ticks, idle ticks))` summed across all CPUs via
/// `host_processor_info(PROCESSOR_CPU_LOAD_INFO)`, falling back to
/// `host_statistics64(HOST_CPU_LOAD_INFO)`.
///
/// Using `host_processor_info` avoids two XNU pitfalls of
/// `host_statistics64(HOST_CPU_LOAD_INFO)`:
/// 1. XNU rate-limits `host_statistics64` for unprivileged processes (serving
///    cached snapshots for ~1 s, which causes `--interval 1` to drop to 0% CPU
///    whenever a poll fires slightly inside the 1 s window).
/// 2. `host_statistics64` sums every core into 32-bit `natural_t`, wrapping in
///    days on high-core-count Macs; widening per-core ticks to `u64` here
///    avoids cross-core 32-bit overflow.
fn cpu_jiffies() -> Option<(CpuSource, (u64, u64))> {
    cpu_jiffies_per_cpu()
        .map(|ticks| (CpuSource::ProcessorInfo, ticks))
        .or_else(|| cpu_jiffies_host_stats().map(|ticks| (CpuSource::HostStats, ticks)))
}

fn cpu_jiffies_per_cpu() -> Option<(u64, u64)> {
    let mut ncpu: libc::natural_t = 0;
    let mut info: libc::processor_info_array_t = ptr::null_mut();
    let mut count: libc::mach_msg_type_number_t = 0;
    // SAFETY: `host_port()` is a valid Mach host port and all out-pointers are
    // valid; on KERN_SUCCESS the kernel allocates `count` `integer_t` elements
    // in our task VM that we hand immediately to `MachVmGuard`.
    let rc = unsafe {
        libc::host_processor_info(
            host_port(),
            libc::PROCESSOR_CPU_LOAD_INFO,
            &mut ncpu,
            &mut info,
            &mut count,
        )
    };
    if rc != libc::KERN_SUCCESS || info.is_null() {
        return None;
    }

    let elems = count as usize;
    // SAFETY: `host_processor_info` succeeded and returned a page-aligned Mach
    // VM buffer of `elems` (`u32`, so `elems * 4 <= 16 GiB < isize::MAX`)
    // initialized `integer_t` values owned exclusively by this call.
    let guard = unsafe { MachVmGuard::from_raw(info, elems) };
    let slice = guard.as_slice();

    let stride = libc::CPU_STATE_MAX as usize;
    let cpus = (ncpu as usize).min(slice.len() / stride);
    let mut total = 0u64;
    let mut idle = 0u64;
    for cpu in 0..cpus {
        let base = cpu * stride;
        let user = u64::from(slice[base + libc::CPU_STATE_USER as usize] as u32);
        let system = u64::from(slice[base + libc::CPU_STATE_SYSTEM as usize] as u32);
        let cpu_idle = u64::from(slice[base + libc::CPU_STATE_IDLE as usize] as u32);
        let nice = u64::from(slice[base + libc::CPU_STATE_NICE as usize] as u32);
        total =
            total.saturating_add(user).saturating_add(system).saturating_add(cpu_idle).saturating_add(nice);
        idle = idle.saturating_add(cpu_idle);
    }

    (cpus > 0).then_some((total, idle))
}

/// Fallback CPU tick reader via `host_statistics64(HOST_CPU_LOAD_INFO)`.
fn cpu_jiffies_host_stats() -> Option<(u64, u64)> {
    // SAFETY: `host_cpu_load_info` is a plain C struct of `natural_t` integers.
    let mut info: libc::host_cpu_load_info = unsafe { mem::zeroed() };
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    // SAFETY: `info` is valid for `count * size_of::<integer_t>()` bytes and
    // `host_port()` is a valid Mach host port.
    let rc = unsafe {
        libc::host_statistics64(
            host_port(),
            libc::HOST_CPU_LOAD_INFO,
            (&mut info as *mut libc::host_cpu_load_info).cast(),
            &mut count,
        )
    };
    if rc != libc::KERN_SUCCESS {
        return None;
    }
    let ticks = &info.cpu_ticks;
    let user = u64::from(ticks[libc::CPU_STATE_USER as usize]);
    let system = u64::from(ticks[libc::CPU_STATE_SYSTEM as usize]);
    let idle = u64::from(ticks[libc::CPU_STATE_IDLE as usize]);
    let nice = u64::from(ticks[libc::CPU_STATE_NICE as usize]);
    let total = user.saturating_add(system).saturating_add(idle).saturating_add(nice);
    Some((total, idle))
}

fn load_avg() -> [f32; 3] {
    let mut buf = [0.0_f64; 3];
    // SAFETY: `buf` is valid for writes of 3 `f64` elements.
    if unsafe { libc::getloadavg(buf.as_mut_ptr(), 3) } != 3 {
        return [0.0; 3];
    }
    buf.map(sanitize_load_sample)
}

fn sanitize_load_sample(v: f64) -> f32 {
    if !v.is_finite() || v <= 0.0 {
        return 0.0;
    }
    let f = v as f32;
    if !f.is_finite() {
        return 0.0;
    }
    let rounded = round2(f) as f32;
    if rounded.is_finite() && rounded >= 0.0 {
        rounded
    } else {
        0.0
    }
}

/// Computes host uptime by reading `kern.boottime` live on each sample and
/// subtracting it from wall-clock `SystemTime::now()`. XNU adjusts
/// `kern.boottime` when NTP steps the system clock, so reading it live avoids
/// permanent drift (matching macOS `uptime(1)` with a single <1us `sysctl`).
fn uptime() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    uptime_from(sysctl_boottime(), now)
}

fn uptime_from(boot_sec: u64, now_sec: u64) -> u64 {
    if boot_sec == 0 {
        return 0;
    }
    now_sec.saturating_sub(boot_sec)
}

/// Live process count via `libproc`'s `proc_listallpids`.
///
/// Note on Darwin ABI: unlike low-level `proc_listpids` (which returns byte
/// counts), `proc_listallpids` already divides by `sizeof(pid_t)` and returns
/// the **number of PIDs**. Calling with `NULL` includes ~20 headroom slots, so
/// we follow up with a sized buffer to get the exact current PID count.
fn proc_count() -> u32 {
    // SAFETY: passing a null buffer and 0 size queries the estimated PID count.
    let est = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
    if est <= 0 {
        return 0;
    }
    let cap = (est as usize).saturating_add(64);
    let mut pids = vec![0 as libc::pid_t; cap];
    let buf_bytes = pids.len().saturating_mul(mem::size_of::<libc::pid_t>()).min(libc::c_int::MAX as usize)
        as libc::c_int;
    // SAFETY: `pids` is valid for writes of `buf_bytes` bytes.
    let actual = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), buf_bytes) };
    if actual > 0 {
        actual as u32
    } else {
        est as u32
    }
}

// -------------------------------------------------------- memory & swap ---

/// Computes used memory bytes matching XNU / Activity Monitor semantics:
/// `app (internal - purgeable) + wired + compressed`, clamped to `mem_total`.
fn mem_used(mem_total: u64, page_size: u64) -> u64 {
    if mem_total == 0 || page_size == 0 {
        return 0;
    }
    // SAFETY: `vm_statistics64` is a plain C struct of integer counters.
    let mut info: libc::vm_statistics64 = unsafe { mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `info` is valid for `count * size_of::<integer_t>()` bytes; XNU
    // writes up to the kernel's supported revision and updates `count`.
    let rc = unsafe {
        libc::host_statistics64(
            host_port(),
            libc::HOST_VM_INFO64,
            (&mut info as *mut libc::vm_statistics64).cast(),
            &mut count,
        )
    };
    if rc != libc::KERN_SUCCESS || count < HOST_VM_INFO64_REV1_COUNT {
        return 0;
    }
    mem_used_from_vm(&info, page_size, mem_total)
}

fn mem_used_from_vm(vm: &libc::vm_statistics64, page_size: u64, mem_total: u64) -> u64 {
    let used_pages = u64::from(vm.internal_page_count)
        .saturating_sub(u64::from(vm.purgeable_count))
        .saturating_add(u64::from(vm.wire_count))
        .saturating_add(u64::from(vm.compressor_page_count));
    used_pages.saturating_mul(page_size).min(mem_total)
}

/// `(swap_total, swap_used)` in bytes directly from binary `sysctl vm.swapusage`
/// (`struct xsw_usage`), avoiding unit-suffix parsing bugs.
fn swap_usage() -> (u64, u64) {
    // SAFETY: `xsw_usage` is a plain C struct of integers.
    let mut usage: libc::xsw_usage = unsafe { mem::zeroed() };
    let mut len: libc::size_t = mem::size_of::<libc::xsw_usage>();
    // SAFETY: `usage` is valid for writes of `len` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            c"vm.swapusage".as_ptr(),
            (&mut usage as *mut libc::xsw_usage).cast(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len >= mem::size_of::<libc::xsw_usage>() {
        (usage.xsu_total, usage.xsu_used.min(usage.xsu_total))
    } else {
        (0, 0)
    }
}

// ----------------------------------------------------------------- disk ---

#[derive(Clone)]
struct MountEntry {
    fstype: String,
    device: String,
    mount_point: String,
    flags: u32,
    block_size: u64,
    blocks: u64,
    blocks_free: u64,
}

/// Enumerates mounted filesystems in a single non-blocking `getfsstat(2)` call
/// (`MNT_NOWAIT`) so unreachable SMB/NFS mounts can never stall the agent.
fn disk_totals() -> (u64, u64) {
    // SAFETY: passing a null buffer queries the number of active mounts.
    let count = unsafe { libc::getfsstat(ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return (0, 0);
    }
    let cap = (count as usize).saturating_add(8);
    // SAFETY: `libc::statfs` is a plain C struct of integers and char arrays.
    let mut buf: Vec<libc::statfs> = vec![unsafe { mem::zeroed() }; cap];
    let buf_bytes = buf.len().saturating_mul(mem::size_of::<libc::statfs>()).min(libc::c_int::MAX as usize)
        as libc::c_int;
    // SAFETY: `buf` is valid for writes of `buf_bytes` bytes.
    let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), buf_bytes, libc::MNT_NOWAIT) };
    if got <= 0 {
        return (0, 0);
    }
    let got = (got as usize).min(buf.len());
    let entries: Vec<MountEntry> = buf[..got]
        .iter()
        .map(|s| MountEntry {
            fstype: c_buf_to_string(&s.f_fstypename),
            device: c_buf_to_string(&s.f_mntfromname),
            mount_point: c_buf_to_string(&s.f_mntonname),
            flags: s.f_flags,
            block_size: u64::from(s.f_bsize),
            blocks: s.f_blocks,
            blocks_free: s.f_bfree,
        })
        .collect();
    aggregate_disks(&entries)
}

fn c_buf_to_string(buf: &[libc::c_char]) -> String {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..len].iter().map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn skip_fstype(fstype: &str) -> bool {
    SKIP_FSTYPES.contains(&fstype)
}

fn skip_mount_path(mount: &str) -> bool {
    if mount == "/dev" || mount.starts_with("/dev/") {
        return true;
    }
    if mount.contains("com.apple.TimeMachine") || mount.contains(".timemachine") {
        return true;
    }
    SKIP_SYSTEM_VOLUMES
        .iter()
        .any(|prefix| mount == *prefix || mount.strip_prefix(prefix).is_some_and(|r| r.starts_with('/')))
}

/// Extracts the APFS container disk identifier (e.g. `disk3`) from a device
/// path like `/dev/disk3s1s1`, `/dev/disk3s5`, or
/// `com.apple.os.update-...@/dev/disk3s1`.
fn apfs_container_name(device: &str) -> Option<&str> {
    let path = device.rsplit('@').next().unwrap_or(device);
    let name = path.strip_prefix("/dev/").unwrap_or(path);
    let rest = name.strip_prefix("disk")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    (digits > 0).then(|| &name[..4 + digits])
}

/// Deduplication key: APFS volumes inside the same container (`diskN`) share a
/// single physical space pool (`f_blocks` and `f_bfree` report container-wide
/// capacity and free space), whereas non-APFS partitions (`exfat`, `hfs`, etc.)
/// each have independent capacity and deduplicate by full device path.
fn disk_dedup_key(fstype: &str, device: &str) -> String {
    if fstype == "apfs" {
        if let Some(container) = apfs_container_name(device) {
            return format!("apfs:{container}");
        }
    }
    device.to_owned()
}

fn aggregate_disks(entries: &[MountEntry]) -> (u64, u64) {
    // Keyed by deduplication key (`apfs:diskN` for APFS containers, or full
    // device path otherwise). Stores `(f_blocks, total_bytes, used_bytes)` so
    // when multiple volumes in one APFS container are mounted (e.g. a
    // quota-limited subvolume alongside an unconstrained volume), we select the
    // volume with the largest `f_blocks` (true container capacity) instead of
    // whichever mount appeared first.
    let mut pools: HashMap<String, (u64, u64, u64)> = HashMap::new();

    for e in entries {
        if (e.flags & (libc::MNT_LOCAL as u32)) == 0 {
            continue;
        }
        if (e.flags & (libc::MNT_DONTBROWSE as u32)) != 0 {
            continue;
        }
        // Skip read-only external disk images (e.g. mounted `.dmg` installers)
        // under `/Volumes/*`, without filtering macOS's read-only Signed System
        // Volume mounted at `/`.
        if e.mount_point.starts_with("/Volumes/") && (e.flags & (libc::MNT_RDONLY as u32)) != 0 {
            continue;
        }
        // macOS Signed System Volume mounts `/` as a sealed APFS snapshot
        // (`MNT_SNAPSHOT`), so only reject non-root snapshots (e.g. Time
        // Machine / installer snapshots).
        if e.mount_point != "/" && (e.flags & (libc::MNT_SNAPSHOT as u32)) != 0 {
            continue;
        }
        if skip_fstype(&e.fstype) || skip_mount_path(&e.mount_point) {
            continue;
        }
        if e.blocks == 0 || e.block_size == 0 {
            continue;
        }
        let key = disk_dedup_key(&e.fstype, &e.device);
        let vol_total = e.blocks.saturating_mul(e.block_size);
        let vol_used = e.blocks.saturating_sub(e.blocks_free).saturating_mul(e.block_size);
        pools
            .entry(key)
            .and_modify(|best| {
                if e.blocks > best.0 || (e.blocks == best.0 && vol_total > best.1) {
                    *best = (e.blocks, vol_total, vol_used);
                }
            })
            .or_insert((e.blocks, vol_total, vol_used));
    }

    let mut total = 0u64;
    let mut used = 0u64;
    for (_, vol_total, vol_used) in pools.into_values() {
        total = total.saturating_add(vol_total);
        used = used.saturating_add(vol_used);
    }

    (total, used)
}

// -------------------------------------------------------------- network ---

#[derive(Debug, Clone)]
struct IfaceStat {
    name: String,
    rx: u64,
    tx: u64,
    flags: u32,
    ifi_type: u8,
}

/// Reads true 64-bit per-interface counters (`if_data64`) via Darwin's
/// `IFMIB_IFALLDATA` sysctl in a single call (0 fork), falling back to
/// per-index `IFMIB_IFDATA` only if `IFMIB_IFALLDATA` fails.
///
/// Why `IFMIB_IFALLDATA` instead of `NET_RT_IFLIST2` or `getifaddrs`:
/// - `getifaddrs`'s `struct if_data` uses 32-bit counters (wraps at 4 GiB).
/// - `NET_RT_IFLIST2` (`RTM_IFINFO2`) on modern macOS truncates `ifi_ibytes`/
///   `ifi_obytes` to 32-bit and rounds to 1 KiB for unentitled processes.
/// - `IFMIB_IFALLDATA` (`CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFALLDATA, 0,
///   IFDATA_GENERAL`) returns exact, unrounded 64-bit `if_data64` counters for
///   every interface in one syscall.
fn net_ifaces() -> Vec<IfaceStat> {
    if let Some(list) = net_ifaces_alldata() {
        return list;
    }
    net_ifaces_by_index()
}

fn alldata_buffer_layout(len: usize, elem_size: usize) -> Option<(usize, usize)> {
    if elem_size == 0 {
        return None;
    }
    let count = (len / elem_size).checked_add(4)?;
    let buf_len = count.checked_mul(elem_size)?;
    Some((count, buf_len))
}

fn net_ifaces_alldata() -> Option<Vec<IfaceStat>> {
    let mut mib =
        [libc::CTL_NET, libc::PF_LINK, libc::NETLINK_GENERIC, libc::IFMIB_IFALLDATA, 0, libc::IFDATA_GENERAL];
    let elem_size = mem::size_of::<libc::ifmibdata>();
    let mut len: libc::size_t = 0;
    // SAFETY: `mib` has 6 valid elements; passing null oldp queries byte size.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, ptr::null_mut(), &mut len, ptr::null_mut(), 0) } != 0
        || len == 0
    {
        return None;
    }
    // Retry once if new interfaces appear between sizing and reading.
    for _ in 0..2 {
        let (count, mut buf_len) = alldata_buffer_layout(len, elem_size)?;
        // SAFETY: `libc::ifmibdata` is a plain C struct; all-zero is valid.
        let mut buf: Vec<libc::ifmibdata> = vec![unsafe { mem::zeroed() }; count];
        // SAFETY: `buf` is aligned to `align_of::<ifmibdata>()` (4) and valid
        // for writes of `buf_len` bytes.
        let rc = unsafe {
            libc::sysctl(mib.as_mut_ptr(), 6, buf.as_mut_ptr().cast(), &mut buf_len, ptr::null_mut(), 0)
        };
        if rc == 0 {
            let n = (buf_len / elem_size).min(buf.len());
            return Some(buf[..n].iter().filter_map(iface_stat_from_mib).collect());
        }
        len = buf_len.max(len.saturating_add(4usize.saturating_mul(elem_size)));
    }
    None
}

fn net_ifaces_by_index() -> Vec<IfaceStat> {
    let mut count_mib =
        [libc::CTL_NET, libc::PF_LINK, libc::NETLINK_GENERIC, libc::IFMIB_SYSTEM, libc::IFMIB_IFCOUNT];
    let mut if_count: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>();
    // SAFETY: `count_mib` has 5 elements and `if_count` is valid for writes.
    if unsafe {
        libc::sysctl(
            count_mib.as_mut_ptr(),
            5,
            (&mut if_count as *mut libc::c_int).cast(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    } != 0
        || if_count <= 0
    {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(if_count as usize);
    for row in 1..=if_count {
        let mut mib = [
            libc::CTL_NET,
            libc::PF_LINK,
            libc::NETLINK_GENERIC,
            libc::IFMIB_IFDATA,
            row,
            libc::IFDATA_GENERAL,
        ];
        // SAFETY: `libc::ifmibdata` is a plain C struct.
        let mut data: libc::ifmibdata = unsafe { mem::zeroed() };
        let mut dlen = mem::size_of::<libc::ifmibdata>();
        // SAFETY: `mib` has 6 elements and `data` is valid for writes of `dlen`.
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                6,
                (&mut data as *mut libc::ifmibdata).cast(),
                &mut dlen,
                ptr::null_mut(),
                0,
            )
        } == 0
            && dlen >= mem::size_of::<libc::ifmibdata>()
        {
            if let Some(stat) = iface_stat_from_mib(&data) {
                out.push(stat);
            }
        }
    }
    out
}

fn iface_stat_from_mib(data: &libc::ifmibdata) -> Option<IfaceStat> {
    let name = c_buf_to_string(&data.ifmd_name);
    if name.is_empty() {
        return None;
    }
    // `if_data64` is `#[repr(packed(4))]`: copy fields by value rather than
    // taking references to avoid unaligned reference UB.
    let rx = data.ifmd_data.ifi_ibytes;
    let tx = data.ifmd_data.ifi_obytes;
    let ifi_type = data.ifmd_data.ifi_type;
    let flags = data.ifmd_flags;
    Some(IfaceStat { name, rx, tx, flags, ifi_type })
}

/// Default interface traffic inclusion predicate when no `--iface` whitelist is
/// active. Excludes loopbacks, down/non-running interfaces, virtual/stacked
/// link types, and skipped/stacked names, without touching physical ports that
/// happen to be members of a Thunderbolt/sharing bridge.
fn default_counts_iface(iface: &IfaceStat) -> bool {
    let flags = iface.flags;
    if (flags & (libc::IFF_LOOPBACK as u32)) != 0 {
        return false;
    }
    let up_and_running = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
    if (flags & up_and_running) != up_and_running {
        return false;
    }
    if matches!(
        iface.ifi_type,
        IFT_OTHER | IFT_LOOP | IFT_GIF | IFT_STF | IFT_L2VLAN | IFT_IEEE8023ADLAG | IFT_BRIDGE
    ) {
        return false;
    }
    !skip_iface(&iface.name) && !is_stacked(&iface.name)
}

// ------------------------------------------------------------ addresses ---

struct OwnedFd(RawFd);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open file descriptor owned exclusively by `self`.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// Selects the host's best IPv4 and IPv6 addresses:
/// - filters through `super::reportable` (which applies `skip_iface`, WARP
///   `2606:4700::/32` exclusion, link-local filtering, and up-state checks);
/// - requires both `if_addrs::is_oper_up()` (`IFF_RUNNING`) and `IFF_UP` from
///   the kernel interface table;
/// - queries `SIOCGIFAFLAG_IN6` on IPv6 candidates so temporary/deprecated/
///   tentative/duplicated addresses are demoted via `super::pick`.
fn addresses() -> (String, String) {
    let up_flags: HashMap<String, bool> =
        net_ifaces().into_iter().map(|i| (i.name, (i.flags & (libc::IFF_UP as u32)) != 0)).collect();

    let candidates: Vec<(String, IpAddr)> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| {
            let up = i.is_oper_up() && up_flags.get(&i.name).copied().unwrap_or(true);
            reportable(&i.name, i.ip(), up)
        })
        .map(|i| {
            let ip = i.ip();
            (i.name, ip)
        })
        .collect();

    let transient = collect_transient_v6(&candidates);
    let held: Vec<IpAddr> = candidates.into_iter().map(|(_, ip)| ip).collect();
    pick(&held, &transient)
}

fn collect_transient_v6(candidates: &[(String, IpAddr)]) -> Vec<Ipv6Addr> {
    let v6_candidates: Vec<(&str, Ipv6Addr)> = candidates
        .iter()
        .filter_map(|(name, ip)| match ip {
            IpAddr::V6(v6) => Some((name.as_str(), *v6)),
            IpAddr::V4(_) => None,
        })
        .collect();
    if v6_candidates.is_empty() {
        return Vec::new();
    }
    // SAFETY: creating an AF_INET6/SOCK_DGRAM socket has no safety preconditions.
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Vec::new();
    }
    let guard = OwnedFd(fd);

    v6_candidates
        .into_iter()
        .filter_map(|(name, v6)| {
            let flags = ipv6_addr_flags(guard.0, name, v6)?;
            is_transient_v6_flags(flags).then_some(v6)
        })
        .collect()
}

fn init_in6_ifreq(iface_name: &str, addr: Ipv6Addr) -> Option<In6Ifreq> {
    let name_bytes = iface_name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() >= libc::IFNAMSIZ {
        return None;
    }
    // SAFETY: `In6Ifreq` is a plain C struct/union; all-zero is valid and keeps
    // the trailing 244 union bytes zero-initialized across the `ioctl`.
    let mut req: In6Ifreq = unsafe { mem::zeroed() };
    for (dst, &src) in req.ifr_name.iter_mut().zip(name_bytes.iter()) {
        *dst = src as libc::c_char;
    }
    // SAFETY: `sockaddr_in6` is a plain C struct; all-zero is valid.
    let mut sin6: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    sin6.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
    sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sin6.sin6_addr.s6_addr = addr.octets();
    // Write `addr` in place rather than constructing a temporary `In6IfreqU`
    // value so the zero-initialized tail bytes `[28..272]` are preserved.
    req.ifr_ifru.addr = sin6;
    Some(req)
}

fn ipv6_addr_flags(fd: RawFd, iface_name: &str, addr: Ipv6Addr) -> Option<i32> {
    let mut req = init_in6_ifreq(iface_name, addr)?;

    // SAFETY: `fd` is an open AF_INET6 socket, `SIOCGIFAFLAG_IN6` expects a
    // mutable pointer to `struct in6_ifreq` (288 bytes, 8-byte aligned), and
    // `req` is fully initialized.
    if unsafe { libc::ioctl(fd, SIOCGIFAFLAG_IN6, &mut req) } != 0 {
        return None;
    }
    // SAFETY: on success `SIOCGIFAFLAG_IN6` writes `ifr_ifru.ifru_flags6` (`c_int`).
    Some(unsafe { req.ifr_ifru.flags6 })
}

fn is_transient_v6_flags(flags6: i32) -> bool {
    (flags6 & TRANSIENT_IN6_FLAGS) != 0
}

// ---------------------------------------------------------- connections ---

fn conn_counts() -> (u32, u32) {
    let read = |name: &CStr| -> u32 { sysctl_u64(name).unwrap_or(0).min(u32::MAX as u64) as u32 };
    (read(c"net.inet.tcp.pcbcount"), read(c"net.inet.udp.pcbcount"))
}

// ---------------------------------------------------------------- tests ---

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn plist_parser_extracts_product_name_and_version() {
        let sample = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>ProductBuildVersion</key>
	<string>24D70</string>
	<key>ProductName</key>
	<string>macOS</string>
	<key>ProductVersion</key>
	<string>15.3.1</string>
</dict>
</plist>"#;
        assert_eq!(parse_system_version_plist(sample).as_deref(), Some("macOS 15.3.1"));
        assert_eq!(
            parse_system_version_plist("<key>ProductName</key>\n<string>macOS</string>").as_deref(),
            Some("macOS")
        );
        assert_eq!(
            parse_system_version_plist("<key>ProductVersion</key><string>15.0</string>").as_deref(),
            Some("macOS 15.0")
        );
        assert_eq!(parse_system_version_plist("<plist></plist>"), None);
    }

    #[test]
    fn vm_vendor_detection_classifies_known_hypervisors() {
        assert_eq!(detect_vm_vendor("VirtualMac2,1", "Apple M3"), "apple-vm");
        assert_eq!(detect_vm_vendor("VMware7,1", "Intel(R) Core(TM)"), "vmware");
        assert_eq!(detect_vm_vendor("Parallels20,1", "Apple Silicon"), "parallels");
        assert_eq!(detect_vm_vendor("VirtualBox", "Intel"), "virtualbox");
        assert_eq!(detect_vm_vendor("MacPro7,1", "QEMU Virtual CPU"), "qemu");
        assert_eq!(detect_vm_vendor("MacPro7,1", "Common KVM processor"), "kvm");
        assert_eq!(detect_vm_vendor("UnknownModel", "Generic CPU"), "vm");
    }

    #[test]
    fn memory_formula_matches_activity_monitor_semantics() {
        // SAFETY: zeroed `vm_statistics64` is a valid C struct.
        let mut vm: libc::vm_statistics64 = unsafe { mem::zeroed() };
        vm.internal_page_count = 1_000_000;
        vm.purgeable_count = 50_000;
        vm.wire_count = 200_000;
        vm.compressor_page_count = 100_000;
        let page = 16_384;
        let total = 32 * 1024 * 1024 * 1024;
        // (1_000_000 - 50_000 + 200_000 + 100_000) * 16384 = 1_250_000 * 16384
        assert_eq!(mem_used_from_vm(&vm, page, total), 1_250_000 * page);

        // Purgeable exceeding internal must saturate cleanly instead of underflowing.
        vm.internal_page_count = 10;
        vm.purgeable_count = 500;
        vm.wire_count = 20;
        vm.compressor_page_count = 5;
        assert_eq!(mem_used_from_vm(&vm, 4096, total), 25 * 4096);

        // Total is an upper bound.
        assert_eq!(mem_used_from_vm(&vm, 4096, 100), 100);
    }

    #[test]
    fn disk_aggregation_filters_virtual_and_deduplicates_apfs_containers() {
        let local = libc::MNT_LOCAL as u32;
        let dontbrowse = libc::MNT_DONTBROWSE as u32;
        let snap = libc::MNT_SNAPSHOT as u32;
        let mk = |fstype: &str, device: &str, mount: &str, flags: u32, blocks: u64, free: u64| MountEntry {
            fstype: fstype.to_owned(),
            device: device.to_owned(),
            mount_point: mount.to_owned(),
            flags,
            block_size: 4096,
            blocks,
            blocks_free: free,
        };

        let entries = vec![
            // System APFS root (sealed snapshot, no MNT_DONTBROWSE).
            mk("apfs", "/dev/disk3s1s1", "/", local | snap, 1000, 600),
            // Data volume in same APFS container (even without MNT_DONTBROWSE,
            // APFS container dedup prevents double counting).
            mk("apfs", "/dev/disk3s5", "/System/Volumes/Data", local, 1000, 600),
            // Maintenance volumes (skipped by MNT_DONTBROWSE and path list).
            mk("apfs", "/dev/disk3s2", "/System/Volumes/Preboot", local | dontbrowse, 1000, 600),
            mk("apfs", "/dev/disk3s6", "/System/Volumes/VM", local | dontbrowse, 1000, 600),
            mk("apfs", "/dev/disk1s2", "/System/Volumes/xarts", local | dontbrowse, 50, 40),
            mk("apfs", "/dev/disk3s3", "/Volumes/Recovery", local | dontbrowse, 1000, 600),
            // Virtual / network / TimeMachine snapshot mounts.
            mk("devfs", "devfs", "/dev", local | dontbrowse, 10, 0),
            mk("autofs", "map auto_home", "/System/Volumes/Data/home", dontbrowse, 0, 0),
            mk("smbfs", "//nas/share", "/Volumes/NAS", 0, 50_000, 10_000),
            mk(
                "apfs",
                "com.apple.TimeMachine.2026@/dev/disk3s5",
                "/Volumes/.timemachine/snap",
                local | snap,
                1000,
                600,
            ),
            // External APFS container with two visible volumes: count container once.
            mk("apfs", "/dev/disk4s1", "/Volumes/ExtA", local, 2000, 1500),
            mk("apfs", "/dev/disk4s2", "/Volumes/ExtB", local, 2000, 1500),
            // External non-APFS drive with two distinct partitions: count both.
            mk("exfat", "/dev/disk5s1", "/Volumes/USB1", local, 500, 100),
            mk("hfs", "/dev/disk5s2", "/Volumes/USB2", local, 300, 200),
        ];

        assert_eq!(apfs_container_name("/dev/disk3s1s1"), Some("disk3"));
        assert_eq!(apfs_container_name("/dev/disk12s5"), Some("disk12"));
        assert_eq!(apfs_container_name("com.apple.os.update-abc@/dev/disk3s1"), Some("disk3"));

        // disk3 (1000 total, 400 used) + disk4 (2000, 500) + disk5s1 (500, 400) + disk5s2 (300, 100)
        assert_eq!(aggregate_disks(&entries), (3800 * 4096, 1400 * 4096));
    }

    #[test]
    fn skip_iface_has_no_duplicates_and_filters_correctly() {
        let unique: HashSet<&str> = SKIP_IFACES.iter().copied().collect();
        assert_eq!(unique.len(), SKIP_IFACES.len(), "SKIP_IFACES contains duplicate prefixes");

        for name in [
            "lo", "lo0", "utun0", "utun1024", "awdl0", "llw0", "bridge0", "vmenet0", "vmnet1", "anpi0",
            "ap0", "ap1", "gif0", "stf0", "awq0", "nan0", "feth0", "iptap0", "pktap0", "XHC20",
        ] {
            assert!(skip_iface(name), "{name} should be skipped");
        }
        for name in ["en0", "en1", "en7", "pdp_ip0", "ppp0", "local0", "apple0", "api0"] {
            assert!(!skip_iface(name), "{name} should not be skipped");
        }

        let up_run = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
        let mk = |name: &str, rx: u64, tx: u64, flags: u32, ifi_type: u8| IfaceStat {
            name: name.to_owned(),
            rx,
            tx,
            flags,
            ifi_type,
        };
        let sample = vec![
            mk("en0", 1000, 2000, up_run, 0x06),
            mk("en1", 300, 400, up_run, 0x06),
            mk("en2", 50, 60, libc::IFF_UP as u32, 0x06), // not RUNNING
            mk("lo0", 9999, 9999, up_run | (libc::IFF_LOOPBACK as u32), IFT_LOOP),
            mk("utun1024", 8888, 7777, up_run, IFT_OTHER),
            mk("bridge0", 1000, 2000, up_run, IFT_BRIDGE),
            mk("en0.100", 1000, 2000, up_run, IFT_L2VLAN),
        ];

        let default_c = Collector::new(Ifaces::default());
        assert_eq!(totals(&default_c.counted(&sample)), (1300, 2400));

        let only_bridge = Collector::new(Ifaces::parse("bridge0").unwrap());
        assert_eq!(totals(&only_bridge.counted(&sample)), (1000, 2000));

        let minus_en0 = Collector::new(Ifaces::parse("-en0").unwrap());
        assert_eq!(totals(&minus_en0.counted(&sample)), (300, 400));

        let precedence = Collector::new(Ifaces::parse("en0,utun1024,-en0").unwrap());
        assert_eq!(totals(&precedence.counted(&sample)), (8888, 7777));
    }

    #[test]
    fn transient_v6_flags_match_darwin_semantics() {
        assert!(is_transient_v6_flags(IN6_IFF_TEMPORARY));
        assert!(is_transient_v6_flags(IN6_IFF_DEPRECATED));
        assert!(is_transient_v6_flags(IN6_IFF_TENTATIVE));
        assert!(is_transient_v6_flags(IN6_IFF_DUPLICATED));
        assert!(is_transient_v6_flags(IN6_IFF_DETACHED));
        assert!(is_transient_v6_flags(IN6_IFF_OPTIMISTIC));
        assert!(is_transient_v6_flags(IN6_IFF_CLAT46));
        assert!(!is_transient_v6_flags(0));
        assert!(!is_transient_v6_flags(0x0040)); // IN6_IFF_AUTOCONF
        assert!(!is_transient_v6_flags(0x0400)); // IN6_IFF_SECURED
    }

    #[test]
    fn in6_ifreq_abi_alignment_and_zero_tail_preservation() {
        assert_eq!(mem::size_of::<In6IfreqU>(), 272);
        assert_eq!(mem::align_of::<In6IfreqU>(), 8);
        assert_eq!(mem::size_of::<In6Ifreq>(), 288);
        assert_eq!(mem::align_of::<In6Ifreq>(), 8);
        assert_eq!(offset_of!(In6Ifreq, ifr_name), 0);
        assert_eq!(offset_of!(In6Ifreq, ifr_ifru), 16);

        assert!(init_in6_ifreq("", Ipv6Addr::LOCALHOST).is_none());
        assert!(init_in6_ifreq("0123456789abcdef", Ipv6Addr::LOCALHOST).is_none());

        let req = init_in6_ifreq("lo0", Ipv6Addr::LOCALHOST).expect("valid interface name");
        // SAFETY: `init_in6_ifreq` zero-initialized the entire union and wrote
        // the 28-byte padding-free `sockaddr_in6` in place, so all 272 bytes of
        // `ifr_ifru` are initialized and valid to read as bytes.
        let union_bytes = unsafe {
            std::slice::from_raw_parts(ptr::addr_of!(req.ifr_ifru).cast::<u8>(), mem::size_of::<In6IfreqU>())
        };
        let addr_len = mem::size_of::<libc::sockaddr_in6>();
        assert_eq!(addr_len, 28);
        assert!(
            union_bytes[addr_len..].iter().all(|&b| b == 0),
            "trailing union bytes [28..272] must remain zero-initialized"
        );
        // SAFETY: `addr` was just written by `init_in6_ifreq`.
        let sin6 = unsafe { req.ifr_ifru.addr };
        assert_eq!(sin6.sin6_len, addr_len as u8);
        assert_eq!(sin6.sin6_family, libc::AF_INET6 as libc::sa_family_t);
        assert_eq!(sin6.sin6_addr.s6_addr, Ipv6Addr::LOCALHOST.octets());
    }

    #[test]
    fn disk_aggregation_filters_fuse_readonly_dmg_and_picks_max_apfs_container() {
        let unique_fs: HashSet<&str> = SKIP_FSTYPES.iter().copied().collect();
        assert_eq!(unique_fs.len(), SKIP_FSTYPES.len(), "SKIP_FSTYPES contains duplicates");

        let local = libc::MNT_LOCAL as u32;
        let rdonly = libc::MNT_RDONLY as u32;
        let snap = libc::MNT_SNAPSHOT as u32;
        let mk = |fstype: &str, device: &str, mount: &str, flags: u32, blocks: u64, free: u64| MountEntry {
            fstype: fstype.to_owned(),
            device: device.to_owned(),
            mount_point: mount.to_owned(),
            flags,
            block_size: 4096,
            blocks,
            blocks_free: free,
        };

        // All virtual/FUSE/VM/network filesystems must be skipped even with MNT_LOCAL.
        let skipped_entries: Vec<MountEntry> =
            ["macfuse", "osxfuse", "fusefs", "lifs", "virtiofs", "prl_fs", "smbfs", "nfs", "webdav", "afpfs"]
                .into_iter()
                .enumerate()
                .map(|(i, fs)| mk(fs, &format!("dev{i}"), &format!("/Volumes/Mount{i}"), local, 5000, 1000))
                .collect();
        assert_eq!(aggregate_disks(&skipped_entries), (0, 0));

        // Read-only external DMG under /Volumes/* is skipped, while read-only
        // sealed root `/` and read-write `/Volumes/ExtSSD` are preserved.
        let dmg_and_root = vec![
            mk("apfs", "/dev/disk3s1s1", "/", local | rdonly | snap, 1000, 600),
            mk("hfs", "/dev/disk6s1", "/Volumes/Installer", local | rdonly, 500, 50),
            mk("apfs", "/dev/disk7s1", "/Volumes/ReadOnlyDMG", local | rdonly, 800, 100),
            mk("apfs", "/dev/disk4s1", "/Volumes/ExtSSD", local, 2000, 1500),
        ];
        assert_eq!(aggregate_disks(&dmg_and_root), (3000 * 4096, 900 * 4096));

        // APFS container dedup picks the volume with the largest f_blocks
        // regardless of mount enumeration order (quota subvolume first vs last).
        let quota_vol = mk("apfs", "/dev/disk3s7", "/Volumes/QuotaSubvol", local, 200, 150);
        let full_vol = mk("apfs", "/dev/disk3s5", "/System/Volumes/Data", local, 1000, 600);
        let root_vol = mk("apfs", "/dev/disk3s1s1", "/", local | rdonly | snap, 1000, 600);
        assert_eq!(aggregate_disks(&[quota_vol.clone(), full_vol.clone()]), (1000 * 4096, 400 * 4096));
        assert_eq!(aggregate_disks(&[root_vol, full_vol, quota_vol]), (1000 * 4096, 400 * 4096));
    }

    #[test]
    fn cpu_percent_resets_baseline_on_source_switch() {
        let mut c = Collector::default();
        // First sample establishes baseline -> 0%.
        assert_eq!(c.cpu_percent_from_sample((CpuSource::ProcessorInfo, (1000, 800))), 0.0);
        // Same source: delta total=100, delta idle=50 -> 50% busy.
        assert_eq!(c.cpu_percent_from_sample((CpuSource::ProcessorInfo, (1100, 850))), 50.0);
        // Switching to HostStats resets baseline and returns 0% instead of spiking.
        assert_eq!(c.cpu_percent_from_sample((CpuSource::HostStats, (200, 100))), 0.0);
        // Staying on HostStats: delta total=100, delta idle=60 -> 40% busy.
        assert_eq!(c.cpu_percent_from_sample((CpuSource::HostStats, (300, 160))), 40.0);
        // Switching back to ProcessorInfo resets baseline and returns 0%.
        assert_eq!(c.cpu_percent_from_sample((CpuSource::ProcessorInfo, (5000, 3000))), 0.0);
        // Next sample on ProcessorInfo: delta total=100, delta idle=25 -> 75% busy.
        assert_eq!(c.cpu_percent_from_sample((CpuSource::ProcessorInfo, (5100, 3025))), 75.0);
    }

    #[test]
    fn uptime_load_and_alldata_overflow_guards() {
        assert_eq!(uptime_from(0, 1_700_000_000), 0);
        assert_eq!(uptime_from(2000, 1000), 0);
        assert_eq!(uptime_from(1000, 1360), 360);
        // NTP step shifts both wall clock and kern.boottime equally.
        assert_eq!(uptime_from(1000 + 3600, 1360 + 3600), 360);

        assert_eq!(sanitize_load_sample(0.0), 0.0);
        assert_eq!(sanitize_load_sample(-0.0), 0.0);
        assert_eq!(sanitize_load_sample(-2.5), 0.0);
        assert_eq!(sanitize_load_sample(f64::NAN), 0.0);
        assert_eq!(sanitize_load_sample(f64::INFINITY), 0.0);
        assert_eq!(sanitize_load_sample(f64::NEG_INFINITY), 0.0);
        assert_eq!(sanitize_load_sample(1e40), 0.0);
        assert_eq!(sanitize_load_sample(f64::MAX), 0.0);
        assert_eq!(sanitize_load_sample(1.236), 1.24);

        let elem_size = mem::size_of::<libc::ifmibdata>();
        assert_eq!(alldata_buffer_layout(elem_size * 2, elem_size), Some((6, elem_size * 6)));
        assert_eq!(alldata_buffer_layout(100, 0), None);
        assert_eq!(alldata_buffer_layout(usize::MAX, 1), None);
        assert_eq!(alldata_buffer_layout(usize::MAX, elem_size), None);
    }

    #[test]
    fn real_macos_facts_and_collect_are_sane_and_fast() {
        let mut c = Collector::default();
        let f = c.facts();
        assert!(!f.hostname.is_empty() && f.hostname != "unknown");
        assert!(f.os.starts_with("macOS"), "unexpected os: {}", f.os);
        assert!(!f.kernel.is_empty() && f.kernel != "unknown");
        assert_eq!(f.arch, std::env::consts::ARCH);
        assert!(!f.cpu_name.is_empty());
        assert!(f.cpu_cores >= 1);
        assert!(!f.virt.is_empty());
        assert!(c.facts() == f, "facts should be stable across back-to-back calls");
        assert!(f.ipv4.is_empty() || f.ipv4.parse::<std::net::Ipv4Addr>().is_ok());
        assert!(f.ipv6.is_empty() || f.ipv6.parse::<Ipv6Addr>().is_ok());

        let caps = c.capacities();
        assert!(caps[0].1 > 0, "mem_total must be non-zero");
        assert!(caps[2].1 > 0, "disk_total must be non-zero");

        let m = c.collect();
        assert!(!m.boot_id.is_empty());
        assert!(m.uptime > 0);
        assert!(m.procs > 10, "unexpectedly low proc count: {}", m.procs);
        assert_eq!(m.mem_total, caps[0].1);
        assert!(m.mem_used > 0 && m.mem_used < m.mem_total);
        assert!(m.disk_total > 0 && m.disk_used > 0 && m.disk_used <= m.disk_total);
        assert!((0.0..=100.0).contains(&m.cpu));
        assert!(m.load.iter().all(|&l| l.is_finite() && l >= 0.0));

        let counted = c.counted_ifaces();
        assert!(!counted.is_empty(), "expected at least one counted physical interface");
        for excluded in ["lo0", "bridge0", "awdl0", "llw0", "utun0"] {
            assert!(!counted.iter().any(|n| n == excluded), "{excluded} must not be counted by default");
        }

        // Single-round collect() must stay well under 10 ms (0 forks; typically < 1 ms).
        let rounds = 10u32;
        let t0 = Instant::now();
        for _ in 0..rounds {
            let _ = c.collect();
        }
        let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds);
        println!(
            "facts: host={} os=\"{}\" kernel={} arch={} virt={} cpu=\"{}\" x{} ipv4=\"{}\" ipv6=\"{}\"",
            f.hostname, f.os, f.kernel, f.arch, f.virt, f.cpu_name, f.cpu_cores, f.ipv4, f.ipv6
        );
        println!("counted_ifaces={counted:?} collect() avg latency over {rounds} rounds: {avg_ms:.3} ms");
        assert!(avg_ms < 10.0, "collect() took {avg_ms:.3} ms per round (expected < 10 ms)");

        // Verify live CPU delta polarity by keeping all cores busy briefly.
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let j0 = cpu_jiffies();
        let _ = c.collect();
        std::thread::scope(|s| {
            for _ in 0..cores {
                s.spawn(|| {
                    let spin = Instant::now();
                    while spin.elapsed() < std::time::Duration::from_millis(150) {
                        std::hint::black_box(0u64);
                    }
                });
            }
        });
        let j1 = cpu_jiffies();
        let busy = c.collect().cpu;
        println!("cpu busy during all-core spin: {busy:.2}% (j0={j0:?} j1={j1:?})");
        assert!(busy > 25.0, "expected > 25% CPU busy during all-core spin, got {busy:.2}%");

        // Verify live Ifaces whitelist / blacklist overrides on real host interfaces.
        if let Some(first) = counted.first() {
            let only_first = Collector::new(Ifaces::parse(first).unwrap());
            assert_eq!(only_first.counted_ifaces(), vec![first.clone()]);
            let skip_first = Collector::new(Ifaces::parse(&format!("-{first}")).unwrap());
            assert!(!skip_first.counted_ifaces().iter().any(|n| n == first));
        }
    }

    #[test]
    fn crosscheck_memory_disk_network_and_procs_against_macos_tools() {
        let mut c = Collector::default();
        let m = c.collect();
        let gib = |b: u64| b as f64 / 1024.0 / 1024.0 / 1024.0;
        println!(
            "macos crosscheck: mem={:.2}/{:.2} GiB swap={:.2}/{:.2} GiB disk={:.2}/{:.2} GiB net=rx:{} tx:{} procs={} tcp={} udp={}",
            gib(m.mem_used),
            gib(m.mem_total),
            gib(m.swap_used),
            gib(m.swap_total),
            gib(m.disk_used),
            gib(m.disk_total),
            m.net_rx_total,
            m.net_tx_total,
            m.procs,
            m.tcp,
            m.udp,
        );

        // 1. Memory vs /usr/bin/vm_stat (Activity Monitor formula).
        let vm_out = run_tool("/usr/bin/vm_stat", &[]);
        let page = detect_page_size();
        let mut vm_map = HashMap::new();
        for line in vm_out.lines() {
            if let Some((k, rest)) = line.split_once(':') {
                let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
                if let Ok(v) = digits.parse::<u64>() {
                    vm_map.insert(k.trim().to_owned(), v);
                }
            }
        }
        let vm_internal = vm_map.get("Anonymous pages").copied().unwrap_or(0);
        let vm_purgeable = vm_map.get("Pages purgeable").copied().unwrap_or(0);
        let vm_wired = vm_map.get("Pages wired down").copied().unwrap_or(0);
        let vm_compressed = vm_map.get("Pages occupied by compressor").copied().unwrap_or(0);
        let vm_used = vm_internal
            .saturating_sub(vm_purgeable)
            .saturating_add(vm_wired)
            .saturating_add(vm_compressed)
            .saturating_mul(page)
            .min(m.mem_total);
        let mem_drift = m.mem_used.abs_diff(vm_used);
        println!(
            "  mem vs vm_stat: ours={:.2} GiB vm_stat={:.2} GiB drift={:.2} MiB",
            gib(m.mem_used),
            gib(vm_used),
            mem_drift as f64 / 1024.0 / 1024.0
        );
        assert!(mem_drift < 256 * 1024 * 1024, "mem drift too large: {mem_drift} bytes");

        // 1b. OS and kernel facts vs sw_vers and uname -r.
        let f = c.facts();
        let sw_name = run_tool("/usr/bin/sw_vers", &["-productName"]).trim().to_owned();
        let sw_ver = run_tool("/usr/bin/sw_vers", &["-productVersion"]).trim().to_owned();
        assert_eq!(f.os, format!("{sw_name} {sw_ver}"), "plist OS string must match sw_vers");
        let uname_r = run_tool("/usr/bin/uname", &["-r"]).trim().to_owned();
        assert_eq!(f.kernel, uname_r, "kern.osrelease must match uname -r");

        // 1c. Swap vs sysctl -n vm.swapusage (with proper unit suffix parsing).
        let sw_text = run_tool("/usr/sbin/sysctl", &["-n", "vm.swapusage"]);
        let parse_swap_field = |key: &str| -> u64 {
            let rest = sw_text.split(key).nth(1).expect("swap field").trim_start_matches([' ', '=']);
            let tok = rest.split_whitespace().next().expect("swap token");
            let split = tok.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(tok.len());
            let val: f64 = tok[..split].parse().unwrap();
            let mul: f64 = match &tok[split..] {
                "B" | "" => 1.0,
                "K" => 1024.0,
                "M" => 1024.0 * 1024.0,
                "G" => 1024.0 * 1024.0 * 1024.0,
                "T" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
                other => panic!("unexpected swap unit suffix {other:?} in {sw_text:?}"),
            };
            (val * mul).round() as u64
        };
        let sysctl_swap_total = parse_swap_field("total");
        let sysctl_swap_used = parse_swap_field("used");
        assert!(
            m.swap_total.abs_diff(sysctl_swap_total) <= 2 * 1024 * 1024,
            "swap_total mismatch: ours={} sysctl={sysctl_swap_total}",
            m.swap_total
        );
        assert!(
            m.swap_used.abs_diff(sysctl_swap_used) <= 64 * 1024 * 1024,
            "swap_used mismatch: ours={} sysctl={sysctl_swap_used}",
            m.swap_used
        );

        // 2. Disk vs /bin/df -k / (container capacity and container-wide used).
        let df_out = run_tool("/bin/df", &["-k", "/"]);
        let df_row: Vec<&str> = df_out.lines().nth(1).expect("df row").split_whitespace().collect();
        let df_total = df_row[1].parse::<u64>().unwrap() * 1024;
        let df_avail = df_row[3].parse::<u64>().unwrap() * 1024;
        let df_container_used = df_total.saturating_sub(df_avail);
        println!(
            "  disk vs df -k /: ours={:.2}/{:.2} GiB df_root={:.2}/{:.2} GiB",
            gib(m.disk_used),
            gib(m.disk_total),
            gib(df_container_used),
            gib(df_total),
        );
        assert!(m.disk_total >= df_total, "disk_total {} < root {}", m.disk_total, df_total);
        // Must not double-count `/` + `/System/Volumes/Data` (which would be >= 2 * df_total on a single-disk Mac).
        assert_ne!(
            m.disk_total,
            df_total * 2,
            "root APFS container appears to be double-counted ({} vs {})",
            m.disk_total,
            df_total
        );
        if m.disk_total == df_total {
            let disk_drift = m.disk_used.abs_diff(df_container_used);
            assert!(disk_drift < 256 * 1024 * 1024, "disk_used drift too large: {disk_drift} bytes");
        }

        // 3. Network 64-bit counters vs /usr/sbin/netstat -ibn (per interface).
        let ns_out = run_tool("/usr/sbin/netstat", &["-ibn"]);
        let ifaces: HashMap<String, (u64, u64)> =
            net_ifaces().into_iter().map(|i| (i.name, (i.rx, i.tx))).collect();
        let mut checked_ifaces = 0usize;
        for line in ns_out.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 || f[0] == "Name" || !f[2].starts_with("<Link#") {
                continue;
            }
            let name = f[0].trim_end_matches('*');
            // Rows with a MAC address have 11 columns; link-only rows (lo0, utun*,
            // gif*, stf*) omit Address and have 10 columns. Indexing from the end
            // handles both layouts: `[..., Ibytes, Opkts, Oerrs, Obytes, Coll]`.
            let (Some(ns_rx), Some(ns_tx)) =
                (f[f.len() - 5].parse::<u64>().ok(), f[f.len() - 2].parse::<u64>().ok())
            else {
                continue;
            };
            let Some(&(our_rx, our_tx)) = ifaces.get(name) else {
                panic!("interface {name} present in netstat -ibn missing from IFMIB_IFALLDATA");
            };
            let rx_drift = our_rx.abs_diff(ns_rx);
            let tx_drift = our_tx.abs_diff(ns_tx);
            assert!(
                rx_drift < 64 * 1024 * 1024 && tx_drift < 64 * 1024 * 1024,
                "{name}: IFMIB=({our_rx},{our_tx}) vs netstat=({ns_rx},{ns_tx})"
            );
            checked_ifaces += 1;
        }
        assert!(checked_ifaces > 0, "expected to crosscheck at least one interface against netstat");
        println!("  net vs netstat -ibn: verified {checked_ifaces} interfaces (exact 64-bit)");

        // 4. Procs vs /bin/ps -ax (catches accidental / sizeof(pid_t) 4x error).
        let ps_out = run_tool("/bin/ps", &["-ax"]);
        let ps_count = ps_out.lines().count().saturating_sub(1) as u32;
        let proc_drift = m.procs.abs_diff(ps_count);
        println!("  procs vs ps -ax: ours={} ps={} drift={}", m.procs, ps_count, proc_drift);
        assert!(proc_drift < 100, "procs drift too large: ours={} ps={}", m.procs, ps_count);

        // 5. SIOCGIFAFLAG_IN6 ioctl smoke check on lo0's ::1.
        // SAFETY: creating an AF_INET6/SOCK_DGRAM socket has no preconditions.
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
        assert!(fd >= 0);
        let guard = OwnedFd(fd);
        let lo_flags = ipv6_addr_flags(guard.0, "lo0", Ipv6Addr::LOCALHOST);
        assert_eq!(lo_flags, Some(0), "SIOCGIFAFLAG_IN6 on lo0 ::1 should succeed with flags=0");
    }

    fn run_tool(program: &str, args: &[&str]) -> String {
        let out = std::process::Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .unwrap_or_else(|e| panic!("failed to run {program}: {e}"));
        assert!(out.status.success(), "{program} exited with {}", out.status);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
