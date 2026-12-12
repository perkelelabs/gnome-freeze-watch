//! `/proc`, `/sys`, and `journalctl` readers with pure parsers for unit testing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadStat {
    pub state: char,
    pub majflt: u64,
    pub utime: u64,
    pub stime: u64,
    pub psr: u32,
    pub wchan: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PressureSnapshot {
    pub some_total_us: u64,
    pub full_total_us: u64,
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupMemStat {
    pub pswpin: u64,
    pub pswpout: u64,
    pub pgmajfault: u64,
    pub pgsteal_direct: u64,
    pub pgsteal_kswapd: u64,
    pub workingset_refault_anon: u64,
    pub workingset_refault_file: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmCompactStat {
    pub compact_stall: u64,
    pub compact_fail: u64,
    pub compact_success: u64,
    pub allocstall_normal: u64,
    pub allocstall_movable: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuddyHighOrders {
    pub normal_o8: u64,
    pub normal_o9: u64,
    pub normal_o10: u64,
    pub dma32_o8: u64,
    pub dma32_o9: u64,
    pub dma32_o10: u64,
}

#[derive(Debug, Clone, Default)]
pub struct CgroupSnapshot {
    pub cgroup_rel: Option<String>,
    pub memory_current: Option<u64>,
    pub swap_current: Option<u64>,
    pub memory_min: Option<u64>,
    pub memory_low: Option<u64>,
    pub mem_stat: CgroupMemStat,
    pub mem_psi: PressureSnapshot,
    pub cpu_psi: PressureSnapshot,
    pub io_psi: PressureSnapshot,
    pub main_thread: Option<ThreadStat>,
    pub kms_thread: Option<ThreadStat>,
    pub vm_compact: VmCompactStat,
    pub buddy: BuddyHighOrders,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadTids {
    pub main: u32,
    pub kms: Option<u32>,
    pub input: Option<u32>,
}

/// Parses `/proc/<pid>/task/<tid>/stat` using `rfind(')')` so spaces in `comm` are safe.
pub fn parse_proc_stat(raw: &str, wchan: String) -> Option<ThreadStat> {
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After "(comm) ": [0]=state, [9]=majflt, [11]=utime, [12]=stime, [36]=processor
    if fields.len() < 37 {
        return None;
    }
    let state = fields[0].chars().next()?;
    let majflt = fields[9].parse().ok()?;
    let utime = fields[11].parse().ok()?;
    let stime = fields[12].parse().ok()?;
    let psr = fields[36].parse().ok()?;
    Some(ThreadStat {
        state,
        majflt,
        utime,
        stime,
        psr,
        wchan,
    })
}

/// Parses Linux PSI `some ... total=<us>` and `full ... total=<us>` lines.
pub fn parse_pressure(raw: &str) -> PressureSnapshot {
    let trimmed = raw.trim().to_owned();
    let mut snap = PressureSnapshot {
        some_total_us: 0,
        full_total_us: 0,
        raw: trimmed.clone(),
    };
    for line in trimmed.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        for kv in parts {
            if let Some(val_str) = kv.strip_prefix("total=")
                && let Ok(val) = val_str.parse::<u64>()
            {
                match kind {
                    "some" => snap.some_total_us = val,
                    "full" => snap.full_total_us = val,
                    _ => {}
                }
            }
        }
    }
    snap
}

/// Parses selected counters from cgroup v2 `memory.stat`.
pub fn parse_cgroup_mem_stat(raw: &str) -> CgroupMemStat {
    let mut stat = CgroupMemStat::default();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(val_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "pswpin" => stat.pswpin = val,
            "pswpout" => stat.pswpout = val,
            "pgmajfault" => stat.pgmajfault = val,
            "pgsteal_direct" => stat.pgsteal_direct = val,
            "pgsteal_kswapd" => stat.pgsteal_kswapd = val,
            "workingset_refault_anon" => stat.workingset_refault_anon = val,
            "workingset_refault_file" => stat.workingset_refault_file = val,
            _ => {}
        }
    }
    stat
}

/// Filters `/proc/meminfo` down to key memory and swap lines.
pub fn parse_meminfo_summary(raw: &str) -> String {
    const PREFIXES: &[&str] = &[
        "MemTotal:",
        "MemAvailable:",
        "SwapTotal:",
        "SwapFree:",
        "Dirty:",
        "Writeback:",
    ];
    raw.lines()
        .filter(|line| PREFIXES.iter().any(|p| line.starts_with(p)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Parses real UID from `/proc/<pid>/status`.
pub fn parse_uid_from_status(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Extracts the cgroup v2 unified hierarchy relative path from `/proc/<pid>/cgroup`.
pub fn parse_cgroup_v2_path(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            let trimmed = path.trim();
            if trimmed.starts_with('/') {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Parses compaction and allocstall counters from `/proc/vmstat`.
pub fn parse_vmstat_compaction(raw: &str) -> VmCompactStat {
    let mut stat = VmCompactStat::default();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(val_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "compact_stall" => stat.compact_stall = val,
            "compact_fail" => stat.compact_fail = val,
            "compact_success" => stat.compact_success = val,
            "allocstall_normal" => stat.allocstall_normal = val,
            "allocstall_movable" => stat.allocstall_movable = val,
            _ => {}
        }
    }
    stat
}

/// Parses order 8, 9, and 10 free block counts for Normal and DMA32 from `/proc/buddyinfo`.
pub fn parse_buddyinfo_high_orders(raw: &str) -> BuddyHighOrders {
    let mut buddy = BuddyHighOrders::default();
    for line in raw.lines() {
        let Some((_, rest)) = line.split_once("zone") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        // tokens[0] is zone name (e.g. "Normal", "DMA32"); indices 1..=11 are orders 0..=10.
        if tokens.len() < 12 {
            continue;
        }
        let Ok(o8) = tokens[9].parse::<u64>() else {
            continue;
        };
        let Ok(o9) = tokens[10].parse::<u64>() else {
            continue;
        };
        let Ok(o10) = tokens[11].parse::<u64>() else {
            continue;
        };
        match tokens[0] {
            "Normal" => {
                buddy.normal_o8 += o8;
                buddy.normal_o9 += o9;
                buddy.normal_o10 += o10;
            }
            "DMA32" => {
                buddy.dma32_o8 += o8;
                buddy.dma32_o9 += o9;
                buddy.dma32_o10 += o10;
            }
            _ => {}
        }
    }
    buddy
}

pub fn current_uid() -> u32 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_uid_from_status(&s))
        .unwrap_or(1000)
}

pub fn clk_tck() -> u64 {
    static CLK_TCK: OnceLock<u64> = OnceLock::new();
    *CLK_TCK.get_or_init(|| {
        Command::new("getconf")
            .arg("CLK_TCK")
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8_lossy(&out.stdout).trim().parse().ok())
            .filter(|&v| v > 0)
            .unwrap_or(100)
    })
}

pub fn find_gnome_shell_pid() -> Option<u32> {
    let entries = fs::read_dir("/proc").ok()?;
    let mut best: Option<u32> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let Ok(comm) = fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if comm.trim() == "gnome-shell" && best.is_none_or(|b| pid < b) {
            best = Some(pid);
        }
    }
    best
}

pub fn find_thread_tids(pid: u32) -> ThreadTids {
    let mut tids = ThreadTids {
        main: pid,
        kms: None,
        input: None,
    };
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return tids;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(tid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(comm) = fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        match comm.trim() {
            "KMS thread" => tids.kms = Some(tid),
            c if c.starts_with("Mutter Input") => tids.input = Some(tid),
            _ => {}
        }
    }
    tids
}

pub fn read_thread_stat(pid: u32, tid: u32) -> Option<ThreadStat> {
    let stat_raw = fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).ok()?;
    let wchan = fs::read_to_string(format!("/proc/{pid}/task/{tid}/wchan"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "?".into());
    parse_proc_stat(&stat_raw, wchan)
}

pub fn gnome_shell_cgroup_dir(pid: u32) -> Option<(String, PathBuf)> {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel = parse_cgroup_v2_path(&raw)?;
    let trimmed = rel.trim_start_matches('/');
    let full = Path::new("/sys/fs/cgroup").join(trimmed);
    Some((rel, full))
}

pub fn read_cgroup_snapshot(pid: Option<u32>) -> CgroupSnapshot {
    let mut snap = CgroupSnapshot::default();
    let Some(pid) = pid else {
        return snap;
    };

    if let Some((rel, cg_dir)) = gnome_shell_cgroup_dir(pid) {
        snap.cgroup_rel = Some(rel);
        snap.memory_current = read_u64(&cg_dir.join("memory.current"));
        snap.swap_current = read_u64(&cg_dir.join("memory.swap.current"));
        snap.memory_min = read_u64(&cg_dir.join("memory.min"));
        snap.memory_low = read_u64(&cg_dir.join("memory.low"));
        if let Ok(raw) = fs::read_to_string(cg_dir.join("memory.stat")) {
            snap.mem_stat = parse_cgroup_mem_stat(&raw);
        }
        if let Ok(raw) = fs::read_to_string(cg_dir.join("memory.pressure")) {
            snap.mem_psi = parse_pressure(&raw);
        }
        if let Ok(raw) = fs::read_to_string(cg_dir.join("cpu.pressure")) {
            snap.cpu_psi = parse_pressure(&raw);
        }
        if let Ok(raw) = fs::read_to_string(cg_dir.join("io.pressure")) {
            snap.io_psi = parse_pressure(&raw);
        }
    }

    let tids = find_thread_tids(pid);
    snap.main_thread = read_thread_stat(pid, tids.main);
    snap.kms_thread = tids.kms.and_then(|tid| read_thread_stat(pid, tid));
    if let Ok(raw) = fs::read_to_string("/proc/vmstat") {
        snap.vm_compact = parse_vmstat_compaction(&raw);
    }
    if let Ok(raw) = fs::read_to_string("/proc/buddyinfo") {
        snap.buddy = parse_buddyinfo_high_orders(&raw);
    }
    snap
}

pub fn read_thp_defrag() -> String {
    let Ok(raw) = fs::read_to_string("/sys/kernel/mm/transparent_hugepage/defrag") else {
        return "n/a".into();
    };
    for tok in raw.split_whitespace() {
        if let Some(inner) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
            && !inner.is_empty()
        {
            return inner.to_owned();
        }
    }
    raw.trim().to_owned()
}

pub fn read_gpu_sample() -> String {
    let mut parts = Vec::new();
    let Ok(cards) = fs::read_dir("/sys/class/drm") else {
        return "n/a".into();
    };
    let mut card_dirs: Vec<PathBuf> = cards
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("card") && !n.contains('-'))
        })
        .collect();
    card_dirs.sort();

    for card in card_dirs {
        let dev = card.join("device");
        let Ok(tiles) = fs::read_dir(&dev) else {
            continue;
        };
        let mut tile_dirs: Vec<PathBuf> = tiles
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("tile"))
            })
            .collect();
        tile_dirs.sort();

        for tile in tile_dirs {
            let Ok(gts) = fs::read_dir(&tile) else {
                continue;
            };
            let mut gt_dirs: Vec<PathBuf> = gts
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("gt"))
                })
                .collect();
            gt_dirs.sort();

            for gt in gt_dirs {
                let name = gt.file_name().and_then(|n| n.to_str()).unwrap_or("gt");
                let act = read_trimmed(&gt.join("freq0/act_freq")).unwrap_or_else(|| "?".into());
                let cur = read_trimmed(&gt.join("freq0/cur_freq")).unwrap_or_else(|| "?".into());
                let idle =
                    read_trimmed(&gt.join("gtidle/idle_status")).unwrap_or_else(|| "?".into());
                parts.push(format!("{name}:{act}/{cur}MHz({idle})"));
            }
        }
    }

    if parts.is_empty() {
        "n/a".into()
    } else {
        parts.join(" ")
    }
}

pub fn read_system_psi() -> (PressureSnapshot, PressureSnapshot, PressureSnapshot) {
    let cpu = fs::read_to_string("/proc/pressure/cpu")
        .map(|s| parse_pressure(&s))
        .unwrap_or_default();
    let io = fs::read_to_string("/proc/pressure/io")
        .map(|s| parse_pressure(&s))
        .unwrap_or_default();
    let mem = fs::read_to_string("/proc/pressure/memory")
        .map(|s| parse_pressure(&s))
        .unwrap_or_default();
    (cpu, io, mem)
}

pub fn read_meminfo_summary() -> String {
    fs::read_to_string("/proc/meminfo")
        .map(|s| parse_meminfo_summary(&s))
        .unwrap_or_else(|_| "(unavailable)".into())
}

pub fn read_recent_journal() -> String {
    const QUERIES: &[(&str, &[&str])] = &[
        (
            "kernel",
            &["-k", "--since", "20 seconds ago", "--no-pager", "-n", "25"],
        ),
        (
            "gnome-shell",
            &[
                "_COMM=gnome-shell",
                "--since",
                "20 seconds ago",
                "--no-pager",
                "-n",
                "25",
            ],
        ),
        (
            "lapmode",
            &[
                "-u",
                "lapmode.service",
                "--since",
                "20 seconds ago",
                "--no-pager",
                "-n",
                "25",
            ],
        ),
    ];

    let mut sections = Vec::with_capacity(QUERIES.len());
    for &(label, args) in QUERIES {
        let body = match Command::new("journalctl").args(args).output() {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if text.is_empty() {
                    "(no entries)".into()
                } else {
                    text
                }
            }
            Err(err) => format!("(journalctl error: {err})"),
        };
        sections.push(format!("[{label}]\n{body}"));
    }
    sections.join("\n\n")
}

pub fn local_timestamp_iso() -> String {
    if let Ok(out) = Command::new("date").arg("-Iseconds").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !s.is_empty() {
            return s;
        }
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn read_u64(path: &Path) -> Option<u64> {
    read_trimmed(path)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_with_spaces_in_comm() {
        let mut fields = vec!["0"; 40];
        fields[0] = "S";
        fields[9] = "12";
        fields[11] = "345";
        fields[12] = "67";
        fields[36] = "2";
        let raw = format!("3682 (KMS thread (1)) {}", fields.join(" "));
        let parsed = parse_proc_stat(&raw, "poll_schedule_timeout.constprop.0".into()).unwrap();
        assert_eq!(parsed.state, 'S');
        assert_eq!(parsed.majflt, 12);
        assert_eq!(parsed.utime, 345);
        assert_eq!(parsed.stime, 67);
        assert_eq!(parsed.psr, 2);
        assert_eq!(parsed.wchan, "poll_schedule_timeout.constprop.0");
    }

    #[test]
    fn parses_pressure_and_cgroup_mem_stat() {
        let psi = "some avg10=0.01 avg60=0.02 avg300=0.00 total=6402360\nfull avg10=0.01 avg60=0.02 avg300=0.00 total=6401395\n";
        let p = parse_pressure(psi);
        assert_eq!(p.some_total_us, 6_402_360);
        assert_eq!(p.full_total_us, 6_401_395);

        let stat = parse_cgroup_mem_stat(
            "anon 98590720\npswpin 15538\npswpout 41830\npgmajfault 16431\npgsteal_direct 18755\npgsteal_kswapd 109070\nworkingset_refault_anon 15830\nworkingset_refault_file 23691\n",
        );
        assert_eq!(stat.pswpin, 15538);
        assert_eq!(stat.pswpout, 41830);
        assert_eq!(stat.pgmajfault, 16431);
        assert_eq!(stat.pgsteal_direct, 18755);
        assert_eq!(stat.pgsteal_kswapd, 109070);
        assert_eq!(stat.workingset_refault_anon, 15830);
        assert_eq!(stat.workingset_refault_file, 23691);
    }

    #[test]
    fn parses_uid_cgroup_v2_and_meminfo() {
        let status = "Name:\tgnome-shell\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_uid_from_status(status), Some(1000));

        let cg = "0::/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@user.service\n";
        assert_eq!(
            parse_cgroup_v2_path(cg).as_deref(),
            Some(
                "/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@user.service"
            )
        );

        let meminfo = "MemTotal:       32338432 kB\nMemFree:         4800000 kB\nMemAvailable:   11000000 kB\nSwapTotal:      40726524 kB\nSwapFree:       29658400 kB\nDirty:               120 kB\nWriteback:             0 kB\n";
        let summary = parse_meminfo_summary(meminfo);
        assert!(summary.contains("MemTotal:"));
        assert!(summary.contains("MemAvailable:"));
        assert!(!summary.contains("MemFree:"));
    }

    #[test]
    fn parses_vmstat_compaction_and_buddyinfo_high_orders() {
        let vmstat = "\
compact_stall 22965
compact_fail 9514
compact_success 13451
allocstall_normal 33868
allocstall_movable 31315
";
        let c = parse_vmstat_compaction(vmstat);
        assert_eq!(c.compact_stall, 22965);
        assert_eq!(c.compact_fail, 9514);
        assert_eq!(c.compact_success, 13451);
        assert_eq!(c.allocstall_normal, 33868);
        assert_eq!(c.allocstall_movable, 31315);

        let buddy = "\
Node 0, zone      DMA      1      0      0      0      0      1      1      1      0      1      2 
Node 0, zone    DMA32    575    839    650    660    459    342    250     22     48      2      0 
Node 0, zone   Normal  10109   3265    792   1194    500    923   3765    561    770     27      0 
";
        let b = parse_buddyinfo_high_orders(buddy);
        assert_eq!(b.dma32_o8, 48);
        assert_eq!(b.dma32_o9, 2);
        assert_eq!(b.dma32_o10, 0);
        assert_eq!(b.normal_o8, 770);
        assert_eq!(b.normal_o9, 27);
        assert_eq!(b.normal_o10, 0);
    }
}
