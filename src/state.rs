//! Pure, hardware-free stall detection state machine and report formatter.

use crate::procfs::{CgroupSnapshot, PressureSnapshot, ThreadStat};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const IDLE_WCHANS: &[&str] = &[
    "poll_schedule_timeout.constprop.0",
    "poll_schedule_timeout",
    "ep_poll",
    "do_epoll_wait",
    "futex_do_wait",
    "0",
    "",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub threshold_ms: u64,
    pub poll_ms: u64,
    pub burst_trigger_ms: u64,
    pub burst_interval_ms: u64,
    pub max_burst_samples: usize,
    pub cooldown_sec: u64,
    pub recipient: String,
    pub log_path: PathBuf,
    pub mail_bin: PathBuf,
    pub dry_run: bool,
}

impl Config {
    pub fn default_with_env(user: Option<&str>, home: Option<&str>) -> Self {
        let recipient = user.filter(|s| !s.is_empty()).unwrap_or("mpa").to_owned();
        let home_dir = home
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let log_path = home_dir.join(".local/state/gnome-freeze-watch/watch.log");
        Self {
            threshold_ms: 500,
            poll_ms: 250,
            burst_trigger_ms: 200,
            burst_interval_ms: 50,
            max_burst_samples: 40,
            cooldown_sec: 60,
            recipient,
            log_path,
            mail_bin: PathBuf::from("/usr/bin/mail"),
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerKind {
    DbusPing,
    KmsThread,
    SelfTest,
}

impl TriggerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DbusPing => "dbus-ping",
            Self::KmsThread => "kms-thread",
            Self::SelfTest => "self-test",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CauseHint {
    MemoryCompaction,
    MemoryReclaim,
    ZramSwapIn,
    MainThreadCpu,
    KernelWait(String),
    Unknown,
}

impl CauseHint {
    pub fn as_string(&self) -> String {
        match self {
            Self::MemoryCompaction => "memory-compaction".into(),
            Self::MemoryReclaim => "memory-reclaim".into(),
            Self::ZramSwapIn => "zram-swapin".into(),
            Self::MainThreadCpu => "main-thread-cpu".into(),
            Self::KernelWait(tag) => format!("kernel-wait({tag})"),
            Self::Unknown => "unknown".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BurstSample {
    pub offset_ms: u64,
    pub main: Option<ThreadStat>,
    pub kms: Option<ThreadStat>,
    pub gpu: String,
}

#[derive(Debug, Clone)]
pub struct KmsStuckEvent {
    pub duration_ms: u64,
    pub samples: Vec<BurstSample>,
}

#[derive(Debug, Clone)]
pub struct KmsSample<'a> {
    pub now: Instant,
    pub kms: Option<&'a ThreadStat>,
    pub main: Option<&'a ThreadStat>,
    pub gpu: String,
    pub last_report: Option<Instant>,
}

/// Tracks continuous non-idle/D-state spans on GNOME Shell's `KMS thread`.
#[derive(Debug, Default)]
pub struct KmsStuckTracker {
    stuck_since: Option<Instant>,
    samples: Vec<BurstSample>,
}

impl KmsStuckTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(
        &mut self,
        sample: KmsSample<'_>,
        threshold_ms: u64,
        max_samples: usize,
    ) -> Option<KmsStuckEvent> {
        let Some(kms_st) = sample.kms else {
            self.reset();
            return None;
        };
        let is_stuck = kms_st.state == 'D' || !is_idle_wchan(&kms_st.wchan);
        if !is_stuck {
            self.reset();
            return None;
        }

        let start = *self.stuck_since.get_or_insert(sample.now);
        let offset_ms = sample.now.saturating_duration_since(start).as_millis() as u64;
        if self.samples.len() < max_samples {
            self.samples.push(BurstSample {
                offset_ms,
                main: sample.main.cloned(),
                kms: Some(kms_st.clone()),
                gpu: sample.gpu,
            });
        }

        let recent_report = sample.last_report.is_some_and(|prev| {
            sample.now.saturating_duration_since(prev) <= Duration::from_secs(2)
        });
        if offset_ms >= threshold_ms && !recent_report {
            let samples = std::mem::take(&mut self.samples);
            self.stuck_since = None;
            return Some(KmsStuckEvent {
                duration_ms: offset_ms,
                samples,
            });
        }

        None
    }

    pub fn reset(&mut self) {
        self.stuck_since = None;
        self.samples.clear();
    }
}

/// Enforces minimum intervals between local mail alerts.
#[derive(Debug, Default)]
pub struct CooldownTracker {
    last_sent: Option<Instant>,
}

impl CooldownTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn should_send(&self, now: Instant, cooldown_sec: u64) -> bool {
        match self.last_sent {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= Duration::from_secs(cooldown_sec),
        }
    }

    pub fn record_sent(&mut self, now: Instant) {
        self.last_sent = Some(now);
    }
}

pub fn is_idle_wchan(wchan: &str) -> bool {
    IDLE_WCHANS.contains(&wchan)
}

pub fn scrub_dashes(text: &str) -> String {
    text.replace(['\u{2014}', '\u{2013}'], "-")
}

pub fn infer_cause_hint(
    duration_ms: u64,
    before: Option<&CgroupSnapshot>,
    after: &CgroupSnapshot,
    samples: &[BurstSample],
    clk_tck: u64,
) -> CauseHint {
    if let Some(b) = before {
        let mem_full_delta_us = after
            .mem_psi
            .full_total_us
            .saturating_sub(b.mem_psi.full_total_us);
        let pgsteal_direct_delta = after
            .mem_stat
            .pgsteal_direct
            .saturating_sub(b.mem_stat.pgsteal_direct);
        if mem_full_delta_us >= 150_000 || pgsteal_direct_delta > 0 {
            let compact_stall_delta = after
                .vm_compact
                .compact_stall
                .saturating_sub(b.vm_compact.compact_stall);
            if pgsteal_direct_delta == 0 && compact_stall_delta > 0 {
                return CauseHint::MemoryCompaction;
            }
            return CauseHint::MemoryReclaim;
        }

        let pswpin_delta = after.mem_stat.pswpin.saturating_sub(b.mem_stat.pswpin);
        if pswpin_delta >= 256 {
            return CauseHint::ZramSwapIn;
        }

        if let (Some(main_b), Some(main_a)) = (&b.main_thread, &after.main_thread) {
            let ticks = (main_a.utime + main_a.stime).saturating_sub(main_b.utime + main_b.stime);
            let hz = clk_tck.max(1) as f64;
            let cpu_ms = (ticks as f64 / hz) * 1000.0;
            if duration_ms > 0 && cpu_ms >= 0.6 * (duration_ms as f64) {
                return CauseHint::MainThreadCpu;
            }
        }
    }

    if !samples.is_empty() {
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut total_non_idle = 0usize;
        for sample in samples {
            for (role, st_opt) in [("main", &sample.main), ("kms", &sample.kms)] {
                if let Some(st) = st_opt
                    && (st.state == 'D' || !is_idle_wchan(&st.wchan))
                {
                    let key = format!("{role}:{}:{}", st.state, st.wchan);
                    *counts.entry(key).or_insert(0) += 1;
                    total_non_idle += 1;
                }
            }
        }
        if total_non_idle >= (samples.len() / 2).max(1)
            && let Some((top, _)) = counts.into_iter().max_by_key(|(_, n)| *n)
        {
            return CauseHint::KernelWait(top);
        }
    }

    CauseHint::Unknown
}

pub struct ReportContext<'a> {
    pub timestamp: &'a str,
    pub trigger: TriggerKind,
    pub duration_ms: u64,
    pub pid: Option<u32>,
    pub before: Option<&'a CgroupSnapshot>,
    pub after: &'a CgroupSnapshot,
    pub samples: &'a [BurstSample],
    pub system_psi: &'a (PressureSnapshot, PressureSnapshot, PressureSnapshot),
    pub meminfo_summary: &'a str,
    pub journal_text: &'a str,
    pub clk_tck: u64,
}

pub fn format_report(ctx: &ReportContext<'_>) -> (String, String) {
    let cause = infer_cause_hint(
        ctx.duration_ms,
        ctx.before,
        ctx.after,
        ctx.samples,
        ctx.clk_tck,
    )
    .as_string();
    let pid_text = ctx
        .pid
        .map_or_else(|| "not-found".into(), |p| p.to_string());

    let mut lines = vec![
        format!("Time: {}", ctx.timestamp),
        format!("Trigger: {}", ctx.trigger.as_str()),
        format!("Duration: {} ms", ctx.duration_ms),
        format!("Cause hint: {cause}"),
        format!("gnome-shell PID: {pid_text}"),
        String::new(),
        "=== gnome-shell cgroup deltas ===".into(),
    ];

    if let Some(b) = ctx.before {
        let a = ctx.after;
        let rows = [
            ("pswpin", b.mem_stat.pswpin, a.mem_stat.pswpin),
            ("pswpout", b.mem_stat.pswpout, a.mem_stat.pswpout),
            ("pgmajfault", b.mem_stat.pgmajfault, a.mem_stat.pgmajfault),
            (
                "pgsteal_direct",
                b.mem_stat.pgsteal_direct,
                a.mem_stat.pgsteal_direct,
            ),
            (
                "pgsteal_kswapd",
                b.mem_stat.pgsteal_kswapd,
                a.mem_stat.pgsteal_kswapd,
            ),
            (
                "workingset_refault_anon",
                b.mem_stat.workingset_refault_anon,
                a.mem_stat.workingset_refault_anon,
            ),
            (
                "workingset_refault_file",
                b.mem_stat.workingset_refault_file,
                a.mem_stat.workingset_refault_file,
            ),
        ];
        for (name, bv, av) in rows {
            lines.push(format!("  {name}: +{} (total={av})", av.saturating_sub(bv)));
        }

        let mem_full_ms = a
            .mem_psi
            .full_total_us
            .saturating_sub(b.mem_psi.full_total_us) as f64
            / 1000.0;
        let cpu_some_ms = a
            .cpu_psi
            .some_total_us
            .saturating_sub(b.cpu_psi.some_total_us) as f64
            / 1000.0;
        let io_some_ms = a
            .io_psi
            .some_total_us
            .saturating_sub(b.io_psi.some_total_us) as f64
            / 1000.0;
        lines.push(format!(
            "  PSI deltas: mem_full=+{mem_full_ms:.1}ms cpu_some=+{cpu_some_ms:.1}ms io_some=+{io_some_ms:.1}ms"
        ));

        let hz = ctx.clk_tck.max(1) as f64;
        for (role, tb, ta) in [
            ("main", &b.main_thread, &a.main_thread),
            ("kms", &b.kms_thread, &a.kms_thread),
        ] {
            if let (Some(tb), Some(ta)) = (tb, ta) {
                let cpu_ms = (ta.utime + ta.stime).saturating_sub(tb.utime + tb.stime) as f64
                    * (1000.0 / hz);
                let dmaj = ta.majflt.saturating_sub(tb.majflt);
                lines.push(format!(
                    "  thread[{role}]: cpu=+{cpu_ms:.0}ms majflt=+{dmaj} end_state={} wchan={} psr={}",
                    ta.state, ta.wchan, ta.psr
                ));
            }
        }
    } else {
        lines.push("  (no baseline snapshot yet)".into());
    }

    lines.push(format!(
        "  memory.current={} swap.current={} memory.min={} memory.low={}",
        fmt_opt_u64(ctx.after.memory_current),
        fmt_opt_u64(ctx.after.swap_current),
        fmt_opt_u64(ctx.after.memory_min),
        fmt_opt_u64(ctx.after.memory_low),
    ));
    lines.push(String::new());
    lines.push("=== VM compaction & fragmentation ===".into());
    if let Some(b) = ctx.before {
        let a = ctx.after;
        let alloc_b = b
            .vm_compact
            .allocstall_normal
            .saturating_add(b.vm_compact.allocstall_movable);
        let alloc_a = a
            .vm_compact
            .allocstall_normal
            .saturating_add(a.vm_compact.allocstall_movable);
        lines.push(format!(
            "  compact_stall: +{} (total={}) compact_fail: +{} (total={}) allocstall: +{}",
            a.vm_compact
                .compact_stall
                .saturating_sub(b.vm_compact.compact_stall),
            a.vm_compact.compact_stall,
            a.vm_compact
                .compact_fail
                .saturating_sub(b.vm_compact.compact_fail),
            a.vm_compact.compact_fail,
            alloc_a.saturating_sub(alloc_b),
        ));
    } else {
        let a = ctx.after;
        let alloc_a = a
            .vm_compact
            .allocstall_normal
            .saturating_add(a.vm_compact.allocstall_movable);
        lines.push(format!(
            "  compact_stall: total={} compact_fail: total={} allocstall: total={}",
            a.vm_compact.compact_stall, a.vm_compact.compact_fail, alloc_a
        ));
    }
    lines.push(format!(
        "  buddyinfo Normal order 8/9/10: {}/{}/{} (DMA32: {}/{}/{})",
        ctx.after.buddy.normal_o8,
        ctx.after.buddy.normal_o9,
        ctx.after.buddy.normal_o10,
        ctx.after.buddy.dma32_o8,
        ctx.after.buddy.dma32_o9,
        ctx.after.buddy.dma32_o10,
    ));
    lines.push(String::new());
    lines.push(format!("=== Burst samples ({}) ===", ctx.samples.len()));
    for s in ctx.samples {
        lines.push(format!(
            "  +{:5}ms main={} kms={} {}",
            s.offset_ms,
            fmt_thread_sample(s.main.as_ref()),
            fmt_thread_sample(s.kms.as_ref()),
            s.gpu
        ));
    }

    let (sys_cpu, sys_io, sys_mem) = ctx.system_psi;
    lines.extend([
        String::new(),
        "=== System PSI ===".into(),
        format!("cpu: {}", sys_cpu.raw),
        format!("io: {}", sys_io.raw),
        format!("memory: {}", sys_mem.raw),
        String::new(),
        "=== /proc/meminfo ===".into(),
        ctx.meminfo_summary.to_owned(),
        String::new(),
        "=== Recent journalctl (last 20s) ===".into(),
        ctx.journal_text.to_owned(),
        String::new(),
    ]);

    let subject = scrub_dashes(&format!("[x] GNOME stall {}ms ({cause})", ctx.duration_ms));
    let body = scrub_dashes(&lines.join("\n"));
    (subject, body)
}

fn fmt_opt_u64(val: Option<u64>) -> String {
    val.map_or_else(|| "?".into(), |v| v.to_string())
}

fn fmt_thread_sample(st: Option<&ThreadStat>) -> String {
    match st {
        Some(t) => format!("{}/cpu{}/{}", t.state, t.psr, t.wchan),
        None => "?/cpu?/?".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_thread(state: char, utime: u64, stime: u64, wchan: &str) -> ThreadStat {
        ThreadStat {
            state,
            majflt: 0,
            utime,
            stime,
            psr: 1,
            wchan: wchan.into(),
        }
    }

    #[test]
    fn infers_all_cause_hints() {
        let before = CgroupSnapshot {
            main_thread: Some(mk_thread('S', 100, 20, "poll_schedule_timeout.constprop.0")),
            ..Default::default()
        };

        // 1. Memory reclaim vs memory compaction
        let mut after_mem = before.clone();
        after_mem.mem_psi.full_total_us = 200_000;
        assert_eq!(
            infer_cause_hint(900, Some(&before), &after_mem, &[], 100),
            CauseHint::MemoryReclaim
        );

        let mut after_compact = after_mem.clone();
        after_compact.vm_compact.compact_stall = 3;
        assert_eq!(
            infer_cause_hint(900, Some(&before), &after_compact, &[], 100),
            CauseHint::MemoryCompaction
        );

        // 2. Zram swap-in
        let mut after_swap = before.clone();
        after_swap.mem_stat.pswpin = 300;
        assert_eq!(
            infer_cause_hint(900, Some(&before), &after_swap, &[], 100),
            CauseHint::ZramSwapIn
        );

        // 3. Main-thread CPU (>= 60% of 1000ms = 600ms -> 60 ticks @ 100 Hz)
        let mut after_cpu = before.clone();
        after_cpu.main_thread = Some(mk_thread('R', 165, 25, "0"));
        assert_eq!(
            infer_cause_hint(1000, Some(&before), &after_cpu, &[], 100),
            CauseHint::MainThreadCpu
        );

        // 4. Kernel wait on KMS thread
        let samples = vec![
            BurstSample {
                offset_ms: 250,
                main: Some(mk_thread('S', 100, 20, "poll_schedule_timeout.constprop.0")),
                kms: Some(mk_thread('D', 10, 5, "xe_gt_wait")),
                gpu: "gt0:1200/1200MHz(gt-c0)".into(),
            },
            BurstSample {
                offset_ms: 300,
                main: Some(mk_thread('S', 100, 20, "poll_schedule_timeout.constprop.0")),
                kms: Some(mk_thread('D', 10, 5, "xe_gt_wait")),
                gpu: "gt0:1200/1200MHz(gt-c0)".into(),
            },
        ];
        assert_eq!(
            infer_cause_hint(700, Some(&before), &before, &samples, 100),
            CauseHint::KernelWait("kms:D:xe_gt_wait".into())
        );

        // 5. Unknown
        assert_eq!(
            infer_cause_hint(700, Some(&before), &before, &[], 100),
            CauseHint::Unknown
        );
    }

    #[test]
    fn kms_tracker_ignores_short_blips_and_triggers_on_threshold() {
        let mut tracker = KmsStuckTracker::new();
        let t0 = Instant::now();
        let stuck = mk_thread('D', 10, 0, "drm_wait_vblank");
        let idle = mk_thread('S', 10, 0, "poll_schedule_timeout.constprop.0");

        assert!(
            tracker
                .update(
                    KmsSample {
                        now: t0,
                        kms: Some(&stuck),
                        main: None,
                        gpu: "gt0".into(),
                        last_report: None,
                    },
                    500,
                    40,
                )
                .is_none()
        );
        assert!(
            tracker
                .update(
                    KmsSample {
                        now: t0 + Duration::from_millis(250),
                        kms: Some(&stuck),
                        main: None,
                        gpu: "gt0".into(),
                        last_report: None,
                    },
                    500,
                    40,
                )
                .is_none()
        );
        // Idle resets streak
        assert!(
            tracker
                .update(
                    KmsSample {
                        now: t0 + Duration::from_millis(300),
                        kms: Some(&idle),
                        main: None,
                        gpu: "gt0".into(),
                        last_report: None,
                    },
                    500,
                    40,
                )
                .is_none()
        );

        let t1 = t0 + Duration::from_secs(5);
        assert!(
            tracker
                .update(
                    KmsSample {
                        now: t1,
                        kms: Some(&stuck),
                        main: None,
                        gpu: "gt0".into(),
                        last_report: None,
                    },
                    500,
                    40,
                )
                .is_none()
        );
        // Suppressed if report just occurred within 2s
        assert!(
            tracker
                .update(
                    KmsSample {
                        now: t1 + Duration::from_millis(600),
                        kms: Some(&stuck),
                        main: None,
                        gpu: "gt0".into(),
                        last_report: Some(t1),
                    },
                    500,
                    40,
                )
                .is_none()
        );
        // Triggers once recent_report window passes
        let ev = tracker
            .update(
                KmsSample {
                    now: t1 + Duration::from_millis(2500),
                    kms: Some(&stuck),
                    main: None,
                    gpu: "gt0".into(),
                    last_report: Some(t1),
                },
                500,
                40,
            )
            .expect("must emit kms stuck event");
        assert_eq!(ev.duration_ms, 2500);
        assert_eq!(ev.samples.len(), 3);
    }

    #[test]
    fn cooldown_and_dash_scrubbing_and_report_formatting_work() {
        let mut cd = CooldownTracker::new();
        let t0 = Instant::now();
        assert!(cd.should_send(t0, 60));
        cd.record_sent(t0);
        assert!(!cd.should_send(t0 + Duration::from_secs(30), 60));
        assert!(cd.should_send(t0 + Duration::from_secs(60), 60));

        assert_eq!(scrub_dashes("a \u{2014} b \u{2013} c"), "a - b - c");

        let mut before = CgroupSnapshot::default();
        before.mem_stat.pswpin = 100;
        before.vm_compact.compact_stall = 10;
        let mut after = before.clone();
        after.mem_stat.pswpin = 400;
        after.vm_compact.compact_stall = 14;
        after.buddy.normal_o8 = 5;
        after.buddy.normal_o9 = 2;
        after.buddy.normal_o10 = 1;
        after.memory_min = Some(209_715_200);
        after.memory_low = Some(536_870_912);
        let psi = (
            PressureSnapshot::default(),
            PressureSnapshot::default(),
            PressureSnapshot::default(),
        );
        let (subj, body) = format_report(&ReportContext {
            timestamp: "2026-12-12T22:40:00+02:00",
            trigger: TriggerKind::SelfTest,
            duration_ms: 1234,
            pid: Some(3644),
            before: Some(&before),
            after: &after,
            samples: &[],
            system_psi: &psi,
            meminfo_summary: "MemTotal: 32000000 kB",
            journal_text: "em \u{2014} en \u{2013} test",
            clk_tck: 100,
        });
        assert_eq!(subj, "[x] GNOME stall 1234ms (zram-swapin)");
        assert!(!body.contains('\u{2014}'));
        assert!(!body.contains('\u{2013}'));
        assert!(body.contains("pswpin: +300 (total=400)"));
        assert!(body.contains("memory.min=209715200 memory.low=536870912"));
        assert!(body.contains("compact_stall: +4 (total=14)"));
        assert!(body.contains("buddyinfo Normal order 8/9/10: 5/2/1"));
    }
}
