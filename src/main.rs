mod dbus;
mod mail;
mod procfs;
mod state;

use crate::dbus::SessionBus;
use crate::mail::{append_log, send_local_mail};
use crate::procfs::{
    CgroupSnapshot, clk_tck, current_uid, find_gnome_shell_pid, find_thread_tids,
    local_timestamp_iso, read_cgroup_snapshot, read_gpu_sample, read_meminfo_summary,
    read_recent_journal, read_system_psi, read_thp_defrag, read_thread_stat,
};
use crate::state::{
    BurstSample, Config, CooldownTracker, KmsSample, KmsStuckTracker, ReportContext, TriggerKind,
    format_report, scrub_dashes,
};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
enum CommandAction {
    Run(Config),
    Status(Config),
    TestMail { config: Config, send_live: bool },
    Help,
    Version,
}

#[derive(Debug)]
struct SharedState {
    pid: Option<u32>,
    baseline: CgroupSnapshot,
    ping_start: Option<Instant>,
    burst_samples: Vec<BurstSample>,
    last_report: Option<Instant>,
    cooldown: CooldownTracker,
}

fn default_config() -> Config {
    Config::default_with_env(
        env::var("USER").ok().as_deref(),
        env::var("HOME").ok().as_deref(),
    )
}

fn parse_args(args: &[String]) -> Result<CommandAction, String> {
    let mut cfg = default_config();
    let mut iter = args.iter().skip(1);
    let Some(first) = iter.next() else {
        return Ok(CommandAction::Run(cfg));
    };

    match first.as_str() {
        "-h" | "--help" | "help" => Ok(CommandAction::Help),
        "-V" | "--version" => Ok(CommandAction::Version),
        "status" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument for status: {extra}"));
            }
            Ok(CommandAction::Status(cfg))
        }
        "test-mail" => {
            let mut send_live = true;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--dry-run" => send_live = false,
                    "--to" => {
                        cfg.recipient = iter
                            .next()
                            .ok_or_else(|| "missing value after --to".to_owned())?
                            .clone();
                    }
                    "-h" | "--help" => return Ok(CommandAction::Help),
                    other => return Err(format!("unknown option for test-mail: {other}")),
                }
            }
            Ok(CommandAction::TestMail {
                config: cfg,
                send_live,
            })
        }
        "run" => {
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--threshold-ms" => {
                        cfg.threshold_ms = parse_u64_arg(&mut iter, "--threshold-ms")?;
                    }
                    "--poll-ms" => {
                        cfg.poll_ms = parse_u64_arg(&mut iter, "--poll-ms")?.max(50);
                    }
                    "--cooldown" => {
                        cfg.cooldown_sec = parse_u64_arg(&mut iter, "--cooldown")?;
                    }
                    "--to" => {
                        cfg.recipient = iter
                            .next()
                            .ok_or_else(|| "missing value after --to".to_owned())?
                            .clone();
                    }
                    "--log" => {
                        cfg.log_path = PathBuf::from(
                            iter.next()
                                .ok_or_else(|| "missing value after --log".to_owned())?,
                        );
                    }
                    "--dry-run" => cfg.dry_run = true,
                    "-h" | "--help" => return Ok(CommandAction::Help),
                    other => return Err(format!("unknown option for run: {other}")),
                }
            }
            Ok(CommandAction::Run(cfg))
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn parse_u64_arg<'a, I>(iter: &mut I, flag: &str) -> Result<u64, String>
where
    I: Iterator<Item = &'a String>,
{
    let raw = iter
        .next()
        .ok_or_else(|| format!("missing value after {flag}"))?;
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: {raw}"))
}

fn print_help() {
    println!(
        "\
gnome-freeze-watch {}
Watch GNOME Shell D-Bus responsiveness and KMS thread wait state, and send local mail on stalls.

Usage:
  gnome-freeze-watch run [OPTIONS]
  gnome-freeze-watch status
  gnome-freeze-watch test-mail [--dry-run] [--to USER]

Options (run):
  --threshold-ms N   Stall threshold in milliseconds (default: 500)
  --poll-ms N        D-Bus ping poll interval in milliseconds (default: 250)
  --cooldown N       Minimum seconds between emails (default: 60)
  --to USER          Local mail recipient (default: $USER or mpa)
  --log PATH         Log path (default: ~/.local/state/gnome-freeze-watch/watch.log)
  --dry-run          Log reports without sending mail
  -h, --help         Show this help
  -V, --version      Show version",
        env!("CARGO_PKG_VERSION")
    );
}

fn log_line(cfg: &Config, msg: &str) {
    let line = scrub_dashes(&format!("[{}] {msg}\n", local_timestamp_iso()));
    if let Err(err) = append_log(&cfg.log_path, &line) {
        eprintln!("failed to write {}: {err}", cfg.log_path.display());
    }
}

fn emit_stall(
    cfg: &Config,
    shared: &Arc<Mutex<SharedState>>,
    trigger: TriggerKind,
    duration_ms: u64,
    before: Option<CgroupSnapshot>,
    samples: Vec<BurstSample>,
) {
    let (pid, after) = {
        let mut guard = shared.lock().expect("shared state lock poisoned");
        let pid = find_gnome_shell_pid();
        guard.pid = pid;
        let after = read_cgroup_snapshot(pid);
        guard.last_report = Some(Instant::now());
        guard.baseline = after.clone();
        (pid, after)
    };

    let system_psi = read_system_psi();
    let meminfo_summary = read_meminfo_summary();
    let journal_text = read_recent_journal();
    let timestamp = local_timestamp_iso();
    let (subject, body) = format_report(&ReportContext {
        timestamp: &timestamp,
        trigger,
        duration_ms,
        pid,
        before: before.as_ref(),
        after: &after,
        samples: &samples,
        system_psi: &system_psi,
        meminfo_summary: &meminfo_summary,
        journal_text: &journal_text,
        clk_tck: clk_tck(),
    });

    let sep = "=".repeat(72);
    let log_entry = format!("\n{sep}\nSUBJECT: {subject}\n{body}\n");
    if let Err(err) = append_log(&cfg.log_path, &log_entry) {
        eprintln!("failed writing stall log: {err}");
    }

    if cfg.dry_run {
        log_line(cfg, &format!("dry-run suppressed mail: {subject}"));
        return;
    }

    let now = Instant::now();
    let should_send = {
        let mut guard = shared.lock().expect("shared state lock poisoned");
        if guard.cooldown.should_send(now, cfg.cooldown_sec) {
            guard.cooldown.record_sent(now);
            true
        } else {
            false
        }
    };

    if !should_send {
        log_line(
            cfg,
            &format!(
                "suppressed mail during cooldown ({}s): {subject}",
                cfg.cooldown_sec
            ),
        );
        return;
    }

    match send_local_mail(&cfg.mail_bin, &cfg.recipient, &subject, &body) {
        Ok(()) => log_line(
            cfg,
            &format!("emailed via local mail to {}: {subject}", cfg.recipient),
        ),
        Err(err) => log_line(cfg, &format!("local mail failed: {err}")),
    }
}

fn run_daemon(cfg: Config) -> ExitCode {
    let initial_pid = find_gnome_shell_pid();
    let initial_snap = read_cgroup_snapshot(initial_pid);
    log_line(
        &cfg,
        &format!(
            "started watching gnome-shell (pid={}, threshold={}ms, poll={}ms, cooldown={}s, to={}, dry_run={})",
            initial_pid.map_or_else(|| "none".into(), |p| p.to_string()),
            cfg.threshold_ms,
            cfg.poll_ms,
            cfg.cooldown_sec,
            cfg.recipient,
            cfg.dry_run
        ),
    );

    let shared = Arc::new(Mutex::new(SharedState {
        pid: initial_pid,
        baseline: initial_snap,
        ping_start: None,
        burst_samples: Vec::new(),
        last_report: None,
        cooldown: CooldownTracker::new(),
    }));
    let stop = Arc::new(AtomicBool::new(false));

    let sampler_cfg = cfg.clone();
    let sampler_shared = Arc::clone(&shared);
    let sampler_stop = Arc::clone(&stop);
    let sampler_handle = thread::Builder::new()
        .name("sampler".into())
        .spawn(move || sampler_loop(sampler_cfg, sampler_shared, sampler_stop))
        .expect("spawn sampler thread");

    dbus_ping_loop(&cfg, &shared, &stop);
    stop.store(true, Ordering::Relaxed);
    let _ = sampler_handle.join();
    ExitCode::SUCCESS
}

fn sampler_loop(cfg: Config, shared: Arc<Mutex<SharedState>>, stop: Arc<AtomicBool>) {
    let mut last_baseline = Instant::now();
    let mut last_kms_check = Instant::now() - Duration::from_secs(1);
    let mut kms_tracker = KmsStuckTracker::new();

    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let mut kms_trigger: Option<(u64, Option<CgroupSnapshot>, Vec<BurstSample>)> = None;

        let sleep_dur = {
            let mut guard = shared.lock().expect("shared state lock poisoned");
            if guard
                .pid
                .is_none_or(|p| !std::path::Path::new(&format!("/proc/{p}")).exists())
            {
                guard.pid = find_gnome_shell_pid();
            }
            let pid = guard.pid;

            if let Some(ping_start) = guard.ping_start {
                kms_tracker.reset();
                let elapsed_ms = now.saturating_duration_since(ping_start).as_millis() as u64;
                if elapsed_ms >= cfg.burst_trigger_ms
                    && guard.burst_samples.len() < cfg.max_burst_samples
                    && let Some(p) = pid
                {
                    let tids = find_thread_tids(p);
                    guard.burst_samples.push(BurstSample {
                        offset_ms: elapsed_ms,
                        main: read_thread_stat(p, tids.main),
                        kms: tids.kms.and_then(|t| read_thread_stat(p, t)),
                        gpu: read_gpu_sample(),
                    });
                }
                Duration::from_millis(cfg.burst_interval_ms)
            } else {
                if now.saturating_duration_since(last_baseline) >= Duration::from_secs(1) {
                    guard.baseline = read_cgroup_snapshot(pid);
                    last_baseline = now;
                }

                if now.saturating_duration_since(last_kms_check) >= Duration::from_millis(200) {
                    last_kms_check = now;
                    if let Some(p) = pid {
                        let tids = find_thread_tids(p);
                        let main_st = read_thread_stat(p, tids.main);
                        let kms_st = tids.kms.and_then(|t| read_thread_stat(p, t));
                        if let Some(ev) = kms_tracker.update(
                            KmsSample {
                                now,
                                kms: kms_st.as_ref(),
                                main: main_st.as_ref(),
                                gpu: read_gpu_sample(),
                                last_report: guard.last_report,
                            },
                            cfg.threshold_ms,
                            cfg.max_burst_samples,
                        ) {
                            kms_trigger =
                                Some((ev.duration_ms, Some(guard.baseline.clone()), ev.samples));
                        }
                    } else {
                        kms_tracker.reset();
                    }
                }
                Duration::from_millis(200)
            }
        };

        if let Some((duration_ms, before, samples)) = kms_trigger {
            emit_stall(
                &cfg,
                &shared,
                TriggerKind::KmsThread,
                duration_ms,
                before,
                samples,
            );
        }

        thread::sleep(sleep_dur);
    }
}

fn dbus_ping_loop(cfg: &Config, shared: &Arc<Mutex<SharedState>>, stop: &Arc<AtomicBool>) {
    let uid = current_uid();
    let poll_dur = Duration::from_millis(cfg.poll_ms);
    let ping_timeout = Duration::from_secs(10);
    let mut bus: Option<SessionBus> = None;

    while !stop.load(Ordering::Relaxed) {
        if bus.is_none() {
            match SessionBus::connect(uid, Duration::from_secs(5)) {
                Ok(conn) => bus = Some(conn),
                Err(err) => {
                    log_line(cfg, &format!("dbus connect failed: {err}"));
                    thread::sleep(Duration::from_secs(2));
                    continue;
                }
            }
        }

        let before = {
            let mut guard = shared.lock().expect("shared state lock poisoned");
            guard.ping_start = Some(Instant::now());
            guard.burst_samples.clear();
            guard.baseline.clone()
        };

        let result = bus
            .as_mut()
            .expect("bus checked above")
            .ping_gnome_shell(ping_timeout);

        let samples = {
            let mut guard = shared.lock().expect("shared state lock poisoned");
            guard.ping_start = None;
            std::mem::take(&mut guard.burst_samples)
        };

        match result {
            Ok(elapsed) => {
                let elapsed_ms = elapsed.as_millis() as u64;
                if elapsed_ms >= cfg.threshold_ms {
                    emit_stall(
                        cfg,
                        shared,
                        TriggerKind::DbusPing,
                        elapsed_ms,
                        Some(before),
                        samples,
                    );
                }
                thread::sleep(poll_dur);
            }
            Err(err) => {
                log_line(cfg, &format!("dbus ping error: {err}"));
                bus = None;
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

fn run_status(cfg: &Config) -> ExitCode {
    let pid = find_gnome_shell_pid();
    let snap = read_cgroup_snapshot(pid);
    let tids = pid.map(find_thread_tids);
    let kms_stat = pid.and_then(|p| {
        tids.and_then(|t| t.kms)
            .and_then(|k| read_thread_stat(p, k))
    });

    let svc_state = Command::new("systemctl")
        .args(["--user", "is-active", "gnome-freeze-watch.service"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|_| "unknown".into());

    let ping_str = match SessionBus::connect(current_uid(), Duration::from_secs(3))
        .and_then(|mut bus| bus.ping_gnome_shell(Duration::from_secs(3)))
    {
        Ok(d) => format!("{:.2} ms", d.as_secs_f64() * 1000.0),
        Err(err) => format!("error ({err})"),
    };

    println!("Service        : {svc_state}");
    println!(
        "gnome-shell    : {}",
        pid.map_or_else(|| "not running".into(), |p| format!("pid={p}"))
    );
    if let Some(t) = tids {
        match (t.kms, kms_stat) {
            (Some(ktid), Some(kst)) => {
                println!(
                    "KMS thread     : tid={ktid} state={} wchan={}",
                    kst.state, kst.wchan
                );
            }
            (Some(ktid), None) => println!("KMS thread     : tid={ktid} (unreadable)"),
            (None, _) => println!("KMS thread     : not found"),
        }
    }
    println!("D-Bus Ping     : {ping_str}");
    println!(
        "Cgroup memory  : min={} low={} current={} swap={}",
        fmt_bytes(snap.memory_min),
        fmt_bytes(snap.memory_low),
        fmt_bytes(snap.memory_current),
        fmt_bytes(snap.swap_current),
    );
    println!("GPU            : {}", read_gpu_sample());
    println!(
        "VM compaction  : stalls={} fail={} buddy_normal_o8/9/10={}/{}/{} thp_defrag={}",
        snap.vm_compact.compact_stall,
        snap.vm_compact.compact_fail,
        snap.buddy.normal_o8,
        snap.buddy.normal_o9,
        snap.buddy.normal_o10,
        read_thp_defrag()
    );
    println!("Mail recipient : {}", cfg.recipient);
    println!("Log path       : {}", cfg.log_path.display());

    if let Ok(log_raw) = fs::read_to_string(&cfg.log_path) {
        let tail: Vec<&str> = log_raw.lines().rev().take(5).collect();
        if !tail.is_empty() {
            println!("Recent log     :");
            for line in tail.into_iter().rev() {
                println!("  {line}");
            }
        }
    }
    ExitCode::SUCCESS
}

fn fmt_bytes(val: Option<u64>) -> String {
    match val {
        Some(b) if b >= 1024 * 1024 => format!("{} MiB", b / (1024 * 1024)),
        Some(b) => format!("{b} B"),
        None => "n/a".into(),
    }
}

fn run_test_mail(cfg: &Config, send_live: bool) -> ExitCode {
    let is_exec = fs::metadata(&cfg.mail_bin)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false);
    if !is_exec {
        eprintln!("mail binary not executable: {}", cfg.mail_bin.display());
        return ExitCode::FAILURE;
    }

    let pid = find_gnome_shell_pid();
    let after = read_cgroup_snapshot(pid);
    let mut before = after.clone();
    before.mem_stat.pswpin = before.mem_stat.pswpin.saturating_sub(300);

    let samples = vec![BurstSample {
        offset_ms: 250,
        main: after.main_thread.clone(),
        kms: after.kms_thread.clone(),
        gpu: read_gpu_sample(),
    }];

    let timestamp = local_timestamp_iso();
    let system_psi = read_system_psi();
    let meminfo_summary = read_meminfo_summary();
    let (subject, body) = format_report(&ReportContext {
        timestamp: &timestamp,
        trigger: TriggerKind::SelfTest,
        duration_ms: 1234,
        pid,
        before: Some(&before),
        after: &after,
        samples: &samples,
        system_psi: &system_psi,
        meminfo_summary: &meminfo_summary,
        journal_text: "[kernel]\n(synthetic test - em/en dash \u{2014} \u{2013} scrubbed)",
        clk_tck: clk_tck(),
    });

    if subject.contains(['\u{2014}', '\u{2013}']) || body.contains(['\u{2014}', '\u{2013}']) {
        eprintln!("em/en dash remained after scrubbing");
        return ExitCode::FAILURE;
    }

    if !send_live {
        println!("DRY-RUN: local mail to {}", cfg.recipient);
        println!("Subject: {subject}");
        println!("Body: {} chars", body.len());
        println!("OK");
        return ExitCode::SUCCESS;
    }

    match send_local_mail(&cfg.mail_bin, &cfg.recipient, &subject, &body) {
        Ok(()) => {
            println!("Sent test mail to {}: {subject}", cfg.recipient);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Failed sending test mail: {err}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match parse_args(&args) {
        Ok(CommandAction::Help) => {
            print_help();
            ExitCode::SUCCESS
        }
        Ok(CommandAction::Version) => {
            println!("gnome-freeze-watch {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(CommandAction::Run(cfg)) => run_daemon(cfg),
        Ok(CommandAction::Status(cfg)) => run_status(&cfg),
        Ok(CommandAction::TestMail { config, send_live }) => run_test_mail(&config, send_live),
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!("run with --help for usage");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_cli_subcommands_and_flags() {
        assert!(matches!(
            parse_args(&vec_args(&["gnome-freeze-watch"])),
            Ok(CommandAction::Run(_))
        ));
        assert!(matches!(
            parse_args(&vec_args(&["gnome-freeze-watch", "status"])),
            Ok(CommandAction::Status(_))
        ));
        assert!(matches!(
            parse_args(&vec_args(&["gnome-freeze-watch", "test-mail", "--dry-run"])),
            Ok(CommandAction::TestMail {
                send_live: false,
                ..
            })
        ));
        let Ok(CommandAction::Run(cfg)) = parse_args(&vec_args(&[
            "gnome-freeze-watch",
            "run",
            "--threshold-ms",
            "750",
            "--poll-ms",
            "100",
            "--cooldown",
            "120",
            "--to",
            "alice",
            "--dry-run",
        ])) else {
            panic!("expected run action");
        };
        assert_eq!(cfg.threshold_ms, 750);
        assert_eq!(cfg.poll_ms, 100);
        assert_eq!(cfg.cooldown_sec, 120);
        assert_eq!(cfg.recipient, "alice");
        assert!(cfg.dry_run);
    }
}
