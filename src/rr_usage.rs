// Added by the Right Remote project on 2026-12-24.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

//! Machine usage reported to the Right Remote portal.
//!
//! Sent as the optional field `rr_usage` of the `POST /api/heartbeat` body, at
//! most once a minute:
//!
//! ```text
//! {"v":1,"ts":<unix s>,"cpu":<0-100, mean of the last minute>,
//!  "mem_total":<bytes>,"mem_used":<bytes>,
//!  "disks":[{"name":"C:","total":<bytes>,"free":<bytes>}],
//!  "boot":<unix s of the last boot>}
//! ```
//!
//! Fixed disks only. Nothing else is collected: no user name, no process list,
//! no volume label.

use hbb_common::sysinfo::{Disks, System};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const VERSION: u32 = 1;
const REPORT_INTERVAL: Duration = Duration::from_secs(60);
/// The CPU mean covers this much time, whatever the caller's sampling period.
const CPU_WINDOW: Duration = Duration::from_secs(60);

pub struct Collector {
    system: System,
    // The first CPU refresh only sets the baseline; its reading means nothing.
    primed: bool,
    cpu_samples: VecDeque<(Instant, f32)>,
    last_report: Option<Instant>,
}

impl Collector {
    pub fn new() -> Self {
        Self {
            system: System::new(),
            primed: false,
            cpu_samples: VecDeque::new(),
            last_report: None,
        }
    }

    /// Takes one CPU reading. Call it periodically, a few seconds apart.
    pub fn sample(&mut self) {
        self.system.refresh_cpu_usage();
        if !self.primed {
            self.primed = true;
            return;
        }
        let now = Instant::now();
        self.cpu_samples
            .push_back((now, self.system.global_cpu_info().cpu_usage()));
        while self
            .cpu_samples
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > CPU_WINDOW)
        {
            self.cpu_samples.pop_front();
        }
    }

    /// The report, if a minute has passed since the last one and there is at
    /// least one CPU reading.
    pub fn report_if_due(&mut self) -> Option<Value> {
        if self.cpu_samples.is_empty()
            || self
                .last_report
                .is_some_and(|at| at.elapsed() < REPORT_INTERVAL)
        {
            return None;
        }
        self.last_report = Some(Instant::now());
        self.system.refresh_memory();
        let disks = Disks::new_with_refreshed_list();
        let disks = disks.list().iter().filter(|d| !d.is_removable()).map(|d| {
            (
                d.mount_point().to_string_lossy().into_owned(),
                d.total_space(),
                d.available_space(),
            )
        });
        Some(report(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            mean(self.cpu_samples.iter().map(|(_, cpu)| *cpu)),
            self.system.total_memory(),
            self.system.used_memory(),
            disks,
            self.system.boot_time(),
        ))
    }
}

fn mean(samples: impl Iterator<Item = f32>) -> f64 {
    let (sum, count) = samples.fold((0f64, 0u32), |(sum, count), x| (sum + x as f64, count + 1));
    if count == 0 {
        return 0.;
    }
    ((sum / count as f64).clamp(0., 100.) * 10.).round() / 10.
}

/// On Windows only volumes mounted as a drive letter are reported, as `C:`.
/// A volume mounted in a folder is the same disk space seen through another path.
fn disk_name(mount_point: &str) -> Option<String> {
    if !cfg!(windows) {
        return Some(mount_point.to_owned());
    }
    drive_letter(mount_point)
}

fn drive_letter(mount_point: &str) -> Option<String> {
    let name = mount_point.trim_end_matches('\\');
    let mut chars = name.chars();
    match (chars.next(), chars.next(), chars.next()) {
        (Some(letter), Some(':'), None) if letter.is_ascii_alphabetic() => {
            Some(name.to_ascii_uppercase())
        }
        _ => None,
    }
}

fn report(
    ts: u64,
    cpu: f64,
    mem_total: u64,
    mem_used: u64,
    disks: impl Iterator<Item = (String, u64, u64)>,
    boot: u64,
) -> Value {
    let mut list: Vec<Value> = Vec::new();
    for (mount_point, total, free) in disks {
        let Some(name) = disk_name(&mount_point) else {
            continue;
        };
        if total == 0 || list.iter().any(|d| d["name"] == name.as_str()) {
            continue;
        }
        list.push(json!({ "name": name, "total": total, "free": free }));
    }
    json!({
        "v": VERSION,
        "ts": ts,
        "cpu": cpu,
        "mem_total": mem_total,
        "mem_used": mem_used,
        "disks": list,
        "boot": boot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_follows_the_contract_with_the_portal() {
        let disks = vec![
            ("/".to_owned(), 500u64, 200u64),
            ("/".to_owned(), 500, 200),
            ("/empty".to_owned(), 0, 0),
        ];
        let v = report(1_800_000_000, 12.5, 16_000, 9_000, disks.into_iter(), 1_799_000_000);
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            ["boot", "cpu", "disks", "mem_total", "mem_used", "ts", "v"]
        );
        assert_eq!(v["v"], 1);
        assert_eq!(v["ts"], 1_800_000_000u64);
        assert_eq!(v["cpu"], 12.5);
        assert_eq!(v["mem_total"], 16_000);
        assert_eq!(v["mem_used"], 9_000);
        assert_eq!(v["boot"], 1_799_000_000u64);
        // On Windows "/" is not a drive letter, so the list is empty there.
        if cfg!(windows) {
            assert_eq!(v["disks"], json!([]));
        } else {
            assert_eq!(v["disks"], json!([{"name": "/", "total": 500, "free": 200}]));
        }
    }

    #[test]
    fn cpu_is_the_mean_of_the_readings_within_0_and_100() {
        assert_eq!(mean([10f32, 20., 45.].into_iter()), 25.);
        assert_eq!(mean([33.33f32].into_iter()), 33.3);
        assert_eq!(mean([250f32].into_iter()), 100.);
        assert_eq!(mean(std::iter::empty()), 0.);
    }

    #[test]
    fn only_drive_letters_name_a_windows_disk() {
        assert_eq!(drive_letter("C:\\").as_deref(), Some("C:"));
        assert_eq!(drive_letter("d:").as_deref(), Some("D:"));
        assert_eq!(drive_letter("C:\\mnt\\data\\"), None);
        assert_eq!(drive_letter("\\\\?\\Volume{0000}\\"), None);
        assert_eq!(drive_letter(""), None);
    }

    #[test]
    fn collector_reports_at_most_once_a_minute() {
        let mut c = Collector::new();
        assert!(c.report_if_due().is_none(), "no CPU reading yet");
        c.sample();
        assert!(c.report_if_due().is_none(), "the first reading is the baseline");
        c.sample();
        let v = c.report_if_due().expect("first report");
        assert!(v["mem_total"].as_u64().unwrap() > 0);
        assert!(v["boot"].as_u64().unwrap() > 0);
        assert!(v["ts"].as_u64().unwrap() >= v["boot"].as_u64().unwrap());
        c.sample();
        assert!(c.report_if_due().is_none(), "second report within the minute");
    }
}
