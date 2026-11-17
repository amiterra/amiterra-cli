//! Machine-readable PoC / chaos test reports (Task 0003 step A0.1).
//!
//! Every chaos experiment (risks R1–R4 and harness-level failover tests) must
//! leave a JSON report: what happened, in which order, how long it took, and
//! where it broke. The report is both the PoC evidence and the structured
//! input for later LLM accounting — so the format is versioned
//! (`amiterra-poc-report/v1`) and lives behind `ami poc-report` for
//! bash-driven e2e scenarios as well as this library for Rust tests.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Versioned report schema id (platform contract `poc-report-format`).
pub const SCHEMA: &str = "amiterra-poc-report/v1";
/// Append-only host event journal consumed by chaos experiments.
pub const HOST_EVENTS_PATH: &str = "/var/lib/amiterra/events.jsonl";

/// Which top-level risk an experiment retires (Task 0003 §R1–R4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Risk {
    R1,
    R2,
    R3,
    R4,
}

impl Risk {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "R1" => Ok(Risk::R1),
            "R2" => Ok(Risk::R2),
            "R3" => Ok(Risk::R3),
            "R4" => Ok(Risk::R4),
            other => bail!("unknown risk `{other}` — one of R1|R2|R3|R4"),
        }
    }
}

/// Experiment identity inside the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestId {
    /// Free-form experiment id (e.g. `postgres-failover`).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Risk this experiment retires (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<Risk>,
    /// Driving e2e scenario / test target, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    /// Attempt counter (flake accounting).
    pub attempt: u32,
}

/// One ordered timeline entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Milliseconds since experiment start (ordering key).
    pub at_ms: u64,
    /// RFC3339 wall clock.
    pub wall: String,
    /// Event kind (stable vocabulary: `node-lost`, `quorum-verified`, …).
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A measured quantity with its acceptance threshold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Metric {
    pub key: String,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Acceptance threshold (meaning depends on `lower_is_better`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// True when the value is better when smaller (latency-style, default).
    #[serde(default = "default_true")]
    pub lower_is_better: bool,
    /// Threshold check result (filled when `threshold` is present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub met: Option<bool>,
}

fn default_true() -> bool {
    true
}

/// Point of failure (what actually broke, and when).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailurePoint {
    pub at_ms: u64,
    pub detail: String,
}

/// Versions the experiment ran against (`ami versions` constants).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentInfo {
    pub cli: String,
    pub k3s: String,
    pub cilium_chart: String,
    pub flux: String,
    pub amispec_schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

impl EnvironmentInfo {
    /// Environment from the same constants the installer deploys.
    pub fn from_versions(nodes: Option<u32>, profile: Option<String>) -> Self {
        let v = crate::contracts::versions();
        EnvironmentInfo {
            cli: v.cli,
            k3s: v.k3s.to_string(),
            cilium_chart: v.cilium_chart.to_string(),
            flux: v.flux.to_string(),
            amispec_schema: v.amispec_schema.to_string(),
            nodes,
            profile,
        }
    }
}

/// Final experiment verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    Fail,
    Incomplete,
}

/// The PoC report (schema v1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PocReport {
    pub schema: String,
    pub test: TestId,
    pub started_at: String,
    /// Epoch ms of start (timeline origin for cross-process appends).
    pub started_epoch_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub environment: EnvironmentInfo,
    pub events: Vec<Event>,
    pub metrics: Vec<Metric>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failure_points: Vec<FailurePoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl PocReport {
    /// Start an experiment: wall clock + monotonic timeline origin.
    pub fn start(test: TestId, nodes: Option<u32>, profile: Option<String>) -> StartedReport {
        StartedReport {
            report: PocReport {
                schema: SCHEMA.to_string(),
                test,
                started_at: crate::gitops::state::now_rfc3339(),
                started_epoch_ms: now_epoch_ms(),
                finished_at: None,
                duration_ms: None,
                environment: EnvironmentInfo::from_versions(nodes, profile),
                events: Vec::new(),
                metrics: Vec::new(),
                failure_points: Vec::new(),
                verdict: None,
                artifacts: Vec::new(),
                notes: None,
            },
            start: std::time::Instant::now(),
        }
    }
}

/// Report under construction with a monotonic clock (events ordered by
/// `at_ms`, never by wall-clock jumps).
pub struct StartedReport {
    report: PocReport,
    start: std::time::Instant,
}

impl StartedReport {
    fn at_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub fn event(&mut self, kind: &str, subject: Option<&str>, detail: Option<&str>) {
        self.report.events.push(Event {
            at_ms: self.at_ms(),
            wall: crate::gitops::state::now_rfc3339(),
            kind: kind.to_string(),
            subject: subject.map(String::from),
            detail: detail.map(String::from),
        });
    }

    pub fn metric(
        &mut self,
        key: &str,
        value: f64,
        unit: Option<&str>,
        threshold: Option<f64>,
        lower_is_better: bool,
    ) {
        let met = threshold.map(|t| {
            if lower_is_better {
                value <= t
            } else {
                value >= t
            }
        });
        self.report.metrics.push(Metric {
            key: key.to_string(),
            value,
            unit: unit.map(String::from),
            threshold,
            lower_is_better,
            met,
        });
    }

    pub fn failure_point(&mut self, detail: &str) {
        self.report.failure_points.push(FailurePoint {
            at_ms: self.at_ms(),
            detail: detail.to_string(),
        });
    }

    pub fn artifact(&mut self, path: &str) {
        self.report.artifacts.push(path.to_string());
    }

    /// Finalize: durations + verdict. Metrics with unmet thresholds force
    /// `fail` — an experiment cannot self-declare success against its own
    /// numbers (declared = enforced).
    pub fn finish(mut self, verdict: Verdict, notes: Option<&str>) -> PocReport {
        self.report.finished_at = Some(crate::gitops::state::now_rfc3339());
        self.report.duration_ms = Some(self.at_ms());
        self.report.notes = notes.map(String::from);
        let unmet = self.report.metrics.iter().any(|m| m.met == Some(false));
        self.report.verdict = Some(match (verdict, unmet) {
            (_, true) => Verdict::Fail,
            (v, false) => v,
        });
        self.report
    }
}

impl PocReport {
    pub fn save_json(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self).context("failed to serialize poc report")?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &json)
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        std::fs::rename(&tmp, path)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }

    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        serde_json::from_str(&raw).context("failed to parse poc report JSON")
    }

    /// Verify timeline ordering — the report's core promise.
    pub fn events_ordered(&self) -> bool {
        self.events.windows(2).all(|w| w[0].at_ms <= w[1].at_ms)
    }
}

/// Append one structured host event (JSONL) — feeds chaos timelines from the
/// daemon side (pod-role changes, baseline/rollback).
pub fn append_host_event(kind: &str, detail: &str) -> Result<()> {
    append_host_event_to(Path::new(HOST_EVENTS_PATH), kind, detail)
}

/// Append to an explicit journal path (tests use a temp dir).
pub fn append_host_event_to(path: &Path, kind: &str, detail: &str) -> Result<()> {
    let line = serde_json::json!({
        "at": crate::gitops::state::now_rfc3339(),
        "type": kind,
        "detail": detail,
    });
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    writeln!(f, "{line}").context("failed to append host event")?;
    Ok(())
}

/// Current wall clock as epoch milliseconds.
pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

impl PocReport {
    /// Start an empty report (CLI `poc-report start`): the file itself is the
    /// state; later appends derive `at_ms` from `started_epoch_ms`.
    pub fn start_cli(test: TestId, nodes: Option<u32>, profile: Option<String>) -> Self {
        PocReport {
            schema: SCHEMA.to_string(),
            test,
            started_at: crate::gitops::state::now_rfc3339(),
            started_epoch_ms: now_epoch_ms(),
            finished_at: None,
            duration_ms: None,
            environment: EnvironmentInfo::from_versions(nodes, profile),
            events: Vec::new(),
            metrics: Vec::new(),
            failure_points: Vec::new(),
            verdict: None,
            artifacts: Vec::new(),
            notes: None,
        }
    }

    fn at_ms_now(&self) -> u64 {
        now_epoch_ms().saturating_sub(self.started_epoch_ms)
    }

    pub fn append_event(&mut self, kind: &str, subject: Option<&str>, detail: Option<&str>) {
        let at_ms = self.at_ms_now();
        self.events.push(Event {
            at_ms,
            wall: crate::gitops::state::now_rfc3339(),
            kind: kind.to_string(),
            subject: subject.map(String::from),
            detail: detail.map(String::from),
        });
    }

    pub fn append_metric(
        &mut self,
        key: &str,
        value: f64,
        unit: Option<&str>,
        threshold: Option<f64>,
        lower_is_better: bool,
    ) {
        let met = threshold.map(|t| {
            if lower_is_better {
                value <= t
            } else {
                value >= t
            }
        });
        self.metrics.push(Metric {
            key: key.to_string(),
            value,
            unit: unit.map(String::from),
            threshold,
            lower_is_better,
            met,
        });
    }

    pub fn append_failure_point(&mut self, detail: &str) {
        let at_ms = self.at_ms_now();
        self.failure_points.push(FailurePoint {
            at_ms,
            detail: detail.to_string(),
        });
    }

    /// Finalize (CLI): unmet thresholds force `fail`.
    pub fn finalize(&mut self, verdict: Verdict, notes: Option<&str>) {
        self.finished_at = Some(crate::gitops::state::now_rfc3339());
        self.duration_ms = Some(self.at_ms_now());
        if let Some(n) = notes {
            self.notes = Some(n.to_string());
        }
        let unmet = self.metrics.iter().any(|m| m.met == Some(false));
        self.verdict = Some(if unmet { Verdict::Fail } else { verdict });
    }
}

/// Default report path for the CLI (cwd) — e2e passes an explicit `--file`.
pub fn default_report_path() -> PathBuf {
    PathBuf::from("poc-report.json")
}

/// CLI handler: `ami poc-report …`. The report file is the state between
/// invocations (bash-driven chaos tests append events one call at a time).
pub fn handle(args: crate::cli::PocReportArgs) -> Result<()> {
    use crate::cli::PocReportCommand as C;
    use crate::ui::Ui;

    let path_for = |file: Option<String>| -> PathBuf {
        file.map(PathBuf::from).unwrap_or_else(default_report_path)
    };
    let load = |file: &Option<String>| -> Result<PocReport> {
        let p = path_for(file.clone());
        PocReport::load_json(&p).with_context(|| format!("no report at {}", p.display()))
    };
    let verdict_of = |v: &str| -> Result<Verdict> {
        match v.to_ascii_lowercase().as_str() {
            "pass" => Ok(Verdict::Pass),
            "fail" => Ok(Verdict::Fail),
            "incomplete" => Ok(Verdict::Incomplete),
            other => bail!("unknown verdict `{other}` — one of pass|fail|incomplete"),
        }
    };

    match args.command.unwrap_or(C::Show {
        file: None,
        json: false,
    }) {
        C::Start {
            id,
            name,
            risk,
            scenario,
            attempt,
            nodes,
            profile,
            file,
        } => {
            let risk = risk.as_deref().map(Risk::parse).transpose()?;
            let report = PocReport::start_cli(
                TestId {
                    id,
                    name,
                    risk,
                    scenario,
                    attempt,
                },
                nodes,
                profile,
            );
            let path = path_for(file);
            report.save_json(&path)?;
            Ui::step_done(&format!("report started: {}", path.display()), None);
        }
        C::Event {
            kind,
            subject,
            detail,
            file,
        } => {
            let mut r = load(&file)?;
            r.append_event(&kind, subject.as_deref(), detail.as_deref());
            r.save_json(&path_for(file))?;
            Ui::step_done(&format!("event `{kind}` recorded"), None);
        }
        C::Metric {
            key,
            value,
            unit,
            threshold,
            higher_is_better,
            file,
        } => {
            let mut r = load(&file)?;
            r.append_metric(&key, value, unit.as_deref(), threshold, !higher_is_better);
            r.save_json(&path_for(file))?;
            Ui::step_done(&format!("metric `{key}`={value} recorded"), None);
        }
        C::Failure { detail, file } => {
            let mut r = load(&file)?;
            r.append_failure_point(&detail);
            r.save_json(&path_for(file))?;
            Ui::step_done("failure point recorded", None);
        }
        C::Artifact { path, file } => {
            let mut r = load(&file)?;
            r.artifacts.push(path);
            r.save_json(&path_for(file))?;
            Ui::step_done("artifact attached", None);
        }
        C::Finish {
            verdict,
            notes,
            file,
        } => {
            let mut r = load(&file)?;
            r.finalize(verdict_of(&verdict)?, notes.as_deref());
            let path = path_for(file);
            r.save_json(&path)?;
            Ui::step_done(
                &format!(
                    "report finished: verdict {:?} -> {}",
                    r.verdict.unwrap(),
                    path.display()
                ),
                None,
            );
        }
        C::Show { file, json } => {
            let r = load(&file)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
                return Ok(());
            }
            Ui::header(
                &format!("PoC report: {} ({})", r.test.name, r.test.id),
                &format!("schema {} · verdict {:?}", r.schema, r.verdict),
            );
            Ui::step_info("timeline", &format!("{} events", r.events.len()));
            for e in &r.events {
                Ui::step_info(
                    &format!("+{}ms {}", e.at_ms, e.kind),
                    e.detail
                        .as_deref()
                        .unwrap_or(e.subject.as_deref().unwrap_or("")),
                );
            }
            for m in &r.metrics {
                Ui::step_info(
                    &format!("metric {}", m.key),
                    &format!(
                        "{} {:?} threshold={:?} met={:?}",
                        m.value, m.unit, m.threshold, m.met
                    ),
                );
            }
            for f in &r.failure_points {
                Ui::step_warn(&format!("failure +{}ms: {}", f.at_ms, f.detail));
            }
            Ui::step_info("duration", &format!("{:?} ms", r.duration_ms));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> StartedReport {
        PocReport::start(
            TestId {
                id: "postgres-failover".into(),
                name: "Postgres failover contract".into(),
                risk: Some(Risk::R1),
                scenario: Some("05-ha-failover".into()),
                attempt: 1,
            },
            Some(3),
            Some("ubuntu".into()),
        )
    }

    #[test]
    fn schema_id_is_stable() {
        assert_eq!(SCHEMA, "amiterra-poc-report/v1");
    }

    #[test]
    fn roundtrip_json_preserves_timeline() {
        let mut s = sample();
        s.event("node-lost", Some("ami-node2"), Some("poweroff"));
        s.event("quorum-verified", None, Some("scale ok"));
        s.metric("recovery_seconds", 2.3, Some("s"), Some(3.0), true);
        s.failure_point("master unreachable for 2.3s");
        s.artifact("tap-05-ha-failover.txt");
        let done = s.finish(Verdict::Pass, Some("R1-adjacent harness run"));
        assert!(done.events_ordered());
        assert_eq!(done.verdict, Some(Verdict::Pass));
        assert!(done.duration_ms.is_some());

        let dir = std::env::temp_dir().join(format!("poc-report-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("r1.json");
        done.save_json(&p).unwrap();
        let loaded = PocReport::load_json(&p).unwrap();
        assert_eq!(loaded, done);
        assert_eq!(loaded.schema, SCHEMA);
        assert_eq!(
            loaded.environment.k3s,
            crate::providers::server::K3S_VERSION
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unmet_threshold_forces_fail_verdict() {
        let mut s = sample();
        s.metric("recovery_seconds", 9.0, Some("s"), Some(3.0), true);
        let done = s.finish(Verdict::Pass, None);
        assert_eq!(
            done.verdict,
            Some(Verdict::Fail),
            "declared pass cannot beat the numbers"
        );
        assert_eq!(done.metrics[0].met, Some(false));
    }

    #[test]
    fn higher_is_better_thresholds() {
        let mut s = sample();
        s.metric("availability_percent", 99.0, Some("%"), Some(99.5), false);
        let done = s.finish(Verdict::Pass, None);
        assert_eq!(done.verdict, Some(Verdict::Fail));
    }

    #[test]
    fn events_keep_monotonic_order() {
        let mut s = sample();
        for i in 0..5 {
            s.event("tick", None, Some(&format!("{i}")));
        }
        let done = s.finish(Verdict::Incomplete, None);
        assert!(done.events_ordered());
        assert!(done.events.windows(2).all(|w| w[0].at_ms <= w[1].at_ms));
    }

    #[test]
    fn risk_parsing() {
        assert_eq!(Risk::parse("r2").unwrap(), Risk::R2);
        assert!(Risk::parse("R9").is_err());
    }

    #[test]
    fn host_event_journal_appends_jsonl() {
        let dir = std::env::temp_dir().join(format!("events-{}", std::process::id()));
        let path = dir.join("events.jsonl");
        append_host_event_to(&path, "baseline-captured", "before first apply").unwrap();
        append_host_event_to(&path, "tuning-applied", "3 target path(s)").unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["type"], "baseline-captured");
        std::fs::remove_dir_all(&dir).ok();
    }
}
