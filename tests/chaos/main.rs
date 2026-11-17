//! Chaos-experiment report contract (Task 0003 step A0.1).
//!
//! Integration target for the `amiterra` binary: a chaos experiment drives
//! `ami poc-report` one call at a time (bash e2e scenarios do exactly this)
//! and must end with a machine-readable `amiterra-poc-report/v1` document —
//! ordered timeline, thresholds with `met` verdicts, failure points, and a
//! final verdict that cannot contradict the numbers.
//!
//! Future R1–R4 chaos tests reuse this flow against a live cluster; here the
//! report contract itself is what is verified (offline, fast).

use std::process::Command;

fn ami() -> Command {
    Command::new(env!("CARGO_BIN_EXE_amiterra"))
}

fn run(args: &[&str], file: &str) {
    let out = ami()
        .args(args)
        .arg("--file")
        .arg(file)
        .output()
        .expect("failed to run amiterra");
    assert!(
        out.status.success(),
        "ami poc-report {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn chaos_report_lifecycle_produces_valid_v1_document() {
    let dir = std::env::temp_dir().join(format!("chaos-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("report.json");
    let f = file.to_str().unwrap();

    // The same call sequence a bash chaos scenario performs.
    run(
        &[
            "poc-report",
            "start",
            "--id",
            "postgres-failover",
            "--name",
            "Postgres failover contract",
            "--risk",
            "R1",
            "--scenario",
            "05-ha-failover",
            "--attempt",
            "1",
            "--nodes",
            "3",
            "--profile",
            "ubuntu",
        ],
        f,
    );
    run(
        &[
            "poc-report",
            "event",
            "--type",
            "node-lost",
            "--subject",
            "ami-node2",
            "--detail",
            "kill -9 master",
        ],
        f,
    );
    run(
        &[
            "poc-report",
            "event",
            "--type",
            "quorum-verified",
            "--detail",
            "write-path alive",
        ],
        f,
    );
    run(
        &[
            "poc-report",
            "metric",
            "--key",
            "recovery_seconds",
            "--value",
            "2.3",
            "--unit",
            "s",
            "--threshold",
            "3",
        ],
        f,
    );
    run(
        &[
            "poc-report",
            "failure",
            "--detail",
            "master unreachable for 2.3s",
        ],
        f,
    );
    run(
        &["poc-report", "artifact", "--path", "tap-05-ha-failover.txt"],
        f,
    );
    run(
        &[
            "poc-report",
            "finish",
            "--verdict",
            "pass",
            "--notes",
            "R1-adjacent harness run",
        ],
        f,
    );

    let raw = std::fs::read_to_string(&file).unwrap();
    let r: serde_json::Value = serde_json::from_str(&raw).expect("report must be valid JSON");

    assert_eq!(r["schema"], "amiterra-poc-report/v1");
    assert_eq!(r["test"]["id"], "postgres-failover");
    assert_eq!(r["test"]["risk"], "R1");
    assert_eq!(r["test"]["attempt"], 1);
    assert_eq!(r["environment"]["nodes"], 3);
    assert!(
        r["environment"]["k3s"].is_string()
            && !r["environment"]["k3s"].as_str().unwrap().is_empty()
    );

    // Ordered timeline (the report's core promise).
    let events = r["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert!(events[0]["at_ms"].as_u64().unwrap() <= events[1]["at_ms"].as_u64().unwrap());
    assert_eq!(events[0]["type"], "node-lost");

    // Thresholds carry their own verdict.
    let m = &r["metrics"][0];
    assert_eq!(m["key"], "recovery_seconds");
    assert_eq!(m["threshold"], 3.0);
    assert_eq!(m["met"], true);
    assert_eq!(m["lower_is_better"], true);

    assert_eq!(
        r["failure_points"][0]["detail"],
        "master unreachable for 2.3s"
    );
    assert_eq!(r["artifacts"][0], "tap-05-ha-failover.txt");
    assert_eq!(r["verdict"], "pass");
    assert!(r["duration_ms"].as_u64().is_some());
    assert!(r["finished_at"].is_string());

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn declared_pass_cannot_beat_unmet_thresholds() {
    let dir = std::env::temp_dir().join(format!("chaos-test2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("report.json");
    let f = file.to_str().unwrap();

    run(
        &[
            "poc-report",
            "start",
            "--id",
            "slow-recovery",
            "--name",
            "Slow recovery",
            "--risk",
            "R1",
        ],
        f,
    );
    run(
        &[
            "poc-report",
            "metric",
            "--key",
            "recovery_seconds",
            "--value",
            "9",
            "--threshold",
            "3",
        ],
        f,
    );
    run(&["poc-report", "finish", "--verdict", "pass"], f);

    let r: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(
        r["verdict"], "fail",
        "unmet threshold must force fail (declared = enforced)"
    );
    assert_eq!(r["metrics"][0]["met"], false);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn higher_is_better_thresholds_are_directional() {
    let dir = std::env::temp_dir().join(format!("chaos-test3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("report.json");
    let f = file.to_str().unwrap();

    run(
        &[
            "poc-report",
            "start",
            "--id",
            "availability",
            "--name",
            "Availability",
            "--risk",
            "R4",
        ],
        f,
    );
    run(
        &[
            "poc-report",
            "metric",
            "--key",
            "availability_percent",
            "--value",
            "99.9",
            "--unit",
            "%",
            "--threshold",
            "99.5",
            "--higher-is-better",
        ],
        f,
    );
    run(&["poc-report", "finish", "--verdict", "pass"], f);

    let r: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(r["metrics"][0]["met"], true);
    assert_eq!(r["verdict"], "pass");

    std::fs::remove_dir_all(&dir).ok();
}
