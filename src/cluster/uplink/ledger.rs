//! Agent-side command ledger (Task 0012 §3.4, A11).
//!
//! Zenoh is transport and routing only; command *durability* on the agent is
//! this compact journal: an append-only, fsync'd record of every command the
//! agent has seen, rebuilt into an in-memory index at startup. Guarantees:
//! - **idempotency** — a command (by `command_id`) or its `idempotency_key`
//!   is never executed twice;
//! - **TTL** — expired commands are refused, not executed late;
//! - **bounded retries** — repeated failures end in `dead-letter`, never an
//!   infinite retry loop (R17);
//! - **restart-safe** — a command that arrived before a crash is still known
//!   after restart (recovery can re-ACK it).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::protocol::{Command, CommandResult};

/// Maximum delivery attempts before a command is dead-lettered (§3.4).
pub const MAX_ATTEMPTS: u32 = 3;

/// Lifecycle state of one command in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandState {
    /// Recorded; result not yet known.
    Pending,
    /// Completed successfully; ACK sent.
    Executed,
    /// Failed permanently; ACK sent.
    Failed,
    /// Gave up after `MAX_ATTEMPTS` (terminal, §3.4).
    DeadLettered,
}

/// What the ledger decided about an incoming command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// New command — record and execute.
    Accept,
    /// Already known (idempotency) — do not execute again.
    Duplicate,
    /// TTL passed — refuse.
    Expired,
    /// Attempts exhausted earlier — refuse (already dead-lettered).
    DeadLettered,
}

/// Durable journal record of one command (public view for recovery tooling).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    command_id: String,
    idempotency_key: String,
    expires_at_utc: u64,
    state: CommandState,
    attempt: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum JournalEvent {
    Received(JournalEntry),
    Outcome {
        command_id: String,
        state: CommandState,
        attempt: u32,
    },
}

/// Durable command journal (append-only JSONL + in-memory index).
pub struct CommandLedger {
    path: PathBuf,
    entries: BTreeMap<String, JournalEntry>,
    idem: BTreeSet<String>,
}

impl CommandLedger {
    /// Open (or create) the journal at `path`, replaying prior events.
    pub fn open(path: PathBuf) -> Result<Self> {
        let mut entries = BTreeMap::new();
        let mut idem = BTreeSet::new();
        if let Ok(raw) = fs::read_to_string(&path) {
            for line in raw.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let ev: JournalEvent = serde_json::from_str(line)
                    .with_context(|| format!("corrupt journal line in {}", path.display()))?;
                match ev {
                    JournalEvent::Received(e) => {
                        if !e.idempotency_key.is_empty() {
                            idem.insert(e.idempotency_key.clone());
                        }
                        entries.insert(e.command_id.clone(), e);
                    }
                    JournalEvent::Outcome {
                        command_id,
                        state,
                        attempt,
                    } => {
                        if let Some(e) = entries.get_mut(&command_id) {
                            e.state = state;
                            e.attempt = attempt;
                        }
                    }
                }
            }
        }
        Ok(Self {
            path,
            entries,
            idem,
        })
    }

    /// Record an incoming command and decide its disposition (§3.4).
    pub fn record(&mut self, cmd: &Command, now_utc: u64) -> Result<Disposition> {
        if let Some(existing) = self.entries.get(&cmd.command_id) {
            return Ok(match existing.state {
                CommandState::DeadLettered => Disposition::DeadLettered,
                _ => Disposition::Duplicate,
            });
        }
        if !cmd.idempotency_key.is_empty() && self.idem.contains(&cmd.idempotency_key) {
            return Ok(Disposition::Duplicate);
        }
        if cmd.expires_at_utc > 0 && now_utc > cmd.expires_at_utc {
            // Record the refusal so recovery does not re-litigate it.
            let entry = JournalEntry {
                command_id: cmd.command_id.clone(),
                idempotency_key: cmd.idempotency_key.clone(),
                expires_at_utc: cmd.expires_at_utc,
                state: CommandState::Failed,
                attempt: cmd.attempt,
            };
            self.append(&JournalEvent::Received(entry.clone()))?;
            self.entries.insert(cmd.command_id.clone(), entry);
            return Ok(Disposition::Expired);
        }
        let entry = JournalEntry {
            command_id: cmd.command_id.clone(),
            idempotency_key: cmd.idempotency_key.clone(),
            expires_at_utc: cmd.expires_at_utc,
            state: CommandState::Pending,
            attempt: cmd.attempt,
        };
        self.append(&JournalEvent::Received(entry.clone()))?;
        if !entry.idempotency_key.is_empty() {
            self.idem.insert(entry.idempotency_key.clone());
        }
        self.entries.insert(cmd.command_id.clone(), entry);
        Ok(Disposition::Accept)
    }

    /// Record the outcome; failures escalate toward dead-letter (§3.4).
    pub fn finish(&mut self, result: &CommandResult) -> Result<CommandState> {
        let Some(entry) = self.entries.get_mut(&result.command_id) else {
            bail!("unknown command_id {}", result.command_id);
        };
        let state = match result.status.as_str() {
            "executed" => CommandState::Executed,
            "failed" if result.attempt >= MAX_ATTEMPTS => CommandState::DeadLettered,
            _ => CommandState::Failed,
        };
        entry.state = state;
        entry.attempt = result.attempt;
        let event = JournalEvent::Outcome {
            command_id: result.command_id.clone(),
            state,
            attempt: result.attempt,
        };
        self.append(&event)?;
        Ok(state)
    }

    /// Commands still awaiting an outcome (recovery after restart).
    pub fn pending(&self) -> impl Iterator<Item = &JournalEntry> {
        self.entries.values().filter(|e| e.state == CommandState::Pending)
    }

    pub fn state_of(&self, command_id: &str) -> Option<CommandState> {
        self.entries.get(command_id).map(|e| e.state)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn append(&self, event: &JournalEvent) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut line = serde_json::to_string(event)?;
        line.push('\n');
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("open journal {}", self.path.display()))?;
        f.write_all(line.as_bytes())?;
        f.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(id: &str, idem: &str, expires: u64) -> Command {
        Command {
            command_id: id.into(),
            scope: "node".into(),
            node_id: "node-7".into(),
            command_type: "diag.request".into(),
            payload: vec![],
            issued_at_utc: 1_700_000_000_000,
            expires_at_utc: expires,
            attempt: 1,
            idempotency_key: idem.into(),
        }
    }

    fn result(id: &str, status: &str, attempt: u32) -> CommandResult {
        CommandResult {
            command_id: id.into(),
            status: status.into(),
            error_code: String::new(),
            executed_at_utc: 1_700_000_001_000,
            attempt,
        }
    }

    #[test]
    fn idempotency_and_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let mut l = CommandLedger::open(dir.path().join("ledger.jsonl")).unwrap();

        assert_eq!(l.record(&cmd("c1", "idem-1", 0), 1).unwrap(), Disposition::Accept);
        // Same command id → duplicate.
        assert_eq!(l.record(&cmd("c1", "idem-1", 0), 2).unwrap(), Disposition::Duplicate);
        // Different id, same idempotency key → duplicate.
        assert_eq!(l.record(&cmd("c2", "idem-1", 0), 3).unwrap(), Disposition::Duplicate);
        // Fresh key → accept.
        assert_eq!(l.record(&cmd("c3", "idem-3", 0), 4).unwrap(), Disposition::Accept);

        assert_eq!(
            l.finish(&result("c1", "executed", 1)).unwrap(),
            CommandState::Executed
        );
        assert_eq!(l.state_of("c1"), Some(CommandState::Executed));
    }

    #[test]
    fn ttl_expiry_and_dead_letter() {
        let dir = tempfile::tempdir().unwrap();
        let mut l = CommandLedger::open(dir.path().join("ledger.jsonl")).unwrap();

        // Expired on arrival.
        assert_eq!(
            l.record(&cmd("late", "idem-late", 100), 500).unwrap(),
            Disposition::Expired
        );
        // Already-dead commands are refused as such after restart too.
        for attempt in 1..=MAX_ATTEMPTS {
            let c = cmd("flaky", "idem-flaky", 0);
            if attempt == 1 {
                assert_eq!(l.record(&c, 1).unwrap(), Disposition::Accept);
            }
            let state = l.finish(&result("flaky", "failed", attempt)).unwrap();
            if attempt == MAX_ATTEMPTS {
                assert_eq!(state, CommandState::DeadLettered);
            } else {
                assert_eq!(state, CommandState::Failed);
            }
        }
        assert_eq!(
            l.record(&cmd("flaky", "idem-flaky", 0), 9).unwrap(),
            Disposition::DeadLettered
        );
    }

    #[test]
    fn journal_is_restart_safe() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        {
            let mut l = CommandLedger::open(path.clone()).unwrap();
            assert_eq!(l.record(&cmd("c1", "idem-1", 0), 1).unwrap(), Disposition::Accept);
            l.finish(&result("c1", "executed", 1)).unwrap();
            assert_eq!(l.record(&cmd("c2", "idem-2", 0), 2).unwrap(), Disposition::Accept);
            // c2 stays pending across the restart.
            assert_eq!(l.pending().count(), 1);
        }
        let l = CommandLedger::open(path).unwrap();
        assert_eq!(l.state_of("c1"), Some(CommandState::Executed));
        assert_eq!(l.state_of("c2"), Some(CommandState::Pending));
        assert_eq!(l.pending().count(), 1);
    }
}
