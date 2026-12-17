//! The only code that writes `Lesson.activation`, the record that makes a lesson active.
//!
//! Two ways, and no third:
//! 1. `by_receipts`: `evaluate` found the gates passing over episodes whose test run Praxis
//!    re-read itself (`Episode::checked`), one episode per distinct git tree.
//! 2. `by_person`: a person confirmed the lesson at a terminal (`praxis approve`).
//!
//! A cross-repository copy (`promote --target domain`) inherits the record of lessons that were
//! already active; it is not a new source of trust.
//!
//! What this cannot stop: a process that writes the store's files directly, one that drives a
//! pseudo-terminal, or one that can write Trammel's store. It does stop every Praxis command and
//! MCP tool from activating a lesson on what a caller says.

use std::collections::BTreeSet;

use crate::receipts;
use crate::schema::{
    Activation, Episode, ErrorCode, Lesson, LessonState, PraxisError, StoreState, WalRecord,
};

pub const BY_RECEIPTS: &str = "receipts";
pub const BY_PERSON: &str = "person";
const MAX_EVIDENCE_LINES: usize = 12;

/// Episodes whose outcome Praxis checked, one per distinct tree (the first by sequence), with
/// the outcome taken from the receipt and never from what the caller declared.
pub fn checked_episodes(eps: &[&Episode]) -> Vec<Episode> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for e in eps {
        let Some(pass) = e.checked() else { continue };
        if !seen.insert(e.git_head_tree.clone()) {
            continue;
        }
        let mut x = (*e).clone();
        x.signals.gen1_pass = pass;
        x.signals.denominator_honest = true;
        // Receipts prove pass/fail only; never trust caller-declared signatures or halt flags.
        x.failure_signatures.clear();
        x.signals.halt_escalate = false;
        out.push(x);
    }
    out
}

fn record(l: &Lesson, by: &str, at_ms: u64, evidence: Vec<String>, approver: &str) -> Activation {
    Activation {
        by: by.into(),
        at_ms: at_ms.max(1),
        text: l.text_stamp(),
        evidence,
        approver: approver.into(),
        ..Default::default()
    }
}

/// Activate on checked evidence. Returns false, and changes nothing, unless every cohort episode
/// is one Praxis checked and at least one of them passed.
pub fn by_receipts(l: &mut Lesson, cohort: &[&Episode], at_ms: u64) -> bool {
    let all_checked = !cohort.is_empty() && cohort.iter().all(|e| e.checked().is_some());
    let mut lines: Vec<String> = cohort.iter().flat_map(|e| receipts::describe(e)).collect();
    lines.dedup();
    lines.truncate(MAX_EVIDENCE_LINES);
    if !all_checked || lines.is_empty() {
        return false;
    }
    l.activation = Some(record(l, BY_RECEIPTS, at_ms, lines, ""));
    l.state = LessonState::Ratified;
    true
}

/// Why a lesson is not active, in words; `None` when it is.
pub fn why_not_active(l: &Lesson) -> Option<String> {
    if l.is_active() {
        return None;
    }
    let s = l.state.as_str();
    Some(match (&l.activation, l.state) {
        (Some(_), LessonState::Ratified) if !l.activation_valid() => {
            "its text changed after it was activated; approve it again or let it be re-evaluated"
                .into()
        }
        (None, LessonState::Ratified) => {
            "marked ratified with no activation record (made before evidence was required); \
             run `praxis approve --id <id>` at a terminal or let `evaluate` re-check it"
                .into()
        }
        _ => format!("state is `{s}`: a candidate until checked test runs or a person activate it"),
    })
}

/// The terminal a person approves at. The real one is in the `praxis` binary; tests pass a fake.
pub trait Terminal {
    /// True only when both input and output are an interactive terminal.
    fn interactive(&self) -> bool;
    fn show(&mut self, text: &str);
    fn read_line(&mut self) -> Option<String>;
}

fn refuse(m: impl Into<String>) -> PraxisError {
    PraxisError::new(ErrorCode::GateFailed, m)
}

/// Environment variables set inside an agent's shell by host tools (Claude Code, Antigravity,
/// Mem-Harness, Codex, Grok). `praxis approve` refuses to run when any of these are set.
pub fn agent_env_blocker<'a, I>(vars: I) -> Option<String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    const EXACT: &[&str] = &[
        "CLAUDECODE",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_PID",
        "CLAUDE_CODE_ENTRYPOINT",
        "MEM_HARNESS_AGENT_ID",
        "MEM_HARNESS_SESSION_ID",
        "AGY_SESSION_ID",
        "CODEX_SESSION_ID",
        "GROK_SESSION_ID",
    ];
    const PREFIXES: &[&str] = &["ANTIGRAVITY_", "CLAUDE_CODE_"];
    for (k, v) in vars {
        let vt = v.trim();
        if vt.is_empty() {
            continue;
        }
        if k.eq_ignore_ascii_case("MEM_HARNESS") && vt == "1" {
            return Some(k.into());
        }
        if EXACT.iter().any(|e| k.eq_ignore_ascii_case(e))
            || PREFIXES
                .iter()
                .any(|p| k.len() >= p.len() && k[..p.len()].eq_ignore_ascii_case(p))
        {
            return Some(k.into());
        }
    }
    None
}

/// Check the current process environment for host agent session variables.
pub fn check_not_agent_env() -> Result<(), PraxisError> {
    let pairs: Vec<(String, String)> = std::env::vars().collect();
    if let Some(k) = agent_env_blocker(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str()))) {
        return Err(refuse(format!(
            "approve refused: host agent session variable '{k}' is set; run `praxis approve` \
             from your own terminal outside an agent session"
        )));
    }
    Ok(())
}

/// A person's approval: shows the lesson, asks for the code back, and returns the record to
/// append. Refuses without an interactive terminal, on a wrong code, and for a lesson that was
/// refused for good or switched off.
pub fn approve_at_terminal(
    st: &StoreState,
    id: &str,
    term: &mut dyn Terminal,
    code: &str,
    approver: &str,
    now_ms: u64,
) -> Result<Vec<WalRecord>, PraxisError> {
    if !term.interactive() {
        return Err(refuse(
            "approve needs a person at a terminal: stdin and stdout must both be an interactive \
             terminal. It cannot be run from a tool call, a pipe or a script, and no flag or \
             variable changes that.",
        ));
    }
    let nf = || PraxisError::new(ErrorCode::UsageError, format!("lesson '{id}' not found"));
    let l = st.lessons.get(id).ok_or_else(nf)?;
    use LessonState::{Graduated, Pruned, Reverted, Tombstoned};
    if matches!(l.state, Tombstoned | Reverted | Pruned | Graduated) || !l.is_current {
        let s = l.state.as_str();
        return Err(refuse(format!(
            "'{id}' is `{s}` and cannot be approved; submit it again as a new candidate first"
        )));
    }
    if st.tombstones.contains_key(&l.tombstone_hash()) {
        return Err(PraxisError::new(
            ErrorCode::TombstonedPattern,
            format!("'{id}' matches a text that was refused for good"),
        ));
    }
    if l.is_active() {
        return Err(refuse(format!("'{id}' is already active")));
    }
    let src = l.provenance.authored_by_model.as_str();
    term.show(&format!(
        "Lesson {id} (state {}, written by {src})\n  {}\n  {}\n\nOnce approved, agents are told \
         this as a rule to follow.\nType {code} to approve, anything else to cancel: ",
        l.state.as_str(),
        l.summary,
        l.body
    ));
    let typed = term.read_line().unwrap_or_default();
    if code.is_empty() || typed.trim() != code {
        return Err(refuse("not approved: the code typed did not match"));
    }
    let mut u = l.clone();
    let who = if approver.trim().is_empty() {
        "unnamed"
    } else {
        approver.trim()
    };
    u.activation = Some(record(&u, BY_PERSON, now_ms, Vec::new(), who));
    (u.state, u.provenance.updated_at_ms) = (LessonState::Ratified, now_ms);
    u.stamp = u.compute_stamp();
    Ok(vec![WalRecord::upsert_lesson(u)])
}

/// Bind the activation of already-active source lessons to a cross-repository copy.
/// Returns false, and changes nothing, unless every source is active.
pub fn inherit(copy: &mut Lesson, sources: &[&Lesson], at_ms: u64) -> bool {
    if sources.is_empty() || !sources.iter().all(|s| s.activation_valid()) {
        return false;
    }
    let person = sources
        .iter()
        .filter_map(|s| s.activation.as_ref())
        .all(|a| a.by == BY_PERSON);
    let from: Vec<String> = sources
        .iter()
        .map(|s| format!("copied from active lesson {}", s.id))
        .collect();
    let who = sources
        .iter()
        .filter_map(|s| s.activation.as_ref())
        .map(|a| a.approver.as_str())
        .find(|a| !a.is_empty())
        .unwrap_or("unnamed");
    let by = if person { BY_PERSON } else { BY_RECEIPTS };
    copy.activation = Some(record(copy, by, at_ms, from, who));
    true
}
