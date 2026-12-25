//! Rejecting lessons (permanent tombstone) and plain-line lesson listing for humans.

use std::collections::BTreeMap;

use crate::privacy_guard::{redact_error_key, redact_or_mask};
use crate::schema::{
    ErrorCode, Lesson, LessonState, PraxisError, StoreState, Tombstone, WalRecord,
};
use crate::velum::json::JsonValue::{self, Bool, Str};

/// Outcome of rejecting a lesson.
#[derive(Debug, Clone, PartialEq)]
pub struct RejectResult {
    pub lesson_id: String,
    pub tombstone_hash: String,
    pub already_rejected: bool,
    pub reason: String,
    pub by: String,
    pub records: Vec<WalRecord>,
}

impl RejectResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("ok", Bool(true)),
            ("lesson_id", Str(self.lesson_id.clone())),
            ("state", Str("tombstoned".into())),
            ("tombstone_hash", Str(self.tombstone_hash.clone())),
            ("already_rejected", Bool(self.already_rejected)),
            ("reason", Str(self.reason.clone())),
            ("by", Str(self.by.clone())),
        ])
    }
}

fn trunc_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Permanently reject a lesson: marks it `tombstoned` and adds a `Tombstone` record so it is
/// never offered by `select` and never re-imported from the same text.
///
/// Over MCP (`via_mcp == true`), active lessons (`is_active()`) are refused; switching off an
/// active lesson stays with the CLI (`praxis reject` or `praxis revert`).
pub fn reject_lesson(
    st: &StoreState,
    id: &str,
    reason: &str,
    by: &str,
    via_mcp: bool,
    now_ms: u64,
) -> Result<RejectResult, PraxisError> {
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(PraxisError::new(
            ErrorCode::UsageError,
            "reject requires a non-empty reason",
        ));
    }
    let l = st.lessons.get(id).ok_or_else(|| {
        PraxisError::new(ErrorCode::UsageError, format!("lesson '{id}' not found"))
    })?;
    if via_mcp && l.is_active() {
        return Err(PraxisError::new(
            ErrorCode::GateFailed,
            format!(
                "cannot reject active lesson '{id}' over MCP; use `praxis reject --id {id} --reason ...` \
                 or `praxis revert` from the CLI"
            ),
        ));
    }
    let safe_reason = redact_or_mask(reason);
    let safe_by = redact_or_mask(by);
    let th = l.tombstone_hash();
    if l.state == LessonState::Tombstoned && st.tombstones.contains_key(&th) {
        return Ok(RejectResult {
            lesson_id: l.id.clone(),
            tombstone_hash: th,
            already_rejected: true,
            reason: safe_reason,
            by: safe_by,
            records: Vec::new(),
        });
    }
    let mut u = l.clone();
    u.state = LessonState::Tombstoned;
    u.activation = None;
    u.provenance.updated_at_ms = now_ms;
    u.stamp = u.compute_stamp();

    let prev = redact_or_mask(&u.summary);
    let safe_keys: Vec<String> = u
        .match_spec
        .error_keys
        .iter()
        .map(|k| redact_error_key(k))
        .collect();
    let tb = Tombstone {
        hash: th.clone(),
        kind: u.kind,
        error_keys: safe_keys,
        summary_preview: trunc_utf8(prev.trim(), 160),
        reason: safe_reason.clone(),
        created_at_ms: now_ms,
        source_lesson_id: Some(u.id.clone()),
        by: safe_by.clone(),
        extra: BTreeMap::new(),
    };
    Ok(RejectResult {
        lesson_id: u.id.clone(),
        tombstone_hash: th,
        already_rejected: false,
        reason: safe_reason,
        by: safe_by,
        records: vec![WalRecord::upsert_lesson(u), WalRecord::AddTombstone(tb)],
    })
}

/// Plain-language status label for humans reading `praxis lessons` or `inspect`.
pub fn plain_status(l: &Lesson) -> &'static str {
    if l.is_active() {
        "active"
    } else {
        match l.state {
            LessonState::Observed | LessonState::Candidate => "candidate",
            LessonState::Canary => "candidate (on trial)",
            LessonState::Ratified => "candidate (unactivated)",
            LessonState::StaleAnchor => "stale",
            LessonState::Graduated => "graduated",
            LessonState::Reverted => "switched off",
            LessonState::Tombstoned => "rejected",
            LessonState::Pruned => "pruned",
        }
    }
}

/// Format all lessons as compact, plain lines for a human (`praxis lessons`).
pub fn format_lessons_plain(
    lessons: &[Lesson],
    tombstones: &BTreeMap<String, Tombstone>,
) -> String {
    if lessons.is_empty() {
        return "No lessons or candidates in store. Import candidates with `praxis candidates import`."
            .into();
    }
    let mut sorted = lessons.to_vec();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let mut lines = Vec::with_capacity(sorted.len());
    for l in &sorted {
        let st = plain_status(l);
        let src = l
            .provenance
            .source
            .as_ref()
            .map(|s| format!(" [from {}:{}]", s.path, s.locator))
            .unwrap_or_default();
        let rej = if l.state == LessonState::Tombstoned {
            tombstones
                .get(&l.tombstone_hash())
                .map(|t| format!(" (rejected: {})", t.reason))
                .unwrap_or_default()
        } else {
            String::new()
        };
        lines.push(format!("{} | {} | {}{}{}", l.id, st, l.summary, src, rej));
    }
    lines.join("\n")
}
