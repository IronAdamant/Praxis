//! Compact plain-word brief packing and `why_empty` explanations for `select`.

use crate::schema::{CanaryArm, Lesson, OraclePack};
use crate::velum::fence::fence_stored_data;

use super::SelectedLesson;

fn compact(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Pack active lessons, candidates, and repository checks into a `<stored-data>` fenced brief
/// within `max_b` bytes. Returns an empty string when there is nothing to show.
pub(super) fn pack_brief(
    active: Vec<SelectedLesson>,
    cands: Vec<SelectedLesson>,
    orcs: Vec<OraclePack>,
    max_b: usize,
) -> (
    Vec<SelectedLesson>,
    Vec<SelectedLesson>,
    Vec<OraclePack>,
    String,
) {
    if active.is_empty() && cands.is_empty() && orcs.is_empty() {
        return (Vec::new(), Vec::new(), Vec::new(), String::new());
    }
    let (mut raw, mut ls, mut cs, mut os) = (String::new(), Vec::new(), Vec::new(), Vec::new());
    let mut cur = fence_stored_data("").len();
    let mut try_add_line = |line: &str| {
        let s = if raw.is_empty() {
            line.to_string()
        } else {
            format!("\n{line}")
        };
        let add = fence_stored_data(&s).len().saturating_sub(29);
        let ok = cur + add <= max_b;
        if ok {
            raw.push_str(&s);
            cur += add;
        }
        ok
    };
    for l in active {
        let (sum, bd) = (compact(&l.summary), compact(&l.body));
        let hd = format!("- {} [active] {} {sum}", l.id, l.provenance_tag);
        let fl = if bd.is_empty() {
            hd.clone()
        } else {
            format!("{hd} :: {bd}")
        };
        if try_add_line(&fl) || try_add_line(&hd) {
            ls.push(l);
        }
    }
    for l in cands {
        let sum = compact(&l.summary);
        let src = l
            .source
            .as_deref()
            .map(|x| format!(" ({x})"))
            .unwrap_or_default();
        let line = format!("- {} [candidate{src}] {sum}", l.id);
        if try_add_line(&line) {
            cs.push(l);
        }
    }
    if !cs.is_empty() {
        let _ =
            try_add_line("Note: candidates are unverified; reject a wrong one with praxis_reject.");
    }
    for mut o in orcs {
        if o.stamp.is_empty() {
            o.stamp = o.compute_stamp();
        }
        let line = format!("* check {} {}", o.id, compact(&o.summary));
        if try_add_line(&line) {
            os.push(o);
        }
    }
    if raw.is_empty() {
        return (ls, cs, os, String::new());
    }
    let mut f = fence_stored_data(&raw);
    if f.len() > max_b {
        let mut e = max_b
            .saturating_sub(fence_stored_data("").len())
            .min(raw.len());
        while e > 0 && f.len() > max_b {
            while e > 0 && !raw.is_char_boundary(e) {
                e -= 1;
            }
            f = fence_stored_data(&raw[..e]);
            if f.len() > max_b {
                e = e.saturating_sub(f.len() - max_b).min(e - 1);
            }
        }
    }
    (ls, cs, os, f)
}

/// One plain sentence explaining why `select` returned no active lessons and no candidates.
pub(super) fn build_why_empty(
    lessons: &[Lesson],
    active_count: usize,
    cand_count: usize,
    rejected_count: usize,
    arm: CanaryArm,
) -> String {
    if lessons.is_empty() {
        return "Read 0 lessons and 0 candidates from the store; import existing notes with \
                `praxis candidates import` or `praxis_candidates_import`."
            .into();
    }
    if active_count == 0 && cand_count == 0 {
        return format!(
            "Read {} record(s) ({} rejected/inactive, 0 active, 0 candidates); import new \
             candidates with `praxis candidates import` or `praxis_candidates_import`.",
            lessons.len(),
            rejected_count
        );
    }
    let trial = if arm == CanaryArm::Control {
        " (trial lessons held back on this turn)"
    } else {
        ""
    };
    format!(
        "Read {} record(s) ({active_count} active, {cand_count} candidate(s)); none matched the \
         current task, files, role, or risk tier{trial}. Pass broader `task`/`files` or import \
         candidates with `praxis_candidates_import`.",
        lessons.len()
    )
}
