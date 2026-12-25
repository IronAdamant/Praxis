//! Matched baselines, conjunctive 5-gate promotion math, and immediate/manual revert breakers.

use std::collections::{BTreeMap, BTreeSet};

use crate::constitution::Constitution;
use crate::distill::{norm_key, truncate_utf8};
use crate::path_norm::{glob_match, normalize_posix_rel};
use crate::privacy_guard::redact_or_mask;
use crate::schema::{
    CanaryArm, Episode, EpisodeSignals, ErrorCode, Lesson, LessonState, PraxisError, StoreState,
    Tombstone, WalRecord,
};
use crate::velum::json::JsonValue;
use LessonState::{Canary, Ratified, Reverted, Tombstoned};

#[path = "fitness_lifecycle.rs"]
#[forbid(unsafe_code)]
mod lifecycle;
pub use lifecycle::evaluate_lifecycle;

type Res<T> = Result<T, PraxisError>;

macro_rules! jobj {
    ($($k:literal : $v:expr),+ $(,)?) => { JsonValue::object(vec![$(($k, $v)),+]) };
}
macro_rules! chk {
    ($ok:expr => $c:ident, $($a:tt)+) => {
        if !($ok) { return Err(PraxisError::new(ErrorCode::$c, format!($($a)+))); }
    };
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvaluateOptions {
    pub cohort_size: Option<u32>,
    pub cohort_rationale: Option<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateEvaluation {
    pub gate1_yield: bool,
    pub gate2_mutation: bool,
    pub gate3_stability: bool,
    pub gate4_structure: bool,
    pub gate5_tokens: bool,
    pub all_pass: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransitionEvent {
    pub entity_id: String,
    pub from_state: String,
    pub to_state: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EvaluateReport {
    pub transitions: Vec<TransitionEvent>,
    pub records: Vec<WalRecord>,
    pub gate_details: BTreeMap<String, GateEvaluation>,
}

impl GateEvaluation {
    pub fn to_json(&self) -> JsonValue {
        let b = JsonValue::Bool;
        let rs = self.reasons.iter().cloned().map(JsonValue::Str).collect();
        jobj! { "gate1_yield": b(self.gate1_yield), "gate2_mutation": b(self.gate2_mutation),
        "gate3_stability": b(self.gate3_stability), "gate4_structure": b(self.gate4_structure),
        "gate5_tokens": b(self.gate5_tokens), "all_pass": b(self.all_pass),
        "reasons": JsonValue::Array(rs) }
    }
}

impl TransitionEvent {
    pub fn to_json(&self) -> JsonValue {
        let s = |v: &str| JsonValue::Str(v.into());
        jobj! { "entity_id": s(&self.entity_id), "from_state": s(&self.from_state),
        "to_state": s(&self.to_state), "reason": s(&self.reason) }
    }
}

impl EvaluateReport {
    pub fn to_json(&self) -> JsonValue {
        let (g, t, r) = (&self.gate_details, &self.transitions, &self.records);
        let gd = g.iter().map(|(k, v)| (k.clone(), v.to_json())).collect();
        let tr = JsonValue::Array(t.iter().map(TransitionEvent::to_json).collect());
        let rc = JsonValue::Array(r.iter().map(WalRecord::to_json).collect());
        jobj! { "transitions": tr, "records": rc, "gate_details": JsonValue::Object(gd) }
    }

    pub(super) fn tr(&mut self, id: &str, f: &str, t: &str, why: impl Into<String>) {
        let (entity_id, from_state, to_state, reason) = (id.into(), f.into(), t.into(), why.into());
        self.transitions.push(TransitionEvent {
            entity_id,
            from_state,
            to_state,
            reason,
        });
    }
}

pub(crate) fn round6(x: f64) -> f64 {
    let r = (x * 1_000_000.0).round() / 1_000_000.0;
    [0.0, r][usize::from(x.is_finite() && r != 0.0)]
}

pub(super) fn max_ts(st: &StoreState) -> u64 {
    let ts = st.episodes.iter().map(|e| e.timestamp_ms);
    ts.max().unwrap_or(0)
}

pub(super) fn sorted_eps<'a>(st: &'a StoreState, extra: Option<&'a Episode>) -> Vec<&'a Episode> {
    let mut eps: Vec<&Episode> = st.episodes.iter().collect();
    if let Some(ep) = extra.filter(|ep| !eps.iter().any(|e| e.id == ep.id)) {
        eps.push(ep);
    }
    eps.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.id.cmp(&b.id)));
    eps
}

pub(super) fn inj_st(ep: &Episode, l: &Lesson) -> Option<LessonState> {
    let xs = &ep.injected_lessons;
    let r = xs.iter().find(|r| r.id == l.id && r.version == l.version)?;
    Some(r.state_at_inject)
}

pub(super) fn cohort_for<'a>(eps: &[&'a Episode], l: &Lesson) -> Vec<&'a Episode> {
    let (mut all, mut rat) = (Vec::new(), Vec::new());
    for &e in eps {
        if let Some(st) = (e.canary_arm != CanaryArm::Control)
            .then(|| inj_st(e, l))
            .flatten()
        {
            all.push(e);
            (st == Ratified).then(|| rat.push(e));
        }
    }
    let mut v = [all, rat];
    std::mem::take(&mut v[usize::from(l.state == Ratified && !v[1].is_empty())])
}

pub(super) fn scope_hit(l: &Lesson, ep: &Episode) -> bool {
    if let Some(p) = l.scope.strip_prefix("repo:") {
        if !p.is_empty() && !ep.project_id.is_empty() && ep.project_id != p {
            return false;
        }
    }
    let (gl, an) = (&l.match_spec.path_globs, &l.anchor_files);
    (gl.is_empty() && an.is_empty())
        || ep.touched_files.iter().any(|tf| {
            let n = normalize_posix_rel(tf);
            gl.iter().any(|g| glob_match(g, &n)) || an.iter().any(|a| normalize_posix_rel(a) == n)
        })
}

pub(super) fn matched_baseline<'a>(
    eps: &[&'a Episode],
    lid: &str,
    coh: &[&'a Episode],
    c: &Constitution,
) -> Option<Vec<&'a Episode>> {
    let mid = &coh.first()?.model_id;
    let (mut cnt, mut lo, mut hi) = (BTreeMap::new(), u64::MAX, 0u64);
    for &e in coh {
        let k = (&e.project_id, e.risk_tier, &e.role);
        *cnt.entry(k).or_insert(0usize) += 1;
        (lo, hi) = (lo.min(e.seq), hi.max(e.seq));
    }
    let ((pr, rk, rl), _) = cnt
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))?;
    let (min_b, win) = (c.canary.min_baseline_episodes, c.canary.baseline_window);
    let (lo, hi) = (lo.saturating_sub(1), hi.saturating_add(1));
    let (mut ctrl, mut hist) = (Vec::new(), Vec::new());
    for &e in eps {
        let ok = &e.model_id == mid && &e.project_id == pr && e.risk_tier == rk && &e.role == rl;
        if !ok || e.injected_lessons.iter().any(|r| r.id == lid) {
            continue;
        }
        (e.canary_arm == CanaryArm::Control && e.seq >= lo && e.seq <= hi).then(|| ctrl.push(e));
        (e.canary_arm != CanaryArm::Treatment && e.seq <= hi).then(|| hist.push(e));
    }
    let mut p = match () {
        _ if ctrl.len() >= min_b as usize => ctrl,
        _ if hist.len() >= min_b as usize => hist,
        _ => return None,
    };
    (p.len() > win as usize).then(|| p = p.split_off(p.len() - win as usize));
    Some(p)
}

fn gp(s: &EpisodeSignals) -> f64 {
    f64::from(u8::from(s.gen1_pass))
}
fn p01(s: &EpisodeSignals) -> f64 {
    f64::from(s.critic_confirmed_p0.saturating_add(s.critic_confirmed_p1))
}
fn mean(v: &[f64]) -> f64 {
    v.iter().sum::<f64>() / v.len() as f64
}
fn avg(eps: &[&Episode], f: fn(&EpisodeSignals) -> f64) -> f64 {
    if eps.is_empty() {
        return 0.0;
    }
    eps.iter().map(|e| f(&e.signals)).sum::<f64>() / eps.len() as f64
}
fn opts(eps: &[&Episode], f: fn(&EpisodeSignals) -> Option<f64>) -> Vec<f64> {
    eps.iter().filter_map(|e| f(&e.signals)).collect()
}
fn kill_r(s: &EpisodeSignals) -> Option<f64> {
    let t = s.mutation_killed.saturating_add(s.mutation_survived);
    let fb = (t > 0).then(|| f64::from(s.mutation_killed) / f64::from(t));
    s.mutation_kill_rate.filter(|x| x.is_finite()).or(fb)
}
fn tok_r(s: &EpisodeSignals) -> Option<f64> {
    let (ti, to) = (s.tokens_in, s.tokens_out);
    let fb = (ti > 0 && to > 0).then(|| ti as f64 / to as f64);
    s.prefill_to_decode
        .filter(|&x| x.is_finite() && x > 0.0)
        .or(fb)
}
fn med(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    let l = v.len();
    (v[(l - 1) / 2] + v[l / 2]) / 2.0
}
pub(super) fn tkeys(l: &Lesson) -> BTreeSet<String> {
    let ks = &l.match_spec.error_keys;
    ks.iter()
        .map(|k| norm_key(k))
        .filter(|k| !k.is_empty())
        .collect()
}
fn rec_r(eps: &[&Episode], ks: &BTreeSet<String>) -> f64 {
    if eps.is_empty() || ks.is_empty() {
        return 0.0;
    }
    let f = |e: &&&Episode| {
        e.failure_signatures
            .iter()
            .any(|s| ks.contains(&norm_key(&s.error_key)))
    };
    eps.iter().filter(f).count() as f64 / eps.len() as f64
}
pub(super) fn lift_of(l: &Lesson, coh: &[&Episode], base: &[&Episode]) -> f64 {
    let (gl, ks) = (avg(coh, gp) - avg(base, gp), tkeys(l));
    let br = rec_r(base, &ks);
    let rl = (!ks.is_empty() && br > 0.0).then(|| br - rec_r(coh, &ks));
    round6(rl.map_or(gl, |d| gl.max(d)).clamp(-1.0, 1.0))
}

/// Evaluate all 5 conjunctive non-compensatory promotion gates (§4.2).
pub fn evaluate_gates(
    l: &Lesson,
    c: &Constitution,
    coh: &[&Episode],
    base: &[&Episode],
) -> GateEvaluation {
    let (mut rs, ks, g) = (Vec::new(), tkeys(l), &c.gates);
    let le = |f: fn(&EpisodeSignals) -> f64| round6(avg(coh, f)) <= round6(avg(base, f));
    let all = |f: fn(&EpisodeSignals) -> bool| coh.iter().all(|e| f(&e.signals));
    let ph = all(|s| !s.gen1_pass || s.denominator_honest);
    let hon =
        !g.require_denominator_honesty || (ph && coh.iter().any(|e| e.signals.denominator_honest));
    let (br, cr) = (rec_r(base, &ks), rec_r(coh, &ks));
    let gl = avg(coh, gp) - avg(base, gp);
    let rec_ok =
        !ks.is_empty() && br > 0.0 && round6(cr) <= round6((1.0 - g.min_recurrence_drop) * br);
    let g1 = hon && (round6(gl) >= round6(g.min_gen1_lift) || (rec_ok && round6(gl) >= 0.0));
    (!g1).then(|| rs.push(format!("gate1: hon={hon} lift={:.4}", round6(gl))));
    let (ck, bk) = (opts(coh, kill_r), opts(base, kill_r));
    let md = g.max_mutation_kill_drop;
    let k_ok = ck.len() < 3 || bk.len() < 3 || round6(mean(&ck)) >= round6(mean(&bk) - md);
    let g2 = all(|s| !s.tests_cannot_fail) && k_ok;
    (!g2).then(|| rs.push("gate2: mutation/weak-test".into()));
    let sf = |e: &&Episode| u64::from(e.signals.suppressions_added);
    let sup: u64 = coh.iter().map(sf).sum();
    let wrn: i64 = coh.iter().map(|e| i64::from(e.signals.warning_delta)).sum();
    let g3 = (!g.require_zero_suppressions || sup == 0)
        && (!g.require_non_increasing_warnings || wrn <= 0)
        && le(|s| f64::from(u8::from(s.halt_escalate)))
        && le(|s| f64::from(s.seam_defects))
        && le(p01);
    (!g3).then(|| rs.push(format!("gate3: sup={sup} warn={wrn} or stability")));
    let g4 = all(|s| !s.god_node_growth) && le(|s| f64::from(s.modularity_violations));
    (!g4).then(|| rs.push("gate4: structure".into()));
    let (ct, bt) = (opts(coh, tok_r), opts(base, tok_r));
    let mr = g.max_token_ratio_multiplier;
    let g5 = ct.len() < 3 || bt.len() < 3 || round6(med(ct)) <= round6(mr * med(bt));
    (!g5).then(|| rs.push("gate5: token ratio".into()));
    GateEvaluation {
        gate1_yield: g1,
        gate2_mutation: g2,
        gate3_stability: g3,
        gate4_structure: g4,
        gate5_tokens: g5,
        all_pass: g1 && g2 && g3 && g4 && g5,
        reasons: rs,
    }
}

pub(super) fn apply_revert(
    st: &StoreState,
    c: &Constitution,
    l: &Lesson,
    why: &str,
    ts: u64,
    rep: &mut EvaluateReport,
) {
    let mut u = l.clone();
    u.telemetry.revert_count = u.telemetry.revert_count.saturating_add(1);
    u.provenance.updated_at_ms = ts;
    let tomb = u.telemetry.revert_count >= c.revert.reverts_before_tombstone;
    (u.state, u.is_current) = (if tomb { Tombstoned } else { Reverted }, false);
    u.stamp = u.compute_stamp();
    let th = u.tombstone_hash();
    let safe_why = redact_or_mask(why);
    rep.tr(&u.id, l.state.as_str(), u.state.as_str(), &safe_why);
    rep.records.push(WalRecord::upsert_lesson(u.clone()));
    if tomb {
        let tb = Tombstone {
            hash: th.clone(),
            kind: u.kind,
            error_keys: u.match_spec.error_keys.clone(),
            summary_preview: truncate_utf8(&redact_or_mask(&u.summary), 160),
            reason: safe_why,
            created_at_ms: ts,
            source_lesson_id: Some(u.id.clone()),
            by: String::new(),
            extra: BTreeMap::new(),
        };
        rep.records.push(WalRecord::AddTombstone(tb));
    }
    let h = &st.lesson_history;
    let prev = match u.supersedes.as_deref().filter(|s| *s != u.id) {
        Some(id) => st
            .lessons
            .get(id)
            .or_else(|| h.iter().rev().find(|x| x.id == id)),
        None => h
            .iter()
            .filter(|x| x.id == u.id && x.version < u.version && x.state == Ratified)
            .max_by_key(|x| x.version),
    };
    let ok_p =
        |p: &&Lesson| !(tomb && p.tombstone_hash() == th) && matches!(p.state, Ratified | Canary);
    if let Some(mut p) = prev.filter(ok_p).cloned() {
        (p.is_current, p.provenance.updated_at_ms) = (true, ts);
        (p.id == u.id).then(|| p.telemetry.revert_count = u.telemetry.revert_count);
        p.stamp = p.compute_stamp();
        rep.records.push(WalRecord::upsert_lesson(p));
    }
}

fn imm_reason(eps: &[&Episode], l: &Lesson, ep: &Episode, c: &Constitution) -> Option<String> {
    let ctrl = ep.canary_arm == CanaryArm::Control;
    let (inj, rc) = (!ctrl && inj_st(ep, l).is_some(), &c.revert);
    if ep.signals.suppressions_added > 0 && (inj || (!ctrl && scope_hit(l, ep))) {
        let (n, id) = (ep.signals.suppressions_added, &ep.id);
        return Some(format!("revert(b): sup={n} on {id}"));
    }
    if !inj {
        return None;
    }
    let mut coh = cohort_for(eps, l);
    coh.retain(|e| e.model_id == ep.model_id);
    let bad = |e: &&&Episode| !e.signals.denominator_honest || e.signals.tests_cannot_fail;
    let dish = coh.iter().rev().take_while(bad).count();
    if dish >= rc.max_consecutive_dishonest_runs as usize {
        return Some(format!("revert(a): {dish} dishonest/weak"));
    }
    let base = matched_baseline(eps, &l.id, &coh, c)?;
    let (ck, bk) = (opts(&coh, kill_r), opts(&base, kill_r));
    if ck.len() >= 3 && bk.len() >= 3 {
        let kd = mean(&bk) - mean(&ck);
        if round6(kd) > round6(rc.immediate_mutation_drop_trigger) {
            return Some(format!("revert(c): kill drop {:.4}", round6(kd)));
        }
    }
    if coh.len() >= rc.min_episodes_for_gen1_revert as usize {
        let d = avg(&base, gp) - avg(&coh, gp);
        if round6(d) > round6(rc.immediate_gen1_drop_trigger) {
            return Some(format!("revert(d): gen1 drop {:.4}", round6(d)));
        }
    }
    if coh.len() >= 3 {
        let (cr, br) = (round6(avg(&coh, p01)), round6(avg(&base, p01)));
        if (br > 0.0 && cr > round6(2.0 * br)) || (br == 0.0 && cr >= 0.5) {
            return Some(format!("revert(e): p0/p1 {cr:.4} vs {br:.4}"));
        }
    }
    None
}

/// Evaluate all immediate revert breakers on every ingested episode (§4.3).
pub fn evaluate_immediate_reverts(
    st: &StoreState,
    c: &Constitution,
    ep: &Episode,
) -> EvaluateReport {
    let (mut rep, eps) = (EvaluateReport::default(), sorted_eps(st, Some(ep)));
    for l in st.lessons.values() {
        if matches!(l.state, Canary | Ratified) {
            if let Some(why) = imm_reason(&eps, l, ep, c) {
                apply_revert(st, c, l, &why, ep.timestamp_ms, &mut rep);
            }
        }
    }
    rep
}

/// Manually revert a lesson version (increments `revert_count`, restores prior version or tombstones).
pub fn manual_revert(
    st: &StoreState,
    c: &Constitution,
    lid: &str,
    reason: &str,
) -> Res<EvaluateReport> {
    chk!(!reason.trim().is_empty() => UsageError, "empty revert reason");
    let nf = || PraxisError::new(ErrorCode::UsageError, format!("'{lid}' not found"));
    let l = st.lessons.get(lid).ok_or_else(nf)?;
    chk!(l.state != Tombstoned => TombstonedPattern, "'{lid}' tombstoned");
    let mut rep = EvaluateReport::default();
    apply_revert(st, c, l, reason.trim(), max_ts(st), &mut rep);
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(q: u64, m: &str, arm: &str, l: Option<(&str, u32)>, p: bool) -> Episode {
        let ij = |(id, v)| format!(r#"{{"id":"{id}","version":{v},"state_at_inject":"canary"}}"#);
        let (inj, t) = (l.map_or(String::new(), ij), q * 1000);
        let j = format!(
            r#"{{"id":"ep_{q}","seq":{q},"timestamp_ms":{t},"project_id":"p1","role":"builder","model_id":"{m}","canary_arm":"{arm}","risk_tier":"R1","touched_files":["src/a.rs"],"injected_lessons":[{inj}],"signals":{{"gen1_pass":{p},"tests_executed":10,"denominator_honest":true,"mutation_kill_rate":0.9,"prefill_to_decode":10.0}}}}"#
        );
        Episode::from_json(&JsonValue::parse(&j).unwrap()).unwrap()
    }
    fn lsn(id: &str, state: LessonState, v: u32, s: &str) -> Lesson {
        let st = state.as_str();
        let j = format!(
            r#"{{"id":"{id}","scope":"repo:p1","state":"{st}","version":{v},"summary":"{s}"}}"#
        );
        Lesson::from_json(&JsonValue::parse(&j).unwrap()).unwrap()
    }

    #[test]
    fn gates_baselines_immediate_and_manual_reverts() {
        let c = Constitution::default();
        let base: Vec<_> = (1..=5).map(|i| ep(i, "g4", "none", None, i <= 3)).collect();
        let tr = |i| ep(i, "g4", "treatment", Some(("l", 1)), true);
        let coh: Vec<_> = (6..=8).map(tr).collect();
        let (br, cr): (Vec<_>, Vec<_>) = (base.iter().collect(), coh.iter().collect());
        let l = lsn("l", Canary, 1, "S");
        let chk = |f: fn(&mut Episode)| {
            let mut x = coh.clone();
            x.iter_mut().for_each(f);
            evaluate_gates(&l, &c, &x.iter().collect::<Vec<_>>(), &br)
        };
        assert!(evaluate_gates(&l, &c, &cr, &br).all_pass);
        assert!(!chk(|e| e.signals.denominator_honest = false).gate1_yield);
        assert!(!chk(|e| e.signals.mutation_kill_rate = Some(0.87)).gate2_mutation);
        assert!(!chk(|e| e.signals.warning_delta = 1).gate3_stability);
        assert!(!chk(|e| e.signals.god_node_growth = true).gate4_structure);
        assert!(!chk(|e| e.signals.prefill_to_decode = Some(12.0)).gate5_tokens);

        // Interleaved 50/50 Control baseline preferred; strict model_id isolation
        let mut pool = base.clone();
        pool.extend([9u64, 11, 13, 15, 17].map(|i| ep(i, "g4", "control", None, true)));
        let trs: Vec<_> = [10u64, 12, 14, 16].into_iter().map(tr).collect();
        pool.extend(trs.clone());
        let (pr, trr): (Vec<_>, Vec<_>) = (pool.iter().collect(), trs.iter().collect());
        let mb = matched_baseline(&pr, "l", &trr, &c).unwrap();
        assert!(mb.len() == 5 && mb.iter().all(|e| e.canary_arm == CanaryArm::Control));
        let om = ep(20, "other", "treatment", Some(("l", 1)), true);
        assert!(matched_baseline(&pr, "l", &[&om], &c).is_none());

        // Revert(b) restores v1, ignores unrelated scope; 2nd revert tombstones
        let add_e = |s: &mut StoreState, e| s.apply(&WalRecord::append_episode(e));
        let b5 =
            |s: &mut StoreState| (1..=5).for_each(|i| add_e(s, ep(i, "g4", "none", None, true)));
        let mut sr = StoreState::new();
        b5(&mut sr);
        let mut l2 = lsn("lr", Canary, 2, "V2");
        l2.match_spec.path_globs = vec!["src/a.rs".into()];
        let _ = [lsn("lr", Ratified, 1, "V1"), l2].map(|x| sr.apply(&WalRecord::upsert_lesson(x)));
        let mut un = ep(6, "g4", "none", None, true);
        (un.touched_files, un.signals.suppressions_added) = (vec!["src/other.rs".into()], 1);
        assert!(evaluate_immediate_reverts(&sr, &c, &un).records.is_empty());
        let mut es = ep(7, "g4", "treatment", Some(("lr", 2)), true);
        es.signals.suppressions_added = 1;
        let r1 = evaluate_immediate_reverts(&sr, &c, &es);
        r1.records.iter().for_each(|x| sr.apply(x));
        let lr = &sr.lessons["lr"];
        assert!((lr.version, lr.state, lr.telemetry.revert_count) == (1, Ratified, 1));
        assert!(manual_revert(&sr, &c, "lr", " ").unwrap_err().code == ErrorCode::UsageError);
        let rm = manual_revert(&sr, &c, "lr", "bad").unwrap();
        rm.records.iter().for_each(|x| sr.apply(x));
        let lr = &sr.lessons["lr"];
        assert!(rm.to_json().get("transitions").is_some() && lr.state == Tombstoned);
        assert!(sr.tombstones.contains_key(&lr.tombstone_hash()));
        let e2 = manual_revert(&sr, &c, "lr", "x").unwrap_err().code;
        assert_eq!(e2, ErrorCode::TombstonedPattern);

        // Breakers (a) consecutive dishonest (non-consecutive ignored), (c) kill, (d) gen1/abnormal, (e) P0/P1
        for (id, m) in [("ba", 0usize), ("bc", 1), ("bd", 2), ("be", 3)] {
            let mut s2 = StoreState::new();
            b5(&mut s2);
            s2.apply(&WalRecord::upsert_lesson(lsn(id, Canary, 1, id)));
            if m == 0 {
                let mut d0 = ep(8, "g4", "treatment", Some((id, 1)), true);
                d0.signals.denominator_honest = false;
                let e9 = ep(9, "g4", "treatment", Some((id, 1)), true);
                add_e(&mut s2, d0);
                add_e(&mut s2, e9.clone());
                assert!(evaluate_immediate_reverts(&s2, &c, &e9).records.is_empty());
            }
            let mut last = ep(10, "g4", "treatment", Some((id, 1)), true);
            for k in 0..[2u64, 3, 5, 3][m] {
                let mut e = ep(10 + k, "g4", "treatment", Some((id, 1)), m != 2);
                match m {
                    0 => e.signals.denominator_honest = false,
                    1 => e.signals.mutation_kill_rate = Some(0.80),
                    2 => e.signals.halt_escalate = true,
                    _ => e.signals.critic_confirmed_p0 = 1,
                }
                add_e(&mut s2, e.clone());
                last = e;
            }
            let rr = evaluate_immediate_reverts(&s2, &c, &last);
            rr.records.iter().for_each(|x| s2.apply(x));
            assert_eq!(s2.lessons[id].state, Reverted);
        }
    }
}
