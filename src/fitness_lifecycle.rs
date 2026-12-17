//! Full lesson & oracle lifecycle evaluator: telemetry, canary promotion, drift, graduation, pruning.

use std::collections::BTreeMap;
use std::path::Path;

use crate::activation;
use crate::constitution::Constitution;
use crate::distill::norm_key;
use crate::git_util::anchor_exists_in_head;
use crate::schema::{
    CanaryArm, Episode, Lesson, LessonState, OracleState, StoreState, Transferability, WalRecord,
};
use LessonState::{Canary, Candidate, Graduated, Pruned, Ratified, StaleAnchor};

use super::{
    apply_revert, cohort_for, evaluate_gates, inj_st, lift_of, matched_baseline, max_ts, scope_hit,
    sorted_eps, tkeys, EvaluateOptions, EvaluateReport, GateEvaluation,
};

fn refresh_tel(eps: &[&Episode], l: &mut Lesson, c: &Constitution) {
    let mut inj = Vec::new();
    for &e in eps {
        if e.canary_arm != CanaryArm::Control {
            if let Some(st) = inj_st(e, l) {
                inj.push((e, st));
            }
        }
    }
    if inj.is_empty() {
        return;
    }
    let (ic, ks) = (l.state == Canary, tkeys(l));
    let cc = if ic {
        inj.len()
    } else {
        inj.iter().filter(|x| x.1 == Canary).count()
    } as u32;
    let rc = if ic {
        0
    } else {
        inj.iter().filter(|x| x.1 == Ratified).count() as u32
    };
    let mut by_m: BTreeMap<String, Vec<&Episode>> = BTreeMap::new();
    for &(ep, _) in &inj {
        by_m.entry(ep.model_id.clone()).or_default().push(ep);
    }
    let mut lifts: BTreeMap<String, Option<f64>> = BTreeMap::new();
    for (mid, meps) in &by_m {
        let lv = matched_baseline(eps, &l.id, meps, c).map(|b| lift_of(l, meps, &b));
        lifts.insert(mid.clone(), lv);
    }
    let hit = |ep: &Episode, lv: Option<f64>| {
        (ep.signals.causal_fix_verified && scope_hit(l, ep))
            || ep
                .failure_signatures
                .iter()
                .any(|s| s.resolved_by_episode && ks.contains(&norm_key(&s.error_key)))
            || (ep.signals.gen1_pass
                && ep.signals.denominator_honest
                && lv.is_some_and(|v| v > 0.0))
    };
    let (mut tot, mut gstk, mut ms) = (0u32, 0u32, Vec::new());
    for (mid, meps) in &by_m {
        let (lv, mut cat, mut stk) = (lifts[mid], 0u32, 0u32);
        for ep in meps {
            if hit(ep, lv) {
                (cat, stk) = (cat + 1, 0);
            } else {
                stk += 1;
            }
        }
        tot = tot.saturating_add(cat);
        ms.push((mid.clone(), meps.len() as u32, cat, stk, lv));
    }
    for &(ep, _) in &inj {
        gstk = if hit(ep, lifts[&ep.model_id]) {
            0
        } else {
            gstk + 1
        };
    }
    let tm = &mut l.telemetry;
    tm.canary_episodes = if ic { cc } else { tm.canary_episodes.max(cc) };
    tm.ratified_episodes = rc;
    tm.prevented_recurrences = tm.prevented_recurrences.max(tot);
    tm.zero_catch_streak = gstk;
    for (mid, n, cat, stk, lv) in ms {
        let e = tm.per_model_stats.entry(mid).or_default();
        (e.injected, e.catches, e.zero_catch_streak, e.lift) = (n, cat, stk, lv);
    }
    if let Some(lv) = inj.last().and_then(|(e, _)| lifts[&e.model_id]) {
        tm.last_lift_score = Some(lv);
    }
}

fn put(w: &mut StoreState, r: &mut EvaluateReport, mut l: Lesson) {
    l.stamp = l.compute_stamp();
    let rec = WalRecord::UpsertLesson(l);
    w.apply(&rec);
    r.records.push(rec);
}

/// Promotion counts only `eps`: episodes whose test run Praxis re-read, one per tree.
/// `said` is how many episodes named the lesson at all, checked or not.
#[allow(clippy::too_many_arguments)]
fn step_canary(
    l: &mut Lesson,
    eps: &[&Episode],
    said: usize,
    w: &mut StoreState,
    c: &Constitution,
    o: &EvaluateOptions,
    ts: u64,
    rep: &mut EvaluateReport,
) -> bool {
    let (fl, ceil, ot) = (
        c.applicable_canary_floor(l),
        c.canary.ceiling_episodes,
        l.telemetry.target_episodes,
    );
    let bt = if ot == 0 {
        c.canary.default_episodes
    } else {
        ot
    };
    l.telemetry.target_episodes = o.cohort_size.unwrap_or(bt).clamp(fl, ceil);
    if let (Some(_), Some(r)) = (o.cohort_size, &o.cohort_rationale) {
        l.telemetry.cohort_rationale = r.clone();
    }
    let tgt = l.telemetry.target_episodes as usize;
    let mut by_m: BTreeMap<String, Vec<&Episode>> = BTreeMap::new();
    for ep in cohort_for(eps, l) {
        by_m.entry(ep.model_id.clone()).or_default().push(ep);
    }
    if !by_m.values().any(|m| m.len() >= tgt) {
        let most = by_m.values().map(Vec::len).max().unwrap_or(0);
        let why = format!(
            "waiting: {most} of {tgt} episodes with a checked test run (a Trammel receipt for \
             the tree, one per tree); {said} episode(s) named this lesson in all, and what a \
             caller declares does not count"
        );
        let ev = GateEvaluation {
            reasons: vec![why],
            ..Default::default()
        };
        rep.gate_details.insert(l.id.clone(), ev);
    }
    for (mid, meps) in by_m {
        if meps.len() < tgt {
            continue;
        }
        let (ev, lift) = match matched_baseline(eps, &l.id, &meps, c) {
            Some(b) => (evaluate_gates(l, c, &meps, &b), Some(lift_of(l, &meps, &b))),
            None => (
                GateEvaluation {
                    reasons: vec![format!("insufficient baseline '{mid}'")],
                    ..Default::default()
                },
                None,
            ),
        };
        rep.gate_details.insert(l.id.clone(), ev.clone());
        if ev.all_pass && activation::by_receipts(l, &meps, ts) {
            l.provenance.updated_at_ms = ts;
            if !l.provenance.validated_on_models.contains(&mid) {
                l.provenance.validated_on_models.push(mid.clone());
                l.provenance.validated_on_models.sort();
            }
            if let Some(lv) = lift {
                l.telemetry.last_lift_score = Some(lv);
                l.telemetry
                    .per_model_stats
                    .entry(mid.clone())
                    .or_default()
                    .lift = Some(lv);
            }
            rep.tr(
                &l.id,
                "canary",
                "ratified",
                format!(
                    "5 gates passed on '{mid}' over {} checked test runs",
                    meps.len()
                ),
            );
            return false;
        }
        if meps.len() >= ceil as usize {
            let (snap, n) = (w.clone(), rep.records.len());
            let why = format!("ceiling fail: {}", ev.reasons.join("; "));
            apply_revert(&snap, c, l, &why, ts, rep);
            rep.records[n..].iter().for_each(|rec| w.apply(rec));
            return true;
        }
    }
    false
}

/// Pure deterministic full lifecycle evaluation over `(StoreState, Constitution)`.
pub fn evaluate_lifecycle(
    st: &StoreState,
    c: &Constitution,
    root: Option<&Path>,
    opts: &EvaluateOptions,
) -> EvaluateReport {
    let (ts, eps, mut w, mut rep) = (
        max_ts(st),
        sorted_eps(st, None),
        st.clone(),
        EvaluateReport::default(),
    );
    for oid in w.oracles.keys().cloned().collect::<Vec<_>>() {
        let mut o = w.oracles[&oid].clone();
        if o.state == OracleState::Active && o.telemetry.fixture_defect_count >= 2 {
            o.state = OracleState::QuarantinedOracle;
            o.stamp = o.compute_stamp();
            let why = format!("defects={}", o.telemetry.fixture_defect_count);
            rep.tr(&o.id, "active", "quarantined_oracle", why);
            let rec = WalRecord::UpsertOracle(o);
            w.apply(&rec);
            rep.records.push(rec);
        }
    }
    let chk_own = activation::checked_episodes(&eps);
    let chk: Vec<&Episode> = chk_own.iter().collect();
    let ids: Vec<String> = w.lessons.keys().cloned().collect();
    let (gc, zw) = (&c.graduation, c.pruning.zero_catch_window);
    for id in &ids {
        let orig = w.lessons[id].clone();
        if !matches!(orig.state, Canary | Ratified | StaleAnchor) {
            continue;
        }
        let (mut l, mut rev) = (orig.clone(), false);
        refresh_tel(&eps, &mut l, c);
        if let Some(r) = root.filter(|_| l.scope.starts_with("repo:") && !l.anchor_files.is_empty())
        {
            let ok = l.anchor_files.iter().any(|a| anchor_exists_in_head(r, a));
            if l.state == Ratified && !ok {
                (l.state, l.provenance.updated_at_ms) = (StaleAnchor, ts);
                rep.tr(&l.id, "ratified", "stale_anchor", "anchors missing in HEAD");
            } else if l.state == StaleAnchor && ok {
                (
                    l.state,
                    l.telemetry.zero_catch_streak,
                    l.provenance.updated_at_ms,
                ) = (Ratified, 0, ts);
                rep.tr(
                    &l.id,
                    "stale_anchor",
                    "ratified",
                    "anchors restored in HEAD",
                );
            }
        }
        if l.state == StaleAnchor {
            let s = eps
                .iter()
                .filter(|e| e.timestamp_ms > l.provenance.updated_at_ms)
                .count() as u32;
            if s.max(l.telemetry.zero_catch_streak) >= zw {
                (l.state, l.provenance.updated_at_ms) = (Pruned, ts);
                rep.tr(
                    &l.id,
                    "stale_anchor",
                    "pruned",
                    "stale past zero_catch_window",
                );
            }
        } else if l.state == Ratified {
            let go = w
                .oracles
                .values()
                .find(|o| {
                    let lnk = l.graduated_oracle_id.as_deref() == Some(&o.id)
                        || o.graduated_from_lesson_id.as_deref() == Some(&l.id);
                    o.state == OracleState::Active
                        && lnk
                        && o.telemetry.catches >= gc.min_catches_for_oracle_graduation
                        && o.telemetry.false_positives <= gc.max_false_positives_for_oracle
                })
                .map(|o| o.id.clone());
            if let Some(oid) = go {
                (l.state, l.graduated_oracle_id, l.provenance.updated_at_ms) =
                    (Graduated, Some(oid.clone()), ts);
                rep.tr(
                    &l.id,
                    "ratified",
                    "graduated",
                    format!("graduated to {oid}"),
                );
            } else if l.transferability == Transferability::ModelHeuristic {
                for (m, s) in &mut l.telemetry.per_model_stats {
                    if !s.pruned && s.zero_catch_streak >= zw {
                        s.pruned = true;
                        l.provenance.updated_at_ms = ts;
                        let to = format!("pruned_model:{m}");
                        rep.tr(
                            &l.id,
                            "ratified",
                            &to,
                            format!("streak={}", s.zero_catch_streak),
                        );
                    }
                }
            } else if l.telemetry.zero_catch_streak >= zw {
                (l.state, l.provenance.updated_at_ms) = (Pruned, ts);
                rep.tr(
                    &l.id,
                    "ratified",
                    "pruned",
                    format!("streak={}", l.telemetry.zero_catch_streak),
                );
            }
        } else if l.state == Canary {
            let said = cohort_for(&eps, &l).len();
            rev = step_canary(&mut l, &chk, said, &mut w, c, opts, ts, &mut rep);
        }
        if !rev && l != orig {
            put(&mut w, &mut rep, l);
        }
    }
    let mut slots: BTreeMap<String, u32> = BTreeMap::new();
    for l in w.lessons.values().filter(|l| l.state == Canary) {
        *slots.entry(l.scope.clone()).or_insert(0) += 1;
    }
    for id in &ids {
        let mut l = w.lessons[id].clone();
        let open = slots.get(&l.scope).copied().unwrap_or(0) < c.canary.max_concurrent_per_scope;
        if l.state != Candidate || !open || w.tombstones.contains_key(&l.tombstone_hash()) {
            continue;
        }
        let (fl, ceil) = (c.applicable_canary_floor(&l), c.canary.ceiling_episodes);
        let tgt = opts
            .cohort_size
            .unwrap_or(c.canary.default_episodes)
            .clamp(fl, ceil);
        let rat = opts
            .cohort_rationale
            .clone()
            .unwrap_or_else(|| format!("target={tgt} [{fl},{ceil}]"));
        l.state = Canary;
        l.telemetry.target_episodes = tgt;
        l.telemetry.cohort_rationale = rat.clone();
        l.provenance.updated_at_ms = ts;
        *slots.entry(l.scope.clone()).or_insert(0) += 1;
        rep.tr(&l.id, "candidate", "canary", rat);
        put(&mut w, &mut rep, l);
    }
    let _ = opts.dry_run;
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{ModelStats, OraclePack};
    use crate::velum::json::JsonValue;
    use std::process::Command;

    fn ep(q: u64, m: &str, arm: &str, l: Option<&str>, p: bool) -> Episode {
        let inj = l.map_or(String::new(), |id| {
            format!(r#"{{"id":"{id}","version":1,"state_at_inject":"canary"}}"#)
        });
        let j = format!(
            r#"{{"id":"ep_{q}","seq":{q},"timestamp_ms":{},"project_id":"p1","role":"builder","model_id":"{m}","canary_arm":"{arm}","risk_tier":"R1","touched_files":["src/a.rs"],"injected_lessons":[{inj}],"signals":{{"gen1_pass":{p},"tests_executed":10,"denominator_honest":true,"mutation_kill_rate":0.9,"prefill_to_decode":10.0}}}}"#,
            q * 1000
        );
        Episode::from_json(&JsonValue::parse(&j).unwrap()).unwrap()
    }

    fn lsn(id: &str, state: LessonState, s: &str) -> Lesson {
        Lesson {
            id: id.into(),
            scope: "repo:p1".into(),
            state,
            version: 1,
            summary: s.into(),
            ..Default::default()
        }
    }

    #[test]
    fn floors_slots_isolation_graduation_quarantine_drift_and_pruning() {
        let (c, def, mut st) = (
            Constitution::default(),
            EvaluateOptions::default(),
            StoreState::new(),
        );
        let ev = |st: &mut StoreState, r: Option<&Path>, o: &EvaluateOptions| {
            let rep = evaluate_lifecycle(st, &c, r, o);
            rep.records.iter().for_each(|x| st.apply(x));
            rep
        };
        (1..=5)
            .for_each(|i| st.apply(&WalRecord::AppendEpisode(ep(i, "g4", "none", None, i <= 3))));
        let (mut lc, mut lh) = (lsn("lc", Candidate, "Fix"), lsn("lh", Candidate, "Style"));
        (lc.provenance.causal_proof_count, lh.transferability) =
            (1, Transferability::ModelHeuristic);
        for x in [
            lc,
            lh,
            lsn("l3", Candidate, "C3"),
            lsn("lz", Candidate, "C4"),
        ] {
            st.apply(&WalRecord::UpsertLesson(x));
        }
        let fast = EvaluateOptions {
            cohort_size: Some(2),
            cohort_rationale: Some("fast".into()),
            dry_run: false,
        };
        ev(&mut st, None, &fast);
        // Floors 3 vs 7, rationale persisted, max_concurrent_per_scope = 3 holds lz in Candidate
        assert_eq!(
            (
                st.lessons["lc"].telemetry.target_episodes,
                st.lessons["lh"].telemetry.target_episodes
            ),
            (3, 7)
        );
        assert_eq!(
            (
                st.lessons["lc"].telemetry.cohort_rationale.as_str(),
                st.lessons["lz"].state
            ),
            ("fast", Candidate)
        );

        // Mid-canary model switch isolation: 2 g4 + 2 cf stays Canary; 3rd g4 ratifies & opens slot for lz
        (6..=7).for_each(|i| {
            st.apply(&WalRecord::AppendEpisode(ep(
                i,
                "g4",
                "treatment",
                Some("lc"),
                true,
            )))
        });
        (8..=9).for_each(|i| {
            st.apply(&WalRecord::AppendEpisode(ep(
                i,
                "cf",
                "treatment",
                Some("lc"),
                true,
            )))
        });
        ev(&mut st, None, &def);
        assert_eq!(st.lessons["lc"].state, Canary);
        st.apply(&WalRecord::AppendEpisode(ep(
            10,
            "g4",
            "treatment",
            Some("lc"),
            true,
        )));
        ev(&mut st, None, &def);
        assert_eq!(st.lessons["lc"].state, Ratified);
        assert_eq!(st.lessons["lc"].provenance.validated_on_models, vec!["g4"]);
        assert_eq!(st.lessons["lz"].state, Canary);

        // Prompt -> Mechanism graduation + Oracle auto-quarantine
        let mut o1 = OraclePack {
            id: "o1".into(),
            graduated_from_lesson_id: Some("lc".into()),
            ..Default::default()
        };
        let mut ob = OraclePack {
            id: "ob".into(),
            ..Default::default()
        };
        (o1.telemetry.catches, ob.telemetry.fixture_defect_count) = (3, 2);
        [o1, ob]
            .into_iter()
            .for_each(|x| st.apply(&WalRecord::UpsertOracle(x)));
        ev(&mut st, None, &def);
        assert_eq!(
            (st.lessons["lc"].state, st.oracles["ob"].state),
            (Graduated, OracleState::QuarantinedOracle)
        );

        // Real git StaleAnchor drift -> restore
        let dir = std::env::temp_dir().join(format!("praxis_lc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/a.rs"), "fn a(){}\n").unwrap();
        let g = |a: &str| {
            assert!(Command::new("git")
                .args(a.split(' '))
                .current_dir(&dir)
                .output()
                .unwrap()
                .status
                .success())
        };
        g("init -q");
        g("add .");
        g("-c user.name=p -c user.email=p@x commit -q -m 1");
        let mut la = lsn("la", Ratified, "A");
        la.anchor_files = vec!["src/missing.rs".into()];
        st.apply(&WalRecord::UpsertLesson(la.clone()));
        ev(&mut st, Some(&dir), &def);
        assert_eq!(st.lessons["la"].state, StaleAnchor);
        (la.anchor_files, la.state) = (vec!["src/a.rs".into()], StaleAnchor);
        st.apply(&WalRecord::UpsertLesson(la));
        ev(&mut st, Some(&dir), &def);
        assert_eq!(st.lessons["la"].state, Ratified);
        let _ = std::fs::remove_dir_all(&dir);

        // Per-model (ModelHeuristic) vs global (CodebaseFact) zero-catch pruning + ceiling revert
        let (mut mh, mut cf) = (lsn("mh", Ratified, "M"), lsn("cf", Ratified, "F"));
        (mh.transferability, cf.telemetry.zero_catch_streak) =
            (Transferability::ModelHeuristic, 30);
        mh.telemetry.per_model_stats.insert(
            "cf".into(),
            ModelStats {
                injected: 30,
                zero_catch_streak: 30,
                ..Default::default()
            },
        );
        [mh, cf]
            .into_iter()
            .for_each(|x| st.apply(&WalRecord::UpsertLesson(x)));
        ev(&mut st, None, &def);
        assert!(
            st.lessons["mh"].state == Ratified
                && st.lessons["mh"].telemetry.per_model_stats["cf"].pruned
        );
        assert_eq!(st.lessons["cf"].state, Pruned);
    }
}
