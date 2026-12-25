//! Write-side `praxis-mcp` handlers (`praxis_ingest`, `praxis_distill`, `praxis_evaluate`) and end-to-end tool tests.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    adapters_suite as suite, distill, episode_gate, extract_standalone as ext, fitness, git_util,
    path_norm, privacy_guard, receipts,
    schema::{Episode, FailureClass, FailureSignature, InjectedLessonRef, Lesson, WalRecord},
    store,
    velum::{
        crypto::{sha256_hex, uuid_v7},
        json::JsonValue::{self, Array, Bool, Int, Object},
    },
};

use super::mcp_tools::{
    abool, aget, astr, inv, jmap, js, ok_j, pe, read_confined, Ctx, StorePaths, TRes,
};
use super::mcp_validate::looks_like_log_path;

const INGEST_FIELD_MAP: &str = "\
episode_token:id role:role agent_id:agent_id host:host provider:provider model_id:model_id \
canary_arm:canary_arm risk_tier:risk_tier files:touched_files injected_oracles:injected_oracles \
signals:signals failure_signatures:failure_signatures";

pub(super) fn do_ingest(paths: &StorePaths, a: &JsonValue) -> TRes {
    let c = Ctx::load(paths)?;
    let mut obj = match aget(a, "episode") {
        Some(v) if v.as_object().is_some() => v.clone(),
        Some(_) => return Err(inv("episode must be an object")),
        None => Object(Vec::new()),
    };
    for (src, dst) in INGEST_FIELD_MAP
        .split_whitespace()
        .filter_map(|p| p.split_once(':'))
    {
        if let Some(v) = aget(a, src) {
            obj.set_key(dst, v.clone());
        }
    }
    if let Some(v) = aget(a, "injected_lessons") {
        let (loc, glb) = (&c.view.local.lessons, &c.view.global.lessons);
        let arr = v.as_array().ok_or_else(|| inv("injected_lessons array"))?;
        let norm: Vec<_> = arr
            .iter()
            .map(|it| match it.as_str() {
                Some(id) => {
                    let mut r = InjectedLessonRef {
                        id: id.into(),
                        ..Default::default()
                    };
                    if let Some(x) = loc.get(id).or_else(|| glb.get(id)) {
                        (r.version, r.stamp, r.state_at_inject) =
                            (x.version, x.stamp.clone(), x.state);
                    }
                    r.to_json()
                }
                None => it.clone(),
            })
            .collect();
        obj.set_key("injected_lessons", Array(norm));
    }
    if astr(&obj, "id").is_none() {
        obj.set_key("id", js(format!("ep_{}", uuid_v7())));
    }
    let mut ep = Episode::from_json(&obj).map_err(pe)?;
    if ep.timestamp_ms == 0 {
        let dur = SystemTime::now().duration_since(UNIX_EPOCH);
        ep.timestamp_ms = dur.map_or(0, |d| d.as_millis() as u64);
    }
    if ep.os_platform.is_empty() {
        ep.os_platform = std::env::consts::OS.into();
    }
    let rp = c.repo.as_deref();
    if let Some(r) = rp {
        if ep.project_id.is_empty() {
            ep.project_id = git_util::project_id(r);
        }
        if ep.git_head_tree.is_empty() {
            ep.git_head_tree = git_util::head_tree_hash(r).unwrap_or_default();
        }
        if ep.touched_files.is_empty() {
            ep.touched_files = git_util::touched_files_since(r, "HEAD");
        } else {
            ep.touched_files = ep
                .touched_files
                .iter()
                .map(|f| path_norm::normalize_repo_rel(Some(r), f))
                .collect();
        }
    }
    if let Some(raw) = astr(a, "from_log") {
        let txt = if looks_like_log_path(raw) {
            let r = rp.ok_or_else(|| inv("from_log file path requires a repository root"))?;
            read_confined(r, raw).map_err(pe)?
        } else {
            raw.into()
        };
        let df = rp.and_then(|r| git_util::diff_unified_zero(r, "HEAD").ok());
        let ex = ext::extract_from_log(&txt, df.as_deref(), &ep.touched_files);
        let (s, e) = (&mut ep.signals, &ex.signals);
        (s.tests_executed, s.tests_passed, s.tests_failed) =
            (e.tests_executed, e.tests_passed, e.tests_failed);
        (s.tests_skipped, s.denominator_honest, s.gen1_pass) =
            (e.tests_skipped, e.denominator_honest, e.gen1_pass);
        s.suppressions_added = s.suppressions_added.max(e.suppressions_added);
        s.attempts = s.attempts.max(1);
        ep.risk_tier = ep.risk_tier.max(ex.risk_tier);
        if ep.languages.is_empty() {
            ep.languages = ex.languages;
        }
        ep.failure_signatures.extend(ex.failure_signatures);
    }
    if let Some(r) = rp.filter(|_| abool(a, "from_siblings", false)) {
        let sn = Ctx::suite_of(r);
        suite::apply_suite_patch(&mut ep.signals, &sn.signals_patch);
        if let Some(rt) = sn.chisel.as_ref().and_then(|x| x.risk_tier) {
            ep.risk_tier = ep.risk_tier.max(rt);
        }
        ep.tool_ledger = sn.tool_ledger;
    }
    if ep.languages.is_empty() {
        ep.languages = ext::detect_languages(&ep.touched_files);
    }
    if abool(a, "terminated_abnormally", false) {
        (ep.signals.gen1_pass, ep.signals.halt_escalate) = (false, true);
        if ep.failure_signatures.is_empty() {
            let fg = ep
                .touched_files
                .first()
                .cloned()
                .unwrap_or_else(|| "*".into());
            ep.failure_signatures.push(FailureSignature {
                sig_hash: format!("sha256:{}", sha256_hex(b"harness_or_fixture_defect")),
                failure_class: FailureClass::HarnessOrFixtureDefect,
                error_key: "terminated_abnormally".into(),
                file_glob: fg,
                ..Default::default()
            });
        }
    }
    receipts::attach(&mut ep, rp, c.proj.as_deref());
    if abool(a, "from_siblings", false) {
        receipts::apply_evidence_signals(&mut ep);
    }
    privacy_guard::redact_episode_signatures(&mut ep);
    if let Some(why) = episode_gate::nothing_in_it(&ep) {
        return ok_j(JsonValue::object(vec![
            ("kept", Bool(false)),
            ("why_not_kept", js(why)),
            ("episode_id", js(ep.id)),
        ]));
    }
    let shadow = abool(a, "shadow", false);
    let pd = c
        .proj
        .as_deref()
        .ok_or_else(|| inv("no project store dir"))?;
    let (st, (ep_out, rev)) = store::transact(pd, rp, |cur| {
        let mut ep_l = ep.clone();
        // P-P2-8: unconditionally server-assign seq; ignore caller-supplied seq.
        ep_l.seq = cur.alloc_next_seq()?;
        let mut after = cur.clone();
        let app = WalRecord::append_episode(ep_l.clone());
        after.apply(&app);
        let rev = fitness::evaluate_immediate_reverts(&after, &c.con, &ep_l);
        let mut recs = vec![app];
        if !shadow {
            recs.extend(rev.records.clone());
        }
        Ok((recs, (ep_l, rev)))
    })
    .map_err(pe)?;
    let trs = jmap(&rev.transitions, |t| t.to_json());
    ok_j(JsonValue::object(vec![
        ("kept", Bool(true)),
        ("episode_id", js(ep_out.id)),
        ("seq", Int(i64::try_from(ep_out.seq).unwrap_or(i64::MAX))),
        ("shadow", Bool(shadow)),
        ("reverted", Bool(!shadow && !rev.transitions.is_empty())),
        ("reverts_triggered", Bool(!rev.transitions.is_empty())),
        ("transitions", trs),
        ("state_hash", js(st.state_hash())),
    ]))
}

pub(super) fn do_distill(paths: &StorePaths, a: &JsonValue) -> TRes {
    let (c, dry) = (Ctx::load(paths)?, abool(a, "dry_run", false));
    let rp = c.repo.as_deref();
    let pid = rp.map(git_util::project_id).unwrap_or_default();
    if let Some(dv) = aget(a, "draft") {
        let mut cp = dv.clone();
        if cp.get("id").is_none() {
            cp.set_key("id", js(""));
        }
        let (lesson, g, con) = (Lesson::from_json(&cp).map_err(pe)?, &c.view.global, &c.con);
        if dry {
            let recs = distill::submit_agent_draft_checked(&c.view.local, g, con, &pid, lesson)
                .map_err(pe)?;
            let mut s = c.view.local;
            recs.iter().for_each(|r| s.apply(r));
            return ok_j(JsonValue::object(vec![
                ("dry_run", Bool(true)),
                ("records", jmap(&recs, WalRecord::to_json)),
                ("state_hash", js(s.state_hash())),
            ]));
        }
        let pd = c
            .proj
            .as_deref()
            .ok_or_else(|| inv("no project store dir"))?;
        let (st, recs) = store::transact(pd, rp, |cur| {
            let r = distill::submit_agent_draft_checked(cur, g, con, &pid, lesson.clone())?;
            Ok((r.clone(), r))
        })
        .map_err(pe)?;
        return ok_j(JsonValue::object(vec![
            ("dry_run", Bool(false)),
            ("records", jmap(&recs, WalRecord::to_json)),
            ("state_hash", js(st.state_hash())),
        ]));
    }
    let caps = if abool(a, "from_siblings", false) {
        rp.map(|r| Ctx::suite_of(r).failure_capsules)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let opts = distill::DistillOptions {
        dry_run: dry,
        capsules: caps,
    };
    if dry {
        let res = distill::distill_state(&c.view.local, &c.con, &pid, &opts);
        let mut j = res.to_json();
        j.set_key("dry_run", Bool(true));
        return ok_j(j);
    }
    let pd = c
        .proj
        .as_deref()
        .ok_or_else(|| inv("no project store dir"))?;
    let (_, res) = store::transact(pd, rp, |cur| {
        let res = distill::distill_state(cur, &c.con, &pid, &opts);
        let recs = res.records.clone();
        Ok((recs, res))
    })
    .map_err(pe)?;
    let mut j = res.to_json();
    j.set_key("dry_run", Bool(false));
    ok_j(j)
}

pub(super) fn do_evaluate(paths: &StorePaths, a: &JsonValue) -> TRes {
    let (c, dry) = (Ctx::load(paths)?, abool(a, "dry_run", false));
    let cs = aget(a, "cohort_size")
        .map(|v| {
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| inv("cohort_size"))
        })
        .transpose()?;
    let opts = fitness::EvaluateOptions {
        cohort_size: cs,
        cohort_rationale: astr(a, "cohort_rationale").map(Into::into),
        dry_run: dry,
    };
    if dry {
        let rep = fitness::evaluate_lifecycle(&c.view.local, &c.con, c.repo.as_deref(), &opts);
        let mut j = rep.to_json();
        j.set_key("dry_run", Bool(true));
        return ok_j(j);
    }
    let pd = c
        .proj
        .as_deref()
        .ok_or_else(|| inv("no project store dir"))?;
    let (_, rep) = store::transact(pd, c.repo.as_deref(), |cur| {
        let rep = fitness::evaluate_lifecycle(cur, &c.con, c.repo.as_deref(), &opts);
        let recs = rep.records.clone();
        Ok((recs, rep))
    })
    .map_err(pe)?;
    let mut j = rep.to_json();
    j.set_key("dry_run", Bool(false));
    ok_j(j)
}

#[cfg(test)]
#[path = "mcp_write_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
