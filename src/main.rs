#![forbid(unsafe_code)]

#[path = "cli_args.rs"]
#[forbid(unsafe_code)]
mod cli_args;
#[path = "cli_ops.rs"]
#[forbid(unsafe_code)]
mod cli_ops;

use std::collections::BTreeMap;

use praxis::velum::json::JsonValue::{self, Array, Bool, Float, Int, Null, Object, Str};
use praxis::velum::privacy::{redact, PrivacyMode};
use praxis::{
    adapters_suite::collect_suite_snapshot,
    constitution::Constitution,
    doctor,
    extract_standalone::compute_baseline_risk_tier,
    fitness::manual_revert,
    git_util, hooks, oracle as orc,
    promote::{prepare_promotion, PromoteTarget},
    replay::replay_jsonl,
    schema::*,
    select::{select_packet, SelectRequest},
    store::{append_records, MergedStoreView},
    test_plan::{compute_test_plan, TestPlanRequest},
};

use crate::cli_args::{
    fmt_err, fmt_human, help_text, parse_args, Command, Opts, OracleAction, OutputMode,
    TombstoneAction,
};
use crate::cli_ops::{err, merge_maps, now_ms, read_text, trunc, EnvCtx, Res};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("mcp") {
        std::process::exit(praxis::mcp::run_mcp_cli(&args[1..]));
    }
    let (code, out, err_s) = run_cli(&args, None);
    (!out.is_empty()).then(|| print!("{out}"));
    (!err_s.is_empty()).then(|| eprint!("{err_s}"));
    std::process::exit(code);
}

fn run_cli(args: &[String], ctx_ov: Option<&EnvCtx>) -> (i32, String, String) {
    let head = args.split(|a| a == "--").next().unwrap_or(&[]);
    let em =
        [OutputMode::Json, OutputMode::Human][usize::from(head.iter().any(|a| a == "--human"))];
    let (mode, cmd, o) = match parse_args(args) {
        Ok(x) => x,
        Err(e) => return fmt_err(em, e),
    };
    let ver = || format!("praxis {}\n", env!("CARGO_PKG_VERSION"));
    let res = match cmd {
        Command::Version => return (0, ver(), "".into()),
        Command::Help => return (0, help_text().into(), "".into()),
        Command::Hook => {
            let mh = hooks::is_mem_harness_mode();
            let v = hooks::render_hook_config(o.host_kind.unwrap(), &o.bin, mh);
            Ok((0, v))
        }
        _ => match ctx_ov {
            Some(c) => dispatch(c, cmd, &o),
            None => EnvCtx::from_cwd().and_then(|c| dispatch(&c, cmd, &o)),
        },
    };
    match res {
        Ok((c, v)) if mode == OutputMode::Json => {
            (c, format!("{}\n", v.to_json_string()), "".into())
        }
        Ok((c, v)) => (c, format!("{}\n", fmt_human(cmd, &v)), "".into()),
        Err(e) => fmt_err(mode, e),
    }
}

fn r6(x: f64) -> f64 {
    let r = (x * 1_000_000.0).round() / 1_000_000.0;
    [0.0, r][usize::from(x.is_finite() && r != 0.0)]
}
fn merged_oracles(m: &MergedStoreView) -> Vec<OraclePack> {
    let f = |o: OraclePack| (o.id.clone(), o);
    let b: BTreeMap<_, _> = orc::builtin_oracle_packs().into_iter().map(f).collect();
    let g = merge_maps(&b, &m.global.oracles);
    merge_maps(&g, &m.local.oracles).into_values().collect()
}

fn sum_stats(
    m: &MergedStoreView,
    lm: &BTreeMap<String, Lesson>,
    tm: &BTreeMap<String, Tombstone>,
) -> JsonValue {
    let mut by = Vec::with_capacity(LessonState::ALL.len());
    for &s in LessonState::ALL {
        let cnt = lm.values().filter(|l| l.state == s).count() as i64;
        by.push((s.as_str().into(), Int(cnt)));
    }
    let (eps, mut pass, mut sv, mut nw) = (&m.local.episodes, 0usize, 0u64, 0u64);
    for e in eps {
        pass += usize::from(e.signals.gen1_pass);
        sv += u64::from(e.signals.redundant_tests_avoided);
        nw += u64::from(e.signals.new_tests_written);
    }
    let rate = if eps.is_empty() {
        0.0
    } else {
        r6(pass as f64 / eps.len() as f64)
    };
    let (mut lsum, mut lcnt, mut lmax, mut pr) = (0.0f64, 0i64, None::<f64>, 0u64);
    for l in lm.values() {
        pr += u64::from(l.telemetry.prevented_recurrences);
        if let Some(x) = l.telemetry.last_lift_score {
            (lsum, lcnt, lmax) = (lsum + x, lcnt + 1, Some(lmax.map_or(x, |m| m.max(x))));
        }
    }
    let mn = (lcnt > 0)
        .then(|| r6(lsum / lcnt as f64))
        .map_or(Null, Float);
    let mx = lmax.map_or(Null, |x| Float(r6(x)));
    let ls = jobj! { "tracked_lessons": Int(lcnt), "mean_lift": mn, "max_lift": mx, "total_prevented_recurrences": Int(pr as i64) };
    let (ne, nl) = (Int(eps.len() as i64), Int(lm.len() as i64));
    let (no, nt) = (Int(merged_oracles(m).len() as i64), Int(tm.len() as i64));
    let nc = Int(m.local.pending_clusters.len() as i64);
    let sh = Str(m.local.state_hash());
    jobj! { "local_exists": Bool(m.local_exists), "global_exists": Bool(m.global_exists), "episodes": ne, "gen1_pass_rate": Float(rate), "lessons": nl, "lessons_by_state": Object(by), "oracles": no, "tombstones": nt, "pending_clusters": nc, "lift_summary": ls, "new_tests_written": Int(nw as i64), "redundant_tests_avoided": Int(sv as i64), "state_hash": sh }
}

fn dispatch(ctx: &EnvCtx, cmd: Command, o: &Opts) -> Res<(i32, JsonValue)> {
    match cmd {
        Command::Init => cli_ops::cmd_init(ctx, o),
        Command::Ingest => cli_ops::cmd_ingest(ctx, o),
        Command::Distill => cli_ops::cmd_distill(ctx, o),
        Command::Evaluate => cli_ops::cmd_evaluate(ctx, o),
        Command::Run => cli_ops::cmd_run(ctx, o),
        Command::ConstitutionEdit => cli_ops::cmd_constitution_edit(ctx, o),
        Command::Ready => {
            let v = doctor::check_ready(&ctx.root, ctx.global_dir.as_deref(), &ctx.project_dir);
            Ok((i32::from(v.get("ready") != Some(&Bool(true))), v))
        }
        Command::Doctor => {
            let v = doctor::run_doctor(&ctx.root, ctx.global_dir.as_deref(), &ctx.project_dir);
            let ok = v.get("ok") == Some(&Bool(true)) && v.get("ready") == Some(&Bool(true));
            Ok((i32::from(!ok), v))
        }
        Command::Select => cmd_select(ctx, o),
        Command::TestPlan => cmd_test_plan(ctx, o),
        Command::Oracle(act) => cmd_oracle(ctx, act, o),
        Command::Inspect => cmd_inspect(ctx, o),
        Command::Stats => {
            let (_, m) = (ctx.const_ro()?, ctx.merged_ro()?);
            let lm = merge_maps(&m.global.lessons, &m.local.lessons);
            let tm = merge_maps(&m.global.tombstones, &m.local.tombstones);
            Ok((0, sum_stats(&m, &lm, &tm)))
        }
        Command::Promote => cmd_promote(ctx, o),
        Command::Revert => cmd_revert(ctx, o),
        Command::Tombstone(act) => cmd_tombstone(ctx, act, o),
        Command::Replay => cmd_replay(ctx, o),
        Command::Hook | Command::Version | Command::Help => Ok((0, jobj! { "ok": Bool(true) })),
    }
}

fn cmd_select(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (lc, m) = (ctx.const_ro()?, ctx.merged_ro()?);
    let lm = merge_maps(&m.global.lessons, &m.local.lessons);
    let ls: Vec<_> = lm.into_values().collect();
    let orcs = merged_oracles(&m);
    let snap = |r| collect_suite_snapshot(r, git_util::head_tree_hash(r).as_deref());
    let suite = ctx.git_root.as_deref().map(snap);
    let rt = compute_baseline_risk_tier;
    let fb = || o.files.first().map_or(RiskTier::R0, |_| rt(&o.files, 0, 0));
    let ch = suite.as_ref().and_then(|s| s.chisel.as_ref()?.risk_tier);
    let mut req = SelectRequest::default();
    (req.repo_root, req.files) = (ctx.git_root.clone(), o.files.clone());
    req.risk_tier = o.risk_tier.or(ch).unwrap_or_else(fb);
    req.role = o.role.clone().unwrap_or_else(|| "main".into());
    req.provider = o.provider.clone().unwrap_or_else(|| "unknown".into());
    req.model_id = o.model_id.clone().unwrap_or_else(|| "unknown".into());
    (req.task, req.error_keys) = (o.task.clone(), o.error_keys.clone());
    (req.budget_bytes, req.include_canary) = (o.budget_bytes, o.include_canary);
    req.episode_seq = m.local.next_seq;
    let resp = select_packet(&ls, &orcs, &lc.constitution, &req, suite.as_ref());
    Ok((0, resp.to_json()))
}

fn cmd_test_plan(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (_, m) = (ctx.const_ro()?, ctx.merged_ro()?);
    let (orcs, ht) = (merged_oracles(&m), git_util::head_tree_hash(&ctx.root));
    let suite = collect_suite_snapshot(&ctx.root, ht.as_deref());
    let no_h = ctx.git_root.is_none()
        || (o.base == "HEAD" && git_util::head_commit_hash(&ctx.root).is_none());
    let req = TestPlanRequest {
        repo_root: &ctx.root,
        base_ref: &o.base,
        files: &o.files,
        suite: Some(&suite),
        oracles: &orcs,
        diff_override: no_h.then_some(""),
    };
    Ok((0, compute_test_plan(&req)?.to_json()))
}

fn cmd_oracle(ctx: &EnvCtx, act: OracleAction, o: &Opts) -> Res<(i32, JsonValue)> {
    let (_, m) = (ctx.const_ro()?, ctx.merged_ro()?);
    let orcs = merged_oracles(&m);
    let u = |msg: &str| err(ErrorCode::UsageError, msg);
    let find = || {
        let id = o.id.as_deref().ok_or_else(|| u("need --id"))?;
        orcs.iter()
            .find(|x| x.id == id)
            .ok_or_else(|| u(&format!("unknown '{id}'")))
    };
    match act {
        OracleAction::List => {
            let f = |x: &&OraclePack| o.id.as_deref().is_none_or(|i| x.id == i);
            let xs: Vec<_> = orcs.iter().filter(f).map(OraclePack::to_json).collect();
            let j = jobj! { "count": Int(xs.len() as i64), "oracles": Array(xs) };
            Ok((0, j))
        }
        OracleAction::Export => Ok((0, orc::export_oracle_template(find()?))),
        OracleAction::Run => {
            let p = find()?;
            let res = orc::run_oracle(p, &ctx.root, o.clean_head_check);
            let mut obj = res.to_json();
            obj.set_key("recorded", Bool(o.record));
            if o.record {
                let mut up = p.clone();
                orc::apply_oracle_run_telemetry(&mut up, &res);
                ctx.append(&[WalRecord::UpsertOracle(up.clone())])?;
                obj.set_key("oracle_state", up.state.to_json());
            }
            let bad = !res.passed || res.caught_defect || res.quarantined;
            Ok((i32::from(bad), obj))
        }
        OracleAction::Add => {
            let f = o.file.as_deref().ok_or_else(|| u("need --file"))?;
            let mut p = OraclePack::from_json(&JsonValue::parse(&read_text(f)?)?)?;
            if p.id.trim().is_empty() || p.summary.trim().is_empty() {
                return Err(u("need id and summary"));
            }
            let scan = format!("{}\n{}\n{}", p.id, p.summary, p.spec.to_json_string());
            let r = redact(&scan, PrivacyMode::Strict)
                .map_err(|e| err(ErrorCode::SecretRejected, format!("secret scan: {e}")))?;
            if r.rejected || !r.findings.is_empty() {
                return Err(err(ErrorCode::SecretRejected, "secret rejected in oracle"));
            }
            p.version = p.version.max(1);
            if p.scope.trim().is_empty() {
                p.scope = format!("repo:{}", git_util::project_id(&ctx.root));
            }
            p.stamp = p.compute_stamp();
            ctx.append(&[WalRecord::UpsertOracle(p.clone())])?;
            Ok((0, jobj! { "ok": Bool(true), "oracle": p.to_json() }))
        }
    }
}

fn cmd_inspect(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (_, m) = (ctx.const_ro()?, ctx.merged_ro()?);
    let lm = merge_maps(&m.global.lessons, &m.local.lessons);
    let tm = merge_maps(&m.global.tombstones, &m.local.tombstones);
    let idf = o.id.as_deref();
    let lok = |l: &&Lesson| o.state.is_none_or(|s| l.state == s) && idf.is_none_or(|i| l.id == i);
    let ls: Vec<_> = lm.values().filter(lok).collect();
    let eok = |e: &&Episode| {
        idf.is_none_or(|i| e.id == i || e.injected_lessons.iter().any(|r| r.id == i))
    };
    let loc = &m.local;
    let eit = loc.episodes.iter().filter(eok);
    let eps: Vec<_> = eit.map(Episode::to_json).collect();
    let (mut can, mut lift) = (Vec::new(), Vec::new());
    for l in lm.values() {
        if l.state == LessonState::Canary && idf.is_none_or(|i| l.id == i) {
            let t = &l.telemetry;
            let lf = t.last_lift_score.map_or(Null, |x| Float(r6(x)));
            can.push(jobj! { "id": Str(l.id.clone()), "version": Int(i64::from(l.version)), "canary_episodes": Int(i64::from(t.canary_episodes)), "target_episodes": Int(i64::from(t.target_episodes)), "cohort_rationale": Str(t.cohort_rationale.clone()), "last_lift_score": lf, "revert_count": Int(i64::from(t.revert_count)) });
        }
    }
    for l in &ls {
        let t = &l.telemetry;
        let pi = t.per_model_stats.iter();
        let pm: Vec<_> = pi.map(|(k, v)| (k.clone(), v.to_json())).collect();
        let lf = t.last_lift_score.map_or(Null, |x| Float(r6(x)));
        lift.push(jobj! { "lesson_id": Str(l.id.clone()), "state": l.state.to_json(), "transferability": l.transferability.to_json(), "last_lift_score": lf, "prevented_recurrences": Int(i64::from(t.prevented_recurrences)), "per_model_stats": Object(pm) });
    }
    let sum = sum_stats(&m, &lm, &tm);
    let lj = Array(ls.into_iter().map(Lesson::to_json).collect());
    let tj = Array(tm.values().map(Tombstone::to_json).collect());
    let cj = Array(loc.pending_clusters.values().map(|c| c.to_json()).collect());
    let j = jobj! { "summary": sum, "episodes": Array(eps), "lessons": lj, "canary_progress": Array(can), "tombstones": tj, "pending_clusters": cj, "lift_table": Array(lift) };
    Ok((0, j))
}

fn cmd_promote(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (lc, m) = (ctx.const_ro()?, ctx.merged_ro()?);
    let id = o.id.as_deref().unwrap_or("");
    let fb = [PromoteTarget::Relatum, PromoteTarget::Domain][usize::from(o.domain.is_some())];
    let tgt = o.target.unwrap_or(fb);
    let g = m.global_exists.then_some(&m.global);
    let art = prepare_promotion(&m.local, g, &lc.constitution, id, tgt, o.domain.as_deref())?;
    let pers = tgt == PromoteTarget::Domain && !art.records.is_empty();
    if pers {
        append_records(ctx.global_req()?, None, &art.records)?;
    }
    let mut obj = art.to_json();
    obj.set_key("ok", Bool(true));
    obj.set_key("persisted_to_global", Bool(pers));
    Ok((0, obj))
}

fn cmd_revert(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (lc, st) = (ctx.const_ro()?, ctx.local_ro()?);
    let id = o.id.as_deref().unwrap_or("");
    let rep = manual_revert(&st, &lc.constitution, id, &o.reason)?;
    ctx.append(&rep.records)?;
    let mut obj = rep.to_json();
    obj.set_key("ok", Bool(true));
    obj.set_key("lesson_id", Str(id.into()));
    Ok((0, obj))
}

fn cmd_tombstone(ctx: &EnvCtx, act: TombstoneAction, o: &Opts) -> Res<(i32, JsonValue)> {
    let (_, m) = (ctx.const_ro()?, ctx.merged_ro()?);
    let tm = merge_maps(&m.global.tombstones, &m.local.tombstones);
    if act == TombstoneAction::List {
        let xs: Vec<_> = tm.values().map(Tombstone::to_json).collect();
        let j = jobj! { "count": Int(xs.len() as i64), "tombstones": Array(xs) };
        return Ok((0, j));
    }
    if o.summary.trim().is_empty() && o.error_keys.is_empty() {
        return Err(err(ErrorCode::UsageError, "need --summary or --error-keys"));
    }
    let h = lesson_tombstone_hash(o.kind, &o.error_keys, &o.summary);
    if act == TombstoneAction::Check {
        let hit = tm.get(&h);
        let j = jobj! { "matched": Bool(hit.is_some()), "hash": Str(h), "tombstone": hit.map_or(Null, Tombstone::to_json) };
        return Ok((i32::from(hit.is_some()), j));
    }
    let red = redact(&o.summary, PrivacyMode::Redact);
    let prev = red.map_or_else(|_| "[REDACTED]".into(), |r| r.text);
    let rt = o.reason.trim();
    let rsn = [rt, "manual tombstone"][usize::from(rt.is_empty())];
    let mut tb = Tombstone::default();
    (tb.hash, tb.kind, tb.error_keys) = (h, o.kind, o.error_keys.clone());
    tb.summary_preview = trunc(prev.trim(), 160);
    (tb.reason, tb.created_at_ms) = (rsn.into(), now_ms());
    ctx.append(&[WalRecord::AddTombstone(tb.clone())])?;
    Ok((0, jobj! { "ok": Bool(true), "tombstone": tb.to_json() }))
}

fn cmd_replay(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let b = read_text(o.bundle.as_deref().unwrap())?;
    let c = match o.constitution.as_deref() {
        Some(p) => Constitution::from_toml_str(&read_text(p)?)?,
        None => ctx.const_ro()?.constitution,
    };
    Ok((0, replay_jsonl(&b, &c)?.to_json()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command as P;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    fn rj(ctx: &EnvCtx, cmd: &str) -> (i32, JsonValue) {
        let a: Vec<String> = cmd.split_whitespace().map(Into::into).collect();
        let (c, out, _) = run_cli(&a, Some(ctx));
        (c, JsonValue::parse(out.trim()).expect(cmd))
    }

    #[test]
    fn cli_end_to_end_readonly_lifecycle_and_constitution() {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("praxis_cli_{}_{n}", std::process::id()));
        let (repo, glob) = (base.join("repo"), base.join("global"));
        fs::create_dir_all(&repo).unwrap();
        let ctx = EnvCtx::for_test(repo.clone(), repo.join(".praxis"), Some(glob.clone()));
        let r = |s: &str| rj(&ctx, s);
        let w = |nm: &str, b: &str| {
            let p = base.join(nm);
            fs::write(&p, b).unwrap();
            p.display().to_string()
        };
        let vo = run_cli(&["--version".into()], Some(&ctx)).1;
        let ho = run_cli(&["--help".into()], Some(&ctx)).1;
        assert!(vo.starts_with("praxis ") && ho.contains("USAGE:") && r("bogus").0 == 2);
        let ro = "ready|doctor|select --files src/store.rs|test-plan --files src/store.rs|oracle list|inspect|stats|tombstone list|tombstone check --summary bad|hook --host claude|distill --dry-run|evaluate --dry-run";
        for c in ro.split('|') {
            let ok = r(c).0 == 0 && !ctx.project_dir.exists() && !glob.exists();
            assert!(ok, "{c}");
        }
        let hm = run_cli(&["ready".into(), "--human".into()], Some(&ctx)).1;
        assert!(hm.contains("missing") && r("init").0 == 0 && r("init --global").0 == 0);
        let lt = "test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let lp = w("t.log", lt);
        let c1_cmd = format!("ingest --from-log {lp} --files src/a.rs --model-id m1");
        let (c1, v1) = r(&c1_cmd);
        let (c2, v2) =
            r("ingest --terminated-abnormally --episode-token ep_abn --injected-lessons lsn_x");
        let he = v2
            .get("episode")
            .unwrap()
            .get("signals")
            .unwrap()
            .get("halt_escalate");
        assert!(c1 == 0 && v1.get("ok") == Some(&Bool(true)) && c2 == 0 && he == Some(&Bool(true)));
        let d_body = r#"{"id":"lsn_1","kind":"anti_pattern","summary":"Avoid skip","body":"No skip.","match":{"error_keys":["e_skip"],"path_globs":["src/*.rs"]}}"#;
        let dp = w("d.json", d_body);
        let d0 = r(&format!("distill --submit-file {dp} --dry-run")).1;
        let d1 = r(&format!("distill --submit-file {dp}")).1;
        assert!(
            d0.get("persisted") == Some(&Bool(false)) && d1.get("persisted") == Some(&Bool(true))
        );
        assert_eq!(r("evaluate --cohort-size 4 --rationale causal").0, 0);
        let cp = r("inspect --state canary").1;
        let ca = cp.get("canary_progress").and_then(JsonValue::as_array);
        assert!(ca.map(<[_]>::len) == Some(1) && r("stats").1.get("episodes") == Some(&Int(2)));
        let s_body = r#"{"id":"ep_sup","model_id":"m1","touched_files":["src/a.rs"],"injected_lessons":[{"id":"lsn_1","version":1,"state_at_inject":"canary"}],"signals":{"suppressions_added":1}}"#;
        let sp = w("s.json", s_body);
        let (cs, vs) = r(&format!("ingest --episode-file {sp} --shadow"));
        let (cr, vr) = r(&format!("ingest --episode-file {sp}"));
        assert!(cs == 0 && vs.get("reverts_triggered") == Some(&Bool(true)));
        assert!(cr == 1 && vr.get("reverts_triggered") == Some(&Bool(true)));
        let d2_body = r#"{"kind":"heuristic","summary":"Check X","body":"Check.","match":{"error_keys":["e_x"]}}"#;
        let d2 = w("d2.json", d2_body);
        let (rc2, v2d) = r(&format!("distill --submit-file {d2}"));
        let recs = v2d.get("records").and_then(JsonValue::as_array).unwrap();
        let gid = recs[0]
            .get("data")
            .unwrap()
            .get("id")
            .unwrap()
            .as_str()
            .unwrap();
        let rv = r(&format!("revert --id {gid} --reason no")).0;
        assert!(rc2 == 0 && gid.starts_with("lsn_") && rv == 0);
        let ta =
            "tombstone add --kind anti_pattern --error-keys e_bad --summary Never_X --reason no";
        let tc = "tombstone check --kind anti_pattern --error-keys E_BAD --summary never_x";
        assert!(r(ta).0 == 0 && r(tc).0 == 1);
        let o_body = r#"{"id":"orc_c1","kind":"probatio_fault_pack","summary":"Custom","spec":{"probe_type":"probatio_fault_pack","faults":[{"id":"f1","kind":"k1"}]}}"#;
        let op = w("o.json", o_body);
        let tok = format!("ghp_{}", "A1b2".repeat(9));
        let bs = format!(r#"{{"id":"orc_sec","summary":"leak {tok}","spec":{{}}}}"#);
        let bo = w("ob.json", &bs);
        let o1 = r("oracle export --id orc_probatio_fault_pack_00000005").0;
        let o2 = r("oracle run --id orc_path_confinement_probe_00000004 --record").0;
        let o3 = r(&format!("oracle add --file {op}")).0;
        let o4 = r("oracle run --id orc_c1").0;
        let (osc, osv) = r(&format!("oracle add --file {bo}"));
        assert!(o1 == 0 && o2 == 0 && o3 == 0 && o4 == 0 && osc == 1);
        assert_eq!(osv.get("error_code"), Some(&Str("SECRET_REJECTED".into())));
        let bp = w("b.jsonl", "{\"id\":\"ep_r1\",\"seq\":1,\"signals\":{\"gen1_pass\":true,\"denominator_honest\":true,\"redundant_tests_avoided\":3}}\n");
        let rep = r(&format!("replay --bundle {bp}")).1;
        let sav = rep.get("kpis").unwrap().get("redundant_tests_avoided");
        let (c_ok, c_bad) = if cfg!(windows) {
            ("run -- cmd /C exit 0", "run -- cmd /C exit 1")
        } else {
            ("run -- sh -c true", "run -- sh -c false")
        };
        let r_ok = sav == Some(&Int(3)) && r(c_ok).0 == 0;
        assert!(r_ok && r(c_bad).0 == 1);
        assert_eq!(r("promote --id lsn_1 --target relatum").0, 1);
        let has_ssh = praxis::velum::os_tools::probe_binary("ssh-keygen")
            == praxis::velum::os_tools::ToolLedgerState::Pass;
        if has_ssh {
            let ps = |nm: &str| base.join(nm).display().to_string();
            let (ks, kr) = (ps("k"), ps("kr"));
            let rk = |a: &[&str]| assert!(P::new("ssh-keygen").args(a).status().unwrap().success());
            for (kf, id) in [(&ks, "p@t"), (&kr, "r@t")] {
                rk(&["-q", "-t", "ed25519", "-N", "", "-f", kf, "-C", id]);
            }
            fs::create_dir_all(repo.join(".agent")).unwrap();
            let pk = fs::read_to_string(base.join("k.pub")).unwrap();
            let rk_pub = fs::read_to_string(base.join("kr.pub")).unwrap();
            fs::write(repo.join(".agent/allowed_signers"), format!("p@t {pk}")).unwrap();
            let r_sig = w("rogue_signers", &format!("r@t {rk_pub}"));
            let nt = w("t.toml", "[budget]\nmax_brief_bytes = 2000\n");
            let wk = w("w.toml", "[gates]\nrequire_zero_suppressions = false\n");
            let rg = w("r.toml", "[budget]\nmax_brief_bytes = 1500\n");
            for f in [&nt, &wk] {
                rk(&["-Y", "sign", "-f", &ks, "-n", "praxis", f]);
            }
            rk(&["-Y", "sign", "-f", &kr, "-n", "praxis", &rg]);
            let ce = |p: &str| r(&format!("constitution-edit --file {p} --sig {p}.sig")).0;
            assert!(ce(&wk) == 1 && ce(&nt) == 0 && r("doctor").0 == 0);
            let cp_f = ctx.project_dir.join("constitution.toml");
            let before = fs::read_to_string(&cp_f).unwrap();
            let cmd =
                format!("constitution-edit --file {rg} --sig {rg}.sig --allowed-signers {r_sig}");
            let r_ok = r(&cmd).0 == 1 && fs::read_to_string(&cp_f).unwrap() == before;
            assert!(r_ok && r("doctor").0 == 0);
            fs::write(&cp_f, "# tampered\n").unwrap();
            assert_eq!((r("doctor").0, r("ready").0), (1, 1));
        }
        let _ = fs::remove_dir_all(&base);
    }
}
