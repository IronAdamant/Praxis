//! Strictly read-only sibling store adapters and 5-state honest `tool_ledger` probes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::path_norm::normalize_posix_rel;
use crate::schema::{EpisodeSignals, FailureClass, RiskTier, ToolLedgerRecord, ToolStatus};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, ToolLedgerState};
use ToolStatus::{Fail, NotInstalled, NotRun, Pass, UnsupportedEnv};

#[path = "adapters_suite_types.rs"]
#[forbid(unsafe_code)]
mod types;
use types::{discover_probatio_run, read_probatio_diff_meta, read_real_other, SUITE_SPECS};
pub use types::{
    ChiselReceipt, FailureCapsuleData, ProbatioReceipt, SuiteSignalPatch, SuiteSnapshot,
};

type Out = (ToolStatus, String);
type AdRes = Result<Out, Out>;

macro_rules! chk {
    ($c:expr => $e:expr) => {
        if !($c) {
            return Err($e);
        }
    };
}

fn js<'a>(v: &'a JsonValue, k: &str) -> Option<&'a str> {
    v.get(k)?.as_str()
}
fn ja<'a>(v: &'a JsonValue, k: &str) -> Option<&'a [JsonValue]> {
    v.get(k)?.as_array()
}
fn jb(v: &JsonValue, k: &str) -> Option<bool> {
    v.get(k)?.as_bool()
}
fn ju(v: &JsonValue, k: &str) -> Option<u32> {
    v.get(k)?.as_u64().and_then(|n| u32::try_from(n).ok())
}
fn jcnt(v: &JsonValue, ks: &str) -> Option<u32> {
    ks.split(' ')
        .find_map(|k| ju(v, k).or_else(|| ja(v, k).map(|a| a.len() as u32)))
}
fn str_of(v: &JsonValue, ks: &str) -> String {
    let hit = ks
        .split(' ')
        .find_map(|k| js(v, k).map(str::trim).filter(|s| !s.is_empty()));
    hit.unwrap_or("").into()
}
fn mgrp(t: &str, s: &str) -> Option<usize> {
    t.split(' ').position(|g| g.split('|').any(|k| k == s))
}

fn probe_bin(t: &str) -> &str {
    "stele-context:stele coordinationhub:hub"
        .split(' ')
        .find_map(|p| p.strip_prefix(t)?.strip_prefix(':'))
        .unwrap_or(t)
}

fn missing_status(tool: &str) -> Out {
    let has = |b| probe_binary(b) == ToolLedgerState::Pass;
    match std::env::var_os("PATH") {
        Some(_) if has(tool) || has(probe_bin(tool)) => (NotRun, "installed; no store".into()),
        Some(_) => (NotInstalled, "not on PATH; no store".into()),
        None => (UnsupportedEnv, "probe unsupported".into()),
    }
}

fn canon_under(root: &Path, target: &Path) -> Result<PathBuf, Out> {
    let e = |m: &str| (Fail, format!("{}: {m}", target.display()));
    let cr = root.canonicalize().map_err(|_| e("root"))?;
    let ct = target.canonicalize().map_err(|_| e("stat"))?;
    chk!(ct.starts_with(&cr) => e("symlink escape"));
    Ok(ct)
}

fn read_bytes(root: &Path, target: &Path) -> Result<Vec<u8>, Out> {
    let e = |m: &str| (Fail, format!("{}: {m}", target.display()));
    let ct = canon_under(root, target)?;
    let m = fs::metadata(&ct).map_err(|_| e("meta"))?;
    chk!(m.is_file() => e("not a file"));
    chk!(m.len() <= 16 * 1024 * 1024 => (UnsupportedEnv, format!("{}: exceeds 16 MiB read cap", target.display())));
    let b = fs::read(&ct).map_err(|_| e("read"))?;
    chk!(!b.starts_with(b"SQLite format 3") => (UnsupportedEnv, format!("{}: SQLite", target.display())));
    Ok(b)
}

fn read_json(root: &Path, target: &Path) -> Result<JsonValue, Out> {
    let s = String::from_utf8(read_bytes(root, target)?)
        .map_err(|_| (Fail, format!("{}: UTF-8", target.display())))?;
    JsonValue::parse(&s).map_err(|e| (Fail, format!("{}: {e}", target.display())))
}

fn first_json(dir: &Path, names: &str) -> Result<Option<(PathBuf, JsonValue)>, Out> {
    for p in names.split(' ').map(|n| dir.join(n)) {
        if fs::symlink_metadata(&p).is_ok() {
            return read_json(dir, &p).map(|d| Some((p, d)));
        }
    }
    Ok(None)
}

fn caps(doc: &JsonValue, keys: &str, snap: &mut SuiteSnapshot) {
    let (trail, ks) = keys.strip_prefix('?').map_or((false, keys), |s| (true, s));
    for v in ks.split(' ').flat_map(|k| ja(doc, k).unwrap_or(&[])) {
        let st = str_of(v, "status kind").to_ascii_lowercase();
        let ok = !trail || matches!(st.as_str(), "" | "dead_end" | "corrected");
        let cf = str_of(v, "causal_fact root_cause cause summary");
        let de = str_of(v, "forbidden_dead_end dead_end anti_pattern");
        let gr = str_of(v, "guardrail prevention fix rule");
        if ok && !(cf.is_empty() && de.is_empty() && gr.is_empty()) {
            let mut c = FailureCapsuleData::default();
            (c.causal_fact, c.forbidden_dead_end, c.guardrail) = (cf, de, gr);
            c.error_key = str_of(v, "error_key pattern signature id");
            c.file_glob = str_of(v, "file_glob file path scope");
            snap.failure_capsules.push(c);
        }
    }
}

fn read_probatio(dir: &Path, head: Option<&str>, snap: &mut SuiteSnapshot) -> AdRes {
    let (outer, rdir) = match discover_probatio_run(dir, head, read_json) {
        Some(found) => (found.outer, found.run_dir),
        None => {
            let sub = dir.join("run");
            let r = if !dir.join("results").is_dir() && sub.is_dir() {
                sub
            } else {
                dir.to_path_buf()
            };
            (dir.to_path_buf(), r)
        }
    };
    canon_under(dir, &outer)?;
    canon_under(dir, &rdir)?;
    let meta = read_probatio_diff_meta(dir, &outer, &rdir, read_json)?;
    let (mut tree, mut planned, mut run_ok, mut ev) = (
        meta.git_tree.clone(),
        meta.planned,
        meta.receipt_complete != Some(false) && meta.baseline_passed != Some(false),
        meta.ev_path.clone(),
    );
    if let Some((rp, d)) = first_json(&rdir, "run.json")? {
        let s = js(&d, "git_tree").unwrap_or("").trim();
        let hex = matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
        if tree.is_none() {
            tree = hex.then(|| s.to_ascii_lowercase());
        }
        planned = planned.or_else(|| jcnt(&d, "total planned total_mutants"));
        run_ok = run_ok && jb(&d, "complete") != Some(false);
        ev = ev.or(Some(rp));
    }
    let rsd = rdir.join("results");
    let has_results_dir = fs::read_dir(&rsd).is_ok();
    let (mut k, mut sv, mut blk, mut locs, mut cov) = (
        0u32,
        0u32,
        false,
        meta.survivor_locs.clone(),
        meta.covered_files.clone(),
    );
    let seen = if has_results_dir {
        let rd =
            fs::read_dir(&rsd).map_err(|_| (NotRun, format!("{}: no results", rdir.display())))?;
        let is_j =
            |e: fs::DirEntry| (e.path().extension() == Some("json".as_ref())).then(|| e.path());
        let mut files: Vec<_> = rd.flatten().filter_map(is_j).collect();
        files.sort();
        for f in &files {
            let d = read_json(dir, f)?;
            let fp = str_of(&d, "file path");
            let loc_f = str_of(&d, "location");
            let raw_f = if !fp.is_empty() {
                fp.as_str()
            } else {
                loc_f.split(':').next().unwrap_or("")
            };
            let norm_f = normalize_posix_rel(raw_f);
            if !norm_f.is_empty() {
                cov.push(norm_f);
            }
            let raw =
                js(&d, "outcome").ok_or_else(|| (Fail, format!("{}: outcome", f.display())))?;
            match (raw, js(&d, "cause")) {
                ("killed", Some("build")) | ("timeout" | "unviable", _) => {}
                ("killed", _) => k += 1,
                ("survived", _) => {
                    sv += 1;
                    let mut l = loc_f;
                    if l.is_empty() && !fp.is_empty() {
                        l = ju(&d, "line").map_or(fp.clone(), |n| format!("{fp}:{n}"));
                    } else if l.is_empty() {
                        l = f.file_stem().unwrap_or_default().to_string_lossy().into();
                    }
                    locs.push(l);
                }
                ("flaky" | "error" | "no coverage", _) => blk = true,
                _ => return Err((Fail, format!("{}: {raw}", f.display()))),
            }
        }
        files.len() as u32
    } else if meta.receipt_killed.is_some()
        || meta.receipt_survived.is_some()
        || !meta.survivor_locs.is_empty()
    {
        k = meta.receipt_killed.unwrap_or(0);
        sv = meta.receipt_survived.unwrap_or(locs.len() as u32);
        k.saturating_add(sv)
    } else {
        return Err((NotRun, format!("{}: no results", rdir.display())));
    };
    locs.sort();
    locs.dedup();
    cov.sort();
    cov.dedup();
    let total = seen.max(planned.unwrap_or(0));
    let dg = |p: &Path| p.join("plan.json").is_file() && p.join("generate").is_dir();
    let diff_ok =
        meta.receipt_complete == Some(true) || planned.is_some_and(|p| p > 0 && seen >= p);
    let diff = (dg(&outer) || rdir.parent().is_some_and(dg)) && !diff_ok;
    let ok = seen > 0 && !blk && run_ok && !diff && planned.is_none_or(|p| seen >= p);
    let fresh = head.is_none_or(|h| tree.as_deref().is_some_and(|t| h.eq_ignore_ascii_case(t)));
    if fresh && total > 0 {
        let p = &mut snap.signals_patch;
        (p.mutation_killed, p.mutation_survived) = (Some(k), Some(sv));
        p.mutation_kill_rate = (k + sv > 0).then(|| f64::from(k) / f64::from(k + sv));
        p.tests_cannot_fail = (k == 0 && sv > 0).then_some(true);
    }
    let mut pr = ProbatioReceipt::default();
    (pr.git_tree, pr.killed, pr.survived, pr.total) = (tree, k, sv, total);
    (pr.complete, pr.survivor_locations, pr.covered_files) = (ok, locs, cov);
    snap.probatio = Some(pr);
    let ev = ev.unwrap_or(rsd).display().to_string();
    Ok(match (fresh, sv > 0, ok && k > 0) {
        (false, _, _) => (NotRun, format!("{ev} (stale git_tree)")),
        (true, true, _) => (Fail, format!("{ev} ({sv} survived)")),
        (true, false, true) => (Pass, ev),
        _ => (NotRun, format!("{ev} (incomplete)")),
    })
}

fn expand_edges(val: &JsonValue, out: &mut BTreeMap<String, Vec<String>>) -> Result<(), Out> {
    let mut add = |c: &str, t: &str| {
        let n = c.replace('\\', "/");
        let f = n.split(':').next().unwrap_or(&n).trim_matches('/');
        if !f.is_empty() && !t.is_empty() {
            out.entry(f.into()).or_default().push(t.into());
        }
    };
    if let Some(arr) = val.as_array() {
        for r in arr {
            if let (Some(c), Some(t)) = (js(r, "code_id"), js(r, "test_id")) {
                add(c, t);
            }
        }
        return Ok(());
    }
    let bad = || (Fail, "chisel test_edges".into());
    chk!(val.get("table").and_then(JsonValue::as_i64) == Some(1) => bad());
    let req = |k| ja(val, k).ok_or_else(bad);
    let (cols, dict, strs, rows) = (req("cols")?, req("dict")?, req("strings")?, req("rows")?);
    let ci = cols.iter().position(|c| c.as_str() == Some("code_id"));
    let ti = cols.iter().position(|c| c.as_str() == Some("test_id"));
    let cell = |cs: &[JsonValue], i: usize| -> Option<String> {
        let mut v = cs.get(i)?;
        if dict.get(i)?.as_bool()? {
            v = strs.get(v.as_u64()? as usize)?;
        }
        v.as_str().map(String::from)
    };
    for r in rows {
        let cs = r.as_array().ok_or_else(bad)?;
        if let (Some(c), Some(t)) = (ci.and_then(|i| cell(cs, i)), ti.and_then(|i| cell(cs, i))) {
            add(&c, &t);
        }
    }
    Ok(())
}

fn merge_shards(root: &Path, cur: &Path, d: usize, out: &mut BTreeMap<String, Vec<String>>) {
    if let Ok(doc) = read_json(root, &cur.join("store")) {
        if js(&doc, "magic") == Some("chisel-store") {
            let _ = doc.get("test_edges").map(|e| expand_edges(e, out));
        }
    }
    if d >= 4 {
        return;
    }
    for e in fs::read_dir(cur).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            merge_shards(root, &e.path(), d + 1, out);
        }
    }
}

fn read_chisel(dir: &Path, snap: &mut SuiteSnapshot) -> AdRes {
    let (mut r, mut ev) = (ChiselReceipt::default(), None);
    let mut meta = |doc: &JsonValue| {
        let rt = [RiskTier::R0, RiskTier::R1, RiskTier::R2];
        let s = str_of(doc, "risk_tier").to_ascii_uppercase();
        let idx = mgrp("R0|LOW R1|MEDIUM|MED R2|HIGH|CRITICAL", &s);
        r.risk_tier = r.risk_tier.max(idx.map(|i| rt[i]));
        let sup = jcnt(doc, "suppressions").unwrap_or(0);
        r.suppressions = r.suppressions.saturating_add(sup);
        let fcs = ja(doc, "failure_classes").or(ja(doc, "failure_taxonomy"));
        for v in fcs.unwrap_or(&[]) {
            if let Some(Ok(fc)) = v.as_str().map(FailureClass::parse) {
                if !r.failure_classes.contains(&fc) {
                    r.failure_classes.push(fc);
                }
            }
        }
    };
    if let Some((sp, doc)) = first_json(dir, "store")? {
        chk!(js(&doc, "magic") == Some("chisel-store") => (Fail, format!("{}: magic", sp.display())));
        let ver_ok = doc.get("version").and_then(JsonValue::as_i64) == Some(1);
        chk!(ver_ok => (UnsupportedEnv, format!("{}: ver", sp.display())));
        if let Some(e) = doc.get("test_edges") {
            expand_edges(e, &mut r.mapped_tests)?;
        }
        merge_shards(dir, &dir.join("shards"), 0, &mut r.mapped_tests);
        meta(&doc);
        ev = Some(sp);
    }
    if let Some((p, doc)) = first_json(dir, "receipt.json diff_impact.json report.json")? {
        meta(&doc);
        ev = ev.or(Some(p));
    }
    for ts in r.mapped_tests.values_mut() {
        ts.sort();
        ts.dedup();
    }
    let path = ev.ok_or_else(|| (NotRun, format!("{} (no store)", dir.display())))?;
    snap.signals_patch.suppressions_added = (r.suppressions > 0).then_some(r.suppressions);
    snap.chisel = Some(r);
    Ok((Pass, path.display().to_string()))
}

fn read_trammel(
    raw: &Path,
    repo_root: &Path,
    head: Option<&str>,
    snap: &mut SuiteSnapshot,
) -> AdRes {
    let par = raw.parent().unwrap_or(raw);
    let sib = par.join(".trammel");
    let use_sib = raw.extension() == Some("db".as_ref()) && sib.is_dir();
    let dir = match (use_sib, raw.is_dir()) {
        (true, _) => sib,
        (_, true) => raw.to_path_buf(),
        _ if raw.is_file() => {
            read_bytes(par, raw)?;
            return Err((UnsupportedEnv, format!("{}: legacy file", raw.display())));
        }
        _ => return Ok(missing_status("trammel")),
    };
    let (ev, doc) = if let Some((sp, mut doc)) = first_json(&dir, "store")? {
        let jp = dir.join("journal");
        if fs::symlink_metadata(&jp).is_ok() {
            let txt = String::from_utf8(read_bytes(&dir, &jp)?)
                .map_err(|_| (Fail, "journal UTF-8".into()))?;
            for line in txt.lines().filter(|l| !l.trim().is_empty()) {
                let jd = JsonValue::parse(line).map_err(|e| (Fail, format!("journal: {e}")))?;
                if jd.get("schema_version").is_some() {
                    doc = jd;
                }
            }
        }
        let sv = doc.get("schema_version").and_then(JsonValue::as_i64);
        chk!(sv.is_some() => (Fail, "missing schema_version".into()));
        chk!(sv == Some(1) => (UnsupportedEnv, format!("schema_version {}", sv.unwrap())));
        (sp, doc)
    } else if let Some(pair) = first_json(&dir, "verify_fix.json receipt.json report.json")? {
        pair
    } else {
        return Err((NotRun, format!("{} (no store)", dir.display())));
    };
    snap.signals_patch.causal_fix_verified =
        crate::receipts::trammel_causal_fix_verified(&doc, repo_root, head);
    caps(&doc, "failure_capsules failures", snap);
    Ok((Pass, ev.display().to_string()))
}

fn apply_other(tool: &str, d: &JsonValue, snap: &mut SuiteSnapshot) {
    let sp = &mut snap.signals_patch;
    match tool {
        "adsertio" => {
            let (mut c, arr) = ([0u32; 5], ja(d, "findings"));
            for f in arr.unwrap_or(&[]) {
                match str_of(f, "status verdict").to_ascii_lowercase().as_str() {
                    "refuted" | "fail" | "false_positive" => c[4] += 1,
                    "verified" | "confirmed" | "pass" => {
                        c[3] += 1;
                        let sv = str_of(f, "severity priority").to_ascii_uppercase();
                        if let Some(i) = mgrp("P0|CRITICAL P1|HIGH P2|MEDIUM", &sv) {
                            c[i] += 1;
                        }
                    }
                    _ => {}
                }
            }
            let get = |k, i| ju(d, k).or(arr.map(|_| c[i]));
            sp.critic_confirmed_p0 = get("critic_confirmed_p0", 0);
            sp.critic_confirmed_p1 = get("critic_confirmed_p1", 1);
            sp.critic_confirmed_p2 = get("critic_confirmed_p2", 2);
            let pr = (c[3] + c[4] > 0).then(|| f64::from(c[3]) / f64::from(c[3] + c[4]));
            sp.critic_precision = d.get("critic_precision").and_then(JsonValue::as_f64).or(pr);
        }
        "libellus" => {
            caps(d, "capsules dead_ends notes", snap);
            let ts = d.get("ledger").or(d.get("spend")).unwrap_or(d);
            let sp = &mut snap.signals_patch;
            sp.tokens_in = ts.get("tokens_in").and_then(JsonValue::as_u64);
            sp.tokens_out = ts.get("tokens_out").and_then(JsonValue::as_u64);
            sp.prefill_to_decode = ts.get("prefill_to_decode").and_then(JsonValue::as_f64);
        }
        "atlas" => {
            sp.god_node_growth =
                Some(jb(d, "god_node_growth") == Some(true) || ju(d, "god_nodes_added") > Some(0));
        }
        "wikifier" => sp.modularity_violations = jcnt(d, "modularity_violations violations alerts"),
        "stele-context" => caps(d, "?trails dead_ends search_trails", snap),
        "coordinationhub" => sp.seam_defects = jcnt(d, "seam_defects"),
        _ => {}
    }
}

/// Probe all sibling stores strictly read-only using custom env lookup (test-friendly, race-free).
pub fn collect_suite_snapshot_with_env<F: Fn(&str) -> Option<PathBuf>>(
    repo_root: &Path,
    head_tree: Option<&str>,
    env_var: F,
) -> SuiteSnapshot {
    let mut s = SuiteSnapshot::default();
    for &(tool, env_key, rel_dir, candidates) in SUITE_SPECS {
        let ov = env_var(env_key);
        let l = ov.is_none();
        let dir = ov.unwrap_or_else(|| repo_root.join(rel_dir));
        let e = l && fs::symlink_metadata(&dir).is_ok() && canon_under(repo_root, &dir).is_err();
        let res = match tool {
            _ if e => Err((Fail, format!("{}: symlink escape", dir.display()))),
            "trammel" => read_trammel(&dir, repo_root, head_tree, &mut s),
            _ if !dir.is_dir() => Ok(missing_status(tool)),
            "probatio" => read_probatio(&dir, head_tree, &mut s),
            "chisel" => read_chisel(&dir, &mut s),
            _ if candidates.is_empty()
                && fs::read_dir(&dir).is_ok_and(|mut i| i.next().is_some()) =>
            {
                Ok((Pass, dir.display().to_string()))
            }
            _ if candidates.is_empty() => Ok((NotRun, format!("{} (empty)", dir.display()))),
            _ => match first_json(&dir, candidates) {
                Ok(Some((ev, doc))) => {
                    apply_other(tool, &doc, &mut s);
                    Ok((Pass, ev.display().to_string()))
                }
                Ok(None) => read_real_other(tool, &dir, &mut s, read_bytes, read_json)
                    .unwrap_or_else(|| {
                        Err((NotRun, format!("{} (no store files)", dir.display())))
                    }),
                Err(e) => Err(e),
            },
        };
        let (status, evidence) = res.unwrap_or_else(|e| e);
        let mut rec = ToolLedgerRecord::default();
        (rec.tool, rec.status, rec.evidence) = (tool.into(), status, evidence);
        s.tool_ledger.push(rec);
    }
    s
}

/// Probe all sibling stores strictly read-only using process env vars + repo-local fallbacks.
pub fn collect_suite_snapshot(repo_root: &Path, current_head_tree: Option<&str>) -> SuiteSnapshot {
    let ev = |k: &str| std::env::var_os(k).and_then(|x| (!x.is_empty()).then(|| PathBuf::from(x)));
    let mnema = ev("HOME").or(ev("USERPROFILE")).map(|h| h.join(".mnema"));
    let get = |v: &str| ev(v).or_else(|| (v == "MNEMA_HOME").then(|| mnema.clone()).flatten());
    collect_suite_snapshot_with_env(repo_root, current_head_tree, get)
}

/// Merge a [`SuiteSignalPatch`] into [`EpisodeSignals`] without weakening fail-closed invariants.
pub fn apply_suite_patch(sig: &mut EpisodeSignals, p: &SuiteSignalPatch) {
    macro_rules! pm {
        ($($a:ident)+; $($b:ident)+; $($c:ident)+; $($d:ident)+) => {
            $(sig.$a = p.$a.unwrap_or(sig.$a);)+
            $(sig.$b = p.$b.or(sig.$b);)+
            $(sig.$c = sig.$c.max(p.$c.unwrap_or(0));)+
            $(sig.$d |= p.$d.unwrap_or(false);)+
        };
    }
    pm!(
        causal_fix_verified mutation_killed mutation_survived
        critic_confirmed_p0 critic_confirmed_p1 critic_confirmed_p2
        tokens_in tokens_out;
        mutation_kill_rate critic_precision prefill_to_decode;
        suppressions_added modularity_violations seam_defects;
        tests_cannot_fail god_node_growth
    );
    if sig.prefill_to_decode.is_none() && sig.tokens_in > 0 && sig.tokens_out > 0 {
        sig.prefill_to_decode = Some(sig.tokens_in as f64 / sig.tokens_out as f64);
    }
}

#[cfg(test)]
#[path = "adapters_suite_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
