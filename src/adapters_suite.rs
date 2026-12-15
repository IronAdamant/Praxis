//! Strictly read-only sibling store adapters and 5-state honest `tool_ledger` probes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::schema::{EpisodeSignals, FailureClass, RiskTier, ToolLedgerRecord, ToolStatus};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, ToolLedgerState};
use ToolStatus::{Fail, NotInstalled, NotRun, Pass, UnsupportedEnv};

const SUITE_SPEC: &str = "probatio|PROBATIO_DIR|.probatio|;chisel|CHISEL_STORAGE_DIR|.chisel|;trammel|TRAMMEL_DB_PATH|.trammel|;adsertio|ADSERTIO_DIR|.adsertio|verdict.json report.json findings.json store.json;libellus|LIBELLUS_DIR|.libellus|capsules.json dead_ends.json ledger.json spend.json store.json;atlas|ATLAS_DIR|.atlas|diff_impact.json impact.json report.json store.json;wikifier|WIKIFIER_STORAGE_DIR|.wikifier|report.json modularity.json alerts.json store.json;stele-context|STELE_CONTEXT_STORAGE_DIR|.stele-context|trails.json search_trails.json report.json store.json;coordinationhub|COORDINATIONHUB_STORAGE_DIR|.coordinationhub|report.json defects.json wave.json store.json;relatum|SWARMNOTES_DIR|.swarmnotes|;mnema|MNEMA_HOME|.mnema|";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FailureCapsuleData {
    pub causal_fact: String,
    pub forbidden_dead_end: String,
    pub guardrail: String,
    pub error_key: String,
    pub file_glob: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbatioReceipt {
    pub git_tree: Option<String>,
    pub killed: u32,
    pub survived: u32,
    pub total: u32,
    pub complete: bool,
    pub survivor_locations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChiselReceipt {
    pub risk_tier: Option<RiskTier>,
    pub suppressions: u32,
    pub mapped_tests: BTreeMap<String, Vec<String>>,
    pub failure_classes: Vec<FailureClass>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SuiteSignalPatch {
    pub causal_fix_verified: Option<bool>,
    pub mutation_killed: Option<u32>,
    pub mutation_survived: Option<u32>,
    pub mutation_kill_rate: Option<f64>,
    pub tests_cannot_fail: Option<bool>,
    pub suppressions_added: Option<u32>,
    pub critic_confirmed_p0: Option<u32>,
    pub critic_confirmed_p1: Option<u32>,
    pub critic_confirmed_p2: Option<u32>,
    pub critic_precision: Option<f64>,
    pub god_node_growth: Option<bool>,
    pub modularity_violations: Option<u32>,
    pub seam_defects: Option<u32>,
    pub tokens_in: Option<u64>,
    pub tokens_out: Option<u64>,
    pub prefill_to_decode: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SuiteSnapshot {
    pub signals_patch: SuiteSignalPatch,
    pub failure_capsules: Vec<FailureCapsuleData>,
    pub probatio: Option<ProbatioReceipt>,
    pub chisel: Option<ChiselReceipt>,
    pub tool_ledger: Vec<ToolLedgerRecord>,
}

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
    chk!(m.is_file() && m.len() <= 16 * 1024 * 1024 => e("size"));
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
    let (sub, mut rdir) = (dir.join("run"), dir);
    if !dir.join("results").is_dir() && sub.is_dir() {
        rdir = &sub;
    }
    canon_under(dir, rdir)?;
    let (mut tree, mut planned, mut run_ok, mut ev) = (None, None, true, None);
    if let Some((rp, d)) = first_json(rdir, "run.json")? {
        let s = js(&d, "git_tree").unwrap_or("").trim();
        let hex = matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
        tree = hex.then(|| s.to_ascii_lowercase());
        planned = jcnt(&d, "total planned total_mutants");
        (run_ok, ev) = (jb(&d, "complete") != Some(false), Some(rp));
    }
    let rsd = rdir.join("results");
    let rd = fs::read_dir(&rsd).map_err(|_| (NotRun, format!("{}: no results", rdir.display())))?;
    let is_j = |e: fs::DirEntry| (e.path().extension() == Some("json".as_ref())).then(|| e.path());
    let mut files: Vec<_> = rd.flatten().filter_map(is_j).collect();
    files.sort();
    let (mut k, mut sv, mut blk, mut locs) = (0u32, 0u32, false, Vec::new());
    for f in &files {
        let d = read_json(dir, f)?;
        let raw = js(&d, "outcome").ok_or_else(|| (Fail, format!("{}: outcome", f.display())))?;
        match (raw, js(&d, "cause")) {
            ("killed", Some("build")) | ("timeout" | "unviable", _) => {}
            ("killed", _) => k += 1,
            ("survived", _) => {
                sv += 1;
                let (mut l, fp) = (str_of(&d, "location"), str_of(&d, "file path"));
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
    locs.sort();
    locs.dedup();
    let seen = files.len() as u32;
    let total = seen.max(planned.unwrap_or(0));
    let dg = |p: &Path| p.join("plan.json").is_file() && p.join("generate").is_dir();
    let diff = rdir.parent().is_some_and(dg) && planned.is_none();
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
    (pr.complete, pr.survivor_locations) = (ok, locs);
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
        chk!(doc.get("version").and_then(JsonValue::as_i64) == Some(1) => (UnsupportedEnv, format!("{}: ver", sp.display())));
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

fn read_trammel(raw: &Path, snap: &mut SuiteSnapshot) -> AdRes {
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
    let vfo = doc.get("verify_fix");
    let vf = vfo.and_then(|v| jb(v, "passed").or(jb(v, "verified")));
    let steps = ja(&doc, "steps").unwrap_or(&[]);
    let sp = |s: &JsonValue| jb(s.get("verification")?, "passed");
    let vs: Vec<_> = steps.iter().filter_map(sp).collect();
    let st = (!vs.is_empty()).then(|| vs.iter().all(|&b| b));
    snap.signals_patch.causal_fix_verified = jb(&doc, "causal_fix_verified").or(vf).or(st);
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
    for spec in SUITE_SPEC.split(';') {
        let p: Vec<_> = spec.split('|').collect();
        let ov = env_var(p[1]);
        let l = ov.is_none();
        let dir = ov.unwrap_or_else(|| repo_root.join(p[2]));
        let e = l && fs::symlink_metadata(&dir).is_ok() && canon_under(repo_root, &dir).is_err();
        let res = match p[0] {
            _ if e => Err((Fail, format!("{}: symlink escape", dir.display()))),
            "trammel" => read_trammel(&dir, &mut s),
            _ if !dir.is_dir() => Ok(missing_status(p[0])),
            "probatio" => read_probatio(&dir, head_tree, &mut s),
            "chisel" => read_chisel(&dir, &mut s),
            _ if p[3].is_empty() && fs::read_dir(&dir).is_ok_and(|mut i| i.next().is_some()) => {
                Ok((Pass, dir.display().to_string()))
            }
            _ if p[3].is_empty() => Ok((NotRun, format!("{} (empty)", dir.display()))),
            _ => first_json(&dir, p[3]).and_then(|o| match o {
                Some((ev, doc)) => {
                    apply_other(p[0], &doc, &mut s);
                    Ok((Pass, ev.display().to_string()))
                }
                None => Err((NotRun, format!("{} (no receipts)", dir.display()))),
            }),
        };
        let (status, evidence) = res.unwrap_or_else(|e| e);
        let mut rec = ToolLedgerRecord::default();
        (rec.tool, rec.status, rec.evidence) = (p[0].into(), status, evidence);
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
    pm!(causal_fix_verified mutation_killed mutation_survived critic_confirmed_p0 critic_confirmed_p1 critic_confirmed_p2 tokens_in tokens_out; mutation_kill_rate critic_precision prefill_to_decode; suppressions_added modularity_violations seam_defects; tests_cannot_fail god_node_growth);
    if sig.prefill_to_decode.is_none() && sig.tokens_in > 0 && sig.tokens_out > 0 {
        sig.prefill_to_decode = Some(sig.tokens_in as f64 / sig.tokens_out as f64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::random_hex;

    macro_rules! t {
        (eq $a:expr => $b:expr) => { assert_eq!($a, $b); };
        (st $s:expr, $n:expr) => { $s.tool_ledger.iter().find(|r| r.tool == $n).unwrap().status };
        (sig $n:expr) => { EpisodeSignals { suppressions_added: $n, ..Default::default() } };
        (wf $d:expr; $($r:expr => $b:expr;)+) => { $(let p = $d.join($r); fs::create_dir_all(p.parent().unwrap()).unwrap(); fs::write(p, $b).unwrap();)+ };
    }

    #[test]
    fn readonly_non_creation_all_siblings_and_honest_states() {
        let base = std::env::temp_dir().join(format!("praxis_s_{}", random_hex(8)));
        let (dir, ext) = (base.join("repo"), base.join("ext"));
        fs::create_dir_all(&dir).unwrap();
        let empty = collect_suite_snapshot_with_env(&dir, None, |_| None);
        t!(eq (fs::read_dir(&dir).unwrap().count(), empty.tool_ledger.len(), empty.tool_ledger.iter().all(|r| r.status != Pass)) => (0, 11, true));
        let tree = "0123456789abcdef0123456789abcdef01234567";
        t!(wf dir; ".probatio/run/run.json" => format!(r#"{{"git_tree":"{tree}","total":2}}"#); ".probatio/run/results/m1.json" => r#"{"outcome":"killed"}"#; ".probatio/run/results/m2.json" => r#"{"outcome":"survived","file":"src/a.rs","line":9}"#; ".chisel/store" => r##"{"magic":"chisel-store","version":1,"risk_tier":"R2","suppressions":["#[ignore]"],"failure_classes":["mutation_survivor"],"test_edges":{"table":1,"cols":["code_id","test_id"],"dict":[true,true],"strings":["src/a.rs:f","tests/a.rs::t1"],"rows":[[0,1]]}}"##; ".chisel/shards/sub/store" => r#"{"magic":"chisel-store","version":1,"test_edges":[{"code_id":"src/b.rs","test_id":"tests/b.rs::t2"}]}"#; ".trammel/store" => r#"{"schema_version":1}"#; ".trammel/journal" => r#"{"schema_version":1,"causal_fix_verified":true,"failure_capsules":[{"causal_fact":"lock","forbidden_dead_end":"skip","guardrail":"retry","error_key":"e1","file_glob":"src/*.rs"}]}"#; ".adsertio/findings.json" => r#"{"findings":[{"severity":"P1","status":"verified"},{"severity":"P2","status":"refuted"}]}"#; ".libellus/ledger.json" => r#"{"tokens_in":2000,"tokens_out":200}"#; ".atlas/diff_impact.json" => r#"{"god_node_growth":true}"#; ".wikifier/report.json" => r#"{"modularity_violations":2}"#; ".coordinationhub/report.json" => r#"{"seam_defects":1}"#; ".stele-context/trails.json" => r#"{"trails":[{"status":"dead_end","causal_fact":"wrong sym","error_key":"sym","file_glob":"src/*"}]}"#;);
        let snap = collect_suite_snapshot_with_env(&dir, Some(tree), |_| None);
        let pr = snap.probatio.as_ref().unwrap();
        let ch = snap.chisel.as_ref().unwrap();
        t!(eq (pr.killed, pr.survived, pr.total, pr.complete, t!(st snap, "probatio"), pr.survivor_locations.as_slice(), ch.risk_tier, ch.suppressions, ch.mapped_tests.len(), snap.failure_capsules.len()) => (1, 1, 2, true, Fail, &["src/a.rs:9".to_string()][..], Some(RiskTier::R2), 1, 2, 2));
        let mut sig = t!(sig 2);
        apply_suite_patch(&mut sig, &snap.signals_patch);
        t!(eq (sig.causal_fix_verified, sig.god_node_growth, sig.suppressions_added, sig.critic_confirmed_p1, sig.critic_precision, sig.mutation_kill_rate, sig.modularity_violations, sig.seam_defects, sig.prefill_to_decode) => (true, true, 2, 1, Some(0.5), Some(0.5), 2, 1, Some(10.0)));
        t!(wf ext; "store" => b"SQLite format 3\0legacy"; "legacy.db" => b"SQLite format 3\0old"; "findings.json" => r#"{"critic_confirmed_p0":9}"#;);
        let (db, f40) = (ext.join("legacy.db"), "f".repeat(40));
        let m = BTreeMap::from([("CHISEL_STORAGE_DIR", &ext), ("TRAMMEL_DB_PATH", &db)]);
        let s2 = collect_suite_snapshot_with_env(&dir, Some(&f40), |k| m.get(k).cloned().cloned());
        t!(eq (t!(st s2, "chisel"), t!(st s2, "trammel"), t!(st s2, "probatio"), s2.signals_patch.mutation_killed) => (UnsupportedEnv, UnsupportedEnv, NotRun, None));
        let _ = fs::remove_file(dir.join(".probatio/run/run.json"));
        #[cfg(unix)]
        {
            let _ = fs::remove_dir_all(dir.join(".adsertio"));
            std::os::unix::fs::symlink(&ext, dir.join(".adsertio")).unwrap();
        }
        let s3 = collect_suite_snapshot_with_env(&dir, Some(tree), |_| None);
        t!(eq (t!(st s3, "probatio"), s3.signals_patch.mutation_killed, probe_bin("stele-context"), probe_bin("coordinationhub")) => (NotRun, None, "stele", "hub"));
        #[cfg(unix)]
        t!(eq (t!(st s3, "adsertio"), s3.signals_patch.critic_confirmed_p0) => (Fail, None));
        let _ = fs::remove_dir_all(&base);
    }
}
