//! Suite adapter configuration table and read-only receipt types.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::path_norm::{is_symlink_or_reparse, normalize_posix_rel};
use crate::schema::{FailureClass, RiskTier, ToolLedgerRecord, ToolStatus};
use crate::velum::json::JsonValue;

pub(super) const SUITE_SPECS: &[(&str, &str, &str, &str)] = &[
    ("probatio", "PROBATIO_DIR", ".probatio", ""),
    ("chisel", "CHISEL_STORAGE_DIR", ".chisel", ""),
    ("trammel", "TRAMMEL_DB_PATH", ".trammel", ""),
    (
        "adsertio",
        "ADSERTIO_DIR",
        ".adsertio",
        "verdict.json report.json findings.json store.json",
    ),
    (
        "libellus",
        "LIBELLUS_DIR",
        ".libellus",
        "capsules.json dead_ends.json ledger.json spend.json store.json",
    ),
    (
        "atlas",
        "ATLAS_DIR",
        ".atlas",
        "diff_impact.json impact.json report.json store.json",
    ),
    (
        "wikifier",
        "WIKIFIER_STORAGE_DIR",
        ".wikifier",
        "report.json modularity.json alerts.json store.json",
    ),
    (
        "stele-context",
        "STELE_CONTEXT_STORAGE_DIR",
        ".stele-context",
        "trails.json search_trails.json report.json store.json",
    ),
    (
        "coordinationhub",
        "COORDINATIONHUB_STORAGE_DIR",
        ".coordinationhub",
        "report.json defects.json wave.json store.json",
    ),
    ("relatum", "SWARMNOTES_DIR", ".swarmnotes", ""),
    ("mnema", "MNEMA_HOME", ".mnema", ""),
];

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
    pub covered_files: Vec<String>,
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

fn str_of(v: &JsonValue, ks: &str) -> String {
    ks.split(' ')
        .find_map(|k| v.get(k)?.as_str().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("")
        .into()
}

type Out = (ToolStatus, String);
type ReadBytesFn = fn(&Path, &Path) -> Result<Vec<u8>, Out>;
type ReadJsonFn = fn(&Path, &Path) -> Result<JsonValue, Out>;

/// Read actual on-disk sibling store layouts (`.adsertio/claims/*.json`,
/// `coordination.jsonl`, `.libellus/agents`, `atlas.bin`, `.wikifier/*`, `.stele-context/*`).
pub(super) fn read_real_other(
    tool: &str,
    dir: &Path,
    snap: &mut SuiteSnapshot,
    read_bytes: ReadBytesFn,
    read_json: ReadJsonFn,
) -> Option<Result<Out, Out>> {
    use ToolStatus::{NotRun, Pass};
    match tool {
        "adsertio" => {
            let claims = dir.join("claims");
            if !claims.is_dir() {
                return None;
            }
            let rd = fs::read_dir(&claims).ok()?;
            let mut files: Vec<_> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .collect();
            files.sort();
            if files.is_empty() {
                return Some(Ok((NotRun, format!("{} (no claims)", claims.display()))));
            }
            let (mut ver, mut refut) = (0u32, 0u32);
            for f in &files {
                let d = match read_json(dir, f) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                match str_of(&d, "status verdict").to_ascii_lowercase().as_str() {
                    "verified" | "confirmed" => ver += 1,
                    "refuted" | "false_positive" => refut += 1,
                    _ => {}
                }
            }
            if ver + refut > 0 {
                snap.signals_patch.critic_precision = Some(f64::from(ver) / f64::from(ver + refut));
            }
            Some(Ok((Pass, claims.display().to_string())))
        }
        "coordinationhub" => {
            let log = dir.join("coordination.jsonl");
            if fs::symlink_metadata(&log).is_err() {
                return None;
            }
            let bytes = match read_bytes(dir, &log) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            let txt = String::from_utf8_lossy(&bytes);
            let mut defects = 0u32;
            for line in txt.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(v) = JsonValue::parse(line) {
                    let k = str_of(&v, "kind type event").to_ascii_lowercase();
                    if k == "seam_defect" {
                        defects = defects.saturating_add(1);
                    }
                }
            }
            if defects > 0 {
                snap.signals_patch.seam_defects = Some(defects);
            }
            Some(Ok((Pass, log.display().to_string())))
        }
        "libellus" => {
            let ag = dir.join("agents");
            ag.is_dir().then(|| Ok((Pass, ag.display().to_string())))
        }
        "atlas" => {
            let bin = dir.join("atlas.bin");
            bin.is_file().then(|| Ok((Pass, bin.display().to_string())))
        }
        "wikifier" | "stele-context" => {
            let any = fs::read_dir(dir).ok()?.flatten().next()?;
            Some(Ok((Pass, any.path().display().to_string())))
        }
        _ => None,
    }
}

/// Discovered outer diff/run directory and inner results-bearing directory under `.probatio`.
pub(super) struct ProbatioRunDirs {
    pub outer: PathBuf,
    pub run_dir: PathBuf,
}

/// Metadata extracted from Probatio `mutate diff` files (`plan.json`, `survivors.json`, `receipt.json`).
#[derive(Default)]
pub(super) struct ProbatioDiffMeta {
    pub git_tree: Option<String>,
    pub planned: Option<u32>,
    pub receipt_complete: Option<bool>,
    pub baseline_passed: Option<bool>,
    pub receipt_killed: Option<u32>,
    pub receipt_survived: Option<u32>,
    pub ev_path: Option<PathBuf>,
    pub survivor_locs: Vec<String>,
    pub covered_files: Vec<String>,
}

fn is_hex_oid(s: &str) -> bool {
    let t = s.trim();
    matches!(t.len(), 40 | 64) && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_real_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !is_symlink_or_reparse(&m))
}

fn is_real_file(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !is_symlink_or_reparse(&m))
}

fn candidate_run_dir(cand: &Path) -> Option<ProbatioRunDirs> {
    if !is_real_dir(cand) {
        return None;
    }
    let run_sub = cand.join("run");
    let run_dir = if !is_real_dir(&cand.join("results")) && is_real_dir(&run_sub) {
        run_sub
    } else {
        cand.to_path_buf()
    };
    let has_data = is_real_dir(&run_dir.join("results"))
        || is_real_file(&cand.join("receipt.json"))
        || is_real_file(&run_dir.join("receipt.json"))
        || is_real_file(&cand.join("survivors.json"));
    has_data.then(|| ProbatioRunDirs {
        outer: cand.to_path_buf(),
        run_dir,
    })
}

fn score_probatio_cand(
    root: &Path,
    dirs: &ProbatioRunDirs,
    head: Option<&str>,
    read_json: ReadJsonFn,
) -> (bool, bool, u64, String) {
    let mut tree: Option<String> = None;
    let mut ts = 0u64;
    let has_receipt = is_real_file(&dirs.outer.join("receipt.json"))
        || is_real_file(&dirs.run_dir.join("receipt.json"));
    for p in [
        dirs.outer.join("receipt.json"),
        dirs.run_dir.join("receipt.json"),
        dirs.run_dir.join("run.json"),
    ] {
        if is_real_file(&p) {
            if let Ok(doc) = read_json(root, &p) {
                if tree.is_none() {
                    tree = doc
                        .get("git_tree")
                        .and_then(JsonValue::as_str)
                        .filter(|s| is_hex_oid(s))
                        .map(|s| s.trim().to_ascii_lowercase());
                }
                if ts == 0 {
                    ts = doc
                        .get("timestamp")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0);
                }
            }
            if ts == 0 {
                if let Ok(m) = fs::metadata(&p) {
                    if let Ok(mt) = m.modified() {
                        ts = mt.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                    }
                }
            }
        }
    }
    let matches_head =
        head.is_some_and(|h| tree.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(h)));
    (
        matches_head,
        has_receipt,
        ts,
        dirs.outer.display().to_string(),
    )
}

/// Locate the most relevant Probatio run under `dir` (supporting direct `.probatio/run`,
/// default `.probatio/diff`, workspace `.probatio/diff/<pkg>`, and custom `.probatio/<out>`).
pub(super) fn discover_probatio_run(
    dir: &Path,
    head: Option<&str>,
    read_json: ReadJsonFn,
) -> Option<ProbatioRunDirs> {
    let mut cands = Vec::new();
    if let Some(d) = candidate_run_dir(dir) {
        cands.push(d);
    }
    if let Ok(rd) = fs::read_dir(dir) {
        let mut subdirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        subdirs.sort();
        for sub in subdirs {
            let name = sub.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "run" | "results" | "generate") || !is_real_dir(&sub) {
                continue;
            }
            if let Some(d) = candidate_run_dir(&sub) {
                cands.push(d);
            }
            if name == "diff" {
                if let Ok(drd) = fs::read_dir(&sub) {
                    let mut nested: Vec<PathBuf> = drd.flatten().map(|e| e.path()).collect();
                    nested.sort();
                    for pkg in nested {
                        let pn = pkg.file_name().and_then(|n| n.to_str()).unwrap_or("");
                        if matches!(pn, "run" | "results" | "generate") {
                            continue;
                        }
                        if let Some(d) = candidate_run_dir(&pkg) {
                            cands.push(d);
                        }
                    }
                }
            }
        }
    }
    cands
        .into_iter()
        .max_by_key(|c| score_probatio_cand(dir, c, head, read_json))
}

/// Read Probatio `mutate diff` metadata files (`receipt.json`, `plan.json`, `survivors.json`).
pub(super) fn read_probatio_diff_meta(
    root: &Path,
    outer: &Path,
    run_dir: &Path,
    read_json: ReadJsonFn,
) -> Result<ProbatioDiffMeta, Out> {
    let mut m = ProbatioDiffMeta::default();
    let rec_path = [outer.join("receipt.json"), run_dir.join("receipt.json")]
        .into_iter()
        .find(|p| fs::symlink_metadata(p).is_ok());
    if let Some(rp) = rec_path {
        let doc = read_json(root, &rp)?;
        m.git_tree = doc
            .get("git_tree")
            .and_then(JsonValue::as_str)
            .filter(|s| is_hex_oid(s))
            .map(|s| s.trim().to_ascii_lowercase());
        m.receipt_complete = doc.get("complete").and_then(JsonValue::as_bool);
        m.baseline_passed = doc.get("baseline_passed").and_then(JsonValue::as_bool);
        m.receipt_killed = doc
            .get("killed")
            .and_then(JsonValue::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        m.receipt_survived = doc
            .get("survived")
            .and_then(JsonValue::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        m.ev_path = Some(rp);
    }
    let plan_path = outer.join("plan.json");
    if fs::symlink_metadata(&plan_path).is_ok() {
        let doc = read_json(root, &plan_path)?;
        let arr_len = |k: &str| {
            doc.get(k)
                .and_then(JsonValue::as_array)
                .map(|a| a.len() as u32)
        };
        let u32_k = |k: &str| {
            doc.get(k)
                .and_then(JsonValue::as_u64)
                .and_then(|n| u32::try_from(n).ok())
        };
        m.planned = u32_k("mutantsTotal")
            .or_else(|| u32_k("total"))
            .or_else(|| u32_k("planned"))
            .or_else(|| u32_k("total_mutants"))
            .or_else(|| arr_len("mutantIds"))
            .or_else(|| arr_len("mutants"))
            .or_else(|| arr_len("planned_mutants"))
            .or_else(|| arr_len("ids"));
        for k in ["files", "covered_files"] {
            if let Some(arr) = doc.get(k).and_then(JsonValue::as_array) {
                for item in arr {
                    if let Some(f) = item.as_str() {
                        let nf = normalize_posix_rel(f);
                        if !nf.is_empty() {
                            m.covered_files.push(nf);
                        }
                    }
                }
            }
        }
        if let Some(arr) = doc.get("mutants").and_then(JsonValue::as_array) {
            for item in arr {
                let f = str_of(item, "file path");
                let nf = normalize_posix_rel(&f);
                if !nf.is_empty() {
                    m.covered_files.push(nf);
                }
            }
        }
    }
    let surv_path = outer.join("survivors.json");
    if fs::symlink_metadata(&surv_path).is_ok() {
        let doc = read_json(root, &surv_path)?;
        if let Some(arr) = doc.get("survivors").and_then(JsonValue::as_array) {
            for item in arr {
                let fp = str_of(item, "file path");
                let loc = str_of(item, "location");
                let nf = normalize_posix_rel(if !fp.is_empty() {
                    &fp
                } else {
                    loc.split(':').next().unwrap_or("")
                });
                if !nf.is_empty() {
                    m.covered_files.push(nf);
                }
                let out_loc = if !loc.is_empty() {
                    loc
                } else if !fp.is_empty() {
                    item.get("line")
                        .and_then(JsonValue::as_u64)
                        .map_or(fp.clone(), |ln| format!("{fp}:{ln}"))
                } else {
                    str_of(item, "id")
                };
                if !out_loc.is_empty() {
                    m.survivor_locs.push(out_loc);
                }
            }
        }
        if m.ev_path.is_none() {
            m.ev_path = Some(surv_path);
        }
    }
    Ok(m)
}
