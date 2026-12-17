//! Suite adapter configuration table and read-only receipt types.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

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
