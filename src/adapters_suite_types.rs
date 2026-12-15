//! Suite adapter configuration table and read-only receipt types.

use std::collections::BTreeMap;

use crate::schema::{FailureClass, RiskTier, ToolLedgerRecord};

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
