//! Frozen Praxis v1 data schema, error taxonomy, and strict RFC 8259 JSON codecs.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::velum::json::{JsonError, JsonValue};
use crate::velum::os_tools::ToolLedgerState;
use crate::velum::stamp::{self, Scheme};
use crate::velum::unicode::{tombstone_canonical, tombstone_hash};

/// Expected combined CRLF-normalized SHA-256 stamp of verbatim `src/velum/` (38 files).
pub const VELUM_EXPECTED_STAMP: &str =
    "e14b05ccd992987d2e389f0c4550cb5ffc28d84bfee1c2686a3ee46654abfaf7";
pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_WAL_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_LESSON_BODY_BYTES: usize = 1200;
/// Maximum episode sequence representable as a positive JSON `i64` without overflow.
pub const MAX_SAFE_SEQ: u64 = i64::MAX as u64;

#[macro_use]
#[path = "schema_macros.rs"]
#[forbid(unsafe_code)]
pub(crate) mod macros;
use macros::JVal;

str_enums! {
    exact pub enum ErrorCode {
        TombstonedPattern => "TOMBSTONED_PATTERN",
        ConstitutionWeakeningRefused => "CONSTITUTION_WEAKENING_REFUSED",
        ConstitutionTampered => "CONSTITUTION_TAMPERED",
        SymlinkEscape => "SYMLINK_ESCAPE", CorruptWal => "CORRUPT_WAL",
        FrameTooLarge => "FRAME_TOO_LARGE", BodyTooLarge => "BODY_TOO_LARGE",
        PathConfinement => "PATH_CONFINEMENT", IoError => "IO_ERROR",
        ParseError => "PARSE_ERROR", UsageError => "USAGE_ERROR",
        SecretRejected => "SECRET_REJECTED", GateFailed => "GATE_FAILED",
    }
    exact #[derive(Default)] pub enum FailureClass {
        #[default] DeterministicRegression => "deterministic_regression",
        IntermittentFlake => "intermittent_flake", MutationSurvivor => "mutation_survivor",
        SloRegression => "slo_regression", HarnessOrFixtureDefect => "harness_or_fixture_defect",
    }
    exact #[derive(Default)] pub enum CanaryArm {
        Treatment => "treatment", Control => "control", #[default] None => "none",
    }
    exact #[derive(Default, PartialOrd, Ord)] pub enum RiskTier {
        #[default] R0 => "R0", R1 => "R1", R2 => "R2",
    }
    exact #[derive(Default)] pub enum LessonKind {
        #[default] Heuristic => "heuristic", AntiPattern => "anti_pattern",
        RoutingRule => "routing_rule", OracleCandidate => "oracle_candidate",
    }
    exact #[derive(Default)] pub enum Transferability {
        #[default] CodebaseFact => "codebase_fact", ModelHeuristic => "model_heuristic",
    }
    exact #[derive(Default)] pub enum LessonState {
        #[default] Observed => "observed", Candidate => "candidate", Canary => "canary",
        Ratified => "ratified", StaleAnchor => "stale_anchor", Graduated => "graduated",
        Reverted => "reverted", Tombstoned => "tombstoned", Pruned => "pruned",
    }
    exact #[derive(Default)] pub enum OracleKind {
        #[default] BuiltinInvariant => "builtin_invariant", ProbatioFaultPack => "probatio_fault_pack",
        ChiselGuard => "chisel_guard", CommandProbe => "command_probe", ContractVector => "contract_vector",
    }
    exact #[derive(Default)] pub enum OracleState {
        #[default] Active => "active", QuarantinedOracle => "quarantined_oracle",
    }
    upper #[derive(Default)] pub enum ToolStatus {
        Pass => "PASS", Fail => "FAIL", NotInstalled => "NOT_INSTALLED",
        UnsupportedEnv => "UNSUPPORTED_ENV", #[default] NotRun => "NOT_RUN",
    }
}

impl ErrorCode {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::GateFailed
            | Self::ConstitutionTampered
            | Self::ConstitutionWeakeningRefused
            | Self::TombstonedPattern
            | Self::SecretRejected => 1,
            _ => 2,
        }
    }
}

const TOOL_MAP: [(ToolStatus, ToolLedgerState); 5] = [
    (ToolStatus::Pass, ToolLedgerState::Pass),
    (ToolStatus::Fail, ToolLedgerState::Fail),
    (ToolStatus::NotInstalled, ToolLedgerState::NotInstalled),
    (ToolStatus::UnsupportedEnv, ToolLedgerState::UnsupportedEnv),
    (ToolStatus::NotRun, ToolLedgerState::NotRun),
];

impl ToolStatus {
    pub fn to_velum(self) -> ToolLedgerState {
        TOOL_MAP.iter().find(|(s, _)| *s == self).unwrap().1
    }
}
impl From<ToolLedgerState> for ToolStatus {
    fn from(v: ToolLedgerState) -> Self {
        TOOL_MAP.iter().find(|(_, s)| *s == v).unwrap().0
    }
}

/// Structured fail-loud error emitted by all Praxis subsystems.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PraxisError {
    pub code: ErrorCode,
    pub message: String,
    pub path: Option<String>,
}

impl PraxisError {
    pub fn new(code: ErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            message: msg.into(),
            path: None,
        }
    }
    pub fn with_path(code: ErrorCode, msg: impl Into<String>, p: impl Into<String>) -> Self {
        Self {
            code,
            message: msg.into(),
            path: Some(p.into()),
        }
    }
    pub fn parse(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::ParseError, msg)
    }
    pub fn code_str(&self) -> &'static str {
        self.code.as_str()
    }
    pub fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }
    pub fn to_json(&self) -> JsonValue {
        let mut f = vec![
            ("error_code", JsonValue::Str(self.code.as_str().into())),
            ("message", JsonValue::Str(self.message.clone())),
        ];
        if let Some(p) = &self.path {
            f.push(("path", JsonValue::Str(p.clone())));
        }
        JsonValue::object(f)
    }
}

impl fmt::Display for PraxisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            Some(p) => write!(f, "[{}] {}: {}", self.code, p, self.message),
            None => write!(f, "[{}] {}", self.code, self.message),
        }
    }
}
impl Error for PraxisError {}
impl From<std::io::Error> for PraxisError {
    fn from(e: std::io::Error) -> Self {
        Self::new(ErrorCode::IoError, e.to_string())
    }
}
impl From<JsonError> for PraxisError {
    fn from(e: JsonError) -> Self {
        Self::new(ErrorCode::ParseError, e.to_string())
    }
}

json_structs! {
    pub struct InjectedLessonRef {
        req id: String, opt version: u32 = 1, opt stamp: String,
        opt state_at_inject: LessonState = LessonState::Ratified,
    }
    pub struct FailureSignature {
        opt sig_hash: String, opt failure_class: FailureClass, opt error_key: String,
        opt file_glob: String, opt resolved_by_episode: bool,
    }
    pub struct ToolLedgerRecord {
        req tool: String, opt status: ToolStatus, opt evidence: String,
    }
    pub struct EvidenceRef {
        req tool: String, opt pointer: String, opt tree: String, opt passed: bool,
        opt tests: u32, opt command: String,
        lean receipt_kind: String,
    }
    pub struct Activation {
        opt by: String, opt at_ms: u64, opt text: String, opt evidence: Vec<String>,
        opt approver: String,
    }
    pub struct EpisodeSignals {
        opt gen1_pass: bool, opt gen2_pass: Option<bool>, opt attempts: u32, opt halt_escalate: bool,
        opt seam_defects: u32, opt tests_executed: u32, opt tests_passed: u32, opt tests_failed: u32,
        opt tests_skipped: u32, opt denominator_honest: bool, opt causal_fix_verified: bool,
        opt mutation_killed: u32, opt mutation_survived: u32, opt mutation_kill_rate: Option<f64>,
        opt tests_cannot_fail: bool, opt suppressions_added: u32, opt warning_delta: i32,
        opt critic_confirmed_p0: u32, opt critic_confirmed_p1: u32, opt critic_confirmed_p2: u32,
        opt critic_precision: Option<f64>, opt god_node_growth: bool, opt modularity_violations: u32,
        opt tokens_in: u64, opt tokens_out: u64, opt prefill_to_decode: Option<f64>,
        opt new_tests_written: u32, opt redundant_tests_avoided: u32,
    }
    pub struct Episode {
        req id: String, opt seq: u64, opt timestamp_ms: u64, opt project_id: String,
        opt host: String = "standalone".into(), opt agent_id: String, opt role: String = "main".into(),
        opt provider: String = "unknown".into(), opt model_id: String = "unknown".into(),
        opt canary_arm: CanaryArm, opt git_base_tree: String, opt git_head_tree: String,
        opt touched_files: Vec<String>, opt languages: Vec<String>, opt risk_tier: RiskTier,
        opt injected_lessons: Vec<InjectedLessonRef>, opt injected_oracles: Vec<String>,
        opt brief_bytes: u64, opt signals: EpisodeSignals, opt failure_signatures: Vec<FailureSignature>,
        opt tool_ledger: Vec<ToolLedgerRecord>, opt os_platform: String,
        lean evidence: Vec<EvidenceRef>,
    }
    pub struct LessonMatchSpec {
        opt languages: Vec<String>, opt path_globs: Vec<String>, opt risk_tiers: Vec<RiskTier>,
        opt roles: Vec<String>, opt error_keys: Vec<String>, opt use_for: Vec<String>,
        opt do_not_use_for: Vec<String>,
    }
    pub struct LessonSource {
        opt kind: String, opt path: String, opt locator: String, opt author: String,
        opt sha256: String, opt text: String, opt imported_at_ms: u64,
    }
    pub struct LessonProvenance {
        opt source_episodes: Vec<String>, opt origin_projects: Vec<String>,
        opt authored_by_model: String = "unknown".into(), opt validated_on_models: Vec<String>,
        opt causal_proof_count: u32, opt created_at_ms: u64, opt updated_at_ms: u64,
        lean source: Option<LessonSource>,
    }
    pub struct ModelStats {
        opt injected: u32, opt catches: u32, opt zero_catch_streak: u32,
        opt lift: Option<f64>, opt pruned: bool,
    }
    pub struct LessonTelemetry {
        opt target_episodes: u32 = 10, opt cohort_rationale: String, opt canary_episodes: u32,
        opt ratified_episodes: u32, opt prevented_recurrences: u32, opt revert_count: u32,
        opt zero_catch_streak: u32, opt last_lift_score: Option<f64>,
        opt per_model_stats: BTreeMap<String, ModelStats>,
    }
    pub struct Lesson {
        req id: String, opt version: u32 = 1, opt is_current: bool = true,
        opt supersedes: Option<String>, opt kind: LessonKind, opt transferability: Transferability,
        opt scope: String, opt state: LessonState, opt summary: String, opt body: String,
        opt anchor_files: Vec<String>, opt match_spec @ "match": LessonMatchSpec,
        opt provenance: LessonProvenance, opt telemetry: LessonTelemetry,
        opt graduated_oracle_id: Option<String>, opt stamp: String,
        lean activation: Option<Activation>,
    }
    pub struct OracleMatchSpec {
        opt languages: Vec<String>, opt path_globs: Vec<String>, opt risk_tiers: Vec<RiskTier>,
    }
    pub struct OracleTelemetry {
        opt runs: u32, opt catches: u32, opt false_positives: u32,
        opt fixture_defect_count: u32, opt avg_runtime_ms: u64,
    }
    pub struct OraclePack {
        req id: String, opt version: u32 = 1, opt kind: OracleKind, opt state: OracleState,
        opt scope: String, opt os_support: Vec<String>, opt summary: String,
        opt match_spec @ "match": OracleMatchSpec, opt spec: JsonValue = JsonValue::Object(Vec::new()),
        opt telemetry: OracleTelemetry, opt graduated_from_lesson_id: Option<String>, opt stamp: String,
    }
    pub struct Tombstone {
        req hash: String, opt kind: LessonKind, opt error_keys: Vec<String>,
        opt summary_preview: String, opt reason: String, opt created_at_ms: u64,
        opt source_lesson_id: Option<String>, lean by: String,
    }
    pub struct PendingDistillationCluster {
        req id: String, opt error_key: String, opt failure_class: FailureClass,
        opt episode_ids: Vec<String>, opt file_globs: Vec<String>, opt snippets: Vec<String>,
        opt created_at_ms: u64, opt updated_at_ms: u64,
    }
    pub struct StoreState {
        opt schema_version: u32 = SCHEMA_VERSION, opt next_seq: u64 = 1,
        opt episodes: Vec<Episode>, opt lessons: BTreeMap<String, Lesson>,
        opt lesson_history: Vec<Lesson>, opt oracles: BTreeMap<String, OraclePack>,
        opt tombstones: BTreeMap<String, Tombstone>,
        opt pending_clusters: BTreeMap<String, PendingDistillationCluster>,
    }
}

/// Append-only WAL mutation record applied deterministically onto [`StoreState`].
#[derive(Debug, Clone, PartialEq)]
pub enum WalRecord {
    AppendEpisode(Box<Episode>),
    UpsertLesson(Box<Lesson>),
    UpsertOracle(Box<OraclePack>),
    AddTombstone(Tombstone),
    UpsertCluster(PendingDistillationCluster),
    RemoveCluster { id: String },
}

impl WalRecord {
    pub fn append_episode(e: Episode) -> Self {
        Self::AppendEpisode(Box::new(e))
    }
    pub fn upsert_lesson(l: Lesson) -> Self {
        Self::UpsertLesson(Box::new(l))
    }
    pub fn upsert_oracle(o: OraclePack) -> Self {
        Self::UpsertOracle(Box::new(o))
    }
    pub fn to_json(&self) -> JsonValue {
        let obj =
            |op: &str, k, v| JsonValue::object(vec![("op", JsonValue::Str(op.into())), (k, v)]);
        match self {
            Self::AppendEpisode(e) => obj("append_episode", "data", e.to_json()),
            Self::UpsertLesson(l) => obj("upsert_lesson", "data", l.to_json()),
            Self::UpsertOracle(o) => obj("upsert_oracle", "data", o.to_json()),
            Self::AddTombstone(t) => obj("add_tombstone", "data", t.to_json()),
            Self::UpsertCluster(c) => obj("upsert_cluster", "data", c.to_json()),
            Self::RemoveCluster { id } => obj("remove_cluster", "id", JsonValue::Str(id.into())),
        }
    }
    pub fn from_json(v: &JsonValue) -> Result<Self, PraxisError> {
        let g = |k| v.get(k).ok_or_else(|| PraxisError::parse(k));
        let gs = |k| g(k)?.as_str().ok_or_else(|| PraxisError::parse(k));
        match gs("op")? {
            "append_episode" => Ok(Self::append_episode(Episode::from_json(g("data")?)?)),
            "upsert_lesson" => Ok(Self::upsert_lesson(Lesson::from_json(g("data")?)?)),
            "upsert_oracle" => Ok(Self::upsert_oracle(OraclePack::from_json(g("data")?)?)),
            "add_tombstone" => Ok(Self::AddTombstone(Tombstone::from_json(g("data")?)?)),
            "upsert_cluster" => {
                let c = PendingDistillationCluster::from_json(g("data")?)?;
                Ok(Self::UpsertCluster(c))
            }
            "remove_cluster" => Ok(Self::RemoveCluster {
                id: gs("id")?.into(),
            }),
            op => Err(PraxisError::parse(format!("unknown WalRecord.op: '{op}'"))),
        }
    }
    pub fn to_json_bytes(&self) -> Vec<u8> {
        self.to_json().to_json_string().into_bytes()
    }
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, PraxisError> {
        let e = |m: String| PraxisError::new(ErrorCode::CorruptWal, m);
        let s = std::str::from_utf8(bytes).map_err(|x| e(format!("non-UTF-8 WAL: {x}")))?;
        let v = JsonValue::parse(s).map_err(|x| e(format!("invalid WAL JSON: {x}")))?;
        Self::from_json(&v).map_err(|x| e(x.message))
    }
}

/// Canonical `sha256-c1` stamp over UTF-8 text via verbatim `velum::stamp`.
pub fn c1_stamp(text: &str) -> String {
    stamp::hash(text.as_bytes(), Scheme::C1)
        .expect("UTF-8")
        .to_string()
}

fn stamp_object(mut obj: JsonValue) -> String {
    obj.set_key("stamp", JsonValue::Str(String::new()));
    c1_stamp(&obj.to_json_string())
}

/// Canonical NFKC + invisible-stripped + fixpoint-casefolded tombstone hash over `(kind, error_keys, summary)`.
pub fn lesson_tombstone_hash(kind: LessonKind, error_keys: &[String], summary: &str) -> String {
    let mut keys: Vec<_> = error_keys
        .iter()
        .map(|k| tombstone_canonical(k))
        .filter(|k| !k.is_empty())
        .collect();
    keys.sort();
    keys.dedup();
    let canon_summary = tombstone_canonical(summary);
    tombstone_hash(&format!(
        "{}|{}|{canon_summary}",
        kind.as_str(),
        keys.join(",")
    ))
}

impl Lesson {
    pub fn compute_stamp(&self) -> String {
        stamp_object(self.to_json())
    }
    /// Stamp over the text an activation is bound to: kind, summary, body and match rules.
    pub fn text_stamp(&self) -> String {
        let (k, m) = (
            self.kind.as_str(),
            self.match_spec.to_json().to_json_string(),
        );
        c1_stamp(&format!("{k}\n{}\n{}\n{m}", self.summary, self.body))
    }
    /// True when an activation record is present, names its source, and is bound to this text.
    pub fn activation_valid(&self) -> bool {
        self.activation.as_ref().is_some_and(|a| {
            let src = (a.by == "receipts" && !a.evidence.is_empty())
                || (a.by == "person" && !a.approver.is_empty());
            src && a.at_ms > 0 && a.text == self.text_stamp()
        })
    }
    /// The one rule: a lesson is active only when ratified AND validly activated.
    pub fn is_active(&self) -> bool {
        self.state == LessonState::Ratified && self.is_current && self.activation_valid()
    }
    pub fn tombstone_hash(&self) -> String {
        lesson_tombstone_hash(self.kind, &self.match_spec.error_keys, &self.summary)
    }
}

impl Episode {
    /// `Some(passed)` when Praxis itself re-read a test-run record for this episode's tree
    /// (`evidence`, written only at ingest); `None` when the outcome is only what a caller said.
    pub fn checked(&self) -> Option<bool> {
        let t = self.git_head_tree.as_str();
        let mut it = self.evidence.iter().filter(|e| e.tree == t && e.tests > 0);
        let first = it.next().filter(|_| !t.is_empty())?;
        Some(first.passed && it.all(|e| e.passed))
    }
}

impl OraclePack {
    pub fn compute_stamp(&self) -> String {
        stamp_object(self.to_json())
    }
}

impl StoreState {
    pub fn new() -> Self {
        Self::default()
    }
    /// Allocate the next server-assigned episode sequence, failing closed if the
    /// positive `i64` sequence space is exhausted or would duplicate an existing `seq`.
    pub fn alloc_next_seq(&self) -> Result<u64, PraxisError> {
        let next = self.next_seq.max(1);
        if next >= MAX_SAFE_SEQ || self.episodes.iter().any(|e| e.seq == next) {
            return Err(PraxisError::new(
                ErrorCode::CorruptWal,
                "episode sequence space exhausted or corrupted",
            ));
        }
        Ok(next)
    }
    pub fn apply(&mut self, record: &WalRecord) {
        match record {
            WalRecord::AppendEpisode(ep) => {
                let candidate = ep.seq.saturating_add(1).min(MAX_SAFE_SEQ);
                self.next_seq = self.next_seq.max(candidate).min(MAX_SAFE_SEQ);
                self.episodes.push((**ep).clone());
            }
            WalRecord::UpsertLesson(l) => {
                if let Some(mut prev) = self.lessons.insert(l.id.clone(), (**l).clone()) {
                    if prev.version != l.version {
                        prev.is_current = false;
                        self.lesson_history.push(prev);
                    }
                }
            }
            WalRecord::UpsertOracle(o) => _ = self.oracles.insert(o.id.clone(), (**o).clone()),
            WalRecord::AddTombstone(t) => _ = self.tombstones.insert(t.hash.clone(), t.clone()),
            WalRecord::UpsertCluster(c) => {
                _ = self.pending_clusters.insert(c.id.clone(), c.clone())
            }
            WalRecord::RemoveCluster { id } => _ = self.pending_clusters.remove(id),
        }
    }
    pub fn state_hash(&self) -> String {
        c1_stamp(&self.to_json().to_json_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pj(s: &str) -> JsonValue {
        JsonValue::parse(s).unwrap()
    }

    #[test]
    fn roundtrip_schema_and_unknown_keys() {
        let ep_s = r#"{"id":"ep_1","seq":7,"risk_tier":"R1","canary_arm":"treatment","signals":{"gen1_pass":true,"warning_delta":-2,"mutation_kill_rate":0.95,"future_sig":42},"tool_ledger":[{"tool":"chisel","status":"PASS","evidence":".chisel"}],"future_top":{"k":"v"}}"#;
        let ep = Episode::from_json(&pj(ep_s)).unwrap();
        assert_eq!((ep.seq, ep.signals.warning_delta), (7, -2));
        assert!(ep.signals.extra.contains_key("future_sig") && ep.extra.contains_key("future_top"));
        assert_eq!(Episode::from_json(&ep.to_json()).unwrap(), ep);

        let l_s = r#"{"id":"lsn_a_12345678","state":"pruned","summary":"Avoid skip","telemetry":{"per_model_stats":{"gemini-4-neon":{"injected":10,"catches":3,"lift":0.15}},"future_tel":99},"future_lsn":true}"#;
        let mut lsn = Lesson::from_json(&pj(l_s)).unwrap();
        lsn.stamp = lsn.compute_stamp();
        assert!(
            lsn.stamp.starts_with("sha256-c1:") && lsn.telemetry.extra.contains_key("future_tel")
        );
        assert_eq!(Lesson::from_json(&lsn.to_json()).unwrap(), lsn);
        assert_eq!((LessonState::ALL.len(), ErrorCode::ALL.len()), (9, 13));
        assert_eq!(ToolStatus::parse("pass").unwrap(), ToolStatus::Pass);
        assert_eq!(
            ToolStatus::from(ToolLedgerState::Fail).to_velum(),
            ToolLedgerState::Fail
        );

        let o_s = r#"{"id":"orc_ro_12345678","state":"quarantined_oracle","spec":{"probe_type":"readonly_fs_diff"}}"#;
        let mut orc = OraclePack::from_json(&pj(o_s)).unwrap();
        orc.stamp = orc.compute_stamp();
        assert_eq!(OraclePack::from_json(&orc.to_json()).unwrap(), orc);

        let h1 = lesson_tombstone_hash(LessonKind::AntiPattern, &["E1".into()], "Bad\u{200B} X");
        let h2 = lesson_tombstone_hash(
            LessonKind::AntiPattern,
            &["e1".into()],
            " \t\u{200B} BAD   X \n",
        );
        assert_eq!(h1, h2);
        let e1 = Episode::from_json(&pj("{}")).unwrap_err().code;
        let e2 = WalRecord::from_json_bytes(&[0xff]).unwrap_err().code;
        assert_eq!((e1, e2), (ErrorCode::ParseError, ErrorCode::CorruptWal));

        use WalRecord::*;
        let mut st = StoreState::new();
        let ts = Tombstone::from_json(&pj(&format!(r#"{{"hash":"{h1}"}}"#))).unwrap();
        let cl = PendingDistillationCluster::from_json(&pj(r#"{"id":"cl_1"}"#)).unwrap();
        let recs = [
            WalRecord::append_episode(ep),
            WalRecord::upsert_lesson(lsn),
            WalRecord::upsert_oracle(orc),
            AddTombstone(ts),
            UpsertCluster(cl),
        ];
        for rec in recs {
            let rt = WalRecord::from_json_bytes(&rec.to_json_bytes()).unwrap();
            assert_eq!(rt, rec);
            st.apply(&rt);
        }
        assert_eq!(
            st.state_hash(),
            StoreState::from_json(&st.to_json()).unwrap().state_hash()
        );
    }
}
