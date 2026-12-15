//! Survivor-driven minimal testing engine with Anti-Erosion Hard Lock (§5).

use std::fmt;
use std::path::Path;

use crate::adapters_suite::{ProbatioReceipt, SuiteSnapshot};
use crate::extract_standalone::{compute_baseline_risk_tier, detect_languages};
use crate::git_util::{self, DiffFileHunk};
use crate::oracle::{is_exact_contract_oracle, match_active_oracles};
use crate::path_norm::{glob_match, normalize_posix_rel};
use crate::schema::{OraclePack, PraxisError, RiskTier};
use crate::velum::json::JsonValue;

const PUB_PFX: &str = "pub fn ;pub async fn ;pub const fn ;pub unsafe fn ;pub(crate) fn ;pub struct ;pub enum ;pub trait ;pub type ;pub mod ;def ;async def ;class ;export function ;export async function ;export class ;export interface ;export type ;export const ;export default ;func ;public ";
const BRANCH_TOK: &str = "if ;if(;else if;elif ;match ;switch ;switch(;while ;while(;for ;for(;loop ;loop{;try ;try{;catch ;catch(;except ;case ;return Err(;throw ;raise ; && ; || ";

/// Deterministic minimal testing directive emitted by [`compute_test_plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestPolicyVerdict {
    WriteZeroTests,
    ReuseOracle,
    TargetedTestRequired,
}

impl TestPolicyVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WriteZeroTests => "WRITE_ZERO_TESTS",
            Self::ReuseOracle => "REUSE_ORACLE",
            Self::TargetedTestRequired => "TARGETED_TEST_REQUIRED",
        }
    }
    pub fn to_json(self) -> JsonValue {
        JsonValue::Str(self.as_str().into())
    }
}

impl fmt::Display for TestPolicyVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inputs to [`compute_test_plan`] (strictly read-only, `#153` / `#144` compliant).
#[derive(Debug, Clone)]
pub struct TestPlanRequest<'a> {
    pub repo_root: &'a Path,
    pub base_ref: &'a str,
    pub files: &'a [String],
    pub suite: Option<&'a SuiteSnapshot>,
    pub oracles: &'a [OraclePack],
    pub diff_override: Option<&'a str>,
}

/// Deterministic test-plan policy result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestPlanResult {
    pub verdict: TestPolicyVerdict,
    pub risk_tier: RiskTier,
    pub matching_oracles: Vec<String>,
    pub uncovered_targets: Vec<String>,
    pub redundant_tests_avoided: u32,
    pub proof_basis: String,
    pub instructions: String,
}

impl TestPlanResult {
    pub fn to_json(&self) -> JsonValue {
        let arr =
            |xs: &[String]| JsonValue::Array(xs.iter().cloned().map(JsonValue::Str).collect());
        let saved = JsonValue::Int(i64::from(self.redundant_tests_avoided));
        JsonValue::object(vec![
            ("verdict", self.verdict.to_json()),
            ("risk_tier", self.risk_tier.to_json()),
            ("matching_oracles", arr(&self.matching_oracles)),
            ("uncovered_targets", arr(&self.uncovered_targets)),
            ("redundant_tests_avoided", saved),
            ("proof_basis", JsonValue::Str(self.proof_basis.clone())),
            ("instructions", JsonValue::Str(self.instructions.clone())),
        ])
    }
}

fn is_comment(t: &str) -> bool {
    t.is_empty()
        || ["//", "#", "/*", "*", "*/"]
            .iter()
            .any(|p| t.starts_with(p))
}

fn is_pub_sig_or_branch(line: &str) -> bool {
    let t = line.trim();
    !is_comment(t)
        && (PUB_PFX.split(';').any(|p| t.starts_with(p))
            || BRANCH_TOK.split(';').any(|tok| t.contains(tok))
            || matches!(t, "else {" | "else:" | "loop {"))
}

fn collect_hunk_targets(hunks: &[DiffFileHunk]) -> (Vec<String>, Vec<String>) {
    let (mut sb, mut all) = (Vec::new(), Vec::new());
    for h in hunks.iter().filter(|h| !h.path.is_empty() && !h.is_deleted) {
        for (ln, text) in &h.added_lines {
            let loc = format!("{}:{ln}", h.path);
            if !is_comment(text.trim()) {
                all.push(loc.clone());
            }
            if is_pub_sig_or_branch(text) {
                sb.push(loc);
            }
        }
    }
    for v in [&mut sb, &mut all] {
        v.sort();
        v.dedup();
    }
    (sb, all)
}

fn is_fresh_probatio(repo_root: &Path, pr: &ProbatioReceipt, has_override: bool) -> bool {
    let Some(exp) = pr.git_tree.as_deref() else {
        return false;
    };
    let clean_ok = has_override || matches!(git_util::is_clean_head(repo_root), Ok(true));
    clean_ok && git_util::head_tree_hash(repo_root).is_some_and(|h| h.eq_ignore_ascii_case(exp))
}

fn filter_survivors(pr: &ProbatioReceipt, touched: &[String]) -> Vec<String> {
    if pr.survivor_locations.is_empty() {
        return touched.to_vec();
    }
    if touched.is_empty() {
        return pr.survivor_locations.clone();
    }
    let m: Vec<String> = pr
        .survivor_locations
        .iter()
        .filter(|loc| {
            let f = normalize_posix_rel(loc.split(':').next().unwrap_or(loc));
            touched.iter().any(|t| t == &f)
        })
        .cloned()
        .collect();
    if m.is_empty() {
        pr.survivor_locations.clone()
    } else {
        m
    }
}

fn is_catchall(o: &OraclePack) -> bool {
    matches!(
        o.spec.get("probe_type").and_then(JsonValue::as_str),
        Some("diff_suppression_scan" | "probatio_fault_pack")
    )
}

fn all_covered_by(files: &[String], oracles: &[OraclePack]) -> bool {
    let has = |o: &OraclePack, f: &str| {
        !o.match_spec.path_globs.is_empty()
            && o.match_spec.path_globs.iter().any(|g| glob_match(g, f))
    };
    !files.is_empty() && files.iter().all(|f| oracles.iter().any(|o| has(o, f)))
}

fn exact_contract_all(files: &[String], oracles: &[OraclePack]) -> bool {
    !files.is_empty()
        && files.iter().all(|f| {
            oracles
                .iter()
                .any(|o| is_exact_contract_oracle(o, std::slice::from_ref(f)))
        })
}

fn chisel_covers_all(suite: Option<&SuiteSnapshot>, files: &[String]) -> bool {
    let Some(ch) = suite.and_then(|s| s.chisel.as_ref()) else {
        return false;
    };
    !files.is_empty()
        && files
            .iter()
            .all(|f| ch.mapped_tests.get(f).is_some_and(|ts| !ts.is_empty()))
}

fn mk_res(
    verdict: TestPolicyVerdict,
    risk_tier: RiskTier,
    matching_oracles: Vec<String>,
    uncovered_targets: Vec<String>,
    redundant_tests_avoided: u32,
    proof_basis: String,
    instructions: String,
) -> TestPlanResult {
    TestPlanResult {
        verdict,
        risk_tier,
        matching_oracles,
        uncovered_targets,
        redundant_tests_avoided,
        proof_basis,
        instructions,
    }
}

/// Compute a deterministic minimal testing policy honoring the §5 Anti-Erosion Hard Lock.
/// Strictly read-only (`#153`, `#144`): never writes files or acquires git index locks.
pub fn compute_test_plan(req: &TestPlanRequest<'_>) -> Result<TestPlanResult, PraxisError> {
    let diff = match req.diff_override {
        Some(ov) => ov.to_string(),
        None => git_util::diff_unified_zero(req.repo_root, req.base_ref)?,
    };
    let all_hunks = git_util::parse_diff_hunks(&diff);
    let mut touched: Vec<String> = if !req.files.is_empty() {
        req.files.iter().map(|f| normalize_posix_rel(f)).collect()
    } else {
        all_hunks
            .iter()
            .map(|h| normalize_posix_rel(&h.path))
            .collect()
    };
    touched.retain(|f| !f.is_empty());
    touched.sort();
    touched.dedup();

    let hunks: Vec<DiffFileHunk> = if req.files.is_empty() {
        all_hunks
    } else {
        all_hunks
            .into_iter()
            .filter(|h| touched.iter().any(|t| t == &normalize_posix_rel(&h.path)))
            .collect()
    };
    let add: usize = hunks.iter().map(|h| h.added_lines.len()).sum();
    let rem: usize = hunks.iter().map(|h| h.removed_lines).sum();
    let langs = detect_languages(&touched);
    let base_rt = compute_baseline_risk_tier(&touched, add, rem);
    let ch_rt = req
        .suite
        .and_then(|s| s.chisel.as_ref())
        .and_then(|c| c.risk_tier);
    let rt = ch_rt.map_or(base_rt, |r| base_rt.max(r));

    let active = match_active_oracles(req.oracles, &touched, &langs, rt);
    let orcs: Vec<String> = active.iter().map(|o| o.id.clone()).collect();
    let saved = hunks.len().max(touched.len()) as u32;

    if let Some(pr) = req.suite.and_then(|s| s.probatio.as_ref()) {
        if is_fresh_probatio(req.repo_root, pr, req.diff_override.is_some()) {
            if pr.complete
                && pr.total > 0
                && pr.killed > 0
                && pr.survived == 0
                && pr.survivor_locations.is_empty()
            {
                let tree = pr.git_tree.as_deref().unwrap_or("");
                let basis = format!(
                    "fresh Probatio receipt (tree={tree}, killed={}, survived=0)",
                    pr.killed
                );
                let instr = "Fresh Probatio proof confirmed 0 survivors across changed lines; write zero redundant tests.".into();
                return Ok(mk_res(
                    TestPolicyVerdict::WriteZeroTests,
                    rt,
                    orcs,
                    Vec::new(),
                    saved.max(1),
                    basis,
                    instr,
                ));
            }
            if pr.survived > 0 || !pr.survivor_locations.is_empty() {
                let tgts = filter_survivors(pr, &touched);
                let n = pr.survived.max(tgts.len() as u32);
                let basis = format!("fresh Probatio receipt ({n} survivor(s))");
                let instr = format!(
                    "Kill Probatio survivor(s) with minimal assertions: {}",
                    tgts.join(", ")
                );
                return Ok(mk_res(
                    TestPolicyVerdict::TargetedTestRequired,
                    rt,
                    orcs,
                    tgts,
                    0,
                    basis,
                    instr,
                ));
            }
        }
    }

    let (sb, all_add) = collect_hunk_targets(&hunks);
    if exact_contract_all(&touched, &active) && sb.is_empty() {
        let joined = orcs.join(", ");
        let basis = format!("active exact-contract oracle(s): {joined}");
        let instr = format!("Active exact-contract oracle(s) [{joined}] verify all touched contract files; write zero bespoke tests.");
        return Ok(mk_res(
            TestPolicyVerdict::WriteZeroTests,
            rt,
            orcs,
            Vec::new(),
            saved,
            basis,
            instr,
        ));
    }

    let spec: Vec<OraclePack> = active.iter().filter(|o| !is_catchall(o)).cloned().collect();
    let cov_nl = all_covered_by(&touched, &spec) && sb.is_empty();
    let cov_ch = all_covered_by(&touched, &spec) && chisel_covers_all(req.suite, &touched);
    if cov_nl || cov_ch {
        let ids: Vec<String> = spec.iter().map(|o| o.id.clone()).collect();
        let basis = if cov_ch {
            "active OraclePack(s) + Chisel mapped tests"
        } else {
            "active OraclePack(s) cover touched risk pattern"
        };
        let instr = format!(
            "Invoke active OraclePack(s) [{}] instead of writing bespoke boilerplate tests.",
            ids.join(", ")
        );
        return Ok(mk_res(
            TestPolicyVerdict::ReuseOracle,
            rt,
            ids,
            Vec::new(),
            saved,
            basis.into(),
            instr,
        ));
    }

    let uncov = if !sb.is_empty() {
        sb
    } else if !all_add.is_empty() {
        all_add
    } else {
        touched
    };
    let (basis, instr) = if uncov.is_empty() {
        (
            "standalone_anti_erosion_lock (no changed files and no fresh proof)".into(),
            "Standalone mode without fresh Probatio proof or exact contract oracle cannot emit WRITE_ZERO_TESTS.".into(),
        )
    } else {
        (
            "standalone_anti_erosion_lock (no fresh Probatio 0-survivor proof or exact contract oracle)".into(),
            format!("Add minimal surgical assertion(s) for changed target(s): {}", uncov.join(", ")),
        )
    };
    Ok(mk_res(
        TestPolicyVerdict::TargetedTestRequired,
        rt,
        orcs,
        uncov,
        0,
        basis,
        instr,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters_suite::ChiselReceipt;
    use crate::oracle::builtin_oracle_packs;
    use crate::schema::OracleState;
    use crate::velum::crypto::random_hex;
    use std::collections::BTreeMap;
    use std::fs;
    use std::process::{Command, Stdio};

    fn mk_repo(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("praxis_tp_{tag}_{}", random_hex(6)));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("src")).unwrap();
        fs::write(d.join("src/a.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
        for a in [
            &["init", "-q"][..],
            &["add", "."],
            &["commit", "-q", "-m", "init"],
        ] {
            let mut c = Command::new("git");
            c.args(a)
                .current_dir(&d)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            c.env("GIT_AUTHOR_NAME", "p").env("GIT_AUTHOR_EMAIL", "p@x");
            c.env("GIT_COMMITTER_NAME", "p")
                .env("GIT_COMMITTER_EMAIL", "p@x");
            assert!(c.status().unwrap().success());
        }
        d
    }

    #[test]
    fn anti_erosion_hard_lock_and_all_verdicts() {
        let repo = mk_repo("lock");
        let tree = git_util::head_tree_hash(&repo).unwrap();
        let orcs = builtin_oracle_packs();
        let run = |f: &[&str], s: Option<&SuiteSnapshot>, os: &[OraclePack], d: Option<&str>| {
            let fs_: Vec<String> = f.iter().map(|x| (*x).into()).collect();
            let req = TestPlanRequest {
                repo_root: &repo,
                base_ref: "HEAD",
                files: &fs_,
                suite: s,
                oracles: os,
                diff_override: d,
            };
            compute_test_plan(&req).unwrap()
        };
        use TestPolicyVerdict::*;
        let dc = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-const X: i32 = 1;\n+const X: i32 = 2;\n";
        let r1 = run(&["src/a.rs"], None, &[], Some(dc));
        assert_eq!(
            (r1.verdict, r1.uncovered_targets.as_slice()),
            (TargetedTestRequired, &["src/a.rs:1".into()][..])
        );
        assert_eq!(
            r1.to_json().get("verdict"),
            Some(&JsonValue::Str("TARGETED_TEST_REQUIRED".into()))
        );
        assert_eq!(run(&[], None, &[], Some("")).verdict, TargetedTestRequired);

        let db = "diff --git a/src/bill.rs b/src/bill.rs\n--- a/src/bill.rs\n+++ b/src/bill.rs\n@@ -10,0 +11,2 @@\n+pub fn pay(x: i32) -> i32 {\n+    if x < 0 { return 0; }\n";
        let r2 = run(&["src/bill.rs"], None, &orcs, Some(db));
        assert_eq!(
            (r2.verdict, r2.uncovered_targets),
            (
                TargetedTestRequired,
                vec!["src/bill.rs:11".into(), "src/bill.rs:12".into()]
            )
        );

        let dg = "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-version = \"0.1.0\"\n+version = \"0.1.1\"\n";
        let r3 = run(&["Cargo.toml"], None, &orcs, Some(dg));
        assert_eq!(
            (r3.verdict, r3.redundant_tests_avoided >= 1),
            (WriteZeroTests, true)
        );

        let mut quar = orcs.clone();
        quar.iter_mut()
            .for_each(|o| o.state = OracleState::QuarantinedOracle);
        let r4 = run(&["Cargo.toml"], None, &quar, Some(dg));
        assert_eq!(
            (r4.verdict, r4.matching_oracles.is_empty()),
            (TargetedTestRequired, true)
        );

        let ch = ChiselReceipt {
            risk_tier: Some(RiskTier::R1),
            mapped_tests: BTreeMap::from([("src/cli.rs".into(), vec!["t1".into()])]),
            ..Default::default()
        };
        let s_ch = SuiteSnapshot {
            chisel: Some(ch),
            ..Default::default()
        };
        let r5 = run(&["src/cli.rs"], Some(&s_ch), &orcs, Some(""));
        assert!(
            r5.verdict == ReuseOracle
                && r5
                    .matching_oracles
                    .iter()
                    .any(|i| i.contains("readonly_fs_diff"))
        );

        let ds = "diff --git a/src/store.rs b/src/store.rs\n--- a/src/store.rs\n+++ b/src/store.rs\n@@ -1 +1 @@\n-const N: usize = 1;\n+const N: usize = 2;\n";
        let r_st = run(&["src/store.rs"], None, &orcs, Some(ds));
        assert_eq!(r_st.verdict, ReuseOracle);

        let pr = ProbatioReceipt {
            git_tree: Some(tree),
            killed: 8,
            survived: 0,
            total: 8,
            complete: true,
            survivor_locations: Vec::new(),
        };
        let s_ok = SuiteSnapshot {
            probatio: Some(pr),
            ..Default::default()
        };
        assert_eq!(
            run(&["src/bill.rs"], Some(&s_ok), &[], Some(db)).verdict,
            WriteZeroTests
        );

        let mut s_k0 = s_ok.clone();
        let pk0 = s_k0.probatio.as_mut().unwrap();
        (pk0.killed, pk0.total) = (0, 4);
        assert_eq!(
            run(&["src/bill.rs"], Some(&s_k0), &[], Some(db)).verdict,
            TargetedTestRequired
        );

        let mut s_inc = s_ok.clone();
        s_inc.probatio.as_mut().unwrap().complete = false;
        assert_eq!(
            run(&["src/bill.rs"], Some(&s_inc), &[], Some(db)).verdict,
            TargetedTestRequired
        );

        let mut s_st = s_ok.clone();
        s_st.probatio.as_mut().unwrap().git_tree = Some("0".repeat(40));
        assert_eq!(
            run(&["src/bill.rs"], Some(&s_st), &[], Some(db)).verdict,
            TargetedTestRequired
        );

        let mut s_sv = s_ok;
        s_sv.probatio.as_mut().unwrap().survived = 1;
        s_sv.probatio.as_mut().unwrap().survivor_locations = vec!["src/bill.rs:12".into()];
        let r8 = run(&["src/bill.rs"], Some(&s_sv), &orcs, Some(db));
        assert_eq!(
            (r8.verdict, r8.uncovered_targets),
            (TargetedTestRequired, vec!["src/bill.rs:12".into()])
        );

        fs::write(
            repo.join("src/a.rs"),
            "pub fn a(x: i32) -> i32 {\n    if x > 0 { 1 } else { 0 }\n}\n",
        )
        .unwrap();
        let live = run(&[], None, &[], None);
        assert!(
            live.verdict == TargetedTestRequired
                && live
                    .uncovered_targets
                    .iter()
                    .any(|t| t.starts_with("src/a.rs:"))
        );
        assert!(!repo.join(".praxis").exists());
        let _ = fs::remove_dir_all(&repo);
    }
}
