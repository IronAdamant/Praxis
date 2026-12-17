//! Deterministic test-plan policy: never tells an agent to skip tests for a logic change.

use std::fmt;
use std::path::Path;

use crate::adapters_suite::{ProbatioReceipt, SuiteSnapshot};
use crate::extract_standalone::{compute_baseline_risk_tier, detect_languages, is_code_file};
use crate::git_util::{self, DiffFileHunk};
use crate::oracle::match_active_oracles;
use crate::path_norm::{normalize_posix_rel, normalize_repo_rel};
use crate::schema::{OraclePack, PraxisError, RiskTier};
use crate::velum::json::JsonValue;

const PUB_PFX: &str = "pub fn ;pub async fn ;pub const fn ;pub unsafe fn ;pub(crate) fn ;pub struct ;pub enum ;pub trait ;pub type ;pub mod ;def ;async def ;class ;export function ;export async function ;export class ;export interface ;export type ;export const ;export default ;func ;public ";
const BRANCH_TOK: &str = "if ;if(;else if;elif ;match ;switch ;switch(;while ;while(;for ;for(;loop ;loop{;try ;try{;catch ;catch(;except ;case ;return Err(;throw ;raise ; && ; || ";

/// Deterministic testing verdict emitted by [`compute_test_plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestPolicyVerdict {
    NoTestsNeeded,
    TargetedTestRequired,
}

impl TestPolicyVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoTestsNeeded => "NO_TESTS_NEEDED",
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

/// Inputs to [`compute_test_plan`] (read-only; never creates files or acquires git locks).
#[derive(Debug, Clone)]
pub struct TestPlanRequest<'a> {
    pub repo_root: &'a Path,
    pub base_ref: &'a str,
    pub files: &'a [String],
    pub suite: Option<&'a SuiteSnapshot>,
    pub oracles: &'a [OraclePack],
    pub diff_override: Option<&'a str>,
    pub caller_risk_tier: Option<RiskTier>,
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
    pub reason: String,
    pub instructions: String,
    pub why_empty: Option<String>,
}

impl TestPlanResult {
    pub fn to_json(&self) -> JsonValue {
        let arr =
            |xs: &[String]| JsonValue::Array(xs.iter().cloned().map(JsonValue::Str).collect());
        let saved = JsonValue::Int(i64::from(self.redundant_tests_avoided));
        let mut fields = vec![
            ("verdict", self.verdict.to_json()),
            ("risk_tier", self.risk_tier.to_json()),
            ("matching_oracles", arr(&self.matching_oracles)),
            ("uncovered_targets", arr(&self.uncovered_targets)),
            ("redundant_tests_avoided", saved),
            ("proof_basis", JsonValue::Str(self.proof_basis.clone())),
            ("reason", JsonValue::Str(self.reason.clone())),
            ("instructions", JsonValue::Str(self.instructions.clone())),
        ];
        if let Some(w) = &self.why_empty {
            fields.push(("why_empty", JsonValue::Str(w.clone())));
        }
        JsonValue::object(fields)
    }
}

fn is_comment(t: &str) -> bool {
    t.is_empty()
        || ["//", "#", "/*", "*", "*/", "--"]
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
        if !is_code_file(&h.path) {
            continue;
        }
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

/// True when the unified diff contains any added or removed non-comment line in `code_files`.
fn has_code_line_change(diff: &str, code_files: &[String]) -> bool {
    let mut active = false;
    for l in diff.lines().map(|x| x.trim_end_matches('\r')) {
        if let Some(p) = l.strip_prefix("+++ ").map(str::trim) {
            let np = p.strip_prefix("b/").unwrap_or(p);
            let cur = if p == "/dev/null" {
                String::new()
            } else {
                normalize_posix_rel(np)
            };
            active = !cur.is_empty()
                && code_files
                    .iter()
                    .any(|f| f == &cur || (cfg!(windows) && f.eq_ignore_ascii_case(&cur)));
        } else if !active || l.starts_with("--- ") || l.starts_with("@@ ") {
            continue;
        } else if let Some(body) = l.strip_prefix('+').or_else(|| l.strip_prefix('-')) {
            if !is_comment(body.trim()) {
                return true;
            }
        }
    }
    false
}

/// A Probatio receipt is fresh ONLY when the working tree is clean at HEAD and matches `git_tree`.
fn is_fresh_probatio(repo_root: &Path, pr: &ProbatioReceipt) -> bool {
    let Some(exp) = pr.git_tree.as_deref() else {
        return false;
    };
    matches!(git_util::is_clean_head(repo_root), Ok(true))
        && git_util::head_tree_hash(repo_root).is_some_and(|h| h.eq_ignore_ascii_case(exp))
}

fn path_eq(a: &str, b: &str) -> bool {
    a == b || (cfg!(windows) && a.eq_ignore_ascii_case(b))
}

fn covered_by_probatio(pr: &ProbatioReceipt, file: &str) -> bool {
    pr.covered_files.iter().any(|c| path_eq(c, file))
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
            touched.iter().any(|t| path_eq(t, &f))
        })
        .cloned()
        .collect();
    if m.is_empty() {
        pr.survivor_locations.clone()
    } else {
        m
    }
}

fn target_file(loc: &str) -> String {
    normalize_posix_rel(loc.split(':').next().unwrap_or(loc))
}

#[allow(clippy::too_many_arguments)]
fn mk_res(
    verdict: TestPolicyVerdict,
    risk_tier: RiskTier,
    matching_oracles: Vec<String>,
    uncovered_targets: Vec<String>,
    redundant_tests_avoided: u32,
    proof_basis: String,
    reason: String,
    instructions: String,
    why_empty: Option<String>,
) -> TestPlanResult {
    TestPlanResult {
        verdict,
        risk_tier,
        matching_oracles,
        uncovered_targets,
        redundant_tests_avoided,
        proof_basis,
        reason,
        instructions,
        why_empty,
    }
}

/// Compute a deterministic test-plan verdict.
/// Strictly read-only: never writes files or acquires git index locks.
pub fn compute_test_plan(req: &TestPlanRequest<'_>) -> Result<TestPlanResult, PraxisError> {
    let diff = match req.diff_override {
        Some(ov) => ov.to_string(),
        None => git_util::diff_unified_zero(req.repo_root, req.base_ref)?,
    };
    let all_hunks = git_util::parse_diff_hunks(&diff);
    let mut touched: Vec<String> = if !req.files.is_empty() {
        req.files
            .iter()
            .map(|f| normalize_repo_rel(Some(req.repo_root), f))
            .collect()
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
            .filter(|h| {
                let hp = normalize_posix_rel(&h.path);
                touched.iter().any(|t| path_eq(t, &hp))
            })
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
    let mut rt = ch_rt.map_or(base_rt, |r| base_rt.max(r));
    if let Some(caller_rt) = req.caller_risk_tier {
        rt = rt.max(caller_rt);
    }

    let active = match_active_oracles(req.oracles, &touched, &langs, rt);
    let orcs: Vec<String> = active.iter().map(|o| o.id.clone()).collect();
    let code_files: Vec<String> = touched
        .iter()
        .filter(|f| is_code_file(f))
        .cloned()
        .collect();

    // Non-code-only changes (docs, license, changelog) need no tests.
    if !touched.is_empty() && code_files.is_empty() {
        let reason = "only documentation or non-code files changed".to_string();
        let why = orcs.is_empty().then(|| {
            format!(
                "Read {} file(s); none are code files and no repository check matched.",
                touched.len()
            )
        });
        return Ok(mk_res(
            TestPolicyVerdict::NoTestsNeeded,
            rt,
            orcs,
            Vec::new(),
            0,
            "non_code_only".into(),
            reason.clone(),
            format!("No tests needed: {reason}."),
            why,
        ));
    }

    // Comments-only / whitespace-only diff on code files needs no tests.
    if !code_files.is_empty() && !hunks.is_empty() && !has_code_line_change(&diff, &code_files) {
        let reason = "only comments or whitespace changed in the diff".to_string();
        let why = orcs.is_empty().then(|| {
            format!(
                "Read {} diff hunk(s) across {} code file(s); only comments or whitespace changed \
                 and no repository check matched.",
                hunks.len(),
                code_files.len()
            )
        });
        return Ok(mk_res(
            TestPolicyVerdict::NoTestsNeeded,
            rt,
            orcs,
            Vec::new(),
            0,
            "comments_only".into(),
            reason.clone(),
            format!("No tests needed: {reason}."),
            why,
        ));
    }

    let (sb, all_add) = collect_hunk_targets(&hunks);
    let mut uncov = if !sb.is_empty() {
        sb
    } else if !all_add.is_empty() {
        all_add
    } else {
        code_files.clone()
    };

    // A fresh clean-HEAD Probatio receipt clears ONLY the code files it actually covered.
    if let Some(pr) = req.suite.and_then(|s| s.probatio.as_ref()) {
        if is_fresh_probatio(req.repo_root, pr) {
            if pr.survived > 0 || !pr.survivor_locations.is_empty() {
                let mut tgts = filter_survivors(pr, &code_files);
                for cf in &code_files {
                    if !covered_by_probatio(pr, cf)
                        && !tgts.iter().any(|t| path_eq(&target_file(t), cf))
                    {
                        tgts.push(cf.clone());
                    }
                }
                let n = pr.survived.max(tgts.len() as u32);
                let reason = format!("fresh Probatio run reported {n} surviving mutant(s)");
                let instr = format!(
                    "Add targeted assertions for surviving or uncovered targets: {}",
                    tgts.join(", ")
                );
                return Ok(mk_res(
                    TestPolicyVerdict::TargetedTestRequired,
                    rt,
                    orcs,
                    tgts,
                    0,
                    "fresh_probatio_survivors".into(),
                    reason,
                    instr,
                    None,
                ));
            }
            if pr.complete && pr.total > 0 && pr.killed > 0 && !pr.covered_files.is_empty() {
                let all_covered =
                    !code_files.is_empty() && code_files.iter().all(|f| covered_by_probatio(pr, f));
                if all_covered {
                    let tree = pr.git_tree.as_deref().unwrap_or("");
                    let reason = format!(
                        "fresh Probatio run (tree {tree}, {} killed, 0 survived) covered all {} changed code file(s)",
                        pr.killed,
                        code_files.len()
                    );
                    let why = orcs.is_empty().then(|| {
                        "All changed code files were covered by the clean-HEAD Probatio run and no additional check matched.".into()
                    });
                    return Ok(mk_res(
                        TestPolicyVerdict::NoTestsNeeded,
                        rt,
                        orcs,
                        Vec::new(),
                        code_files.len() as u32,
                        "fresh_probatio_covered".into(),
                        reason.clone(),
                        format!("No extra tests needed: {reason}."),
                        why,
                    ));
                }
                uncov.retain(|t| !covered_by_probatio(pr, &target_file(t)));
            }
        }
    }

    let (basis, reason, instr, why) = if uncov.is_empty() {
        let r = "no changed files were supplied and git diff against base is empty".to_string();
        let w = orcs.is_empty().then(|| {
            format!(
                "Read git diff against '{}' and {} check(s); no changed files were found. Pass `files` or edit files before calling test_plan.",
                req.base_ref,
                req.oracles.len()
            )
        });
        (
            "no_changes_detected".into(),
            r,
            "No changed files detected; pass `files` or run after editing code to list targeted test locations.".into(),
            w,
        )
    } else {
        let r = format!(
            "{} changed code target(s) have no clean-HEAD mutation coverage",
            uncov.len()
        );
        (
            "code_changes_need_tests".into(),
            r,
            format!(
                "Write or run targeted test assertions covering: {}",
                uncov.join(", ")
            ),
            None,
        )
    };
    Ok(mk_res(
        TestPolicyVerdict::TargetedTestRequired,
        rt,
        orcs,
        uncov,
        0,
        basis,
        reason,
        instr,
        why,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::builtin_oracle_packs;
    use crate::velum::crypto::random_hex;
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
    fn test_plan_never_skips_logic_respects_risk_tier_and_probatio_coverage() {
        let repo = mk_repo("policy");
        let tree = git_util::head_tree_hash(&repo).unwrap();
        let orcs = builtin_oracle_packs();
        let run = |f: &[&str],
                   s: Option<&SuiteSnapshot>,
                   os: &[OraclePack],
                   d: Option<&str>,
                   rt: Option<RiskTier>| {
            let fs_: Vec<String> = f.iter().map(|x| (*x).into()).collect();
            let req = TestPlanRequest {
                repo_root: &repo,
                base_ref: "HEAD",
                files: &fs_,
                suite: s,
                oracles: os,
                diff_override: d,
                caller_risk_tier: rt,
            };
            compute_test_plan(&req).unwrap()
        };
        use TestPolicyVerdict::*;

        // Logic change in src/store.rs -> TARGETED_TEST_REQUIRED (never REUSE_ORACLE!)
        let ds = "diff --git a/src/store.rs b/src/store.rs\n--- a/src/store.rs\n+++ b/src/store.rs\n@@ -1 +1 @@\n-pub fn x(n: i32) -> i32 { n + 1 }\n+pub fn x(n: i32) -> i32 { n * 2 + 1 }\n";
        let r_st = run(&["src/store.rs"], None, &orcs, Some(ds), None);
        assert_eq!(r_st.verdict, TargetedTestRequired);

        // Cargo.toml dependency change -> TARGETED_TEST_REQUIRED (never NO_TESTS_NEEDED!)
        let dg = "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-serde = \"1\"\n+serde = \"2\"\n";
        let r_cg = run(&["Cargo.toml"], None, &orcs, Some(dg), None);
        assert_eq!(r_cg.verdict, TargetedTestRequired);

        // Docs-only change -> NO_TESTS_NEEDED with reason
        let r_md = run(&["README.md", "CHANGELOG.md"], None, &orcs, Some(""), None);
        assert_eq!(r_md.verdict, NoTestsNeeded);
        assert!(!r_md.reason.is_empty());

        // Comments-only diff on code file -> NO_TESTS_NEEDED with reason
        let dc = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,0 +2 @@\n+// explanatory comment\n";
        let r_cm = run(&["src/a.rs"], None, &orcs, Some(dc), None);
        assert_eq!(r_cm.verdict, NoTestsNeeded);

        // Caller risk tier R1 is never lowered to R0
        let r_rt = run(&["README.md"], None, &[], Some(""), Some(RiskTier::R1));
        assert_eq!(r_rt.risk_tier, RiskTier::R1);

        // Empty diff/files -> why_empty is set
        let r_em = run(&[], None, &[], Some(""), None);
        assert_eq!(r_em.verdict, TargetedTestRequired);
        assert!(r_em.why_empty.is_some());

        // Probatio receipt clears ONLY files in covered_files (Finding 3)
        let pr = ProbatioReceipt {
            git_tree: Some(tree),
            killed: 8,
            survived: 0,
            total: 8,
            complete: true,
            survivor_locations: Vec::new(),
            covered_files: vec!["src/a.rs".into()],
        };
        let s_ok = SuiteSnapshot {
            probatio: Some(pr),
            ..Default::default()
        };
        assert_eq!(
            run(&["src/a.rs"], Some(&s_ok), &[], Some(""), None).verdict,
            NoTestsNeeded
        );
        // Uncovered src/b.rs is NOT cleared by a receipt covering only src/a.rs!
        assert_eq!(
            run(&["src/b.rs"], Some(&s_ok), &[], Some(""), None).verdict,
            TargetedTestRequired
        );

        // Dirty tree -> Probatio receipt ignored EVEN when diff_override is passed (Finding 3)
        fs::write(repo.join("src/a.rs"), "pub fn a() -> i32 { 99 }\n").unwrap();
        assert_eq!(
            run(&["src/a.rs"], Some(&s_ok), &[], Some(""), None).verdict,
            TargetedTestRequired
        );

        let _ = fs::remove_dir_all(&repo);
    }
}
