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

const C_LIKE_EXTS: &str =
    "rs c h cc cpp cxx hpp js jsx ts tsx mjs cjs go java kt kts cs swift zig scala dart proto css scss less";
const HASH_EXTS: &str =
    "py pyi sh bash zsh fish rb pl pm r yaml yml toml ini cfg conf mk dockerfile ps1 psm1 psd1 tf hcl nix ex exs";
const DASH_EXTS: &str = "sql lua hs elm ada vhdl";

fn is_c_comment_only(mut s: &str) -> bool {
    while !s.is_empty() {
        s = s.trim_start();
        if s.is_empty() || s.starts_with("//") {
            return true;
        }
        let Some(rest) = s.strip_prefix("/*") else {
            return false;
        };
        let Some(end) = rest.find("*/") else {
            return false;
        };
        s = &rest[end + 2..];
    }
    true
}

fn is_comment_line(path: &str, t: &str) -> bool {
    if t.is_empty() {
        return true;
    }
    let norm = path.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    let blo = base.to_ascii_lowercase();
    let ext = Path::new(base)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if C_LIKE_EXTS.split(' ').any(|x| x == ext) {
        return is_c_comment_only(t);
    }
    if HASH_EXTS.split(' ').any(|x| x == ext) || matches!(blo.as_str(), "makefile" | "dockerfile") {
        return t.starts_with('#') && !t.starts_with("#!");
    }
    if DASH_EXTS.split(' ').any(|x| x == ext) {
        return t.starts_with("--");
    }
    false
}

fn is_pub_sig_or_branch(path: &str, line: &str) -> bool {
    let t = line.trim();
    !is_comment_line(path, t)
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
            if !is_comment_line(&h.path, text.trim()) {
                all.push(loc.clone());
            }
            if is_pub_sig_or_branch(&h.path, text) {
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

/// True when the unified diff contains any deleted code file or any added/removed non-comment
/// line in `code_files`.
fn has_code_line_change(diff: &str, code_files: &[String]) -> bool {
    let mut old_file = String::new();
    let mut cur_file = String::new();
    let mut active = false;
    for l in diff.lines().map(|x| x.trim_end_matches('\r')) {
        if let Some(p) = l
            .strip_prefix("rename from ")
            .or_else(|| l.strip_prefix("rename to "))
        {
            let np = normalize_posix_rel(p.trim());
            if !np.is_empty() && (is_code_file(&np) || code_files.iter().any(|f| path_eq(f, &np))) {
                return true;
            }
        } else if let Some(p) = l.strip_prefix("--- ").map(str::trim) {
            let np = p.strip_prefix("a/").unwrap_or(p);
            old_file = if p == "/dev/null" {
                String::new()
            } else {
                normalize_posix_rel(np)
            };
        } else if let Some(p) = l.strip_prefix("+++ ").map(str::trim) {
            if p == "/dev/null" {
                if !old_file.is_empty()
                    && (is_code_file(&old_file) || code_files.iter().any(|f| path_eq(f, &old_file)))
                {
                    return true;
                }
                cur_file.clear();
                active = false;
                continue;
            }
            let np = p.strip_prefix("b/").unwrap_or(p);
            cur_file = normalize_posix_rel(np);
            active = !cur_file.is_empty() && code_files.iter().any(|f| path_eq(f, &cur_file));
        } else if !active || l.starts_with("@@ ") {
            continue;
        } else if let Some(body) = l.strip_prefix('+').or_else(|| l.strip_prefix('-')) {
            if !is_comment_line(&cur_file, body.trim()) {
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

    // Comments-only / whitespace-only diff on code files needs no tests (never for deleted/renamed code files).
    let any_code_del_or_ren = hunks
        .iter()
        .any(|h| (h.is_deleted || h.is_renamed) && is_code_file(&h.path));
    if !code_files.is_empty()
        && !hunks.is_empty()
        && !any_code_del_or_ren
        && !has_code_line_change(&diff, &code_files)
    {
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
#[path = "test_plan_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
