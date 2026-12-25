//! Test-run records Praxis re-reads itself: the only source of `Episode.evidence`.
//!
//! A receipt is a row Trammel wrote when it ran a test command on a clean checkout of a commit.
//! Praxis reads the row from Trammel's store, resolves the commit to its tree with git, and keeps
//! the row only when that tree is the tree the episode ends on and the run counted tests.
//! Nothing a caller sends (signals, counts, attestation files, an `evidence` array) gets here.
//! Limits: the command in a receipt was chosen by whoever asked Trammel to run it (it is kept in
//! the record so a person can read it), and a process that can write Trammel's store file can
//! forge a row.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::git_util;
use crate::schema::{Episode, EpisodeSignals, EvidenceRef, PraxisError};
use crate::velum::json::JsonValue;

const MAX_STORE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_COMMITS_RESOLVED: usize = 16;

fn env_dir(k: &str) -> Option<PathBuf> {
    let v = std::env::var_os(k)?;
    (!v.to_string_lossy().trim().is_empty()).then(|| PathBuf::from(v))
}

/// Where Trammel keeps its store for this project, first match that exists:
/// `TRAMMEL_DB_PATH`, `$MEM_HARNESS_DATA_DIR/trammel`, `<praxis store>/../trammel`, `<repo>/.trammel`.
pub fn trammel_store_dir(repo: &Path, praxis_dir: Option<&Path>) -> Option<PathBuf> {
    let env = env_dir("TRAMMEL_DB_PATH").map(|p| {
        let db = p.extension().is_some_and(|e| e == "db");
        let sib = p.parent().map(|d| d.join(".trammel"));
        sib.filter(|_| db).unwrap_or(p)
    });
    let mh = env_dir("MEM_HARNESS_DATA_DIR").map(|d| d.join("trammel"));
    let sib = praxis_dir.and_then(|d| Some(d.parent()?.join("trammel")));
    let local = Some(repo.join(".trammel"));
    [env, mh, sib, local]
        .into_iter()
        .flatten()
        .find(|d| d.join("store").is_file() || d.join("journal").is_file())
}

fn read_capped(p: &Path) -> Option<String> {
    let m = fs::metadata(p).ok()?;
    (m.is_file() && m.len() <= MAX_STORE_BYTES).then(|| fs::read_to_string(p).ok())?
}

/// Trammel's document: the `store` snapshot, replaced by the last whole-document journal line.
fn load_trammel_doc(dir: &Path) -> Option<JsonValue> {
    let mut doc = read_capped(&dir.join("store")).and_then(|s| JsonValue::parse(&s).ok());
    if let Some(txt) = read_capped(&dir.join("journal")) {
        for line in txt.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(v) = JsonValue::parse(line) {
                if v.get("schema_version").is_some() {
                    doc = Some(v);
                }
            }
        }
    }
    doc
}

fn is_hex_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The commit of a receipt's tree key, only when the run was on exactly that commit:
/// `commit:<id>`, `commit:<id>:<sub-directory>`, or clean `verify_fix:<base>->commit:<id>`.
/// A dirty tree or added edits (`+...`) is refused.
fn exact_commit(tree_key: &str) -> Option<&str> {
    let rest = tree_key.strip_prefix("commit:").or_else(|| {
        tree_key
            .strip_prefix("verify_fix:")
            .and_then(|s| s.split_once("->commit:"))
            .map(|(_, r)| r)
    })?;
    let id = rest.split(':').next()?;
    (!rest.contains('+') && is_hex_id(id)).then_some(id)
}

fn tree_of_commit(repo: &Path, commit: &str) -> Option<String> {
    let rev = format!("{commit}^{{tree}}");
    let out = git_util::git_readonly_command(repo, &["rev-parse", "--verify", "-q", &rev])
        .output()
        .ok()?;
    let s = String::from_utf8(out.stdout).ok()?;
    let t = s.trim();
    (out.status.success() && is_hex_id(t)).then(|| t.to_ascii_lowercase())
}

fn cut(s: &str, max: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    match flat.char_indices().nth(max) {
        Some((i, _)) => format!("{}...", &flat[..i]),
        None => flat,
    }
}

/// Receipts in `dir` whose commit resolves to `head_tree`, newest per command.
/// Rows that timed out, counted no tests, or ran on a dirty or edited tree are left out.
pub fn collect_in(repo: &Path, dir: &Path, head_tree: &str) -> Vec<EvidenceRef> {
    let Some(doc) = load_trammel_doc(dir) else {
        return Vec::new();
    };
    let rows = doc
        .get("steps")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);
    let s = |v: &JsonValue, k: &str| v.get(k).and_then(JsonValue::as_str).map(str::to_string);
    let n = |v: &JsonValue, k: &str| v.get(k).and_then(JsonValue::as_u64).unwrap_or(0);
    let (mut trees, mut by_cmd) = (BTreeMap::<String, Option<String>>::new(), BTreeMap::new());
    for row in rows.iter().rev() {
        let (Some(rc), Some(vf)) = (row.get("receipt"), row.get("verification")) else {
            continue;
        };
        if s(row, "role").as_deref() != Some("receipt") {
            continue;
        }
        let key = s(rc, "tree").unwrap_or_default();
        let Some(commit) = exact_commit(&key).map(str::to_ascii_lowercase) else {
            continue;
        };
        if !trees.contains_key(&commit) && trees.len() >= MAX_COMMITS_RESOLVED {
            continue;
        }
        let tree = trees
            .entry(commit.clone())
            .or_insert_with(|| tree_of_commit(repo, &commit));
        if tree.as_deref() != Some(head_tree) {
            continue;
        }
        let counts = rc.get("test_counts");
        let (ran, failed) = counts.map_or((0, 0), |c| (n(c, "executed"), n(c, "failed")));
        let timed_out = rc.get("timed_out").and_then(JsonValue::as_bool) == Some(true);
        if ran == 0 || timed_out {
            continue;
        }
        let host_ok = verify_v2_host_oracle(rc, ran);
        let ok = vf.get("passed").and_then(JsonValue::as_bool) == Some(true)
            && s(row, "status").as_deref() == Some("passed")
            && failed == 0
            && host_ok;
        let command = s(rc, "command").unwrap_or_default();
        let (plan, step) = (n(row, "plan_id"), n(row, "id"));
        let receipt_kind = s(rc, "receipt_kind").unwrap_or_default();
        let mut extra = BTreeMap::new();
        if !host_ok {
            extra.insert("host_oracle_rejected".into(), JsonValue::Bool(true));
        }
        by_cmd
            .entry(command.clone())
            .or_insert_with(|| EvidenceRef {
                tool: "trammel".into(),
                pointer: format!("trammel:store#plan-{plan}/step-{step}"),
                tree: head_tree.into(),
                passed: ok,
                tests: u32::try_from(ran).unwrap_or(u32::MAX),
                command: cut(&command, 120),
                receipt_kind,
                extra,
            });
    }
    by_cmd.into_values().collect()
}

/// Fail-closed Law G7 validation for Schema v2 `host_oracle` receipts:
/// requires explicit `guest_summary_trusted_alone: false` and positive host
/// confirmation across every `host_checks` field.
fn verify_v2_host_oracle(rc: &JsonValue, executed_tests: u64) -> bool {
    if rc
        .get("guest_summary_trusted_alone")
        .and_then(JsonValue::as_bool)
        == Some(true)
        || rc.get("host_oracle_failed").and_then(JsonValue::as_bool) == Some(true)
    {
        return false;
    }
    let is_v2 = rc.get("receipt_kind").and_then(JsonValue::as_str) == Some("host_oracle")
        || rc.get("schema_version").and_then(JsonValue::as_u64) == Some(2)
        || rc.get("host_checks").is_some();
    if !is_v2 {
        return true;
    }
    if rc.get("guest_summary_trusted_alone") != Some(&JsonValue::Bool(false)) {
        return false;
    }
    let Some(hc) = rc.get("host_checks") else {
        return false;
    };
    let s = |k: &str| hc.get(k).and_then(JsonValue::as_str);
    let b = |k: &str| hc.get(k).and_then(JsonValue::as_bool);
    let u = |k: &str| hc.get(k).and_then(JsonValue::as_u64);
    if !matches!(
        s("service_health_before"),
        Some("RUNNING" | "NOT_APPLICABLE")
    ) || !matches!(
        s("service_health_after"),
        Some("RUNNING" | "NOT_APPLICABLE")
    ) || !matches!(
        s("wire_provenance"),
        Some("verified_upstream" | "not_applicable")
    ) || b("stderr_clean") != Some(true)
        || b("raw_artifact_entropy_ok") != Some(true)
    {
        return false;
    }
    let (Some(exec), Some(exp), Some(skip)) = (
        u("executed_target_count"),
        u("expected_target_count"),
        u("skipped_target_count"),
    ) else {
        return false;
    };
    if exec == 0 || exec != executed_tests || exec != exp || skip > 0 {
        return false;
    }
    true
}

/// Replace `ep.evidence` with what Praxis can re-read for the tree `repo` is on now.
/// Whatever the caller put in `evidence` is dropped; a caller that names another tree gets none.
pub fn attach(ep: &mut Episode, repo: Option<&Path>, praxis_dir: Option<&Path>) {
    ep.evidence.clear();
    let Some(repo) = repo else { return };
    let Some(tree) = git_util::head_tree_hash(repo) else {
        return;
    };
    if ep.git_head_tree != tree {
        return;
    }
    if let Some(dir) = trammel_store_dir(repo, praxis_dir) {
        ep.evidence = collect_in(repo, &dir, &tree);
    }
}

/// Populate `ep.signals` test execution and `gen1_pass` fields from verified
/// `ep.evidence` receipts matching `ep.git_head_tree` (e.g. Trammel v2
/// `host_oracle` receipts discovered during `--from-siblings`).
/// Never weakens fail-closed signals: any failing evidence item forces `gen1_pass = false`.
pub fn apply_evidence_signals(ep: &mut Episode) {
    if ep.git_head_tree.is_empty() || ep.evidence.is_empty() {
        return;
    }
    let matched: Vec<&EvidenceRef> = ep
        .evidence
        .iter()
        .filter(|e| e.tree == ep.git_head_tree && e.tests > 0)
        .collect();
    if matched.is_empty() {
        return;
    }
    let total = matched.iter().fold(0u32, |a, e| a.saturating_add(e.tests));
    let passed_tests = matched
        .iter()
        .filter(|e| e.passed)
        .fold(0u32, |a, e| a.saturating_add(e.tests));
    let all_passed = matched.iter().all(|e| e.passed);
    if ep.signals.tests_executed == 0 {
        ep.signals.tests_executed = total;
        ep.signals.tests_passed = passed_tests;
        ep.signals.tests_failed = if all_passed {
            0
        } else {
            total.saturating_sub(passed_tests).max(1)
        };
        ep.signals.tests_skipped = 0;
        ep.signals.denominator_honest = all_passed && total > 0;
        ep.signals.attempts = ep.signals.attempts.max(1);
    }
    if all_passed {
        if ep.signals.suppressions_added == 0
            && !ep.signals.halt_escalate
            && ep.signals.tests_failed == 0
            && ep.signals.tests_skipped == 0
            && ep.signals.tests_executed > 0
        {
            ep.signals.gen1_pass = true;
        }
    } else {
        ep.signals.gen1_pass = false;
    }
}

fn ledger_has_fail(doc: &JsonValue) -> bool {
    doc.get("tool_ledger")
        .and_then(JsonValue::as_array)
        .is_some_and(|rows| {
            rows.iter().any(|r| {
                r.get("status")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("FAIL"))
            })
        })
}

/// Recognize real sibling tool JSON receipts (`Bilanx` with `cases_executed`,
/// `Trammel` with `ok`/`tool: "trammel"`/`host_checks`/`test_counts`/`verify_fix`)
/// passed to `praxis ingest --attestation <file>`, converting them fail-closed
/// into [`EpisodeSignals`]. Returns `None` for standard `EpisodeSignals` payloads.
pub fn parse_sibling_attestation(val: &JsonValue) -> Option<Result<EpisodeSignals, PraxisError>> {
    if val.as_object().is_none() || val.get("signals").is_some() {
        return None;
    }
    let tool = val.get("tool").and_then(JsonValue::as_str);
    // 1. Real Bilanx JSON receipt (`cases_executed`, `divergences_found`, `status`).
    if tool == Some("bilanx") || val.get("cases_executed").is_some() {
        let Some(cases_u64) = val.get("cases_executed").and_then(JsonValue::as_u64) else {
            return Some(Err(PraxisError::parse(
                "bilanx receipt missing integer 'cases_executed'",
            )));
        };
        let divs_u64 = val
            .get("divergences_found")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let status_ok = val
            .get("status")
            .and_then(JsonValue::as_str)
            .is_none_or(|s| matches!(s.to_ascii_lowercase().as_str(), "pass" | "ok"));
        let flags_ok = val.get("passed").and_then(JsonValue::as_bool) != Some(false)
            && val.get("ok").and_then(JsonValue::as_bool) != Some(false)
            && !ledger_has_fail(val);
        let passed_ok = cases_u64 > 0 && divs_u64 == 0 && status_ok && flags_ok;
        let executed = u32::try_from(cases_u64).unwrap_or(u32::MAX);
        let failed = if passed_ok {
            0
        } else {
            u32::try_from(divs_u64)
                .unwrap_or(u32::MAX)
                .max(u32::from(executed > 0))
        };
        let sig = EpisodeSignals {
            tests_executed: executed,
            tests_failed: failed,
            tests_passed: if passed_ok {
                executed
            } else {
                executed.saturating_sub(failed)
            },
            denominator_honest: executed > 0,
            gen1_pass: passed_ok,
            attempts: 1,
            ..Default::default()
        };
        return Some(Ok(sig));
    }

    // 2. Real Trammel JSON receipt (CLI wrapper `{"ok": true, "result": {...}}` or MCP JSON).
    let is_trammel = tool == Some("trammel")
        || val.get("ok").and_then(JsonValue::as_bool).is_some()
        || val.get("receipt_kind").and_then(JsonValue::as_str) == Some("host_oracle")
        || val.get("host_checks").is_some()
        || val.get("test_counts").is_some()
        || val.get("verify_fix").is_some();
    if !is_trammel {
        return None;
    }
    let outer_ok = val.get("ok").and_then(JsonValue::as_bool);
    let inner = if outer_ok.is_some() {
        val.get("result")
            .filter(|r| r.as_object().is_some())
            .unwrap_or(val)
    } else {
        val
    };
    let u = |v: &JsonValue, k: &str| {
        v.get(k)
            .and_then(JsonValue::as_u64)
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
    };
    let (mut executed, mut passed_n, mut failed, skipped) =
        if let Some(tc) = inner.get("test_counts") {
            let ex = u(tc, "executed").unwrap_or(0);
            let pa = u(tc, "passed").unwrap_or(0);
            let fa = u(tc, "failed").unwrap_or(0);
            let sk = u(tc, "skipped").unwrap_or(0);
            (ex.max(pa.saturating_add(fa)), pa, fa, sk)
        } else if let Some(hc) = inner.get("host_checks") {
            let ex = u(hc, "executed_target_count").unwrap_or(0);
            let sk = u(hc, "skipped_target_count").unwrap_or(0);
            (ex, 0, 0, sk)
        } else {
            (0, 0, 0, 0)
        };
    let has_v2 = inner.get("receipt_kind").and_then(JsonValue::as_str) == Some("host_oracle")
        || inner.get("host_checks").is_some()
        || inner.get("guest_summary_trusted_alone").is_some()
        || inner.get("host_oracle_failed").is_some();
    let host_ok = !has_v2 || verify_v2_host_oracle(inner, u64::from(executed));
    let status_bad = inner
        .get("status")
        .and_then(JsonValue::as_str)
        .is_some_and(|s| {
            matches!(
                s.to_ascii_lowercase().as_str(),
                "failed" | "fail" | "cancelled" | "error"
            )
        });
    let pos_flag = outer_ok == Some(true)
        || inner.get("success").and_then(JsonValue::as_bool) == Some(true)
        || inner.get("passed").and_then(JsonValue::as_bool) == Some(true);
    let no_neg = outer_ok != Some(false)
        && inner.get("success").and_then(JsonValue::as_bool) != Some(false)
        && inner.get("passed").and_then(JsonValue::as_bool) != Some(false)
        && inner.get("ok").and_then(JsonValue::as_bool) != Some(false)
        && inner.get("timed_out").and_then(JsonValue::as_bool) != Some(true)
        && inner.get("cancelled").and_then(JsonValue::as_bool) != Some(true)
        && inner.get("spec_lock_verified").and_then(JsonValue::as_bool) != Some(false)
        && !status_bad
        && !ledger_has_fail(inner);
    let all_ok = pos_flag && no_neg && host_ok && failed == 0 && skipped == 0;
    if inner.get("test_counts").is_none() && executed > 0 {
        if all_ok {
            passed_n = executed;
        } else {
            failed = executed.min(1);
            passed_n = executed.saturating_sub(failed);
        }
    }
    if !all_ok && executed > 0 && failed == 0 {
        failed = 1;
        passed_n = passed_n.min(executed.saturating_sub(failed));
    }
    if executed == 0 && (passed_n | failed) > 0 {
        executed = passed_n.saturating_add(failed);
    }
    let honest = executed > 0 && skipped == 0;
    let sig = EpisodeSignals {
        tests_executed: executed,
        tests_passed: passed_n,
        tests_failed: failed,
        tests_skipped: skipped,
        denominator_honest: honest,
        gen1_pass: all_ok && honest,
        causal_fix_verified: all_ok
            && inner.get("verify_fix_status").and_then(JsonValue::as_str)
                == Some("CAUSAL_VERIFIED"),
        attempts: 1,
        ..Default::default()
    };
    Some(Ok(sig))
}

/// One line a person can read for an activation record.
pub fn describe(ep: &Episode) -> Vec<String> {
    let line = |e: &EvidenceRef| {
        let t = &e.tree[..e.tree.len().min(12)];
        format!(
            "{} (tree {t}, {} tests, `{}`)",
            e.pointer, e.tests, e.command
        )
    };
    ep.evidence.iter().filter(|e| e.passed).map(line).collect()
}

fn jstr<'a>(v: &'a JsonValue, k: &str) -> Option<&'a str> {
    v.get(k)?.as_str()
}
fn jbool(v: &JsonValue, k: &str) -> Option<bool> {
    v.get(k)?.as_bool()
}

fn step_is_clean_head(
    row: &JsonValue,
    rc: Option<&JsonValue>,
    repo: &Path,
    head: Option<&str>,
) -> bool {
    if let Some(r) = rc {
        let dirty = jstr(r, "dirty").is_some_and(|s| !s.is_empty());
        let bad_tree = jstr(r, "tree").is_some_and(|t| {
            t.contains("+dirty:") || t.contains("+edits:") || t.starts_with("files:")
        });
        if dirty || bad_tree {
            return false;
        }
    }
    let Some(ht) = head else { return true };
    if let Some(gt) = rc.and_then(|r| jstr(r, "git_tree")) {
        return gt.eq_ignore_ascii_case(ht);
    }
    let cid = rc
        .and_then(|r| jstr(r, "tree"))
        .and_then(exact_commit)
        .or_else(|| jstr(row.get("verification")?, "commit").filter(|c| is_hex_id(c)));
    cid.and_then(|c| tree_of_commit(repo, c))
        .is_some_and(|t| t.eq_ignore_ascii_case(ht))
}

fn is_causal_passing_step(row: &JsonValue, repo: &Path, head: Option<&str>) -> bool {
    if row.get("verification").and_then(|v| jbool(v, "passed")) != Some(true)
        || jstr(row, "status").is_some_and(|s| !matches!(s, "passed" | "completed"))
    {
        return false;
    }
    let rc = row.get("receipt");
    if let Some(r) = rc {
        let failed = r
            .get("test_counts")
            .and_then(|c| c.get("failed"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        if jbool(r, "passed") == Some(false)
            || jbool(r, "timed_out") == Some(true)
            || jbool(r, "host_oracle_failed") == Some(true)
            || jbool(r, "guest_summary_trusted_alone") == Some(true)
            || jbool(r, "spec_lock_verified") == Some(false)
            || failed > 0
        {
            return false;
        }
    }
    let vf_flag = rc
        .and_then(|r| jbool(r, "verify_fix"))
        .or_else(|| jbool(row, "verify_fix"));
    let vf_st = rc
        .and_then(|r| jstr(r, "verify_fix_status"))
        .or_else(|| jstr(row, "verify_fix_status"));
    let causal = vf_st.map_or(vf_flag == Some(true), |st| st == "CAUSAL_VERIFIED");
    causal && step_is_clean_head(row, rc, repo, head)
}

/// Evaluate Trammel store/receipt `causal_fix_verified` strictly: true ONLY when a
/// clean-HEAD passing Trammel step (or explicit top-level `verify_fix` receipt) carries
/// `verify_fix: true` or `verify_fix_status == "CAUSAL_VERIFIED"`.
pub(crate) fn trammel_causal_fix_verified(
    doc: &JsonValue,
    repo: &Path,
    head: Option<&str>,
) -> Option<bool> {
    if let Some(b) = jbool(doc, "causal_fix_verified").or_else(|| {
        doc.get("verify_fix")
            .and_then(|v| jbool(v, "passed").or_else(|| jbool(v, "verified")))
    }) {
        return Some(b);
    }
    let (top_vf, top_st) = (
        jbool(doc, "verify_fix") == Some(true),
        jstr(doc, "verify_fix_status"),
    );
    if top_vf || top_st.is_some() {
        let ok = jbool(doc, "passed") == Some(true) || jbool(doc, "success") == Some(true);
        let causal = top_st.map_or(top_vf, |st| st == "CAUSAL_VERIFIED");
        return (ok && causal && step_is_clean_head(doc, Some(doc), repo, head)).then_some(true);
    }
    doc.get("steps")?
        .as_array()?
        .iter()
        .any(|s| is_causal_passing_step(s, repo, head))
        .then_some(true)
}
