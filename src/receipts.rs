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
use crate::schema::{Episode, EvidenceRef};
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
/// `commit:<id>` or `commit:<id>:<sub-directory>`. A dirty tree or added edits (`+...`) is refused.
fn exact_commit(tree_key: &str) -> Option<&str> {
    let rest = tree_key.strip_prefix("commit:")?;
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
        let ok = vf.get("passed").and_then(JsonValue::as_bool) == Some(true)
            && s(row, "status").as_deref() == Some("passed")
            && failed == 0;
        let command = s(rc, "command").unwrap_or_default();
        let (plan, step) = (n(row, "plan_id"), n(row, "id"));
        by_cmd
            .entry(command.clone())
            .or_insert_with(|| EvidenceRef {
                tool: "trammel".into(),
                pointer: format!("trammel:store#plan-{plan}/step-{step}"),
                tree: head_tree.into(),
                passed: ok,
                tests: u32::try_from(ran).unwrap_or(u32::MAX),
                command: cut(&command, 120),
                extra: BTreeMap::new(),
            });
    }
    by_cmd.into_values().collect()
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
