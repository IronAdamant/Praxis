//! Filesystem snapshot (streaming SHA-256 over all files incl. `>1 MiB`,
//! `.git/objects/pack/*`, `target/`, `node_modules/`), git status check, and
//! evasion JSON evaluation for [`super::run_oracle_self_test`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use crate::git_util;
use crate::path_norm::is_symlink_or_reparse;
use crate::velum::crypto::Sha256;
use crate::velum::json::JsonValue;

use super::HOSTILE_EVASION_FAMILIES;

const HASH_BUF_BYTES: usize = 64 * 1024;

/// Stream-hash any regular file incrementally via `velum::crypto::Sha256` so files
/// `> 1 MiB` and `.git/objects/pack/*` cannot evade detection via mtime-preserving
/// same-length overwrites.
fn stream_sha256(path: &Path, buf: &mut [u8]) -> io::Result<(u64, String)> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    loop {
        match f.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((total, hasher.finalize_hex()))
}

/// Snapshot every entry under `root` (including `.git/*`, `target/`, `node_modules/`,
/// and files `> 1 MiB`) using streaming SHA-256 digests.
pub(super) fn snap_repo(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut buf = vec![0u8; HASH_BUF_BYTES];
    let mut stack = vec![(root.to_path_buf(), String::new(), 0usize)];
    while let Some((dir, rel, depth)) = stack.pop() {
        if depth > 48 {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let sub = format!("{rel}/{name}").trim_start_matches('/').to_string();
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let fp = if is_symlink_or_reparse(&meta) {
                format!("L:{:?}", fs::read_link(&p).ok())
            } else if meta.is_dir() {
                stack.push((p, sub.clone(), depth + 1));
                "D".to_string()
            } else {
                match stream_sha256(&p, &mut buf) {
                    Ok((len, hex)) => format!("F:{len}:{hex}"),
                    Err(e) => format!("F:{}:err:{:?}", meta.len(), e.kind()),
                }
            };
            out.insert(sub, fp);
        }
    }
    out
}

pub(super) fn diff_repo_snaps(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let added = after
        .keys()
        .filter(|k| !before.contains_key(*k))
        .cloned()
        .collect();
    let deleted = before
        .keys()
        .filter(|k| !after.contains_key(*k))
        .cloned()
        .collect();
    let modified = before
        .iter()
        .filter(|(k, v)| after.get(*k).is_some_and(|av| av != *v))
        .map(|(k, _)| k.clone())
        .collect();
    (added, deleted, modified)
}

pub(super) fn git_status_porcelain(root: &Path) -> String {
    git_util::git_readonly_command(root, &["status", "--porcelain"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

pub(super) fn evaluate_evasion_json(stdout: &str) -> (usize, usize, Vec<String>, Vec<String>) {
    let parsed = parse_last_json_object(stdout);
    let Some(doc) = parsed else {
        return (
            0,
            0,
            HOSTILE_EVASION_FAMILIES
                .iter()
                .map(|s| (*s).into())
                .collect(),
            vec!["P0 FAIL: --self-test did not emit a valid JSON verdict on stdout".into()],
        );
    };

    if let Some(fam_obj) = doc.get("families").and_then(JsonValue::as_object) {
        return eval_family_lookup(|f| {
            fam_obj
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(f))
                .map(|(_, v)| v)
        });
    }
    if let Some(vectors) = doc.get("vectors").and_then(JsonValue::as_array) {
        return eval_family_lookup(|f| {
            vectors.iter().find(|v| {
                v.get("family")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case(f))
            })
        });
    }

    let str_set = |key: &str| -> BTreeSet<String> {
        doc.get(key)
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default()
    };
    let (tested, na, esc_set) = (
        str_set("tested_families"),
        str_set("not_applicable_families"),
        str_set("escaped_families"),
    );

    let (mut applicable, mut caught, mut escaped, mut issues) =
        (0usize, 0usize, Vec::new(), Vec::new());
    for &fam in HOSTILE_EVASION_FAMILIES {
        if na.contains(fam) {
            continue;
        }
        applicable += 1;
        if tested.contains(fam) && !esc_set.contains(fam) {
            caught += 1;
        } else {
            escaped.push(fam.to_string());
        }
    }
    if doc
        .get("evasion_rate")
        .and_then(JsonValue::as_f64)
        .unwrap_or(0.0)
        > 0.0
        && escaped.is_empty()
    {
        issues.push("evasion_rate > 0.0 reported by --self-test".into());
    }
    (applicable, caught, escaped, issues)
}

fn parse_last_json_object(stdout: &str) -> Option<JsonValue> {
    let trimmed = stdout.trim();
    if let Ok(v) = JsonValue::parse(trimmed) {
        if v.as_object().is_some() {
            return Some(v);
        }
    }
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if l.starts_with('{') && l.ends_with('}') {
            if let Ok(v) = JsonValue::parse(l) {
                if v.as_object().is_some() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn eval_family_lookup<'a>(
    find: impl Fn(&str) -> Option<&'a JsonValue>,
) -> (usize, usize, Vec<String>, Vec<String>) {
    let (mut applicable, mut caught, mut escaped, mut issues) = (0, 0, Vec::new(), Vec::new());
    for &fam in HOSTILE_EVASION_FAMILIES {
        let Some(entry) = find(fam) else {
            escaped.push(fam.to_string());
            applicable += 1;
            issues.push(format!("missing hostile evasion family '{fam}'"));
            continue;
        };
        if !entry
            .get("applicable")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true)
        {
            continue;
        }
        applicable += 1;
        let ok = entry
            .get("caught")
            .or_else(|| entry.get("failed_closed"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        if ok {
            caught += 1;
        } else {
            escaped.push(fam.to_string());
        }
    }
    (applicable, caught, escaped, issues)
}
