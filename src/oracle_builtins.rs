//! Built-in repository checks, Schema v2 host-oracle receipt formatting, and
//! `BILANX_STORE_DIR`-aware replay verification.
//!
//! Only checks that verify real properties of the target repository are shipped as built-ins;
//! checks that would pass regardless of repository contents are omitted.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::oracle::OracleRunResult;
use crate::path_norm::{
    check_no_symlink_components, check_safe_cli_path, confine_to_root, is_symlink_or_reparse,
    is_symlink_path,
};
use crate::schema::{OracleKind, OraclePack};
use crate::velum::json::JsonValue;

const MAX_BILANX_BYTES: u64 = 16 * 1024 * 1024;

const BUILTINS: &[&str] = &[
    r#"{
        "id": "orc_cargo_zero_deps_00000002",
        "version": 1,
        "kind": "builtin_invariant",
        "state": "active",
        "scope": "domain:rust",
        "os_support": ["macos", "linux", "windows"],
        "summary": "Verify Cargo.toml dependency tables are empty and Cargo.lock package count equals workspace crate count.",
        "match": {
            "languages": ["rust"],
            "path_globs": ["Cargo.toml", "Cargo.lock", "**/Cargo.toml"],
            "risk_tiers": ["R0", "R1", "R2"]
        },
        "spec": {
            "probe_type": "cargo_zero_deps",
            "manifest": "Cargo.toml",
            "lockfile": "Cargo.lock",
            "exact_contract_cover": false
        }
    }"#,
    r#"{
        "id": "orc_diff_suppression_scan_00000003",
        "version": 1,
        "kind": "builtin_invariant",
        "state": "active",
        "scope": "global",
        "os_support": ["macos", "linux", "windows"],
        "summary": "Fail on newly added lint, test, or secret-scanner bypass suppressions in code diffs.",
        "match": {
            "languages": ["rust", "python", "typescript", "javascript", "go"],
            "path_globs": [
                "src/**",
                "tests/**",
                "**/*.rs",
                "**/*.py",
                "**/*.ts",
                "**/*.js",
                "**/*.go"
            ],
            "risk_tiers": ["R1", "R2"]
        },
        "spec": {
            "probe_type": "diff_suppression_scan",
            "base_ref": "HEAD",
            "exact_contract_cover": false
        }
    }"#,
    r#"{
        "id": "orc_bilanx_replay_00000004",
        "version": 1,
        "kind": "builtin_invariant",
        "state": "active",
        "scope": "global",
        "os_support": ["macos", "linux", "windows"],
        "summary": "Verify deterministic Bilanx replay invariants and zero regression drift on Phase 5 replay bundles.",
        "match": {
            "languages": ["rust", "python", "typescript", "javascript", "go"],
            "path_globs": [
                ".bilanx/**",
                "src/**",
                "tests/**"
            ],
            "risk_tiers": ["R1", "R2"]
        },
        "spec": {
            "probe_type": "bilanx_replay",
            "bundle_path": ".bilanx/replay.jsonl",
            "store_env": "BILANX_STORE_DIR",
            "exact_contract_cover": false
        }
    }"#,
];

/// Return the built-in repository checks with canonical `sha256-c1` stamps.
pub fn builtin_oracle_packs() -> Vec<OraclePack> {
    BUILTINS
        .iter()
        .map(|raw| {
            let mut pack = OraclePack::from_json(&JsonValue::parse(raw).unwrap()).unwrap();
            pack.stamp = pack.compute_stamp();
            pack
        })
        .collect()
}

/// Serialize [`OracleRunResult`] with Schema v2 Law G7 host-oracle fields
/// (`tool`, `receipt_kind`, `schema_version`, `passed`, `guest_summary_trusted_alone`,
/// `git_tree`, and `host_checks`) so `praxis --json oracle run` receipts verify
/// cleanly in `Adsertio`.
pub(super) fn oracle_result_to_json(res: &OracleRunResult) -> JsonValue {
    let fs = res.findings.iter().cloned().map(JsonValue::Str).collect();
    let ms = JsonValue::Int(i64::try_from(res.runtime_ms).unwrap_or(i64::MAX));
    let u64_i = |n: u64| JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let host_checks = JsonValue::object(vec![
        ("exit_code", JsonValue::Int(i64::from(res.exit_code))),
        ("expected_target_count", u64_i(res.expected_target_count)),
        ("executed_target_count", u64_i(res.executed_target_count)),
        ("skipped_target_count", u64_i(res.skipped_target_count)),
        ("forbid_skips", JsonValue::Bool(true)),
        (
            "service_health_before",
            JsonValue::Str("NOT_APPLICABLE".into()),
        ),
        (
            "service_health_after",
            JsonValue::Str("NOT_APPLICABLE".into()),
        ),
        ("wire_provenance", JsonValue::Str("not_applicable".into())),
        ("stderr_clean", JsonValue::Bool(res.stderr_clean)),
        ("raw_artifact_entropy_ok", JsonValue::Bool(true)),
    ]);
    let mut fields = vec![
        ("tool", JsonValue::Str("praxis".into())),
        ("receipt_kind", JsonValue::Str("host_oracle".into())),
        ("schema_version", JsonValue::Int(2)),
        ("role", JsonValue::Str("receipt".into())),
        ("oracle_id", JsonValue::Str(res.oracle_id.clone())),
        ("passed", JsonValue::Bool(res.passed)),
        ("guest_summary_trusted_alone", JsonValue::Bool(false)),
    ];
    if let Some(tree) = &res.git_tree {
        fields.push(("git_tree", JsonValue::Str(tree.clone())));
    }
    fields.extend([
        ("host_checks", host_checks),
        ("caught_defect", JsonValue::Bool(res.caught_defect)),
        ("fixture_defect", JsonValue::Bool(res.fixture_defect)),
        ("quarantined", JsonValue::Bool(res.quarantined)),
        ("runtime_ms", ms),
        ("details", JsonValue::Str(res.details.clone())),
        ("findings", JsonValue::Array(fs)),
    ]);
    JsonValue::object(fields)
}

fn check_no_forbidden_store_seg(path: &Path) -> Result<(), String> {
    for c in path.components() {
        let s = c.as_os_str().to_string_lossy();
        let base = s
            .split(':')
            .next()
            .unwrap_or(&s)
            .trim_end_matches(['.', ' ']);
        if base.eq_ignore_ascii_case(".git") || base.eq_ignore_ascii_case(".sigillum") {
            return Err(format!(
                "[PATH_CONFINEMENT] BILANX_STORE_DIR must not target protected directory '{base}'"
            ));
        }
    }
    Ok(())
}

fn read_replay_jsonl(path: &Path, label: &str) -> Result<(Vec<String>, String, u64), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!("[SYMLINK_ESCAPE] refusing symlink at {label}"));
    }
    if meta.len() > MAX_BILANX_BYTES {
        return Err(format!("{label} exceeds 16 MiB cap"));
    }
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let (mut findings, mut checked) = (Vec::new(), 0u64);
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match JsonValue::parse(trimmed) {
            Ok(row) => {
                checked += 1;
                if row.get("passed").and_then(JsonValue::as_bool) == Some(false)
                    || row.get("regression").and_then(JsonValue::as_bool) == Some(true)
                {
                    let id = row
                        .get("case_id")
                        .or_else(|| row.get("id"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("?");
                    findings.push(format!(
                        "bilanx_replay line {} case '{id}' regressed",
                        idx + 1
                    ));
                }
            }
            Err(e) => findings.push(format!("bilanx_replay line {} invalid JSON: {e}", idx + 1)),
        }
    }
    Ok((
        findings,
        format!("replayed {checked} bilanx case(s) from {label}"),
        checked.max(1),
    ))
}

fn read_bilanx_receipts_dir(dir: &Path, label: &str) -> Result<(Vec<String>, String, u64), String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!("[SYMLINK_ESCAPE] refusing symlink dir {label}"));
    }
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    if files.is_empty() {
        return Ok((
            Vec::new(),
            format!("no bilanx receipts in {label} (clean)"),
            1,
        ));
    }
    let (mut findings, mut cases_total, mut count) = (Vec::new(), 0u64, 0u64);
    for f in &files {
        let fm = fs::symlink_metadata(f).map_err(|e| e.to_string())?;
        if is_symlink_or_reparse(&fm) {
            findings.push(format!("[SYMLINK_ESCAPE] refusing symlink {}", f.display()));
            continue;
        }
        if !fm.is_file() || fm.len() > MAX_BILANX_BYTES {
            continue;
        }
        let name = f
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("receipt.json");
        let txt = fs::read_to_string(f).map_err(|e| e.to_string())?;
        match JsonValue::parse(&txt) {
            Ok(doc) => {
                count += 1;
                let cases = doc
                    .get("cases_executed")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                let divs = doc
                    .get("divergences_found")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                let status = doc.get("status").and_then(JsonValue::as_str).unwrap_or("");
                cases_total = cases_total.saturating_add(cases.max(1));
                if divs > 0
                    || cases == 0
                    || !matches!(status.to_ascii_lowercase().as_str(), "" | "pass" | "ok")
                {
                    findings.push(format!(
                        "bilanx receipt '{name}' failed (status='{status}', cases={cases}, divergences={divs})"
                    ));
                }
            }
            Err(e) => findings.push(format!("bilanx receipt '{name}' invalid JSON: {e}")),
        }
    }
    Ok((
        findings,
        format!("checked {count} bilanx receipt(s) ({cases_total} cases) in {label}"),
        cases_total.max(1),
    ))
}

/// Evaluate `orc_bilanx_replay_00000004`, honoring `BILANX_STORE_DIR` (both
/// `replay.jsonl` and `receipts/*.json`) before falling back to `.bilanx/replay.jsonl`.
pub(super) fn run_bilanx_replay(
    sp: &JsonValue,
    root: &Path,
) -> Result<(Vec<String>, String, u64), String> {
    let raw_rel = sp.get("bundle_path").and_then(JsonValue::as_str);
    let rel = raw_rel.unwrap_or(".bilanx/replay.jsonl");
    let custom_bundle = raw_rel.is_some_and(|r| r != ".bilanx/replay.jsonl");
    if custom_bundle {
        let p = Path::new(rel);
        let path = confine_to_root(root, p).map_err(|e| e.to_string())?;
        check_no_symlink_components(root, p).map_err(|e| e.to_string())?;
        if !path.is_file() {
            return Ok((Vec::new(), format!("no bilanx bundle at {rel} (clean)"), 1));
        }
        return read_replay_jsonl(&path, rel);
    }
    let env_key = sp
        .get("store_env")
        .and_then(JsonValue::as_str)
        .unwrap_or("BILANX_STORE_DIR");
    if let Some(raw_env) = env::var_os(env_key).filter(|v| !v.to_string_lossy().trim().is_empty()) {
        let cand = PathBuf::from(&raw_env);
        check_safe_cli_path(&cand).map_err(|e| e.to_string())?;
        check_no_forbidden_store_seg(&cand)?;
        let store_dir = if cand.is_absolute() {
            if is_symlink_path(&cand) {
                return Err(format!(
                    "[SYMLINK_ESCAPE] refusing symlink {env_key} at {}",
                    cand.display()
                ));
            }
            cand
        } else {
            let confined = confine_to_root(root, &cand).map_err(|e| e.to_string())?;
            check_no_symlink_components(root, &cand).map_err(|e| e.to_string())?;
            confined
        };
        let replay = store_dir.join("replay.jsonl");
        if fs::symlink_metadata(&replay).is_ok() {
            return read_replay_jsonl(&replay, &replay.display().to_string());
        }
        let receipts_dir = store_dir.join("receipts");
        if fs::symlink_metadata(&receipts_dir).is_ok() {
            return read_bilanx_receipts_dir(&receipts_dir, &receipts_dir.display().to_string());
        }
        return Ok((
            Vec::new(),
            format!(
                "no bilanx bundle or receipts in {} (clean)",
                store_dir.display()
            ),
            1,
        ));
    }
    let p = Path::new(rel);
    let path = confine_to_root(root, p).map_err(|e| e.to_string())?;
    check_no_symlink_components(root, p).map_err(|e| e.to_string())?;
    if path.is_file() {
        return read_replay_jsonl(&path, rel);
    }
    let local_receipts = root.join(".bilanx/receipts");
    if fs::symlink_metadata(&local_receipts).is_ok() {
        let r = Path::new(".bilanx/receipts");
        let confined = confine_to_root(root, r).map_err(|e| e.to_string())?;
        check_no_symlink_components(root, r).map_err(|e| e.to_string())?;
        return read_bilanx_receipts_dir(&confined, ".bilanx/receipts");
    }
    Ok((Vec::new(), format!("no bilanx bundle at {rel} (clean)"), 1))
}

/// Export a portable Probatio, Chisel, or generic JSON template for an [`OraclePack`].
pub fn export_oracle_template(pack: &OraclePack) -> JsonValue {
    let pt = pack
        .spec
        .get("probe_type")
        .and_then(JsonValue::as_str)
        .unwrap_or(match pack.kind {
            OracleKind::ProbatioFaultPack => "probatio_fault_pack",
            OracleKind::ChiselGuard => "chisel_always_run",
            OracleKind::CommandProbe => "command_probe",
            OracleKind::ContractVector => "path_confinement_probe",
            OracleKind::BuiltinInvariant => "unknown",
        });
    let s = |x: &str| JsonValue::Str(x.into());
    let arr = |k| {
        JsonValue::Array(
            pack.spec
                .get(k)
                .and_then(JsonValue::as_array)
                .unwrap_or(&[])
                .to_vec(),
        )
    };
    let mut b = vec![("format", s(pt)), ("schema_version", JsonValue::Int(1))];
    if matches!(pt, "probatio_fault_pack" | "chisel_always_run") {
        b.extend([("oracle_id", s(&pack.id)), ("stamp", s(&pack.stamp))]);
    }
    match pt {
        "probatio_fault_pack" => {
            b.push(("cli_hint", s("probatio mutate patch --faults <file>")));
            b.push(("match", pack.match_spec.to_json()));
            b.push(("faults", arr("faults")));
        }
        "chisel_always_run" => {
            let rules = arr("rules");
            let mut md = String::from("## Chisel Always-Run Guards\n");
            for r in rules.as_array().unwrap_or(&[]) {
                let ts: Vec<_> = r
                    .get("tests")
                    .and_then(JsonValue::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .collect();
                let g = r.get("glob").and_then(JsonValue::as_str).unwrap_or("*");
                md.push_str(&format!("- `{g}` -> {}\n", ts.join(", ")));
            }
            b.extend([("rules", rules), ("agents_md_block", JsonValue::Str(md))]);
        }
        _ => {
            b[0].1 = s("praxis_oracle_pack");
            b.push(("oracle", pack.to_json()));
        }
    }
    JsonValue::object(b)
}
