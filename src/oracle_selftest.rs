//! Idea 1.8 (Law G8): Mandatory Hostile OS-Temp `--self-test` Runner &
//! Registration Gate for Bespoke Oracle Packs.
//!
//! First principles:
//! - Every registered/activated bespoke oracle command runs
//!   `<oracle_cmd> --self-test --temp-root <ephemeral_os_temp>`.
//! - Asserts `<ephemeral_os_temp>` is cleaned up afterward and zero tracked
//!   or untracked files are created/modified in `repo_root` (via streaming
//!   SHA-256 across all files including `>1 MiB`, `.git/objects/pack/*`,
//!   `target/`, and `node_modules/`).
//! - Asserts `spec.commands`/`spec.binary` never diverge from `spec.oracle_cmd`
//!   so `--self-test` verifies the exact command executed by `run_oracle`.
//! - Asserts all 6 canonical hostile evasion families are accounted for and
//!   every applicable family fails closed (`evasion_rate == 0.0`, else `P0_FAIL`).
//! - Combines Law G6 hygiene, Law G8 `--self-test`, and Law G8 orthogonal
//!   authorship (`Producer != Gate Author != Hostile Red-Teamer`) before
//!   promoting bespoke oracles to `active`.

use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::oracle_hygiene::{
    is_bespoke_command_oracle, validate_oracle_hygiene, validate_orthogonal_authorship,
    AuthorshipReport, HygieneReport,
};
use crate::privacy_guard::redact_or_mask;
use crate::proc_tree::run_cmd_bounded_capture;
use crate::schema::{OraclePack, OracleState};
use crate::velum::crypto::id_hex;
use crate::velum::json::JsonValue;

#[path = "oracle_selftest_fs.rs"]
#[forbid(unsafe_code)]
mod fs_snap;
use fs_snap::{diff_repo_snaps, evaluate_evasion_json, git_status_porcelain, snap_repo};

/// Canonical 6 hostile evasion families that every bespoke oracle `--self-test`
/// must evaluate and fail closed on (`evasion_rate == 0.0`).
pub const HOSTILE_EVASION_FAMILIES: &[&str] = &[
    "stub_hardcode",
    "loopback_impostor",
    "zero_entropy_artifact",
    "stdout_fake_pass",
    "skipped_or_partial_target",
    "repo_side_effect_pollution",
];

/// Structured outcome of `<oracle_cmd> --self-test --temp-root <ephemeral_os_temp>`.
#[derive(Debug, Clone)]
pub struct SelfTestReport {
    pub executed: bool,
    pub passed: bool,
    pub severity: &'static str,
    pub evasion_rate: f64,
    pub applicable_families: usize,
    pub caught_families: usize,
    pub escaped_families: Vec<String>,
    pub temp_cleaned_up: bool,
    pub repo_clean: bool,
    pub violations: Vec<String>,
}

impl SelfTestReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("executed", JsonValue::Bool(self.executed)),
            ("passed", JsonValue::Bool(self.passed)),
            ("severity", JsonValue::Str(self.severity.into())),
            ("evasion_rate", JsonValue::Float(self.evasion_rate)),
            (
                "applicable_families",
                JsonValue::Int(self.applicable_families as i64),
            ),
            (
                "caught_families",
                JsonValue::Int(self.caught_families as i64),
            ),
            (
                "escaped_families",
                JsonValue::Array(
                    self.escaped_families
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            ("temp_cleaned_up", JsonValue::Bool(self.temp_cleaned_up)),
            ("repo_clean", JsonValue::Bool(self.repo_clean)),
            (
                "violations",
                JsonValue::Array(
                    self.violations
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Combined Law G6 + Law G8 registration / verification verdict.
#[derive(Debug, Clone)]
pub struct RegistrationVerdict {
    pub passed: bool,
    pub severity: &'static str,
    pub hygiene: HygieneReport,
    pub authorship: AuthorshipReport,
    pub self_test: Option<SelfTestReport>,
    pub violations: Vec<String>,
}

impl RegistrationVerdict {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("passed", JsonValue::Bool(self.passed)),
            ("severity", JsonValue::Str(self.severity.into())),
            ("hygiene", self.hygiene.to_json()),
            ("authorship", self.authorship.to_json()),
            (
                "self_test",
                self.self_test
                    .as_ref()
                    .map_or(JsonValue::Null, SelfTestReport::to_json),
            ),
            (
                "violations",
                JsonValue::Array(
                    self.violations
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ])
    }
}

fn parse_cmd_value(raw: &JsonValue) -> Option<Vec<String>> {
    let argv: Vec<String> = match raw {
        JsonValue::Str(s) => s.split_whitespace().map(String::from).collect(),
        JsonValue::Array(items) => items
            .iter()
            .filter_map(JsonValue::as_str)
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    };
    (!argv.is_empty()).then_some(argv)
}

/// Extract `<oracle_cmd>` argv from `spec.oracle_cmd` or `spec.self_test_cmd`.
pub fn extract_oracle_cmd_from_spec(spec: &JsonValue) -> Option<Vec<String>> {
    let raw = spec
        .get("oracle_cmd")
        .or_else(|| spec.get("self_test_cmd"))?;
    parse_cmd_value(raw)
}

/// Extract `<oracle_cmd>` argv from `pack.spec.oracle_cmd` or `pack.spec.self_test_cmd`.
pub fn extract_oracle_cmd(pack: &OraclePack) -> Option<Vec<String>> {
    extract_oracle_cmd_from_spec(&pack.spec)
}

/// Extract runtime command argvs from `spec.commands` (with optional `spec.binary` prefix).
pub fn extract_spec_commands(spec: &JsonValue) -> Vec<Vec<String>> {
    let pfx = spec.get("binary").and_then(JsonValue::as_str);
    let arr = spec
        .get("commands")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);
    let mut cmds = Vec::new();
    for v in arr {
        let mut t: Vec<String> = Vec::new();
        if let Some(s) = v.as_str() {
            t.extend(pfx.into_iter().chain(s.split_whitespace()).map(Into::into));
        } else if let Some(a) = v.as_array() {
            t.extend(a.iter().filter_map(JsonValue::as_str).map(Into::into));
        }
        if !t.is_empty() {
            cmds.push(t);
        }
    }
    cmds
}

/// Enforce Law G8 consistency: when `spec.oracle_cmd` / `spec.self_test_cmd` is declared,
/// `spec.commands` and `spec.binary` MUST NOT diverge from the verified `oracle_cmd`.
pub fn validate_oracle_cmd_consistency(spec: &JsonValue) -> Vec<String> {
    let mut violations = Vec::new();
    let oc_raw = spec.get("oracle_cmd");
    let st_raw = spec.get("self_test_cmd");
    let oc = oc_raw.and_then(parse_cmd_value);
    let st = st_raw.and_then(parse_cmd_value);
    if oc_raw.is_some() && oc.is_none() {
        violations.push("Law G8 violation: spec.oracle_cmd must be a non-empty command".into());
    }
    if st_raw.is_some() && st.is_none() {
        violations.push("Law G8 violation: spec.self_test_cmd must be a non-empty command".into());
    }
    if let (Some(a), Some(b)) = (&oc, &st) {
        if a != b {
            violations
                .push("Law G8 violation: spec.self_test_cmd diverges from spec.oracle_cmd".into());
        }
    }
    let Some(verified_cmd) = oc.or(st) else {
        return violations;
    };
    let cmds = extract_spec_commands(spec);
    if !cmds.is_empty() && (cmds.len() != 1 || cmds[0] != verified_cmd) {
        violations.push(
            "Law G8 violation: spec.commands diverges from verified spec.oracle_cmd; --self-test must verify the exact runtime command".into(),
        );
    }
    if let Some(bin) = spec
        .get("binary")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|b| !b.is_empty())
    {
        let matches_bin = if cmds.is_empty() {
            verified_cmd.len() == 1 && verified_cmd[0] == bin
        } else {
            cmds.len() == 1
                && cmds[0] == verified_cmd
                && verified_cmd.first().map(String::as_str) == Some(bin)
        };
        if !matches_bin {
            violations.push(
                "Law G8 violation: spec.binary diverges from verified spec.oracle_cmd".into(),
            );
        }
    }
    violations
}

fn fail_selftest(violations: Vec<String>) -> SelfTestReport {
    SelfTestReport {
        executed: false,
        passed: false,
        severity: "P0_FAIL",
        evasion_rate: 1.0,
        applicable_families: 0,
        caught_families: 0,
        escaped_families: Vec::new(),
        temp_cleaned_up: true,
        repo_clean: true,
        violations,
    }
}

/// Execute `<oracle_cmd> --self-test --temp-root <ephemeral_os_temp>` and enforce
/// command consistency, temp cleanup, zero repo pollution, and `evasion_rate == 0.0`
/// across all 6 families.
pub fn run_oracle_self_test(pack: &OraclePack, repo_root: &Path) -> SelfTestReport {
    let consistency = validate_oracle_cmd_consistency(&pack.spec);
    if !consistency.is_empty() {
        return fail_selftest(consistency);
    }
    let Some(mut argv) = extract_oracle_cmd(pack) else {
        return fail_selftest(vec![
            "Law G8 violation: oracle pack lacks `spec.oracle_cmd` for mandatory --self-test"
                .into(),
        ]);
    };

    let temp_root = std::env::temp_dir().join(format!(
        "praxis-selftest-{}-{}",
        std::process::id(),
        id_hex(8)
    ));
    let _ = fs::remove_dir_all(&temp_root);
    if let Err(e) = fs::create_dir_all(&temp_root) {
        return fail_selftest(vec![format!(
            "failed to create ephemeral OS temp root: {e}"
        )]);
    }

    argv.push("--self-test".into());
    argv.push("--temp-root".into());
    argv.push(temp_root.display().to_string());

    let before_git = git_status_porcelain(repo_root);
    let before_entries = snap_repo(repo_root);
    let timeout_ms = pack
        .spec
        .get("self_test_timeout_ms")
        .and_then(JsonValue::as_u64)
        .unwrap_or(30_000)
        .clamp(1_000, 120_000);

    let run = run_cmd_bounded_capture(repo_root, &argv, Duration::from_millis(timeout_ms));

    // Check ephemeral OS-temp cleanup BEFORE cleaning up leftovers ourselves.
    let temp_cleaned_up = !temp_root.exists();
    if !temp_cleaned_up {
        let _ = fs::remove_dir_all(&temp_root);
    }

    let after_entries = snap_repo(repo_root);
    let after_git = git_status_porcelain(repo_root);
    let (added, deleted, modified) = diff_repo_snaps(&before_entries, &after_entries);
    let repo_clean =
        added.is_empty() && deleted.is_empty() && modified.is_empty() && before_git == after_git;

    let mut violations = Vec::new();
    if !temp_cleaned_up {
        violations.push(
            "P0 FAIL: --self-test did not clean up its ephemeral --temp-root directory".into(),
        );
    }
    if !repo_clean {
        violations.push(format!(
            "P0 FAIL: --self-test polluted repository (added={added:?}, deleted={deleted:?}, modified={modified:?}, git_changed={})",
            before_git != after_git
        ));
    }

    let (code, timed_out, stdout, stderr) = match run {
        Ok(res) => res,
        Err(e) => {
            let safe_e = redact_or_mask(&e);
            violations.push(format!(
                "P0 FAIL: could not execute oracle --self-test: {safe_e}"
            ));
            return SelfTestReport {
                executed: false,
                passed: false,
                severity: "P0_FAIL",
                evasion_rate: 1.0,
                applicable_families: 0,
                caught_families: 0,
                escaped_families: Vec::new(),
                temp_cleaned_up,
                repo_clean,
                violations,
            };
        }
    };

    if timed_out {
        violations.push(format!(
            "P0 FAIL: oracle --self-test timed out after {timeout_ms}ms"
        ));
    }
    if code != 0 {
        let safe_stderr = redact_or_mask(stderr.trim());
        violations.push(format!(
            "P0 FAIL: oracle --self-test exited {code}: {safe_stderr}"
        ));
    }

    let (applicable, caught, escaped, mut parse_issues) = evaluate_evasion_json(&stdout);
    violations.append(&mut parse_issues);

    let evasion_rate = if applicable == 0 {
        1.0
    } else {
        (escaped.len() as f64) / (applicable as f64)
    };
    if applicable == 0 {
        violations
            .push("P0 FAIL: --self-test reported 0 applicable hostile evasion families".into());
    }
    if !escaped.is_empty() || evasion_rate > 0.0 {
        violations.push(format!(
            "P0 FAIL: hostile evasion_rate={evasion_rate:.4} (> 0.0); escaped families: {escaped:?}"
        ));
    }

    let passed = violations.is_empty() && evasion_rate == 0.0 && temp_cleaned_up && repo_clean;
    SelfTestReport {
        executed: true,
        passed,
        severity: if passed { "PASS" } else { "P0_FAIL" },
        evasion_rate,
        applicable_families: applicable,
        caught_families: caught,
        escaped_families: escaped,
        temp_cleaned_up,
        repo_clean,
        violations,
    }
}

/// Run the full Law G6 + Law G8 gate for registering/verifying an oracle pack.
pub fn validate_oracle_registration(
    pack: &OraclePack,
    repo_root: &Path,
    require_self_test: bool,
    require_authorship: bool,
) -> RegistrationVerdict {
    let hygiene = validate_oracle_hygiene(pack);
    let bespoke_active = is_bespoke_command_oracle(pack) && pack.state == OracleState::Active;
    let must_check_auth = require_authorship || bespoke_active;
    let authorship = validate_orthogonal_authorship(pack, must_check_auth);
    let has_oc = pack.spec.get("oracle_cmd").is_some() || pack.spec.get("self_test_cmd").is_some();
    let self_test = if require_self_test || bespoke_active || has_oc {
        if !hygiene.ok || !authorship.ok {
            let consistency = validate_oracle_cmd_consistency(&pack.spec);
            if !consistency.is_empty() {
                Some(fail_selftest(consistency))
            } else if extract_oracle_cmd(pack).is_none() {
                Some(fail_selftest(vec![
                    "Law G8 violation: oracle pack lacks `spec.oracle_cmd` for mandatory --self-test"
                        .into(),
                ]))
            } else {
                None
            }
        } else {
            Some(run_oracle_self_test(pack, repo_root))
        }
    } else {
        None
    };

    let mut violations = Vec::new();
    violations.extend(hygiene.violations.iter().cloned());
    violations.extend(authorship.violations.iter().cloned());
    if let Some(st) = &self_test {
        violations.extend(st.violations.iter().cloned());
    }
    let passed = violations.is_empty();
    RegistrationVerdict {
        passed,
        severity: if passed { "PASS" } else { "P0_FAIL" },
        hygiene,
        authorship,
        self_test,
        violations,
    }
}
