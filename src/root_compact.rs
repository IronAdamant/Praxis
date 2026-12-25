//! Shared Standalone Conventions for Praxis:
//! - Per-call `project_root` validation refusing `$HOME` and filesystem roots
//!   via `velum::root::validate_root_path` unless `allow_home_root: true`.
//! - Compact-by-default MCP payload shaping (`<= 3584` B, opt-in `verbose: true`)
//!   via `velum::compact::shape_json_object`.
//! - Canonical 5-state `HealthState` mapping for `praxis ready --json`.

use std::path::{Path, PathBuf};

use crate::doctor::ReadyState;
use crate::schema::{ErrorCode, PraxisError};
use crate::velum::compact::{self, CompactConfig};
use crate::velum::health::HealthState;
use crate::velum::json::JsonValue;
use crate::velum::root;

/// Default serialized byte ceiling for compact MCP replies (<= 4 KB).
pub const DEFAULT_COMPACT_MAX_BYTES: usize = 3584;

/// Minimum allowed caller-specified `max_bytes` ceiling.
pub const MIN_COMPACT_MAX_BYTES: usize = 256;

/// Validate a project root candidate, refusing `$HOME` and filesystem roots
/// unless `allow_home_root` is explicitly true.
pub fn validate_project_root(
    root_path: &Path,
    allow_home_root: bool,
) -> Result<PathBuf, PraxisError> {
    root::validate_root_path(root_path, allow_home_root)
        .map_err(|err| PraxisError::new(ErrorCode::PathConfinement, err.to_string()))
}

/// Resolve `(cwd, git_root, validated_root)` for CLI commands honoring
/// `--project-root` and `--allow-home-root`.
pub fn resolve_cli_roots(
    project_root: Option<&Path>,
    allow_home_root: bool,
) -> Result<(PathBuf, Option<PathBuf>, PathBuf), PraxisError> {
    let cwd = std::env::current_dir()?;
    let base = match project_root {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => cwd.join(p),
        None => cwd.clone(),
    };
    let git_root = crate::git_util::repo_root(&base);
    let candidate = git_root.clone().unwrap_or(base);
    let root = validate_project_root(&candidate, allow_home_root)?;
    Ok((cwd, git_root, root))
}

/// Resolve and validate the effective MCP repository root, validating explicit
/// `project_root`, configured server `repo_root`, or fallback `current_dir()`.
/// Returns `(validated_root, overridden)` where `overridden == true` when an
/// explicit `project_root` argument superseded the server default.
pub fn resolve_mcp_root(
    configured: Option<&Path>,
    raw_arg: Option<&JsonValue>,
    allow_home_root: bool,
) -> Result<(PathBuf, bool), PraxisError> {
    if let Some(raw_val) = raw_arg {
        let Some(raw_root) = raw_val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(PraxisError::new(
                ErrorCode::UsageError,
                "project_root must be a non-empty string path",
            ));
        };
        let p = PathBuf::from(raw_root);
        let abs = if p.is_absolute() {
            p
        } else {
            std::env::current_dir()?.join(p)
        };
        let candidate = crate::git_util::repo_root(&abs).unwrap_or(abs);
        let valid = validate_project_root(&candidate, allow_home_root)?;
        return Ok((valid, true));
    }
    if let Some(existing) = configured {
        let valid = validate_project_root(existing, allow_home_root)?;
        return Ok((valid, false));
    }
    let cwd = std::env::current_dir()?;
    let candidate = crate::git_util::repo_root(&cwd).unwrap_or(cwd);
    let valid = validate_project_root(&candidate, allow_home_root)?;
    Ok((valid, false))
}

/// Build the readiness JSON envelope enriched with `tool`, 5-state `health`, and `project_root`.
pub fn ok_ready_envelope(
    repo_root: &Path,
    state: ReadyState,
    summary: String,
    fix: Option<String>,
    version: &str,
) -> JsonValue {
    let health = health_state_for_ready(state).as_str();
    JsonValue::object(vec![
        ("tool", JsonValue::Str("praxis".into())),
        ("ready", JsonValue::Bool(state.is_ready())),
        ("state", JsonValue::Str(state.as_str().into())),
        ("health", JsonValue::Str(health.into())),
        (
            "project_root",
            JsonValue::Str(repo_root.display().to_string()),
        ),
        ("summary", JsonValue::Str(summary)),
        ("fix", fix.map_or(JsonValue::Null, JsonValue::Str)),
        ("version", JsonValue::Str(version.into())),
    ])
}

/// Build the `ERROR` readiness JSON envelope when `repo_root` is refused.
pub fn refused_ready_envelope(repo_root: &Path, err: &PraxisError, version: &str) -> JsonValue {
    JsonValue::object(vec![
        ("tool", JsonValue::Str("praxis".into())),
        ("ready", JsonValue::Bool(false)),
        ("state", JsonValue::Str("error".into())),
        ("health", JsonValue::Str(HealthState::Error.as_str().into())),
        (
            "project_root",
            JsonValue::Str(repo_root.display().to_string()),
        ),
        ("summary", JsonValue::Str(err.message.clone())),
        (
            "fix",
            JsonValue::Str("pass --project-root <repo> (or --allow-home-root)".into()),
        ),
        ("version", JsonValue::Str(version.into())),
    ])
}

/// Map Praxis's store readiness state onto Velum v0.3.0's 5-state `HealthState`.
pub fn health_state_for_ready(state: ReadyState) -> HealthState {
    match state {
        ReadyState::Ready => HealthState::Ready,
        ReadyState::Missing | ReadyState::Empty => HealthState::ReadyEmpty,
        ReadyState::Damaged | ReadyState::ConstitutionTampered => HealthState::Error,
    }
}

/// Shape an MCP JSON response to stay within `max_bytes` (default 3584 B)
/// unless `verbose == true`.
pub fn shape_mcp_json(val: JsonValue, verbose: bool, max_bytes: Option<usize>) -> JsonValue {
    if verbose {
        return val;
    }
    let budget = max_bytes
        .map(|n| n.max(MIN_COMPACT_MAX_BYTES))
        .unwrap_or(DEFAULT_COMPACT_MAX_BYTES);
    if val.to_json_string().len() <= budget {
        return val;
    }
    let cfg = CompactConfig::compact(budget);
    compact::shape_json_object(val, &cfg).value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_fs_root_and_shapes_compact_with_verbose_opt_out() {
        let fs_root = if cfg!(windows) {
            PathBuf::from(r"C:\")
        } else {
            PathBuf::from("/")
        };
        assert!(validate_project_root(&fs_root, false).is_err());
        assert!(validate_project_root(&fs_root, true).is_ok());

        let items: Vec<JsonValue> = (0..120)
            .map(|i| JsonValue::Str(format!("lesson-{i:04}-payload-body-content-text")))
            .collect();
        let big = JsonValue::object(vec![("items", JsonValue::Array(items))]);
        assert!(big.to_json_string().len() > 2048);

        let compact = shape_mcp_json(big.clone(), false, Some(1024));
        assert!(compact.to_json_string().len() <= 1024);
        assert!(compact.get("truncated_count").is_some());

        let full = shape_mcp_json(big.clone(), true, Some(1024));
        assert_eq!(full, big);
    }
}
