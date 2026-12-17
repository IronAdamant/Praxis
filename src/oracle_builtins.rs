//! Built-in repository checks that inspect real repository files and diffs.
//!
//! Only checks that verify real properties of the target repository are shipped as built-ins;
//! checks that would pass regardless of repository contents are omitted.

use crate::schema::OraclePack;
use crate::velum::json::JsonValue;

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
