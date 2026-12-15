//! Built-in portable `OraclePack` catalog (§3.4).

use crate::schema::OraclePack;
use crate::velum::json::JsonValue;

const BUILTINS: &[&str] = &[
    r#"{
        "id": "orc_readonly_fs_diff_15300001",
        "version": 1,
        "kind": "builtin_invariant",
        "state": "active",
        "scope": "global",
        "os_support": ["macos", "linux", "windows"],
        "summary": "Verify read-only commands create zero files or directories in an untouched repo (#153).",
        "match": {
            "languages": ["rust", "python", "typescript", "javascript", "go"],
            "path_globs": [
                "src/*cli*.rs",
                "src/*mcp*.rs",
                "src/*store*.rs",
                "src/*select*.rs",
                "src/*doctor*.rs",
                "src/*test_plan*.rs"
            ],
            "risk_tiers": ["R1", "R2"]
        },
        "spec": {
            "probe_type": "readonly_fs_diff",
            "commands": [],
            "assert_zero_new_entries": true,
            "timeout_ms": 15000,
            "exact_contract_cover": false
        }
    }"#,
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
            "exact_contract_cover": true
        }
    }"#,
    r#"{
        "id": "orc_diff_suppression_scan_00000003",
        "version": 1,
        "kind": "builtin_invariant",
        "state": "active",
        "scope": "global",
        "os_support": ["macos", "linux", "windows"],
        "summary": "Fail on newly added lint, test, or secret-scanner bypass suppressions in git diff.",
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
        "id": "orc_path_confinement_probe_00000004",
        "version": 1,
        "kind": "contract_vector",
        "state": "active",
        "scope": "global",
        "os_support": ["macos", "linux", "windows"],
        "summary": "Verify traversal (../), symlink escape, Windows \\\\?\\, ::$DATA, trailing dot/space, reserved devices, and >=259-char path confinement.",
        "match": {
            "languages": ["rust", "python", "typescript", "go"],
            "path_globs": [
                "src/*path*.rs",
                "src/*store*.rs",
                "src/*fs*.rs",
                "src/*lock*.rs",
                "src/*mcp*.rs",
                "src/*oracle*.rs"
            ],
            "risk_tiers": ["R1", "R2"]
        },
        "spec": {
            "probe_type": "path_confinement_probe",
            "check_repo_paths": true,
            "exact_contract_cover": false
        }
    }"#,
    r#"{
        "id": "orc_probatio_fault_pack_00000005",
        "version": 1,
        "kind": "probatio_fault_pack",
        "state": "active",
        "scope": "global",
        "os_support": ["macos", "linux", "windows"],
        "summary": "Generate/export reusable parameterized JSON fault templates for probatio mutate patch --faults.",
        "match": {
            "languages": ["rust", "python", "typescript", "go"],
            "path_globs": [
                "src/**/*.rs",
                "src/**/*.py",
                "src/**/*.ts",
                "src/**/*.go"
            ],
            "risk_tiers": ["R1", "R2"]
        },
        "spec": {
            "probe_type": "probatio_fault_pack",
            "faults": [
                {
                    "id": "flip_guard_bool",
                    "kind": "boolean_negate",
                    "description": "Negate branch or validation guard"
                },
                {
                    "id": "boundary_shift",
                    "kind": "comparison_boundary",
                    "description": "Shift >= to > or <= to <"
                },
                {
                    "id": "swallow_error",
                    "kind": "error_swallow",
                    "description": "Replace error return with default Ok"
                }
            ],
            "exact_contract_cover": false
        }
    }"#,
    r#"{
        "id": "orc_chisel_always_run_00000006",
        "version": 1,
        "kind": "chisel_guard",
        "state": "active",
        "scope": "global",
        "os_support": ["macos", "linux", "windows"],
        "summary": "Generate/export reusable glob-to-guard-test mapping for AGENTS.md / Chisel.",
        "match": {
            "languages": ["rust", "python", "typescript", "go"],
            "path_globs": [
                "Cargo.toml",
                "Cargo.lock",
                "src/constitution*.rs",
                "src/path_norm*.rs",
                "src/mcp*.rs"
            ],
            "risk_tiers": ["R1", "R2"]
        },
        "spec": {
            "probe_type": "chisel_always_run",
            "rules": [
                {"glob": "Cargo.toml", "tests": ["tests/zero_deps.rs"]},
                {"glob": "Cargo.lock", "tests": ["tests/zero_deps.rs"]},
                {"glob": "src/constitution*.rs", "tests": ["tests/constitution_lock.rs"]},
                {"glob": "src/path_norm*.rs", "tests": ["tests/windows_paths.rs"]},
                {"glob": "src/mcp*.rs", "tests": ["tests/tool_budget.rs"]}
            ],
            "exact_contract_cover": false
        }
    }"#,
];

/// Return all 6 built-in portable `OraclePack` templates (§3.4) with canonical `sha256-c1` stamps.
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
