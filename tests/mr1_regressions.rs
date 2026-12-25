//! Regression tests for Meta-Adversarial Review #1 (`MR1-21`) in `Praxis`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use praxis::oracle_hygiene::validate_oracle_hygiene;
use praxis::receipts;
use praxis::schema::{OracleKind, OraclePack};
use praxis::velum::crypto::id_hex;
use praxis::velum::json::JsonValue;

fn mk_git_repo(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("praxis-mr1-{tag}-{}", id_hex(6)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("--no-optional-locks")
            .args(args)
            .current_dir(&dir)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=p",
        "-c",
        "user.email=p@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "init",
    ]);
    dir
}

fn git_head(dir: &Path) -> (String, String) {
    let run = |rev: &str| {
        let out = Command::new("git")
            .args(["--no-optional-locks", "rev-parse", rev])
            .current_dir(dir)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    (run("HEAD"), run("HEAD^{tree}"))
}

fn cmd_pack(id: &str, commands_json: &str) -> OraclePack {
    OraclePack {
        id: id.into(),
        kind: OracleKind::CommandProbe,
        summary: format!("MR1-21 test pack {id}"),
        spec: JsonValue::parse(&format!(
            r#"{{"probe_type":"command_probe","commands":{commands_json}}}"#
        ))
        .unwrap(),
        ..Default::default()
    }
}

#[test]
fn mr1_21_law_g6_rejects_re_compile_awk_perl_and_new_regexp() {
    let raw_search_cases = [
        (
            "py_re_compile",
            r#"[["python","-c","import re; re.compile('unsafe').search(open('src/a.rs').read())"]]"#,
        ),
        ("awk_direct", r#"[["awk","/unsafe/ {print}","src/a.rs"]]"#),
        ("gawk_direct", r#"[["gawk","/unsafe/","src/a.rs"]]"#),
        (
            "awk_abs_path",
            r#"[["/usr/bin/awk","/unsafe/","src/a.rs"]]"#,
        ),
        ("awk_exe", r#"[["awk.exe","/unsafe/","src/a.rs"]]"#),
        (
            "perl_oneliner",
            r#"[["perl","-ne","print if /unsafe/","src/a.rs"]]"#,
        ),
        (
            "perl_exe",
            r#"[["C:\\Strawberry\\perl\\bin\\perl.exe","-ne","print if /unsafe/","src/a.rs"]]"#,
        ),
        (
            "js_new_regexp",
            r#"[["node","-e","new RegExp('unsafe').test(require('fs').readFileSync('src/a.rs','utf8'))"]]"#,
        ),
        (
            "js_new_regexp_spaces",
            r#"[["node","-e","new   RegExp('unsafe').test(require('fs').readFileSync('src/a.rs','utf8'))"]]"#,
        ),
    ];

    for (name, cmds) in raw_search_cases {
        let pack = cmd_pack(name, cmds);
        let report = validate_oracle_hygiene(&pack);
        assert!(
            !report.ok,
            "Law G6 must reject {name} raw-text search bypass"
        );
        assert_eq!(report.law, "G6");
    }

    // Word-boundary check must not false-positive on unrelated words (`hawk`, `awkward`, `hyperloop`)
    // or sanctioned AST/code-only tooling.
    let safe_cases = [
        (
            "ast_grep_awkward_name",
            r#"[["ast-grep","--pattern","fn awkward_hawk()","src/"]]"#,
        ),
        (
            "chisel_code_only_hyperloop",
            r#"[["chisel","check-presence","--mode","code-only","src/hyperloop.rs"]]"#,
        ),
        ("cargo_clippy_hawk", r#"[["cargo","clippy","-p","hawk"]]"#),
    ];
    for (name, cmds) in safe_cases {
        let pack = cmd_pack(name, cmds);
        let report = validate_oracle_hygiene(&pack);
        assert!(
            report.ok,
            "Law G6 false-positived on safe AST pack {name}: {:?}",
            report.violations
        );
    }
}

#[test]
fn mr1_21_v2_host_oracle_enforces_exec_eq_exp_unconditionally() {
    let repo = mk_git_repo("exec-eq-exp");
    let (commit, tree) = git_head(&repo);
    let trammel_dir = repo.join(".trammel");
    fs::create_dir_all(&trammel_dir).unwrap();

    let store_json = format!(
        r#"{{
  "schema_version": 4,
  "plans": [{{"id":1,"kind":"receipts"}}],
  "steps": [
    {{
      "id": 20, "plan_id": 1, "role": "receipt", "status": "passed",
      "verification": {{"passed": true, "at": 200.0}},
      "receipt": {{
        "schema_version": 2, "role": "receipt", "receipt_kind": "host_oracle",
        "tree": "commit:{commit}", "command": "cargo test --forged-exp-zero",
        "test_counts": {{"executed": 3, "passed": 3, "failed": 0, "skipped": 0}},
        "guest_summary_trusted_alone": false,
        "host_checks": {{
          "service_health_before": "RUNNING", "service_health_after": "RUNNING",
          "wire_provenance": "verified_upstream", "stderr_clean": true,
          "executed_target_count": 3, "expected_target_count": 0,
          "skipped_target_count": 0, "raw_artifact_entropy_ok": true
        }}
      }}
    }},
    {{
      "id": 21, "plan_id": 1, "role": "receipt", "status": "passed",
      "verification": {{"passed": true, "at": 201.0}},
      "receipt": {{
        "schema_version": 2, "role": "receipt", "receipt_kind": "host_oracle",
        "tree": "commit:{commit}", "command": "cargo test --forged-exp-five",
        "test_counts": {{"executed": 3, "passed": 3, "failed": 0, "skipped": 0}},
        "guest_summary_trusted_alone": false,
        "host_checks": {{
          "service_health_before": "RUNNING", "service_health_after": "RUNNING",
          "wire_provenance": "verified_upstream", "stderr_clean": true,
          "executed_target_count": 3, "expected_target_count": 5,
          "skipped_target_count": 0, "raw_artifact_entropy_ok": true
        }}
      }}
    }},
    {{
      "id": 22, "plan_id": 1, "role": "receipt", "status": "passed",
      "verification": {{"passed": true, "at": 202.0}},
      "receipt": {{
        "schema_version": 2, "role": "receipt", "receipt_kind": "host_oracle",
        "tree": "commit:{commit}", "command": "cargo test --valid-exact",
        "test_counts": {{"executed": 3, "passed": 3, "failed": 0, "skipped": 0}},
        "guest_summary_trusted_alone": false,
        "host_checks": {{
          "service_health_before": "RUNNING", "service_health_after": "RUNNING",
          "wire_provenance": "verified_upstream", "stderr_clean": true,
          "executed_target_count": 3, "expected_target_count": 3,
          "skipped_target_count": 0, "raw_artifact_entropy_ok": true
        }}
      }}
    }}
  ]
}}"#
    );
    fs::write(trammel_dir.join("store"), store_json).unwrap();

    let evs = receipts::collect_in(&repo, &trammel_dir, &tree);
    let by = |cmd: &str| {
        evs.iter()
            .find(|e| e.command == cmd)
            .unwrap_or_else(|| panic!("missing receipt for {cmd}"))
    };

    let forged_zero = by("cargo test --forged-exp-zero");
    assert!(
        !forged_zero.passed,
        "expected_target_count=0 with executed_target_count=3 MUST fail closed"
    );
    assert_eq!(
        forged_zero.extra.get("host_oracle_rejected"),
        Some(&JsonValue::Bool(true))
    );

    let forged_five = by("cargo test --forged-exp-five");
    assert!(
        !forged_five.passed,
        "expected_target_count=5 with executed_target_count=3 MUST fail closed"
    );
    assert_eq!(
        forged_five.extra.get("host_oracle_rejected"),
        Some(&JsonValue::Bool(true))
    );

    let valid = by("cargo test --valid-exact");
    assert!(valid.passed, "matching exec==exp==3 receipt must pass");
    assert!(!valid.extra.contains_key("host_oracle_rejected"));

    let _ = fs::remove_dir_all(&repo);
}
