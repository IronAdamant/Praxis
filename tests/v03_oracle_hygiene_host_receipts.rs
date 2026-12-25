//! v0.3.0 evolution integration tests for Praxis (Part 1):
//! - Idea 1.7 (Law G6): Oracle hygiene validation flagging raw-text grep/rg/regex
//!   positive structural checks over source code unless using `chisel check-presence
//!   --mode code-only`, `ast-grep`, or a compiler AST/linter.
//! - Idea 1.8 (Law G7): Schema v2 `host_oracle` receipt ingestion rejecting
//!   `guest_summary_trusted_alone: true` or failed `host_checks`.
//! - Built-in `bilanx_replay` oracle pack for Phase 5.
//! - Shared Standalone Conventions: `$HOME` refusal, compact default + `verbose: true`,
//!   and 5-state `health` in `praxis ready --json`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use praxis::mcp::{Access, PraxisMcpServer};
use praxis::oracle::{builtin_oracle_packs, run_oracle};
use praxis::oracle_hygiene::validate_oracle_hygiene;
use praxis::receipts;
use praxis::schema::{OracleKind, OraclePack};
use praxis::velum::crypto::id_hex;
use praxis::velum::json::JsonValue;
use praxis::velum::mcp::McpHandler;

fn mk_git_repo(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("praxis-v03-{tag}-{}", id_hex(6)));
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

#[test]
fn idea_1_7_law_g6_oracle_hygiene_flags_raw_regex_and_allows_ast_tools() {
    let bad_rg = OraclePack {
        id: "orc_bad_rg".into(),
        kind: OracleKind::CommandProbe,
        summary: "grep source for pub fn".into(),
        spec: JsonValue::parse(
            r#"{"probe_type":"command_probe","commands":[["rg","pub fn","src/"]]}"#,
        )
        .unwrap(),
        ..Default::default()
    };
    let rep_bad = validate_oracle_hygiene(&bad_rg);
    assert!(!rep_bad.ok, "raw rg positive check must fail Law G6");
    assert_eq!(rep_bad.law, "G6");

    let ok_chisel = OraclePack {
        id: "orc_chisel_ok".into(),
        kind: OracleKind::CommandProbe,
        summary: "code-only presence check".into(),
        spec: JsonValue::parse(
            r#"{"probe_type":"command_probe","commands":[["chisel","check-presence","--mode","code-only","src/lib.rs"]]}"#,
        )
        .unwrap(),
        ..Default::default()
    };
    assert!(validate_oracle_hygiene(&ok_chisel).ok);

    let ok_ast_grep = OraclePack {
        id: "orc_ast_grep_ok".into(),
        kind: OracleKind::CommandProbe,
        summary: "ast-grep structural check".into(),
        spec: JsonValue::parse(
            r#"{"probe_type":"command_probe","commands":[["ast-grep","--pattern","fn $F()","src/"]]}"#,
        )
        .unwrap(),
        ..Default::default()
    };
    assert!(validate_oracle_hygiene(&ok_ast_grep).ok);

    // Regression (#104 Finding #8): raw `rg` cannot hide behind a sibling AST command or `check_kind`.
    let hidden_rg = OraclePack {
        id: "orc_hidden_rg".into(),
        kind: OracleKind::CommandProbe,
        summary: "sibling ast bypass attempt".into(),
        spec: JsonValue::parse(
            r#"{"probe_type":"command_probe","commands":[["rg","pub fn","src/"],["cargo","clippy"]]}"#,
        )
        .unwrap(),
        ..Default::default()
    };
    assert!(
        !validate_oracle_hygiene(&hidden_rg).ok,
        "raw rg paired with sibling AST command must fail Law G6"
    );

    let fake_neg_kind = OraclePack {
        id: "orc_fake_neg_kind".into(),
        kind: OracleKind::CommandProbe,
        summary: "unverified check_kind bypass attempt".into(),
        spec: JsonValue::parse(
            r#"{"probe_type":"command_probe","check_kind":"negative_suppression_only","commands":[["rg","pub fn","src/"]]}"#,
        )
        .unwrap(),
        ..Default::default()
    };
    assert!(
        !validate_oracle_hygiene(&fake_neg_kind).ok,
        "raw rg cannot bypass Law G6 via unverified check_kind"
    );
}

#[test]
fn idea_1_8_receipt_v2_ingestion_bilanx_pack_and_standalone_conventions() {
    let repo = mk_git_repo("receipts-v2");
    let (commit, tree) = git_head(&repo);
    let trammel_dir = repo.join(".trammel");
    fs::create_dir_all(&trammel_dir).unwrap();

    // Write 3 Schema v2 receipts: 1 valid host_oracle, 1 guest_summary_trusted_alone=true, 1 DOWN host check.
    let store_json = format!(
        r#"{{
  "schema_version": 4,
  "plans": [{{"id":1,"kind":"receipts"}}],
  "steps": [
    {{
      "id": 10, "plan_id": 1, "role": "receipt", "status": "passed",
      "verification": {{"passed": true, "at": 100.0}},
      "receipt": {{
        "schema_version": 2, "role": "receipt", "receipt_kind": "host_oracle",
        "tree": "commit:{commit}", "command": "cargo test --ok",
        "test_counts": {{"executed": 3, "passed": 3, "failed": 0, "skipped": 0}},
        "guest_summary_trusted_alone": false,
        "host_checks": {{
          "service_health_before": "RUNNING", "service_health_after": "RUNNING",
          "wire_provenance": "verified_upstream", "stderr_clean": true,
          "executed_target_count": 3, "expected_target_count": 3,
          "skipped_target_count": 0, "raw_artifact_entropy_ok": true
        }}
      }}
    }},
    {{
      "id": 11, "plan_id": 1, "role": "receipt", "status": "passed",
      "verification": {{"passed": true, "at": 101.0}},
      "receipt": {{
        "schema_version": 2, "role": "receipt", "receipt_kind": "host_oracle",
        "tree": "commit:{commit}", "command": "cargo test --guest-only",
        "test_counts": {{"executed": 3, "passed": 3, "failed": 0, "skipped": 0}},
        "guest_summary_trusted_alone": true,
        "host_checks": {{
          "service_health_before": "RUNNING", "service_health_after": "RUNNING",
          "wire_provenance": "verified_upstream", "stderr_clean": true,
          "executed_target_count": 3, "expected_target_count": 3,
          "skipped_target_count": 0, "raw_artifact_entropy_ok": true
        }}
      }}
    }},
    {{
      "id": 12, "plan_id": 1, "role": "receipt", "status": "passed",
      "verification": {{"passed": true, "at": 102.0}},
      "receipt": {{
        "schema_version": 2, "role": "receipt", "receipt_kind": "host_oracle",
        "tree": "commit:{commit}", "command": "cargo test --down",
        "test_counts": {{"executed": 3, "passed": 3, "failed": 0, "skipped": 0}},
        "guest_summary_trusted_alone": false,
        "host_checks": {{
          "service_health_before": "RUNNING", "service_health_after": "DOWN",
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
    let by = |cmd: &str| evs.iter().find(|e| e.command == cmd).unwrap();
    assert!(by("cargo test --ok").passed);
    assert!(!by("cargo test --guest-only").passed);
    assert!(!by("cargo test --down").passed);

    // Built-in bilanx_replay oracle pack exists & fails closed on regression row.
    let bilanx = builtin_oracle_packs()
        .into_iter()
        .find(|p| p.id == "orc_bilanx_replay_00000004")
        .expect("bilanx_replay builtin must exist");
    assert!(run_oracle(&bilanx, &repo, false).passed);
    fs::create_dir_all(repo.join(".bilanx")).unwrap();
    fs::write(
        repo.join(".bilanx/replay.jsonl"),
        "{\"case_id\":\"c1\",\"passed\":false,\"regression\":true}\n",
    )
    .unwrap();
    assert!(!run_oracle(&bilanx, &repo, false).passed);

    // Shared Standalone Conventions: ready --json 5-state health + $HOME/fs-root refusal.
    let bin = env!("CARGO_BIN_EXE_praxis");
    let r_empty = Command::new(bin)
        .args(["ready", "--json", "--project-root"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(r_empty.status.success());
    let doc = JsonValue::parse(&String::from_utf8_lossy(&r_empty.stdout)).unwrap();
    assert_eq!(
        doc.get("health").and_then(JsonValue::as_str),
        Some("READY_EMPTY")
    );
    assert_eq!(doc.get("tool").and_then(JsonValue::as_str), Some("praxis"));
    let parsed_ok_env = praxis::velum::health::ReadyEnvelope::from_json(&doc)
        .expect("ready --json must parse as velum ReadyEnvelope");
    assert_eq!(parsed_ok_env.tool, "praxis");

    let fs_root = if cfg!(windows) { r"C:\" } else { "/" };
    let r_bad = Command::new(bin)
        .args(["ready", "--json", "--project-root", fs_root])
        .output()
        .unwrap();
    assert!(!r_bad.status.success());
    let err_doc = JsonValue::parse(&String::from_utf8_lossy(&r_bad.stdout)).unwrap();
    assert_eq!(
        err_doc.get("health").and_then(JsonValue::as_str),
        Some("ERROR")
    );
    assert_eq!(
        err_doc.get("tool").and_then(JsonValue::as_str),
        Some("praxis")
    );
    assert!(
        praxis::velum::health::ReadyEnvelope::from_json(&err_doc).is_ok(),
        "refused ready --json must parse as velum ReadyEnvelope"
    );

    // Regression (#104 Finding #7): MCP server without configured repo_root validates fallback CWD.
    let mcp_bin = env!("CARGO_BIN_EXE_praxis-mcp");
    let mut child = Command::new(mcp_bin)
        .current_dir(fs_root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"praxis_select","arguments":{{}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = child.wait_with_output().unwrap();
    let mcp_stdout = String::from_utf8_lossy(&mcp_out.stdout);
    assert!(
        mcp_stdout.contains(r#""isError":true"#) || mcp_stdout.contains(r#""error""#),
        "praxis-mcp with fallback CWD at fs root must refuse unvalidated root: {mcp_stdout}"
    );

    // MCP per-call project_root refusal on fs_root & empty string.
    let srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite);
    let refused = srv.call_tool(
        "praxis_select",
        &JsonValue::object(vec![("project_root", JsonValue::Str(fs_root.into()))]),
    );
    assert!(refused.is_error, "MCP must refuse filesystem root");
    let empty_refused = srv.call_tool(
        "praxis_select",
        &JsonValue::object(vec![("project_root", JsonValue::Str("   ".into()))]),
    );
    assert!(empty_refused.is_error, "MCP must refuse blank project_root");

    let _ = fs::remove_dir_all(&repo);
}
