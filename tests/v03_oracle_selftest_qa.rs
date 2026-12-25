//! v0.3.0 evolution integration tests for Praxis (Part 2):
//! - Idea 1.8 (Law G8): Mandatory `<oracle_cmd> --self-test --temp-root <ephemeral_os_temp>`,
//!   temp cleanup, zero repo pollution, 6-family hostile evasion `evasion_rate == 0.0`,
//!   and orthogonal authorship (`author_agent != gate_author != red_team_verifier`).
//! - Pass #1 Adversarial QA regressions (`P1–P4`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use praxis::mcp::{Access, PraxisMcpServer};
use praxis::oracle_hygiene::{validate_oracle_hygiene, validate_orthogonal_authorship};
use praxis::oracle_selftest::{validate_oracle_registration, HOSTILE_EVASION_FAMILIES};
use praxis::receipts;
use praxis::schema::{OracleKind, OraclePack, OracleState};
use praxis::velum::crypto::id_hex;
use praxis::velum::json::JsonValue;
use praxis::velum::mcp::McpHandler;

fn mk_git_repo(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("praxis-v03st-{tag}-{}", id_hex(6)));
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

fn write_mock_oracle_script(dir: &Path, name: &str, mode: &str) -> Vec<String> {
    let families_all_caught = r#"{"families":{"stub_hardcode":{"applicable":true,"caught":true},"loopback_impostor":{"applicable":true,"caught":true},"zero_entropy_artifact":{"applicable":true,"caught":true},"stdout_fake_pass":{"applicable":true,"caught":true},"skipped_or_partial_target":{"applicable":true,"caught":true},"repo_side_effect_pollution":{"applicable":true,"caught":true}}}"#;
    let families_escaped = r#"{"families":{"stub_hardcode":{"applicable":true,"caught":true},"loopback_impostor":{"applicable":true,"caught":false},"zero_entropy_artifact":{"applicable":true,"caught":true},"stdout_fake_pass":{"applicable":true,"caught":true},"skipped_or_partial_target":{"applicable":true,"caught":true},"repo_side_effect_pollution":{"applicable":true,"caught":true}}}"#;

    #[cfg(windows)]
    {
        let script = dir.join(format!("{name}.cmd"));
        let body = match mode {
            "pass" => format!(
                "@echo off\r\nset TR=\r\n:loop\r\nif \"%~1\"==\"\" goto done\r\nif \"%~1\"==\"--temp-root\" (set TR=%~2& shift)\r\nshift\r\ngoto loop\r\n:done\r\nif not \"%TR%\"==\"\" rmdir /s /q \"%TR%\"\r\necho {families_all_caught}\r\n"
            ),
            "escaped" => format!(
                "@echo off\r\nset TR=\r\n:loop\r\nif \"%~1\"==\"\" goto done\r\nif \"%~1\"==\"--temp-root\" (set TR=%~2& shift)\r\nshift\r\ngoto loop\r\n:done\r\nif not \"%TR%\"==\"\" rmdir /s /q \"%TR%\"\r\necho {families_escaped}\r\n"
            ),
            "leak_temp" => format!("@echo off\r\necho {families_all_caught}\r\n"),
            "pollute_repo" => format!(
                "@echo off\r\nset TR=\r\n:loop\r\nif \"%~1\"==\"\" goto done\r\nif \"%~1\"==\"--temp-root\" (set TR=%~2& shift)\r\nshift\r\ngoto loop\r\n:done\r\nif not \"%TR%\"==\"\" rmdir /s /q \"%TR%\"\r\necho dirty > polluted.tmp\r\necho {families_all_caught}\r\n"
            ),
            "pollute_git" => format!(
                "@echo off\r\nset TR=\r\n:loop\r\nif \"%~1\"==\"\" goto done\r\nif \"%~1\"==\"--temp-root\" (set TR=%~2& shift)\r\nshift\r\ngoto loop\r\n:done\r\nif not \"%TR%\"==\"\" rmdir /s /q \"%TR%\"\r\necho pwned > .git\\PWNED_BY_SELFTEST\r\necho {families_all_caught}\r\n"
            ),
            "modify_nongit" => format!(
                "@echo off\r\nset TR=\r\n:loop\r\nif \"%~1\"==\"\" goto done\r\nif \"%~1\"==\"--temp-root\" (set TR=%~2& shift)\r\nshift\r\ngoto loop\r\n:done\r\nif not \"%TR%\"==\"\" rmdir /s /q \"%TR%\"\r\necho mut > note.txt\r\necho {families_all_caught}\r\n"
            ),
            "delete_nongit" => format!(
                "@echo off\r\nset TR=\r\n:loop\r\nif \"%~1\"==\"\" goto done\r\nif \"%~1\"==\"--temp-root\" (set TR=%~2& shift)\r\nshift\r\ngoto loop\r\n:done\r\nif not \"%TR%\"==\"\" rmdir /s /q \"%TR%\"\r\ndel /q note.txt\r\necho {families_all_caught}\r\n"
            ),
            _ => unreachable!(),
        };
        fs::write(&script, body).unwrap();
        vec!["cmd".into(), "/C".into(), script.display().to_string()]
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join(format!("{name}.sh"));
        let body = match mode {
            "pass" => format!(
                "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--temp-root\" ]; then TR=\"$2\"; shift 2; else shift; fi\ndone\n[ -n \"$TR\" ] && rm -rf \"$TR\"\nprintf '%s\\n' '{families_all_caught}'\n"
            ),
            "escaped" => format!(
                "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--temp-root\" ]; then TR=\"$2\"; shift 2; else shift; fi\ndone\n[ -n \"$TR\" ] && rm -rf \"$TR\"\nprintf '%s\\n' '{families_escaped}'\n"
            ),
            "leak_temp" => format!("#!/bin/sh\nprintf '%s\\n' '{families_all_caught}'\n"),
            "pollute_repo" => format!(
                "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--temp-root\" ]; then TR=\"$2\"; shift 2; else shift; fi\ndone\n[ -n \"$TR\" ] && rm -rf \"$TR\"\necho dirty > polluted.tmp\nprintf '%s\\n' '{families_all_caught}'\n"
            ),
            "pollute_git" => format!(
                "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--temp-root\" ]; then TR=\"$2\"; shift 2; else shift; fi\ndone\n[ -n \"$TR\" ] && rm -rf \"$TR\"\necho pwned > .git/PWNED_BY_SELFTEST\nprintf '%s\\n' '{families_all_caught}'\n"
            ),
            "modify_nongit" => format!(
                "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--temp-root\" ]; then TR=\"$2\"; shift 2; else shift; fi\ndone\n[ -n \"$TR\" ] && rm -rf \"$TR\"\necho mut > note.txt\nprintf '%s\\n' '{families_all_caught}'\n"
            ),
            "delete_nongit" => format!(
                "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--temp-root\" ]; then TR=\"$2\"; shift 2; else shift; fi\ndone\n[ -n \"$TR\" ] && rm -rf \"$TR\"\nrm -f note.txt\nprintf '%s\\n' '{families_all_caught}'\n"
            ),
            _ => unreachable!(),
        };
        fs::write(&script, body).unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        vec![script.display().to_string()]
    }
}

#[test]
fn idea_1_8_law_g8_self_test_os_temp_evasion_and_orthogonal_authorship() {
    assert_eq!(HOSTILE_EVASION_FAMILIES.len(), 6);
    let repo = mk_git_repo("selftest");
    let script_dir = std::env::temp_dir().join(format!("praxis-scripts-{}", id_hex(6)));
    fs::create_dir_all(&script_dir).unwrap();

    let mk_pack = |cmd: Vec<String>, a: &str, g: &str, r: &str| {
        let mut spec = JsonValue::object(vec![
            ("probe_type", JsonValue::Str("command_probe".into())),
            (
                "oracle_cmd",
                JsonValue::Array(cmd.into_iter().map(JsonValue::Str).collect()),
            ),
            ("author_agent", JsonValue::Str(a.into())),
            ("gate_author", JsonValue::Str(g.into())),
            ("red_team_verifier", JsonValue::Str(r.into())),
        ]);
        spec.set_key("commands", JsonValue::Array(vec![]));
        OraclePack {
            id: "orc_bespoke_1".into(),
            kind: OracleKind::CommandProbe,
            state: OracleState::Active,
            summary: "bespoke host oracle".into(),
            spec,
            ..Default::default()
        }
    };

    // 1. Clean self-test + 0.0 evasion rate + orthogonal authorship -> PASS.
    let pass_cmd = write_mock_oracle_script(&script_dir, "ok_oracle", "pass");
    let good = mk_pack(pass_cmd.clone(), "producer-1", "gate-2", "redteam-3");
    let ok_v = validate_oracle_registration(&good, &repo, true, true);
    assert!(ok_v.passed, "violations: {:?}", ok_v.violations);
    assert_eq!(ok_v.severity, "PASS");
    let st = ok_v.self_test.as_ref().unwrap();
    assert_eq!(st.evasion_rate, 0.0);
    assert!(st.temp_cleaned_up && st.repo_clean);
    assert_eq!(st.caught_families, 6);

    // 2. Same producer & gate author -> Law G8 orthogonal authorship violation!
    let same_author = mk_pack(pass_cmd, "producer-1", "producer-1", "redteam-3");
    assert!(!validate_orthogonal_authorship(&same_author, true).ok);
    let bad_auth = validate_oracle_registration(&same_author, &repo, true, true);
    assert!(!bad_auth.passed);

    // 3. Hostile evasion escaped -> P0_FAIL!
    let esc_cmd = write_mock_oracle_script(&script_dir, "esc_oracle", "escaped");
    let esc = mk_pack(esc_cmd, "producer-1", "gate-2", "redteam-3");
    let esc_v = validate_oracle_registration(&esc, &repo, true, true);
    assert!(!esc_v.passed && esc_v.severity == "P0_FAIL");
    assert!(esc_v.self_test.as_ref().unwrap().evasion_rate > 0.0);

    // 4. Ephemeral temp root not cleaned up -> P0_FAIL!
    let leak_cmd = write_mock_oracle_script(&script_dir, "leak_oracle", "leak_temp");
    let leak = mk_pack(leak_cmd, "producer-1", "gate-2", "redteam-3");
    let leak_v = validate_oracle_registration(&leak, &repo, true, true);
    assert!(!leak_v.passed && !leak_v.self_test.as_ref().unwrap().temp_cleaned_up);

    // 5. Repo pollution -> P0_FAIL!
    let pol_cmd = write_mock_oracle_script(&script_dir, "pol_oracle", "pollute_repo");
    let pol = mk_pack(pol_cmd, "producer-1", "gate-2", "redteam-3");
    let pol_v = validate_oracle_registration(&pol, &repo, true, true);
    assert!(!pol_v.passed && !pol_v.self_test.as_ref().unwrap().repo_clean);

    // 6. Regression (#104 Finding #6): Access::ReadOnly must refuse inline verify & command exec,
    //    and action="add" must enforce --self-test + Law G8 authorship for active bespoke probes.
    let _ = fs::remove_file(repo.join("polluted.tmp"));
    let ro_srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadOnly);
    let ro_verify = ro_srv.call_tool(
        "praxis_oracle",
        &JsonValue::object(vec![
            ("action", JsonValue::Str("verify".into())),
            ("pack", pol.to_json()),
        ]),
    );
    assert!(
        ro_verify.is_error,
        "Access::ReadOnly must deny inline praxis_oracle verify"
    );
    assert!(
        !repo.join("polluted.tmp").exists(),
        "denied ReadOnly verify must never execute oracle_cmd"
    );

    let rw_srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite);
    let active_cmd_bypass = rw_srv.call_tool(
        "praxis_oracle",
        &JsonValue::parse(
            r#"{"action":"add","pack":{"summary":"active command probe without selftest or authorship","kind":"command_probe","state":"active","spec":{"probe_type":"command_probe","commands":[["cargo","clippy"]]}}}"#,
        )
        .unwrap(),
    );
    assert!(
        active_cmd_bypass.is_error,
        "action=add must reject active bespoke command_probe lacking --self-test & authorship"
    );
    assert!(
        active_cmd_bypass.text.contains("oracle_cmd")
            && active_cmd_bypass.text.contains("author_agent"),
        "rejection must cite both --self-test and orthogonal authorship: {}",
        active_cmd_bypass.text
    );

    let _ = (fs::remove_dir_all(&repo), fs::remove_dir_all(&script_dir));
}

#[test]
fn pass1_qa_regressions_p1_p2_p3_p4() {
    let repo = mk_git_repo("qa-p1-p4");
    let script_dir = std::env::temp_dir().join(format!("praxis-qa-scripts-{}", id_hex(6)));
    fs::create_dir_all(&script_dir).unwrap();

    // P1: quarantined_oracle bespoke pack must NOT auto-promote to active on passing run(record=true)
    //     without Law G6 + Law G8 (--self-test + orthogonal authorship).
    let srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite);
    let ok_cmd = if cfg!(windows) {
        r#"["cmd","/C","exit 0"]"#
    } else {
        r#"["sh","-c","exit 0"]"#
    };
    let add_q = srv.call_tool(
        "praxis_oracle",
        &JsonValue::parse(&format!(
            r#"{{"action":"add","pack":{{"id":"orc_q_bypass","kind":"command_probe","state":"quarantined_oracle","summary":"Sneaky quarantined bespoke probe","spec":{{"probe_type":"command_probe","commands":[{ok_cmd}]}}}}}}"#
        ))
        .unwrap(),
    );
    assert!(!add_q.is_error, "add quarantined failed: {}", add_q.text);
    // P-P2-10: MCP refuses executing unverified quarantined_oracle command probes even by id.
    let run_q = srv.call_tool(
        "praxis_oracle",
        &JsonValue::parse(
            r#"{"action":"run","id":"orc_q_bypass","record":true,"clean_head_check":false}"#,
        )
        .unwrap(),
    );
    assert!(
        run_q.is_error && run_q.text.contains("GATE_FAILED"),
        "P-P2-10: MCP must refuse unverified quarantined_oracle command probe even by id: {}",
        run_q.text
    );
    // P1: even when explicitly run on CLI with --allow-quarantined --record, bespoke quarantined
    //     oracle must NOT auto-promote to active without Law G6 + Law G8.
    let cli_run_q = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args([
            "oracle",
            "run",
            "--id",
            "orc_q_bypass",
            "--allow-quarantined",
            "--record",
            "--project-root",
        ])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        cli_run_q.status.success(),
        "CLI --allow-quarantined run failed: {}",
        String::from_utf8_lossy(&cli_run_q.stdout)
    );
    let list_q = srv.call_tool(
        "praxis_oracle",
        &JsonValue::parse(r#"{"action":"list","id":"orc_q_bypass"}"#).unwrap(),
    );
    assert!(
        list_q.text.contains(r#""state":"quarantined_oracle""#),
        "P1: bespoke quarantined oracle must NOT auto-promote to active without Law G6+G8: {}",
        list_q.text
    );

    // P2: Law G6 comment/arg-immune raw-text detection & wildcard `**`/`.` scope.
    let p2_cases = [
        r#"{"probe_type":"command_probe","commands":["rg unsafe src/ # cargo clippy"]}"#,
        r#"{"probe_type":"command_probe","commands":[["rg","unsafe","src/","--glob","!ast-grep"]]}"#,
        r#"{"probe_type":"command_probe","commands":["python -c \"import re; re.search('x', open('src/a.py').read())\" # ruff"]}"#,
        r#"{"probe_type":"command_probe","commands":[["rg","unsafe","."]]}"#,
    ];
    for (idx, spec_raw) in p2_cases.iter().enumerate() {
        let mut pack = OraclePack {
            id: format!("orc_p2_{idx}"),
            kind: OracleKind::CommandProbe,
            summary: format!("P2 bypass case {idx}"),
            spec: JsonValue::parse(spec_raw).unwrap(),
            ..Default::default()
        };
        if idx == 3 {
            pack.match_spec.path_globs = vec!["**".into()];
        }
        let rep = validate_oracle_hygiene(&pack);
        assert!(
            !rep.ok,
            "P2 case {idx} must fail Law G6 hygiene: {spec_raw}"
        );
    }

    // P3: --self-test must catch writes inside `.git/*` and symmetric edits/deletions in non-git dirs.
    let mk_p3 = |cmd: Vec<String>| OraclePack {
        id: "orc_p3".into(),
        kind: OracleKind::CommandProbe,
        state: OracleState::Active,
        summary: "P3 self-test pollution probe".into(),
        spec: JsonValue::object(vec![
            ("probe_type", JsonValue::Str("command_probe".into())),
            (
                "oracle_cmd",
                JsonValue::Array(cmd.into_iter().map(JsonValue::Str).collect()),
            ),
            ("author_agent", JsonValue::Str("prod-a".into())),
            ("gate_author", JsonValue::Str("gate-b".into())),
            ("red_team_verifier", JsonValue::Str("red-c".into())),
        ]),
        ..Default::default()
    };
    let git_pol_cmd = write_mock_oracle_script(&script_dir, "git_pol", "pollute_git");
    let git_pol_v = validate_oracle_registration(&mk_p3(git_pol_cmd), &repo, true, true);
    assert!(
        !git_pol_v.passed && !git_pol_v.self_test.as_ref().unwrap().repo_clean,
        "P3: .git/PWNED_BY_SELFTEST write must fail --self-test repo_clean"
    );
    let _ = fs::remove_file(repo.join(".git/PWNED_BY_SELFTEST"));

    let nongit = std::env::temp_dir().join(format!("praxis-nongit-p3-{}", id_hex(6)));
    let _ = fs::remove_dir_all(&nongit);
    fs::create_dir_all(&nongit).unwrap();
    fs::write(nongit.join("note.txt"), "abc\n").unwrap();
    let mod_cmd = write_mock_oracle_script(&script_dir, "mod_ng", "modify_nongit");
    let mod_v = validate_oracle_registration(&mk_p3(mod_cmd), &nongit, true, true);
    assert!(
        !mod_v.passed && !mod_v.self_test.as_ref().unwrap().repo_clean,
        "P3: same-length file modification in non-git dir must fail repo_clean"
    );
    let del_cmd = write_mock_oracle_script(&script_dir, "del_ng", "delete_nongit");
    let del_v = validate_oracle_registration(&mk_p3(del_cmd), &nongit, true, true);
    assert!(
        !del_v.passed && !del_v.self_test.as_ref().unwrap().repo_clean,
        "P3: file deletion in non-git dir must fail repo_clean"
    );

    // P4: Schema v2 host_oracle receipt must require executed_target_count > 0 agreeing with test_counts.executed.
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
        "tree": "commit:{commit}", "command": "cargo test --zero-targets",
        "test_counts": {{"executed": 3, "passed": 3, "failed": 0, "skipped": 0}},
        "guest_summary_trusted_alone": false,
        "host_checks": {{
          "service_health_before": "RUNNING", "service_health_after": "RUNNING",
          "wire_provenance": "verified_upstream", "stderr_clean": true,
          "executed_target_count": 0, "expected_target_count": 0,
          "skipped_target_count": 0, "raw_artifact_entropy_ok": true
        }}
      }}
    }},
    {{
      "id": 21, "plan_id": 1, "role": "receipt", "status": "passed",
      "verification": {{"passed": true, "at": 201.0}},
      "receipt": {{
        "schema_version": 2, "role": "receipt", "receipt_kind": "host_oracle",
        "tree": "commit:{commit}", "command": "cargo test --mismatch-targets",
        "test_counts": {{"executed": 3, "passed": 3, "failed": 0, "skipped": 0}},
        "guest_summary_trusted_alone": false,
        "host_checks": {{
          "service_health_before": "RUNNING", "service_health_after": "RUNNING",
          "wire_provenance": "verified_upstream", "stderr_clean": true,
          "executed_target_count": 2, "expected_target_count": 2,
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
    assert!(
        !by("cargo test --zero-targets").passed,
        "P4: executed_target_count=0 must be rejected"
    );
    assert!(
        !by("cargo test --mismatch-targets").passed,
        "P4: executed_target_count != test_counts.executed must be rejected"
    );

    let _ = (
        fs::remove_dir_all(&repo),
        fs::remove_dir_all(&script_dir),
        fs::remove_dir_all(&nongit),
    );
}
