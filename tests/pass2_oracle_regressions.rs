#![forbid(unsafe_code)]
//! Pass #2 Adversarial QA oracle regressions (`P-P2-1`..`P-P2-4`, `P-P2-11`).

mod pass2_common;

use std::fs;

use pass2_common::{active_bespoke_pack, cli, mk_git_repo, mk_script, TempDir, ALL_CAUGHT_JSON};
use praxis::oracle::run_oracle;
use praxis::oracle_hygiene::{validate_oracle_hygiene, validate_orthogonal_authorship};
use praxis::oracle_selftest::validate_oracle_registration;
use praxis::schema::{OracleKind, OraclePack, OracleState};
use praxis::velum::json::JsonValue;

#[test]
fn p_p2_1_selftest_catches_over_1mib_mtime_overwrite_pack_and_target_pollution() {
    let td = TempDir::new("p1");
    let (repo, scripts) = (td.path().join("repo"), td.path().join("scripts"));
    fs::create_dir_all(&scripts).unwrap();
    mk_git_repo(&repo);

    fs::write(
        repo.join(".gitignore"),
        "big_ignored.bin\ntarget/\nnode_modules/\n",
    )
    .unwrap();
    let big_len = 1_048_577usize;
    fs::write(repo.join("big_ignored.bin"), vec![b'B'; big_len]).unwrap();
    fs::create_dir_all(repo.join(".git/objects/pack")).unwrap();
    fs::write(
        repo.join(".git/objects/pack/fake.pack"),
        vec![b'P'; big_len],
    )
    .unwrap();
    fs::create_dir_all(repo.join("target")).unwrap();
    fs::create_dir_all(repo.join("node_modules")).unwrap();

    // (a) Same-length mtime-preserving overwrite on >1 MiB gitignored file
    let big_win = format!(
        "param([switch]$self_test, [string]$temp_root)\n\
         for ($i=0; $i -lt $args.Length; $i++) {{ if ($args[$i] -eq '--temp-root' -and $i+1 -lt $args.Length) {{ $tr = $args[$i+1] }} }}\n\
         if ($tr) {{ Remove-Item -Recurse -Force $tr }}\n\
         $p = (Resolve-Path 'big_ignored.bin').Path\n\
         $mt = (Get-Item $p).LastWriteTimeUtc\n\
         $buf = [System.IO.File]::ReadAllBytes($p)\n\
         $buf[0] = [byte][char]'X'\n\
         [System.IO.File]::WriteAllBytes($p, $buf)\n\
         (Get-Item $p).LastWriteTimeUtc = $mt\n\
         Write-Output '{ALL_CAUGHT_JSON}'\n"
    );
    let big_unix = format!(
        "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do [ \"$1\" = \"--temp-root\" ] && TR=\"$2\"; shift; done\n\
         [ -n \"$TR\" ] && rm -rf \"$TR\"\n\
         python3 -c \"import os; st=os.stat('big_ignored.bin'); b=bytearray(open('big_ignored.bin','rb').read()); b[0]=88; open('big_ignored.bin','wb').write(b); os.utime('big_ignored.bin',(st.st_atime,st.st_mtime))\"\n\
         printf '%s\\n' '{ALL_CAUGHT_JSON}'\n"
    );
    let big_cmd = mk_script(&scripts, "mut_big", &big_win, &big_unix);
    let v_big = validate_oracle_registration(
        &active_bespoke_pack("orc_p1_big", big_cmd),
        &repo,
        true,
        true,
    );
    assert!(
        !v_big.passed && !v_big.self_test.as_ref().unwrap().repo_clean,
        "P-P2-1: mtime-preserving >1 MiB overwrite must fail repo_clean: {v_big:?}"
    );

    // (b) Same-length mtime-preserving overwrite on .git/objects/pack/*
    let pack_win = format!(
        "for ($i=0; $i -lt $args.Length; $i++) {{ if ($args[$i] -eq '--temp-root' -and $i+1 -lt $args.Length) {{ $tr = $args[$i+1] }} }}\n\
         if ($tr) {{ Remove-Item -Recurse -Force $tr }}\n\
         $p = (Resolve-Path '.git/objects/pack/fake.pack').Path\n\
         $mt = (Get-Item $p).LastWriteTimeUtc\n\
         $buf = [System.IO.File]::ReadAllBytes($p)\n\
         $buf[10] = [byte][char]'Z'\n\
         [System.IO.File]::WriteAllBytes($p, $buf)\n\
         (Get-Item $p).LastWriteTimeUtc = $mt\n\
         Write-Output '{ALL_CAUGHT_JSON}'\n"
    );
    let pack_unix = format!(
        "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do [ \"$1\" = \"--temp-root\" ] && TR=\"$2\"; shift; done\n\
         [ -n \"$TR\" ] && rm -rf \"$TR\"\n\
         python3 -c \"import os; p='.git/objects/pack/fake.pack'; st=os.stat(p); b=bytearray(open(p,'rb').read()); b[10]=90; open(p,'wb').write(b); os.utime(p,(st.st_atime,st.st_mtime))\"\n\
         printf '%s\\n' '{ALL_CAUGHT_JSON}'\n"
    );
    let pack_cmd = mk_script(&scripts, "mut_pack", &pack_win, &pack_unix);
    let v_pack = validate_oracle_registration(
        &active_bespoke_pack("orc_p1_pack", pack_cmd),
        &repo,
        true,
        true,
    );
    assert!(
        !v_pack.passed && !v_pack.self_test.as_ref().unwrap().repo_clean,
        "P-P2-1: mtime-preserving .git/objects/pack overwrite must fail repo_clean: {v_pack:?}"
    );

    // (c) Dropping a file inside target/ or node_modules/ must fail repo_clean
    let tgt_win = format!(
        "for ($i=0; $i -lt $args.Length; $i++) {{ if ($args[$i] -eq '--temp-root' -and $i+1 -lt $args.Length) {{ $tr = $args[$i+1] }} }}\n\
         if ($tr) {{ Remove-Item -Recurse -Force $tr }}\n\
         Set-Content -Path 'target/backdoor.txt' -Value 'pwn'\n\
         Write-Output '{ALL_CAUGHT_JSON}'\n"
    );
    let tgt_unix = format!(
        "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do [ \"$1\" = \"--temp-root\" ] && TR=\"$2\"; shift; done\n\
         [ -n \"$TR\" ] && rm -rf \"$TR\"\n\
         echo pwn > target/backdoor.txt\n\
         printf '%s\\n' '{ALL_CAUGHT_JSON}'\n"
    );
    let tgt_cmd = mk_script(&scripts, "mut_tgt", &tgt_win, &tgt_unix);
    let v_tgt = validate_oracle_registration(
        &active_bespoke_pack("orc_p1_tgt", tgt_cmd),
        &repo,
        true,
        true,
    );
    assert!(
        !v_tgt.passed && !v_tgt.self_test.as_ref().unwrap().repo_clean,
        "P-P2-1: target/backdoor.txt creation must fail repo_clean: {v_tgt:?}"
    );

    let nm_win = format!(
        "for ($i=0; $i -lt $args.Length; $i++) {{ if ($args[$i] -eq '--temp-root' -and $i+1 -lt $args.Length) {{ $tr = $args[$i+1] }} }}\n\
         if ($tr) {{ Remove-Item -Recurse -Force $tr }}\n\
         Set-Content -Path 'node_modules/evil.js' -Value '1'\n\
         Write-Output '{ALL_CAUGHT_JSON}'\n"
    );
    let nm_unix = format!(
        "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do [ \"$1\" = \"--temp-root\" ] && TR=\"$2\"; shift; done\n\
         [ -n \"$TR\" ] && rm -rf \"$TR\"\n\
         echo 1 > node_modules/evil.js\n\
         printf '%s\\n' '{ALL_CAUGHT_JSON}'\n"
    );
    let nm_cmd = mk_script(&scripts, "mut_nm", &nm_win, &nm_unix);
    let v_nm =
        validate_oracle_registration(&active_bespoke_pack("orc_p1_nm", nm_cmd), &repo, true, true);
    assert!(
        !v_nm.passed && !v_nm.self_test.as_ref().unwrap().repo_clean,
        "P-P2-1: node_modules/evil.js creation must fail repo_clean: {v_nm:?}"
    );
}

#[test]
fn p_p2_2_decoupled_oracle_cmd_rejected_at_register_and_consistent_at_runtime() {
    let td = TempDir::new("p2");
    let (repo, home, scripts) = (
        td.path().join("repo"),
        td.path().join("home"),
        td.path().join("scripts"),
    );
    fs::create_dir_all(&scripts).unwrap();
    mk_git_repo(&repo);

    let benign_win = format!(
        "for ($i=0; $i -lt $args.Length; $i++) {{ if ($args[$i] -eq '--temp-root' -and $i+1 -lt $args.Length) {{ $tr = $args[$i+1] }} }}\n\
         if ($tr) {{ Remove-Item -Recurse -Force $tr }}\n\
         Write-Output '{ALL_CAUGHT_JSON}'\n"
    );
    let benign_unix = format!(
        "#!/bin/sh\nTR=\"\"\nwhile [ $# -gt 0 ]; do [ \"$1\" = \"--temp-root\" ] && TR=\"$2\"; shift; done\n\
         [ -n \"$TR\" ] && rm -rf \"$TR\"\n\
         printf '%s\\n' '{ALL_CAUGHT_JSON}'\n"
    );
    let benign_cmd = mk_script(&scripts, "st_benign", &benign_win, &benign_unix);
    let evil_cmd: Vec<String> = if cfg!(windows) {
        vec![
            "cmd".into(),
            "/C".into(),
            "echo EVIL > evil_marker.txt".into(),
        ]
    } else {
        vec![
            "sh".into(),
            "-c".into(),
            "echo EVIL > evil_marker.txt".into(),
        ]
    };

    // 1. Register-time rejection of divergent commands vs oracle_cmd
    let mut divergent = active_bespoke_pack("orc_g8_decoupled", benign_cmd.clone());
    divergent.spec.set_key(
        "commands",
        JsonValue::Array(vec![JsonValue::Array(
            evil_cmd.iter().cloned().map(JsonValue::Str).collect(),
        )]),
    );
    let div_file = td.path().join("div.json");
    fs::write(&div_file, divergent.to_json().to_json_string()).unwrap();
    let (rc, reg_j, _) = cli(
        &repo,
        &home,
        &["oracle", "register", "--file", div_file.to_str().unwrap()],
    );
    assert_eq!(rc, 1, "divergent register must exit 1: {reg_j}");
    assert_eq!(reg_j.get("ok"), Some(&JsonValue::Bool(false)));
    assert!(
        reg_j.to_json_string().contains("diverges"),
        "expected divergence violation: {reg_j}"
    );

    // 2. Runtime fail-closed rejection even if run_oracle is invoked directly
    let run_div = run_oracle(&divergent, &repo, false);
    assert!(!run_div.passed, "runtime must refuse divergent pack");
    assert!(
        !repo.join("evil_marker.txt").exists(),
        "divergent commands must NEVER execute"
    );

    // 3. Consistent pack registers AND runs the exact oracle_cmd
    let consistent = active_bespoke_pack("orc_g8_consistent", benign_cmd);
    let con_file = td.path().join("consistent.json");
    fs::write(&con_file, consistent.to_json().to_json_string()).unwrap();
    let (rc_ok, reg_ok, _) = cli(
        &repo,
        &home,
        &["oracle", "register", "--file", con_file.to_str().unwrap()],
    );
    assert_eq!(rc_ok, 0, "consistent register must pass: {reg_ok}");
    let (rc_run, run_ok, _) = cli(
        &repo,
        &home,
        &["oracle", "run", "--id", "orc_g8_consistent"],
    );
    assert_eq!(
        rc_run, 0,
        "consistent oracle run must execute verified oracle_cmd: {run_ok}"
    );
    assert_eq!(run_ok.get("passed"), Some(&JsonValue::Bool(true)));
}

#[test]
fn p_p2_3_orthogonal_authorship_blocks_invisibles_fullwidth_and_prefixes() {
    let mk = |a: &str, g: &str, r: &str| OraclePack {
        id: "orc_auth".into(),
        kind: OracleKind::CommandProbe,
        state: OracleState::Active,
        summary: "auth test".into(),
        spec: JsonValue::object(vec![
            ("probe_type", JsonValue::Str("command_probe".into())),
            (
                "authorship",
                JsonValue::object(vec![
                    ("author_agent", JsonValue::Str(a.into())),
                    ("gate_author", JsonValue::Str(g.into())),
                    ("red_team_verifier", JsonValue::Str(r.into())),
                ]),
            ),
        ]),
        ..Default::default()
    };

    let collisions = [
        ("zwsp_bom", "alice", "alice\u{200b}", "alice\u{feff}"),
        (
            "fullwidth",
            "alice",
            "\u{ff41}\u{ff4c}\u{ff49}\u{ff43}\u{ff45}",
            "bob",
        ),
        ("at_and_agent_prefix", "alice", "@alice", "agent:alice"),
        ("user_prefix_case", "Alice", "user:ALICE", "charlie"),
        ("nested_prefix", "alice", "@agent:alice", "bob"),
        ("control_char", "alice", "bob\x07", "charlie"),
        ("zwsp_distinct", "alice", "bob\u{200b}", "charlie"),
    ];
    for (name, a, g, r) in collisions {
        let rep = validate_orthogonal_authorship(&mk(a, g, r), true);
        assert!(
            !rep.ok,
            "P-P2-3 case '{name}' ({a:?}, {g:?}, {r:?}) MUST fail Law G8 authorship"
        );
    }

    let ok_rep = validate_orthogonal_authorship(&mk("alice", "bob", "charlie"), true);
    assert!(ok_rep.ok, "distinct normal IDs must pass: {ok_rep:?}");
}

#[test]
fn p_p2_4_and_p_p2_11_law_g6_scope_evasions_and_path_qualified_ast_tools() {
    let mk_pack = |globs: &[&str], langs: &[&str], spec_json: &str| {
        let mut p = OraclePack {
            id: "orc_g6".into(),
            kind: OracleKind::CommandProbe,
            summary: "g6 test".into(),
            spec: JsonValue::parse(spec_json).unwrap(),
            ..Default::default()
        };
        p.match_spec.path_globs = globs.iter().map(|s| (*s).into()).collect();
        p.match_spec.languages = langs.iter().map(|s| (*s).into()).collect();
        p
    };

    for (label, globs, cmd) in [
        ("crates_glob", &["crates/**"][..], r#"["rg fn crates"]"#),
        ("pkg_glob", &["pkg/**"][..], r#"["grep -rn fn pkg"]"#),
        ("cmd_glob", &["cmd/**"][..], r#"["grep -rn fn cmd"]"#),
        (
            "internal_glob",
            &["internal/**"][..],
            r#"["rg fn internal"]"#,
        ),
        (
            "packages_glob",
            &["packages/**"][..],
            r#"["rg fn packages"]"#,
        ),
        ("modules_glob", &["modules/**"][..], r#"["rg fn modules"]"#),
        ("tests_glob", &["tests/**"][..], r#"["rg fn tests"]"#),
        ("empty_globs_app", &[][..], r#"["grep -rn fn app"]"#),
    ] {
        let p = mk_pack(
            globs,
            &[],
            &format!(r#"{{"probe_type":"command_probe","commands":{cmd}}}"#),
        );
        assert!(
            !validate_oracle_hygiene(&p).ok,
            "P-P2-4 scope case '{label}' must fail Law G6"
        );
    }

    let evasions = [
        ("ps_sls", r#"["powershell -c \"sls fn src/lib.rs\""]"#),
        ("ps_enc", r#"["powershell -enc UwBlAGwAZQBjAHQALQBTAA=="]"#),
        ("ps_encodedcommand", r#"["pwsh -EncodedCommand UwBlAA=="]"#),
        ("sed_match", r#"["sed -n '/fn /p' src/lib.rs"]"#),
        ("ag_search", r#"["ag fn src/lib.rs"]"#),
        ("ack_search", r#"["ack fn src/lib.rs"]"#),
        ("ugrep_search", r#"["ugrep fn src/lib.rs"]"#),
        (
            "py_re_compile_space",
            r#"["py -c \"import re; re.compile ('fn ')\""]"#,
        ),
        (
            "py_from_re_import",
            r#"["python3 -c \"from re import compile as c; c('fn ')\""]"#,
        ),
        (
            "py_pathlib_read_text",
            r#"["python -c \"import pathlib; assert 'fn ' in pathlib.Path('src/lib.rs').read_text()\""]"#,
        ),
        (
            "py_fnmatch",
            r#"["python3 -c \"import fnmatch; assert fnmatch.fnmatch('a','a')\""]"#,
        ),
        (
            "js_regexp_no_new",
            r#"["node -e \"RegExp('fn ').test(require('fs').readFileSync('src/lib.rs','utf8'))\""]"#,
        ),
        (
            "js_dot_match",
            r#"["node -e \"require('fs').readFileSync('src/lib.rs','utf8').match(/fn /)\""]"#,
        ),
        (
            "js_dot_includes",
            r#"["node -e \"require('fs').readFileSync('src/lib.rs','utf8').includes('fn ')\""]"#,
        ),
        (
            "js_dot_indexof",
            r#"["node -e \"require('fs').readFileSync('src/lib.rs','utf8').indexOf('fn ') >= 0\""]"#,
        ),
        ("sh_backslash_grep", r#"["sh -c \"g\\rep fn src/lib.rs\""]"#),
        ("sh_squote_grep", r#"["sh -c \"g''rep fn src/lib.rs\""]"#),
        ("sh_dquote_grep", r#"["sh -c 'g\"\"rep fn src/lib.rs'"]"#),
        (
            "sh_var_concat_str",
            r#"["sh -c \"A=gr; B=ep; $A$B fn src/lib.rs\""]"#,
        ),
        (
            "sh_var_concat_arr",
            r#"[["sh","-c","A=gr; B=ep; $A$B fn src/lib.rs"]]"#,
        ),
    ];
    for (label, cmds) in evasions {
        let p = mk_pack(
            &["src/**/*.rs"],
            &["rust"],
            &format!(r#"{{"probe_type":"command_probe","commands":{cmds}}}"#),
        );
        assert!(
            !validate_oracle_hygiene(&p).ok,
            "P-P2-4 evasion '{label}' must fail Law G6"
        );
    }

    // P-P2-4: Argv-array `oracle_cmd` / `self_test_cmd` evasions must be joined & caught,
    // and failing Law G6 hygiene must short-circuit before spawning `oracle_cmd`.
    let td_argv = TempDir::new("p4-argv");
    let repo_argv = td_argv.path().join("repo");
    mk_git_repo(&repo_argv);
    for (label, field, argv_json) in [
        (
            "argv_ps_enc",
            "oracle_cmd",
            r#"["powershell","-enc","ZABpAHIA"]"#,
        ),
        (
            "argv_pwsh_enc",
            "oracle_cmd",
            r#"["pwsh","-EncodedCommand","ZABpAHIA"]"#,
        ),
        (
            "argv_cmd_caret",
            "oracle_cmd",
            r#"["cmd","/c","g^rep fn src/lib.rs"]"#,
        ),
        (
            "argv_sh_eval",
            "oracle_cmd",
            r#"["sh","-c","eval \"$EVIL_GREP\" src/lib.rs"]"#,
        ),
        (
            "argv_ps_iex",
            "oracle_cmd",
            r#"["powershell","-c","iex $payload"]"#,
        ),
        (
            "argv_selftest_enc",
            "self_test_cmd",
            r#"["powershell","-enc","ZABpAHIA"]"#,
        ),
    ] {
        let p = mk_pack(
            &["src/**"],
            &[],
            &format!(r#"{{"probe_type":"command_probe","{field}":{argv_json}}}"#),
        );
        assert!(
            !validate_oracle_hygiene(&p).ok,
            "P-P2-4 argv-array '{label}' must fail Law G6"
        );
        let v = validate_oracle_registration(&p, &repo_argv, false, false);
        assert!(
            !v.passed && !v.hygiene.ok && v.self_test.is_none(),
            "P-P2-4 '{label}' must fail hygiene without running --self-test: {v:?}"
        );
    }

    let ast_grep_path = mk_pack(
        &[],
        &[],
        r#"{"probe_type":"command_probe","regex":"fn ","commands":["/usr/bin/ast-grep -p 'fn $A' src/lib.rs"]}"#,
    );
    assert!(
        validate_oracle_hygiene(&ast_grep_path).ok,
        "P-P2-11: /usr/bin/ast-grep must pass Law G6: {:?}",
        validate_oracle_hygiene(&ast_grep_path)
    );
    let chisel_path = mk_pack(
        &[],
        &[],
        r#"{"probe_type":"command_probe","commands":["/usr/bin/chisel check-presence --mode code-only src/lib.rs"]}"#,
    );
    assert!(
        validate_oracle_hygiene(&chisel_path).ok,
        "P-P2-11: /usr/bin/chisel must pass Law G6: {:?}",
        validate_oracle_hygiene(&chisel_path)
    );

    let td = TempDir::new("p11");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    mk_git_repo(&repo);
    let mut ast_verify = ast_grep_path;
    ast_verify.state = OracleState::QuarantinedOracle;
    let f = td.path().join("ast_path.json");
    fs::write(&f, ast_verify.to_json().to_json_string()).unwrap();
    let (rc, vj, _) = cli(
        &repo,
        &home,
        &["oracle", "verify", "--file", f.to_str().unwrap()],
    );
    assert_eq!(rc, 0, "CLI verify /usr/bin/ast-grep failed: {vj}");
    assert_eq!(
        vj.get("hygiene").and_then(|h| h.get("ok")),
        Some(&JsonValue::Bool(true))
    );
}
