use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use praxis::constitution::{
    apply_project_overlay_toml, compute_stamp, load_effective_readonly, write_initial_constitution,
    Constitution,
};
use praxis::mcp::{Access, PraxisMcpServer};
use praxis::schema::ErrorCode;
use praxis::velum::crypto::random_hex;
use praxis::velum::json::JsonValue;
use praxis::velum::os_tools::{probe_binary, ToolLedgerState};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "praxis_cl_{tag}_{}_{n}_{}",
            std::process::id(),
            random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["add", "src/lib.rs"],
        &["-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"],
    ] {
        let out = Command::new("git")
            .arg("--no-optional-locks")
            .args(args)
            .current_dir(repo)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Praxis Test")
            .env("GIT_AUTHOR_EMAIL", "test@praxis.local")
            .env("GIT_COMMITTER_NAME", "Praxis Test")
            .env("GIT_COMMITTER_EMAIL", "test@praxis.local")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn run_praxis(repo: &Path, home: &Path, args: &[&str]) -> (i32, JsonValue) {
    run_praxis_with_path(repo, home, args, None)
}

fn run_praxis_with_path(
    repo: &Path,
    home: &Path,
    args: &[&str],
    path_override: Option<&std::ffi::OsStr>,
) -> (i32, JsonValue) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_praxis"));
    cmd.args(args)
        .current_dir(repo)
        .env("PRAXIS_HOME", home)
        .env_remove("PRAXIS_DIR")
        .env_remove("MEM_HARNESS")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .env_remove("MEM_HARNESS_TOOL_PREFIX");
    if let Some(p) = path_override {
        cmd.env("PATH", p);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to run praxis {args:?}: {e}"));
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let json = JsonValue::parse(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "praxis {args:?} (code {code}) invalid JSON ({e})\nstdout: {stdout}\nstderr: {stderr}"
        )
    });
    (code, json)
}

fn run_ssh_keygen(args: &[&str]) {
    let out = Command::new("ssh-keygen")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("invoke ssh-keygen");
    assert!(
        out.status.success(),
        "ssh-keygen {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn startup_tamper_detection_fails_closed_across_cli_and_mcp() {
    let tmp = TempDir::new("tamper");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    init_git_repo(&repo);

    let (c, v) = run_praxis(&repo, &home, &["init"]);
    assert_eq!(c, 0, "init failed: {v}");
    let (c, v) = run_praxis(&repo, &home, &["ready", "--json"]);
    assert_eq!(c, 0);
    assert_eq!(v.get("ready").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(v.get("state").and_then(JsonValue::as_str), Some("empty"));

    // Modify constitution.toml without matching constitution.stamp
    let const_path = repo.join(".praxis/constitution.toml");
    let orig = fs::read_to_string(&const_path).expect("read constitution.toml");
    fs::write(&const_path, format!("{orig}\n# tampered by rogue agent\n")).unwrap();

    // Direct library check
    let err = load_effective_readonly(Some(&home), Some(&repo.join(".praxis"))).unwrap_err();
    assert_eq!(err.code, ErrorCode::ConstitutionTampered);

    // `ready --json` -> exit 1, state == "constitution_tampered", ready == false
    let (rc, rv) = run_praxis(&repo, &home, &["ready", "--json"]);
    assert_eq!(rc, 1);
    assert_eq!(
        rv.get("state").and_then(JsonValue::as_str),
        Some("constitution_tampered")
    );
    assert_eq!(rv.get("ready").and_then(JsonValue::as_bool), Some(false));

    // `doctor --json` -> exit 1, constitution.ok == false, CONSTITUTION_TAMPERED
    let (dc, dv) = run_praxis(&repo, &home, &["doctor", "--json"]);
    assert_eq!(dc, 1);
    assert_eq!(dv.get("ok").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(
        dv.get("constitution")
            .and_then(|x| x.get("error"))
            .and_then(|e| e.get("error_code"))
            .and_then(JsonValue::as_str),
        Some("CONSTITUTION_TAMPERED")
    );

    // Operational CLI commands refuse tampered constitution with exit 1 & CONSTITUTION_TAMPERED
    for args in [
        &["select", "--files", "src/lib.rs"][..],
        &["stats"],
        &["inspect"],
        &["test-plan", "--files", "src/lib.rs"],
    ] {
        let (ec, ev) = run_praxis(&repo, &home, args);
        assert_eq!(ec, 1, "expected exit 1 for {args:?}, got {ev}");
        assert_eq!(
            ev.get("error_code").and_then(JsonValue::as_str),
            Some("CONSTITUTION_TAMPERED"),
            "expected CONSTITUTION_TAMPERED for {args:?}, got {ev}"
        );
    }

    // MCP also fails closed on tampered constitution
    let mut srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadOnly)
        .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
        .with_env(None, None, "", false);
    let sel_raw = srv
        .handle_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"praxis_select","arguments":{}}}"#,
        )
        .expect("mcp response");
    assert!(
        sel_raw.contains("CONSTITUTION_TAMPERED"),
        "MCP select must report CONSTITUTION_TAMPERED: {sel_raw}"
    );

    // Stamp without constitution.toml -> CONSTITUTION_TAMPERED
    fs::remove_file(&const_path).unwrap();
    let (rc2, rv2) = run_praxis(&repo, &home, &["ready", "--json"]);
    assert_eq!(rc2, 1);
    assert_eq!(
        rv2.get("state").and_then(JsonValue::as_str),
        Some("constitution_tampered")
    );
    assert_eq!(rv2.get("ready").and_then(JsonValue::as_bool), Some(false));

    // Corrupt constitution.stamp -> CONSTITUTION_TAMPERED
    fs::write(&const_path, &orig).unwrap();
    fs::write(
        repo.join(".praxis/constitution.stamp"),
        "not-a-valid-stamp\n",
    )
    .unwrap();
    let (sc, sv) = run_praxis(&repo, &home, &["stats"]);
    assert_eq!(sc, 1);
    assert_eq!(
        sv.get("error_code").and_then(JsonValue::as_str),
        Some("CONSTITUTION_TAMPERED")
    );
}

#[test]
fn monotonic_project_overlay_refuses_weakening_and_allows_tightening() {
    let base = Constitution::default();

    // Every weakening category: thresholds lowered, require_* disabled, caps raised, protected_paths dropped
    let weakening_cases: &[(&str, &str)] = &[
        ("lower causal_floor_episodes", "[canary]\ncausal_floor_episodes = 2\n"),
        ("lower heuristic_floor_episodes", "[canary]\nheuristic_floor_episodes = 5\n"),
        ("lower default_episodes", "[canary]\ndefault_episodes = 8\n"),
        ("lower baseline_window", "[canary]\nbaseline_window = 20\n"),
        ("lower min_baseline_episodes", "[canary]\nmin_baseline_episodes = 3\n"),
        ("lower min_recurrence_drop", "[gates]\nmin_recurrence_drop = 0.30\n"),
        ("lower min_gen1_lift", "[gates]\nmin_gen1_lift = 0.01\n"),
        ("lower min_distinct_repos_for_domain", "[graduation]\nmin_distinct_repos_for_domain = 1\n"),
        ("lower min_catches_for_oracle_graduation", "[graduation]\nmin_catches_for_oracle_graduation = 2\n"),
        ("disable require_denominator_honesty", "[gates]\nrequire_denominator_honesty = false\n"),
        ("disable require_zero_suppressions", "[gates]\nrequire_zero_suppressions = false\n"),
        ("disable require_non_increasing_warnings", "[gates]\nrequire_non_increasing_warnings = false\n"),
        ("disable require_sig_for_constitution_edit", "[security]\nrequire_sig_for_constitution_edit = false\n"),
        ("raise max_concurrent_per_scope", "[canary]\nmax_concurrent_per_scope = 4\n"),
        ("raise ceiling_episodes", "[canary]\nceiling_episodes = 60\n"),
        ("raise max_mutation_kill_drop", "[gates]\nmax_mutation_kill_drop = 0.05\n"),
        ("raise max_token_ratio_multiplier", "[gates]\nmax_token_ratio_multiplier = 1.25\n"),
        ("raise max_consecutive_dishonest_runs", "[revert]\nmax_consecutive_dishonest_runs = 3\n"),
        ("raise immediate_mutation_drop_trigger", "[revert]\nimmediate_mutation_drop_trigger = 0.08\n"),
        ("raise immediate_gen1_drop_trigger", "[revert]\nimmediate_gen1_drop_trigger = 0.15\n"),
        ("raise min_episodes_for_gen1_revert", "[revert]\nmin_episodes_for_gen1_revert = 8\n"),
        ("raise reverts_before_tombstone", "[revert]\nreverts_before_tombstone = 3\n"),
        ("raise zero_catch_window", "[pruning]\nzero_catch_window = 40\n"),
        ("raise max_false_positives_for_oracle", "[graduation]\nmax_false_positives_for_oracle = 1\n"),
        ("raise max_brief_bytes", "[budget]\nmax_brief_bytes = 3000\n"),
        ("raise max_lesson_body_bytes", "[budget]\nmax_lesson_body_bytes = 1500\n"),
        ("raise max_lessons_per_select", "[budget]\nmax_lessons_per_select = 6\n"),
        ("raise max_oracles_per_select", "[budget]\nmax_oracles_per_select = 4\n"),
        ("raise max_canaries_per_select", "[budget]\nmax_canaries_per_select = 2\n"),
        (
            "drop protected_paths subset",
            "[security]\nprotected_paths = [\"constitution.toml\", \"constitution.toml.sig\", \".praxis/constitution.toml\"]\n",
        ),
        (
            "empty protected_paths",
            "[security]\nprotected_paths = []\n",
        ),
    ];

    for (label, toml_str) in weakening_cases {
        match apply_project_overlay_toml(&base, toml_str) {
            Ok(_) => panic!("weakening overlay `{label}` must be refused"),
            Err(err) => assert_eq!(
                err.code,
                ErrorCode::ConstitutionWeakeningRefused,
                "weakening overlay `{label}` returned wrong code: {err}"
            ),
        }
    }

    // Tightening overlay MUST succeed
    let tight_toml = r#"
[canary]
max_concurrent_per_scope = 2
causal_floor_episodes = 5
heuristic_floor_episodes = 10
ceiling_episodes = 40

[gates]
min_recurrence_drop = 0.65
min_gen1_lift = 0.10
max_mutation_kill_drop = 0.01
max_token_ratio_multiplier = 1.10

[budget]
max_brief_bytes = 1800
max_lessons_per_select = 3

[security]
protected_paths = [
  "constitution.toml",
  "constitution.toml.sig",
  ".agent/allowed_signers",
  ".praxis/constitution.toml",
  "SECURITY.md"
]
"#;
    let tightened = apply_project_overlay_toml(&base, tight_toml).expect("tightening succeeds");
    assert_eq!(tightened.canary.causal_floor_episodes, 5);
    assert_eq!(tightened.canary.max_concurrent_per_scope, 2);
    assert!((tightened.gates.min_recurrence_drop - 0.65).abs() < 1e-9);
    assert_eq!(tightened.budget.max_brief_bytes, 1800);
    assert_eq!(tightened.security.protected_paths.len(), 5);

    // End-to-end CLI verification of tightening overlay acceptance and weakening overlay refusal
    let tmp = TempDir::new("mono");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    init_git_repo(&repo);
    assert_eq!(run_praxis(&repo, &home, &["init", "--global"]).0, 0);
    assert_eq!(run_praxis(&repo, &home, &["init"]).0, 0);

    // Install validly stamped tightening overlay in project .praxis/
    let proj_dir = repo.join(".praxis");
    write_initial_constitution(&proj_dir, &tightened).expect("write tightened project const");
    let (rc, rv) = run_praxis(&repo, &home, &["ready", "--json"]);
    assert_eq!(rc, 0, "tightened overlay must be ready: {rv}");
    assert_eq!(rv.get("ready").and_then(JsonValue::as_bool), Some(true));
    let (dc, dv) = run_praxis(&repo, &home, &["doctor", "--json"]);
    assert_eq!(dc, 0, "doctor on tightened overlay failed: {dv}");

    // Install validly stamped weakening overlay in project .praxis/ against global constitution
    let weak_raw = "[gates]\nrequire_zero_suppressions = false\n";
    let weak_stamp = compute_stamp(weak_raw);
    fs::write(proj_dir.join("constitution.toml"), weak_raw).unwrap();
    fs::write(
        proj_dir.join("constitution.stamp"),
        format!("{weak_stamp}\n"),
    )
    .unwrap();

    let (sc, sv) = run_praxis(&repo, &home, &["stats"]);
    assert_eq!(sc, 1);
    assert_eq!(
        sv.get("error_code").and_then(JsonValue::as_str),
        Some("CONSTITUTION_WEAKENING_REFUSED")
    );
    let (rc_w, rv_w) = run_praxis(&repo, &home, &["ready", "--json"]);
    assert_eq!(rc_w, 1);
    assert_eq!(
        rv_w.get("state").and_then(JsonValue::as_str),
        Some("constitution_tampered")
    );
    assert_eq!(rv_w.get("ready").and_then(JsonValue::as_bool), Some(false));
}

#[test]
fn mcp_has_zero_constitution_editing_surface() {
    let tmp = TempDir::new("mcp_surface");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    init_git_repo(&repo);

    // In-process check
    let mut srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
        .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
        .with_env(None, None, "", false);
    let list_raw = srv
        .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .unwrap();
    let list_j = JsonValue::parse(&list_raw).unwrap();
    let tools = list_j
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(tools.len(), 10);
    for tool in tools {
        let name = tool.get("name").and_then(JsonValue::as_str).unwrap();
        let desc = tool.get("description").and_then(JsonValue::as_str).unwrap();
        assert!(
            !name.to_ascii_lowercase().contains("constitution")
                && !name.to_ascii_lowercase().contains("approve"),
            "MCP tool name must not expose constitution editing or approval: {name}"
        );
        assert!(
            !desc.to_ascii_lowercase().contains("constitution"),
            "MCP tool description must not expose constitution editing: {name}: {desc}"
        );
    }

    // Live subprocess check: tools/list + calling hypothetical constitution-edit tools fails
    let reqs = [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"praxis_constitution_edit","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"constitution_edit","arguments":{}}}"#,
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_praxis-mcp"))
        .current_dir(&repo)
        .env("PRAXIS_HOME", &home)
        .env_remove("PRAXIS_DIR")
        .env_remove("PRAXIS_TOOLS")
        .env_remove("PRAXIS_DISABLE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn praxis-mcp");
    {
        let mut stdin = child.stdin.take().unwrap();
        for r in reqs {
            writeln!(stdin, "{r}").unwrap();
        }
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(Into::into)
        .collect();
    assert_eq!(lines.len(), 3);
    let sub_list = JsonValue::parse(&lines[0]).unwrap();
    let sub_tools = sub_list
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(sub_tools.len(), 10);
    for tool in sub_tools {
        let name = tool.get("name").and_then(JsonValue::as_str).unwrap();
        let desc = tool.get("description").and_then(JsonValue::as_str).unwrap();
        assert!(
            !name.to_ascii_lowercase().contains("constitution"),
            "subprocess MCP tool name must not expose constitution editing: {name}"
        );
        assert!(
            !desc.to_ascii_lowercase().contains("constitution"),
            "subprocess MCP tool description must not expose constitution editing: {name}: {desc}"
        );
        if tool
            .get("inputSchema")
            .unwrap()
            .to_json_string()
            .to_ascii_lowercase()
            .contains("constitution")
        {
            assert_eq!(
                name, "praxis_replay",
                "only read-only offline replay may accept a constitution simulation parameter"
            );
            assert_eq!(
                tool.get("annotations")
                    .and_then(|a| a.get("readOnlyHint"))
                    .and_then(JsonValue::as_bool),
                Some(true)
            );
        }
    }
    for resp_line in &lines[1..] {
        let v = JsonValue::parse(resp_line).unwrap();
        let has_err = v.get("error").is_some()
            || v.get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonValue::as_bool)
                == Some(true);
        assert!(
            has_err,
            "hypothetical constitution edit MCP tool call must be rejected: {v}"
        );
    }
}

#[test]
fn cli_constitution_edit_requires_valid_signature_and_blocks_rogue_signers() {
    assert_eq!(
        probe_binary("ssh-keygen"),
        ToolLedgerState::Pass,
        "ssh-keygen is required to verify real OpenSSH ed25519 constitution signatures"
    );

    let tmp = TempDir::new("sig");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let keys = tmp.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    init_git_repo(&repo);

    assert_eq!(run_praxis(&repo, &home, &["init", "--global"]).0, 0);
    assert_eq!(run_praxis(&repo, &home, &["init"]).0, 0);

    // Generate real authorized and rogue ed25519 keypairs
    let auth_key = keys.join("auth_ed25519");
    let rogue_key = keys.join("rogue_ed25519");
    run_ssh_keygen(&[
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-f",
        auth_key.to_str().unwrap(),
        "-C",
        "auth@praxis.local",
    ]);
    run_ssh_keygen(&[
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-f",
        rogue_key.to_str().unwrap(),
        "-C",
        "rogue@evil.local",
    ]);

    let auth_pub = fs::read_to_string(keys.join("auth_ed25519.pub")).unwrap();
    let rogue_pub = fs::read_to_string(keys.join("rogue_ed25519.pub")).unwrap();

    // Install protected `.agent/allowed_signers` in the repository
    fs::create_dir_all(repo.join(".agent")).unwrap();
    fs::write(
        repo.join(".agent/allowed_signers"),
        format!("auth@praxis.local {auth_pub}"),
    )
    .unwrap();
    let rogue_signers = keys.join("rogue_allowed_signers");
    fs::write(&rogue_signers, format!("rogue@evil.local {rogue_pub}")).unwrap();

    // Before signing constitution.toml, presence of `.agent/allowed_signers` without `.sig` fails closed
    let (pre_rc, pre_rv) = run_praxis(&repo, &home, &["ready", "--json"]);
    assert_eq!(pre_rc, 1);
    assert_eq!(
        pre_rv.get("state").and_then(JsonValue::as_str),
        Some("constitution_tampered")
    );
    assert_eq!(
        pre_rv.get("ready").and_then(JsonValue::as_bool),
        Some(false)
    );

    let tight_file = keys.join("tight.toml");
    let weak_file = keys.join("weak.toml");
    let rogue_file = keys.join("rogue.toml");
    let corrupt_sig = keys.join("corrupt.sig");

    fs::write(
        &tight_file,
        "[budget]\nmax_brief_bytes = 2000\n\n[gates]\nmin_recurrence_drop = 0.65\n",
    )
    .unwrap();
    fs::write(&weak_file, "[gates]\nrequire_zero_suppressions = false\n").unwrap();
    fs::write(&rogue_file, "[budget]\nmax_brief_bytes = 1500\n").unwrap();
    fs::write(
        &corrupt_sig,
        "-----BEGIN SSH SIGNATURE-----\ncorrupt\n-----END SSH SIGNATURE-----\n",
    )
    .unwrap();

    // Sign files with ssh-keygen -Y sign
    for f in [&tight_file, &weak_file] {
        run_ssh_keygen(&[
            "-Y",
            "sign",
            "-f",
            auth_key.to_str().unwrap(),
            "-n",
            "praxis",
            f.to_str().unwrap(),
        ]);
    }
    run_ssh_keygen(&[
        "-Y",
        "sign",
        "-f",
        rogue_key.to_str().unwrap(),
        "-n",
        "praxis",
        rogue_file.to_str().unwrap(),
    ]);

    let tight_sig = keys.join("tight.toml.sig");
    let weak_sig = keys.join("weak.toml.sig");
    let rogue_sig = keys.join("rogue.toml.sig");
    let active_const = repo.join(".praxis/constitution.toml");
    let initial_bytes = fs::read(&active_const).unwrap();

    // 1. Unsigned CLI attempt (missing --sig) fails with usage error exit 2; file untouched
    let (u_code, u_json) = run_praxis(
        &repo,
        &home,
        &["constitution-edit", "--file", tight_file.to_str().unwrap()],
    );
    assert_eq!(u_code, 2, "missing --sig must fail with exit 2: {u_json}");
    assert_eq!(fs::read(&active_const).unwrap(), initial_bytes);

    // 2. Corrupt signature fails closed with exit 1 & CONSTITUTION_TAMPERED; file untouched
    let (b_code, b_json) = run_praxis(
        &repo,
        &home,
        &[
            "constitution-edit",
            "--file",
            tight_file.to_str().unwrap(),
            "--sig",
            corrupt_sig.to_str().unwrap(),
        ],
    );
    assert_eq!(b_code, 1, "corrupt sig must fail with exit 1: {b_json}");
    assert_eq!(
        b_json.get("error_code").and_then(JsonValue::as_str),
        Some("CONSTITUTION_TAMPERED")
    );
    assert_eq!(fs::read(&active_const).unwrap(), initial_bytes);

    // 3. Validly signed WEAKENING overlay is refused with CONSTITUTION_WEAKENING_REFUSED; file untouched
    let (w_code, w_json) = run_praxis(
        &repo,
        &home,
        &[
            "constitution-edit",
            "--file",
            weak_file.to_str().unwrap(),
            "--sig",
            weak_sig.to_str().unwrap(),
        ],
    );
    assert_eq!(w_code, 1, "signed weakening overlay must fail: {w_json}");
    assert_eq!(
        w_json.get("error_code").and_then(JsonValue::as_str),
        Some("CONSTITUTION_WEAKENING_REFUSED")
    );
    assert_eq!(fs::read(&active_const).unwrap(), initial_bytes);

    // 4. Validly signed TIGHTENING overlay succeeds atomically
    let (ok_code, ok_json) = run_praxis(
        &repo,
        &home,
        &[
            "constitution-edit",
            "--file",
            tight_file.to_str().unwrap(),
            "--sig",
            tight_sig.to_str().unwrap(),
        ],
    );
    assert_eq!(ok_code, 0, "valid signed edit must succeed: {ok_json}");
    assert_eq!(ok_json.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        ok_json
            .get("signature_verified")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert!(repo.join(".praxis/constitution.toml.sig").is_file());

    let (ready_c, ready_v) = run_praxis(&repo, &home, &["ready", "--json"]);
    assert_eq!(ready_c, 0, "ready after signed edit failed: {ready_v}");
    assert_eq!(
        ready_v.get("ready").and_then(JsonValue::as_bool),
        Some(true)
    );

    let (doc_c, doc_v) = run_praxis(&repo, &home, &["doctor", "--json"]);
    assert_eq!(doc_c, 0, "doctor after signed edit failed: {doc_v}");
    assert_eq!(
        doc_v
            .get("constitution")
            .and_then(|c| c.get("signature_verified"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    let committed_toml = fs::read(&active_const).unwrap();
    let committed_stamp = fs::read(repo.join(".praxis/constitution.stamp")).unwrap();
    let committed_sig = fs::read(repo.join(".praxis/constitution.toml.sig")).unwrap();

    // 5. Rogue --allowed-signers CANNOT bypass protected `.agent/allowed_signers`
    let (r_code, r_json) = run_praxis(
        &repo,
        &home,
        &[
            "constitution-edit",
            "--file",
            rogue_file.to_str().unwrap(),
            "--sig",
            rogue_sig.to_str().unwrap(),
            "--allowed-signers",
            rogue_signers.to_str().unwrap(),
        ],
    );
    assert_eq!(
        r_code, 1,
        "rogue --allowed-signers must fail closed: {r_json}"
    );
    assert_eq!(
        r_json.get("error_code").and_then(JsonValue::as_str),
        Some("CONSTITUTION_TAMPERED")
    );
    assert_eq!(
        fs::read(&active_const).unwrap(),
        committed_toml,
        "failed rogue constitution-edit must leave constitution.toml untouched"
    );
    assert_eq!(
        fs::read(repo.join(".praxis/constitution.stamp")).unwrap(),
        committed_stamp
    );
    assert_eq!(
        fs::read(repo.join(".praxis/constitution.toml.sig")).unwrap(),
        committed_sig
    );
    assert_eq!(run_praxis(&repo, &home, &["doctor", "--json"]).0, 0);

    // 6. Also exercise pure `ssh-keygen -Y` fallback path (PATH without `sigillum`, when distinct)
    #[cfg(unix)]
    {
        let fallback_path = std::ffi::OsStr::new("/usr/bin:/bin");
        let ssh_in_sys = Path::new("/usr/bin/ssh-keygen").exists();
        let git_in_sys = Path::new("/usr/bin/git").exists();
        let sigillum_in_sys =
            Path::new("/usr/bin/sigillum").exists() || Path::new("/bin/sigillum").exists();
        if ssh_in_sys && git_in_sys && !sigillum_in_sys {
            let tight2 = keys.join("tight2.toml");
            fs::write(
                &tight2,
                "[budget]\nmax_brief_bytes = 1900\n\n[gates]\nmin_recurrence_drop = 0.70\n",
            )
            .unwrap();
            run_ssh_keygen(&[
                "-Y",
                "sign",
                "-f",
                auth_key.to_str().unwrap(),
                "-n",
                "praxis",
                tight2.to_str().unwrap(),
            ]);
            let tight2_sig = keys.join("tight2.toml.sig");
            let (ce_c, ce_v) = run_praxis_with_path(
                &repo,
                &home,
                &[
                    "constitution-edit",
                    "--file",
                    tight2.to_str().unwrap(),
                    "--sig",
                    tight2_sig.to_str().unwrap(),
                ],
                Some(fallback_path),
            );
            assert_eq!(ce_c, 0, "ssh-keygen -Y fallback edit failed: {ce_v}");
            assert_eq!(
                ce_v.get("signature_verified").and_then(JsonValue::as_bool),
                Some(true)
            );

            let (fb_c, fb_v) =
                run_praxis_with_path(&repo, &home, &["doctor", "--json"], Some(fallback_path));
            assert_eq!(fb_c, 0, "ssh-keygen -Y fallback doctor failed: {fb_v}");
            assert_eq!(
                fb_v.get("constitution")
                    .and_then(|c| c.get("signature_verified"))
                    .and_then(JsonValue::as_bool),
                Some(true)
            );
        }
    }
}
