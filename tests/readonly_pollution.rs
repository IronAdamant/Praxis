use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use praxis::velum::crypto::random_hex;
use praxis::velum::json::JsonValue;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "praxis_ro_{tag}_{}_{n}_{}",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    File,
    Dir,
    Symlink,
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, EntryKind> {
    let mut map = BTreeMap::new();
    walk_tree(root, root, &mut map);
    map
}

fn walk_tree(base: &Path, cur: &Path, out: &mut BTreeMap<String, EntryKind>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(cur)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", cur.display()))
        .map(|e| e.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let rel = path
            .strip_prefix(base)
            .expect("strip prefix")
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("symlink_metadata {}: {e}", path.display()));
        let kind = if meta.file_type().is_symlink() {
            EntryKind::Symlink
        } else if meta.is_dir() {
            EntryKind::Dir
        } else {
            EntryKind::File
        };
        out.insert(rel, kind);
        if kind == EntryKind::Dir {
            walk_tree(base, &path, out);
        }
    }
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("--no-optional-locks")
        .args(["-c", "maintenance.auto=0", "-c", "gc.auto=0"])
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
        .expect("invoke git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn setup_fresh_git_repo(repo: &Path) {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    run_git(repo, &["init", "-q"]);
    run_git(repo, &["add", "Cargo.toml", "src/lib.rs"]);
    run_git(
        repo,
        &["-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"],
    );
}

fn run_praxis_cli(repo: &Path, home: &Path, args: &[&str]) -> JsonValue {
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args(args)
        .current_dir(repo)
        .env("PRAXIS_HOME", home)
        .env_remove("PRAXIS_DIR")
        .env_remove("MEM_HARNESS")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .env_remove("MEM_HARNESS_TOOL_PREFIX")
        .output()
        .unwrap_or_else(|e| panic!("failed to run praxis {args:?}: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "praxis {args:?} failed (code {:?})\nstdout: {stdout}\nstderr: {stderr}",
        out.status.code()
    );
    JsonValue::parse(stdout.trim())
        .unwrap_or_else(|e| panic!("praxis {args:?} emitted invalid JSON ({e}): {stdout}"))
}

fn assert_untouched(
    label: &str,
    repo: &Path,
    home: &Path,
    baseline_tree: &BTreeMap<String, EntryKind>,
    baseline_index: &[u8],
) {
    let now_tree = snapshot_tree(repo);
    assert_eq!(
        &now_tree, baseline_tree,
        "read-only operation `{label}` mutated repo tree!\nbefore={baseline_tree:?}\nafter={now_tree:?}"
    );
    assert!(
        !repo.join(".praxis").exists(),
        "`{label}` created .praxis/ (#153 violation)"
    );
    assert!(
        !repo.join(".praxis/store.lock").exists(),
        "`{label}` created .praxis/store.lock (#153 violation)"
    );
    assert!(
        !repo.join(".git/index.lock").exists(),
        "`{label}` left .git/index.lock (#144 violation)"
    );
    assert!(
        !home.exists(),
        "`{label}` created isolated PRAXIS_HOME directory (#153 violation)"
    );
    let index_after = fs::read(repo.join(".git/index")).expect("read .git/index");
    assert_eq!(
        index_after, baseline_index,
        "`{label}` modified .git/index bytes (#144 violation)"
    );
}

#[test]
fn all_readonly_cli_and_mcp_operations_create_zero_files_or_locks() {
    let tmp = TempDir::new("untouched");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("praxis_home");
    let bundle_path = tmp.path().join("replay_bundle.jsonl");

    setup_fresh_git_repo(&repo);
    let bundle_line = r#"{"id":"ep_ro_1","seq":1,"signals":{"gen1_pass":true,"denominator_honest":true,"redundant_tests_avoided":2}}"#;
    fs::write(&bundle_path, format!("{bundle_line}\n")).unwrap();

    let baseline_tree = snapshot_tree(&repo);
    let baseline_index = fs::read(repo.join(".git/index")).expect("read baseline .git/index");
    assert!(baseline_tree.contains_key(".git"));
    assert!(baseline_tree.contains_key(".git/index"));
    assert!(!repo.join(".praxis").exists());
    assert!(!home.exists());

    let bundle_str = bundle_path.to_str().expect("UTF-8 bundle path");

    // Every read-only CLI command (#153 & #144)
    let cli_cases: Vec<(&str, Vec<&str>)> = vec![
        ("ready", vec!["ready"]),
        ("ready --json", vec!["ready", "--json"]),
        (
            "select",
            vec![
                "select",
                "--files",
                "src/lib.rs",
                "--role",
                "builder",
                "--risk-tier",
                "R1",
            ],
        ),
        ("inspect", vec!["inspect"]),
        ("stats", vec!["stats"]),
        ("test-plan", vec!["test-plan", "--files", "src/lib.rs"]),
        ("oracle list", vec!["oracle", "list"]),
        (
            "oracle export",
            vec![
                "oracle",
                "export",
                "--id",
                "orc_probatio_fault_pack_00000005",
            ],
        ),
        ("tombstone list", vec!["tombstone", "list"]),
        (
            "tombstone check",
            vec!["tombstone", "check", "--summary", "never bypass tests"],
        ),
        ("replay", vec!["replay", "--bundle", bundle_str]),
        ("hook claude", vec!["hook", "--host", "claude"]),
        ("hook agy", vec!["hook", "--host", "agy"]),
        ("hook grok", vec!["hook", "--host", "grok"]),
        ("hook generic", vec!["hook", "--host", "generic"]),
        ("doctor", vec!["doctor"]),
        ("doctor --json", vec!["doctor", "--json"]),
        ("distill --dry-run", vec!["distill", "--dry-run"]),
        ("evaluate --dry-run", vec!["evaluate", "--dry-run"]),
    ];

    for (label, args) in &cli_cases {
        let val = run_praxis_cli(&repo, &home, args);
        if *label == "ready --json" {
            assert_eq!(val.get("ready").and_then(JsonValue::as_bool), Some(true));
            assert_eq!(
                val.get("state").and_then(JsonValue::as_str),
                Some("missing")
            );
        }
        assert_untouched(label, &repo, &home, &baseline_tree, &baseline_index);
    }

    // Read-only MCP tool calls via live `praxis-mcp --read-only`
    let replay_args = JsonValue::object(vec![("bundle", JsonValue::Str(bundle_line.into()))]);
    let replay_call = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(6)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("praxis_replay".into())),
                ("arguments", replay_args),
            ]),
        ),
    ])
    .to_json_string();

    let mcp_requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"praxis_select","arguments":{"files":["src/lib.rs"],"role":"builder","risk_tier":"R1"}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"praxis_test_plan","arguments":{"files":["src/lib.rs"]}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"praxis_inspect","arguments":{}}}"#.to_string(),
        replay_call,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"praxis_inspect","arguments":{"section":"doctor"}}}"#.to_string(),
    ];

    let mut child = Command::new(env!("CARGO_BIN_EXE_praxis-mcp"))
        .arg("--read-only")
        .current_dir(&repo)
        .env("PRAXIS_HOME", &home)
        .env_remove("PRAXIS_DIR")
        .env_remove("PRAXIS_TOOLS")
        .env_remove("PRAXIS_DISABLE")
        .env_remove("MEM_HARNESS")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .env_remove("MEM_HARNESS_TOOL_PREFIX")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn praxis-mcp --read-only");

    {
        let mut stdin = child.stdin.take().expect("mcp stdin");
        for req in &mcp_requests {
            writeln!(stdin, "{req}").expect("write mcp req");
        }
        stdin.flush().expect("flush mcp stdin");
    }

    let out = child.wait_with_output().expect("wait praxis-mcp");
    assert!(
        out.status.success(),
        "praxis-mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let resp_lines: Vec<String> = String::from_utf8(out.stdout)
        .expect("UTF-8 mcp stdout")
        .lines()
        .map(Into::into)
        .collect();
    assert_eq!(resp_lines.len(), mcp_requests.len());
    for (idx, line) in resp_lines.iter().enumerate() {
        let parsed = JsonValue::parse(line).expect("valid JSON-RPC response");
        assert!(
            parsed.get("error").is_none(),
            "read-only MCP call #{idx} returned JSON-RPC error: {parsed}"
        );
        if idx >= 2 {
            let is_err = parsed
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            assert!(!is_err, "read-only MCP tool call #{idx} failed: {parsed}");
        }
    }

    assert_untouched(
        "praxis-mcp read-only tools",
        &repo,
        &home,
        &baseline_tree,
        &baseline_index,
    );

    // Also verify `praxis mcp --read-only` CLI subcommand entrypoint and read-only `praxis_oracle` list
    let mut sub_child = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args(["mcp", "--read-only"])
        .current_dir(&repo)
        .env("PRAXIS_HOME", &home)
        .env_remove("PRAXIS_DIR")
        .env_remove("PRAXIS_TOOLS")
        .env_remove("PRAXIS_DISABLE")
        .env_remove("MEM_HARNESS")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .env_remove("MEM_HARNESS_TOOL_PREFIX")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn praxis mcp --read-only");
    {
        let mut stdin = sub_child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"praxis_select","arguments":{{"files":["src/lib.rs"]}}}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    let sub_out = sub_child.wait_with_output().unwrap();
    assert!(sub_out.status.success());
    let sub_resp = JsonValue::parse(String::from_utf8(sub_out.stdout).unwrap().trim()).unwrap();
    assert!(sub_resp.get("error").is_none());
    assert_untouched(
        "praxis mcp --read-only",
        &repo,
        &home,
        &baseline_tree,
        &baseline_index,
    );

    let mut orc_child = Command::new(env!("CARGO_BIN_EXE_praxis-mcp"))
        .current_dir(&repo)
        .env("PRAXIS_HOME", &home)
        .env_remove("PRAXIS_DIR")
        .env_remove("PRAXIS_TOOLS")
        .env_remove("PRAXIS_DISABLE")
        .env_remove("MEM_HARNESS")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .env_remove("MEM_HARNESS_TOOL_PREFIX")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn praxis-mcp for oracle list");
    {
        let mut stdin = orc_child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"praxis_oracle","arguments":{{"action":"list"}}}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    let orc_out = orc_child.wait_with_output().unwrap();
    assert!(orc_out.status.success());
    let orc_resp = JsonValue::parse(String::from_utf8(orc_out.stdout).unwrap().trim()).unwrap();
    assert!(orc_resp.get("error").is_none());
    assert_untouched(
        "praxis-mcp praxis_oracle list",
        &repo,
        &home,
        &baseline_tree,
        &baseline_index,
    );
}
