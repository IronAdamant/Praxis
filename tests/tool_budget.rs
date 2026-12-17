use std::fs;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use praxis::mcp::{
    Access, PraxisMcpServer, MAX_INSTRUCTIONS_BYTES, MAX_LINE_BYTES, MAX_TOOLS_LIST_BYTES,
    TOOL_NAMES,
};
use praxis::velum::crypto::random_hex;
use praxis::velum::json::JsonValue;
use praxis::velum::mcp::McpHandler;

const INIT_REQ: &str =
    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
const LIST_REQ: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
const PING_REQ: &str = r#"{"jsonrpc":"2.0","id":99,"method":"ping"}"#;
const LIST_CHANGED: &str = r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#;

const CORE_TOOLS: &[&str] = &[
    "praxis_select",
    "praxis_ingest",
    "praxis_test_plan",
    "praxis_inspect",
    "praxis_oracle",
    "praxis_candidates_import",
    "praxis_reject",
];
const LIFECYCLE_TOOLS: &[&str] = &["praxis_distill", "praxis_evaluate"];
const ADMIN_TOOLS: &[&str] = &["praxis_replay"];
const READONLY_TOOLS: &[&str] = &[
    "praxis_select",
    "praxis_test_plan",
    "praxis_inspect",
    "praxis_replay",
];
const WRITE_TOOLS: &[&str] = &[
    "praxis_ingest",
    "praxis_oracle",
    "praxis_candidates_import",
    "praxis_reject",
    "praxis_distill",
    "praxis_evaluate",
];

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "praxis_tb_{tag}_{}_{n}_{}",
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

fn init_git_repo(dir: &Path) {
    let status = Command::new("git")
        .args(["--no-optional-locks", "init", "-q"])
        .current_dir(dir)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .status()
        .expect("git init");
    assert!(status.success(), "git init failed");
}

fn mcp_cmd(cwd: &Path, home: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_praxis-mcp"));
    cmd.args(args)
        .current_dir(cwd)
        .env("PRAXIS_HOME", home)
        .env_remove("PRAXIS_DIR")
        .env_remove("PRAXIS_TOOLS")
        .env_remove("PRAXIS_DISABLE")
        .env_remove("MEM_HARNESS")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .env_remove("MEM_HARNESS_TOOL_PREFIX")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

struct LiveMcp {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl LiveMcp {
    fn spawn(mut cmd: Command) -> Self {
        let mut child = cmd.spawn().expect("spawn praxis-mcp");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{line}").expect("write line");
        stdin.flush().expect("flush stdin");
    }

    fn read_line(&mut self) -> String {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read stdout line");
        assert!(n > 0, "unexpected EOF from praxis-mcp");
        line.trim_end_matches(['\r', '\n']).to_string()
    }

    fn finish(mut self) -> i32 {
        drop(self.stdin.take());
        let status = self.child.wait().expect("wait praxis-mcp");
        status.code().unwrap_or(-1)
    }
}

fn extract_tool_names(list_raw: &str) -> Vec<String> {
    let parsed = JsonValue::parse(list_raw).expect("valid tools/list JSON");
    let tools = parsed
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("result.tools array");
    tools
        .iter()
        .map(|t| {
            t.get("name")
                .and_then(JsonValue::as_str)
                .expect("tool name")
                .to_string()
        })
        .collect()
}

fn extract_instructions(init_raw: &str) -> String {
    let parsed = JsonValue::parse(init_raw).expect("valid initialize JSON");
    parsed
        .get("result")
        .and_then(|r| r.get("instructions"))
        .and_then(JsonValue::as_str)
        .expect("result.instructions")
        .to_string()
}

fn run_batch(cmd: Command, lines: &[&str]) -> Vec<String> {
    let mut mcp = LiveMcp::spawn(cmd);
    let mut out = Vec::new();
    for line in lines {
        mcp.send_line(line);
        out.push(mcp.read_line());
    }
    assert_eq!(mcp.finish(), 0, "praxis-mcp exited non-zero");
    out
}

#[test]
fn wire_budgets_catalog_and_instructions_inprocess_and_subprocess() {
    let tmp = TempDir::new("budget");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    let mut expected_all: Vec<&str> = Vec::new();
    expected_all.extend_from_slice(CORE_TOOLS);
    expected_all.extend_from_slice(LIFECYCLE_TOOLS);
    expected_all.extend_from_slice(ADMIN_TOOLS);
    assert_eq!(expected_all.len(), 10);
    assert_eq!(TOOL_NAMES, expected_all.as_slice());

    // 1. In-process standalone checks
    let mut srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
        .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
        .with_env(None, None, "", false);

    let list_raw = srv.handle_line(LIST_REQ).expect("tools/list response");
    assert!(
        list_raw.len() <= MAX_TOOLS_LIST_BYTES,
        "in-process tools/list {} B exceeds {MAX_TOOLS_LIST_BYTES} B",
        list_raw.len()
    );
    let names = extract_tool_names(&list_raw);
    assert_eq!(names, expected_all);
    assert!(
        !names.iter().any(|n| n.contains("constitution")),
        "MCP must never expose a constitution-edit tool"
    );

    let init_raw = srv.handle_line(INIT_REQ).expect("initialize response");
    let instr = extract_instructions(&init_raw);
    assert!(
        instr.len() < MAX_INSTRUCTIONS_BYTES,
        "standalone instructions {} B >= {MAX_INSTRUCTIONS_BYTES} B",
        instr.len()
    );
    assert!(
        init_raw.contains("\"listChanged\":true"),
        "initialize must advertise tools.listChanged"
    );

    // 2. In-process MEM_HARNESS=1 checks
    let mut mh_srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
        .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
        .with_env(None, None, "praxis_", true);
    let mh_init = mh_srv.handle_line(INIT_REQ).expect("mh initialize");
    let mh_instr = extract_instructions(&mh_init);
    assert!(
        mh_instr.len() < MAX_INSTRUCTIONS_BYTES,
        "MEM_HARNESS instructions {} B >= {MAX_INSTRUCTIONS_BYTES} B",
        mh_instr.len()
    );
    assert!(
        !mh_instr.contains("praxis init"),
        "MEM_HARNESS=1 must omit standalone setup prose"
    );

    // 3. Live subprocess standalone checks
    let sub_lines = run_batch(mcp_cmd(&repo, &home, &[]), &[INIT_REQ, LIST_REQ]);
    let sub_instr = extract_instructions(&sub_lines[0]);
    assert!(sub_instr.len() < MAX_INSTRUCTIONS_BYTES);
    assert!(sub_lines[0].contains("\"listChanged\":true"));
    assert!(
        sub_lines[1].len() <= MAX_TOOLS_LIST_BYTES,
        "subprocess tools/list {} B exceeds {MAX_TOOLS_LIST_BYTES} B",
        sub_lines[1].len()
    );
    let sub_names = extract_tool_names(&sub_lines[1]);
    assert_eq!(sub_names, expected_all);
    assert!(!sub_names.iter().any(|n| n.contains("constitution")));

    // 4. Live subprocess MEM_HARNESS=1 checks
    let mut mh_cmd = mcp_cmd(&repo, &home, &[]);
    mh_cmd
        .env("MEM_HARNESS", "1")
        .env("MEM_HARNESS_TOOL_PREFIX", "mh_");
    let mh_sub = run_batch(mh_cmd, &[INIT_REQ]);
    let mh_sub_instr = extract_instructions(&mh_sub[0]);
    assert!(mh_sub_instr.len() < MAX_INSTRUCTIONS_BYTES);
    assert!(
        !mh_sub_instr.contains("praxis init") && mh_sub_instr.contains("mh_select"),
        "expected MEM_HARNESS=1 prefix and no standalone init prose, got: {mh_sub_instr}"
    );
}

#[test]
fn oversize_4mib_line_and_invalid_utf8_do_not_crash_inprocess_or_subprocess() {
    let tmp = TempDir::new("framing");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    let mut payload = vec![b'x'; MAX_LINE_BYTES + 128];
    payload.push(b'\n');
    payload.extend_from_slice(&[0xff, 0xfe, 0x80, b'\n']);
    payload.extend_from_slice(PING_REQ.as_bytes());
    payload.push(b'\n');

    // 1. In-process serve_io
    let mut srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
        .with_store_dirs(None, Some(home.clone()))
        .with_env(None, None, "", false);
    let mut out_buf = Vec::new();
    srv.serve_io(&mut Cursor::new(&payload), &mut out_buf)
        .expect("serve_io must recover cleanly");
    let inproc_lines: Vec<String> = String::from_utf8(out_buf)
        .expect("UTF-8 responses")
        .lines()
        .map(Into::into)
        .collect();
    assert_eq!(inproc_lines.len(), 3);
    assert_eq!(
        JsonValue::parse(&inproc_lines[0])
            .unwrap()
            .get("error")
            .unwrap()
            .get("code")
            .and_then(JsonValue::as_i64),
        Some(-32600),
        "oversize >4 MiB line must return -32600"
    );
    assert_eq!(
        JsonValue::parse(&inproc_lines[1])
            .unwrap()
            .get("error")
            .unwrap()
            .get("code")
            .and_then(JsonValue::as_i64),
        Some(-32700),
        "invalid UTF-8 line must return -32700"
    );
    assert_eq!(
        JsonValue::parse(&inproc_lines[2])
            .unwrap()
            .get("id")
            .and_then(JsonValue::as_i64),
        Some(99),
        "subsequent valid request must still be answered"
    );

    // 2. Live subprocess pipe test (writer thread prevents pipe deadlock on >4 MiB write)
    let mut child = mcp_cmd(&repo, &home, &[])
        .spawn()
        .expect("spawn praxis-mcp");
    let mut child_in = child.stdin.take().expect("stdin");
    let payload_clone = payload.clone();
    let writer = thread::spawn(move || {
        child_in
            .write_all(&payload_clone)
            .expect("write oversize+utf8+ping to praxis-mcp");
        child_in.flush().expect("flush");
    });
    let output = child.wait_with_output().expect("wait praxis-mcp");
    writer.join().expect("writer thread");
    assert!(output.status.success(), "praxis-mcp crashed on bad framing");
    let sub_lines: Vec<String> = String::from_utf8(output.stdout)
        .expect("UTF-8 stdout")
        .lines()
        .map(Into::into)
        .collect();
    assert_eq!(sub_lines.len(), 3, "got lines: {sub_lines:?}");
    assert_eq!(
        JsonValue::parse(&sub_lines[0])
            .unwrap()
            .get("error")
            .unwrap()
            .get("code")
            .and_then(JsonValue::as_i64),
        Some(-32600)
    );
    assert_eq!(
        JsonValue::parse(&sub_lines[1])
            .unwrap()
            .get("error")
            .unwrap()
            .get("code")
            .and_then(JsonValue::as_i64),
        Some(-32700)
    );
    assert_eq!(
        JsonValue::parse(&sub_lines[2])
            .unwrap()
            .get("id")
            .and_then(JsonValue::as_i64),
        Some(99)
    );
}

#[test]
fn env_group_filtering_and_safe_core_fallback_inprocess_and_subprocess() {
    let tmp = TempDir::new("env");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // In-process checks across groups, individual tools, core protection, and malformed input
    let check_inproc = |tools: Option<&str>, disable: Option<&str>| -> (Vec<String>, String) {
        let mut s = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
            .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
            .with_env(tools, disable, "", false);
        let init = extract_instructions(&s.handle_line(INIT_REQ).unwrap());
        let names = extract_tool_names(&s.handle_line(LIST_REQ).unwrap());
        (names, init)
    };

    let (names, init) = check_inproc(None, Some("lifecycle"));
    assert_eq!(names.len(), 8);
    assert!(names.contains(&"praxis_replay".to_string()));
    assert!(!names.contains(&"praxis_distill".to_string()));
    assert!(!names.contains(&"praxis_evaluate".to_string()));
    assert!(!init.contains("NOTICE:"));

    let (names, init) = check_inproc(Some("admin"), None);
    assert_eq!(names.len(), 8);
    assert!(names.contains(&"praxis_select".to_string()));
    assert!(names.contains(&"praxis_replay".to_string()));
    assert!(!names.contains(&"praxis_distill".to_string()));
    assert!(!init.contains("NOTICE:"));

    let (names, init) = check_inproc(Some("core,lifecycle,admin"), Some("praxis_evaluate"));
    assert_eq!(names.len(), 9);
    assert!(names.contains(&"praxis_distill".to_string()));
    assert!(!names.contains(&"praxis_evaluate".to_string()));
    assert!(!init.contains("NOTICE:"));

    for (t, d) in [
        (None, Some("core")),
        (None, Some("praxis_select")),
        (None, Some("select")),
        (Some("bogus_group"), None),
        (None, Some("nonexistent_tool")),
    ] {
        let (fb_names, fb_init) = check_inproc(t, d);
        assert_eq!(
            fb_names, CORE_TOOLS,
            "fallback for tools={t:?} disable={d:?} must expose strictly core"
        );
        assert!(
            fb_init.contains("NOTICE:"),
            "fallback for tools={t:?} disable={d:?} must surface NOTICE in instructions: {fb_init}"
        );
    }

    // Live subprocess checks for PRAXIS_TOOLS / PRAXIS_DISABLE
    let mut cmd_dis = mcp_cmd(&repo, &home, &[]);
    cmd_dis.env("PRAXIS_DISABLE", "admin");
    let out_dis = run_batch(cmd_dis, &[INIT_REQ, LIST_REQ]);
    let dis_names = extract_tool_names(&out_dis[1]);
    assert_eq!(dis_names.len(), 9);
    assert!(!dis_names.contains(&"praxis_replay".to_string()));
    assert!(dis_names.contains(&"praxis_distill".to_string()));
    assert!(!extract_instructions(&out_dis[0]).contains("NOTICE:"));

    let mut cmd_bad = mcp_cmd(&repo, &home, &[]);
    cmd_bad.env("PRAXIS_DISABLE", "core");
    let out_bad = run_batch(cmd_bad, &[INIT_REQ, LIST_REQ]);
    assert_eq!(extract_tool_names(&out_bad[1]), CORE_TOOLS);
    let bad_instr = extract_instructions(&out_bad[0]);
    assert!(
        bad_instr.contains("NOTICE:") && bad_instr.contains("core"),
        "expected core-cannot-be-disabled notice, got: {bad_instr}"
    );

    let mut cmd_mal = mcp_cmd(&repo, &home, &[]);
    cmd_mal.env("PRAXIS_TOOLS", "not_a_group");
    let out_mal = run_batch(cmd_mal, &[INIT_REQ, LIST_REQ]);
    assert_eq!(extract_tool_names(&out_mal[1]), CORE_TOOLS);
    assert!(extract_instructions(&out_mal[0]).contains("NOTICE:"));
}

#[test]
fn read_only_mode_filters_write_tools_and_denies_writes_with_32003() {
    let tmp = TempDir::new("readonly");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // 1. In-process Access::ReadOnly
    let mut ro = PraxisMcpServer::new(Some(repo.clone()), Access::ReadOnly)
        .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
        .with_env(None, None, "", false);
    let ro_names = extract_tool_names(&ro.handle_line(LIST_REQ).unwrap());
    assert_eq!(ro_names, READONLY_TOOLS);
    for w in WRITE_TOOLS {
        assert!(!ro_names.contains(&(*w).to_string()));
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"{w}","arguments":{{"action":"add"}}}}}}"#
        );
        let resp = JsonValue::parse(&ro.handle_line(&req).unwrap()).unwrap();
        assert_eq!(
            resp.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(-32003),
            "in-process read-only must reject {w} with -32003, got {resp}"
        );
    }
    let direct_add = ro.call_tool(
        "praxis_oracle",
        &JsonValue::parse(r#"{"action":"add","pack":{"id":"orc_x","summary":"x"}}"#).unwrap(),
    );
    assert!(
        direct_add.is_error && direct_add.text.contains("policy_denied"),
        "direct praxis_oracle add in read-only must fail with policy_denied"
    );

    // 2. Live subprocess `praxis-mcp --read-only`
    let mut reqs: Vec<String> = vec![INIT_REQ.into(), LIST_REQ.into()];
    for (idx, w) in WRITE_TOOLS.iter().enumerate() {
        reqs.push(format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{w}","arguments":{{"action":"add","pack":{{"id":"orc_bad","summary":"nope"}}}}}}}}"#,
            20 + idx
        ));
    }
    let req_refs: Vec<&str> = reqs.iter().map(String::as_str).collect();
    let resps = run_batch(mcp_cmd(&repo, &home, &["--read-only"]), &req_refs);
    let ro_sub_instr = extract_instructions(&resps[0]);
    assert!(ro_sub_instr.len() < MAX_INSTRUCTIONS_BYTES);
    assert_eq!(extract_tool_names(&resps[1]), READONLY_TOOLS);
    for (idx, w) in WRITE_TOOLS.iter().enumerate() {
        let resp = JsonValue::parse(&resps[2 + idx]).unwrap();
        assert_eq!(
            resp.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(-32003),
            "subprocess --read-only must reject {w} with -32003, got {resp}"
        );
    }
}

#[test]
fn live_agents_md_and_gemini_md_reload_emits_list_changed_inprocess_and_subprocess() {
    let tmp = TempDir::new("reload");
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // 1. In-process live reload
    let mut srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
        .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
        .with_env(None, None, "", false);
    let serve_one = |s: &mut PraxisMcpServer| -> Vec<String> {
        let mut out = Vec::new();
        let req = format!("{LIST_REQ}\n");
        s.serve_io(&mut Cursor::new(req.as_bytes()), &mut out)
            .unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(Into::into)
            .collect()
    };
    assert_eq!(extract_tool_names(&serve_one(&mut srv)[0]).len(), 10);

    fs::write(
        repo.join("GEMINI.md"),
        "# Gemini\n```agent-tools\npraxis: disable admin\n```\n",
    )
    .unwrap();
    let g_out = serve_one(&mut srv);
    assert_eq!(g_out.len(), 2, "expected list_changed + tools/list");
    assert_eq!(g_out[0], LIST_CHANGED);
    let g_names = extract_tool_names(&g_out[1]);
    assert_eq!(g_names.len(), 9);
    assert!(!g_names.contains(&"praxis_replay".to_string()));

    // AGENTS.md takes precedence over GEMINI.md
    fs::write(
        repo.join("AGENTS.md"),
        "```agent-tools\npraxis: disable lifecycle\n```\n",
    )
    .unwrap();
    let a_out = serve_one(&mut srv);
    assert_eq!(a_out.len(), 2);
    assert_eq!(a_out[0], LIST_CHANGED);
    let a_names = extract_tool_names(&a_out[1]);
    assert_eq!(a_names.len(), 8);
    assert!(a_names.contains(&"praxis_replay".to_string()));
    assert!(!a_names.contains(&"praxis_distill".to_string()));

    // 2. Live running `praxis-mcp` subprocess interactive reload
    let _ = fs::remove_file(repo.join("AGENTS.md"));
    let _ = fs::remove_file(repo.join("GEMINI.md"));

    let mut mcp = LiveMcp::spawn(mcp_cmd(&repo, &home, &[]));
    mcp.send_line(INIT_REQ);
    let init_resp = mcp.read_line();
    assert!(init_resp.contains("\"listChanged\":true"));

    mcp.send_line(LIST_REQ);
    assert_eq!(extract_tool_names(&mcp.read_line()).len(), 10);

    // Add GEMINI.md fallback while server is running
    fs::write(
        repo.join("GEMINI.md"),
        "```agent-tools\npraxis: disable admin\n```\n",
    )
    .unwrap();
    mcp.send_line(LIST_REQ);
    let notif1 = mcp.read_line();
    let list1 = mcp.read_line();
    assert_eq!(notif1, LIST_CHANGED);
    let names1 = extract_tool_names(&list1);
    assert_eq!(names1.len(), 9);
    assert!(!names1.contains(&"praxis_replay".to_string()));

    // No change on disk -> no spurious notification
    mcp.send_line(LIST_REQ);
    let list_same = mcp.read_line();
    assert_eq!(extract_tool_names(&list_same), names1);

    // Add AGENTS.md overriding GEMINI.md while server is still running
    fs::write(
        repo.join("AGENTS.md"),
        "```agent-tools\npraxis: disable lifecycle\n```\n",
    )
    .unwrap();
    mcp.send_line(LIST_REQ);
    let notif2 = mcp.read_line();
    let list2 = mcp.read_line();
    assert_eq!(notif2, LIST_CHANGED);
    let names2 = extract_tool_names(&list2);
    assert_eq!(names2.len(), 8);
    assert!(names2.contains(&"praxis_replay".to_string()));
    assert!(!names2.contains(&"praxis_distill".to_string()));

    // Same-byte-length edit in AGENTS.md (caught via SHA-256 fingerprint)
    fs::write(
        repo.join("AGENTS.md"),
        "```agent-tools\npraxis: disable admin\n```\n",
    )
    .unwrap();
    mcp.send_line(LIST_REQ);
    let notif3 = mcp.read_line();
    let list3 = mcp.read_line();
    assert_eq!(notif3, LIST_CHANGED);
    assert_eq!(extract_tool_names(&list3).len(), 9);

    fs::write(
        repo.join("AGENTS.md"),
        "```agent-tools\npraxis: tools   admin\n```\n",
    )
    .unwrap();
    mcp.send_line(LIST_REQ);
    let notif4 = mcp.read_line();
    let list4 = mcp.read_line();
    assert_eq!(notif4, LIST_CHANGED);
    let names4 = extract_tool_names(&list4);
    assert_eq!(names4.len(), 8);
    assert!(names4.contains(&"praxis_replay".to_string()));
    assert!(!names4.contains(&"praxis_distill".to_string()));

    assert_eq!(mcp.finish(), 0);
}
