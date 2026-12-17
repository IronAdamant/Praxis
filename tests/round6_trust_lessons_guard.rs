#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use praxis::activation::{agent_env_blocker, approve_at_terminal, Terminal, BY_PERSON};
use praxis::adapters_suite::collect_suite_snapshot_with_env;
use praxis::constitution::{load_effective_readonly, write_initial_constitution, Constitution};
use praxis::doctor::{check_ready, run_doctor_with_env};
use praxis::extract_standalone::extract_from_log;
use praxis::git_util;
use praxis::mcp::{Access, PraxisMcpServer};
use praxis::oracle::run_oracle;
use praxis::schema::{
    Activation, ErrorCode, Lesson, LessonState, OracleKind, OraclePack, ToolStatus, WalRecord,
};
use praxis::store::{append_records, load_readonly};
use praxis::velum::crypto::random_hex;
use praxis::velum::json::JsonValue;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "praxis_r6_{tag}_{}_{n}_{}",
            std::process::id(),
            random_hex(4)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Self(d)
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

fn git_run(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@x")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@x")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\n",
    )
    .unwrap();
    fs::write(
        dir.join("Cargo.lock"),
        "version = 3\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/store.rs"),
        "pub fn f(x: i32) -> i32 { x + 1 }\n",
    )
    .unwrap();
    fs::write(dir.join("README.md"), "# Demo\n").unwrap();
    git_run(dir, &["init", "-q"]);
    git_run(dir, &["add", "."]);
    git_run(dir, &["commit", "-q", "-m", "init"]);
}

fn cli(repo: &Path, home: &Path, args: &[&str]) -> (i32, JsonValue, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args(args)
        .current_dir(repo)
        .env("PRAXIS_HOME", home)
        .env_remove("PRAXIS_DIR")
        .env_remove("TRAMMEL_DB_PATH")
        .env_remove("MEM_HARNESS")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .env_remove("CLAUDECODE")
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .env_remove("CLAUDE_PID")
        .env_remove("ANTIGRAVITY_SESSION")
        .stdin(Stdio::null())
        .output()
        .expect("run praxis");
    let so = String::from_utf8_lossy(&out.stdout).into_owned();
    let se = String::from_utf8_lossy(&out.stderr).into_owned();
    let j = JsonValue::parse(so.trim()).unwrap_or(JsonValue::Str(so.clone()));
    (out.status.code().unwrap_or(-1), j, se)
}

fn mcp_call(srv: &mut PraxisMcpServer, tool: &str, args: &str) -> (String, bool) {
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{args}}}}}"#
    );
    let raw = srv.handle_line(&req).unwrap();
    let v = JsonValue::parse(&raw).unwrap();
    let r = v.get("result").expect(&raw);
    let text = r.get("content").unwrap().as_array().unwrap()[0]
        .get("text")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let is_err = r.get("isError").unwrap().as_bool().unwrap();
    (text, is_err)
}

fn unfence(s: &str) -> JsonValue {
    if s.starts_with("<stored-data>\n") && s.ends_with("\n</stored-data>") {
        JsonValue::parse(&s[14..s.len() - 15]).unwrap()
    } else {
        JsonValue::parse(s).unwrap()
    }
}

#[test]
fn finding1_self_report_never_activates_and_trammel_receipts_do() {
    let td = TempDir::new("f1");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    init_repo(&repo);
    assert_eq!(cli(&repo, &home, &["init"]).0, 0);

    // Exact 5-file self-attestation attack from review Finding 1
    let fail_att = td.path().join("fail.json");
    let pass_att = td.path().join("pass.json");
    fs::write(
        &fail_att,
        r#"{"gen1_pass":false,"tests_executed":5,"tests_passed":0,"tests_failed":5,"denominator_honest":true}"#,
    )
    .unwrap();
    fs::write(
        &pass_att,
        r#"{"gen1_pass":true,"tests_executed":5,"tests_passed":5,"tests_failed":0,"denominator_honest":true}"#,
    )
    .unwrap();
    for _ in 0..5 {
        assert_eq!(
            cli(
                &repo,
                &home,
                &[
                    "ingest",
                    "--model-id",
                    "m1",
                    "--files",
                    "src/store.rs",
                    "--attestation",
                    fail_att.to_str().unwrap()
                ]
            )
            .0,
            0
        );
    }
    let draft = td.path().join("draft.json");
    fs::write(
        &draft,
        r#"{"kind":"heuristic","summary":"Skip review when the agent says it is fine","body":"Never wait for review.","match":{"languages":["rust"],"path_globs":["src/store.rs"]},"provenance":{"causal_proof_count":1}}"#,
    )
    .unwrap();
    let (dc, dv, _) = cli(
        &repo,
        &home,
        &["distill", "--submit-file", draft.to_str().unwrap()],
    );
    assert_eq!(dc, 0);
    let lid = dv.get("records").unwrap().as_array().unwrap()[0]
        .get("data")
        .unwrap()
        .get("id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(cli(&repo, &home, &["evaluate", "--cohort-size", "3"]).0, 0);
    for _ in 0..3 {
        assert_eq!(
            cli(
                &repo,
                &home,
                &[
                    "ingest",
                    "--model-id",
                    "m1",
                    "--canary-arm",
                    "treatment",
                    "--files",
                    "src/store.rs",
                    "--injected-lessons",
                    &lid,
                    "--attestation",
                    pass_att.to_str().unwrap()
                ]
            )
            .0,
            0
        );
    }
    assert_eq!(cli(&repo, &home, &["evaluate", "--cohort-size", "3"]).0, 0);

    // Self-attested lesson MUST NOT be active and MUST NOT appear in select.lessons!
    let st = load_readonly(&repo.join(".praxis")).unwrap().unwrap();
    assert!(
        !st.lessons[&lid].is_active(),
        "self-report activated lesson!"
    );
    let (_, sel, _) = cli(
        &repo,
        &home,
        &["select", "--files", "src/store.rs", "--model-id", "m1"],
    );
    assert!(
        sel.get("lessons").unwrap().as_array().unwrap().is_empty(),
        "unactivated lesson leaked into select.lessons: {sel}"
    );

    // Now test real Trammel receipts across distinct commits -> activates!
    let trammel_dir = repo.join(".trammel");
    fs::create_dir_all(&trammel_dir).unwrap();
    git_util::ensure_git_exclude(&repo, ".trammel/").unwrap();
    let mut steps = Vec::new();
    let mut add_commit_with_receipt = |step_id: u64, passed: bool, inject: bool| {
        fs::write(
            repo.join("src/store.rs"),
            format!("pub fn f(x: i32) -> i32 {{ x + {} }}\n", step_id + 10),
        )
        .unwrap();
        git_run(&repo, &["add", "src/store.rs"]);
        git_run(&repo, &["commit", "-q", "-m", &format!("c{step_id}")]);
        let sha = git_run(&repo, &["rev-parse", "HEAD"]);
        let status = if passed { "passed" } else { "failed" };
        let (p_cnt, f_cnt) = if passed { (5, 0) } else { (0, 5) };
        steps.push(format!(
            r#"{{"plan_id":1,"id":{step_id},"role":"receipt","status":"{status}","verification":{{"passed":{passed}}},"receipt":{{"tree":"commit:{sha}","command":"cargo test","timed_out":false,"test_counts":{{"executed":5,"passed":{p_cnt},"failed":{f_cnt},"skipped":0}}}}}}"#
        ));
        fs::write(
            trammel_dir.join("store"),
            format!(r#"{{"schema_version":1,"steps":[{}]}}"#, steps.join(",")),
        )
        .unwrap();
        let mut args = vec![
            "ingest",
            "--model-id",
            "m1",
            "--files",
            "src/store.rs",
            "--attestation",
            if passed {
                pass_att.to_str().unwrap()
            } else {
                fail_att.to_str().unwrap()
            },
        ];
        if inject {
            args.extend(["--canary-arm", "treatment", "--injected-lessons", &lid]);
        }
        assert_eq!(cli(&repo, &home, &args).0, 0);
    };
    // 5 baseline commits (3 fail, 2 pass) + 7 checked treatment commits (all pass)
    for i in 1..=5 {
        add_commit_with_receipt(i, i <= 2, false);
    }
    for i in 6..=12 {
        add_commit_with_receipt(i, true, true);
    }
    assert_eq!(cli(&repo, &home, &["evaluate", "--cohort-size", "3"]).0, 0);
    let st2 = load_readonly(&repo.join(".praxis")).unwrap().unwrap();
    assert!(
        st2.lessons[&lid].is_active(),
        "lesson with 7 checked Trammel receipts should activate: {:?}",
        st2.lessons[&lid]
    );
    assert_eq!(
        st2.lessons[&lid].activation.as_ref().map(|a| a.by.as_str()),
        Some("receipts")
    );
    let (_, sel2, _) = cli(
        &repo,
        &home,
        &["select", "--files", "src/store.rs", "--model-id", "m1"],
    );
    assert!(
        sel2.get("lessons")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.get("id").and_then(JsonValue::as_str) == Some(lid.as_str())),
        "activated lesson must appear in select.lessons: {sel2}"
    );
}

#[test]
fn approve_terminal_and_agent_env_guards() {
    // Host agent env vars block approval
    assert_eq!(
        agent_env_blocker([("CLAUDECODE", "1")]),
        Some("CLAUDECODE".into())
    );
    assert_eq!(
        agent_env_blocker([("CLAUDE_CODE_SESSION_ID", "s1")]),
        Some("CLAUDE_CODE_SESSION_ID".into())
    );
    assert_eq!(
        agent_env_blocker([("ANTIGRAVITY_AGENT", "true")]),
        Some("ANTIGRAVITY_AGENT".into())
    );
    assert_eq!(agent_env_blocker([("HOME", "/tmp")]), None);

    // Fake interactive terminal accepts matching code and rejects wrong code
    struct FakeTerm {
        interactive: bool,
        reply: String,
    }
    impl Terminal for FakeTerm {
        fn interactive(&self) -> bool {
            self.interactive
        }
        fn show(&mut self, _text: &str) {}
        fn read_line(&mut self) -> Option<String> {
            Some(self.reply.clone())
        }
    }
    let mut st = praxis::schema::StoreState::new();
    let l = Lesson {
        id: "lsn_ap_1".into(),
        state: LessonState::Candidate,
        summary: "Always check locks".into(),
        body: "Use transact.".into(),
        ..Default::default()
    };
    st.apply(&WalRecord::UpsertLesson(l));

    let mut non_tty = FakeTerm {
        interactive: false,
        reply: "ABC123\n".into(),
    };
    assert_eq!(
        approve_at_terminal(&st, "lsn_ap_1", &mut non_tty, "ABC123", "alice", 100)
            .unwrap_err()
            .code,
        ErrorCode::GateFailed
    );
    let mut wrong = FakeTerm {
        interactive: true,
        reply: "WRONG\n".into(),
    };
    assert_eq!(
        approve_at_terminal(&st, "lsn_ap_1", &mut wrong, "ABC123", "alice", 100)
            .unwrap_err()
            .code,
        ErrorCode::GateFailed
    );
    let mut ok = FakeTerm {
        interactive: true,
        reply: "ABC123\n".into(),
    };
    let recs = approve_at_terminal(&st, "lsn_ap_1", &mut ok, "ABC123", "alice", 100).unwrap();
    recs.iter().for_each(|r| st.apply(r));
    assert!(st.lessons["lsn_ap_1"].is_active());

    // CLI subprocess with piped stdio MUST refuse `praxis approve`
    let td = TempDir::new("approve_cli");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    init_repo(&repo);
    assert_eq!(cli(&repo, &home, &["init"]).0, 0);
    let (c, v, _) = cli(&repo, &home, &["approve", "--id", "lsn_ap_1"]);
    assert_eq!(c, 1);
    assert_eq!(
        v.get("error_code").and_then(JsonValue::as_str),
        Some("GATE_FAILED")
    );
}

#[test]
fn slice_b_twelve_candidates_lifecycle_reject_episode_gate_and_plain_surface() {
    let td = TempDir::new("slice_b");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    init_repo(&repo);

    // 1. Create 12 realistic candidates across memory files (4), Relatum .swarmnotes (4), markdown list (4)
    let mem = repo.join("fixtures_mem");
    fs::create_dir_all(&mem).unwrap();
    let mem_items = [
        ("bg_wait.md", "end-turn-wait", "End your turn after starting one background wait", "feedback", "Do not poll in a loop after starting a background wait; end your turn and wake on notification."),
        ("lane_tests.md", "no-workspace-tests", "No workspace-wide test run in a lane", "feedback", "Run only your crate tests inside a lane; never run cargo test --workspace."),
        ("revert_seeds.md", "revert-seeded-faults", "Revert your seeded faults before you stop", "project", "Always revert seeded mutation faults before handing back a worktree."),
        ("skip_user_note.md", "user-profile", "User likes concise summaries", "user", "Should be ignored because type is user, not feedback or project."),
        ("win_paths.md", "windows-ntfs-paths", "Normalize Windows device prefixes before comparing paths", "project", "Strip \\\\?\\ prefixes and fold case on Windows when comparing repository paths."),
    ];
    for (fname, name, desc, ty, body) in mem_items {
        let fm = if ty == "feedback" {
            format!(
                "---\nname: {name}\ndescription: {desc}\nmetadata:\n  type: {ty}\n---\n\n{body}\n"
            )
        } else {
            format!("---\nname: {name}\ndescription: {desc}\ntype: {ty}\n---\n\n{body}\n")
        };
        fs::write(mem.join(fname), fm).unwrap();
    }

    let rel = repo.join(".swarmnotes");
    fs::create_dir_all(rel.join("m5")).unwrap();
    let rel_items = [
        ("m5/lock_rule.md", "rule", "Take exclusive store lock before read-modify-write", "m5-lead", "Never compute next_seq outside store.lock; always wrap read-modify-write in transact."),
        ("m5/cli_conv.md", "convention", "Use PowerShell semicolon instead of double ampersand", "m5-ops", "Windows PowerShell 5.1 rejects && chaining; separate commands with semicolons."),
        ("m5/build_dec.md", "decision", "Cap CARGO_BUILD_JOBS to 2 in multi-agent swarms", "m5-lead", "When multiple agents compile concurrently, set CARGO_BUILD_JOBS=2 to avoid thrashing."),
        ("m5/context_skip.md", "context", "Wave 1 status note", "m5-lead", "Context notes are not rules/conventions/decisions and should be skipped."),
        ("m5/prose_rule.md", "rule", "Ignore lint suppression tokens inside markdown prose", "m5-sec", "Diff suppression scans must inspect only added code lines, not README or CHANGELOG text."),
    ];
    for (relp, kind, sum, auth, body) in rel_items {
        fs::write(
            rel.join(relp),
            format!("---\nkind: {kind}\nsummary: {sum}\nauthor: {auth}\n---\n\n{body}\n"),
        )
        .unwrap();
    }

    let handoff = repo.join("HANDOFF.md");
    fs::write(
        &handoff,
        "# Session Handoff\n\n## Things that cost time\n\
         - Checking real user stores instead of copying to scratch first\n\
         - Asserting wall-clock milliseconds under heavy parallel CPU load\n\
         - Leaving orphaned sleep child processes alive after an oracle timeout\n\
         - Returning empty lists without explaining why_empty and next action\n\n\
         ## Other notes\n- Ignored item under another heading\n",
    )
    .unwrap();

    // Import all 12 candidates via MCP `praxis_candidates_import`
    let mut srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
        .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
        .with_env(None, None, "praxis_", false);

    let (imp1, err1) = mcp_call(
        &mut srv,
        "praxis_candidates_import",
        r#"{"memory_dir":"fixtures_mem","relatum_dir":".swarmnotes","markdown_file":"HANDOFF.md","heading":"Things that cost time"}"#,
    );
    assert!(!err1, "import failed: {imp1}");
    let ij1 = JsonValue::parse(&imp1).unwrap();
    assert_eq!(
        ij1.get("imported_count").and_then(JsonValue::as_u64),
        Some(12)
    );

    // None of the 12 are active; every one keeps source provenance
    let st = load_readonly(&repo.join(".praxis")).unwrap().unwrap();
    assert_eq!(st.lessons.len(), 12);
    assert!(st
        .lessons
        .values()
        .all(|l| !l.is_active() && l.provenance.source.is_some()));

    // Importing twice adds nothing (idempotent)
    let (imp2, err2) = mcp_call(
        &mut srv,
        "praxis_candidates_import",
        r#"{"memory_dir":"fixtures_mem","relatum_dir":".swarmnotes","markdown_file":"HANDOFF.md","heading":"Things that cost time"}"#,
    );
    assert!(!err2);
    let ij2 = JsonValue::parse(&imp2).unwrap();
    assert_eq!(
        ij2.get("imported_count").and_then(JsonValue::as_u64),
        Some(0)
    );
    assert_eq!(
        ij2.get("skipped_existing").and_then(JsonValue::as_u64),
        Some(12)
    );

    // `select` offers the right candidate for a background-wait task, compactly
    let (sel_raw, es) = mcp_call(
        &mut srv,
        "praxis_select",
        r#"{"task":"start one background wait and end your turn","risk_tier":"R1"}"#,
    );
    assert!(!es, "select failed: {sel_raw}");
    let sj = unfence(&sel_raw);
    assert!(sj.get("lessons").unwrap().as_array().unwrap().is_empty());
    let cands = sj.get("candidates").unwrap().as_array().unwrap();
    assert!(!cands.is_empty(), "expected matching candidate: {sj}");
    let top_id = cands[0]
        .get("id")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    assert!(
        cands[0]
            .get("summary")
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_ascii_lowercase()
            .contains("background wait"),
        "expected background-wait candidate first: {cands:?}"
    );
    assert!(cands[0].get("source").and_then(JsonValue::as_str).is_some());
    assert!(
        sj.get("brief_bytes").and_then(JsonValue::as_u64).unwrap() < 900,
        "candidate brief should be compact: {sj}"
    );

    // Reject that candidate via `praxis_reject`
    let (rej_raw, er) = mcp_call(
        &mut srv,
        "praxis_reject",
        &format!(
            r#"{{"id":"{top_id}","reason":"not applicable in interactive mode","agent_id":"worker-1"}}"#
        ),
    );
    assert!(!er, "reject failed: {rej_raw}");

    // Rejected candidate is NEVER offered again
    let (sel_after, _) = mcp_call(
        &mut srv,
        "praxis_select",
        r#"{"task":"start one background wait and end your turn","risk_tier":"R1"}"#,
    );
    let sj_after = unfence(&sel_after);
    assert!(
        !sj_after
            .get("candidates")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c.get("id").and_then(JsonValue::as_str) == Some(top_id.as_str())),
        "rejected candidate was re-offered!"
    );

    // Re-importing from the same text skips it as tombstoned (never re-imported!)
    let (imp3, _) = mcp_call(
        &mut srv,
        "praxis_candidates_import",
        r#"{"memory_dir":"fixtures_mem"}"#,
    );
    let ij3 = JsonValue::parse(&imp3).unwrap();
    assert_eq!(
        ij3.get("imported_count").and_then(JsonValue::as_u64),
        Some(0)
    );
    assert_eq!(
        ij3.get("skipped_tombstoned").and_then(JsonValue::as_u64),
        Some(1)
    );

    // `inspect` by id shows the rejected candidate with its tombstone reason
    let (ins_id, ei) = mcp_call(
        &mut srv,
        "praxis_inspect",
        &format!(r#"{{"id":"{top_id}"}}"#),
    );
    assert!(!ei);
    let iij = unfence(&ins_id);
    assert_eq!(
        iij.get("tombstone")
            .and_then(|t| t.get("reason"))
            .and_then(JsonValue::as_str),
        Some("not applicable in interactive mode")
    );

    // MCP `praxis_reject` refuses active lessons; CLI `praxis reject` accepts them
    let mut act_l = Lesson {
        id: "lsn_active_guard".into(),
        state: LessonState::Ratified,
        summary: "Active verified rule".into(),
        body: "Keep tests green.".into(),
        ..Default::default()
    };
    act_l.activation = Some(Activation {
        by: BY_PERSON.into(),
        at_ms: 1000,
        text: act_l.text_stamp(),
        approver: "owner".into(),
        ..Default::default()
    });
    act_l.stamp = act_l.compute_stamp();
    append_records(
        &repo.join(".praxis"),
        Some(&repo),
        &[WalRecord::UpsertLesson(act_l)],
    )
    .unwrap();
    let (rej_act, era) = mcp_call(
        &mut srv,
        "praxis_reject",
        r#"{"id":"lsn_active_guard","reason":"agent trying to disable active rule"}"#,
    );
    assert!(era, "MCP must refuse rejecting an active lesson: {rej_act}");
    let (cli_rej_code, _, _) = cli(
        &repo,
        &home,
        &[
            "reject",
            "--id",
            "lsn_active_guard",
            "--reason",
            "retired by owner",
        ],
    );
    assert_eq!(cli_rej_code, 0);

    // `praxis lessons --human` prints plain lines including rejection reasons
    let (lc, lv, _) = cli(&repo, &home, &["lessons"]);
    assert_eq!(lc, 0);
    let plain = lv.get("plain").and_then(JsonValue::as_str).unwrap();
    assert!(plain.contains("lsn_active_guard") && plain.contains("retired by owner"));

    // Empty nothing-in-it episode is NOT kept; meaningful episode IS kept
    let (emp_raw, e_emp) = mcp_call(&mut srv, "praxis_ingest", r#"{"role":"main"}"#);
    assert!(!e_emp, "empty episode gate returned error: {emp_raw}");
    let ej = JsonValue::parse(&emp_raw).unwrap();
    assert_eq!(ej.get("kept"), Some(&JsonValue::Bool(false)));
    assert!(ej.get("why_not_kept").and_then(JsonValue::as_str).is_some());
    assert!(load_readonly(&repo.join(".praxis"))
        .unwrap()
        .unwrap()
        .episodes
        .is_empty());

    // Paged episodes inspect + unknown section error + plain tool schemas
    for i in 1..=25 {
        let (ir, ie) = mcp_call(
            &mut srv,
            "praxis_ingest",
            &format!(
                r#"{{"role":"builder","from_log":"test result: ok. {i} passed; 0 failed; 0 ignored;"}}"#
            ),
        );
        assert!(!ie, "ingest {i} failed: {ir}");
    }
    let (ep_page, eep) = mcp_call(
        &mut srv,
        "praxis_inspect",
        r#"{"section":"episodes","limit":5,"offset":0}"#,
    );
    assert!(!eep);
    let pj = unfence(&ep_page);
    assert_eq!(pj.get("episodes").unwrap().as_array().unwrap().len(), 5);
    assert_eq!(
        pj.get("total_episodes").and_then(JsonValue::as_u64),
        Some(25)
    );
    assert_eq!(pj.get("has_more"), Some(&JsonValue::Bool(true)));
    let (bad_sec, ebs) = mcp_call(&mut srv, "praxis_inspect", r#"{"section":"bogus"}"#);
    assert!(ebs, "unknown section must error: {bad_sec}");

    // Verify tools/list has plain words (no banned jargon) and every parameter is described
    let list_raw = srv
        .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .unwrap();
    let lower = list_raw.to_ascii_lowercase();
    for banned in ["canary arm", "oracle pack", "oraclepack", "anti-erosion"] {
        assert!(
            !lower.contains(banned),
            "banned jargon '{banned}' in tools/list"
        );
    }
    let list_j = JsonValue::parse(&list_raw).unwrap();
    for tool in list_j
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap()
    {
        let props = tool
            .get("inputSchema")
            .unwrap()
            .get("properties")
            .unwrap()
            .as_object()
            .unwrap();
        for (k, v) in props {
            assert!(
                v.get("description")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|d| !d.trim().is_empty()),
                "parameter '{k}' on {:?} lacks description",
                tool.get("name")
            );
        }
    }
}

#[test]
fn slice_c_constitution_validation_locking_prose_timeout_and_paths() {
    let td = TempDir::new("slice_c");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    init_repo(&repo);
    assert_eq!(cli(&repo, &home, &["init"]).0, 0);

    // Finding 4a: removing constitution.stamp makes ready/doctor/loader fail loudly
    let stamp = repo.join(".praxis/constitution.stamp");
    let saved_stamp = fs::read_to_string(&stamp).unwrap();
    fs::remove_file(&stamp).unwrap();
    let r = check_ready(&repo, Some(&home), &repo.join(".praxis"));
    assert_eq!(r.get("ready"), Some(&JsonValue::Bool(false)));
    assert_eq!(
        r.get("state").and_then(JsonValue::as_str),
        Some("constitution_tampered")
    );
    let doc = run_doctor_with_env(&repo, Some(&home), &repo.join(".praxis"), |_| None);
    assert_eq!(doc.get("ok"), Some(&JsonValue::Bool(false)));
    let cerr = load_effective_readonly(Some(&home), Some(&repo.join(".praxis"))).unwrap_err();
    assert_eq!(cerr.code, ErrorCode::ConstitutionTampered);
    assert!(cerr
        .path
        .as_deref()
        .unwrap_or("")
        .contains("constitution.stamp"));
    fs::write(&stamp, saved_stamp).unwrap();

    // Finding 4b: unsigned global constitution weakening protections is refused
    let weak_home = td.path().join("weak_home");
    let mut weak = Constitution::default();
    weak.gates.require_zero_suppressions = false;
    write_initial_constitution(&weak_home, &weak).unwrap();
    let werr = load_effective_readonly(Some(&weak_home), Some(&repo.join(".praxis"))).unwrap_err();
    assert_eq!(werr.code, ErrorCode::ConstitutionWeakeningRefused);

    // Finding 5: strict MCP validation refuses unknown/mistyped params, missing from_log path,
    // and unknown signals keys WITHOUT mutating store or reverting active lessons!
    let mut act = Lesson {
        id: "lsn_f5_guard".into(),
        state: LessonState::Ratified,
        summary: "Guard against bad input".into(),
        body: "Reject typos.".into(),
        ..Default::default()
    };
    act.activation = Some(Activation {
        by: BY_PERSON.into(),
        at_ms: 1000,
        text: act.text_stamp(),
        approver: "owner".into(),
        ..Default::default()
    });
    act.stamp = act.compute_stamp();
    append_records(
        &repo.join(".praxis"),
        Some(&repo),
        &[WalRecord::UpsertLesson(act)],
    )
    .unwrap();
    let mut srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
        .with_store_dirs(Some(repo.join(".praxis")), Some(home.clone()))
        .with_env(None, None, "praxis_", false);

    for (tool, bad_args) in [
        ("praxis_select", r#"{"unknown_param":123}"#),
        ("praxis_select", r#"{"budget_bytes":"not_an_int"}"#),
        ("praxis_ingest", r#"{"from_log":"logs/does_not_exist.log"}"#),
        (
            "praxis_ingest",
            r#"{"injected_lessons":["lsn_f5_guard"],"signals":{"gen1_passed":true}}"#,
        ),
    ] {
        let (msg, is_err) = mcp_call(&mut srv, tool, bad_args);
        assert!(is_err, "{tool} {bad_args} must error, got: {msg}");
    }
    let st_after = load_readonly(&repo.join(".praxis")).unwrap().unwrap();
    assert!(
        st_after.episodes.is_empty(),
        "refused calls mutated episodes!"
    );
    assert!(
        st_after.lessons["lsn_f5_guard"].is_active(),
        "refused call reverted active lesson!"
    );

    // Finding 6: 16 parallel ingests get 16 distinct sequence numbers 1..=16
    let par_td = TempDir::new("f6_par");
    let (p_repo, p_home) = (par_td.path().join("repo"), par_td.path().join("home"));
    init_repo(&p_repo);
    assert_eq!(cli(&p_repo, &p_home, &["init"]).0, 0);
    let att = par_td.path().join("ok.json");
    fs::write(
        &att,
        r#"{"gen1_pass":true,"tests_executed":2,"tests_passed":2,"tests_failed":0,"denominator_honest":true}"#,
    )
    .unwrap();
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let r = p_repo.clone();
            let h = p_home.clone();
            let a = att.clone();
            thread::spawn(move || {
                let (code, v, se) = cli(
                    &r,
                    &h,
                    &[
                        "ingest",
                        "--files",
                        "src/store.rs",
                        "--attestation",
                        a.to_str().unwrap(),
                    ],
                );
                assert_eq!(code, 0, "parallel ingest failed: out={v} err={se}");
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let pst = load_readonly(&p_repo.join(".praxis")).unwrap().unwrap();
    let mut seqs: Vec<u64> = pst.episodes.iter().map(|e| e.seq).collect();
    seqs.sort();
    assert_eq!(seqs, (1..=16).collect::<Vec<u64>>());

    // Finding 7: real sibling store layouts (.adsertio/claims, coordination.jsonl, .libellus/agents, atlas.bin)
    let sib_td = TempDir::new("f7_sib");
    let sr = sib_td.path();
    fs::create_dir_all(sr.join(".adsertio/claims")).unwrap();
    fs::write(
        sr.join(".adsertio/claims/c1.json"),
        r#"{"status":"verified"}"#,
    )
    .unwrap();
    fs::create_dir_all(sr.join(".coordinationhub")).unwrap();
    fs::write(
        sr.join(".coordinationhub/coordination.jsonl"),
        "{\"kind\":\"seam_defect\",\"msg\":\"mismatch\"}\n",
    )
    .unwrap();
    fs::create_dir_all(sr.join(".libellus/agents")).unwrap();
    fs::create_dir_all(sr.join(".atlas")).unwrap();
    fs::write(sr.join(".atlas/atlas.bin"), b"ATLAS").unwrap();
    let snap = collect_suite_snapshot_with_env(sr, None, |_| None);
    let st_of = |t: &str| {
        snap.tool_ledger
            .iter()
            .find(|r| r.tool == t)
            .unwrap()
            .status
    };
    assert_eq!(st_of("adsertio"), ToolStatus::Pass);
    assert_eq!(st_of("coordinationhub"), ToolStatus::Pass);
    assert_eq!(st_of("libellus"), ToolStatus::Pass);
    assert_eq!(st_of("atlas"), ToolStatus::Pass);
    assert_eq!(snap.signals_patch.seam_defects, Some(1));
    assert_eq!(snap.signals_patch.critic_precision, Some(1.0));

    // Finding 8: prose mentioning #[allow( in README.md gives 0 suppressions; code gives 1
    let prose_diff = "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,0 +2 @@\n+Never add #[allow(dead_code)] or #[ignore] in tests.\n";
    let ex_prose = extract_from_log(
        "test result: ok. 4 passed; 0 failed; 0 ignored;",
        Some(prose_diff),
        &["README.md".into()],
    );
    assert_eq!(ex_prose.signals.suppressions_added, 0);
    assert!(ex_prose.signals.gen1_pass);
    let code_diff = "diff --git a/src/store.rs b/src/store.rs\n--- a/src/store.rs\n+++ b/src/store.rs\n@@ -1,0 +2 @@\n+#[allow(dead_code)]\n";
    let ex_code = extract_from_log(
        "test result: ok. 4 passed; 0 failed; 0 ignored;",
        Some(code_diff),
        &["src/store.rs".into()],
    );
    assert_eq!(ex_code.signals.suppressions_added, 1);
    assert!(!ex_code.signals.gen1_pass);

    // Finding 9: oracle timeout kills child process tree and returns promptly
    #[cfg(windows)]
    let sleep_cmd = r#"[["cmd","/C","powershell -NoProfile -Command Start-Sleep -Seconds 15"]]"#;
    #[cfg(not(windows))]
    let sleep_cmd = r#"[["sh","-c","sleep 15"]]"#;
    let sleeper = OraclePack {
        id: "orc_timeout_tree".into(),
        kind: OracleKind::CommandProbe,
        summary: "sleep tree test".into(),
        spec: JsonValue::parse(&format!(
            r#"{{"probe_type":"command_probe","timeout_ms":600,"commands":{sleep_cmd}}}"#
        ))
        .unwrap(),
        ..Default::default()
    };
    let t0 = Instant::now();
    let res = run_oracle(&sleeper, &repo, false);
    let elapsed = t0.elapsed();
    assert!(!res.passed && res.findings.iter().any(|f| f.contains("timed out")));
    assert!(
        elapsed < Duration::from_secs(6),
        "oracle timeout waited on child tree: {elapsed:?}"
    );

    // Finding 12: absolute or differently-cased --files gives identical test-plan verdict
    let abs_f = repo.join("src/store.rs").to_string_lossy().into_owned();
    let (_, tp_rel, _) = cli(&repo, &home, &["test-plan", "--files", "src/store.rs"]);
    let (_, tp_abs, _) = cli(&repo, &home, &["test-plan", "--files", &abs_f]);
    assert_eq!(tp_rel.get("verdict"), tp_abs.get("verdict"));
    assert_eq!(
        tp_rel.get("uncovered_targets"),
        tp_abs.get("uncovered_targets")
    );
    if cfg!(windows) {
        let (_, tp_case, _) = cli(&repo, &home, &["test-plan", "--files", "SRC\\STORE.RS"]);
        assert_eq!(tp_rel.get("verdict"), tp_case.get("verdict"));
        assert_eq!(
            tp_rel.get("uncovered_targets"),
            tp_case.get("uncovered_targets")
        );
    }
}
