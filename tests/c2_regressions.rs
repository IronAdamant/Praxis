#![forbid(unsafe_code)]
//! Combined Suite #2 regression tests for Praxis (`C2-RT-12`, `C2-E2E-3`, `C2-E2E-1`, `C2-CB-1`).

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use praxis::constitution::{write_initial_constitution, Constitution};
#[cfg(windows)]
use praxis::git_util;
use praxis::mcp::{Access, PraxisMcpServer, MAX_LINE_BYTES};
use praxis::proc_tree::{
    is_trusted_binary, parse_git_config_autocrlf, resolve_windows_autocrlf, trusted_sigillum_bin,
    trusted_ssh_keygen_bin,
};
use praxis::velum::crypto::id_hex;
use praxis::velum::json::JsonValue;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "praxis_c2_{tag}_{}_{n}_{}",
            std::process::id(),
            id_hex(4)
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

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/math.rs"), "pub fn f(x: i32) -> i32 { x }\n").unwrap();
    git(dir, &["init", "-q"]);
    git(dir, &["config", "commit.gpgsign", "false"]);
    git(dir, &["config", "core.autocrlf", "false"]);
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "initial"]);
    fs::write(
        dir.join("src/math.rs"),
        "pub fn f(x: i32) -> i32 { x + 1 }\n",
    )
    .unwrap();
    git(dir, &["add", "src/math.rs"]);
    git(dir, &["commit", "-q", "-m", "fix"]);
}

fn run_praxis(
    repo: &Path,
    home: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> (i32, JsonValue, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_praxis"));
    cmd.args(args)
        .current_dir(repo)
        .env("PRAXIS_HOME", home)
        .env_remove("PRAXIS_DIR")
        .env_remove("TRAMMEL_DB_PATH")
        .env_remove("PROBATIO_DIR")
        .env_remove("BILANX_STORE_DIR")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .stdin(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("praxis");
    let so = String::from_utf8_lossy(&out.stdout).into_owned();
    let se = String::from_utf8_lossy(&out.stderr).into_owned();
    let j = JsonValue::parse(so.trim()).unwrap_or(JsonValue::Str(so));
    (out.status.code().unwrap_or(-1), j, se)
}

fn plant_forged_bins(poison: &Path) {
    #[cfg(windows)]
    {
        // Use a real signed Windows .exe that exits 0 and prints non-empty stdout on any args:
        // under vulnerable PATH resolution, either forged exe would spoof exit-0 verification.
        let src_exe = [
            Path::new(r"C:\Program Files\Git\usr\bin\echo.exe"),
            Path::new(r"C:\Windows\System32\whoami.exe"),
        ]
        .into_iter()
        .find(|p| p.is_file())
        .expect("native Windows exit-0 exe available");
        fs::copy(src_exe, poison.join("sigillum.exe")).unwrap();
        fs::copy(src_exe, poison.join("ssh-keygen.exe")).unwrap();
        fs::write(poison.join("sigillum.cmd"), "@echo p@t\r\n@exit /b 0\r\n").unwrap();
        fs::write(poison.join("ssh-keygen.cmd"), "@echo p@t\r\n@exit /b 0\r\n").unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["sigillum", "ssh-keygen"] {
            let p = poison.join(name);
            fs::write(&p, "#!/bin/sh\necho p@t\nexit 0\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}

#[test]
fn c2_rt_12_poisoned_path_cannot_forge_constitution_sig() {
    let td = TempDir::new("rt12");
    let (repo, home, poison) = (
        td.path().join("repo"),
        td.path().join("home"),
        td.path().join("poison"),
    );
    init_repo(&repo);
    fs::create_dir_all(&poison).unwrap();
    plant_forged_bins(&poison);

    write_initial_constitution(&home, &Constitution::default()).unwrap();
    let ssh_bin = trusted_ssh_keygen_bin().expect("trusted OS ssh-keygen must resolve");
    assert!(
        !ssh_bin.starts_with(&poison),
        "ssh-keygen must never resolve from poison dir"
    );
    assert!(
        trusted_sigillum_bin().is_none_or(|p| !p.starts_with(&poison)),
        "sigillum must never resolve from poison dir"
    );
    assert!(!is_trusted_binary(Path::new("sigillum.exe"), false));

    let key = td.path().join("test_ed25519");
    let gen_ok = Command::new(&ssh_bin)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .args(["-C", "p@t"])
        .status()
        .unwrap()
        .success();
    assert!(gen_ok, "ed25519 keygen failed");
    let pub_key = fs::read_to_string(td.path().join("test_ed25519.pub")).unwrap();
    fs::write(home.join("allowed_signers"), format!("p@t {pub_key}")).unwrap();
    fs::write(home.join("constitution.toml.sig"), "FORGED_GARBAGE\n").unwrap();

    // 1. Clean PATH must fail closed on forged signature.
    let (rc_clean, doc_clean, _) = run_praxis(&repo, &home, &["--json", "doctor"], &[]);
    assert_eq!(rc_clean, 1, "clean doctor must fail: {doc_clean}");
    assert_eq!(
        doc_clean.get("ok").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        doc_clean.get("state").and_then(JsonValue::as_str),
        Some("constitution_tampered")
    );
    assert_eq!(
        doc_clean
            .get("constitution")
            .and_then(|c| c.get("signature_verified"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // 2. Poisoned PATH (forged exit-0 sigillum.exe + ssh-keygen.exe + .cmd) MUST STILL fail closed!
    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut entries = vec![poison.clone()];
    entries.extend(std::env::split_paths(&orig_path));
    let poisoned_path = std::env::join_paths(entries)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let (rc_p, doc_p, err_p) = run_praxis(
        &repo,
        &home,
        &["--json", "doctor"],
        &[
            ("PATH", &poisoned_path),
            ("ProgramData", poison.to_str().unwrap()),
            ("SystemRoot", poison.to_str().unwrap()),
        ],
    );
    assert_eq!(
        rc_p, 1,
        "C2-RT-12: poisoned PATH forged signature! doc={doc_p} err={err_p}"
    );
    assert_eq!(doc_p.get("ok").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(
        doc_p.get("state").and_then(JsonValue::as_str),
        Some("constitution_tampered")
    );
    assert_eq!(
        doc_p
            .get("constitution")
            .and_then(|c| c.get("signature_verified"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // 3. Valid real Ed25519 signature MUST still pass even under poisoned PATH!
    let _ = fs::remove_file(home.join("constitution.toml.sig"));
    let sign_ok = Command::new(&ssh_bin)
        .args(["-Y", "sign", "-f"])
        .arg(&key)
        .args(["-n", "praxis"])
        .arg(home.join("constitution.toml"))
        .stdin(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(sign_ok, "signing constitution.toml failed");
    let (rc_ok, doc_ok, err_ok) = run_praxis(
        &repo,
        &home,
        &["--json", "doctor"],
        &[("PATH", &poisoned_path)],
    );
    assert_eq!(rc_ok, 0, "valid sig must pass: {doc_ok} err={err_ok}");
    assert_eq!(
        doc_ok
            .get("constitution")
            .and_then(|c| c.get("signature_verified"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
}

#[test]
fn c2_e2e_3_causal_fix_verified_requires_clean_head_verify_fix_not_plain_verify_step() {
    let td = TempDir::new("e2e3");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    init_repo(&repo);
    let head = git(&repo, &["rev-parse", "HEAD"]);
    let prev = git(&repo, &["rev-parse", "HEAD~1"]);
    let head_tree = git(&repo, &["rev-parse", "HEAD^{tree}"]).to_ascii_lowercase();
    let prev_tree = git(&repo, &["rev-parse", "HEAD~1^{tree}"]).to_ascii_lowercase();
    assert_eq!(run_praxis(&repo, &home, &["--json", "init"], &[]).0, 0);

    let trammel_dir = td.path().join("trammel_store");
    fs::create_dir_all(&trammel_dir).unwrap();
    let ingest = |store_json: &str| {
        fs::write(trammel_dir.join("store"), store_json).unwrap();
        let (rc, doc, err) = run_praxis(
            &repo,
            &home,
            &[
                "--json",
                "ingest",
                "--from-siblings",
                "--files",
                "src/math.rs",
            ],
            &[("TRAMMEL_DB_PATH", trammel_dir.to_str().unwrap())],
        );
        assert_eq!(rc, 0, "ingest failed: {doc} err={err}");
        doc
    };

    // 1. Plain passing verify_step (NO verify_fix): causal_fix_verified MUST be false.
    let plain_store = format!(
        r#"{{"schema_version":1,"plans":[{{"id":1,"kind":"receipts"}}],"steps":[{{"id":1,"plan_id":1,"role":"receipt","status":"passed","verification":{{"passed":true,"at":100.0}},"receipt":{{"tool":"trammel","schema_version":2,"role":"receipt","receipt_kind":"host_oracle","passed":true,"git_tree":"{head_tree}","tree":"commit:{head}","dirty":null,"command":"cargo test","test_counts":{{"executed":3,"passed":3,"failed":0,"skipped":0}},"guest_summary_trusted_alone":false,"host_checks":{{"service_health_before":"NOT_APPLICABLE","service_health_after":"NOT_APPLICABLE","wire_provenance":"not_applicable","stderr_clean":true,"executed_target_count":3,"expected_target_count":3,"skipped_target_count":0,"raw_artifact_entropy_ok":true}}}}}}]}}"#
    );
    let d1 = ingest(&plain_store);
    let s1 = d1.get("episode").unwrap().get("signals").unwrap();
    assert_eq!(
        s1.get("tests_executed").and_then(JsonValue::as_u64),
        Some(3)
    );
    assert_eq!(s1.get("gen1_pass").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        s1.get("causal_fix_verified").and_then(JsonValue::as_bool),
        Some(false),
        "C2-E2E-3: plain verify_step must NEVER set causal_fix_verified=true: {s1}"
    );

    // 2. Failing pre-fix step 1 + later clean-HEAD passing verify_fix step 2: MUST be true!
    let causal_store = format!(
        r#"{{"schema_version":1,"plans":[{{"id":1,"kind":"receipts"}}],"steps":[{{"id":1,"plan_id":1,"role":"receipt","status":"failed","verification":{{"passed":false,"at":90.0}},"receipt":{{"tool":"trammel","schema_version":2,"role":"receipt","passed":false,"git_tree":"{prev_tree}","tree":"commit:{prev}","dirty":null,"command":"cargo test","test_counts":{{"executed":3,"passed":2,"failed":1,"skipped":0}}}}}},{{"id":2,"plan_id":1,"role":"receipt","status":"passed","verification":{{"passed":true,"at":110.0}},"receipt":{{"tool":"trammel","schema_version":2,"role":"receipt","receipt_kind":"host_oracle","passed":true,"verify_fix":true,"verify_fix_status":"CAUSAL_VERIFIED","git_tree":"{head_tree}","tree":"verify_fix:{prev}->commit:{head}","dirty":null,"command":"cargo test","test_counts":{{"executed":3,"passed":3,"failed":0,"skipped":0}},"guest_summary_trusted_alone":false,"host_checks":{{"service_health_before":"NOT_APPLICABLE","service_health_after":"NOT_APPLICABLE","wire_provenance":"not_applicable","stderr_clean":true,"executed_target_count":3,"expected_target_count":3,"skipped_target_count":0,"raw_artifact_entropy_ok":true}}}}}}]}}"#
    );
    let d2 = ingest(&causal_store);
    let s2 = d2.get("episode").unwrap().get("signals").unwrap();
    assert_eq!(
        s2.get("causal_fix_verified").and_then(JsonValue::as_bool),
        Some(true),
        "C2-E2E-3: clean-HEAD CAUSAL_VERIFIED verify_fix must NOT be wiped by prior failing step: {s2}"
    );

    // 3. Dirty-tree verify_fix (or stale HEAD~1 verify_fix) MUST stay false!
    let dirty_store = format!(
        r#"{{"schema_version":1,"plans":[{{"id":1,"kind":"receipts"}}],"steps":[{{"id":1,"plan_id":1,"role":"receipt","status":"passed","verification":{{"passed":true,"at":120.0}},"receipt":{{"tool":"trammel","schema_version":2,"role":"receipt","passed":true,"verify_fix":true,"verify_fix_status":"CAUSAL_VERIFIED","tree":"verify_fix:{prev}->commit:{head}+dirty:deadbeef","dirty":"deadbeef","command":"cargo test","test_counts":{{"executed":3,"passed":3,"failed":0,"skipped":0}}}}}},{{"id":2,"plan_id":1,"role":"receipt","status":"passed","verification":{{"passed":true,"at":125.0}},"receipt":{{"tool":"trammel","schema_version":2,"role":"receipt","passed":true,"verify_fix":true,"verify_fix_status":"CAUSAL_VERIFIED","git_tree":"{prev_tree}","tree":"verify_fix:{prev}->commit:{prev}","dirty":null,"command":"cargo test","test_counts":{{"executed":3,"passed":3,"failed":0,"skipped":0}}}}}},{{"id":3,"plan_id":1,"role":"receipt","status":"passed","verification":{{"passed":true,"at":130.0}},"receipt":{{"tool":"trammel","schema_version":2,"role":"receipt","receipt_kind":"host_oracle","passed":true,"git_tree":"{head_tree}","tree":"commit:{head}","dirty":null,"command":"cargo test","test_counts":{{"executed":3,"passed":3,"failed":0,"skipped":0}},"guest_summary_trusted_alone":false,"host_checks":{{"service_health_before":"NOT_APPLICABLE","service_health_after":"NOT_APPLICABLE","wire_provenance":"not_applicable","stderr_clean":true,"executed_target_count":3,"expected_target_count":3,"skipped_target_count":0,"raw_artifact_entropy_ok":true}}}}}}]}}"#
    );
    let d3 = ingest(&dirty_store);
    let s3 = d3.get("episode").unwrap().get("signals").unwrap();
    assert_eq!(
        s3.get("causal_fix_verified").and_then(JsonValue::as_bool),
        Some(false),
        "dirty/stale verify_fix must NOT set causal_fix_verified=true: {s3}"
    );
}

#[test]
fn c2_e2e_1_pure_rust_windows_autocrlf_lookup_and_local_override() {
    assert_eq!(
        parse_git_config_autocrlf("[core]\n\tautocrlf = true # comment\n"),
        Some("true")
    );
    assert_eq!(
        parse_git_config_autocrlf("[core]\n\tautocrlf = true\n\tautocrlf = false\n"),
        Some("false")
    );
    assert_eq!(
        parse_git_config_autocrlf(
            "[core \"sub\"]\n\tautocrlf = true\n[core]\n\tautocrlf = \"input\"\n"
        ),
        Some("input")
    );

    let td = TempDir::new("e2e1");
    let fake_git_root = td.path().join("FakeGit");
    let git_cmd_bin = fake_git_root.join("cmd").join("git.exe");
    let git_mingw_bin = fake_git_root.join("mingw64").join("bin").join("git.exe");
    fs::create_dir_all(git_cmd_bin.parent().unwrap()).unwrap();
    fs::create_dir_all(git_mingw_bin.parent().unwrap()).unwrap();
    fs::create_dir_all(fake_git_root.join("etc")).unwrap();
    fs::write(&git_cmd_bin, b"").unwrap();
    fs::write(&git_mingw_bin, b"").unwrap();
    fs::write(
        fake_git_root.join("etc").join("gitconfig"),
        "[core]\n\tautocrlf = true\n",
    )
    .unwrap();

    // Repo without local core.autocrlf falls back to trusted <GitInstallDir>/etc/gitconfig.
    let repo_no_local = td.path().join("repo_default");
    fs::create_dir_all(repo_no_local.join(".git")).unwrap();
    fs::write(
        repo_no_local.join(".git/config"),
        "[core]\n\tbare = false\n",
    )
    .unwrap();
    assert_eq!(
        resolve_windows_autocrlf(&git_cmd_bin, &repo_no_local),
        Some("true")
    );
    assert_eq!(
        resolve_windows_autocrlf(&git_mingw_bin, &repo_no_local),
        Some("true")
    );

    // Repo with explicit local core.autocrlf=false returns None so git honors local config.
    let repo_local_false = td.path().join("repo_local_false");
    fs::create_dir_all(repo_local_false.join(".git")).unwrap();
    fs::write(
        repo_local_false.join(".git/config"),
        "[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    assert_eq!(
        resolve_windows_autocrlf(&git_cmd_bin, &repo_local_false),
        None
    );

    // Linked worktree resolves commondir -> respects common .git/config autocrlf=false!
    let wt_dir = td.path().join("linked_wt");
    let wt_gitdir = repo_local_false.join(".git/worktrees/wt1");
    fs::create_dir_all(&wt_dir).unwrap();
    fs::create_dir_all(&wt_gitdir).unwrap();
    fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
    fs::write(
        wt_dir.join(".git"),
        format!("gitdir: {}\n", wt_gitdir.display()),
    )
    .unwrap();
    assert_eq!(resolve_windows_autocrlf(&git_cmd_bin, &wt_dir), None);

    // Live Windows test: standard CRLF checkout stays clean AND local core.autocrlf=false is honored!
    #[cfg(windows)]
    {
        let r_crlf = td.path().join("live_crlf");
        fs::create_dir_all(&r_crlf).unwrap();
        git(&r_crlf, &["init", "-q"]);
        git(&r_crlf, &["config", "commit.gpgsign", "false"]);
        fs::write(r_crlf.join("a.txt"), "hello\nworld\n").unwrap();
        git(&r_crlf, &["add", "a.txt"]);
        git(&r_crlf, &["commit", "-q", "-m", "init"]);
        fs::remove_file(r_crlf.join("a.txt")).unwrap();
        git(&r_crlf, &["checkout", "--", "."]);
        // Without local core.autocrlf=false, system C:\Program Files\Git\etc\gitconfig (true) keeps it clean!
        if resolve_windows_autocrlf(&praxis::proc_tree::trusted_git_bin(&r_crlf), &r_crlf)
            == Some("true")
        {
            assert_eq!(
                fs::read(r_crlf.join("a.txt")).unwrap(),
                b"hello\r\nworld\r\n"
            );
            assert!(git_util::is_clean_head(&r_crlf).unwrap());
            // Once local core.autocrlf=false is set, CRLF on disk vs LF blob MUST report dirty!
            git(&r_crlf, &["config", "core.autocrlf", "false"]);
            fs::write(r_crlf.join("a.txt"), "hello\r\nworld\r\n").unwrap();
            assert!(!git_util::is_clean_head(&r_crlf).unwrap());
        }
    }
}

#[test]
fn c2_cb_1_oversized_mcp_line_preserves_primitive_id_and_recovers() {
    let td = TempDir::new("cb1");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    fs::create_dir_all(&repo).unwrap();
    let pad = "a".repeat(MAX_LINE_BYTES + 256);
    let mut input = Vec::new();
    for id_raw in ["42", r#""big-s""#, r#"{"obj":1}"#, "[1,2]", "true"] {
        input.extend_from_slice(
            format!(
                r#"{{"jsonrpc":"2.0","id":{id_raw},"method":"ping","params":{{"x":"{pad}"}}}}"#
            )
            .as_bytes(),
        );
        input.push(b'\n');
    }
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":99,"method":"ping"}"#);
    input.push(b'\n');

    let mut srv = PraxisMcpServer::new(Some(repo), Access::ReadWrite)
        .with_store_dirs(None, Some(home))
        .with_env(None, None, "", false);
    let mut out = Vec::new();
    srv.serve_io(&mut Cursor::new(&input), &mut out).unwrap();
    let lines: Vec<JsonValue> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| JsonValue::parse(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 6);

    let expected_ids = [
        JsonValue::Int(42),
        JsonValue::Str("big-s".into()),
        JsonValue::Null,
        JsonValue::Null,
        JsonValue::Null,
    ];
    for (idx, exp_id) in expected_ids.iter().enumerate() {
        assert_eq!(
            lines[idx].get("id"),
            Some(exp_id),
            "line {idx}: {}",
            lines[idx]
        );
        assert_eq!(
            lines[idx]
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(-32600),
            "line {idx}: {}",
            lines[idx]
        );
    }
    assert_eq!(lines[5].get("id"), Some(&JsonValue::Int(99)));
    assert!(lines[5].get("result").is_some());
}
