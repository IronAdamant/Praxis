#![forbid(unsafe_code)]
//! Meta-Review #2 regression tests for Praxis (`MR2-S-13`, `MR2-S-15`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use praxis::mcp::{Access, PraxisMcpServer};
use praxis::proc_tree::{
    is_trusted_binary, parse_git_config_autocrlf, resolve_windows_autocrlf, trusted_git_bin,
    trusted_kill_bin, try_trusted_git_bin,
};
use praxis::velum::crypto::id_hex;
use praxis::velum::json::JsonValue;
use praxis::velum::mcp::McpHandler;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "praxis_mr2_{tag}_{}_{n}_{}",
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

#[test]
fn mr2_s13_trusted_kill_and_git_ignore_systemroot_path_and_reject_symlinks() {
    let td = TempDir::new("s13");
    let (repo, home, poison) = (
        td.path().join("repo"),
        td.path().join("home"),
        td.path().join("poison"),
    );
    init_repo(&repo);
    fs::create_dir_all(&poison).unwrap();

    // 1. Fixed trusted OS kill & git binaries resolve with full ancestor verification.
    let kill_bin = trusted_kill_bin().expect("trusted OS kill/taskkill binary must resolve");
    assert!(is_trusted_binary(&kill_bin, true), "kill_bin={kill_bin:?}");
    let git_bin = try_trusted_git_bin().expect("trusted OS git binary must resolve");
    assert!(is_trusted_binary(&git_bin, true), "git_bin={git_bin:?}");
    assert_eq!(trusted_git_bin(&repo), git_bin);

    // 2. Ancestor directory junction / symlink MUST be rejected by is_trusted_binary.
    let real_bin_dir = td.path().join("real_dir");
    let link_bin_dir = td.path().join("link_dir");
    fs::create_dir_all(&real_bin_dir).unwrap();
    let real_file = real_bin_dir.join("tool.exe");
    fs::write(&real_file, b"stub").unwrap();
    #[cfg(windows)]
    {
        let st = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_bin_dir.display().to_string(),
                &real_bin_dir.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(st.status.success(), "mklink /J failed");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&real_file, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&real_bin_dir, &link_bin_dir).unwrap();
    }
    assert!(
        !is_trusted_binary(&link_bin_dir.join("tool.exe"), false),
        "ancestor symlink/junction must be rejected"
    );
    #[cfg(windows)]
    let _ = fs::remove_dir(&link_bin_dir);
    #[cfg(unix)]
    let _ = fs::remove_file(&link_bin_dir);

    // 3. Hostile SystemRoot + PATH cannot hijack git or kill_tree (taskkill/kill).
    let canary = poison.join("hijack_canary.txt");
    #[cfg(windows)]
    {
        fs::create_dir_all(poison.join("System32")).unwrap();
        let benign = Path::new(r"C:\Windows\System32\whoami.exe");
        assert!(benign.is_file());
        fs::copy(benign, poison.join("System32\\taskkill.exe")).unwrap();
        fs::copy(benign, poison.join("git.exe")).unwrap();
        let bat = format!(
            "@echo off\r\necho HIT>>\"{}\"\r\nexit /b 1\r\n",
            canary.display()
        );
        fs::write(poison.join("taskkill.cmd"), &bat).unwrap();
        fs::write(poison.join("git.cmd"), &bat).unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["kill", "git"] {
            let p = poison.join(name);
            fs::write(
                &p,
                format!("#!/bin/sh\necho HIT >> \"{}\"\nexit 1\n", canary.display()),
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    let mut path_entries = vec![poison.clone()];
    path_entries.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let poisoned_path = std::env::join_paths(path_entries).unwrap();
    let fake_sysroot = if cfg!(windows) {
        r"Z:\NonExistentSystemRoot"
    } else {
        poison.to_str().unwrap()
    };

    // (a) `praxis test-plan` invokes git: ignores forged SystemRoot & PATH!
    let tp = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args(["--json", "test-plan", "--base", "HEAD~1"])
        .current_dir(&repo)
        .env("PRAXIS_HOME", &home)
        .env("SystemRoot", fake_sysroot)
        .env("PATH", &poisoned_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        tp.status.success(),
        "test-plan failed under forged SystemRoot/PATH: stdout={} stderr={}",
        String::from_utf8_lossy(&tp.stdout),
        String::from_utf8_lossy(&tp.stderr)
    );
    assert!(!canary.exists(), "forged PATH git shim executed!");

    // (b) Trigger `kill_tree` via a short-timeout quarantined oracle under forged SystemRoot + PATH!
    let sleep_cmd = if cfg!(windows) {
        r#"["ping","-n","30","127.0.0.1"]"#
    } else {
        r#"["sleep","30"]"#
    };
    let srv = PraxisMcpServer::new(Some(repo.clone()), Access::ReadWrite)
        .with_store_dirs(None, Some(home.clone()));
    let added = srv.call_tool(
        "praxis_oracle",
        &JsonValue::parse(&format!(
            r#"{{"action":"add","pack":{{"id":"orc_mr2_slow","kind":"command_probe","state":"quarantined_oracle","summary":"timeout kill_tree probe","spec":{{"probe_type":"command_probe","timeout_ms":150,"commands":[{sleep_cmd}]}}}}}}"#
        ))
        .unwrap(),
    );
    assert!(!added.is_error, "add slow oracle failed: {}", added.text);

    let kill_run = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args([
            "--json",
            "oracle",
            "run",
            "--id",
            "orc_mr2_slow",
            "--allow-quarantined",
            "--project-root",
        ])
        .arg(&repo)
        .env("PRAXIS_HOME", &home)
        .env("SystemRoot", &poison)
        .env("PATH", &poisoned_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let kill_stdout = String::from_utf8_lossy(&kill_run.stdout);
    assert!(
        kill_stdout.contains("timed out"),
        "expected bounded timeout termination, got: {kill_stdout}"
    );
    assert!(!canary.exists(), "forged PATH taskkill/kill shim executed!");
}

#[test]
fn mr2_s15_windows_autocrlf_bom_bare_boolean_and_main_worktree_config() {
    // 1. UTF-8 BOM + bare boolean keys under [core] (and subsection rejection).
    assert_eq!(
        parse_git_config_autocrlf("\u{FEFF}[core]\n\tautocrlf = false\n"),
        Some("false")
    );
    assert_eq!(
        parse_git_config_autocrlf("\u{FEFF}[core]\n\tautocrlf\n"),
        Some("true")
    );
    assert_eq!(
        parse_git_config_autocrlf("[core]\n\tautocrlf # comment = false\n"),
        Some("true")
    );
    assert_eq!(
        parse_git_config_autocrlf("[core]\n\tautocrlf = false\n\tautocrlf\n"),
        Some("true")
    );
    assert_eq!(
        parse_git_config_autocrlf("[core]\n\tautocrlf\n\tautocrlf = false\n"),
        Some("false")
    );
    assert_eq!(
        parse_git_config_autocrlf("[core \"sub\"]\n\tautocrlf\n"),
        None
    );

    let td = TempDir::new("s15");
    let fake_git = td.path().join("FakeGit");
    let git_bin = fake_git.join("cmd/git.exe");
    fs::create_dir_all(git_bin.parent().unwrap()).unwrap();
    fs::create_dir_all(fake_git.join("etc")).unwrap();
    fs::write(&git_bin, b"").unwrap();
    fs::write(
        fake_git.join("etc/gitconfig"),
        "\u{FEFF}[core]\n\tautocrlf\n",
    )
    .unwrap();

    // 2. BOM-prefixed system gitconfig with bare `autocrlf` returns Some("true") when local unset.
    let r_plain = td.path().join("r_plain");
    fs::create_dir_all(r_plain.join(".git")).unwrap();
    fs::write(r_plain.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    assert_eq!(resolve_windows_autocrlf(&git_bin, &r_plain), Some("true"));

    // 3. BOM-prefixed local `.git/config` and bare boolean local `autocrlf` suppress system fallback.
    let r_bom = td.path().join("r_bom");
    fs::create_dir_all(r_bom.join(".git")).unwrap();
    fs::write(
        r_bom.join(".git/config"),
        "\u{FEFF}[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    assert_eq!(resolve_windows_autocrlf(&git_bin, &r_bom), None);

    let r_bare = td.path().join("r_bare");
    fs::create_dir_all(r_bare.join(".git")).unwrap();
    fs::write(r_bare.join(".git/config"), "[core]\n\tautocrlf\n").unwrap();
    assert_eq!(resolve_windows_autocrlf(&git_bin, &r_bare), None);

    // 4. Main-worktree `<git_dir>/config.worktree` respected iff `extensions.worktreeConfig` is enabled.
    let r_wt = td.path().join("r_main_wt");
    fs::create_dir_all(r_wt.join(".git")).unwrap();
    fs::write(r_wt.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    fs::write(
        r_wt.join(".git/config.worktree"),
        "\u{FEFF}[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    assert_eq!(
        resolve_windows_autocrlf(&git_bin, &r_wt),
        Some("true"),
        "inactive main-worktree config.worktree without extensions.worktreeConfig must be ignored"
    );

    fs::write(
        r_wt.join(".git/config"),
        "\u{FEFF}[extensions]\n\tworktreeConfig = true\n",
    )
    .unwrap();
    assert_eq!(
        resolve_windows_autocrlf(&git_bin, &r_wt),
        None,
        "main-worktree config.worktree must suppress system autocrlf when extensions.worktreeConfig=true"
    );

    fs::write(r_wt.join(".git/config"), "[extensions]\n\tworktreeConfig\n").unwrap();
    fs::write(r_wt.join(".git/config.worktree"), "[core]\n\tautocrlf\n").unwrap();
    assert_eq!(
        resolve_windows_autocrlf(&git_bin, &r_wt),
        None,
        "bare extensions.worktreeConfig + bare config.worktree autocrlf must suppress system fallback"
    );
}
