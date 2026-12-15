use super::*;

fn temp_repo(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("praxis-git-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(p.join("src")).unwrap();
    let git = |args: &[&str]| {
        let mut c = Command::new("git");
        c.args(args)
            .current_dir(&p)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c.env("GIT_AUTHOR_NAME", "p").env("GIT_AUTHOR_EMAIL", "p@x");
        c.env("GIT_COMMITTER_NAME", "p")
            .env("GIT_COMMITTER_EMAIL", "p@x");
        assert!(c.status().unwrap().success());
    };
    git(&["init", "-q"]);
    fs::write(p.join("src/a.rs"), "fn a() {}\nfn b() {}\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);
    p
}

#[test]
fn parse_diff_hunks_and_shell_resolution() {
    let diff = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n\
        @@ -2 +2,2 @@\n-fn b() {}\n+fn b() { /* +++ tricky */ }\n+fn c() {}\n\
        diff --git a/src/new.rs b/src/new.rs\nnew file mode 100644\n--- /dev/null\n\
        +++ b/src/new.rs\n@@ -0,0 +1,2 @@\n+pub fn x() {}\n+pub fn y() {}\n\
        diff --git a/src/old.rs b/src/old.rs\ndeleted file mode 100644\n--- a/src/old.rs\n\
        +++ /dev/null\n@@ -1,2 +0,0 @@\n-gone1\n-gone2\n";
    let h = parse_diff_hunks(diff);
    assert_eq!(h.len(), 3);
    assert_eq!(h[0].path, "src/a.rs");
    assert_eq!(h[0].removed_lines, 1);
    assert_eq!(h[0].added_lines[0].1, "fn b() { /* +++ tricky */ }");
    assert_eq!(h[0].added_lines[1], (3, "fn c() {}".into()));
    assert!(h[1].is_new_file && !h[1].is_deleted && h[1].added_lines.len() == 2);
    assert!(h[2].is_deleted && !h[2].is_new_file && h[2].removed_lines == 2);
    assert!(is_wsl_bash_path(Path::new(r"C:\Windows\System32\bash.exe")));
    assert!(!is_wsl_bash_path(Path::new(
        r"C:\Program Files\Git\usr\bin\sh.exe"
    )));
    #[cfg(unix)]
    assert!(resolve_posix_shell().is_some());
    #[cfg(windows)]
    {
        let dir = std::env::temp_dir().join(format!("praxis-shim-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("demo_tool"), "#!/bin/sh\n").unwrap();
        fs::write(dir.join("demo_tool.cmd"), "@echo ok\r\n").unwrap();
        let found = resolve_path_shim_in("demo_tool", dir.as_os_str()).unwrap();
        assert_eq!(found, dir.join("demo_tool.cmd"));
        assert!(resolve_path_shim_in("demo_tool.cmd", dir.as_os_str()).is_none());
        assert!(resolve_cmd_bin("cmd")
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("cmd.exe")));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn git_ro_operations_and_exclude_idempotency() {
    let r = temp_repo("ops");
    let rr = repo_root(&r.join("src")).unwrap();
    assert_eq!(fs::canonicalize(rr).unwrap(), fs::canonicalize(&r).unwrap());
    let pid = project_id(&r);
    assert!(pid.starts_with("sha256:") && pid.len() == 71 && pid == project_id(&r.join("src")));
    assert_eq!(head_tree_hash(&r).unwrap().len(), 40);
    assert_eq!(head_commit_hash(&r).unwrap().len(), 40);
    assert!(anchor_exists_in_head(&r, "./src\\a.rs"));
    assert!(!anchor_exists_in_head(&r, "src/missing.rs"));
    assert!(!anchor_exists_in_head(&r, "../x"));
    assert!(is_clean_head(&r).unwrap());

    fs::write(r.join("src/a.rs"), "fn a() {}\nfn b2() {}\nfn c() {}\n").unwrap();
    assert!(!is_clean_head(&r).unwrap());
    let h = parse_diff_hunks(&diff_unified_zero(&r, "HEAD").unwrap());
    assert_eq!(
        (h.len(), h[0].path.as_str(), h[0].removed_lines),
        (1, "src/a.rs", 1)
    );
    assert_eq!(
        (h[0].added_lines.len(), touched_files_since(&r, "HEAD")),
        (2, vec!["src/a.rs".into()])
    );
    assert_eq!(
        diff_unified_zero(&r, "--exec=x").unwrap_err().code,
        ErrorCode::UsageError
    );

    ensure_git_exclude(&r, ".praxis/").unwrap();
    ensure_git_exclude(&r, ".praxis/").unwrap();
    let txt = fs::read_to_string(r.join(".git/info/exclude")).unwrap();
    assert_eq!(txt.lines().filter(|l| *l == ".praxis/").count(), 1);
    let _ = fs::remove_dir_all(&r);
}
