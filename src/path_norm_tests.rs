use super::*;

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("praxis-path-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn posix_ntfs_and_windows_validation() {
    assert_eq!(normalize_posix_rel("./src\\a//./b.rs"), "src/a/b.rs");
    assert_eq!(
        (normalize_posix_rel("./"), normalize_posix_rel("../a")),
        ("".into(), "../a".into())
    );
    assert_eq!(normalize_posix_rel("a/b/../c"), "a/c");
    let (sw, ns, vw) = (
        strip_windows_device_prefix,
        normalize_ntfs_segment,
        validate_windows_path,
    );
    assert_eq!(sw(r"\\?\C:\repo\a.rs"), "C:/repo/a.rs");
    assert_eq!(sw(r"\\.\C:\repo\a.rs"), "C:/repo/a.rs");
    assert_eq!(sw(r"\\?\UNC\s\sh\a"), "//s/sh/a");
    assert_eq!(ns("file.rs::$DATA", false), "file.rs");
    assert_eq!(ns("file.rs:ads", false), "file.rs");
    assert_eq!(ns("policy.toml. . ", false), "policy.toml");
    assert_eq!(ns(".. ", false), "..");
    assert_eq!(ns("C:", true), "C:");
    assert_eq!(ns("C:foo.rs.:ads", true), "C:foo.rs");
    assert_eq!(ns("C:::$DATA", true), "C");
    assert_eq!(
        normalize_ntfs_path(r"\\?\C:\r\.\s\..\f.rs.::$DATA"),
        "C:/r/f.rs"
    );
    assert_eq!(vw(r"\\?\C:\repo\src\lib.rs").unwrap(), "C:/repo/src/lib.rs");
    let bads = r"con|src/CON.txt|src/nul.rs|aux|PRN.log|com1|COM9.json|lpt1.txt|LPT9|\\.\NUL|src/f.rs::$DATA|src/f.rs:ads|src/p.toml.|src/p.toml |src/.. ";
    for b in bads.split('|') {
        assert_eq!(vw(b).unwrap_err().code, ErrorCode::PathConfinement, "{b}");
    }
    let long = vw(&"a".repeat(259)).unwrap_err();
    assert!(long.code == ErrorCode::PathConfinement && long.message.contains("PRAXIS_DIR"));
    assert!(vw("src/console.rs").is_ok() && vw("src/com10.rs").is_ok());
}

#[test]
fn glob_matching_and_redos_resistance() {
    assert!(glob_match("src/*store*.rs", "./src\\store.rs"));
    assert!(!glob_match("src/*store*.rs", "src/sub/store.rs"));
    assert!(glob_match("src/**/*.rs", "src/lib.rs") && glob_match("src/**/*.rs", "src/a/b/lib.rs"));
    assert!(glob_match("**/*.rs", "lib.rs") && glob_match("src/**", "src"));
    assert!(glob_match("src/**", "src/a/b.rs") && !glob_match("src/**", "src2/a.rs"));
    assert!(glob_match("src/?.rs", "src/a.rs") && !glob_match("src/?.rs", "src/ab.rs"));
    assert!(!glob_match(
        "**/**/**/**/**/**/x",
        &format!("{}y", "a/".repeat(40))
    ));
}

#[test]
fn confinement_blocks_traversal_and_symlinks() {
    let base = scratch("confine");
    let (root, outside) = (base.join("repo"), base.join("outside.txt"));
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join(".praxis")).unwrap();
    fs::write(&outside, "secret").unwrap();
    fs::write(root.join("src/ok.rs"), "fn main(){}").unwrap();
    let c = |p| confine_to_root(&root, Path::new(p)).unwrap_err().code;
    assert_eq!(c("../outside.txt"), ErrorCode::PathConfinement);
    assert!(!is_symlink_path(&root.join("src/ok.rs")));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("src/esc")).unwrap();
        std::os::unix::fs::symlink(root.join("src/ok.rs"), root.join(".praxis/in")).unwrap();
        std::os::unix::fs::symlink(root.join("src/ok.rs"), root.join("src/int_ok")).unwrap();
        assert_eq!(
            (c("src/esc"), c(".praxis/in")),
            (ErrorCode::SymlinkEscape, ErrorCode::SymlinkEscape)
        );
        assert!(confine_to_root(&root, Path::new("src/int_ok")).is_ok());
        assert_eq!(
            check_no_symlink_components(&root, Path::new("src/int_ok"))
                .unwrap_err()
                .code,
            ErrorCode::SymlinkEscape
        );
    }
    let fut = confine_to_root(&root, Path::new(".praxis/future/state.wal")).unwrap();
    assert!(fut.ends_with(".praxis/future/state.wal") && !root.join(".praxis/future").exists());
    #[cfg(unix)]
    {
        let alias = base.join("repo_alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let canon = fs::canonicalize(&root).unwrap();
        assert_eq!(
            normalize_repo_rel(Some(&canon), &alias.join("src/ok.rs").to_string_lossy()),
            "src/ok.rs"
        );
        assert_eq!(
            normalize_repo_rel(Some(&canon), &alias.join("src/future.rs").to_string_lossy()),
            "src/future.rs"
        );
        assert_eq!(
            rel_under_root(&canon, &alias.join(".praxis")),
            Some(PathBuf::from(".praxis"))
        );
        let sym_sub = root.join("sym_sub");
        std::os::unix::fs::symlink(&outside, &sym_sub).unwrap();
        let rel = rel_under_root(&canon, &alias.join("sym_sub/.praxis")).unwrap();
        assert_eq!(
            check_no_symlink_components(&canon, &rel).unwrap_err().code,
            ErrorCode::SymlinkEscape
        );
    }
    let _ = fs::remove_dir_all(&base);
}
