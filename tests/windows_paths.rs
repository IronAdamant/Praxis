#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use praxis::constitution::{self, Constitution};
use praxis::git_util;
use praxis::oslock::{atomic_rename, fsync_file, is_readonly_error, FileLock};
use praxis::path_norm::{
    check_no_symlink_components, confine_to_root, glob_match, normalize_ntfs_path,
    normalize_ntfs_segment, normalize_posix_rel, strip_windows_device_prefix,
    validate_windows_path, WINDOWS_MAX_PATH_SAFE,
};
use praxis::replay::replay_jsonl;
use praxis::schema::{c1_stamp, ErrorCode, Lesson, OraclePack};
use praxis::sigillum_core::{self, Scheme, Stamp};
use praxis::velum::crypto::random_hex;
use praxis::velum::json::JsonValue;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "praxis-winpath-{tag}-{}-{n}-{}",
            std::process::id(),
            random_hex(4)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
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

#[cfg(unix)]
fn try_symlink_file(src: &Path, dst: &Path) -> bool {
    std::os::unix::fs::symlink(src, dst).is_ok()
}

#[cfg(windows)]
fn try_symlink_file(src: &Path, dst: &Path) -> bool {
    std::os::windows::fs::symlink_file(src, dst).is_ok()
}

#[cfg(unix)]
fn try_symlink_dir(src: &Path, dst: &Path) -> bool {
    std::os::unix::fs::symlink(src, dst).is_ok()
}

#[cfg(windows)]
fn try_symlink_dir(src: &Path, dst: &Path) -> bool {
    if std::os::windows::fs::symlink_dir(src, dst).is_ok() {
        return true;
    }
    std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(dst)
        .arg(src)
        .output()
        .is_ok_and(|o| o.status.success())
        && fs::symlink_metadata(dst).is_ok()
}

#[test]
fn ntfs_ads_trailing_dots_spaces_and_device_prefixes() {
    // Win32 verbatim/device prefix stripping & backslash -> POSIX '/'
    assert_eq!(
        strip_windows_device_prefix(r"\\?\C:\repo\src\store.rs"),
        "C:/repo/src/store.rs"
    );
    assert_eq!(
        strip_windows_device_prefix(r"\\.\C:\repo\src\store.rs"),
        "C:/repo/src/store.rs"
    );
    assert_eq!(
        strip_windows_device_prefix(r"\\?\UNC\server\share\file.rs"),
        "//server/share/file.rs"
    );
    assert_eq!(
        strip_windows_device_prefix(r"\\.\unc\server\share\sub\file.rs"),
        "//server/share/sub/file.rs"
    );

    // NTFS segment normalization: ADS, drive prefixes, trailing dots/spaces
    assert_eq!(normalize_ntfs_segment("file.rs::$DATA", false), "file.rs");
    assert_eq!(
        normalize_ntfs_segment("constitution.toml:ads", false),
        "constitution.toml"
    );
    assert_eq!(
        normalize_ntfs_segment("file.rs:Zone.Identifier:$DATA", false),
        "file.rs"
    );
    assert_eq!(normalize_ntfs_segment("C:foo.rs:ads", true), "C:foo.rs");
    assert_eq!(normalize_ntfs_segment("C:foo.rs.:ads", true), "C:foo.rs");
    assert_eq!(normalize_ntfs_segment("C:", true), "C:");
    assert_eq!(normalize_ntfs_segment("C:::$DATA", true), "C");
    assert_eq!(
        normalize_ntfs_segment("constitution.toml.", false),
        "constitution.toml"
    );
    assert_eq!(normalize_ntfs_segment("store.rs.. ", false), "store.rs");
    assert_eq!(normalize_ntfs_segment("store.rs   ", false), "store.rs");
    assert_eq!(normalize_ntfs_segment(".. ", false), "..");
    assert_eq!(normalize_ntfs_segment(". ", false), ".");

    // Full NTFS path normalization
    assert_eq!(
        normalize_ntfs_path(r"\\?\C:\repo\.\src\..\src\store.rs.. ::$DATA"),
        "C:/repo/src/store.rs"
    );
    assert_eq!(
        normalize_ntfs_path(r"\\?\UNC\server\share\dir\..\file.rs:ads"),
        "//server/share/file.rs"
    );
    assert_eq!(
        normalize_ntfs_path("constitution.toml.:$DATA"),
        "constitution.toml"
    );
    assert_eq!(normalize_posix_rel(r".\src\\a\..\store.rs"), "src/store.rs");

    // Valid Windows/UNC/device-prefixed clean paths pass validate_windows_path
    assert_eq!(
        validate_windows_path(r"\\?\C:\repo\src\store.rs").unwrap(),
        "C:/repo/src/store.rs"
    );
    assert_eq!(
        validate_windows_path(r"\\.\C:\repo\src\store.rs").unwrap(),
        "C:/repo/src/store.rs"
    );
    assert_eq!(
        validate_windows_path(r"\\?\UNC\server\share\file.rs").unwrap(),
        "//server/share/file.rs"
    );
    assert_eq!(
        validate_windows_path(r"C:\repo\src\store.rs").unwrap(),
        "C:/repo/src/store.rs"
    );

    // Every ADS smuggling and trailing dot/space vector MUST fail with PathConfinement
    let bad_ntfs = [
        "file.rs::$DATA",
        "src/file.rs::$DATA",
        "constitution.toml:ads",
        ".praxis/constitution.toml:ads",
        "C:foo.rs:ads",
        r"C:\repo\src\file.rs:Zone.Identifier",
        r"\\?\C:\repo\src\store.rs::$DATA",
        r"\\?\UNC\server\share\file.rs:ads",
        "constitution.toml.",
        "constitution.toml..",
        "src/store.rs.. ",
        "src/store.rs ",
        "src/dir./store.rs",
        "src/dir /store.rs",
        "src/.. ",
        "src/a\0b.rs",
        "src/a\nb.rs",
        "src/a\x1fb.rs",
    ];
    for raw in bad_ntfs {
        let err = validate_windows_path(raw).unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::PathConfinement,
            "expected PathConfinement for '{raw}', got {err:?}"
        );
    }
}

#[test]
fn reserved_windows_device_names_case_folding_and_259_char_guard() {
    let mut reserved = vec![
        "con".to_string(),
        "nul".to_string(),
        "aux".to_string(),
        "prn".to_string(),
    ];
    for n in 1..=9 {
        reserved.push(format!("com{n}"));
        reserved.push(format!("lpt{n}"));
    }

    for dev in &reserved {
        let upper = dev.to_ascii_uppercase();
        let mixed = format!(
            "{}{}",
            dev[..1].to_ascii_uppercase(),
            dev[1..].to_ascii_lowercase()
        );
        for candidate in [
            dev.clone(),
            upper.clone(),
            mixed,
            format!("{dev}.rs"),
            format!("{upper}.txt"),
            format!("src/{dev}.toml"),
            format!("src/{upper}.tar.gz"),
            format!("src/{dev} .txt"),
            format!(r"\\.\{upper}"),
            format!(r"\\?\C:\repo\src\{dev}.rs"),
        ] {
            let err = validate_windows_path(&candidate).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::PathConfinement,
                "reserved device '{candidate}' must fail closed"
            );
        }
    }

    // Legitimate non-reserved lookalikes MUST remain allowed
    for ok in [
        "src/console.rs",
        "src/nullify.rs",
        "src/auxiliary.rs",
        "src/printer.rs",
        "src/com0.rs",
        "src/com10.rs",
        "src/lpt0.rs",
        "src/lpt10.rs",
    ] {
        assert!(
            validate_windows_path(ok).is_ok(),
            "expected '{ok}' to be accepted"
        );
    }

    // 259-char Windows MAX_PATH headroom guard with actionable remediation text
    assert_eq!(WINDOWS_MAX_PATH_SAFE, 259);
    let max_ok = format!("src/{}.rs", "a".repeat(251));
    assert_eq!(max_ok.encode_utf16().count(), 258);
    assert!(validate_windows_path(&max_ok).is_ok());

    let too_long = format!("src/{}.rs", "a".repeat(252));
    assert_eq!(too_long.encode_utf16().count(), 259);
    let err = validate_windows_path(&too_long).unwrap_err();
    assert_eq!(err.code, ErrorCode::PathConfinement);
    assert!(
        err.message.contains("259")
            && err.message.contains("PRAXIS_DIR")
            && err.message.contains("PRAXIS_HOME")
            && err.message.contains("LongPathsEnabled"),
        "remediation message lacked actionable guidance: {}",
        err.message
    );

    // Non-BMP char uses 2 UTF-16 code units: 257 ASCII + 1 astral char = 259 UTF-16 code units
    let astral_259 = format!("src/{}\u{1F680}.rs", "a".repeat(250));
    assert_eq!(astral_259.chars().count(), 258);
    assert_eq!(astral_259.encode_utf16().count(), 259);
    assert_eq!(
        validate_windows_path(&astral_259).unwrap_err().code,
        ErrorCode::PathConfinement
    );

    // Case-folding awareness for `.praxis` symlink confinement & glob normalization
    assert!(glob_match("src/*store*.rs", r".\src\store.rs"));
    let td = TempDir::new("casefold");
    let root = td.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join(".PRAXIS")).unwrap();
    fs::write(root.join("src/ok.rs"), "fn ok() {}\n").unwrap();
    if try_symlink_file(&root.join("src/ok.rs"), &root.join(".PRAXIS/link.wal")) {
        let err = confine_to_root(&root, Path::new(".PRAXIS/link.wal")).unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::SymlinkEscape,
            "case-variant .PRAXIS/ must forbid all symlinks"
        );
    }

    // Windows same-drive CWD regression: bare drive prefix (`C:`) canonicalizes to CWD on that
    // drive, so `confine_to_root(&cwd, "C:\\outside\\secret.log")` MUST still fail closed.
    #[cfg(windows)]
    {
        let cwd = std::env::current_dir().unwrap();
        let cwd_s = cwd.to_string_lossy();
        if cwd_s.len() >= 2 && cwd_s.as_bytes()[1] == b':' {
            let outside = format!("{}\\praxis_outside_escape_test\\secret.log", &cwd_s[..2]);
            let err = confine_to_root(&cwd, Path::new(&outside)).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::PathConfinement,
                "same-drive absolute path '{outside}' escaped confinement under '{}'",
                cwd.display()
            );
        }
    }
}

#[test]
fn crlf_vs_lf_sha256_c1_parity_across_entities_and_replay() {
    // Sigillum core c1 canonicalization: LF vs CRLF vs CR vs UTF-8 BOM + trailing spaces
    let lf = "alpha = 1\nbeta = 2\n";
    let crlf = "\u{FEFF}alpha = 1  \r\nbeta = 2\t\r\n\r\n";
    let h_lf = sigillum_core::hash(lf.as_bytes(), Scheme::C1).unwrap();
    let h_crlf = sigillum_core::hash(crlf.as_bytes(), Scheme::C1).unwrap();
    assert_eq!(h_lf, h_crlf);
    assert!(
        sigillum_core::verify(crlf.as_bytes(), &Stamp::parse(&h_lf.to_string()).unwrap())
            .unwrap()
            .matches
    );

    // Constitution: CRLF vs LF stamp + parser + on-disk readonly verification
    let con_lf = Constitution::default_toml();
    let con_crlf = con_lf.replace('\n', "\r\n");
    assert_eq!(
        Constitution::compute_stamp(&con_lf),
        Constitution::compute_stamp(&con_crlf)
    );
    assert_eq!(
        Constitution::from_toml_str(&con_lf).unwrap(),
        Constitution::from_toml_str(&con_crlf).unwrap()
    );
    let td = TempDir::new("crlf-con");
    let pdir = td.path().join(".praxis");
    fs::create_dir_all(&pdir).unwrap();
    fs::write(pdir.join("constitution.toml"), con_crlf.as_bytes()).unwrap();
    fs::write(
        pdir.join("constitution.stamp"),
        format!("{}\n", Constitution::compute_stamp(&con_lf)),
    )
    .unwrap();
    let loaded = constitution::load_effective_readonly(None, Some(&pdir)).unwrap();
    assert_eq!(
        loaded.project_stamp.as_deref(),
        Some(Constitution::compute_stamp(&con_lf).as_str())
    );

    // Lesson: CRLF vs LF pretty JSON parsing and sha256-c1 stamp parity
    let lesson_lf = "{\n  \"id\": \"lsn_crlf_01\",\n  \"kind\": \"heuristic\",\n  \"scope\": \"repo:p1\",\n  \"state\": \"ratified\",\n  \"summary\": \"Close handle before rename.\",\n  \"body\": \"Retry EACCES on Windows.\"\n}\n";
    let lesson_crlf = lesson_lf.replace('\n', "\r\n");
    assert_eq!(c1_stamp(lesson_lf), c1_stamp(&lesson_crlf));
    let l1 = Lesson::from_json(&JsonValue::parse(lesson_lf).unwrap()).unwrap();
    let l2 = Lesson::from_json(&JsonValue::parse(&lesson_crlf).unwrap()).unwrap();
    assert_eq!(l1.compute_stamp(), l2.compute_stamp());
    assert!(l1.compute_stamp().starts_with("sha256-c1:"));

    // OraclePack: CRLF vs LF pretty JSON parsing and sha256-c1 stamp parity
    let oracle_lf = "{\n  \"id\": \"orc_crlf_01\",\n  \"kind\": \"builtin_invariant\",\n  \"state\": \"active\",\n  \"scope\": \"global\",\n  \"summary\": \"Check zero deps.\",\n  \"spec\": {\n    \"probe_type\": \"cargo_zero_deps\"\n  }\n}\n";
    let oracle_crlf = oracle_lf.replace('\n', "\r\n");
    assert_eq!(c1_stamp(oracle_lf), c1_stamp(&oracle_crlf));
    let o1 = OraclePack::from_json(&JsonValue::parse(oracle_lf).unwrap()).unwrap();
    let o2 = OraclePack::from_json(&JsonValue::parse(&oracle_crlf).unwrap()).unwrap();
    assert_eq!(o1.compute_stamp(), o2.compute_stamp());
    assert!(o1.compute_stamp().starts_with("sha256-c1:"));

    // replay_jsonl: LF vs CRLF bit-identical state_hash and stamps
    let bundle_lf = concat!(
        r#"{"op":"upsert_lesson","data":{"id":"lsn_c1","scope":"repo:p1","state":"ratified","summary":"Drop handle","body":"Windows rename"}}"#,
        "\n",
        r#"{"op":"upsert_oracle","data":{"id":"orc_c1","state":"active","summary":"Path check","spec":{"probe_type":"path_confinement_probe"}}}"#,
        "\n",
        r#"{"id":"ep_c1","seq":1,"timestamp_ms":1000,"project_id":"p1","signals":{"gen1_pass":true,"tests_executed":4,"denominator_honest":true,"redundant_tests_avoided":2}}"#,
        "\n"
    );
    let bundle_crlf = bundle_lf.replace('\n', "\r\n");
    let r_lf = replay_jsonl(bundle_lf, &Constitution::default()).unwrap();
    let r_crlf = replay_jsonl(&bundle_crlf, &Constitution::default()).unwrap();
    assert_eq!(r_lf, r_crlf);
    assert!(r_lf.state_hash.starts_with("sha256-c1:"));
}

#[test]
fn oslock_mutual_exclusion_shared_non_creation_symlink_refusal_and_atomic_rename() {
    let td = TempDir::new("oslock");
    let lock_path = td.path().join("store.lock");
    let short_wait = Duration::from_millis(25);

    // #153: Shared lock on missing file returns Ok(None) and creates ZERO files
    assert!(
        FileLock::acquire_shared_if_exists(&lock_path, short_wait, "praxis")
            .unwrap()
            .is_none()
    );
    assert!(
        !lock_path.exists(),
        "#153 violated: acquire_shared_if_exists created lockfile"
    );

    // Exclusive lock blocks both exclusive and shared contenders
    let ex = FileLock::acquire_exclusive(&lock_path, short_wait, "praxis").unwrap();
    assert!(!ex.is_shared());
    assert_eq!(ex.path(), lock_path.as_path());
    assert!(FileLock::try_acquire_exclusive(&lock_path)
        .unwrap()
        .is_none());
    let busy_err =
        FileLock::acquire_shared_if_exists(&lock_path, Duration::from_millis(15), "praxis")
            .unwrap_err();
    assert_eq!(busy_err.code, ErrorCode::IoError);
    drop(ex);

    // Multiple shared readers coexist, while blocking exclusive writer
    let s1 = FileLock::acquire_shared_if_exists(&lock_path, short_wait, "praxis")
        .unwrap()
        .expect("shared lock 1");
    let s2 = FileLock::acquire_shared_if_exists(&lock_path, short_wait, "praxis")
        .unwrap()
        .expect("shared lock 2");
    assert!(s1.is_shared() && s2.is_shared());
    assert!(FileLock::try_acquire_exclusive(&lock_path)
        .unwrap()
        .is_none());
    drop((s1, s2));

    // Multi-threaded exclusive mutual exclusion verification
    let active = Arc::new(AtomicUsize::new(0));
    let bar = Arc::new(Barrier::new(6));
    let threads: Vec<_> = (0..6)
        .map(|_| {
            let lp = lock_path.clone();
            let act = active.clone();
            let b = bar.clone();
            std::thread::spawn(move || {
                b.wait();
                for _ in 0..15 {
                    let _g = FileLock::acquire_exclusive(&lp, Duration::from_secs(10), "praxis")
                        .unwrap();
                    let prev = act.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(prev, 0, "exclusive lock overlap detected!");
                    std::thread::yield_now();
                    act.fetch_sub(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for h in threads {
        h.join().unwrap();
    }

    // atomic_rename replaces target atomically and cleans source
    let src1 = td.path().join("state.tmp.1");
    let dst = td.path().join("state.snap");
    {
        let mut f = File::create(&src1).unwrap();
        f.write_all(b"PRXS-v1").unwrap();
        fsync_file(&f).unwrap();
    }
    atomic_rename(&src1, &dst).unwrap();
    assert!(!src1.exists() && fs::read(&dst).unwrap() == b"PRXS-v1");

    let src2 = td.path().join("state.tmp.2");
    {
        let mut f = File::create(&src2).unwrap();
        f.write_all(b"PRXS-v2").unwrap();
        fsync_file(&f).unwrap();
    }
    atomic_rename(&src2, &dst).unwrap();
    assert!(!src2.exists() && fs::read(&dst).unwrap() == b"PRXS-v2");

    // Non-regular directory refused as lockfile with SymlinkEscape
    let dir_as_lock = td.path().join("dir.lock");
    fs::create_dir_all(&dir_as_lock).unwrap();
    assert_eq!(
        FileLock::acquire_exclusive(&dir_as_lock, short_wait, "praxis")
            .unwrap_err()
            .code,
        ErrorCode::SymlinkEscape
    );
    assert_eq!(
        FileLock::acquire_shared_if_exists(&dir_as_lock, short_wait, "praxis")
            .unwrap_err()
            .code,
        ErrorCode::SymlinkEscape
    );

    // Symlink refusal on lockfile, atomic_rename src/dst, and check_no_symlink_components
    let sym_lock = td.path().join("sym.lock");
    if try_symlink_file(&lock_path, &sym_lock) {
        assert_eq!(
            FileLock::acquire_exclusive(&sym_lock, short_wait, "praxis")
                .unwrap_err()
                .code,
            ErrorCode::SymlinkEscape
        );
        assert_eq!(
            FileLock::acquire_shared_if_exists(&sym_lock, short_wait, "praxis")
                .unwrap_err()
                .code,
            ErrorCode::SymlinkEscape
        );

        let reg = td.path().join("reg.tmp");
        fs::write(&reg, b"data").unwrap();
        assert_eq!(
            atomic_rename(&sym_lock, &dst).unwrap_err().code,
            ErrorCode::SymlinkEscape
        );
        assert_eq!(
            atomic_rename(&reg, &sym_lock).unwrap_err().code,
            ErrorCode::SymlinkEscape
        );
        assert_eq!(
            check_no_symlink_components(td.path(), Path::new("sym.lock"))
                .unwrap_err()
                .code,
            ErrorCode::SymlinkEscape
        );
    }

    let outside = TempDir::new("outside");
    let sym_dir = td.path().join("esc_dir");
    if try_symlink_dir(outside.path(), &sym_dir) {
        assert!(
            praxis::path_norm::is_symlink_path(&sym_dir),
            "symlink or NTFS junction must be detected by is_symlink_path"
        );
        assert_eq!(
            confine_to_root(td.path(), Path::new("esc_dir/file.txt"))
                .unwrap_err()
                .code,
            ErrorCode::SymlinkEscape
        );
        assert_eq!(
            check_no_symlink_components(td.path(), Path::new("esc_dir/file.txt"))
                .unwrap_err()
                .code,
            ErrorCode::SymlinkEscape
        );
        let _ = fs::remove_dir(&sym_dir).or_else(|_| fs::remove_file(&sym_dir));
    }

    assert!(is_readonly_error(&std::io::Error::from(
        std::io::ErrorKind::PermissionDenied
    )));
    assert!(is_readonly_error(&std::io::Error::from(
        std::io::ErrorKind::ReadOnlyFilesystem
    )));
    assert!(!is_readonly_error(&std::io::Error::from(
        std::io::ErrorKind::NotFound
    )));
}

#[test]
fn wsl_bash_path_refusal_and_posix_shell_resolution() {
    let wsl_stubs = [
        r"C:\Windows\System32\bash.exe",
        r"C:\Windows\SysWOW64\bash.exe",
        r"C:\Windows\Sysnative\bash.exe",
        r"C:\Users\dev\AppData\Local\Microsoft\WindowsApps\bash.exe",
        r"c:/windows/system32/bash.exe",
        r"C:\WINDOWS\SYSWOW64\BASH.EXE",
    ];
    for p in wsl_stubs {
        assert!(
            git_util::is_wsl_bash_path(Path::new(p)),
            "expected WSL bash stub refused: {p}"
        );
    }

    let valid_shells = [
        r"C:\Program Files\Git\usr\bin\sh.exe",
        r"C:\Program Files\Git\bin\sh.exe",
        r"C:\Program Files\Git\bin\bash.exe",
        "/bin/sh",
        "/usr/bin/sh",
        "/usr/bin/bash",
    ];
    for p in valid_shells {
        assert!(
            !git_util::is_wsl_bash_path(Path::new(p)),
            "valid POSIX shell falsely flagged as WSL stub: {p}"
        );
    }

    if let Some(sh) = git_util::resolve_posix_shell() {
        assert!(
            !git_util::is_wsl_bash_path(&sh),
            "resolve_posix_shell returned WSL bash stub: {}",
            sh.display()
        );
        #[cfg(windows)]
        {
            let resolved = git_util::resolve_cmd_bin("sh");
            assert_eq!(resolved, sh);
            assert!(!git_util::is_wsl_bash_path(&resolved));
        }
    } else {
        #[cfg(unix)]
        panic!("expected resolve_posix_shell to find /bin/sh on Unix");
    }
}
