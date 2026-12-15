//! Cross-OS path normalization, NTFS safety guards, symlink confinement, and POSIX globbing.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::schema::{ErrorCode, PraxisError};

/// Maximum UTF-16 length before Windows `MAX_PATH` (260 incl. NUL) is exceeded.
pub const WINDOWS_MAX_PATH_SAFE: usize = 259;

const WINDOWS_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn conf_err(path: impl Into<String>, msg: impl Into<String>) -> PraxisError {
    PraxisError::with_path(ErrorCode::PathConfinement, msg, path)
}

fn sym_err(path: &Path, msg: impl Into<String>) -> PraxisError {
    PraxisError::with_path(ErrorCode::SymlinkEscape, msg, path.display().to_string())
}

/// True if `meta` is a symlink or (on Windows) an NTFS reparse point / junction.
#[cfg(windows)]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
}

/// True if `meta` is a symlink or (on Windows) an NTFS reparse point / junction.
#[cfg(not(windows))]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// True if `path` exists as a symlink or (on Windows) an NTFS reparse point / junction.
pub fn is_symlink_path(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Ok(m) if is_symlink_or_reparse(&m))
}

fn is_drive_root(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn is_reserved_device(stem: &str) -> bool {
    let t = stem.trim_end_matches(' ');
    WINDOWS_RESERVED.iter().any(|d| t.eq_ignore_ascii_case(d))
}

fn normalize_inner(path: &str, ntfs: bool) -> String {
    let base = if ntfs {
        strip_windows_device_prefix(path)
    } else {
        path.replace('\\', "/")
    };
    let unc = ntfs && base.starts_with("//");
    let abs = !unc && base.starts_with('/');
    let mut parts: Vec<String> = Vec::new();
    for (idx, seg) in base.split('/').enumerate() {
        let norm = if ntfs {
            normalize_ntfs_segment(seg, idx == 0 && !abs && !unc)
        } else {
            seg.to_string()
        };
        match norm.as_str() {
            "" | "." => {}
            ".." if ntfs && parts.len() == 1 && is_drive_root(&parts[0]) => {}
            ".." if parts.last().is_some_and(|l| l != "..") => {
                parts.pop();
            }
            ".." if !abs && !unc => parts.push("..".to_string()),
            ".." => {}
            _ => parts.push(norm),
        }
    }
    match (unc, abs) {
        (true, _) => format!("//{}", parts.join("/")),
        (false, true) => format!("/{}", parts.join("/")),
        _ => parts.join("/"),
    }
}

/// Normalize a path to POSIX `/` separators: convert `\` to `/`, strip leading `./`,
/// collapse redundant `/` and `.`, and resolve non-leading `..` segments.
pub fn normalize_posix_rel(path: &str) -> String {
    normalize_inner(path, false)
}

/// Strip Windows Win32 verbatim/device prefixes (`\\?\`, `\\.\`, `\\?\UNC\`, `\\.\UNC\`)
/// and normalize `\` separators to `/`.
pub fn strip_windows_device_prefix(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    let b = slash.as_bytes();
    if b.len() >= 8
        && (slash.starts_with("//?/") || slash.starts_with("//./"))
        && b[4..7].eq_ignore_ascii_case(b"unc")
        && b[7] == b'/'
    {
        return format!("//{}", &slash[8..]);
    }
    if let Some(rest) = slash
        .strip_prefix("//?/")
        .or_else(|| slash.strip_prefix("//./"))
    {
        return rest.to_string();
    }
    slash
}

/// Normalize one NTFS path segment: strip Alternate Data Stream suffixes (`::$DATA`, `:ads`)
/// preserving a leading drive prefix (`C:` or `C:rel`) when `allow_drive_prefix` is true,
/// and trim trailing `.` and ASCII spaces while preserving bare `.` and `..`.
pub fn normalize_ntfs_segment(seg: &str, allow_drive_prefix: bool) -> String {
    let b = seg.as_bytes();
    let has_drive = allow_drive_prefix
        && b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b.get(2) != Some(&b':');
    if has_drive {
        if b.len() == 2 {
            return seg.to_string();
        }
        let end = 2 + seg[2..].find(':').unwrap_or(seg.len() - 2);
        let t = seg[..end].trim_end_matches(' ');
        if t.len() == 2 || t.ends_with(":.") || t.ends_with(":..") {
            return t.to_string();
        }
        return t.trim_end_matches(['.', ' ']).to_string();
    }
    let no_ads = seg.find(':').map_or(seg, |i| &seg[..i]);
    let t = no_ads.trim_end_matches(' ');
    if t == "." || t == ".." {
        t.to_string()
    } else {
        t.trim_end_matches(['.', ' ']).to_string()
    }
}

/// Normalize a path with Windows NTFS semantics (device prefix, ADS, trailing dot/space, `/`).
pub fn normalize_ntfs_path(path: &str) -> String {
    normalize_inner(path, true)
}

/// Validate a path for Windows/NTFS safety, returning its normalized form on success.
/// Rejects (`ErrorCode::PathConfinement`): control chars, `>= 259`-char paths (with remediation),
/// ADS smuggling, trailing-dot/space evasion, and reserved Windows device names (`con`, `nul`,
/// `aux`, `prn`, `com1`..`com9`, `lpt1`..`lpt9`, case-insensitive, incl. extensions).
pub fn validate_windows_path(path: &str) -> Result<String, PraxisError> {
    if path.bytes().any(|b| b < 0x20) {
        return Err(conf_err(path, "path contains control characters or NUL"));
    }
    let stripped = strip_windows_device_prefix(path);
    let len_err = || {
        conf_err(
            path,
            format!(
                "path exceeds Windows MAX_PATH headroom ({WINDOWS_MAX_PATH_SAFE} chars); \
                 shorten path, set PRAXIS_DIR / PRAXIS_HOME (e.g. C:\\praxis), or enable LongPathsEnabled"
            ),
        )
    };
    if path.encode_utf16().count() >= WINDOWS_MAX_PATH_SAFE
        || stripped.encode_utf16().count() >= WINDOWS_MAX_PATH_SAFE
    {
        return Err(len_err());
    }
    let unc = stripped.starts_with("//");
    let abs = !unc && stripped.starts_with('/');
    for (idx, seg) in stripped.split('/').enumerate() {
        if seg.is_empty() {
            continue;
        }
        let b = seg.as_bytes();
        let has_drive =
            idx == 0 && !abs && !unc && b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
        if has_drive && b.len() == 2 {
            continue;
        }
        let name = if has_drive { &seg[2..] } else { seg };
        if name.contains(':') {
            return Err(conf_err(
                path,
                format!("NTFS ADS smuggling rejected: '{seg}'"),
            ));
        }
        if name != "." && name != ".." && (name.ends_with('.') || name.ends_with(' ')) {
            return Err(conf_err(
                path,
                format!("trailing dot/space rejected: '{seg}'"),
            ));
        }
        let stem = name.split('.').next().unwrap_or("");
        if is_reserved_device(stem) {
            return Err(conf_err(
                path,
                format!("reserved Windows device name: '{seg}'"),
            ));
        }
    }
    let norm = normalize_ntfs_path(path);
    if norm.encode_utf16().count() >= WINDOWS_MAX_PATH_SAFE {
        return Err(len_err());
    }
    Ok(norm)
}

fn resolve_rel(root: &Path, canon_root: &Path, target: &Path) -> Result<PathBuf, PraxisError> {
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(conf_err(
            target.display().to_string(),
            "'..' traversal forbidden",
        ));
    }
    if !target.is_absolute() {
        let mut rel = PathBuf::new();
        for c in target.components() {
            match c {
                Component::Normal(p) => rel.push(p),
                Component::CurDir => {}
                _ => {
                    return Err(conf_err(
                        target.display().to_string(),
                        "disallowed relative prefix/root component",
                    ));
                }
            }
        }
        return Ok(rel);
    }
    if let Ok(r) = target
        .strip_prefix(root)
        .or_else(|_| target.strip_prefix(canon_root))
    {
        return Ok(r.to_path_buf());
    }
    let mut prefix = PathBuf::new();
    for comp in target.components() {
        prefix.push(comp);
        if matches!(comp, Component::Prefix(_)) {
            continue;
        }
        if fs::canonicalize(&prefix).ok().as_deref() == Some(canon_root) {
            if let Ok(r) = target.strip_prefix(&prefix) {
                return Ok(r.to_path_buf());
            }
        }
    }
    Err(conf_err(
        target.display().to_string(),
        format!("path escapes root {}", canon_root.display()),
    ))
}

fn has_praxis_comp(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(".praxis")
    })
}

fn walk_confined(
    root: &Path,
    target: &Path,
    forbid_all_symlinks: bool,
) -> Result<PathBuf, PraxisError> {
    let canon_root = fs::canonicalize(root).map_err(|e| {
        conf_err(
            root.display().to_string(),
            format!("canonicalize root: {e}"),
        )
    })?;
    let rel = resolve_rel(root, &canon_root, target)?;
    let (mut cur, mut in_praxis, mut exists) = (canon_root.clone(), false, true);
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            continue;
        };
        if part.to_string_lossy().eq_ignore_ascii_case(".praxis") {
            in_praxis = true;
        }
        cur.push(part);
        if !exists {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) if is_symlink_or_reparse(&meta) => {
                if forbid_all_symlinks || in_praxis {
                    let msg = if in_praxis {
                        "symlink inside .praxis/ is forbidden"
                    } else {
                        "symlink component refused"
                    };
                    return Err(sym_err(&cur, msg));
                }
                let res = fs::canonicalize(&cur)
                    .map_err(|e| sym_err(&cur, format!("dangling/unreadable symlink: {e}")))?;
                if !res.starts_with(&canon_root) {
                    return Err(sym_err(
                        &cur,
                        format!("symlink escapes {}", canon_root.display()),
                    ));
                }
                in_praxis |= res.strip_prefix(&canon_root).is_ok_and(has_praxis_comp);
                cur = res;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => exists = false,
            Err(e) => {
                return Err(PraxisError::with_path(
                    ErrorCode::IoError,
                    format!("inspect component failed: {e}"),
                    cur.display().to_string(),
                ));
            }
        }
    }
    if !cur.starts_with(&canon_root) {
        return Err(sym_err(
            &cur,
            format!("resolved path escapes {}", canon_root.display()),
        ));
    }
    Ok(cur)
}

/// Refuse any symlink component along `target` beneath `root` (`ErrorCode::SymlinkEscape`),
/// and refuse `..` traversal or external absolute paths (`ErrorCode::PathConfinement`).
pub fn check_no_symlink_components(root: &Path, target: &Path) -> Result<(), PraxisError> {
    walk_confined(root, target, true).map(|_| ())
}

/// Confine `target` strictly inside `root`: refuses `..` traversal (`PathConfinement`),
/// symlinks escaping `root` / dangling symlinks (`SymlinkEscape`), and ANY symlink component
/// under `.praxis/` (`SymlinkEscape`). Strictly read-only (`#153`).
pub fn confine_to_root(root: &Path, target: &Path) -> Result<PathBuf, PraxisError> {
    walk_confined(root, target, false)
}

#[derive(Debug, Clone, Copy)]
enum GlobTok {
    AnyDir,
    TrailAnyDir,
    DoubleStar,
    Star,
    QMark,
    Lit(char),
}

fn tokenize_glob(pat: &str) -> Vec<GlobTok> {
    let c: Vec<char> = pat.chars().collect();
    let (mut toks, mut i) = (Vec::with_capacity(c.len()), 0);
    while i < c.len() {
        if i > 0 && i + 3 == c.len() && c[i] == '/' && c[i + 1] == '*' && c[i + 2] == '*' {
            toks.push(GlobTok::TrailAnyDir);
            i += 3;
        } else if c[i] == '*' && i + 1 < c.len() && c[i + 1] == '*' {
            let mut end = i + 2;
            while end < c.len() && c[end] == '*' {
                end += 1;
            }
            if end < c.len() && c[end] == '/' {
                toks.push(GlobTok::AnyDir);
                i = end + 1;
            } else {
                toks.push(GlobTok::DoubleStar);
                i = end;
            }
        } else {
            toks.push(match c[i] {
                '*' => GlobTok::Star,
                '?' => GlobTok::QMark,
                ch => GlobTok::Lit(ch),
            });
            i += 1;
        }
    }
    toks
}

fn norm_ref(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('\\')
        && !s.contains("//")
        && !s.starts_with("./")
        && !s.contains("/.")
        && s != "."
    {
        std::borrow::Cow::Borrowed(s)
    } else {
        std::borrow::Cow::Owned(normalize_posix_rel(s))
    }
}

/// Match `path` against `pattern` over normalized POSIX paths (`*`, `**`, `?`).
/// Polynomial-time DP (`O(pattern * path)`), immune to ReDoS backtracking.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let toks = tokenize_glob(&norm_ref(pattern));
    let s: Vec<char> = norm_ref(path).chars().collect();
    let n = s.len();
    let mut prev = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    prev[0] = true;
    for tok in toks {
        next.fill(false);
        let mut flag = false;
        for j in 0..=n {
            match tok {
                GlobTok::AnyDir => {
                    if prev[j] {
                        flag = true;
                        next[j] = true;
                    }
                    if j > 0 && s[j - 1] == '/' && flag {
                        next[j] = true;
                    }
                }
                GlobTok::TrailAnyDir => {
                    next[j] = flag || prev[j];
                    if prev[j] && j < n && s[j] == '/' {
                        flag = true;
                    }
                }
                GlobTok::DoubleStar => {
                    flag |= prev[j];
                    next[j] = flag;
                }
                GlobTok::Star => {
                    if j > 0 && s[j - 1] == '/' {
                        flag = false;
                    }
                    flag |= prev[j];
                    next[j] = flag;
                }
                GlobTok::QMark => next[j] = j > 0 && prev[j - 1] && s[j - 1] != '/',
                GlobTok::Lit(ch) => next[j] = j > 0 && prev[j - 1] && s[j - 1] == ch,
            }
        }
        std::mem::swap(&mut prev, &mut next);
    }
    prev[n]
}

#[cfg(test)]
mod tests {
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
        assert!(
            glob_match("src/**/*.rs", "src/lib.rs") && glob_match("src/**/*.rs", "src/a/b/lib.rs")
        );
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
        let _ = fs::remove_dir_all(&base);
    }
}
