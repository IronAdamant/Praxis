//! Cross-OS path normalization, NTFS safety guards, symlink confinement, and POSIX globbing.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::schema::{ErrorCode, PraxisError};

/// Maximum UTF-16 length before Windows `MAX_PATH` (260 incl. NUL) is exceeded.
pub const WINDOWS_MAX_PATH_SAFE: usize = 259;

const WINDOWS_RESERVED: &str = concat!(
    "con prn aux nul conin$ conout$ clock$ ",
    "com1 com2 com3 com4 com5 com6 com7 com8 com9 ",
    "lpt1 lpt2 lpt3 lpt4 lpt5 lpt6 lpt7 lpt8 lpt9"
);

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
    let t = stem.trim_end_matches([' ', '.']);
    WINDOWS_RESERVED
        .split(' ')
        .any(|d| t.eq_ignore_ascii_case(d))
}

/// Reject control chars, Win32 device namespace (`\\.\...`, non-drive/non-UNC `\\?\...`, or all
/// `\\?\...` when `reject_all_verbatim`), NTFS ADS (`:` after optional drive prefix), and reserved
/// Windows DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM1..9`,
/// `LPT1..9`) before any filesystem open or metadata call.
pub fn check_safe_path(path: &Path, reject_all_verbatim: bool) -> Result<(), PraxisError> {
    let raw = path.to_string_lossy();
    if raw.bytes().any(|b| b < 0x20) {
        return Err(conf_err(raw, "path contains control characters or NUL"));
    }
    let slash = raw.replace('\\', "/");
    let b = slash.as_bytes();
    let pfx = |p: &[u8; 3]| b.len() >= 3 && &b[..3] == p && (b.len() == 3 || b[3] == b'/');
    if pfx(b"//.") {
        return Err(conf_err(raw, "Windows device namespace path rejected"));
    }
    if pfx(b"//?") {
        let ok_unc = b.len() >= 8 && b[4..7].eq_ignore_ascii_case(b"unc") && b[7] == b'/';
        let ok_drv = b.len() >= 6
            && b[4].is_ascii_alphabetic()
            && b[5] == b':'
            && (b.len() == 6 || b[6] == b'/');
        if reject_all_verbatim || (!ok_unc && !ok_drv) {
            return Err(conf_err(raw, "Windows verbatim/device path rejected"));
        }
    }
    let st = strip_windows_device_prefix(&raw);
    let (unc, abs) = (
        st.starts_with("//"),
        !st.starts_with("//") && st.starts_with('/'),
    );
    for (idx, seg) in st.split('/').enumerate().filter(|(_, s)| !s.is_empty()) {
        if idx == 0 && !abs && !unc && is_drive_root(seg) {
            continue;
        }
        if seg.contains(':') {
            return Err(conf_err(
                raw,
                format!("NTFS ADS smuggling rejected: '{seg}'"),
            ));
        }
        let stem = seg
            .trim_end_matches([' ', '.'])
            .split('.')
            .next()
            .unwrap_or("");
        if is_reserved_device(stem) {
            return Err(conf_err(
                raw,
                format!("reserved Windows device name: '{seg}'"),
            ));
        }
    }
    Ok(())
}

/// Strict CLI file-path guard rejecting reserved DOS devices, `\\.\...`, `\\?\...`, and NTFS ADS.
pub fn check_safe_cli_path(path: &Path) -> Result<(), PraxisError> {
    check_safe_path(path, true)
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

/// Normalize a user-supplied file path relative to `repo_root` when possible, handling
/// Windows prefixes, absolute paths, and case differences on case-insensitive filesystems
/// (or matching existing files under `repo_root`) so `--files` gives the same result
/// regardless of how a path is spelled.
pub fn normalize_repo_rel(repo_root: Option<&Path>, raw: &str) -> String {
    let stripped = strip_windows_device_prefix(raw.trim());
    let norm = normalize_posix_rel(&stripped);
    let Some(root) = repo_root else {
        return norm;
    };
    let strip_root = |p: &str, r: &str| -> Option<String> {
        let r = r.trim_end_matches('/');
        if r.is_empty() {
            return None;
        }
        let plen = p.len();
        let rlen = r.len();
        if plen > rlen
            && p.is_char_boundary(rlen)
            && p[..rlen].eq_ignore_ascii_case(r)
            && p.as_bytes()[rlen] == b'/'
        {
            return Some(normalize_posix_rel(&p[rlen + 1..]));
        }
        None
    };
    let r_raw = normalize_posix_rel(&strip_windows_device_prefix(&root.to_string_lossy()));
    let canon_root = fs::canonicalize(root).ok();
    let r_can = canon_root
        .as_deref()
        .map(|c| normalize_posix_rel(&strip_windows_device_prefix(&c.to_string_lossy())));
    let rel = strip_root(&norm, &r_raw)
        .or_else(|| r_can.as_deref().and_then(|rc| strip_root(&norm, rc)))
        .or_else(|| {
            let cr = canon_root.as_deref()?;
            let p = Path::new(&norm);
            if !p.is_absolute() {
                return None;
            }
            let mut prefix = PathBuf::new();
            for comp in p.components() {
                prefix.push(comp);
                if matches!(comp, Component::Prefix(_)) {
                    continue;
                }
                if fs::canonicalize(&prefix).ok().as_deref() == Some(cr) {
                    let tail = p.strip_prefix(&prefix).ok()?;
                    if !tail.as_os_str().is_empty() {
                        return Some(normalize_posix_rel(&tail.to_string_lossy()));
                    }
                }
            }
            None
        })
        .unwrap_or(norm);
    // Recover on-disk casing when the file exists inside `repo_root`.
    if !rel.starts_with('/') && !rel.starts_with("..") {
        let cand = root.join(&rel);
        if let (Ok(cc), Some(rc)) = (fs::canonicalize(&cand), r_can.as_deref()) {
            let cs = normalize_posix_rel(&strip_windows_device_prefix(&cc.to_string_lossy()));
            if let Some(exact) = strip_root(&cs, rc) {
                return exact;
            }
        }
    }
    rel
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
    check_safe_path(target, false)?;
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

/// If `target` is inside `root` (directly, via canonicalized `root`, or via a symlinked
/// ancestor of `target` such as macOS `/var` -> `/private/var`), return its relative tail.
pub fn rel_under_root(root: &Path, target: &Path) -> Option<PathBuf> {
    if let Ok(r) = target.strip_prefix(root) {
        return Some(r.to_path_buf());
    }
    let canon_root = fs::canonicalize(root).ok()?;
    if let Ok(r) = target.strip_prefix(&canon_root) {
        return Some(r.to_path_buf());
    }
    if !target.is_absolute() {
        return None;
    }
    let mut prefix = PathBuf::new();
    for comp in target.components() {
        prefix.push(comp);
        if matches!(comp, Component::Prefix(_)) {
            continue;
        }
        if fs::canonicalize(&prefix).ok().as_deref() == Some(canon_root.as_path()) {
            return target.strip_prefix(&prefix).ok().map(Path::to_path_buf);
        }
    }
    None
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
#[path = "path_norm_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
