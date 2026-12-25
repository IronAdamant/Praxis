//! Lock-free Git utilities (`--no-optional-locks` + `GIT_OPTIONAL_LOCKS=0`),
//! repository identity hashing, unified-0 diff hunk parsing, and POSIX shell resolution.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::oslock::{atomic_rename, fsync_file};
use crate::path_norm::{confine_to_root, normalize_ntfs_path, normalize_posix_rel};
use crate::schema::{ErrorCode, PraxisError};
use crate::velum::crypto::sha256_hex;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Parsed per-file changes extracted from a unified diff (e.g. `git diff --unified=0`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiffFileHunk {
    pub path: String,
    pub added_lines: Vec<(usize, String)>,
    pub removed_lines: usize,
    pub is_new_file: bool,
    pub is_deleted: bool,
    pub is_renamed: bool,
}

fn io_err(path: &Path, msg: impl Into<String>) -> PraxisError {
    PraxisError::with_path(ErrorCode::IoError, msg, path.display().to_string())
}

/// Construct a strictly `#144`-compliant read-only `git` command using the
/// trusted OS `git` binary with `--no-optional-locks`, `-c core.fsmonitor=false`,
/// all caller `GIT_*` variables scrubbed case-insensitively, and system/global
/// git configs disabled.
pub fn git_readonly_command(cwd: &Path, args: &[&str]) -> Command {
    let dir = if cwd.is_file() {
        cwd.parent().unwrap_or(cwd)
    } else {
        cwd
    };
    let git_bin = crate::proc_tree::trusted_git_bin(dir);
    let mut cmd = Command::new(&git_bin);
    crate::proc_tree::scrub_git_env(&mut cmd);
    cmd.arg("--no-optional-locks")
        .args(["-c", "core.fsmonitor=false"]);
    #[cfg(windows)]
    if let Some(val) = crate::proc_tree::resolve_windows_autocrlf(&git_bin, dir) {
        cmd.args(["-c", &format!("core.autocrlf={val}")]);
    }
    cmd.args(args).current_dir(dir).stdin(Stdio::null());
    cmd
}

fn run_git_ro(cwd: &Path, args: &[&str]) -> Result<Output, PraxisError> {
    git_readonly_command(cwd, args)
        .output()
        .map_err(|e| io_err(cwd, format!("failed to invoke git: {e}")))
}

fn git_ro_stdout(cwd: &Path, args: &[&str], label: &str) -> Result<String, PraxisError> {
    let out = run_git_ro(cwd, args)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(io_err(cwd, format!("{label} failed: {}", err.trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn validate_git_ref(r: &str) -> Result<(), PraxisError> {
    if r.is_empty() || r.starts_with('-') || r.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(PraxisError::new(
            ErrorCode::UsageError,
            format!("invalid git ref '{r}'"),
        ));
    }
    Ok(())
}

/// Returns `true` if `path` points to a Windows WSL `bash.exe` stub that must never be
/// selected as a Git-for-Windows POSIX shell.
pub fn is_wsl_bash_path(path: &Path) -> bool {
    let n = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    [
        "/system32/bash.exe",
        "/syswow64/bash.exe",
        "/sysnative/bash.exe",
        "/windowsapps/bash.exe",
    ]
    .iter()
    .any(|s| n.ends_with(s))
}

fn is_exec(path: &Path) -> bool {
    let Ok(m) = fs::metadata(path) else {
        return false;
    };
    if !m.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (m.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(windows)]
fn resolve_posix_shell_inner() -> Option<PathBuf> {
    let mut cands = Vec::new();
    let mut add_root = |r: &Path| {
        cands.push(r.join("usr\\bin\\sh.exe"));
        cands.push(r.join("bin\\sh.exe"));
    };
    if let Some(pv) = env::var_os("PATH") {
        for d in env::split_paths(&pv).filter(|d| is_exec(&d.join("git.exe"))) {
            for anc in [d.parent(), d.parent().and_then(Path::parent)]
                .into_iter()
                .flatten()
            {
                add_root(anc);
            }
        }
    }
    for (k, sub) in [
        ("ProgramFiles", "Git"),
        ("ProgramFiles(x86)", "Git"),
        ("LOCALAPPDATA", "Programs\\Git"),
    ] {
        if let Some(b) = env::var_os(k) {
            add_root(&PathBuf::from(b).join(sub));
        }
    }
    if let Some(pv) = env::var_os("PATH") {
        cands.extend(env::split_paths(&pv).map(|d| d.join("sh.exe")));
    }
    cands
        .into_iter()
        .find(|c| !is_wsl_bash_path(c) && is_exec(c))
}

#[cfg(not(windows))]
fn resolve_posix_shell_inner() -> Option<PathBuf> {
    let fixed = ["/bin/sh", "/usr/bin/sh"].into_iter().map(PathBuf::from);
    let path_sh = env::var_os("PATH").into_iter().flat_map(|pv| {
        env::split_paths(&pv)
            .map(|d| d.join("sh"))
            .collect::<Vec<_>>()
    });
    fixed.chain(path_sh).find(|p| is_exec(p))
}

/// Resolve a POSIX shell across platforms:
/// - Windows: locates Git-for-Windows `sh.exe`, strictly rejecting WSL `System32\bash.exe`.
/// - Unix: resolves `/bin/sh`, `/usr/bin/sh`, or `sh` on `PATH`.
pub fn resolve_posix_shell() -> Option<PathBuf> {
    resolve_posix_shell_inner()
}

#[cfg(windows)]
fn resolve_path_shim_in(bin: &str, path_os: &std::ffi::OsStr) -> Option<PathBuf> {
    if bin.is_empty() || bin.contains(['/', '\\', ':']) {
        return None;
    }
    let has_exec_ext = Path::new(bin)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            ["exe", "com", "cmd", "bat"]
                .iter()
                .any(|x| e.eq_ignore_ascii_case(x))
        });
    if has_exec_ext {
        return None;
    }
    for dir in env::split_paths(path_os) {
        for ext in ["exe", "com", "cmd", "bat"] {
            let cand = dir.join(format!("{bin}.{ext}"));
            if !is_wsl_bash_path(&cand) && is_exec(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

/// Resolve a command binary: on Windows, maps bare `sh`/`sh.exe` via [`resolve_posix_shell`]
/// and resolves bare `PATH` shims (`.exe`, `.com`, `.cmd`, `.bat`) such as `npm`/`pnpm`.
pub fn resolve_cmd_bin(bin: &str) -> PathBuf {
    #[cfg(windows)]
    {
        if bin.eq_ignore_ascii_case("sh") || bin.eq_ignore_ascii_case("sh.exe") {
            if let Some(sh) = resolve_posix_shell() {
                return sh;
            }
        }
        if let Some(pv) = env::var_os("PATH") {
            if let Some(shim) = resolve_path_shim_in(bin, &pv) {
                return shim;
            }
        }
    }
    PathBuf::from(bin)
}

fn rev_parse(cwd: &Path, args: &[&str]) -> Option<String> {
    let out = run_git_ro(cwd, args).ok()?;
    let s = out
        .status
        .success()
        .then(|| String::from_utf8(out.stdout).ok())??;
    let t = s.trim_end_matches(['\r', '\n']);
    (!t.is_empty()).then(|| t.to_string())
}

fn rev_hex40(root: &Path, rev: &str) -> Option<String> {
    let s = rev_parse(root, &["rev-parse", "--verify", rev])?;
    let t = s.trim();
    (t.len() == 40 && t.bytes().all(|b| b.is_ascii_hexdigit())).then(|| t.to_ascii_lowercase())
}

/// Resolve the Git repository top-level directory containing `cwd` (read-only, lock-free).
pub fn repo_root(cwd: &Path) -> Option<PathBuf> {
    rev_parse(cwd, &["rev-parse", "--show-toplevel"]).map(PathBuf::from)
}

fn git_common_dir(root: &Path) -> Option<PathBuf> {
    let p = PathBuf::from(rev_parse(root, &["rev-parse", "--git-common-dir"])?);
    Some(if p.is_absolute() { p } else { root.join(p) })
}

/// Deterministic `sha256:<hex>` repository identity over canonical Git common-dir
/// (shared across linked worktrees) or canonical normalized `root`.
pub fn project_id(root: &Path) -> String {
    let target = git_common_dir(root).unwrap_or_else(|| root.to_path_buf());
    let canon = fs::canonicalize(&target).unwrap_or(target);
    let norm = normalize_ntfs_path(&canon.to_string_lossy());
    format!("sha256:{}", sha256_hex(norm.as_bytes()))
}

/// Return the 40-hex lowercase tree hash of `HEAD^{tree}` (read-only, lock-free).
pub fn head_tree_hash(root: &Path) -> Option<String> {
    rev_hex40(root, "HEAD^{tree}")
}

/// Return the 40-hex lowercase commit hash of `HEAD` (read-only, lock-free).
pub fn head_commit_hash(root: &Path) -> Option<String> {
    rev_hex40(root, "HEAD")
}

/// Run `git --no-optional-locks diff --unified=0` against `base_ref` (read-only, lock-free).
pub fn diff_unified_zero(root: &Path, base_ref: &str) -> Result<String, PraxisError> {
    validate_git_ref(base_ref)?;
    let mut args = vec!["-c", "diff.noprefix=false", "-c", "core.quotepath=false"];
    args.extend([
        "diff",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        base_ref,
        "--",
    ]);
    git_ro_stdout(root, &args, &format!("git diff '{base_ref}'"))
}

fn unquote_git_path(raw: &str) -> String {
    let t = raw.split('\t').next().unwrap_or(raw).trim();
    if !(t.len() >= 2 && t.starts_with('"') && t.ends_with('"')) {
        return t.to_string();
    }
    let (mut out, mut it) = (
        String::with_capacity(t.len() - 2),
        t[1..t.len() - 1].chars(),
    );
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(x @ ('"' | '\\')) => out.push(x),
            Some(x) => {
                out.push('\\');
                out.push(x);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn strip_ab(raw: &str, pfx: &str) -> String {
    let u = unquote_git_path(raw);
    normalize_posix_rel(u.strip_prefix(pfx).unwrap_or(&u))
}

fn parse_pair(tok: &str) -> Option<(usize, usize)> {
    match tok.split_once(',') {
        Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
        None => Some((tok.parse().ok()?, 1)),
    }
}

fn parse_hunk_hdr(line: &str) -> Option<(usize, usize, usize)> {
    let mut it = line
        .strip_prefix("@@ -")?
        .split(" @@")
        .next()?
        .split_whitespace();
    let (_, oc) = parse_pair(it.next()?)?;
    let (ns, nc) = parse_pair(it.next()?.strip_prefix('+')?)?;
    Some((oc, ns, nc))
}

fn new_hunk(path: String) -> DiffFileHunk {
    DiffFileHunk {
        path,
        ..Default::default()
    }
}

/// Parse a unified diff (`--unified=0` or context diff) into structured per-file hunks.
pub fn parse_diff_hunks(diff: &str) -> Vec<DiffFileHunk> {
    let (mut out, mut cur, mut old_path) = (Vec::new(), None::<DiffFileHunk>, String::new());
    let (mut orem, mut nrem, mut nline) = (0usize, 0usize, 0usize);

    for raw in diff.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if orem > 0 || nrem > 0 {
            match line.as_bytes().first() {
                Some(b'+') => {
                    if let Some(c) = cur.as_mut() {
                        c.added_lines.push((nline, line[1..].to_string()));
                    }
                    nline += 1;
                    nrem = nrem.saturating_sub(1);
                    continue;
                }
                Some(b'-') => {
                    if let Some(c) = cur.as_mut() {
                        c.removed_lines += 1;
                    }
                    orem = orem.saturating_sub(1);
                    continue;
                }
                Some(b' ') => {
                    nline += 1;
                    orem = orem.saturating_sub(1);
                    nrem = nrem.saturating_sub(1);
                    continue;
                }
                Some(b'\\') => continue,
                _ => (orem, nrem) = (0, 0),
            }
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            out.extend(cur.take());
            old_path.clear();
            let path = rest
                .rsplit_once(" b/")
                .map(|(_, b)| normalize_posix_rel(&unquote_git_path(b)))
                .or_else(|| {
                    rest.rsplit_once(" \"b/")
                        .map(|(_, b)| strip_ab(&format!("\"b/{b}"), "b/"))
                })
                .unwrap_or_default();
            cur = Some(new_hunk(path));
        } else if let Some(p) = line.strip_prefix("--- ") {
            let c = cur.get_or_insert_with(|| new_hunk(String::new()));
            if p.trim() == "/dev/null" {
                c.is_new_file = true;
            } else {
                old_path = strip_ab(p, "a/");
            }
        } else if let Some(p) = line.strip_prefix("+++ ") {
            let c = cur.get_or_insert_with(|| new_hunk(String::new()));
            if p.trim() == "/dev/null" {
                c.is_deleted = true;
                if !old_path.is_empty() {
                    c.path = old_path.clone();
                }
            } else {
                c.path = strip_ab(p, "b/");
            }
        } else if let Some((oc, ns, nc)) = parse_hunk_hdr(line) {
            (orem, nline, nrem) = (oc, ns, nc);
        } else if let Some(c) = cur.as_mut() {
            if line.starts_with("new file mode ") {
                c.is_new_file = true;
            } else if line.starts_with("deleted file mode ") {
                c.is_deleted = true;
            } else if let Some(from) = line.strip_prefix("rename from ") {
                c.is_renamed = true;
                if c.path.is_empty() {
                    c.path = normalize_posix_rel(&unquote_git_path(from));
                }
            } else if let Some(to) = line.strip_prefix("rename to ") {
                c.is_renamed = true;
                c.path = normalize_posix_rel(&unquote_git_path(to));
            }
        }
    }
    out.extend(cur.take());
    out
}

/// Return sorted, deduplicated normalized POSIX paths modified since `base_ref` (read-only).
pub fn touched_files_since(root: &Path, base_ref: &str) -> Vec<String> {
    if validate_git_ref(base_ref).is_err() {
        return Vec::new();
    }
    let args = [
        "-c",
        "core.quotepath=false",
        "diff",
        "--name-only",
        base_ref,
        "--",
    ];
    let Ok(text) = git_ro_stdout(root, &args, "git diff --name-only") else {
        return Vec::new();
    };
    let mut files: Vec<String> = text
        .lines()
        .map(|l| normalize_posix_rel(&unquote_git_path(l.trim_end_matches('\r'))))
        .filter(|s| !s.is_empty())
        .collect();
    files.sort();
    files.dedup();
    files
}

/// Check whether `rel_path` exists in `HEAD` (strictly read-only, lock-free).
/// Falls back to confined file existence only when `root` is not a Git repository.
pub fn anchor_exists_in_head(root: &Path, rel_path: &str) -> bool {
    if rel_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let norm = normalize_posix_rel(rel_path);
    if norm.is_empty() || norm.starts_with('/') || norm.split('/').any(|s| s == "..") {
        return false;
    }
    if repo_root(root).is_some() {
        let spec = format!("HEAD:{norm}");
        return git_ro_stdout(root, &["cat-file", "-t", &spec], "cat-file")
            .is_ok_and(|s| s.trim() == "blob");
    }
    confine_to_root(root, Path::new(&norm)).is_ok_and(|p| p.is_file())
}

/// Check whether the Git working tree and index are completely clean relative to `HEAD`
/// (strictly read-only, lock-free).
pub fn is_clean_head(root: &Path) -> Result<bool, PraxisError> {
    let args = ["status", "--porcelain=v1", "--untracked-files=normal"];
    Ok(git_ro_stdout(root, &args, "git status")?.is_empty())
}

fn refuse_sym(path: &Path) -> Result<(), PraxisError> {
    if crate::path_norm::is_symlink_path(path) {
        return Err(PraxisError::with_path(
            ErrorCode::SymlinkEscape,
            "refusing symlink in git metadata",
            path.display().to_string(),
        ));
    }
    Ok(())
}

/// Write-only helper (call strictly on first store write, NEVER on read-only paths!):
/// ensures `entry` (e.g. `.praxis/`) is present in `<git-common-dir>/info/exclude`.
pub fn ensure_git_exclude(root: &Path, entry: &str) -> Result<(), PraxisError> {
    let entry = entry.trim();
    if entry.is_empty() || entry.bytes().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
        return Err(PraxisError::new(
            ErrorCode::UsageError,
            format!("invalid exclude '{entry}'"),
        ));
    }
    let Some(git_dir) = git_common_dir(root) else {
        return Ok(());
    };
    let (info_dir, excl) = (git_dir.join("info"), git_dir.join("info").join("exclude"));
    for p in [&git_dir, &info_dir, &excl] {
        refuse_sym(p)?;
    }
    let existing = match fs::read_to_string(&excl) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(io_err(&excl, format!("read exclude: {e}"))),
    };
    if existing.lines().any(|l| l.trim_end_matches('\r') == entry) {
        return Ok(());
    }
    fs::create_dir_all(&info_dir).map_err(|e| io_err(&info_dir, format!("mkdir info: {e}")))?;
    let sep = if existing.is_empty() || existing.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let updated = format!("{existing}{sep}{entry}\n");

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = info_dir.join(format!("exclude.praxis.{}.{seq}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| io_err(&tmp, format!("create tmp exclude: {e}")))?;
    if let Err(e) = f.write_all(updated.as_bytes()).and_then(|()| f.flush()) {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(&tmp, format!("write tmp exclude: {e}")));
    }
    fsync_file(&f)?;
    drop(f);
    atomic_rename(&tmp, &excl)
}

#[cfg(test)]
#[path = "git_util_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
