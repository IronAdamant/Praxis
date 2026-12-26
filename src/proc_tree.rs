//! Bounded subprocess runner that terminates the entire child process tree on timeout.

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::git_util;
use crate::path_norm::is_symlink_or_reparse;
use crate::velum::root::strip_verbatim_prefix;

const MAX_GITCONFIG_BYTES: u64 = 256 * 1024;
const MAX_GITFILE_BYTES: u64 = 4096;

#[cfg(windows)]
fn windows_drive_prefix(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    let b = s.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        .then(|| format!("{}:", b[0] as char))
}

fn check_abs_no_symlinks(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => return false,
            Component::Normal(seg) => {
                cur.push(seg);
                #[cfg(target_os = "macos")]
                if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                    continue;
                }
                match fs::symlink_metadata(&cur) {
                    Ok(m) if is_symlink_or_reparse(&m) => return false,
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
        }
    }
    true
}

/// Validate a trusted absolute binary path: non-symlink ancestors & leaf, regular file,
/// executable on Unix, non-group/world-writable on Unix, and root-owned when `require_root_unix`.
pub fn is_trusted_binary(path: &Path, require_root_unix: bool) -> bool {
    if !check_abs_no_symlinks(path) {
        return false;
    }
    let Ok(m) = fs::symlink_metadata(path) else {
        return false;
    };
    if !m.is_file() || is_symlink_or_reparse(&m) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (m.mode() & 0o111) == 0 || (m.mode() & 0o022) != 0 {
            return false;
        }
        if require_root_unix && m.uid() != 0 {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = require_root_unix;
    true
}

/// Resolve `sigillum` strictly from sibling `current_exe().parent()` or canonical
/// `~/.cargo/bin` (strictly `.exe` on Windows, rejecting symlinks/reparse points —
/// NEVER consulting untrusted caller `PATH`).
pub fn trusted_sigillum_bin() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "sigillum.exe"
    } else {
        "sigillum"
    };
    if let Ok(exe) = env::current_exe() {
        let clean = strip_verbatim_prefix(&exe);
        if let Some(dir) = clean.parent() {
            let cand = dir.join(bin_name);
            if is_trusted_binary(&cand, false) {
                return Some(cand);
            }
        }
    }
    #[cfg(windows)]
    let home = crate::oslock::windows_user_profile_dir();
    #[cfg(not(windows))]
    let home = env::var_os("HOME").map(PathBuf::from);
    let home = home.map(|p| strip_verbatim_prefix(&p))?;
    let cargo_bin = home.join(".cargo").join("bin");
    if !check_abs_no_symlinks(&cargo_bin) {
        return None;
    }
    let canon_bin = strip_verbatim_prefix(&fs::canonicalize(&cargo_bin).ok()?);
    let cand = canon_bin.join(bin_name);
    is_trusted_binary(&cand, false).then_some(cand)
}

fn trusted_system_bin(win_rel: &[&str], unix_cands: &[&str]) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let _ = unix_cands;
        let mut cand = strip_verbatim_prefix(&crate::oslock::windows_system_dir()?);
        for seg in win_rel {
            cand.push(seg);
        }
        is_trusted_binary(&cand, true).then_some(cand)
    }
    #[cfg(unix)]
    {
        let _ = win_rel;
        unix_cands
            .iter()
            .map(PathBuf::from)
            .find(|p| is_trusted_binary(p, true))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (win_rel, unix_cands);
        None
    }
}

/// Resolve `ssh-keygen` strictly from trusted OS locations (`GetSystemDirectoryW` ->
/// `<System32>\OpenSSH\ssh-keygen.exe` on Windows; root-owned non-symlink
/// `/usr/bin/ssh-keygen` or `/bin/ssh-keygen` on Unix — NEVER caller `PATH`).
pub fn trusted_ssh_keygen_bin() -> Option<PathBuf> {
    trusted_system_bin(
        &["OpenSSH", "ssh-keygen.exe"],
        &["/usr/bin/ssh-keygen", "/bin/ssh-keygen"],
    )
}

/// Resolve the OS process-termination helper strictly from trusted system paths:
/// Win32 `GetSystemDirectoryW` -> `<System32>\taskkill.exe` on Windows, or
/// root-owned non-symlink `/bin/kill` / `/usr/bin/kill` on Unix (NEVER `SystemRoot` or `PATH`).
pub fn trusted_kill_bin() -> Option<PathBuf> {
    trusted_system_bin(&["taskkill.exe"], &["/bin/kill", "/usr/bin/kill"])
}

fn read_non_symlink_capped(path: &Path, max_bytes: u64) -> Option<String> {
    let m = fs::symlink_metadata(path).ok()?;
    if !m.is_file() || is_symlink_or_reparse(&m) || m.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(max_bytes + 1)
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() as u64 <= max_bytes)
        .then(|| String::from_utf8(buf).ok())
        .flatten()
}

fn strip_gitconfig_line(raw: &str) -> String {
    let (mut out, mut q, mut esc) = (String::with_capacity(raw.len()), false, false);
    for ch in raw.chars() {
        if esc {
            out.push(match ch {
                'n' => '\n',
                't' => '\t',
                'b' => '\x08',
                other => other,
            });
            esc = false;
        } else if ch == '\\' && q {
            esc = true;
        } else if ch == '"' {
            q = !q;
        } else if !q && matches!(ch, '#' | ';') {
            break;
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn parse_git_section_val(text: &str, section: &str, key: &str) -> Option<String> {
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let (mut in_sec, mut val) = (false, None);
    for raw in body.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some((hdr, after)) = rest.split_once(']') else {
                in_sec = false;
                continue;
            };
            in_sec = hdr.trim().eq_ignore_ascii_case(section);
            line = after.trim();
        }
        if !in_sec || line.is_empty() {
            continue;
        }
        let clean = strip_gitconfig_line(line);
        if clean.is_empty() {
            continue;
        }
        if let Some((k, v_raw)) = clean.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                val = Some(v_raw.trim().to_ascii_lowercase());
            }
        } else if clean.eq_ignore_ascii_case(key) {
            val = Some("true".to_string());
        }
    }
    val
}

fn parse_worktree_config_ext(text: &str) -> Option<bool> {
    match parse_git_section_val(text, "extensions", "worktreeconfig")?.as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" | "" => Some(false),
        _ => None,
    }
}

/// Pure-Rust parser extracting safe `core.autocrlf` (`"true"` | `"false"` | `"input"`)
/// from a git config file (stripping UTF-8 BOM, supporting bare boolean `autocrlf`,
/// and using last-wins semantics inside `[core]`).
pub fn parse_git_config_autocrlf(text: &str) -> Option<&'static str> {
    match parse_git_section_val(text, "core", "autocrlf")?.as_str() {
        "true" | "yes" | "on" | "1" => Some("true"),
        "false" | "no" | "off" | "0" => Some("false"),
        "input" => Some("input"),
        _ => None,
    }
}

fn non_symlink_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !is_symlink_or_reparse(&m))
}

fn resolve_local_git_dirs(start: &Path) -> Option<(PathBuf, PathBuf)> {
    for anc in start.ancestors() {
        let dot_git = anc.join(".git");
        let Ok(m) = fs::symlink_metadata(&dot_git) else {
            continue;
        };
        if is_symlink_or_reparse(&m) {
            return None;
        }
        let git_dir = if m.is_dir() {
            dot_git
        } else if m.is_file() {
            let abs = crate::velum::root::read_gitdir_file(&dot_git)?;
            non_symlink_dir(&abs).then_some(abs)?
        } else {
            continue;
        };
        let common_dir = read_non_symlink_capped(&git_dir.join("commondir"), MAX_GITFILE_BYTES)
            .and_then(|t| {
                let b = t.strip_prefix('\u{FEFF}').unwrap_or(&t);
                let p = Path::new(b.lines().map(str::trim).find(|l| !l.is_empty())?);
                let abs = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    git_dir.join(p)
                };
                non_symlink_dir(&abs).then_some(abs)
            })
            .unwrap_or_else(|| git_dir.clone());
        return Some((git_dir, common_dir));
    }
    None
}

/// Pure-Rust Windows `core.autocrlf` fallback when `GIT_CONFIG_NOSYSTEM=1` is set:
/// returns `None` when the repo's local `.git/config` (including main/linked worktree
/// `config.worktree` when `extensions.worktreeConfig = true`) explicitly sets `core.autocrlf`,
/// and otherwise reads ONLY safe `core.autocrlf` from trusted `<GitInstallDir>/etc/gitconfig`.
pub fn resolve_windows_autocrlf(git_bin: &Path, dir: &Path) -> Option<&'static str> {
    if let Some((git_dir, common_dir)) = resolve_local_git_dirs(dir) {
        let common_cfg = read_non_symlink_capped(&common_dir.join("config"), MAX_GITCONFIG_BYTES);
        if common_cfg
            .as_deref()
            .and_then(|t| parse_git_section_val(t, "core", "autocrlf"))
            .is_some()
        {
            return None;
        }
        let check_wt = match common_cfg.as_deref().and_then(parse_worktree_config_ext) {
            Some(enabled) => enabled,
            None => git_dir != common_dir,
        };
        if check_wt
            && read_non_symlink_capped(&git_dir.join("config.worktree"), MAX_GITCONFIG_BYTES)
                .and_then(|t| parse_git_section_val(&t, "core", "autocrlf"))
                .is_some()
        {
            return None;
        }
    }
    let bin_dir = git_bin.parent()?;
    for anc in [bin_dir.parent(), bin_dir.parent().and_then(Path::parent)]
        .into_iter()
        .flatten()
        .filter(|a| a.parent().is_some())
    {
        let etc_dir = anc.join("etc");
        if non_symlink_dir(&etc_dir) {
            if let Some(val) =
                read_non_symlink_capped(&etc_dir.join("gitconfig"), MAX_GITCONFIG_BYTES)
                    .and_then(|t| parse_git_config_autocrlf(&t))
            {
                return Some(val);
            }
        }
    }
    None
}

/// Locate the trusted OS `git` executable strictly from fixed system locations
/// with full ancestor & leaf non-symlink/non-reparse checks (NEVER caller `SystemRoot` or `PATH`).
pub fn try_trusted_git_bin() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let sys_dir = strip_verbatim_prefix(&crate::oslock::windows_system_dir()?);
        let drive = windows_drive_prefix(&sys_dir)?;
        [
            format!(r"{drive}\Program Files\Git\cmd\git.exe"),
            format!(r"{drive}\Program Files\Git\mingw64\bin\git.exe"),
            format!(r"{drive}\Program Files\Git\bin\git.exe"),
            format!(r"{drive}\Program Files (x86)\Git\cmd\git.exe"),
            format!(r"{drive}\Program Files (x86)\Git\bin\git.exe"),
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| is_trusted_binary(p, true))
    }
    #[cfg(unix)]
    {
        [
            "/usr/bin/git",
            "/bin/git",
            "/usr/local/bin/git",
            "/opt/homebrew/bin/git",
            "/run/current-system/sw/bin/git",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| is_trusted_binary(p, true))
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

/// Resolve the trusted OS `git` executable strictly from fixed system paths
/// (never consulting caller `SystemRoot`, `PATH`, or untrusted symlinked paths).
pub fn trusted_git_bin(_target_dir: &Path) -> PathBuf {
    try_trusted_git_bin().unwrap_or_else(|| {
        #[cfg(windows)]
        {
            PathBuf::from(r"\\?\NUL\praxis-missing-trusted-git.exe")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/dev/null/praxis-missing-trusted-git")
        }
    })
}

/// Scrub every `GIT_*` env var case-insensitively and disable global/system git
/// configuration so hostile environments (`GIT_CONFIG_COUNT` -> `core.fsmonitor`,
/// `GIT_DIR`, etc.) cannot hijack git execution.
pub(crate) fn scrub_git_env(cmd: &mut Command) {
    for (k, _) in env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    #[cfg(windows)]
    let null_dev = "NUL";
    #[cfg(not(windows))]
    let null_dev = "/dev/null";
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_dev);
}

fn run_kill_helper_bounded(mut cmd: Command, max_wait: Duration) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Ok(mut helper) = cmd.spawn() {
        let stop_at = Instant::now() + max_wait;
        loop {
            match helper.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < stop_at => thread::sleep(Duration::from_millis(5)),
                _ => {
                    let _ = helper.kill();
                    let _ = helper.wait();
                    break;
                }
            }
        }
    }
}

fn kill_tree(child: &mut Child, #[cfg(windows)] job: &mut Option<crate::oslock::ChildJob>) {
    let pid = child.id();
    #[cfg(windows)]
    {
        if let Some(j) = job.as_mut() {
            j.terminate();
        }
        if let Some(taskkill) = trusted_kill_bin() {
            let mut cmd = Command::new(taskkill);
            cmd.args(["/F", "/T", "/PID", &pid.to_string()]);
            run_kill_helper_bounded(cmd, Duration::from_millis(500));
        }
    }
    #[cfg(unix)]
    {
        if let Some(kill_bin) = trusted_kill_bin() {
            let pgid = format!("-{pid}");
            let mut cmd = Command::new(kill_bin);
            cmd.args(["-KILL", &pgid]);
            run_kill_helper_bounded(cmd, Duration::from_millis(300));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run `argv` in `cwd` with a hard timeout; on expiry kill the whole child process tree
/// (Windows Job Object + `taskkill /F /T /PID`; Unix process group `kill -KILL -<pgid>`) and
/// return without blocking on pipe readers past the deadline.
pub fn run_cmd_bounded(
    cwd: &Path,
    argv: &[String],
    timeout: Duration,
) -> Result<(i32, bool, String), String> {
    let (code, timed_out, _stdout, stderr) = run_cmd_bounded_capture(cwd, argv, timeout)?;
    Ok((code, timed_out, stderr))
}

/// Bounded process-tree runner returning `(exit_code, timed_out, stdout, stderr)`.
pub fn run_cmd_bounded_capture(
    cwd: &Path,
    argv: &[String],
    timeout: Duration,
) -> Result<(i32, bool, String, String), String> {
    let (bin, args) = argv.split_first().ok_or("empty command")?;
    if bin.is_empty() || bin.contains('\0') {
        return Err("invalid binary".into());
    }
    let mut c = Command::new(git_util::resolve_cmd_bin(bin));
    c.args(args)
        .current_dir(cwd)
        .env_clear()
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    const SAFE_ENV: &str = "PATH HOME USER LOGNAME TMPDIR TEMP TMP LANG LC_ALL \
        CARGO_HOME RUSTUP_HOME SystemRoot SYSTEMROOT WINDIR SystemDrive ComSpec PATHEXT USERPROFILE APPDATA LOCALAPPDATA ProgramFiles ProgramFiles(x86) ProgramW6432 ProgramData CommonProgramFiles CommonProgramFiles(x86) ALLUSERSPROFILE HOMEDRIVE HOMEPATH OS PROCESSOR_ARCHITECTURE NUMBER_OF_PROCESSORS PSModulePath PSModuleAnalysisCachePath";
    for key in SAFE_ENV.split_whitespace() {
        if let Some(val) = std::env::var_os(key) {
            c.env(key, val);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    let mut ch = c.spawn().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let mut job = crate::oslock::ChildJob::attach(&ch);
    let spawn_cap = |mut pipe: Option<Box<dyn Read + Send>>, cap: u64| {
        let (tx, rx) = mpsc::channel();
        let h = thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(p) = pipe.as_mut() {
                let _ = p.by_ref().take(cap).read_to_end(&mut b);
                let _ = io::copy(p, &mut io::sink());
            }
            let _ = tx.send(());
            b
        });
        (rx, h)
    };
    let (done_out_rx, oh) = spawn_cap(ch.stdout.take().map(|p| Box::new(p) as _), 262_144);
    let (done_err_rx, eh) = spawn_cap(ch.stderr.take().map(|p| Box::new(p) as _), 65_536);
    let dl = Instant::now() + timeout;
    loop {
        if let Some(s) = ch.try_wait().map_err(|e| e.to_string())? {
            let grace = Duration::from_millis(200);
            let (out_done, err_done) = (
                done_out_rx.recv_timeout(grace).is_ok(),
                done_err_rx.recv_timeout(grace).is_ok(),
            );
            #[cfg(unix)]
            kill_tree(&mut ch);
            #[cfg(windows)]
            if !out_done || !err_done {
                kill_tree(&mut ch, &mut job);
            }
            let wait_join = |done: bool, rx: mpsc::Receiver<()>, h: thread::JoinHandle<Vec<u8>>| {
                let ok = done || rx.recv_timeout(Duration::from_millis(150)).is_ok();
                if ok {
                    h.join().unwrap_or_default()
                } else {
                    Vec::new()
                }
            };
            let ob = wait_join(out_done, done_out_rx, oh);
            let eb = wait_join(err_done, done_err_rx, eh);
            let out_s = String::from_utf8_lossy(&ob).trim().into();
            let err_s = String::from_utf8_lossy(&eb).trim().into();
            return Ok((s.code().unwrap_or(-1), false, out_s, err_s));
        }
        if Instant::now() >= dl {
            #[cfg(windows)]
            kill_tree(&mut ch, &mut job);
            #[cfg(not(windows))]
            kill_tree(&mut ch);
            if done_out_rx.recv_timeout(Duration::from_millis(150)).is_ok() {
                let _ = oh.join();
            }
            if done_err_rx.recv_timeout(Duration::from_millis(150)).is_ok() {
                let _ = eh.join();
            }
            return Ok((-1, true, String::new(), String::new()));
        }
        thread::sleep(Duration::from_millis(5));
    }
}
