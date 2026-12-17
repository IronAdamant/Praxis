//! Bounded subprocess runner that terminates the entire child process tree on timeout.

use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::git_util;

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
        let taskkill = std::env::var_os("SystemRoot")
            .map(|r| {
                std::path::PathBuf::from(r)
                    .join("System32")
                    .join("taskkill.exe")
            })
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from("taskkill"));
        let mut cmd = Command::new(taskkill);
        cmd.args(["/F", "/T", "/PID", &pid.to_string()]);
        run_kill_helper_bounded(cmd, Duration::from_millis(500));
    }
    #[cfg(unix)]
    {
        let pgid = format!("-{pid}");
        let mut cmd = Command::new("kill");
        cmd.args(["-KILL", &pgid]);
        run_kill_helper_bounded(cmd, Duration::from_millis(300));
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
    let (bin, args) = argv.split_first().ok_or("empty command")?;
    if bin.is_empty() || bin.contains('\0') {
        return Err("invalid binary".into());
    }
    let mut c = Command::new(git_util::resolve_cmd_bin(bin));
    c.args(args)
        .current_dir(cwd)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    let mut ch = c.spawn().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let mut job = crate::oslock::ChildJob::attach(&ch);
    let mut ep = ch.stderr.take();
    let (done_tx, done_rx) = mpsc::channel();
    let eh = thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(p) = ep.as_mut() {
            let _ = p.by_ref().take(65536).read_to_end(&mut b);
            let _ = io::copy(p, &mut io::sink());
        }
        let _ = done_tx.send(());
        b
    });
    let dl = Instant::now() + timeout;
    loop {
        if let Some(s) = ch.try_wait().map_err(|e| e.to_string())? {
            let eb = eh.join().unwrap_or_default();
            let msg = String::from_utf8_lossy(&eb).trim().into();
            return Ok((s.code().unwrap_or(-1), false, msg));
        }
        if Instant::now() >= dl {
            #[cfg(windows)]
            kill_tree(&mut ch, &mut job);
            #[cfg(not(windows))]
            kill_tree(&mut ch);
            // Wait briefly for stderr EOF after tree termination, then detach so an
            // escaped descendant holding the pipe can never block past the timeout.
            if done_rx.recv_timeout(Duration::from_millis(150)).is_ok() {
                let _ = eh.join();
            }
            return Ok((-1, true, String::new()));
        }
        thread::sleep(Duration::from_millis(5));
    }
}
