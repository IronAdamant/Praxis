//! Streaming, memory-capped command runner for `praxis run`.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command as ProcCommand, Stdio};
use std::thread;

use praxis::extract_standalone as ext;
use praxis::git_util;
use praxis::path_norm::normalize_repo_rel;
use praxis::privacy_guard::redact_or_mask;
use praxis::receipts;
use praxis::schema::{Episode, FailureClass};
use praxis::velum::json::JsonValue::{self, Array, Bool, Int, Str};

use crate::cli_args::{Opts, OutputMode};
use crate::cli_ops::{apply_log_ext, fill_ep, mk_sig, persist_ep, EnvCtx, Res};

/// Maximum bytes retained in memory per stream (`stdout` / `stderr`) during `praxis run`.
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
const JSON_PREVIEW_BYTES: usize = 8192;
const READ_CHUNK_BYTES: usize = 8192;

/// Memory-bounded capture buffer preserving both the head (early headers/errors)
/// and tail (final test-runner summary lines) when output exceeds `cap`.
#[derive(Debug, Clone)]
pub struct HeadTailCap {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    head_cap: usize,
    tail_cap: usize,
    total_bytes: u64,
    dropped_bytes: u64,
}

impl HeadTailCap {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(64);
        let head_cap = (cap / 8).clamp(16, 256 * 1024).min(cap / 2);
        let tail_cap = cap.saturating_sub(head_cap);
        Self {
            head: Vec::with_capacity(head_cap.min(4096)),
            tail: VecDeque::with_capacity(tail_cap.min(4096)),
            head_cap,
            tail_cap,
            total_bytes: 0,
            dropped_bytes: 0,
        }
    }

    pub fn push(&mut self, mut chunk: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        if self.head.len() < self.head_cap {
            let take = (self.head_cap - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
        }
        if chunk.is_empty() || self.tail_cap == 0 {
            self.dropped_bytes = self.dropped_bytes.saturating_add(chunk.len() as u64);
            return;
        }
        if chunk.len() >= self.tail_cap {
            let skip = chunk.len() - self.tail_cap;
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add(self.tail.len() as u64)
                .saturating_add(skip as u64);
            self.tail.clear();
            self.tail.extend(&chunk[skip..]);
        } else {
            let overflow = self
                .tail
                .len()
                .saturating_add(chunk.len())
                .saturating_sub(self.tail_cap);
            if overflow > 0 {
                self.tail.drain(..overflow);
                self.dropped_bytes = self.dropped_bytes.saturating_add(overflow as u64);
            }
            self.tail.extend(chunk);
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn truncated(&self) -> bool {
        self.dropped_bytes > 0
    }

    pub fn into_string(self) -> String {
        if self.dropped_bytes == 0 {
            let mut all = self.head;
            all.extend(self.tail);
            return String::from_utf8_lossy(&all).into_owned();
        }
        let head_s = String::from_utf8_lossy(&self.head);
        let tail_v: Vec<u8> = self.tail.into_iter().collect();
        let tail_s = String::from_utf8_lossy(&tail_v);
        format!(
            "{head_s}\n...[praxis truncated {} bytes]...\n{tail_s}",
            self.dropped_bytes
        )
    }
}

#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub exit_code: i32,
    pub abnormal: bool,
    pub stdout: String,
    pub stderr: String,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub streamed: bool,
}

type LiveSink = Box<dyn Write + Send>;

fn write_or_replace(w: &mut dyn Write, bytes: &[u8]) {
    if let Err(e) = w.write_all(bytes) {
        if e.kind() == io::ErrorKind::InvalidData {
            let _ = w.write_all("\u{FFFD}".as_bytes());
        }
    }
}

fn flush_utf8_chunk(w: &mut dyn Write, pending: &mut Vec<u8>, slice: &[u8]) {
    let data: &[u8] = if pending.is_empty() {
        slice
    } else {
        pending.extend_from_slice(slice);
        pending.as_slice()
    };
    let (mut off, mut tail_start) = (0, data.len());
    while off < data.len() {
        match std::str::from_utf8(&data[off..]) {
            Ok(valid) => {
                let _ = w.write_all(valid.as_bytes());
                off = data.len();
            }
            Err(e) => {
                let n = e.valid_up_to();
                if n > 0 {
                    let _ = w.write_all(&data[off..off + n]);
                    off += n;
                }
                match e.error_len() {
                    Some(bad) => {
                        write_or_replace(w, &data[off..off + bad]);
                        off += bad;
                    }
                    None => {
                        tail_start = off;
                        break;
                    }
                }
            }
        }
    }
    *pending = data[tail_start..].to_vec();
    let _ = w.flush();
}

fn drain_pipe<R: Read>(
    mut reader: R,
    mut sink: Option<LiveSink>,
    max_capture: usize,
) -> (String, u64, bool) {
    let mut cap = HeadTailCap::new(max_capture);
    let mut buf = [0u8; READ_CHUNK_BYTES];
    let mut pending = Vec::new();
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &buf[..n];
                cap.push(slice);
                if let Some(w) = sink.as_mut() {
                    flush_utf8_chunk(w.as_mut(), &mut pending, slice);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if !pending.is_empty() {
        if let Some(w) = sink.as_mut() {
            write_or_replace(w.as_mut(), &pending);
            let _ = w.flush();
        }
    }
    let total = cap.total_bytes();
    let trunc = cap.truncated();
    (cap.into_string(), total, trunc)
}

/// On Windows, NTSTATUS exception/abort exit codes (`0xC000_0000..=0xCFFF_FFFF`,
/// e.g. `STATUS_ACCESS_VIOLATION` or `STATUS_CONTROL_C_EXIT`) indicate abnormal termination,
/// while ordinary negative error codes like `-1` (`0xFFFF_FFFF`) do not.
fn is_abnormal_exit_code(code: i32) -> bool {
    cfg!(windows) && ((code as u32) & 0xF000_0000) == 0xC000_0000
}

fn preview_tail_safe(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_string()
}

pub fn run_streaming(
    cmd: &[String],
    cwd: &Path,
    live_out: Option<LiveSink>,
    live_err: Option<LiveSink>,
    max_capture: usize,
) -> RunOutcome {
    let streamed = live_out.is_some() || live_err.is_some();
    let mut proc_cmd = ProcCommand::new(git_util::resolve_cmd_bin(&cmd[0]));
    proc_cmd
        .args(&cmd[1..])
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        proc_cmd.process_group(0);
    }
    let spawned = proc_cmd.spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            let code = match e.kind() {
                io::ErrorKind::NotFound => 127,
                io::ErrorKind::PermissionDenied => 126,
                _ => 1,
            };
            let msg = e.to_string();
            let len = msg.len() as u64;
            return RunOutcome {
                exit_code: code,
                abnormal: true,
                stdout: String::new(),
                stderr: msg,
                stdout_bytes: 0,
                stderr_bytes: len,
                stdout_truncated: false,
                stderr_truncated: false,
                streamed: false,
            };
        }
    };
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let out_t = out_pipe.map(|p| {
        thread::spawn(move || {
            let res = drain_pipe(p, live_out, max_capture);
            let _ = out_tx.send(res);
        })
    });
    let err_t = err_pipe.map(|p| {
        thread::spawn(move || {
            let res = drain_pipe(p, live_err, max_capture);
            let _ = err_tx.send(res);
        })
    });
    let status = child.wait();
    let grace = std::time::Duration::from_millis(200);
    let mut out_res = out_t.as_ref().and_then(|_| out_rx.recv_timeout(grace).ok());
    let mut err_res = err_t.as_ref().and_then(|_| err_rx.recv_timeout(grace).ok());
    #[cfg(unix)]
    {
        if (out_t.is_some() && out_res.is_none()) || (err_t.is_some() && err_res.is_none()) {
            let pgid = format!("-{}", child.id());
            let kill_bin = if Path::new("/bin/kill").is_file() {
                "/bin/kill"
            } else {
                "/usr/bin/kill"
            };
            let _ = ProcCommand::new(kill_bin)
                .env_clear()
                .args(["-KILL", &pgid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let after_kill = std::time::Duration::from_millis(200);
            if out_t.is_some() && out_res.is_none() {
                out_res = out_rx.recv_timeout(after_kill).ok();
            }
            if err_t.is_some() && err_res.is_none() {
                err_res = err_rx.recv_timeout(after_kill).ok();
            }
        }
    }
    if out_res.is_some() {
        if let Some(h) = out_t {
            let _ = h.join();
        }
    }
    if err_res.is_some() {
        if let Some(h) = err_t {
            let _ = h.join();
        }
    }
    let (stdout, stdout_bytes, stdout_truncated) = out_res.unwrap_or_else(|| (String::new(), 0, false));
    let (stderr, stderr_bytes, stderr_truncated) = err_res.unwrap_or_else(|| (String::new(), 0, false));
    let (exit_code, abnormal) = match status {
        Ok(st) => {
            if let Some(code) = st.code() {
                (code, is_abnormal_exit_code(code))
            } else {
                #[cfg(unix)]
                let code = {
                    use std::os::unix::process::ExitStatusExt;
                    st.signal().map_or(1, |s| 128 + s)
                };
                #[cfg(not(unix))]
                let code = 1;
                (code, true)
            }
        }
        Err(_) => (1, true),
    };
    RunOutcome {
        exit_code,
        abnormal,
        stdout,
        stderr,
        stdout_bytes,
        stderr_bytes,
        stdout_truncated,
        stderr_truncated,
        streamed,
    }
}

pub fn cmd_run(ctx: &EnvCtx, o: &Opts, mode: OutputMode) -> Res<(i32, JsonValue)> {
    let lc = ctx.const_ro()?;
    let files: Vec<String> = if o.files.is_empty() {
        ctx.git_root
            .as_deref()
            .map_or_else(Vec::new, |r| git_util::touched_files_since(r, "HEAD"))
    } else {
        o.files
            .iter()
            .map(|f| normalize_repo_rel(Some(&ctx.root), f))
            .collect()
    };
    let (live_out, live_err): (Option<LiveSink>, Option<LiveSink>) = if mode == OutputMode::Human {
        (Some(Box::new(io::stdout())), Some(Box::new(io::stderr())))
    } else {
        (None, None)
    };
    let res = run_streaming(
        &o.cmd,
        &ctx.cwd,
        live_out,
        live_err,
        DEFAULT_MAX_CAPTURE_BYTES,
    );
    let mut ep = Episode {
        touched_files: files,
        ..Default::default()
    };
    fill_ep(ctx, &mut ep, 0);
    if let Some(v) = o.host.clone() {
        ep.host = v;
    }
    if let Some(v) = o.agent_id.clone() {
        ep.agent_id = v;
    }
    if let Some(v) = o.role.clone() {
        ep.role = v;
    }
    if let Some(v) = o.provider.clone() {
        ep.provider = v;
    }
    if let Some(v) = o.model_id.clone() {
        ep.model_id = v;
    }
    let combined = format!("{}\n{}", res.stdout, res.stderr);
    let runner = apply_log_ext(ctx, &mut ep, &combined, true, false);
    if res.abnormal {
        ep.signals.gen1_pass = false;
        ep.signals.halt_escalate = true;
        let hf = FailureClass::HarnessOrFixtureDefect;
        ep.failure_signatures
            .push(mk_sig(hf, &ep.touched_files, "terminated_abnormally"));
    } else if res.exit_code != 0 {
        ep.signals.gen1_pass = false;
        if ep.failure_signatures.is_empty() {
            let dr = FailureClass::DeterministicRegression;
            ep.failure_signatures.push(mk_sig(
                dr,
                &ep.touched_files,
                &format!("command_exit_{}", res.exit_code),
            ));
        }
    } else if runner == ext::TestRunner::Unknown && ep.signals.suppressions_added == 0 {
        ep.signals.gen1_pass = true;
    }
    receipts::attach(&mut ep, ctx.git_root.as_deref(), Some(&ctx.project_dir));
    let (hit, _) = persist_ep(ctx, &lc.constitution, &mut ep, false)?;
    let cmd_json = Array(o.cmd.iter().map(|s| Str(redact_or_mask(s))).collect());
    let safe_out = redact_or_mask(&res.stdout);
    let safe_err = redact_or_mask(&res.stderr);
    let out_preview = preview_tail_safe(&safe_out, JSON_PREVIEW_BYTES);
    let err_preview = preview_tail_safe(&safe_err, JSON_PREVIEW_BYTES);
    let j = JsonValue::object(vec![
        ("ok", Bool(res.exit_code == 0)),
        ("command", cmd_json),
        ("exit_code", Int(i64::from(res.exit_code))),
        ("terminated_abnormally", Bool(res.abnormal)),
        ("episode_id", Str(ep.id)),
        ("signals", ep.signals.to_json()),
        ("reverts_triggered", Bool(hit)),
        ("streamed", Bool(res.streamed)),
        (
            "stdout_bytes",
            Int(i64::try_from(res.stdout_bytes).unwrap_or(i64::MAX)),
        ),
        (
            "stderr_bytes",
            Int(i64::try_from(res.stderr_bytes).unwrap_or(i64::MAX)),
        ),
        ("stdout_truncated", Bool(res.stdout_truncated)),
        ("stderr_truncated", Bool(res.stderr_truncated)),
        ("stdout", Str(out_preview)),
        ("stderr", Str(err_preview)),
    ]);
    Ok((res.exit_code, j))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct SharedSink(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn head_tail_cap_preserves_head_and_test_summary_tail_within_bound() {
        let mut cap = HeadTailCap::new(512);
        cap.push(b"TAP version 13\n1..5\n");
        let filler = vec![b'x'; 20_000];
        cap.push(&filler);
        let tail_line = concat!(
            "\ntest result: ok. 5 passed; 0 failed; ",
            "0 ignored; 0 measured; 0 filtered out\n"
        )
        .as_bytes();
        cap.push(tail_line);
        assert!(cap.truncated());
        assert_eq!(cap.total_bytes(), (20 + 20_000 + tail_line.len()) as u64);
        let text = cap.into_string();
        assert!(text.len() < 700, "capture exceeded bound: {}", text.len());
        assert!(text.starts_with("TAP version 13\n"));
        assert!(text.contains("praxis truncated"));
        assert!(text.contains("test result: ok. 5 passed;"));
        let ex = ext::extract_from_log(&text, None, &[]);
        assert_eq!(ex.signals.tests_executed, 5);
        assert!(ex.signals.denominator_honest);
    }

    #[test]
    fn run_streaming_forwards_live_bytes_and_caps_memory() {
        let sink_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let sink: Box<dyn Write + Send> = Box::new(SharedSink(Arc::clone(&sink_buf)));
        let summary = "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out";
        let cmd: Vec<String> = if cfg!(windows) {
            let script = format!(
                "(for /L %i in (1,1,80) do @echo noise_line_%i_0123456789abcdef0123456789abcdef) \
                 & echo {summary}"
            );
            vec!["cmd".into(), "/C".into(), script]
        } else {
            let script = format!(
                "i=0; while [ $i -lt 80 ]; do \
                 echo noise_line_${{i}}_0123456789abcdef0123456789abcdef; \
                 i=$((i+1)); done; echo '{summary}'"
            );
            vec!["sh".into(), "-c".into(), script]
        };
        let cwd = std::env::temp_dir();
        let out = run_streaming(&cmd, &cwd, Some(sink), None, 512);
        assert_eq!(out.exit_code, 0);
        assert!(!out.abnormal);
        assert!(out.streamed);
        assert!(out.stdout_truncated);
        assert!(out.stdout_bytes > 3000);
        assert!(out.stdout.len() < 700);
        let streamed_bytes = sink_buf.lock().unwrap().len() as u64;
        assert_eq!(streamed_bytes, out.stdout_bytes);
        let ex = ext::extract_from_log(&out.stdout, None, &[]);
        assert_eq!(ex.signals.tests_executed, 3);
        assert!(ex.signals.denominator_honest);

        // Strict UTF-8 sink (simulating Windows WriteConsoleW): split multi-byte char + invalid byte.
        struct StrictUtf8Sink(Vec<u8>);
        impl Write for StrictUtf8Sink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if std::str::from_utf8(buf).is_err() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid utf8"));
                }
                self.0.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (mut strict, mut pending) = (StrictUtf8Sink(Vec::new()), Vec::new());
        let check = "✓".as_bytes(); // [0xE2, 0x9C, 0x93]
        flush_utf8_chunk(&mut strict, &mut pending, &[b'a', check[0], check[1]]);
        flush_utf8_chunk(&mut strict, &mut pending, &[check[2], 0xFF, b'b']);
        assert!(pending.is_empty());
        assert_eq!(String::from_utf8(strict.0).unwrap(), "a✓\u{FFFD}b");

        assert_eq!(is_abnormal_exit_code(0xC000_0005_u32 as i32), cfg!(windows));
        assert_eq!(is_abnormal_exit_code(0xC000_013A_u32 as i32), cfg!(windows));
        assert!(!is_abnormal_exit_code(0));
        assert!(!is_abnormal_exit_code(1));
        assert!(!is_abnormal_exit_code(-1));
    }
}
