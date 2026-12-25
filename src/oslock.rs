//! Isolated OS file locking (`flock` / `LockFileEx`), Ring-1 read-only fallback,
//! and crash-safe atomic rename / fsync primitives.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::schema::{ErrorCode, PraxisError};

const MAX_RENAME_ATTEMPTS: usize = 8;

fn io_err(path: &Path, msg: impl Into<String>) -> PraxisError {
    PraxisError::with_path(ErrorCode::IoError, msg, path.display().to_string())
}

fn sym_err(path: &Path, msg: &str) -> PraxisError {
    PraxisError::with_path(ErrorCode::SymlinkEscape, msg, path.display().to_string())
}

fn wait_step(
    start: Instant,
    wait: Duration,
    pause: &mut Duration,
    path: &Path,
    holder: &str,
) -> Result<(), PraxisError> {
    if start.elapsed() >= wait {
        return Err(io_err(
            path,
            format!(
                "{} is locked by another {holder} process; retry shortly",
                path.display()
            ),
        ));
    }
    std::thread::sleep(*pause);
    *pause = (*pause * 2).min(Duration::from_millis(10));
    Ok(())
}

/// An OS advisory file lock (exclusive or shared), released automatically on drop.
#[derive(Debug)]
pub struct FileLock {
    file: File,
    path: PathBuf,
    shared: bool,
}

impl FileLock {
    /// Attempt once to acquire an exclusive lock at `path`, creating the lockfile
    /// (mode `0o600` on Unix) if missing. Refuses symlinks and non-regular files.
    pub fn try_acquire_exclusive(path: &Path) -> Result<Option<FileLock>, PraxisError> {
        let file = open_exclusive(path)?;
        loop {
            match sys::try_lock(&file, true) {
                Ok(()) => {
                    return Ok(Some(FileLock {
                        file,
                        path: path.to_path_buf(),
                        shared: false,
                    }));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if sys::busy(&e) => return Ok(None),
                Err(e) => return Err(io_err(path, format!("exclusive lock failed: {e}"))),
            }
        }
    }

    /// Acquire an exclusive lock at `path`, retrying with bounded backoff up to `wait`.
    /// Refuses symlinks and non-regular files with `ErrorCode::SymlinkEscape`.
    pub fn acquire_exclusive(
        path: &Path,
        wait: Duration,
        holder: &str,
    ) -> Result<FileLock, PraxisError> {
        let (start, mut pause) = (Instant::now(), Duration::from_millis(1));
        loop {
            if let Some(lock) = Self::try_acquire_exclusive(path)? {
                return Ok(lock);
            }
            wait_step(start, wait, &mut pause, path, holder)?;
        }
    }

    /// Strict `#153` non-creating shared read lock:
    /// - Missing `path` returns `Ok(None)` without creating any file.
    /// - Symlink or non-regular `path` returns `Err(SymlinkEscape)`.
    /// - Ring-1 `PermissionDenied` / `ReadOnlyFilesystem` returns `Ok(None)`.
    /// - Contention by an exclusive writer retries up to `wait`, then fails loud.
    pub fn acquire_shared_if_exists(
        path: &Path,
        wait: Duration,
        holder: &str,
    ) -> Result<Option<FileLock>, PraxisError> {
        let (start, mut pause) = (Instant::now(), Duration::from_millis(1));
        loop {
            let Some(file) = open_shared_if_exists(path)? else {
                return Ok(None);
            };
            loop {
                match sys::try_lock(&file, false) {
                    Ok(()) => {
                        return Ok(Some(FileLock {
                            file,
                            path: path.to_path_buf(),
                            shared: true,
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_readonly_error(&e) => return Ok(None),
                    Err(e) if sys::busy(&e) => break,
                    Err(e) => return Err(io_err(path, format!("shared lock failed: {e}"))),
                }
            }
            wait_step(start, wait, &mut pause, path, holder)?;
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_shared(&self) -> bool {
        self.shared
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        sys::unlock(&self.file);
    }
}

/// True when the OS denied access due to permissions or a read-only filesystem
/// (Ring-1 sandbox fallback).
pub fn is_readonly_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

/// Flush all file data and metadata to stable storage.
pub fn fsync_file(file: &File) -> Result<(), PraxisError> {
    file.sync_all()
        .map_err(|e| PraxisError::new(ErrorCode::IoError, format!("fsync failed: {e}")))
}

/// Atomically rename `src` over `dst`, retrying transiently on Windows
/// `ERROR_ACCESS_DENIED` (5) / `ERROR_SHARING_VIOLATION` (32) with bounded
/// jitter backoff, and syncing the parent directory on Unix.
pub fn atomic_rename(src: &Path, dst: &Path) -> Result<(), PraxisError> {
    refuse_symlink(src)?;
    refuse_symlink(dst)?;
    for attempt in 0..MAX_RENAME_ATTEMPTS {
        match fs::rename(src, dst) {
            Ok(()) => {
                #[cfg(unix)]
                sync_parent_dir(dst)?;
                return Ok(());
            }
            Err(e) if is_transient_win_rename(&e) && attempt + 1 < MAX_RENAME_ATTEMPTS => {
                std::thread::sleep(rename_backoff(attempt));
            }
            Err(e) => {
                return Err(io_err(
                    dst,
                    format!("rename {} -> {} failed: {e}", src.display(), dst.display()),
                ));
            }
        }
    }
    unreachable!("loop always returns on final attempt")
}

fn is_windows_retryable_code(code: i32) -> bool {
    matches!(code, 5 | 32)
}

fn is_transient_win_rename(e: &io::Error) -> bool {
    cfg!(windows) && e.raw_os_error().is_some_and(is_windows_retryable_code)
}

fn rename_backoff(attempt: usize) -> Duration {
    let base_ms = (5u64 << attempt.min(5)).min(160);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()));
    let jitter = (nanos ^ u64::from(std::process::id()) ^ ((attempt as u64) * 31)) % 17;
    Duration::from_millis(base_ms + jitter)
}

fn refuse_symlink(path: &Path) -> Result<(), PraxisError> {
    if crate::path_norm::is_symlink_path(path) {
        return Err(sym_err(path, "refusing to operate on symlink path"));
    }
    Ok(())
}

fn check_regular_meta(path: &Path, m: &fs::Metadata) -> Result<(), PraxisError> {
    if crate::path_norm::is_symlink_or_reparse(m) {
        return Err(sym_err(path, "lock file is a symlink"));
    }
    if !m.is_file() {
        return Err(sym_err(path, "lock file is not a regular file"));
    }
    Ok(())
}

fn verify_open_regular(path: &Path, file: &File) -> Result<(), PraxisError> {
    let fm = file
        .metadata()
        .map_err(|e| io_err(path, format!("fstat lock failed: {e}")))?;
    if !fm.is_file() {
        return Err(sym_err(path, "opened lock fd is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(lm) = fs::symlink_metadata(path) {
            if lm.file_type().is_symlink() || lm.dev() != fm.dev() || lm.ino() != fm.ino() {
                return Err(sym_err(path, "lock path changed or became symlink"));
            }
        }
    }
    #[cfg(windows)]
    if let Ok(lm) = fs::symlink_metadata(path) {
        if crate::path_norm::is_symlink_or_reparse(&lm) || !lm.is_file() {
            return Err(sym_err(path, "lock path changed or became symlink"));
        }
    }
    Ok(())
}

fn open_exclusive(path: &Path) -> Result<File, PraxisError> {
    match fs::symlink_metadata(path) {
        Ok(m) => check_regular_meta(path, &m)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(path, format!("stat lock failed: {e}"))),
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|e| io_err(path, format!("open lock failed: {e}")))?;
    verify_open_regular(path, &file)?;
    Ok(file)
}

fn open_shared_if_exists(path: &Path) -> Result<Option<File>, PraxisError> {
    match fs::symlink_metadata(path) {
        Ok(m) => check_regular_meta(path, &m)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound || is_readonly_error(&e) => return Ok(None),
        Err(e) => return Err(io_err(path, format!("stat lock failed: {e}"))),
    }
    let file = match OpenOptions::new().read(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound || is_readonly_error(&e) => return Ok(None),
        Err(e) => return Err(io_err(path, format!("open shared lock failed: {e}"))),
    };
    verify_open_regular(path, &file)?;
    Ok(Some(file))
}

#[cfg(unix)]
fn sync_parent_dir(dst: &Path) -> Result<(), PraxisError> {
    let dir = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let f = File::open(dir).map_err(|e| io_err(dir, format!("open parent dir failed: {e}")))?;
    match f.sync_all() {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput
                    | io::ErrorKind::Unsupported
                    | io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(io_err(dir, format!("parent dir fsync failed: {e}"))),
    }
}

#[cfg(unix)]
mod sys {
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;

    const LOCK_SH: i32 = 1;
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;

    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    pub fn try_lock(file: &File, exclusive: bool) -> io::Result<()> {
        let op = if exclusive { LOCK_EX } else { LOCK_SH } | LOCK_NB;
        // SAFETY: `file` is open for the duration of this call.
        if unsafe { flock(file.as_raw_fd(), op) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn unlock(file: &File) {
        // SAFETY: `file` is open during Drop before its fd closes.
        unsafe { flock(file.as_raw_fd(), LOCK_UN) };
    }

    pub fn busy(e: &io::Error) -> bool {
        e.kind() == io::ErrorKind::WouldBlock
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    const ERROR_IO_PENDING: i32 = 997;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<Overlapped>() == 32);

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            h: *mut c_void,
            flags: u32,
            res: u32,
            lo: u32,
            hi: u32,
            ov: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(h: *mut c_void, res: u32, lo: u32, hi: u32, ov: *mut Overlapped) -> i32;
    }

    fn ov0() -> Overlapped {
        Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        }
    }

    pub fn try_lock(file: &File, exclusive: bool) -> io::Result<()> {
        let mut ov = ov0();
        let fl = LOCKFILE_FAIL_IMMEDIATELY
            | if exclusive {
                LOCKFILE_EXCLUSIVE_LOCK
            } else {
                0
            };
        // SAFETY: handle valid while `file` lives; `ov` outlives the synchronous call.
        if unsafe { LockFileEx(file.as_raw_handle(), fl, 0, u32::MAX, u32::MAX, &mut ov) } != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn unlock(file: &File) {
        let mut ov = ov0();
        // SAFETY: handle valid during Drop; byte range matches `try_lock`.
        unsafe { UnlockFileEx(file.as_raw_handle(), 0, u32::MAX, u32::MAX, &mut ov) };
    }

    pub fn busy(e: &io::Error) -> bool {
        matches!(
            e.raw_os_error(),
            Some(ERROR_LOCK_VIOLATION | ERROR_IO_PENDING)
        )
    }

    const JOB_OBJECT_EXTENDED_LIMIT_INFO: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

    #[repr(C)]
    struct JobBasicLimit {
        per_process_user_time: i64,
        per_job_user_time: i64,
        limit_flags: u32,
        min_ws: usize,
        max_ws: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct JobExtendedLimit {
        basic: JobBasicLimit,
        io_counters: [u64; 6],
        process_mem: usize,
        job_mem: usize,
        peak_process_mem: usize,
        peak_job_mem: usize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<JobExtendedLimit>() == 144);

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attr: *mut c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: u32,
            info: *const c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, proc: *mut c_void) -> i32;
        fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(proc: *mut c_void, access: u32, tok: *mut *mut c_void) -> i32;
    }

    #[link(name = "userenv")]
    extern "system" {
        fn GetUserProfileDirectoryW(tok: *mut c_void, buf: *mut u16, size: *mut u32) -> i32;
    }

    /// Resolve `<System32>` directly from Win32 `GetSystemDirectoryW` (never caller env).
    pub fn windows_system_dir() -> Option<std::path::PathBuf> {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        // SAFETY: NULL/0 queries required UTF-16 buffer length including NUL.
        let need = unsafe { GetSystemDirectoryW(std::ptr::null_mut(), 0) };
        if need == 0 {
            return None;
        }
        let mut buf = vec![0u16; need as usize];
        // SAFETY: `buf` has capacity `need` matching `size`.
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), need) };
        (n > 0 && n < need)
            .then(|| std::path::PathBuf::from(OsString::from_wide(&buf[..n as usize])))
    }

    /// Resolve OS account profile directory via `GetUserProfileDirectoryW` (never caller env).
    pub fn windows_user_profile_dir() -> Option<std::path::PathBuf> {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        const TOKEN_QUERY: u32 = 0x0008;
        let mut tok: *mut c_void = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` pseudo-handle and stack `tok` pointer are valid.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0
            || tok.is_null()
        {
            return None;
        }
        let mut size = 0u32;
        // SAFETY: NULL query determines required UTF-16 length; handle closed below.
        unsafe { GetUserProfileDirectoryW(tok, std::ptr::null_mut(), &mut size) };
        let res = if size > 0 {
            let mut buf = vec![0u16; size as usize];
            // SAFETY: `buf` holds `size` UTF-16 units for open token handle `tok`.
            let ok = unsafe { GetUserProfileDirectoryW(tok, buf.as_mut_ptr(), &mut size) } != 0;
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            (ok && end > 0).then(|| std::path::PathBuf::from(OsString::from_wide(&buf[..end])))
        } else {
            None
        };
        // SAFETY: `tok` was returned by `OpenProcessToken` and is closed once here.
        unsafe { CloseHandle(tok) };
        res
    }

    /// Derive `<SystemDrive>\ProgramData` purely from `GetSystemDirectoryW` (never caller env).
    pub fn windows_program_data(sys_dir: &std::path::Path) -> std::path::PathBuf {
        let mut root = std::path::PathBuf::new();
        for c in sys_dir.components() {
            match c {
                std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                    root.push(c.as_os_str())
                }
                _ => break,
            }
        }
        root.join("ProgramData")
    }

    /// Windows Job Object handle that terminates an entire spawned process tree on demand or drop.
    pub struct ChildJob(*mut c_void);

    impl ChildJob {
        pub fn attach(child: &std::process::Child) -> Option<Self> {
            // SAFETY: Win32 job object APIs with valid stack struct and live Child handle.
            unsafe {
                let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if job.is_null() {
                    return None;
                }
                let mut info: JobExtendedLimit = std::mem::zeroed();
                info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok_set = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFO,
                    (&raw const info).cast(),
                    std::mem::size_of::<JobExtendedLimit>() as u32,
                );
                let ok_assign = AssignProcessToJobObject(job, child.as_raw_handle());
                if ok_set == 0 || ok_assign == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(Self(job))
            }
        }

        pub fn terminate(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an open job handle owned by `Self`.
                unsafe { TerminateJobObject(self.0, 1) };
            }
        }
    }

    impl Drop for ChildJob {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is owned by `Self` and closed once on Drop.
                unsafe { CloseHandle(self.0) };
                self.0 = std::ptr::null_mut();
            }
        }
    }
}

/// Windows process-tree job handle and trusted Win32 OS path helpers.
#[cfg(windows)]
pub use sys::ChildJob;
#[cfg(windows)]
pub(crate) use sys::{windows_program_data, windows_system_dir, windows_user_profile_dir};

#[cfg(not(any(unix, windows)))]
mod sys {
    use std::fs::File;
    use std::io;

    pub fn try_lock(_file: &File, _exclusive: bool) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported"))
    }
    pub fn unlock(_file: &File) {}
    pub fn busy(_e: &io::Error) -> bool {
        false
    }
}

#[cfg(test)]
#[path = "oslock_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
