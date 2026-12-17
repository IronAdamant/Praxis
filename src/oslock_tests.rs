use super::*;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("praxis-oslock-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn shared_non_creating_concurrent_and_contention() {
    let (d, w) = (scratch("shared"), Duration::from_millis(25));
    let lp = d.join("store.lock");
    assert!(FileLock::acquire_shared_if_exists(&lp, w, "praxis")
        .unwrap()
        .is_none());
    assert!(!lp.exists());

    let ex = FileLock::acquire_exclusive(&lp, w, "praxis").unwrap();
    assert!(!ex.is_shared() && ex.path() == lp.as_path());
    let e =
        FileLock::acquire_shared_if_exists(&lp, Duration::from_millis(12), "praxis").unwrap_err();
    assert_eq!(e.code, ErrorCode::IoError);
    drop(ex);

    let r1 = FileLock::acquire_shared_if_exists(&lp, w, "praxis")
        .unwrap()
        .unwrap();
    let r2 = FileLock::acquire_shared_if_exists(&lp, w, "praxis")
        .unwrap()
        .unwrap();
    assert!(r1.is_shared() && r2.is_shared());
    assert!(FileLock::try_acquire_exclusive(&lp).unwrap().is_none());
    drop((r1, r2));
    assert!(FileLock::try_acquire_exclusive(&lp).unwrap().is_some());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn mutual_exclusion_and_atomic_rename() {
    let d = scratch("mutex");
    let lp = d.join("store.lock");
    let inside = Arc::new(AtomicU64::new(0));
    let hs: Vec<_> = (0..6)
        .map(|_| {
            let (lp, ins) = (lp.clone(), inside.clone());
            std::thread::spawn(move || {
                for _ in 0..20 {
                    let _g =
                        FileLock::acquire_exclusive(&lp, Duration::from_secs(10), "p").unwrap();
                    assert_eq!(ins.fetch_add(1, SeqCst), 0);
                    std::thread::yield_now();
                    ins.fetch_sub(1, SeqCst);
                }
            })
        })
        .collect();
    hs.into_iter().for_each(|h| h.join().unwrap());
    let (src, dst) = (d.join("tmp.snap"), d.join("state.snap"));
    let mut f = File::create(&src).unwrap();
    f.write_all(b"PRXS").unwrap();
    fsync_file(&f).unwrap();
    drop(f);
    atomic_rename(&src, &dst).unwrap();
    assert!(!src.exists() && fs::read(&dst).unwrap() == b"PRXS");
    assert!(is_windows_retryable_code(5) && is_windows_retryable_code(32));
    assert!(!is_windows_retryable_code(2));
    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn symlink_non_regular_refused_and_mode_0600() {
    use std::os::unix::fs::PermissionsExt;
    let (d, w) = (scratch("sym"), Duration::from_millis(20));
    let real = d.join("real.lock");
    let g = FileLock::acquire_exclusive(&real, w, "praxis").unwrap();
    assert_eq!(
        fs::metadata(&real).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(g);
    let link = d.join("link.lock");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let e1 = FileLock::acquire_exclusive(&link, w, "p").unwrap_err().code;
    let e2 = FileLock::acquire_shared_if_exists(&link, w, "p")
        .unwrap_err()
        .code;
    let sub = d.join("sub");
    fs::create_dir(&sub).unwrap();
    let e3 = FileLock::acquire_exclusive(&sub, w, "p").unwrap_err().code;
    assert_eq!(
        (e1, e2, e3),
        (
            ErrorCode::SymlinkEscape,
            ErrorCode::SymlinkEscape,
            ErrorCode::SymlinkEscape
        )
    );
    assert!(is_readonly_error(&io::Error::from(
        io::ErrorKind::PermissionDenied
    )));
    let _ = fs::remove_dir_all(&d);
}
