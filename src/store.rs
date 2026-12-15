//! Crash-safe CRC32C WAL, torn-frame quarantine, and atomic `PRXS` v1 snapshots.

use std::collections::HashSet;
use std::fmt::Display;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::constitution as con;
use crate::git_util::ensure_git_exclude;
use crate::oslock::{atomic_rename, fsync_file, FileLock};
use crate::path_norm::{check_no_symlink_components, is_symlink_or_reparse};
use crate::schema::{
    ErrorCode::{self, BodyTooLarge, CorruptWal, FrameTooLarge, IoError, SymlinkEscape},
    PraxisError, StoreState, WalRecord, MAX_LESSON_BODY_BYTES, MAX_WAL_FRAME_BYTES, SCHEMA_VERSION,
};
use crate::velum::crypto::crc32c;
use crate::velum::json::JsonValue::{self, Array, Bool, Int, Null, Str};

pub const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(5);
pub const COMPACT_FRAME_THRESHOLD: usize = 256;
pub const COMPACT_BYTES_THRESHOLD: u64 = 4 * 1024 * 1024;
pub const SNAP_MAGIC: &[u8; 4] = b"PRXS";

const WAL: &str = "state.wal";
const SNAP: &str = "state.snap";
const LOCK: &str = "store.lock";
const KIDS: &[&str] = &[LOCK, SNAP, WAL, "constitution.toml", "constitution.stamp"];
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

type Res<T> = Result<T, PraxisError>;
type WalScan = (Vec<WalRecord>, usize, usize);
type RoLoad = (StoreState, bool, usize, usize, usize);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreHealth {
    pub exists: bool,
    pub damaged: bool,
    pub torn_tail_bytes: u64,
    pub wal_frames: usize,
    pub snap_present: bool,
    pub error: Option<PraxisError>,
    pub warnings: Vec<String>,
}

impl StoreHealth {
    pub fn to_json(&self) -> JsonValue {
        let iu = |n: u64| Int(i64::try_from(n).unwrap_or(i64::MAX));
        let ws = self.warnings.iter().cloned().map(Str).collect();
        let err = self.error.as_ref().map_or(Null, PraxisError::to_json);
        JsonValue::object(vec![
            ("exists", Bool(self.exists)),
            ("damaged", Bool(self.damaged)),
            ("torn_tail_bytes", iu(self.torn_tail_bytes)),
            ("wal_frames", iu(self.wal_frames as u64)),
            ("snap_present", Bool(self.snap_present)),
            ("error", err),
            ("warnings", Array(ws)),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MergedStoreView {
    pub local: StoreState,
    pub global: StoreState,
    pub local_exists: bool,
    pub global_exists: bool,
}

fn env_path(k: &str) -> Option<PathBuf> {
    let v = std::env::var_os(k)?;
    (!v.to_string_lossy().trim().is_empty()).then(|| PathBuf::from(v))
}
fn proj_dir(r: &Path, e: &dyn Fn(&str) -> Option<PathBuf>) -> PathBuf {
    match e("PRAXIS_DIR").or_else(|| e("MEM_HARNESS_DATA_DIR").map(|d| d.join("praxis"))) {
        Some(p) if p.is_absolute() => p,
        Some(p) => r.join(p),
        None => r.join(".praxis"),
    }
}
fn glob_dir(win: bool, e: &dyn Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
    let hm = || e(if win { "USERPROFILE" } else { "HOME" }).map(|h| h.join(".praxis"));
    let la = || if win { e("LOCALAPPDATA") } else { None }.map(|d| d.join("praxis"));
    e("PRAXIS_HOME").or_else(la).or_else(hm)
}

/// Resolve project store: `PRAXIS_DIR` > `$MEM_HARNESS_DATA_DIR/praxis` > `<repo>/.praxis`.
pub fn resolve_project_store_dir(repo_root: &Path) -> PathBuf {
    proj_dir(repo_root, &env_path)
}
/// Resolve global store: `PRAXIS_HOME` > `%LOCALAPPDATA%\praxis` (Windows) / `$HOME/.praxis`.
pub fn resolve_global_store_dir() -> Option<PathBuf> {
    glob_dir(cfg!(windows), &env_path)
}

fn pe(c: ErrorCode, m: impl Into<String>, p: &Path) -> PraxisError {
    PraxisError::with_path(c, m, p.display().to_string())
}
fn ioe(p: &Path, e: impl Display) -> PraxisError {
    pe(IoError, e.to_string(), p)
}
fn le32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn write_new(p: &Path, b: &[u8]) -> Res<bool> {
    let mut f = match OpenOptions::new().write(true).create_new(true).open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(ioe(p, e)),
    };
    let wr = f.write_all(b).map_err(|e| ioe(p, e));
    let r = wr.and_then(|()| fsync_file(&f));
    drop(f);
    r.inspect_err(|_| _ = fs::remove_file(p)).map(|()| true)
}

fn check_dir(dir: &Path, repo: Option<&Path>) -> Res<bool> {
    if let Some(r) = repo.filter(|r| r.exists()) {
        let cr = fs::canonicalize(r).ok();
        if dir.starts_with(r) || cr.is_some_and(|c| dir.starts_with(&c)) {
            check_no_symlink_components(r, dir.strip_prefix(r).unwrap_or(dir))?;
        }
    }
    match fs::symlink_metadata(dir) {
        Ok(m) if is_symlink_or_reparse(&m) => Err(pe(SymlinkEscape, "symlink dir", dir)),
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(pe(IoError, "store path not dir", dir)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ioe(dir, e)),
    }
}

fn check_kids(dir: &Path) -> Res<()> {
    for &n in KIDS {
        let p = dir.join(n);
        check_no_symlink_components(dir, Path::new(n))?;
        match fs::symlink_metadata(&p) {
            Ok(m) if is_symlink_or_reparse(&m) => return Err(pe(SymlinkEscape, "symlink", &p)),
            Ok(m) if !m.is_file() => {
                let c = [CorruptWal, SymlinkEscape][usize::from(n == LOCK)];
                return Err(pe(c, format!("{n} not regular file"), &p));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(ioe(&p, e)),
            _ => {}
        }
    }
    Ok(())
}

fn lock_rw(dir: &Path, repo: Option<&Path>, create: bool) -> Res<FileLock> {
    if !check_dir(dir, repo)? {
        if !create {
            return Err(pe(IoError, "store dir missing", dir));
        }
        fs::create_dir_all(dir).map_err(|e| ioe(dir, e))?;
        check_dir(dir, repo)?;
    }
    let lk = FileLock::acquire_exclusive(&dir.join(LOCK), DEFAULT_LOCK_WAIT, "praxis")?;
    check_kids(dir)?;
    if let Some(r) = repo {
        let (cr, cd) = (fs::canonicalize(r).ok(), fs::canonicalize(dir).ok());
        if dir == r.join(".praxis") || cr.is_some_and(|b| cd == Some(b.join(".praxis"))) {
            ensure_git_exclude(r, ".praxis/")?;
        }
    }
    Ok(lk)
}

fn parse_snap(b: &[u8], p: &Path) -> Res<StoreState> {
    let we = |m: String| pe(CorruptWal, m, p);
    if b.len() < 16 || &b[0..4] != SNAP_MAGIC {
        return Err(we("invalid PRXS header".into()));
    }
    let (ver, len) = (le32(b, 4), le32(b, 8) as usize);
    let expect = 12usize.checked_add(len).and_then(|n| n.checked_add(4));
    if ver != SCHEMA_VERSION || expect != Some(b.len()) {
        return Err(we(format!("invalid PRXS ver={ver} len={len}")));
    }
    let (stored, actual) = (le32(b, b.len() - 4), crc32c(&b[..b.len() - 4]));
    if actual != stored {
        return Err(we(format!("PRXS CRC {stored:#x}!={actual:#x}")));
    }
    let s = std::str::from_utf8(&b[12..12 + len]).map_err(|e| we(e.to_string()))?;
    let v = JsonValue::parse(s).map_err(|e| we(e.to_string()))?;
    StoreState::from_json(&v).map_err(|e| we(e.message))
}

fn scan_wal(raw: &[u8], wp: &Path) -> Res<WalScan> {
    let (mut recs, mut off) = (Vec::new(), 0usize);
    while off < raw.len() {
        let rem = raw.len() - off;
        if rem < 8 {
            return Ok((recs, off, rem));
        }
        let (len, crc) = (le32(raw, off) as usize, le32(raw, off + 4));
        let end = off.checked_add(8).and_then(|n| n.checked_add(len));
        if len > MAX_WAL_FRAME_BYTES {
            let c = [CorruptWal, FrameTooLarge][usize::from(end.is_some_and(|e| e <= raw.len()))];
            return Err(pe(c, format!("WAL len {len} > cap at {off}"), wp));
        }
        if len == 0 && off + 8 < raw.len() {
            return Err(pe(CorruptWal, format!("zero-len at {off}"), wp));
        }
        let Some(end) = end.filter(|&e| len > 0 && e <= raw.len()) else {
            return Ok((recs, off, rem));
        };
        let pl = &raw[off + 8..end];
        let ok = crc32c(pl) == crc;
        if let Some(r) = ok.then(|| WalRecord::from_json_bytes(pl).ok()).flatten() {
            recs.push(r);
            off = end;
            continue;
        }
        if end == raw.len() {
            return Ok((recs, off, rem));
        }
        return Err(pe(CorruptWal, format!("mid-WAL at {off}"), wp));
    }
    Ok((recs, off, 0))
}

fn load_locked(dir: &Path) -> Res<(StoreState, bool, Vec<u8>, WalScan)> {
    let rd = |p: &Path| match fs::read(p) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ioe(p, e)),
    };
    let (sp, wp) = (dir.join(SNAP), dir.join(WAL));
    let (mut st, snap) = match rd(&sp)? {
        Some(b) => (parse_snap(&b, &sp)?, true),
        None => (StoreState::new(), false),
    };
    let eps: HashSet<String> = st.episodes.iter().map(|e| e.id.clone()).collect();
    let raw = rd(&wp)?.unwrap_or_default();
    let scan = scan_wal(&raw, &wp)?;
    for r in &scan.0 {
        let skip = match r {
            WalRecord::AppendEpisode(e) if snap => !e.id.is_empty() && eps.contains(&e.id),
            WalRecord::UpsertLesson(l) if snap => {
                let old = st.lessons.get(&l.id).is_some_and(|c| c.version > l.version);
                let hist = &st.lesson_history;
                old || hist.iter().any(|h| h.id == l.id && h.version == l.version)
            }
            _ => false,
        };
        if !skip {
            st.apply(r);
        }
    }
    Ok((st, snap, raw, scan))
}

fn utc_compact() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let s = now.map_or(0, |d| d.as_secs());
    let (z, r) = ((s / 86_400) as i64 + 719_468, s % 86_400);
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097) as u64);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe as i64 + era * 400 + i64::from(m <= 2);
    let (h, mi, sc) = (r / 3600, (r % 3600) / 60, r % 60);
    format!("{y:04}{m:02}{d:02}T{h:02}{mi:02}{sc:02}Z")
}

fn load_and_heal(dir: &Path) -> Res<(StoreState, usize, usize)> {
    let (st, _, raw, (recs, off, torn)) = load_locked(dir)?;
    if torn > 0 {
        let (wp, tail, ts, mut seq) = (dir.join(WAL), &raw[off..], utc_compact(), 0u32);
        let tp = loop {
            let sfx = (seq > 0).then(|| format!(".{seq}")).unwrap_or_default();
            let c = dir.join(format!("{WAL}.{ts}{sfx}.torn"));
            if write_new(&c, tail)? {
                break c;
            }
            seq += 1;
        };
        let mut oo = OpenOptions::new();
        let wf = oo.write(true).open(&wp).map_err(|e| ioe(&wp, e))?;
        wf.set_len(off as u64).map_err(|e| ioe(&wp, e))?;
        fsync_file(&wf)?;
        eprintln!("praxis: warning: quarantined {torn} B -> {}", tp.display());
    }
    Ok((st, recs.len(), off))
}

fn atomic_write(dir: &Path, dst: &Path, pfx: &str, bytes: &[u8]) -> Res<()> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{pfx}.{}.{seq}.tmp", std::process::id()));
    if !write_new(&tmp, bytes)? {
        return Err(pe(IoError, "temp file collision", &tmp));
    }
    atomic_rename(&tmp, dst).inspect_err(|_| _ = fs::remove_file(&tmp))
}

fn compact_locked(dir: &Path, st: &StoreState) -> Res<()> {
    let (sp, wp) = (dir.join(SNAP), dir.join(WAL));
    let json = st.to_json().to_json_string().into_bytes();
    let len = u32::try_from(json.len()).map_err(|_| pe(FrameTooLarge, "snap > u32", &sp))?;
    let (ver, lb) = (SCHEMA_VERSION.to_le_bytes(), len.to_le_bytes());
    let mut b = Vec::with_capacity(16 + json.len());
    [SNAP_MAGIC.as_slice(), &ver, &lb, &json]
        .into_iter()
        .for_each(|s| b.extend_from_slice(s));
    b.extend_from_slice(&crc32c(&b).to_le_bytes());
    atomic_write(dir, &sp, "snap", &b)?;
    atomic_write(dir, &wp, "wal", &[])
}

fn encode_recs(recs: &[WalRecord], wp: &Path) -> Res<Vec<u8>> {
    let mut buf = Vec::new();
    for r in recs {
        if matches!(r, WalRecord::UpsertLesson(l) if l.body.len() > MAX_LESSON_BODY_BYTES) {
            return Err(pe(BodyTooLarge, "lesson body exceeds cap", wp));
        }
        let pl = r.to_json_bytes();
        if pl.len() > MAX_WAL_FRAME_BYTES {
            return Err(pe(FrameTooLarge, format!("frame {} > cap", pl.len()), wp));
        }
        buf.extend_from_slice(&(pl.len() as u32).to_le_bytes());
        buf.extend_from_slice(&crc32c(&pl).to_le_bytes());
        buf.extend_from_slice(&pl);
    }
    Ok(buf)
}

/// Initialize store dir, write `constitution.toml` + stamp, and exclude `.praxis/` when repo-local.
pub fn init_store(dir: &Path, repo_root: Option<&Path>) -> Res<con::LoadedConstitution> {
    let _lk = lock_rw(dir, repo_root, true)?;
    let miss = |n| fs::symlink_metadata(dir.join(n)).is_err();
    if miss("constitution.toml") && miss("constitution.stamp") {
        con::write_initial_constitution(dir, &con::Constitution::default())?;
    }
    con::load_effective_readonly(repo_root.is_none().then_some(dir), repo_root.map(|_| dir))
}

fn open_ro(dir: &Path) -> Res<Option<RoLoad>> {
    if !check_dir(dir, None)? {
        return Ok(None);
    }
    check_kids(dir)?;
    let _lk = FileLock::acquire_shared_if_exists(&dir.join(LOCK), DEFAULT_LOCK_WAIT, "praxis")?;
    let (st, snap, _, (recs, off, torn)) = load_locked(dir)?;
    Ok(Some((st, snap, recs.len(), off, torn)))
}

fn load_ro(dir: &Path, strict: bool) -> Res<Option<StoreState>> {
    let Some((st, _, _, off, torn)) = open_ro(dir)? else {
        return Ok(None);
    };
    if torn > 0 {
        let (wp, msg) = (dir.join(WAL), format!("torn tail ({torn} B at {off})"));
        if strict {
            return Err(pe(CorruptWal, msg, &wp));
        }
        eprintln!("praxis: warning: {}: {msg}", wp.display());
    }
    Ok(Some(st))
}

/// Strictly `#153` read-only load (zero files/dirs created).
pub fn load_readonly(dir: &Path) -> Res<Option<StoreState>> {
    load_ro(dir, false)
}
/// Strictly `#153` read-only load that also rejects torn trailing WAL bytes.
pub fn load_readonly_strict(dir: &Path) -> Res<Option<StoreState>> {
    load_ro(dir, true)
}

/// Strictly `#153` merged read-only view across optional global and project stores.
pub fn load_merged_readonly(global: Option<&Path>, project: Option<&Path>) -> Res<MergedStoreView> {
    let g = global.map(load_readonly).transpose()?.flatten();
    let l = project.map(load_readonly).transpose()?.flatten();
    let mut v = MergedStoreView::default();
    (v.local_exists, v.global_exists) = (l.is_some(), g.is_some());
    (v.local, v.global) = (l.unwrap_or_default(), g.unwrap_or_default());
    Ok(v)
}

/// Append validated WAL records under exclusive `store.lock`, quarantining torn trailing bytes
/// and auto-compacting into `state.snap` when frames `>= 256` or WAL size `>= 4 MiB`.
pub fn append_records(dir: &Path, repo: Option<&Path>, records: &[WalRecord]) -> Res<StoreState> {
    let wp = dir.join(WAL);
    let enc = encode_recs(records, &wp)?;
    let _lk = lock_rw(dir, repo, true)?;
    let (mut st, n_prev, off) = load_and_heal(dir)?;
    if !enc.is_empty() {
        let mut oo = OpenOptions::new();
        oo.create(true).append(true);
        let mut wf = oo.open(&wp).map_err(|e| ioe(&wp, e))?;
        wf.write_all(&enc).map_err(|e| ioe(&wp, e))?;
        fsync_file(&wf)?;
        drop(wf);
        records.iter().for_each(|r| st.apply(r));
    }
    let hit = n_prev + records.len() >= COMPACT_FRAME_THRESHOLD;
    if hit || (off + enc.len()) as u64 >= COMPACT_BYTES_THRESHOLD {
        compact_locked(dir, &st)?;
    }
    Ok(st)
}

/// Compact `state.snap` + `state.wal` atomically into a new `PRXS` v1 snapshot and empty WAL.
pub fn compact_store(dir: &Path) -> Res<StoreState> {
    let _lk = lock_rw(dir, None, false)?;
    let (st, _, _) = load_and_heal(dir)?;
    compact_locked(dir, &st)?;
    Ok(st)
}

/// Strictly `#153` read-only store health inspection.
pub fn inspect_store_health(dir: &Path) -> StoreHealth {
    let mut h = StoreHealth::default();
    let (snap, frames, off, torn) = match open_ro(dir) {
        Ok(None) => return h,
        Ok(Some((_, s, f, o, t))) => (s, f, o, t),
        Err(e) => {
            (h.exists, h.damaged, h.error) = (true, true, Some(e));
            h.snap_present = fs::symlink_metadata(dir.join(SNAP)).is_ok();
            return h;
        }
    };
    (h.exists, h.snap_present, h.wal_frames, h.torn_tail_bytes) = (true, snap, frames, torn as u64);
    if torn > 0 {
        h.warnings.push(format!("torn WAL: {torn} B at {off}"));
    }
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with("state.wal.") && n.ends_with(".torn") {
            h.warnings.push(format!("quarantined: {n}"));
        }
    }
    h.warnings[usize::from(torn > 0)..].sort();
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Episode, Lesson};
    use crate::velum::crypto::random_hex;
    use std::process::Command;

    macro_rules! t {
        ($a:expr => $b:expr) => {
            assert_eq!($a, $b);
        };
        (ec $r:expr) => {
            $r.unwrap_err().code
        };
    }
    fn ep(n: u64) -> WalRecord {
        let mut e = Episode::default();
        (e.id, e.seq) = (format!("ep_{n:06}"), n);
        WalRecord::AppendEpisode(e)
    }
    fn lv(v: u32) -> WalRecord {
        let mut l = Lesson::default();
        (l.id, l.version) = ("lsn_1".into(), v);
        WalRecord::UpsertLesson(l)
    }

    #[test]
    fn store_full_lifecycle_crash_concurrency_and_symlinks() {
        let (r, pb) = (Path::new("/r"), |s: &str| PathBuf::from(s));
        let ev = |kvs: &'static [(&str, &str)]| {
            move |k: &str| kvs.iter().find(|(a, _)| *a == k).map(|(_, v)| pb(v))
        };
        t!((proj_dir(r, &ev(&[("PRAXIS_DIR", "/x"), ("MEM_HARNESS_DATA_DIR", "/m")])), proj_dir(r, &ev(&[("MEM_HARNESS_DATA_DIR", "/m")])), proj_dir(r, &ev(&[("PRAXIS_DIR", "rel/p")])), proj_dir(r, &ev(&[("MEM_HARNESS_DATA_DIR", "mh")])), proj_dir(r, &ev(&[]))) => (pb("/x"), pb("/m/praxis"), pb("/r/rel/p"), pb("/r/mh/praxis"), pb("/r/.praxis")));
        t!((glob_dir(false, &ev(&[("PRAXIS_HOME", "/h"), ("HOME", "/u")])), glob_dir(false, &ev(&[("HOME", "/u")])), glob_dir(true, &ev(&[("LOCALAPPDATA", "C:\\L")]))) => (Some(pb("/h")), Some(pb("/u/.praxis")), Some(pb("C:\\L").join("praxis"))));

        let root = std::env::temp_dir().join(format!("praxis-st-{}", random_hex(6)));
        fs::create_dir_all(&root).unwrap();
        let mut gc = Command::new("git");
        gc.args(["init", "-q"]).current_dir(&root);
        assert!(gc.status().unwrap().success());
        let (dir, g) = (root.join(".praxis"), root.join("g"));
        let (ro, hl, ap) = (load_readonly, inspect_store_health, append_records);
        t!((ro(&dir).unwrap().is_none(), hl(&dir).exists, load_merged_readonly(Some(&g), Some(&dir)).unwrap().local_exists, dir.exists()) => (true, false, false, false));

        let (mut bl, mut be) = (Lesson::default(), Episode::default());
        (bl.id, bl.body) = ("l".into(), "x".repeat(MAX_LESSON_BODY_BYTES + 1));
        (be.id, be.touched_files) = ("e".into(), vec!["a".repeat(MAX_WAL_FRAME_BYTES + 8)]);
        t!((t!(ec ap(&dir, Some(&root), &[WalRecord::UpsertLesson(bl)])), t!(ec ap(&dir, Some(&root), &[WalRecord::AppendEpisode(be)])), dir.exists()) => (BodyTooLarge, FrameTooLarge, false));

        let st = ap(&dir, Some(&root), &[ep(1), ep(2)]).unwrap();
        let ex = fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        t!((ro(&dir).unwrap().unwrap().state_hash(), ex.lines().any(|l| l == ".praxis/")) => (st.state_hash(), true));
        init_store(&g, None).unwrap();
        ap(&g, None, &[ep(99)]).unwrap();
        let mv = load_merged_readonly(Some(&g), Some(&dir)).unwrap();
        t!((mv.local_exists, mv.global_exists, mv.global.episodes.len()) => (true, true, 1));

        let (wp, mut raw) = (dir.join(WAL), fs::read(dir.join(WAL)).unwrap());
        let vlen = raw.len();
        raw.extend_from_slice(&[32, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef, b'{', b'b']);
        fs::write(&wp, &raw).unwrap();
        let h = hl(&dir);
        t!((h.exists, h.damaged, h.torn_tail_bytes, h.wal_frames, ro(&dir).unwrap().unwrap().episodes.len(), fs::read(&wp).unwrap().len(), t!(ec load_readonly_strict(&dir)), ap(&dir, None, &[ep(3)]).unwrap().episodes.len()) => (true, false, 10, 2, 2, vlen + 10, CorruptWal, 3));
        t!(fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".torn")).count() => 1);

        let mut mid = fs::read(&wp).unwrap();
        mid[12] ^= 0xff;
        for bad in [&mid[..], b"not a wal at all", &[0, 0, 0, 0, 0, 0, 0, 0, 1]] {
            fs::write(&wp, bad).unwrap();
            t!((t!(ec ro(&dir)), t!(ec ap(&dir, None, &[ep(4)])), t!(ec compact_store(&dir)), hl(&dir).damaged) => (CorruptWal, CorruptWal, CorruptWal, true));
        }

        let d2 = root.join("conc");
        let run = |t: u64| {
            let d = d2.clone();
            let f = move || (0..34).for_each(|i| _ = ap(&d, None, &[ep(t * 100 + i + 1)]).unwrap());
            std::thread::spawn(f)
        };
        let hs: Vec<_> = (0..8).map(run).collect();
        hs.into_iter().for_each(|h| h.join().unwrap());
        ap(&d2, None, &[lv(1), lv(2)]).unwrap();
        let (sp, w2, s2) = (d2.join(SNAP), d2.join(WAL), ro(&d2).unwrap().unwrap());
        t!((sp.is_file(), s2.episodes.len(), hl(&d2).wal_frames < COMPACT_FRAME_THRESHOLD, compact_store(&d2).unwrap().state_hash(), fs::metadata(&w2).unwrap().len()) => (true, 272, true, s2.state_hash(), 0));
        fs::write(&w2, encode_recs(&[ep(1), lv(1), lv(2)], &w2).unwrap()).unwrap();
        let sr = ro(&d2).unwrap().unwrap();
        t!((sr.episodes.len(), sr.lessons["lsn_1"].version, sr.lesson_history.len()) => (272, 2, 1));
        let mut sb = fs::read(&sp).unwrap();
        *sb.last_mut().unwrap() ^= 1;
        fs::write(&sp, &sb).unwrap();
        t!((&sb[0..4], t!(ec ro(&d2))) => (&SNAP_MAGIC[..], CorruptWal));

        #[cfg(unix)]
        {
            let (out, link, real) = (root.join("out"), root.join("link"), root.join("real"));
            fs::create_dir_all(&out).unwrap();
            std::os::unix::fs::symlink(&out, &link).unwrap();
            t!((t!(ec ro(&link)), t!(ec init_store(&link, Some(&root))), t!(ec ap(&link, Some(&root), &[ep(1)]))) => (SymlinkEscape, SymlinkEscape, SymlinkEscape));
            init_store(&real, None).unwrap();
            fs::write(out.join("w"), b"").unwrap();
            std::os::unix::fs::symlink(out.join("w"), real.join(WAL)).unwrap();
            t!((t!(ec ro(&real)), t!(ec ap(&real, None, &[ep(1)]))) => (SymlinkEscape, SymlinkEscape));
        }
        let _ = fs::remove_dir_all(&root);
    }
}
