//! Store readiness, WAL/CRC verification, constitution checks, and sibling diagnostics.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::adapters_suite::{
    collect_suite_snapshot, collect_suite_snapshot_with_env, SuiteSnapshot,
};
use crate::constitution::{load_effective_readonly, LoadedConstitution};
use crate::git_util::head_tree_hash;
use crate::path_norm::{check_no_symlink_components, validate_windows_path, WINDOWS_MAX_PATH_SAFE};
use crate::schema::{ErrorCode, PraxisError, StoreState};
use crate::store::{inspect_store_health, load_readonly, StoreHealth};
use crate::velum::json::JsonValue::{self, Array, Bool, Int, Null, Str};

const WORST_CHILD: &str = "state.wal.99999999T999999Z.torn";
const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Five-state readiness classification for Contract C1 (`praxis ready --json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadyState {
    Ready,
    Missing,
    Empty,
    Damaged,
    ConstitutionTampered,
}

impl ReadyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Missing => "missing",
            Self::Empty => "empty",
            Self::Damaged => "damaged",
            Self::ConstitutionTampered => "constitution_tampered",
        }
    }

    pub fn is_ready(self) -> bool {
        matches!(self, Self::Ready | Self::Missing | Self::Empty)
    }
}

impl fmt::Display for ReadyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

struct ReadyEval {
    state: ReadyState,
    summary: String,
    fix: Option<String>,
    proj_h: StoreHealth,
    glob_h: Option<StoreHealth>,
    proj_s: Option<StoreState>,
    glob_s: Option<StoreState>,
    constitution: Result<LoadedConstitution, PraxisError>,
    sym_issues: Vec<String>,
}

fn jopt(v: Option<String>) -> JsonValue {
    v.map_or(Null, Str)
}
fn jstrs(vs: Vec<String>) -> JsonValue {
    Array(vs.into_iter().map(Str).collect())
}
fn is_sym(p: &Path) -> bool {
    crate::path_norm::is_symlink_path(p)
}

fn check_symlinks(
    repo: &Path,
    glob: Option<&Path>,
    proj: &Path,
    ph: &StoreHealth,
    gh: Option<&StoreHealth>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(rel) = repo
        .exists()
        .then(|| crate::path_norm::rel_under_root(repo, proj))
        .flatten()
    {
        if let Err(e) = check_no_symlink_components(repo, &rel) {
            out.push(e.to_string());
        }
    } else if is_sym(proj) {
        out.push(format!("[SYMLINK_ESCAPE] {}: symlink", proj.display()));
    }
    if let Some(g) = glob.filter(|g| is_sym(g)) {
        out.push(format!("[SYMLINK_ESCAPE] {}: symlink", g.display()));
    }
    for h in std::iter::once(ph).chain(gh) {
        if let Some(e) = h
            .error
            .as_ref()
            .filter(|e| e.code == ErrorCode::SymlinkEscape)
        {
            let s = e.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

fn classify(
    ph: &StoreHealth,
    gh: Option<&StoreHealth>,
    ps: Option<&StoreState>,
    con: &Result<LoadedConstitution, PraxisError>,
    syms: &[String],
) -> (ReadyState, String, Option<String>) {
    use ReadyState::*;
    let mk = |s, m: String, f: Option<&str>| (s, m, f.map(Into::into));
    if let Some(s) = syms.first() {
        return mk(
            Damaged,
            format!("symlink escape: {s}"),
            Some("remove symlinks from store path"),
        );
    }
    if let Err(e) = con {
        let c = e.code;
        let t = matches!(
            c,
            ErrorCode::ConstitutionTampered
                | ErrorCode::ConstitutionWeakeningRefused
                | ErrorCode::ParseError
        );
        return if t {
            mk(
                ConstitutionTampered,
                format!("constitution error: {e}"),
                Some("restore valid constitution.toml/stamp"),
            )
        } else {
            mk(
                Damaged,
                format!("constitution unreadable: {e}"),
                Some("run `praxis doctor --json`"),
            )
        };
    }
    if ph.damaged {
        let m = ph
            .error
            .as_ref()
            .map_or("project store damaged".into(), ToString::to_string);
        return mk(
            Damaged,
            format!("project store damaged: {m}"),
            Some("run `praxis doctor --json`"),
        );
    }
    if let Some(g) = gh.filter(|h| h.damaged) {
        let m = g
            .error
            .as_ref()
            .map_or("global store damaged".into(), ToString::to_string);
        return mk(
            Damaged,
            format!("global store damaged: {m}"),
            Some("run `praxis doctor --json`"),
        );
    }
    if !ph.exists {
        let external = std::env::var_os("PRAXIS_DIR").is_some_and(|v| !v.is_empty())
            || std::env::var_os("MEM_HARNESS_DATA_DIR").is_some_and(|v| !v.is_empty());
        let msg = if external {
            "project store not initialized (first write creates it)".into()
        } else {
            "project store not initialized (first write creates .praxis/)".into()
        };
        return mk(Missing, msg, None);
    }
    let torn = if ph.torn_tail_bytes > 0 {
        format!(
            " ({} torn WAL bytes pending quarantine)",
            ph.torn_tail_bytes
        )
    } else {
        String::new()
    };
    let has = |s: &StoreState| {
        !(s.episodes.is_empty()
            && s.lessons.is_empty()
            && s.oracles.is_empty()
            && s.tombstones.is_empty()
            && s.pending_clusters.is_empty())
    };
    match ps {
        Some(s) if has(s) => {
            let m = format!(
                "store ready ({} ep, {} lsn, {} orc){torn}",
                s.episodes.len(),
                s.lessons.len(),
                s.oracles.len()
            );
            mk(Ready, m, None)
        }
        _ => mk(
            Empty,
            format!("store initialized with 0 records{torn}"),
            None,
        ),
    }
}

fn evaluate(repo: &Path, glob: Option<&Path>, proj: &Path) -> ReadyEval {
    let (proj_h, glob_h) = (inspect_store_health(proj), glob.map(inspect_store_health));
    let sym_issues = check_symlinks(repo, glob, proj, &proj_h, glob_h.as_ref());
    let constitution = load_effective_readonly(glob, Some(proj));
    let ld = |p: &Path, h: &StoreHealth| {
        (h.exists && !h.damaged)
            .then(|| load_readonly(p).ok().flatten())
            .flatten()
    };
    let (proj_s, glob_s) = (
        ld(proj, &proj_h),
        glob.zip(glob_h.as_ref()).and_then(|(g, h)| ld(g, h)),
    );
    let (state, summary, fix) = classify(
        &proj_h,
        glob_h.as_ref(),
        proj_s.as_ref(),
        &constitution,
        &sym_issues,
    );
    ReadyEval {
        state,
        summary,
        fix,
        proj_h,
        glob_h,
        proj_s,
        glob_s,
        constitution,
        sym_issues,
    }
}

/// Millisecond Contract C1 read-only readiness probe (`#153`: zero disk writes).
pub fn check_ready(repo_root: &Path, global_dir: Option<&Path>, project_dir: &Path) -> JsonValue {
    check_ready_checked(repo_root, global_dir, project_dir, false)
}

/// Readiness probe with `$HOME`/filesystem-root refusal and 5-state `health`.
pub fn check_ready_checked(
    repo_root: &Path,
    global_dir: Option<&Path>,
    project_dir: &Path,
    allow_home_root: bool,
) -> JsonValue {
    if let Err(err) = crate::root_compact::validate_project_root(repo_root, allow_home_root) {
        return crate::root_compact::refused_ready_envelope(repo_root, &err, PKG_VERSION);
    }
    let ev = evaluate(repo_root, global_dir, project_dir);
    crate::root_compact::ok_ready_envelope(repo_root, ev.state, ev.summary, ev.fix, PKG_VERSION)
}

fn store_json(dir: &Path, health: &StoreHealth, st: Option<&StoreState>) -> JsonValue {
    let mut obj = health.to_json();
    obj.set_key("path", Str(dir.display().to_string()));
    let cnt = st.map_or(Null, |s| {
        JsonValue::object(vec![
            ("episodes", Int(s.episodes.len() as i64)),
            ("lessons", Int(s.lessons.len() as i64)),
            ("oracles", Int(s.oracles.len() as i64)),
            ("tombstones", Int(s.tombstones.len() as i64)),
            ("pending_clusters", Int(s.pending_clusters.len() as i64)),
        ])
    });
    obj.set_key("records", cnt);
    obj
}

fn headroom_json(dir: &Path) -> (bool, JsonValue, Option<String>) {
    let (ds, cs) = (
        dir.to_string_lossy(),
        dir.join(WORST_CHILD).to_string_lossy().into_owned(),
    );
    let (dl, cl) = (ds.encode_utf16().count(), cs.encode_utf16().count());
    let iss = validate_windows_path(&ds)
        .and_then(|_| validate_windows_path(&cs))
        .err()
        .map(|e| e.message);
    let ok = iss.is_none();
    let hr = WINDOWS_MAX_PATH_SAFE.saturating_sub(cl) as i64;
    let obj = JsonValue::object(vec![
        ("path", Str(ds.into_owned())),
        ("utf16_len", Int(dl as i64)),
        ("worst_child_utf16_len", Int(cl as i64)),
        ("max_safe", Int(WINDOWS_MAX_PATH_SAFE as i64)),
        ("headroom", Int(hr)),
        ("ok", Bool(ok)),
        ("issue", jopt(iss.clone())),
    ]);
    (ok, obj, iss)
}

fn const_json(res: &Result<LoadedConstitution, PraxisError>) -> JsonValue {
    match res {
        Ok(lc) => JsonValue::object(vec![
            ("ok", Bool(true)),
            (
                "schema_version",
                Int(i64::from(lc.constitution.schema_version)),
            ),
            ("global_stamp", jopt(lc.global_stamp.clone())),
            ("project_stamp", jopt(lc.project_stamp.clone())),
            ("signature_verified", Bool(lc.signature_verified)),
            ("error", Null),
        ]),
        Err(e) => JsonValue::object(vec![
            ("ok", Bool(false)),
            ("schema_version", Null),
            ("global_stamp", Null),
            ("project_stamp", Null),
            ("signature_verified", Bool(false)),
            ("error", e.to_json()),
        ]),
    }
}

fn render_doctor(
    glob: Option<&Path>,
    proj: &Path,
    ev: ReadyEval,
    suite: SuiteSnapshot,
) -> JsonValue {
    let (p_ok, p_hr, p_iss) = headroom_json(proj);
    let (g_ok, g_hr, g_iss) = glob.map_or((true, Null, None), headroom_json);
    let mut warns = ev.proj_h.warnings.clone();
    if let Some(gh) = &ev.glob_h {
        warns.extend(gh.warnings.iter().cloned());
    }
    warns.extend(p_iss.map(|i| format!("project path headroom: {i}")));
    warns.extend(g_iss.map(|i| format!("global path headroom: {i}")));
    let (sym_ok, hr_ok) = (ev.sym_issues.is_empty(), p_ok && g_ok);
    let ok = ev.state.is_ready() && sym_ok && ev.constitution.is_ok() && (!cfg!(windows) || hr_ok);
    let gs = glob
        .zip(ev.glob_h.as_ref())
        .map_or(Null, |(g, gh)| store_json(g, gh, ev.glob_s.as_ref()));
    let syms = JsonValue::object(vec![("ok", Bool(sym_ok)), ("issues", jstrs(ev.sym_issues))]);
    let hrs = JsonValue::object(vec![
        ("ok", Bool(hr_ok)),
        ("max_safe", Int(WINDOWS_MAX_PATH_SAFE as i64)),
        ("project", p_hr),
        ("global", g_hr),
    ]);
    let led = Array(suite.tool_ledger.iter().map(|r| r.to_json()).collect());
    JsonValue::object(vec![
        ("ok", Bool(ok)),
        ("ready", Bool(ev.state.is_ready())),
        ("state", Str(ev.state.as_str().into())),
        ("version", Str(PKG_VERSION.into())),
        ("summary", Str(ev.summary)),
        ("fix", jopt(ev.fix)),
        (
            "project_store",
            store_json(proj, &ev.proj_h, ev.proj_s.as_ref()),
        ),
        ("global_store", gs),
        ("constitution", const_json(&ev.constitution)),
        ("symlink_confinement", syms),
        ("windows_path_headroom", hrs),
        ("tool_ledger", led),
        ("warnings", jstrs(warns)),
    ])
}

/// Read-only full diagnostics (`#153`, `#144`): WAL/snap CRC32C health, constitution integrity,
/// symlink confinement, Windows 259-char path headroom, and honest 5-state sibling `tool_ledger`.
pub fn run_doctor(repo_root: &Path, global_dir: Option<&Path>, project_dir: &Path) -> JsonValue {
    let ev = evaluate(repo_root, global_dir, project_dir);
    let suite = collect_suite_snapshot(repo_root, head_tree_hash(repo_root).as_deref());
    render_doctor(global_dir, project_dir, ev, suite)
}

/// Deterministic test-friendly variant of [`run_doctor`] with custom sibling env lookup.
pub fn run_doctor_with_env<F: Fn(&str) -> Option<PathBuf>>(
    repo_root: &Path,
    global_dir: Option<&Path>,
    project_dir: &Path,
    env_var: F,
) -> JsonValue {
    let ev = evaluate(repo_root, global_dir, project_dir);
    let suite =
        collect_suite_snapshot_with_env(repo_root, head_tree_hash(repo_root).as_deref(), env_var);
    render_doctor(global_dir, project_dir, ev, suite)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constitution::{write_initial_constitution, Constitution};
    use crate::schema::{Episode, WalRecord};
    use crate::store::{append_records, compact_store, init_store};
    use crate::velum::crypto::id_hex;
    use std::fs;

    fn js<'a>(v: &'a JsonValue, k: &str) -> &'a str {
        v.get(k).and_then(JsonValue::as_str).unwrap()
    }
    fn jb(v: &JsonValue, k: &str) -> bool {
        v.get(k).and_then(JsonValue::as_bool).unwrap()
    }
    fn ep(n: u64) -> WalRecord {
        WalRecord::append_episode(Episode {
            id: format!("ep_{n}"),
            seq: n,
            ..Default::default()
        })
    }

    #[test]
    fn ready_and_doctor_all_five_states_headroom_and_symlinks() {
        let base = std::env::temp_dir().join(format!("praxis-doc-{}", id_hex(6)));
        let (repo, glob) = (base.join("repo"), base.join("glob"));
        fs::create_dir_all(&repo).unwrap();
        let proj = repo.join(".praxis");
        let doc = |r: &Path, g: Option<&Path>, p: &Path| run_doctor_with_env(r, g, p, |_| None);

        let r0 = check_ready(&repo, Some(&glob), &proj);
        assert_eq!(
            (jb(&r0, "ready"), js(&r0, "state"), js(&r0, "version")),
            (true, "missing", PKG_VERSION)
        );
        let d0 = doc(&repo, Some(&glob), &proj);
        let led = d0.get("tool_ledger").unwrap().as_array().unwrap();
        assert!(jb(&d0, "ok") && fs::read_dir(&repo).unwrap().count() == 0 && !glob.exists());
        assert!(led.len() == 11 && led.iter().all(|r| js(r, "status") != "PASS"));

        init_store(&proj, Some(&repo)).unwrap();
        let r1 = check_ready(&repo, Some(&glob), &proj);
        assert_eq!((jb(&r1, "ready"), js(&r1, "state")), (true, "empty"));

        append_records(&proj, Some(&repo), &[ep(1), ep(2)]).unwrap();
        let r2 = check_ready(&repo, Some(&glob), &proj);
        assert_eq!((jb(&r2, "ready"), js(&r2, "state")), (true, "ready"));

        let wal = proj.join("state.wal");
        let mut raw = fs::read(&wal).unwrap();
        raw.extend_from_slice(b"torn!");
        fs::write(&wal, &raw).unwrap();
        let dt = doc(&repo, Some(&glob), &proj);
        assert_eq!(
            dt.get("project_store")
                .unwrap()
                .get("torn_tail_bytes")
                .unwrap()
                .as_u64(),
            Some(5)
        );
        assert!(!dt.get("warnings").unwrap().as_array().unwrap().is_empty());

        raw[12] ^= 0xff;
        fs::write(&wal, &raw).unwrap();
        let r3 = check_ready(&repo, Some(&glob), &proj);
        assert_eq!(
            (
                jb(&r3, "ready"),
                js(&r3, "state"),
                jb(&doc(&repo, Some(&glob), &proj), "ok")
            ),
            (false, "damaged", false)
        );

        let (rs, ps) = (base.join("rs"), base.join("rs/.praxis"));
        fs::create_dir_all(&rs).unwrap();
        append_records(&ps, None, &[ep(1)]).unwrap();
        compact_store(&ps).unwrap();
        let mut sb = fs::read(ps.join("state.snap")).unwrap();
        *sb.last_mut().unwrap() ^= 1;
        fs::write(ps.join("state.snap"), &sb).unwrap();
        assert_eq!(js(&check_ready(&rs, None, &ps), "state"), "damaged");

        let (r_t, p_t) = (base.join("rt"), base.join("rt/.praxis"));
        fs::create_dir_all(&r_t).unwrap();
        init_store(&p_t, Some(&r_t)).unwrap();
        fs::write(
            p_t.join("constitution.toml"),
            format!("{}\n# x\n", Constitution::default_toml()),
        )
        .unwrap();
        let r4 = check_ready(&r_t, None, &p_t);
        assert_eq!(
            (jb(&r4, "ready"), js(&r4, "state")),
            (false, "constitution_tampered")
        );
        assert!(!jb(
            doc(&r_t, None, &p_t).get("constitution").unwrap(),
            "ok"
        ));

        let mut tight = Constitution::default();
        tight.gates.min_recurrence_drop = 0.75;
        write_initial_constitution(&glob, &tight).unwrap();
        let (r_w, p_w) = (base.join("rw"), base.join("rw/.praxis"));
        fs::create_dir_all(&r_w).unwrap();
        init_store(&p_w, Some(&r_w)).unwrap();
        assert_eq!(
            js(&check_ready(&r_w, Some(&glob), &p_w), "state"),
            "constitution_tampered"
        );

        let deep = base.join("a".repeat(235)).join(".praxis");
        let dh = doc(&base, Some(&deep), &deep);
        let hr = dh.get("windows_path_headroom").unwrap();
        assert!(
            !jb(hr, "ok")
                && hr.get("project").unwrap().get("headroom").unwrap().as_u64() == Some(0)
                && !jb(hr.get("global").unwrap(), "ok")
        );

        #[cfg(unix)]
        {
            let (out, sym) = (base.join("out"), base.join(".praxis"));
            fs::create_dir_all(&out).unwrap();
            std::os::unix::fs::symlink(&out, &sym).unwrap();
            assert_eq!(js(&check_ready(&base, None, &sym), "state"), "damaged");
            assert!(!jb(
                doc(&base, None, &sym).get("symlink_confinement").unwrap(),
                "ok"
            ));
        }
        let _ = fs::remove_dir_all(&base);
    }
}
