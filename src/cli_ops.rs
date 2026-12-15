//! Core CLI write/execution operations and shared store context (`<= 500` LOC).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command as ProcCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use praxis::adapters_suite::{apply_suite_patch, collect_suite_snapshot};
use praxis::constitution::{self as con, Constitution, LoadedConstitution};
use praxis::distill::{distill_state, submit_agent_draft, DistillOptions};
use praxis::extract_standalone as ext;
use praxis::fitness::{evaluate_immediate_reverts, evaluate_lifecycle, EvaluateOptions};
use praxis::git_util;
use praxis::oslock::{atomic_rename, fsync_file, FileLock};
use praxis::path_norm::{check_no_symlink_components, normalize_posix_rel};
use praxis::schema::*;
use praxis::store::{self, MergedStoreView, DEFAULT_LOCK_WAIT};
use praxis::velum::crypto::{sha256_hex, uuid_v7};
use praxis::velum::json::JsonValue::{self, Array, Bool, Int, Null, Str};

use crate::cli_args::Opts;

pub(crate) type Res<T> = Result<T, PraxisError>;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[macro_export]
macro_rules! jobj {
    ($($k:literal : $v:expr),+ $(,)?) => {
        praxis::velum::json::JsonValue::object(vec![$(($k, $v)),+])
    };
}
macro_rules! set_opt {
    ($($d:expr => $s:expr),+ $(,)?) => { $(if let Some(v) = $s { $d = v; })+ };
}

#[derive(Debug, Clone)]
pub struct EnvCtx {
    pub cwd: PathBuf,
    pub git_root: Option<PathBuf>,
    pub root: PathBuf,
    pub project_dir: PathBuf,
    pub global_dir: Option<PathBuf>,
}

impl EnvCtx {
    pub fn from_cwd() -> Res<Self> {
        let cwd = std::env::current_dir()?;
        let git_root = git_util::repo_root(&cwd);
        let root = git_root.clone().unwrap_or_else(|| cwd.clone());
        let project_dir = store::resolve_project_store_dir(&root);
        let global_dir = store::resolve_global_store_dir();
        Ok(Self {
            cwd,
            git_root,
            root,
            project_dir,
            global_dir,
        })
    }
    #[cfg(test)]
    pub fn for_test(cwd: PathBuf, project_dir: PathBuf, global_dir: Option<PathBuf>) -> Self {
        let git_root = git_util::repo_root(&cwd);
        let root = git_root.clone().unwrap_or_else(|| cwd.clone());
        Self {
            cwd,
            git_root,
            root,
            project_dir,
            global_dir,
        }
    }
    pub(crate) fn const_ro(&self) -> Res<LoadedConstitution> {
        con::load_effective_readonly(self.global_dir.as_deref(), Some(&self.project_dir))
    }
    pub(crate) fn merged_ro(&self) -> Res<MergedStoreView> {
        store::load_merged_readonly(self.global_dir.as_deref(), Some(&self.project_dir))
    }
    pub(crate) fn local_ro(&self) -> Res<StoreState> {
        Ok(store::load_readonly(&self.project_dir)?.unwrap_or_default())
    }
    pub(crate) fn append(&self, recs: &[WalRecord]) -> Res<StoreState> {
        store::append_records(&self.project_dir, self.git_root.as_deref(), recs)
    }
    pub(crate) fn global_req(&self) -> Res<&Path> {
        self.global_dir
            .as_deref()
            .ok_or_else(|| err(ErrorCode::IoError, "no global store dir"))
    }
}

pub(crate) fn err(c: ErrorCode, m: impl Into<String>) -> PraxisError {
    PraxisError::new(c, m)
}
fn errp(c: ErrorCode, m: impl Into<String>, p: &Path) -> PraxisError {
    PraxisError::with_path(c, m, p.display().to_string())
}
fn pio(p: &Path, e: io::Error) -> PraxisError {
    errp(ErrorCode::IoError, e.to_string(), p)
}
pub(crate) fn read_text(p: &Path) -> Res<String> {
    fs::read_to_string(p).map_err(|e| pio(p, e))
}
pub(crate) fn now_ms() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH);
    d.map_or(0, |x| x.as_millis() as u64)
}
pub(crate) fn trunc(s: &str, max: usize) -> String {
    let mut e = max.min(s.len());
    while e > 0 && !s.is_char_boundary(e) {
        e -= 1;
    }
    s[..e].into()
}
pub(crate) fn merge_maps<V: Clone>(
    g: &BTreeMap<String, V>,
    l: &BTreeMap<String, V>,
) -> BTreeMap<String, V> {
    let mut out = g.clone();
    l.iter()
        .for_each(|(k, v)| _ = out.insert(k.clone(), v.clone()));
    out
}
fn tag_dry(mut obj: JsonValue, dry: bool, pers: bool) -> JsonValue {
    obj.set_key("ok", Bool(true));
    obj.set_key("dry_run", Bool(dry));
    obj.set_key("persisted", Bool(pers));
    obj
}

fn parse_inj(raw: &str, map: &BTreeMap<String, Lesson>) -> InjectedLessonRef {
    let (id, sfx) = raw
        .split_once('@')
        .map_or((raw, None), |(a, b)| (a, Some(b)));
    let mut r = InjectedLessonRef {
        id: id.into(),
        ..Default::default()
    };
    if let Some(l) = map.get(id) {
        (r.version, r.stamp, r.state_at_inject) = (l.version, l.stamp.clone(), l.state);
    } else {
        r.version = sfx.and_then(|s| s.parse().ok()).unwrap_or(1);
        r.stamp = sfx
            .filter(|s| s.starts_with("sha256-"))
            .unwrap_or("")
            .into();
    }
    r
}

fn mk_sig(fc: FailureClass, files: &[String], key: &str) -> FailureSignature {
    let glob = files.first().cloned().unwrap_or_else(|| "*".into());
    let h = sha256_hex(format!("{}|{key}|{glob}", fc.as_str()).as_bytes());
    let mut s = FailureSignature {
        failure_class: fc,
        ..Default::default()
    };
    (s.sig_hash, s.error_key, s.file_glob) = (format!("sha256:{h}"), key.into(), glob);
    s
}

fn fill_ep(ctx: &EnvCtx, ep: &mut Episode, seq: u64) {
    let r = &ctx.root;
    ep.id
        .is_empty()
        .then(|| ep.id = format!("ep_{}", uuid_v7()));
    (ep.seq == 0).then(|| ep.seq = seq);
    (ep.timestamp_ms == 0).then(|| ep.timestamp_ms = now_ms());
    ep.project_id
        .is_empty()
        .then(|| ep.project_id = git_util::project_id(r));
    ep.os_platform
        .is_empty()
        .then(|| ep.os_platform = std::env::consts::OS.into());
    if ep.git_head_tree.is_empty() {
        ep.git_head_tree = git_util::head_tree_hash(r).unwrap_or_default();
    }
}

fn apply_log_ext(
    ctx: &EnvCtx,
    ep: &mut Episode,
    raw: &str,
    repl: bool,
    rt: bool,
) -> ext::TestRunner {
    let diff = ctx
        .git_root
        .as_deref()
        .and_then(|r| git_util::diff_unified_zero(r, "HEAD").ok());
    let ex = ext::extract_from_log(raw, diff.as_deref(), &ep.touched_files);
    if repl {
        ep.signals = ex.signals;
    } else {
        let (s, e) = (&mut ep.signals, &ex.signals);
        (s.tests_executed, s.tests_passed) = (e.tests_executed, e.tests_passed);
        (s.tests_failed, s.tests_skipped) = (e.tests_failed, e.tests_skipped);
        s.denominator_honest = e.denominator_honest;
        s.suppressions_added = s.suppressions_added.max(e.suppressions_added);
    }
    ep.failure_signatures.extend(ex.failure_signatures);
    ep.languages.is_empty().then(|| ep.languages = ex.languages);
    (!rt && ep.risk_tier < ex.risk_tier).then(|| ep.risk_tier = ex.risk_tier);
    ex.summary.runner
}

fn persist_ep(
    ctx: &EnvCtx,
    c: &Constitution,
    ep: &Episode,
    shadow: bool,
) -> Res<(bool, JsonValue)> {
    let st = ctx.append(&[WalRecord::AppendEpisode(ep.clone())])?;
    let rev = evaluate_immediate_reverts(&st, c, ep);
    let hit = !rev.transitions.is_empty();
    if !shadow && !rev.records.is_empty() {
        ctx.append(&rev.records)?;
    }
    Ok((hit, rev.to_json()))
}

fn atomic_write(dir: &Path, dst: &Path, pfx: &str, bytes: &[u8]) -> Res<()> {
    if matches!(fs::symlink_metadata(dst), Ok(m) if m.file_type().is_symlink()) {
        return Err(errp(ErrorCode::SymlinkEscape, "symlink target", dst));
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{pfx}.{}.{seq}.tmp", std::process::id()));
    let res = (|| {
        let mut f = File::create(&tmp).map_err(|e| pio(&tmp, e))?;
        f.write_all(bytes).map_err(|e| pio(&tmp, e))?;
        fsync_file(&f)?;
        drop(f);
        atomic_rename(&tmp, dst)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn cmd_init(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let dir = if o.global {
        ctx.global_req()?
    } else {
        &ctx.project_dir
    };
    let repo = (!o.global).then_some(ctx.git_root.as_deref()).flatten();
    let lc = store::init_store(dir, repo)?;
    let st = if o.global {
        lc.global_stamp
    } else {
        lc.project_stamp
    }
    .map_or(Null, Str);
    let sc = Str(["project", "global"][usize::from(o.global)].into());
    let (sd, sv) = (Str(dir.display().to_string()), Bool(lc.signature_verified));
    let j = jobj! { "ok": Bool(true), "scope": sc, "store_dir": sd, "constitution_stamp": st, "signature_verified": sv };
    Ok((0, j))
}

pub fn cmd_ingest(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (lc, m) = (ctx.const_ro()?, ctx.merged_ro()?);
    let lmap = merge_maps(&m.global.lessons, &m.local.lessons);
    let mut ep = match &o.episode_file {
        Some(p) => Episode::from_json(&JsonValue::parse(&read_text(p)?)?)?,
        None => Episode::default(),
    };
    set_opt!(ep.id => o.episode_token.clone(), ep.host => o.host.clone(), ep.agent_id => o.agent_id.clone(), ep.role => o.role.clone(), ep.model_id => o.model_id.clone(), ep.provider => o.provider.clone(), ep.canary_arm => o.canary_arm, ep.risk_tier => o.risk_tier);
    fill_ep(ctx, &mut ep, m.local.next_seq);
    if !o.files.is_empty() {
        ep.touched_files = o.files.iter().map(|f| normalize_posix_rel(f)).collect();
    } else if ep.touched_files.is_empty() && o.episode_file.is_none() {
        if let Some(r) = ctx.git_root.as_deref() {
            ep.touched_files = git_util::touched_files_since(r, "HEAD");
        }
    }
    for raw in &o.injected_lessons {
        let r = parse_inj(raw, &lmap);
        (!ep.injected_lessons.iter().any(|x| x.id == r.id)).then(|| ep.injected_lessons.push(r));
    }
    for id in &o.injected_oracles {
        (!ep.injected_oracles.contains(id)).then(|| ep.injected_oracles.push(id.clone()));
    }
    if let Some(lp) = &o.from_log {
        let (repl, rts) = (o.episode_file.is_none(), o.risk_tier.is_some());
        apply_log_ext(ctx, &mut ep, &read_text(lp)?, repl, rts);
    }
    if let Some(ap) = &o.attestation {
        ep.signals = ext::parse_attestation_json(&read_text(ap)?)?;
    }
    if o.from_siblings {
        let ht = (!ep.git_head_tree.is_empty()).then_some(ep.git_head_tree.as_str());
        let snap = collect_suite_snapshot(&ctx.root, ht);
        apply_suite_patch(&mut ep.signals, &snap.signals_patch);
        ep.tool_ledger = snap.tool_ledger;
        let crt = snap.chisel.as_ref().and_then(|c| c.risk_tier);
        if let Some(rt) = crt.filter(|&rt| o.risk_tier.is_none() && ep.risk_tier < rt) {
            ep.risk_tier = rt;
        }
    }
    if ep.languages.is_empty() && !ep.touched_files.is_empty() {
        ep.languages = ext::detect_languages(&ep.touched_files);
    }
    if o.terminated_abnormally {
        (ep.signals.gen1_pass, ep.signals.halt_escalate) = (false, true);
        let hf = FailureClass::HarnessOrFixtureDefect;
        if !ep.failure_signatures.iter().any(|s| s.failure_class == hf) {
            ep.failure_signatures
                .push(mk_sig(hf, &ep.touched_files, "terminated_abnormally"));
        }
    }
    let (hit, rj) = persist_ep(ctx, &lc.constitution, &ep, o.shadow)?;
    let (code, ej) = (i32::from(hit && !o.shadow), ep.to_json());
    let j = jobj! { "ok": Bool(code == 0), "episode": ej, "shadow": Bool(o.shadow), "reverts_triggered": Bool(hit), "revert_report": rj };
    Ok((code, j))
}

pub fn cmd_distill(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (lc, st) = (ctx.const_ro()?, ctx.local_ro()?);
    let pid = git_util::project_id(&ctx.root);
    if let Some(sf) = &o.submit_file {
        let mut val = JsonValue::parse(&read_text(sf)?)?;
        if val.get("id").is_none() {
            val.set_key("id", Str(String::new()));
        }
        let recs = submit_agent_draft(&st, &lc.constitution, &pid, Lesson::from_json(&val)?)?;
        let pers = !o.dry_run && !recs.is_empty();
        if pers {
            ctx.append(&recs)?;
        }
        let rj = Array(recs.iter().map(WalRecord::to_json).collect());
        let obj = jobj! { "submitted": Bool(true), "records": rj };
        return Ok((0, tag_dry(obj, o.dry_run, pers)));
    }
    let ht = git_util::head_tree_hash(&ctx.root);
    let capsules = collect_suite_snapshot(&ctx.root, ht.as_deref()).failure_capsules;
    let res = distill_state(
        &st,
        &lc.constitution,
        &pid,
        &DistillOptions {
            dry_run: o.dry_run,
            capsules,
        },
    );
    let pers = !o.dry_run && !res.records.is_empty();
    if pers {
        ctx.append(&res.records)?;
    }
    Ok((0, tag_dry(res.to_json(), o.dry_run, pers)))
}

pub fn cmd_evaluate(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (lc, st) = (ctx.const_ro()?, ctx.local_ro()?);
    let opts = EvaluateOptions {
        cohort_size: o.cohort_size,
        cohort_rationale: o.rationale.clone(),
        dry_run: o.dry_run,
    };
    let rep = evaluate_lifecycle(&st, &lc.constitution, ctx.git_root.as_deref(), &opts);
    let pers = !o.dry_run && !rep.records.is_empty();
    if pers {
        ctx.append(&rep.records)?;
    }
    Ok((0, tag_dry(rep.to_json(), o.dry_run, pers)))
}

fn run_out(cmd: &[String], cwd: &Path) -> (i32, bool, String, String) {
    let out = ProcCommand::new(&cmd[0])
        .args(&cmd[1..])
        .current_dir(cwd)
        .output();
    match out {
        Ok(r) => {
            let so = String::from_utf8_lossy(&r.stdout).into_owned();
            let se = String::from_utf8_lossy(&r.stderr).into_owned();
            if let Some(c) = r.status.code() {
                return (c, false, so, se);
            }
            #[cfg(unix)]
            let c = {
                use std::os::unix::process::ExitStatusExt;
                r.status.signal().map_or(1, |s| 128 + s)
            };
            #[cfg(not(unix))]
            let c = 1;
            (c, true, so, se)
        }
        Err(e) => {
            let c = match e.kind() {
                io::ErrorKind::NotFound => 127,
                io::ErrorKind::PermissionDenied => 126,
                _ => 1,
            };
            (c, true, String::new(), e.to_string())
        }
    }
}

pub fn cmd_run(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (lc, st0) = (ctx.const_ro()?, ctx.local_ro()?);
    let files: Vec<String> = if o.files.is_empty() {
        ctx.git_root
            .as_deref()
            .map_or_else(Vec::new, |r| git_util::touched_files_since(r, "HEAD"))
    } else {
        o.files.iter().map(|f| normalize_posix_rel(f)).collect()
    };
    let (code, abn, so, se) = run_out(&o.cmd, &ctx.cwd);
    let mut ep = Episode {
        touched_files: files,
        ..Default::default()
    };
    fill_ep(ctx, &mut ep, st0.next_seq);
    set_opt!(ep.host => o.host.clone(), ep.agent_id => o.agent_id.clone(), ep.role => o.role.clone(), ep.provider => o.provider.clone(), ep.model_id => o.model_id.clone());
    let runner = apply_log_ext(ctx, &mut ep, &format!("{so}\n{se}"), true, false);
    if abn {
        (ep.signals.gen1_pass, ep.signals.halt_escalate) = (false, true);
        let hf = FailureClass::HarnessOrFixtureDefect;
        ep.failure_signatures
            .push(mk_sig(hf, &ep.touched_files, "terminated_abnormally"));
    } else if code != 0 {
        ep.signals.gen1_pass = false;
        if ep.failure_signatures.is_empty() {
            let dr = FailureClass::DeterministicRegression;
            ep.failure_signatures.push(mk_sig(
                dr,
                &ep.touched_files,
                &format!("command_exit_{code}"),
            ));
        }
    } else if runner == ext::TestRunner::Unknown && ep.signals.suppressions_added == 0 {
        ep.signals.gen1_pass = true;
    }
    let (hit, _) = persist_ep(ctx, &lc.constitution, &ep, false)?;
    let (cj, sj) = (
        Array(o.cmd.iter().cloned().map(Str).collect()),
        ep.signals.to_json(),
    );
    let (o1, e1) = (Str(trunc(&so, 8192)), Str(trunc(&se, 8192)));
    let j = jobj! { "ok": Bool(code == 0), "command": cj, "exit_code": Int(i64::from(code)), "terminated_abnormally": Bool(abn), "episode_id": Str(ep.id), "signals": sj, "reverts_triggered": Bool(hit), "stdout": o1, "stderr": e1 };
    Ok((code, j))
}

pub fn cmd_constitution_edit(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (file, sig) = (o.file.as_deref().unwrap(), o.sig.as_deref().unwrap());
    let tgt = if o.global {
        ctx.global_req()?.to_path_buf()
    } else {
        ctx.project_dir.clone()
    };
    let ag = tgt.parent().unwrap_or(&tgt).join(".agent/allowed_signers");
    let prot = [ag, tgt.join("allowed_signers")]
        .into_iter()
        .find(|p| fs::symlink_metadata(p).is_ok());
    let g_s = (!o.global)
        .then(|| ctx.global_dir.as_ref().map(|x| x.join("allowed_signers")))
        .flatten();
    let signers = prot
        .or_else(|| o.allowed_signers.clone())
        .or_else(|| g_s.filter(|p| fs::symlink_metadata(p).is_ok()))
        .ok_or_else(|| err(ErrorCode::ConstitutionTampered, "no allowed_signers"))?;
    con::verify_constitution_sig(file, sig, &signers)?;
    let raw = String::from_utf8(fs::read(file).map_err(|e| pio(file, e))?)
        .map_err(|e| errp(ErrorCode::ConstitutionTampered, format!("UTF-8: {e}"), file))?;
    let sig_b = fs::read(sig).map_err(|e| pio(sig, e))?;
    if o.global {
        Constitution::from_toml_str(&raw)?;
    } else {
        let base = con::load_effective_readonly(ctx.global_dir.as_deref(), None)?.constitution;
        con::apply_project_overlay_toml(&base, &raw)?;
    }
    let gr = ctx.git_root.as_deref().filter(|_| !o.global);
    if let Some(r) = gr.filter(|r| r.exists() && tgt.starts_with(r)) {
        check_no_symlink_components(r, tgt.strip_prefix(r).unwrap_or(&tgt))?;
    }
    if matches!(fs::symlink_metadata(&tgt), Ok(m) if m.file_type().is_symlink()) {
        return Err(errp(ErrorCode::SymlinkEscape, "symlink dir", &tgt));
    }
    fs::create_dir_all(&tgt).map_err(|e| pio(&tgt, e))?;
    let _lk = FileLock::acquire_exclusive(&tgt.join("store.lock"), DEFAULT_LOCK_WAIT, "praxis")?;
    if let Some(r) = gr.filter(|_| tgt == ctx.root.join(".praxis")) {
        git_util::ensure_git_exclude(r, ".praxis/")?;
    }
    let stamp = con::compute_stamp(&raw);
    let st_line = format!("{stamp}\n");
    for (n, p, b) in [
        ("constitution.toml", "ct", raw.as_bytes()),
        ("constitution.stamp", "cs", st_line.as_bytes()),
        ("constitution.toml.sig", "cg", sig_b.as_slice()),
    ] {
        atomic_write(&tgt, &tgt.join(n), p, b)?;
    }
    let gd = o
        .global
        .then_some(tgt.as_path())
        .or(ctx.global_dir.as_deref());
    con::load_effective_readonly(gd, (!o.global).then_some(tgt.as_path()))?;
    let sc = Str(["project", "global"][usize::from(o.global)].into());
    let sd = Str(tgt.display().to_string());
    let j = jobj! { "ok": Bool(true), "scope": sc, "store_dir": sd, "stamp": Str(stamp), "signature_verified": Bool(true) };
    Ok((0, j))
}
