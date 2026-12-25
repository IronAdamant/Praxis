//! Core CLI write/execution operations and shared store context (`<= 500` LOC).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use praxis::adapters_suite::{apply_suite_patch, collect_suite_snapshot};
use praxis::constitution::{self as con, Constitution, LoadedConstitution};
use praxis::distill::{distill_state, DistillOptions};
use praxis::episode_gate;
use praxis::extract_standalone as ext;
use praxis::fitness::{evaluate_immediate_reverts, evaluate_lifecycle, EvaluateOptions};
use praxis::git_util;
use praxis::oslock::{atomic_rename, fsync_file, FileLock};
use praxis::path_norm::{check_no_symlink_components, check_safe_cli_path, normalize_repo_rel};
use praxis::privacy_guard::redact_episode_signatures;
use praxis::receipts;
use praxis::schema::*;
use praxis::store::{self, MergedStoreView, DEFAULT_LOCK_WAIT};
use praxis::velum::crypto::{sha256_hex, uuid_v7};
use praxis::velum::json::JsonValue::{self, Array, Bool, Null, Str};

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
    pub fn from_opts(project_root: Option<&Path>, allow_home_root: bool) -> Res<Self> {
        let (cwd, git_root, root) =
            praxis::root_compact::resolve_cli_roots(project_root, allow_home_root)?;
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
    check_safe_cli_path(p)?;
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

pub(crate) fn mk_sig(fc: FailureClass, files: &[String], key: &str) -> FailureSignature {
    let glob = files.first().cloned().unwrap_or_else(|| "*".into());
    let h = sha256_hex(format!("{}|{key}|{glob}", fc.as_str()).as_bytes());
    let mut s = FailureSignature {
        failure_class: fc,
        ..Default::default()
    };
    (s.sig_hash, s.error_key, s.file_glob) = (format!("sha256:{h}"), key.into(), glob);
    s
}

pub(crate) fn fill_ep(ctx: &EnvCtx, ep: &mut Episode, seq: u64) {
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

pub(crate) fn apply_log_ext(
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

pub(crate) fn persist_ep(
    ctx: &EnvCtx,
    c: &Constitution,
    ep: &mut Episode,
    shadow: bool,
) -> Res<(bool, JsonValue)> {
    redact_episode_signatures(ep);
    let (_, (seq, hit, rj)) = store::transact(&ctx.project_dir, ctx.git_root.as_deref(), |cur| {
        let mut ep_l = ep.clone();
        ep_l.seq = cur.alloc_next_seq()?;
        let seq = ep_l.seq;
        let mut after = cur.clone();
        let app = WalRecord::append_episode(ep_l.clone());
        after.apply(&app);
        let rev = evaluate_immediate_reverts(&after, c, &ep_l);
        let hit = !rev.transitions.is_empty();
        let mut recs = vec![app];
        if !shadow {
            recs.extend(rev.records.clone());
        }
        Ok((recs, (seq, hit, rev.to_json())))
    })?;
    ep.seq = seq;
    Ok((hit, rj))
}

fn atomic_write(dir: &Path, dst: &Path, pfx: &str, bytes: &[u8]) -> Res<()> {
    if praxis::path_norm::is_symlink_path(dst) {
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
    let lmap = store::merge_lessons(&m.global.lessons, &m.local.lessons);
    let mut ep = match &o.episode_file {
        Some(p) => {
            let e = Episode::from_json(&JsonValue::parse(&read_text(p)?)?)?;
            if let Some((k, _)) = e.signals.extra.iter().next() {
                return Err(err(
                    ErrorCode::UsageError,
                    format!("unknown key '{k}' in episode signals"),
                ));
            }
            e
        }
        None => Episode::default(),
    };
    set_opt!(
        ep.id => o.episode_token.clone(),
        ep.host => o.host.clone(),
        ep.agent_id => o.agent_id.clone(),
        ep.role => o.role.clone(),
        ep.model_id => o.model_id.clone(),
        ep.provider => o.provider.clone(),
        ep.canary_arm => o.canary_arm,
        ep.risk_tier => o.risk_tier
    );
    fill_ep(ctx, &mut ep, 0);
    if !o.files.is_empty() {
        ep.touched_files = o
            .files
            .iter()
            .map(|f| normalize_repo_rel(Some(&ctx.root), f))
            .collect();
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
        let s = ext::parse_attestation_json(&read_text(ap)?)?;
        if let Some((k, _)) = s.extra.iter().next() {
            return Err(err(
                ErrorCode::UsageError,
                format!("unknown key '{k}' in attestation signals"),
            ));
        }
        ep.signals = s;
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
    receipts::attach(&mut ep, ctx.git_root.as_deref(), Some(&ctx.project_dir));
    if o.from_siblings {
        receipts::apply_evidence_signals(&mut ep);
    }
    if let Some(why) = episode_gate::nothing_in_it(&ep) {
        return Ok((
            0,
            jobj! { "ok": Bool(true), "kept": Bool(false), "why_not_kept": Str(why), "episode_id": Str(ep.id) },
        ));
    }
    let (hit, rj) = persist_ep(ctx, &lc.constitution, &mut ep, o.shadow)?;
    let (code, ej) = (i32::from(hit && !o.shadow), ep.to_json());
    let j = jobj! { "ok": Bool(code == 0), "kept": Bool(true), "episode": ej, "shadow": Bool(o.shadow), "reverts_triggered": Bool(hit), "revert_report": rj };
    Ok((code, j))
}

pub fn cmd_distill(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let lc = ctx.const_ro()?;
    let pid = git_util::project_id(&ctx.root);
    if let Some(sf) = &o.submit_file {
        let mut val = JsonValue::parse(&read_text(sf)?)?;
        if val.get("id").is_none() {
            val.set_key("id", Str(String::new()));
        }
        let (draft, g, con) = (
            Lesson::from_json(&val)?,
            ctx.merged_ro()?.global,
            &lc.constitution,
        );
        let sub = praxis::distill::submit_agent_draft_checked;
        let recs = if o.dry_run {
            sub(&ctx.local_ro()?, &g, con, &pid, draft)?
        } else {
            store::transact(&ctx.project_dir, ctx.git_root.as_deref(), |cur| {
                let r = sub(cur, &g, con, &pid, draft.clone())?;
                Ok((r.clone(), r))
            })?
            .1
        };
        let pers = !o.dry_run && !recs.is_empty();
        let rj = Array(recs.iter().map(WalRecord::to_json).collect());
        let obj = jobj! { "submitted": Bool(true), "records": rj };
        return Ok((0, tag_dry(obj, o.dry_run, pers)));
    }
    let ht = git_util::head_tree_hash(&ctx.root);
    let capsules = collect_suite_snapshot(&ctx.root, ht.as_deref()).failure_capsules;
    let opts = DistillOptions {
        dry_run: o.dry_run,
        capsules,
    };
    let res = if o.dry_run {
        let st = ctx.local_ro()?;
        distill_state(&st, &lc.constitution, &pid, &opts)
    } else {
        store::transact(&ctx.project_dir, ctx.git_root.as_deref(), |cur| {
            let r = distill_state(cur, &lc.constitution, &pid, &opts);
            let recs = r.records.clone();
            Ok((recs, r))
        })?
        .1
    };
    let pers = !o.dry_run && !res.records.is_empty();
    Ok((0, tag_dry(res.to_json(), o.dry_run, pers)))
}

pub fn cmd_evaluate(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let lc = ctx.const_ro()?;
    let opts = EvaluateOptions {
        cohort_size: o.cohort_size,
        cohort_rationale: o.rationale.clone(),
        dry_run: o.dry_run,
    };
    let rep = if o.dry_run {
        let st = ctx.local_ro()?;
        evaluate_lifecycle(&st, &lc.constitution, ctx.git_root.as_deref(), &opts)
    } else {
        store::transact(&ctx.project_dir, ctx.git_root.as_deref(), |cur| {
            let r = evaluate_lifecycle(cur, &lc.constitution, ctx.git_root.as_deref(), &opts);
            let recs = r.records.clone();
            Ok((recs, r))
        })?
        .1
    };
    let pers = !o.dry_run && !rep.records.is_empty();
    Ok((0, tag_dry(rep.to_json(), o.dry_run, pers)))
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
    for p in [file, sig, signers.as_path()] {
        check_safe_cli_path(p)?;
    }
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
    if praxis::path_norm::is_symlink_path(&tgt) {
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
