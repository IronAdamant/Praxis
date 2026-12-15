//! Shared MCP tool context, `<stored-data>` fencing, dispatch, and read/oracle tool handlers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::{
    adapters_suite as suite, constitution as con, doctor, extract_standalone as ext, git_util,
    oracle, path_norm, replay,
    schema::{
        Episode, ErrorCode, Lesson, LessonState, OraclePack, OracleState,
        PendingDistillationCluster, PraxisError, RiskTier, StoreState, Tombstone, WalRecord,
    },
    select, store, test_plan,
    velum::{
        crypto::sha256_hex,
        fence::fence_stored_data,
        json::JsonValue::{self, Array, Bool, Int, Null, Object, Str},
        mcp::{Access, ErrorClass, ToolResult},
        privacy::{redact, PrivacyMode},
    },
};

use super::mcp_write;

pub(super) const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
pub(super) type TRes = Result<ToolResult, ToolResult>;

#[derive(Debug, Clone, Default)]
pub(super) struct StorePaths {
    pub repo_root: Option<PathBuf>,
    pub project_dir: Option<PathBuf>,
    pub global_dir: Option<Option<PathBuf>>,
}

impl StorePaths {
    pub fn resolve(&self) -> (Option<PathBuf>, Option<PathBuf>, Option<PathBuf>) {
        let rr = |c: PathBuf| git_util::repo_root(&c).unwrap_or(c);
        let r = self
            .repo_root
            .clone()
            .or_else(|| std::env::current_dir().ok().map(rr));
        let p = self
            .project_dir
            .clone()
            .or_else(|| r.as_deref().map(store::resolve_project_store_dir));
        let g = self
            .global_dir
            .clone()
            .unwrap_or_else(store::resolve_global_store_dir);
        (r, p, g)
    }
}

pub(super) fn js(s: impl Into<String>) -> JsonValue {
    Str(s.into())
}
pub(super) fn ok_j(v: JsonValue) -> TRes {
    Ok(ToolResult::ok(v.to_json_string()))
}
pub(super) fn inv(m: impl Into<String>) -> ToolResult {
    ToolResult::err(ErrorClass::InvalidParams, m)
}
pub(super) fn jmap<T>(it: impl IntoIterator<Item = T>, f: fn(T) -> JsonValue) -> JsonValue {
    Array(it.into_iter().map(f).collect())
}

pub(super) fn pe(e: PraxisError) -> ToolResult {
    use ErrorCode::*;
    let cls = match e.code {
        UsageError | ParseError | BodyTooLarge | FrameTooLarge => ErrorClass::InvalidParams,
        CorruptWal | IoError => ErrorClass::Internal,
        _ => ErrorClass::PolicyDenied,
    };
    ToolResult::err(cls, e.to_string())
}

fn strip_fence(s: &str) -> &str {
    s.strip_prefix("<stored-data>\n")
        .and_then(|x| x.strip_suffix("\n</stored-data>"))
        .unwrap_or(s)
}

fn defang(v: &mut JsonValue) {
    let clean = |s: &mut String| {
        let f = fence_stored_data(strip_fence(s));
        let inner = strip_fence(&f);
        if inner != s.as_str() {
            *s = inner.to_string();
        }
    };
    match v {
        Str(s) => clean(s),
        Array(xs) => xs.iter_mut().for_each(defang),
        Object(es) => {
            for (k, x) in es {
                clean(k);
                defang(x);
            }
        }
        _ => {}
    }
}

pub(super) fn fenced_ok(mut v: JsonValue) -> TRes {
    defang(&mut v);
    Ok(ToolResult::ok_fenced(v.to_json_string()))
}

pub(super) fn aget<'a>(a: &'a JsonValue, k: &str) -> Option<&'a JsonValue> {
    a.get(k).filter(|v| !matches!(v, Null))
}
pub(super) fn astr<'a>(a: &'a JsonValue, k: &str) -> Option<&'a str> {
    a.get(k)?.as_str().map(str::trim).filter(|s| !s.is_empty())
}
pub(super) fn abool(a: &JsonValue, k: &str, d: bool) -> bool {
    a.get(k).and_then(JsonValue::as_bool).unwrap_or(d)
}
pub(super) fn astrs(a: &JsonValue, k: &str) -> Result<Vec<String>, ToolResult> {
    let Some(v) = aget(a, k) else {
        return Ok(Vec::new());
    };
    let xs = v.as_array().ok_or_else(|| inv(format!("'{k}' array")))?;
    xs.iter()
        .map(|x| x.as_str().map(Into::into).ok_or_else(|| inv(k)))
        .collect()
}

pub(super) struct Ctx {
    pub repo: Option<PathBuf>,
    pub proj: Option<PathBuf>,
    pub con: con::Constitution,
    pub view: store::MergedStoreView,
}

impl Ctx {
    pub(super) fn load(paths: &StorePaths) -> Result<Self, ToolResult> {
        let (repo, proj, glob) = paths.resolve();
        let (gd, pd) = (glob.as_deref(), proj.as_deref());
        let con = con::load_effective_readonly(gd, pd)
            .map_err(pe)?
            .constitution;
        let view = store::load_merged_readonly(gd, pd).map_err(pe)?;
        Ok(Self {
            repo,
            proj,
            con,
            view,
        })
    }

    pub(super) fn rp(&self) -> Result<&Path, ToolResult> {
        self.repo.as_deref().ok_or_else(|| inv("no repo_root"))
    }

    pub(super) fn append(&self, recs: &[WalRecord]) -> Result<StoreState, ToolResult> {
        let pd = self
            .proj
            .as_deref()
            .ok_or_else(|| inv("no project store dir"))?;
        store::append_records(pd, self.repo.as_deref(), recs).map_err(pe)
    }

    pub(super) fn lessons(&self) -> Vec<Lesson> {
        let mut m = self.view.global.lessons.clone();
        m.extend(self.view.local.lessons.clone());
        m.into_values().collect()
    }

    pub(super) fn oracles(&self) -> Vec<OraclePack> {
        let mut m: BTreeMap<_, _> = oracle::builtin_oracle_packs()
            .into_iter()
            .map(|o| (o.id.clone(), o))
            .collect();
        m.extend(self.view.global.oracles.clone());
        m.extend(self.view.local.oracles.clone());
        m.into_values().collect()
    }

    pub(super) fn suite_of(r: &Path) -> suite::SuiteSnapshot {
        suite::collect_suite_snapshot(r, git_util::head_tree_hash(r).as_deref())
    }
}

pub(super) fn is_win_abs(raw: &str) -> bool {
    let b = raw.as_bytes();
    raw.starts_with('\\')
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/'))
}

pub(super) fn read_confined(root: &Path, raw: &str) -> Result<String, PraxisError> {
    #[cfg(not(windows))]
    if is_win_abs(raw) {
        return Err(PraxisError::with_path(
            ErrorCode::PathConfinement,
            "Windows absolute/UNC path forbidden",
            raw,
        ));
    }
    let p = Path::new(raw);
    let abs = path_norm::confine_to_root(root, p)?;
    path_norm::check_no_symlink_components(root, p)?;
    let m = fs::metadata(&abs)?;
    if !m.is_file() || m.len() > MAX_READ_BYTES {
        return Err(PraxisError::with_path(ErrorCode::IoError, "bad file", raw));
    }
    let e = |x| PraxisError::with_path(ErrorCode::ParseError, format!("UTF-8: {x}"), raw);
    String::from_utf8(fs::read(&abs)?).map_err(e)
}

pub(super) fn dispatch_tool(p: &StorePaths, ac: Access, n: &str, a: &JsonValue) -> ToolResult {
    let rw = |f: fn(&StorePaths, &JsonValue) -> TRes| -> TRes {
        if ac == Access::ReadOnly {
            return Err(ToolResult::err(
                ErrorClass::PolicyDenied,
                format!("'{n}' write denied in read-only mode"),
            ));
        }
        f(p, a)
    };
    let res = match n {
        "praxis_select" => do_select(p, a),
        "praxis_ingest" => rw(mcp_write::do_ingest),
        "praxis_test_plan" => do_test_plan(p, a),
        "praxis_inspect" => do_inspect(p, a),
        "praxis_oracle" => do_oracle(p, ac, a),
        "praxis_distill" => rw(mcp_write::do_distill),
        "praxis_evaluate" => rw(mcp_write::do_evaluate),
        "praxis_replay" => do_replay(p, a),
        _ => Err(ToolResult::err(
            ErrorClass::NotFound,
            format!("unknown tool: {n}"),
        )),
    };
    res.unwrap_or_else(|e| e)
}

fn do_select(paths: &StorePaths, a: &JsonValue) -> TRes {
    let c = Ctx::load(paths)?;
    let (files, error_keys) = (astrs(a, "files")?, astrs(a, "error_keys")?);
    let rt = astr(a, "risk_tier")
        .map(RiskTier::parse)
        .transpose()
        .map_err(pe)?;
    let risk_tier = rt.unwrap_or_else(|| ext::compute_baseline_risk_tier(&files, 0, 0));
    let budget_bytes = aget(a, "budget_bytes")
        .map(|v| v.as_u64().ok_or_else(|| inv("budget_bytes")))
        .transpose()?
        .map(|n| n as usize);
    let (sn, ls, os) = (
        c.repo.as_deref().map(Ctx::suite_of),
        c.lessons(),
        c.oracles(),
    );
    let req = select::SelectRequest {
        repo_root: c.repo,
        files,
        role: astr(a, "role").unwrap_or("main").into(),
        risk_tier,
        provider: astr(a, "provider").unwrap_or("").into(),
        model_id: astr(a, "model_id").unwrap_or("").into(),
        task: astr(a, "task").unwrap_or("").into(),
        error_keys,
        budget_bytes,
        include_canary: abool(a, "include_canary", true),
        episode_seq: c.view.local.next_seq,
    };
    fenced_ok(select::select_packet(&ls, &os, &c.con, &req, sn.as_ref()).to_json())
}

fn do_test_plan(paths: &StorePaths, a: &JsonValue) -> TRes {
    let (c, files) = (Ctx::load(paths)?, astrs(a, "files")?);
    let (r, orcs) = (c.rp()?, c.oracles());
    let sn = Ctx::suite_of(r);
    let base_ref = astr(a, "base_ref").unwrap_or("HEAD");
    let diff_override = a.get("diff").and_then(JsonValue::as_str).or_else(|| {
        let no_h = git_util::repo_root(r).is_none()
            || (base_ref == "HEAD" && git_util::head_commit_hash(r).is_none());
        no_h.then_some("")
    });
    let req = test_plan::TestPlanRequest {
        repo_root: r,
        base_ref,
        files: &files,
        suite: Some(&sn),
        oracles: &orcs,
        diff_override,
    };
    fenced_ok(test_plan::compute_test_plan(&req).map_err(pe)?.to_json())
}

fn do_inspect(paths: &StorePaths, a: &JsonValue) -> TRes {
    let sec = astr(a, "section").unwrap_or("all");
    if sec == "doctor" {
        let (r, p, g) = paths.resolve();
        let r = r.ok_or_else(|| inv("no repo_root"))?;
        let p = p.ok_or_else(|| inv("no project store dir"))?;
        return fenced_ok(doctor::run_doctor(&r, g.as_deref(), &p));
    }
    let c = Ctx::load(paths)?;
    let sf = astr(a, "state")
        .map(LessonState::parse)
        .transpose()
        .map_err(pe)?;
    let (v, loc, os) = (&c.view, &c.view.local, c.oracles());
    if let Some(id) = astr(a, "id") {
        let ls = c.lessons();
        if let Some(x) = ls.iter().find(|x| x.id == id) {
            return fenced_ok(JsonValue::object(vec![("lesson", x.to_json())]));
        }
        if let Some(x) = os.iter().find(|x| x.id == id) {
            return fenced_ok(JsonValue::object(vec![("oracle", x.to_json())]));
        }
        if let Some(x) = loc.episodes.iter().find(|x| x.id == id) {
            return fenced_ok(JsonValue::object(vec![("episode", x.to_json())]));
        }
        return Err(ToolResult::err(ErrorClass::NotFound, format!("id '{id}'")));
    }
    let ls: Vec<_> = c
        .lessons()
        .into_iter()
        .filter(|l| sf.is_none_or(|s| l.state == s))
        .collect();
    let sv: u64 = loc
        .episodes
        .iter()
        .map(|e| u64::from(e.signals.redundant_tests_avoided))
        .sum();
    let stats = JsonValue::object(vec![
        ("local_exists", Bool(v.local_exists)),
        ("global_exists", Bool(v.global_exists)),
        ("episodes", Int(loc.episodes.len() as i64)),
        ("lessons", Int(ls.len() as i64)),
        ("oracles", Int(os.len() as i64)),
        ("tombstones", Int(loc.tombstones.len() as i64)),
        ("pending_clusters", Int(loc.pending_clusters.len() as i64)),
        ("redundant_tests_avoided", Int(sv as i64)),
        ("state_hash", js(loc.state_hash())),
    ]);
    let mut o = JsonValue::object(vec![("stats", stats)]);
    let all = sec == "all";
    if all || sec == "lessons" {
        o.set_key("lessons", jmap(&ls, Lesson::to_json));
    }
    if all || sec == "tombstones" {
        o.set_key(
            "tombstones",
            jmap(loc.tombstones.values(), Tombstone::to_json),
        );
    }
    if all || sec == "clusters" {
        let cs = jmap(
            loc.pending_clusters.values(),
            PendingDistillationCluster::to_json,
        );
        o.set_key("pending_clusters", cs);
    }
    if sec == "oracles" {
        o.set_key("oracles", jmap(&os, OraclePack::to_json));
    }
    if sec == "episodes" {
        o.set_key("episodes", jmap(&loc.episodes, Episode::to_json));
    }
    fenced_ok(o)
}

fn do_oracle(paths: &StorePaths, ac: Access, a: &JsonValue) -> TRes {
    let act = astr(a, "action").ok_or_else(|| inv("missing action"))?;
    let rec = abool(a, "record", false);
    if (act == "add" || rec) && ac == Access::ReadOnly {
        return Err(ToolResult::err(
            ErrorClass::PolicyDenied,
            "'praxis_oracle' write denied in read-only mode",
        ));
    }
    let (c, files) = (Ctx::load(paths)?, astrs(a, "files")?);
    let all = c.oracles();
    let rt = astr(a, "risk_tier")
        .map(RiskTier::parse)
        .transpose()
        .map_err(pe)?;
    let risk = rt.unwrap_or_else(|| ext::compute_baseline_risk_tier(&files, 0, 0));
    let pick = |active_only: bool, strict_id: bool| -> Result<Vec<OraclePack>, ToolResult> {
        if let Some(id) = astr(a, "id") {
            let v: Vec<_> = all.iter().filter(|o| o.id == id).cloned().collect();
            if strict_id && v.is_empty() {
                return Err(ToolResult::err(
                    ErrorClass::NotFound,
                    format!("oracle '{id}' not found"),
                ));
            }
            return Ok(v);
        }
        if !files.is_empty() {
            return Ok(oracle::match_active_oracles(&all, &files, &[], risk));
        }
        Ok(all
            .iter()
            .filter(|o| !active_only || o.state == OracleState::Active)
            .cloned()
            .collect())
    };
    match act {
        "list" => {
            let ls = pick(false, false)?;
            fenced_ok(JsonValue::object(vec![(
                "oracles",
                jmap(&ls, OraclePack::to_json),
            )]))
        }
        "export" => {
            let ls = pick(false, true)?;
            fenced_ok(JsonValue::object(vec![(
                "exports",
                jmap(&ls, oracle::export_oracle_template),
            )]))
        }
        "run" => {
            let (r, clean) = (c.rp()?, abool(a, "clean_head_check", true));
            let (mut rj, mut rs) = (Vec::new(), Vec::new());
            for mut p in pick(true, true)? {
                let res = oracle::run_oracle(&p, r, clean);
                if rec {
                    oracle::apply_oracle_run_telemetry(&mut p, &res);
                    rs.push(WalRecord::UpsertOracle(p));
                }
                rj.push(res.to_json());
            }
            if rec && !rs.is_empty() {
                c.append(&rs)?;
                return ok_j(JsonValue::object(vec![
                    ("recorded", Bool(true)),
                    ("results", Array(rj)),
                ]));
            }
            fenced_ok(JsonValue::object(vec![
                ("recorded", Bool(false)),
                ("results", Array(rj)),
            ]))
        }
        "add" => {
            let pv = aget(a, "pack")
                .filter(|v| v.as_object().is_some())
                .ok_or_else(|| inv("missing pack object"))?;
            let mut cp = pv.clone();
            if cp.get("id").is_none() {
                let h = &sha256_hex(pv.to_json_string().as_bytes())[..8];
                cp.set_key("id", js(format!("orc_custom_{h}")));
            }
            let mut p = OraclePack::from_json(&cp).map_err(pe)?;
            if p.summary.trim().is_empty() {
                return Err(inv("empty oracle summary"));
            }
            let raw = format!("{}\n{}", p.summary, p.spec.to_json_string());
            let ok = matches!(
                redact(&raw, PrivacyMode::Strict),
                Ok(r) if !r.rejected && r.findings.is_empty()
            );
            if !ok {
                return Err(ToolResult::err(
                    ErrorClass::PolicyDenied,
                    "[SECRET_REJECTED] secret in oracle summary",
                ));
            }
            p.stamp = p.compute_stamp();
            let st = c.append(&[WalRecord::UpsertOracle(p.clone())])?;
            ok_j(JsonValue::object(vec![
                ("oracle", p.to_json()),
                ("state_hash", js(st.state_hash())),
            ]))
        }
        _ => Err(inv(format!("invalid action '{act}'"))),
    }
}

fn do_replay(paths: &StorePaths, a: &JsonValue) -> TRes {
    let c = Ctx::load(paths)?;
    let jsonl = if let Some(b) = a.get("bundle").and_then(JsonValue::as_str) {
        b.to_string()
    } else if let Some(bp) = astr(a, "bundle_path") {
        read_confined(c.rp()?, bp).map_err(pe)?
    } else {
        replay::export_bundle_jsonl(&c.view.local)
    };
    let sc = match astr(a, "constitution_toml") {
        Some(raw) => con::Constitution::from_toml_str(raw).map_err(pe)?,
        None => c.con,
    };
    fenced_ok(replay::replay_jsonl(&jsonl, &sc).map_err(pe)?.to_json())
}
