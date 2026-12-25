//! MCP handlers for candidate import (`praxis_candidates_import`) and rejection (`praxis_reject`).

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(windows))]
use crate::schema::ErrorCode;
use crate::{
    candidates::{import_candidates, ImportSource},
    doctor, git_util, path_norm, reject,
    schema::{
        Episode, Lesson, LessonState, OraclePack, PendingDistillationCluster, PraxisError,
        Tombstone,
    },
    store,
    velum::{
        json::JsonValue::{self, Array, Bool, Int, Null},
        mcp::{ErrorClass, ToolResult},
    },
};

#[cfg(not(windows))]
use super::mcp_tools::is_win_abs;
use super::mcp_tools::{
    abool, aget, astr, fenced_ok, inv, jmap, js, ok_j, pe, Ctx, StorePaths, TRes,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn confine_mcp_path(root: &Path, raw: &str) -> Result<std::path::PathBuf, PraxisError> {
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
    Ok(abs)
}

pub(super) fn do_candidates_import(paths: &StorePaths, a: &crate::velum::json::JsonValue) -> TRes {
    let c = Ctx::load(paths)?;
    let root = c.rp()?;
    let dry = abool(a, "dry_run", false);
    let mut sources = Vec::new();

    if let Some(m) = astr(a, "memory_dir") {
        let abs = confine_mcp_path(root, m).map_err(pe)?;
        sources.push(ImportSource::MemoryDir {
            path: abs,
            label: m.into(),
        });
    }
    if let Some(r) = astr(a, "relatum_dir") {
        let abs = confine_mcp_path(root, r).map_err(pe)?;
        sources.push(ImportSource::RelatumDir {
            path: abs,
            label: r.into(),
        });
    }
    match (astr(a, "markdown_file"), astr(a, "heading")) {
        (Some(f), Some(h)) => {
            let abs = confine_mcp_path(root, f).map_err(pe)?;
            sources.push(ImportSource::MarkdownList {
                path: abs,
                label: f.into(),
                heading: h.into(),
            });
        }
        (Some(_), None) => {
            return Err(inv(
                "'markdown_file' requires 'heading' naming the section to import",
            ))
        }
        (None, Some(_)) => {
            return Err(inv(
                "'heading' requires 'markdown_file' naming the markdown file to read",
            ))
        }
        (None, None) => {}
    }
    if sources.is_empty() {
        return Err(inv(
            "pass at least one source: memory_dir, relatum_dir, or markdown_file + heading",
        ));
    }
    let pid = git_util::project_id(root);
    let ts = now_ms();
    if dry {
        let rep = import_candidates(
            &c.view.local,
            Some(&c.view.global),
            &c.con,
            &pid,
            &sources,
            ts,
        )
        .map_err(pe)?;
        let mut j = rep.to_json();
        j.set_key("dry_run", Bool(true));
        return ok_j(j);
    }
    let pd = c
        .proj
        .as_deref()
        .ok_or_else(|| inv("no project store dir"))?;
    let (st, rep) = store::transact(pd, c.repo.as_deref(), |cur| {
        let rep = import_candidates(cur, Some(&c.view.global), &c.con, &pid, &sources, ts)?;
        let recs = rep.records.clone();
        Ok((recs, rep))
    })
    .map_err(pe)?;
    let mut j = rep.to_json();
    j.set_key("dry_run", Bool(false));
    j.set_key("state_hash", js(st.state_hash()));
    ok_j(j)
}

pub(super) fn do_reject(paths: &StorePaths, a: &crate::velum::json::JsonValue) -> TRes {
    let c = Ctx::load(paths)?;
    let id = astr(a, "id").ok_or_else(|| inv("missing required parameter 'id'"))?;
    let reason = astr(a, "reason").ok_or_else(|| inv("missing required parameter 'reason'"))?;
    let agent = astr(a, "agent_id").unwrap_or("mcp");
    let by = format!("agent:{agent}");
    let ts = now_ms();
    let pd = c
        .proj
        .as_deref()
        .ok_or_else(|| inv("no project store dir"))?;
    let (st, res) = store::transact(pd, c.repo.as_deref(), |cur| {
        let r = reject::reject_lesson(cur, id, reason, &by, true, ts)?;
        let recs = r.records.clone();
        Ok((recs, r))
    })
    .map_err(pe)?;
    let mut j = res.to_json();
    j.set_key("state_hash", js(st.state_hash()));
    ok_j(j)
}

fn compact_episode_json(e: &Episode) -> JsonValue {
    JsonValue::object(vec![
        ("id", js(&e.id)),
        ("seq", Int(i64::try_from(e.seq).unwrap_or(i64::MAX))),
        (
            "timestamp_ms",
            Int(i64::try_from(e.timestamp_ms).unwrap_or(i64::MAX)),
        ),
        ("role", js(&e.role)),
        ("risk_tier", e.risk_tier.to_json()),
        ("checked", e.checked().map_or(Null, Bool)),
        ("gen1_pass", Bool(e.signals.gen1_pass)),
        ("tests_executed", Int(i64::from(e.signals.tests_executed))),
        ("tests_failed", Int(i64::from(e.signals.tests_failed))),
        ("failure_signatures", Int(e.failure_signatures.len() as i64)),
        ("touched_files", jmap(&e.touched_files, js)),
    ])
}

pub(super) fn do_inspect(paths: &StorePaths, a: &JsonValue) -> TRes {
    let sec = astr(a, "section").unwrap_or("all");
    if !matches!(
        sec,
        "all"
            | "lessons"
            | "episodes"
            | "tombstones"
            | "clusters"
            | "oracles"
            | "checks"
            | "doctor"
    ) {
        return Err(inv(format!(
            "invalid section '{sec}'; expected one of: all, lessons, episodes, tombstones, clusters, checks, oracles, doctor"
        )));
    }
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
            let mut resp = JsonValue::object(vec![
                ("lesson", x.to_json()),
                ("status", js(reject::plain_status(x))),
            ]);
            if let Some(tb) = loc
                .tombstones
                .get(&x.tombstone_hash())
                .or_else(|| v.global.tombstones.get(&x.tombstone_hash()))
            {
                resp.set_key("tombstone", tb.to_json());
            }
            return fenced_ok(resp);
        }
        if let Some(x) = os.iter().find(|x| x.id == id) {
            return fenced_ok(JsonValue::object(vec![("oracle", x.to_json())]));
        }
        if let Some(x) = loc.episodes.iter().find(|x| x.id == id) {
            return fenced_ok(JsonValue::object(vec![("episode", x.to_json())]));
        }
        return Err(ToolResult::err(ErrorClass::NotFound, format!("id '{id}'")));
    }
    let all_ls = c.lessons();
    let ls: Vec<_> = all_ls
        .iter()
        .filter(|l| sf.is_none_or(|s| l.state == s))
        .cloned()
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
    if sec == "oracles" || sec == "checks" {
        o.set_key("oracles", jmap(&os, OraclePack::to_json));
    }
    if sec == "episodes" {
        let lim = aget(a, "limit")
            .and_then(JsonValue::as_u64)
            .map_or(20usize, |n| (n as usize).clamp(1, 100));
        let off = aget(a, "offset")
            .and_then(JsonValue::as_u64)
            .map_or(0usize, |n| n as usize);
        let total = loc.episodes.len();
        let page: Vec<_> = loc
            .episodes
            .iter()
            .rev()
            .skip(off)
            .take(lim)
            .map(compact_episode_json)
            .collect();
        let has_more = off.saturating_add(page.len()) < total;
        o.set_key("episodes", Array(page));
        o.set_key("total_episodes", Int(total as i64));
        o.set_key("offset", Int(off as i64));
        o.set_key("limit", Int(lim as i64));
        o.set_key("has_more", Bool(has_more));
    }
    let why_empty = match sec {
        "lessons" if ls.is_empty() => Some(if let Some(s) = sf {
            format!(
                "Read {} lesson(s) in store; 0 matched state '{}'. Remove `state` or import candidates with `praxis_candidates_import`.",
                all_ls.len(),
                s.as_str()
            )
        } else {
            "Read 0 lessons from the store; import candidates with `praxis_candidates_import`."
                .into()
        }),
        "episodes" if loc.episodes.is_empty() => Some(
            "Read 0 episodes from the store; record runs with `praxis_ingest` or `praxis run`."
                .into(),
        ),
        "tombstones" if loc.tombstones.is_empty() => Some(
            "Read 0 rejected tombstones from the store; reject a bad candidate with `praxis_reject`."
                .into(),
        ),
        "clusters" if loc.pending_clusters.is_empty() => Some(
            "Read 0 pending failure clusters from the store; run `praxis_distill` after recording failing episodes."
                .into(),
        ),
        "all" if ls.is_empty() && loc.tombstones.is_empty() && loc.pending_clusters.is_empty() => {
            Some(format!(
                "Read {} episode(s), 0 lessons, 0 tombstones, 0 clusters from the store; import candidates with `praxis_candidates_import`.",
                loc.episodes.len()
            ))
        }
        _ => None,
    };
    if let Some(w) = why_empty {
        o.set_key("why_empty", js(w));
    }
    fenced_ok(o)
}
