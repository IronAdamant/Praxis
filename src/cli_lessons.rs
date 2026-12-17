//! CLI handlers for `approve`, `candidates import`, `lessons`, and `reject`.

use std::io::{self, BufRead, IsTerminal, Write};

use praxis::activation::{self, Terminal};
use praxis::candidates::{import_candidates, ImportSource};
use praxis::git_util;
use praxis::reject::{format_lessons_plain, plain_status, reject_lesson};
use praxis::schema::{ErrorCode, Lesson, PraxisError};
use praxis::store;
use praxis::velum::crypto::{id_hex, random_hex};
use praxis::velum::json::JsonValue::{self, Array, Bool, Int, Str};

use crate::cli_args::{Command, Opts, OutputMode};
use crate::cli_ops::{err, merge_maps, now_ms, EnvCtx, Res};

struct StdioTerminal;

impl Terminal for StdioTerminal {
    fn interactive(&self) -> bool {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    }
    fn show(&mut self, text: &str) {
        let mut out = io::stdout();
        let _ = out.write_all(text.as_bytes());
        let _ = out.flush();
    }
    fn read_line(&mut self) -> Option<String> {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line).ok()?;
        Some(line)
    }
}

pub(crate) fn current_os_user() -> String {
    for k in ["USER", "USERNAME", "LOGNAME"] {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if !t.is_empty() {
                return t.into();
            }
        }
    }
    "local".into()
}

pub fn cmd_approve(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    activation::check_not_agent_env()?;
    let id =
        o.id.as_deref()
            .ok_or_else(|| err(ErrorCode::UsageError, "approve requires --id <lesson>"))?;
    let _ = ctx.const_ro()?;
    let st0 = ctx.local_ro()?;
    let before_stamp = st0
        .lessons
        .get(id)
        .map(Lesson::text_stamp)
        .unwrap_or_default();
    let code = random_hex(3)
        .unwrap_or_else(|_| id_hex(3))
        .to_ascii_uppercase();
    let who = current_os_user();
    let ts = now_ms();
    let mut term = StdioTerminal;
    let recs = activation::approve_at_terminal(&st0, id, &mut term, &code, &who, ts)?;
    let (st, _) = store::transact(&ctx.project_dir, ctx.git_root.as_deref(), |cur| {
        let cur_l = cur.lessons.get(id).ok_or_else(|| {
            PraxisError::new(ErrorCode::UsageError, format!("lesson '{id}' not found"))
        })?;
        if cur_l.text_stamp() != before_stamp {
            return Err(PraxisError::new(
                ErrorCode::GateFailed,
                "lesson text changed while waiting for approval; re-run `praxis approve`",
            ));
        }
        Ok((recs.clone(), ()))
    })?;
    let j = JsonValue::object(vec![
        ("ok", Bool(true)),
        ("lesson_id", Str(id.into())),
        ("state", Str("ratified".into())),
        ("active", Bool(true)),
        ("approver", Str(who)),
        ("state_hash", Str(st.state_hash())),
    ]);
    Ok((0, j))
}

pub fn cmd_candidates_import(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let lc = ctx.const_ro()?;
    let mut sources = Vec::new();
    if let Some(p) = &o.memory_dir {
        sources.push(ImportSource::MemoryDir {
            path: p.clone(),
            label: p.display().to_string(),
        });
    }
    if let Some(p) = &o.relatum_dir {
        sources.push(ImportSource::RelatumDir {
            path: p.clone(),
            label: p.display().to_string(),
        });
    }
    match (&o.markdown_file, o.heading.as_deref()) {
        (Some(f), Some(h)) => sources.push(ImportSource::MarkdownList {
            path: f.clone(),
            label: f.display().to_string(),
            heading: h.into(),
        }),
        (Some(_), None) => {
            return Err(err(
                ErrorCode::UsageError,
                "--markdown requires --heading <section>",
            ))
        }
        (None, Some(_)) => {
            return Err(err(
                ErrorCode::UsageError,
                "--heading requires --markdown <file>",
            ))
        }
        (None, None) => {}
    }
    let pid = git_util::project_id(&ctx.root);
    let ts = now_ms();
    let global = ctx.merged_ro()?.global;
    if o.dry_run {
        let st = ctx.local_ro()?;
        let rep = import_candidates(&st, Some(&global), &lc.constitution, &pid, &sources, ts)?;
        let mut j = rep.to_json();
        j.set_key("ok", Bool(true));
        j.set_key("dry_run", Bool(true));
        j.set_key("persisted", Bool(false));
        return Ok((0, j));
    }
    let (st, rep) = store::transact(&ctx.project_dir, ctx.git_root.as_deref(), |cur| {
        let rep = import_candidates(cur, Some(&global), &lc.constitution, &pid, &sources, ts)?;
        let recs = rep.records.clone();
        Ok((recs, rep))
    })?;
    let pers = !rep.records.is_empty();
    let mut j = rep.to_json();
    j.set_key("ok", Bool(true));
    j.set_key("dry_run", Bool(false));
    j.set_key("persisted", Bool(pers));
    j.set_key("state_hash", Str(st.state_hash()));
    Ok((0, j))
}

pub fn cmd_lessons(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let (_, m) = (ctx.const_ro()?, ctx.merged_ro()?);
    let lm = store::merge_lessons(&m.global.lessons, &m.local.lessons);
    let tm = merge_maps(&m.global.tombstones, &m.local.tombstones);
    let ls: Vec<Lesson> = lm
        .into_values()
        .filter(|l| o.state.is_none_or(|s| l.state == s))
        .collect();
    let plain = format_lessons_plain(&ls, &tm);
    let rows: Vec<JsonValue> = ls
        .iter()
        .map(|l| {
            let mut obj = JsonValue::object(vec![
                ("id", Str(l.id.clone())),
                ("state", l.state.to_json()),
                ("status", Str(plain_status(l).into())),
                ("active", Bool(l.is_active())),
                ("summary", Str(l.summary.clone())),
            ]);
            if let Some(src) = &l.provenance.source {
                obj.set_key("source", Str(format!("{}:{}", src.path, src.locator)));
            }
            if let Some(tb) = tm.get(&l.tombstone_hash()) {
                obj.set_key("rejection_reason", Str(tb.reason.clone()));
            }
            obj
        })
        .collect();
    let mut j = JsonValue::object(vec![
        ("count", Int(rows.len() as i64)),
        ("lessons", Array(rows)),
        ("plain", Str(plain)),
    ]);
    if ls.is_empty() {
        j.set_key(
            "why_empty",
            Str("Read 0 matching lessons from the store; import candidates with `praxis candidates import`.".into()),
        );
    }
    Ok((0, j))
}

pub fn cmd_reject(ctx: &EnvCtx, o: &Opts) -> Res<(i32, JsonValue)> {
    let _ = ctx.const_ro()?;
    let id =
        o.id.as_deref()
            .ok_or_else(|| err(ErrorCode::UsageError, "reject requires --id <lesson>"))?;
    let by = format!("person:{}", current_os_user());
    let ts = now_ms();
    let (st, res) = store::transact(&ctx.project_dir, ctx.git_root.as_deref(), |cur| {
        let r = reject_lesson(cur, id, &o.reason, &by, false, ts)?;
        let recs = r.records.clone();
        Ok((recs, r))
    })?;
    let mut j = res.to_json();
    j.set_key("state_hash", Str(st.state_hash()));
    Ok((0, j))
}

pub fn help_text() -> &'static str {
    "praxis - Verified Lessons, Candidate Lifecycle & Repository Checks\n\n\
USAGE:\n  praxis [--json|--human] <command> [options]\n\n\
COMMANDS:\n\
  init [--global]                       Initialize .praxis/ or ~/.praxis/\n\
  ready                                 Read-only readiness probe\n\
  select [opts]                         Select active lessons, candidates, checks, and test policy\n\
  ingest [opts]                         Record episode, attach checked receipts, run revert checks\n\
  candidates import [opts]              Import candidates from memory files, Relatum, or markdown\n\
  lessons [--state S]                   List lessons and candidates in plain lines\n\
  reject --id ID --reason TEXT          Permanently reject a lesson or candidate\n\
  approve --id ID                       Approve a candidate at an interactive terminal (CLI only)\n\
  distill [--dry-run] [--submit-file F] Cluster repeated failures or submit a candidate draft\n\
  evaluate [--dry-run] [--cohort-size N] Evaluate trial lessons against checked test receipts\n\
  test-plan [--base HEAD] [--files CSV] Decide whether targeted tests are needed\n\
  oracle <list|run|add|export> [opts]   Manage and run reusable repository checks\n\
  inspect [--state S] [--id ID]         Inspect lessons, episodes, rejections, and stats\n\
  stats                                 Compact store counts, lift summary, state_hash\n\
  promote --id ID [--target T]          Promote an active lesson to domain store or export\n\
  revert --id ID --reason TEXT          Manually switch off a lesson version\n\
  tombstone <list|add|check> [opts]     Manage permanent rejected-pattern tombstones\n\
  replay --bundle PATH [--constitution] Deterministic offline JSONL replay\n\
  hook --host <claude|agy|grok|generic> Emit standalone host hook config\n\
  doctor                                Read-only store, rules file, and sibling check\n\
  run [opts] -- <cmd...>                Run command, capture output, auto-ingest episode\n\
  constitution-edit --file F --sig S    Signed CLI-only rules file update\n\
  mcp [--read-only]                     Run stdio JSON-RPC 2.0 MCP server\n\
  version | --version | -V              Print version\n\
  help | --help | -h                    Print this help\n"
}

pub fn fmt_err(mode: OutputMode, e: PraxisError) -> (i32, String, String) {
    let code = e.exit_code();
    if mode == OutputMode::Human {
        return (code, String::new(), format!("error: {e}\n"));
    }
    let mut j = e.to_json();
    j.set_key("ok", Bool(false));
    (code, format!("{}\n", j.to_json_string()), String::new())
}

pub fn fmt_human(cmd: Command, v: &JsonValue) -> String {
    let s = |k| v.get(k).and_then(JsonValue::as_str).unwrap_or("-");
    let n = |k| v.get(k).and_then(JsonValue::as_i64).unwrap_or(0);
    let al = |k| v.get(k).and_then(JsonValue::as_array).map_or(0, <[_]>::len);
    match cmd {
        Command::Ready | Command::Doctor => {
            format!("state: {}\nsummary: {}", s("state"), s("summary"))
        }
        Command::Select => {
            let (tk, bf) = (s("episode_token"), s("brief_fenced"));
            let (lc, cc, oc) = (al("lessons"), al("candidates"), al("oracles"));
            if bf.is_empty() {
                format!("token={tk} active={lc} candidates={cc} checks={oc}")
            } else {
                format!("token={tk} active={lc} candidates={cc} checks={oc}\n{bf}")
            }
        }
        Command::Lessons => s("plain").to_string(),
        Command::TestPlan => {
            let (vd, rt, rsn) = (s("verdict"), s("risk_tier"), s("reason"));
            format!("verdict: {vd} ({rt})\nreason: {rsn}\n{}", s("instructions"))
        }
        Command::Stats => {
            let (e, l, o, t) = (n("episodes"), n("lessons"), n("oracles"), n("tombstones"));
            let (sv, sh) = (n("redundant_tests_avoided"), s("state_hash"));
            format!("ep={e} lsn={l} orc={o} tomb={t} saved={sv}\nhash: {sh}")
        }
        Command::Run => {
            let (ec, id) = (n("exit_code"), s("episode_id"));
            if v.get("streamed").and_then(JsonValue::as_bool) == Some(true) {
                format!("[praxis] exit={ec} ep={id}")
            } else {
                let (so, se) = (s("stdout"), s("stderr"));
                format!("{so}{se}[praxis] exit={ec} ep={id}")
            }
        }
        _ => v.to_json_pretty(),
    }
}
