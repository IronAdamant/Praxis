//! Tool catalog, plain-word schemas, env/file group filtering, and `AGENTS.md`/`GEMINI.md` fingerprinting.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::path_norm::confine_to_root;
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue::{self, Array, Str};
use crate::velum::mcp::{ToolAnnotations, ToolSpec};

const MAX_CONFIG_BYTES: u64 = 1_048_576;

pub const TOOL_NAMES: &[&str] = &[
    "praxis_select",
    "praxis_ingest",
    "praxis_test_plan",
    "praxis_inspect",
    "praxis_oracle",
    "praxis_candidates_import",
    "praxis_reject",
    "praxis_distill",
    "praxis_evaluate",
    "praxis_replay",
];

// Format: name|short|group|title|read_only(1/0)|description|param:type=desc; ...
const TOOLS_SPEC: &str = "\
praxis_select|select|core|Select|1|Pick active lessons, candidates, checks, and test policy for a task|files:[s]=Repo file paths for this task; role:s=Agent role name; risk_tier:e(R0|R1|R2)=Caller risk tier floor; model_id:s=Model identifier; provider:s=Model provider name; task:s=Short task description; error_keys:[s]=Normalized error keys; budget_bytes:i=Max brief byte size; include_canary:b=Include trial candidates\n\
praxis_ingest|ingest|core|Ingest|0|Record an episode outcome, attach checked test receipts, and run revert checks|episode:o=Full episode object; episode_token:s=Token from praxis_select; role:s=Agent role name; agent_id:s=Agent identifier; host:s=Host name; provider:s=Model provider; model_id:s=Model identifier; canary_arm:e(treatment|control|none)=Trial group; risk_tier:e(R0|R1|R2)=Risk tier; files:[s]=Changed file paths; injected_lessons:a=Lesson IDs shown in brief; injected_oracles:[s]=Check IDs shown in brief; signals:o=Declared outcome signals; failure_signatures:a=Structured failure signatures; from_siblings:b=Read sibling tool stores; from_log:s=Repo log file path or inline test output; terminated_abnormally:b=Mark abnormal exit; shadow:b=Report reverts without applying\n\
praxis_test_plan|test_plan|core|Test Plan|1|Decide whether targeted tests are needed for changed files|base_ref:s=Git base ref (default HEAD); files:[s]=Changed file paths; diff:s=Optional unified diff text; risk_tier:e(R0|R1|R2)=Caller risk tier floor\n\
praxis_inspect|inspect|core|Inspect|1|Inspect lessons, candidates, paged episodes, rejections, checks, or doctor|state:s=Filter lessons by state; id:s=Look up one lesson, check, or episode ID; section:e(all|lessons|episodes|tombstones|clusters|oracles|checks|doctor)=Section to return; limit:i=Max episodes per page (default 20, max 100); offset:i=Episode page start offset\n\
praxis_oracle|oracle|core|Checks|0|List, run, export, register, verify, or add repository checks|*action:e(list|run|export|add|register|verify)=Operation to perform; id:s=Check ID; files:[s]=Match checks for these files; risk_tier:e(R0|R1|R2)=Risk tier filter; clean_head_check:b=Quarantine if check fails on clean HEAD; record:b=Persist run telemetry; pack:o=Check definition object for add/register/verify\n\
praxis_candidates_import|candidates_import|core|Import Candidates|0|Import candidate lessons from memory files, Relatum notes, or a markdown list|memory_dir:s=Repo-relative folder of memory markdown files; relatum_dir:s=Repo-relative Relatum .swarmnotes folder; markdown_file:s=Repo-relative markdown file with a list; heading:s=Section heading inside markdown_file; dry_run:b=Preview without writing to store\n\
praxis_reject|reject|core|Reject Candidate|0|Permanently reject a candidate lesson so it is never offered or re-imported|*id:s=Lesson ID to reject; *reason:s=Why this lesson is wrong or unhelpful; agent_id:s=Caller agent ID for audit trail\n\
praxis_distill|distill|lifecycle|Distill|0|Cluster repeated failures or submit a candidate lesson draft|dry_run:b=Preview without writing; from_siblings:b=Read failure notes from sibling stores; draft:o=Candidate lesson draft object\n\
praxis_evaluate|evaluate|lifecycle|Evaluate|0|Evaluate trial lessons against checked test receipts and prune stale lessons|dry_run:b=Preview without writing; cohort_size:i=Minimum checked runs required; cohort_rationale:s=Note explaining cohort size\n\
praxis_replay|replay|admin|Replay|1|Replay recorded episodes offline without changing the store|bundle:s=Inline JSONL replay bundle; bundle_path:s=Repo-relative JSONL bundle file; constitution_toml:s=Optional rules TOML override";

#[derive(Debug, Clone, Copy)]
pub(super) struct ToolMeta {
    pub name: &'static str,
    pub short: &'static str,
    pub group: &'static str,
    pub title: &'static str,
    pub read_only: bool,
    pub desc: &'static str,
    pub dsl: &'static str,
}

pub(super) fn tool_metas() -> Vec<ToolMeta> {
    TOOLS_SPEC
        .lines()
        .map(|line| {
            let p: Vec<_> = line.splitn(7, '|').collect();
            ToolMeta {
                name: p[0],
                short: p[1],
                group: p[2],
                title: p[3],
                read_only: p[4] == "1",
                desc: p[5],
                dsl: p[6],
            }
        })
        .collect()
}

pub(super) fn build_tool_spec(m: &ToolMeta) -> ToolSpec {
    let (mut props, mut req) = (Vec::new(), Vec::new());
    let ty_j = |s: &str| JsonValue::object(vec![("type", Str(s.into()))]);
    for tok in m.dsl.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (head, pdesc) = tok.split_once('=').unwrap_or((tok, ""));
        let (raw_k, ty) = head.trim().split_once(':').unwrap();
        let key = match raw_k.strip_prefix('*') {
            Some(k) => {
                req.push(Str(k.into()));
                k
            }
            None => raw_k,
        };
        let mut val = match ty {
            "s" => ty_j("string"),
            "i" => ty_j("integer"),
            "b" => ty_j("boolean"),
            "o" => ty_j("object"),
            "a" => ty_j("array"),
            "[s]" => JsonValue::object(vec![
                ("type", Str("array".into())),
                ("items", ty_j("string")),
            ]),
            _ => {
                let inner = &ty[2..ty.len() - 1];
                let vs = inner.split('|').map(|x| Str(x.into())).collect();
                JsonValue::object(vec![("type", Str("string".into())), ("enum", Array(vs))])
            }
        };
        if !pdesc.trim().is_empty() {
            val.set_key("description", Str(pdesc.trim().into()));
        }
        props.push((key, val));
    }
    if !props.iter().any(|(k, _)| *k == "allow_home_root") {
        props.push((
            "allow_home_root",
            JsonValue::object(vec![
                ("type", Str("boolean".into())),
                (
                    "description",
                    Str("Allow operating on $HOME or a filesystem root".into()),
                ),
            ]),
        ));
    }
    let mut schema = JsonValue::object(vec![
        ("type", Str("object".into())),
        ("properties", JsonValue::object(props)),
        ("additionalProperties", JsonValue::Bool(false)),
    ]);
    if !req.is_empty() {
        schema.set_key("required", Array(req));
    }
    ToolSpec {
        name: m.name.into(),
        description: m.desc.into(),
        input_schema: schema,
        annotations: ToolAnnotations {
            title: m.title.into(),
            read_only_hint: m.read_only,
            destructive_hint: false,
            idempotent_hint: m.read_only,
            open_world_hint: false,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selector {
    Group(&'static str),
    Tool(&'static str, &'static str),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ConfigFingerprint {
    pub path: Option<PathBuf>,
    pub mtime: Option<SystemTime>,
    pub len: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct EnabledConfig {
    pub tools: Vec<&'static str>,
    pub notice: Option<String>,
}

pub(super) fn trim_opt(o: Option<&str>) -> Option<&str> {
    o.map(str::trim).filter(|s| !s.is_empty())
}

fn core_only(why: String) -> EnabledConfig {
    let tools = tool_metas()
        .into_iter()
        .filter(|m| m.group == "core")
        .map(|m| m.name)
        .collect();
    EnabledConfig {
        tools,
        notice: Some(why),
    }
}

fn all_enabled() -> EnabledConfig {
    EnabledConfig {
        tools: TOOL_NAMES.to_vec(),
        notice: None,
    }
}

fn parse_selectors(src: &str, raw: &str, is_disable: bool) -> Result<Vec<Selector>, String> {
    let metas = tool_metas();
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let tok = part.to_ascii_lowercase();
        let sel = match tok.as_str() {
            "core" => Selector::Group("core"),
            "lifecycle" => Selector::Group("lifecycle"),
            "admin" => Selector::Group("admin"),
            _ => metas
                .iter()
                .find(|m| m.name == tok || m.short == tok)
                .map(|m| Selector::Tool(m.name, m.group))
                .ok_or_else(|| format!("{src}: unknown \"{tok}\""))?,
        };
        if is_disable && matches!(sel, Selector::Group("core") | Selector::Tool(_, "core")) {
            return Err(format!("{src}: `core` cannot be disabled"));
        }
        out.push(sel);
    }
    if out.is_empty() {
        return Err(format!("{src}: empty group/tool list"));
    }
    Ok(out)
}

fn pick_tools(allow: Option<&[Selector]>, deny: Option<&[Selector]>) -> EnabledConfig {
    let matches_any = |sels: &[Selector], m: &ToolMeta| {
        sels.iter().any(|s| match *s {
            Selector::Group(g) => g == m.group,
            Selector::Tool(n, _) => n == m.name,
        })
    };
    let tools = tool_metas()
        .into_iter()
        .filter(|m| {
            m.group == "core"
                || (allow.is_none_or(|a| matches_any(a, m))
                    && !deny.is_some_and(|d| matches_any(d, m)))
        })
        .map(|m| m.name)
        .collect();
    EnabledConfig {
        tools,
        notice: None,
    }
}

fn parse_agent_tools_md(text: &str) -> EnabledConfig {
    let (mut dirs, mut inside) = (Vec::new(), false);
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            let tag = t.trim_start_matches('`').trim();
            inside = !inside && tag.eq_ignore_ascii_case("agent-tools");
            continue;
        }
        if inside {
            if let Some(rest) = t.to_ascii_lowercase().strip_prefix("praxis:") {
                dirs.push(rest.trim().to_string());
            }
        }
    }
    if dirs.is_empty() {
        return all_enabled();
    }
    if dirs.len() > 1 {
        return core_only("agent-tools: multiple `praxis:` lines".into());
    }
    let (verb, list) = dirs[0]
        .split_once(char::is_whitespace)
        .unwrap_or((dirs[0].as_str(), ""));
    match verb {
        "disable" => parse_selectors("agent-tools", list, true)
            .map_or_else(core_only, |s| pick_tools(None, Some(&s))),
        "tools" => parse_selectors("agent-tools", list, false)
            .map_or_else(core_only, |s| pick_tools(Some(&s), None)),
        _ => core_only(format!("agent-tools: invalid directive \"{verb}\"")),
    }
}

pub(super) fn resolve_file(root: Option<&Path>) -> (ConfigFingerprint, EnabledConfig) {
    let Some(root) = root else {
        return (ConfigFingerprint::default(), all_enabled());
    };
    let path = ["AGENTS.md", "GEMINI.md"]
        .into_iter()
        .map(|n| root.join(n))
        .find(|p| fs::symlink_metadata(p).is_ok());
    let Some(path) = path else {
        return (ConfigFingerprint::default(), all_enabled());
    };
    let mut fp = ConfigFingerprint {
        path: Some(path.clone()),
        ..Default::default()
    };
    if confine_to_root(root, &path).is_err() {
        return (fp, core_only("agent-tools path escapes repo root".into()));
    }
    let Some(meta) = fs::metadata(&path).ok().filter(|m| m.is_file()) else {
        return (fp, core_only("agent-tools file unreadable".into()));
    };
    (fp.mtime, fp.len) = (meta.modified().ok(), meta.len());
    if fp.len > MAX_CONFIG_BYTES {
        return (fp, core_only("agent-tools file > 1 MiB".into()));
    }
    let Ok(bytes) = fs::read(&path) else {
        return (fp, core_only("agent-tools read failed".into()));
    };
    fp.sha256 = Some(sha256_hex(&bytes));
    match String::from_utf8(bytes) {
        Ok(text) => (fp, parse_agent_tools_md(&text)),
        Err(_) => (fp, core_only("agent-tools invalid UTF-8".into())),
    }
}

pub(super) fn resolve_config(
    env_tools: Option<&str>,
    env_disable: Option<&str>,
    root: Option<&Path>,
) -> (ConfigFingerprint, EnabledConfig) {
    let (et, ed) = (trim_opt(env_tools), trim_opt(env_disable));
    if et.is_some() || ed.is_some() {
        let allow = et
            .map(|r| parse_selectors("PRAXIS_TOOLS", r, false))
            .transpose();
        let deny = ed
            .map(|r| parse_selectors("PRAXIS_DISABLE", r, true))
            .transpose();
        let cfg = match (allow, deny) {
            (Ok(a), Ok(d)) => pick_tools(a.as_deref(), d.as_deref()),
            (Err(e), _) | (_, Err(e)) => core_only(e),
        };
        return (ConfigFingerprint::default(), cfg);
    }
    resolve_file(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;

    #[test]
    fn env_and_file_group_filtering_and_safe_fallbacks() {
        let (_, all) = resolve_config(None, None, None);
        assert_eq!(all.tools.len(), 10);
        assert!(all.notice.is_none());

        let (_, d1) = resolve_config(None, Some("lifecycle"), None);
        assert_eq!(d1.tools.len(), 8);
        assert!(d1.tools.contains(&"praxis_replay") && !d1.tools.contains(&"praxis_distill"));

        let (_, d2) = resolve_config(None, Some("praxis_distill, replay"), None);
        assert_eq!(d2.tools.len(), 8);
        assert!(d2.tools.contains(&"praxis_evaluate") && !d2.tools.contains(&"praxis_distill"));
        assert!(!d2.tools.contains(&"praxis_replay"));

        let (_, a1) = resolve_config(Some("admin"), None, None);
        assert_eq!(a1.tools.len(), 8);
        assert!(a1.tools.contains(&"praxis_select") && a1.tools.contains(&"praxis_replay"));

        let (_, both) = resolve_config(Some("core,lifecycle,admin"), Some("evaluate"), None);
        assert_eq!(both.tools.len(), 9);
        assert!(both.tools.contains(&"praxis_distill") && !both.tools.contains(&"praxis_evaluate"));

        for bad in ["core", "praxis_select", "select", "nonexistent"] {
            let (_, fb) = resolve_config(None, Some(bad), None);
            assert_eq!(fb.tools.len(), 7, "bad={bad}");
            assert!(fb.notice.is_some(), "expected notice for {bad}");
        }

        let dir = std::env::temp_dir().join(format!("praxis-grp-{}", id_hex(6)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(
            dir.join("GEMINI.md"),
            "# Rules\n```agent-tools\nPRAXIS: DISABLE ADMIN\n```\n",
        )
        .unwrap();
        let (fp_g, cfg_g) = resolve_config(None, None, Some(&dir));
        assert!(fp_g.path.as_ref().unwrap().ends_with("GEMINI.md"));
        assert!(fp_g.sha256.is_some());
        assert_eq!(cfg_g.tools.len(), 9);
        assert!(!cfg_g.tools.contains(&"praxis_replay"));

        fs::write(
            dir.join("AGENTS.md"),
            "```agent-tools\npraxis: bogus_verb admin\n```\n",
        )
        .unwrap();
        let (fp_a, cfg_a) = resolve_config(None, None, Some(&dir));
        assert!(fp_a.path.as_ref().unwrap().ends_with("AGENTS.md"));
        assert_eq!(cfg_a.tools.len(), 7);
        assert!(cfg_a.notice.is_some());

        let (_, env_ov) = resolve_config(Some("core,admin"), None, Some(&dir));
        assert_eq!(env_ov.tools.len(), 8);
        assert!(env_ov.notice.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversize_4mib_line_invalid_utf8_and_live_reload_notifications() {
        use super::super::{Access, PraxisMcpServer, LIST_CHANGED, MAX_LINE_BYTES};
        use std::io::Cursor;

        let serve = |srv: &mut PraxisMcpServer, data: &[u8]| -> Vec<String> {
            let mut out = Vec::new();
            srv.serve_io(&mut Cursor::new(data), &mut out).unwrap();
            String::from_utf8(out)
                .unwrap()
                .lines()
                .map(Into::into)
                .collect()
        };
        let dir = std::env::temp_dir().join(format!("praxis-mcp-io-{}", id_hex(6)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut srv = PraxisMcpServer::new(Some(dir.clone()), Access::ReadWrite)
            .with_store_dirs(Some(dir.join(".praxis")), Some(dir.join("glob")))
            .with_env(None, None, "", false);
        let mut input = vec![b'a'; MAX_LINE_BYTES + 32];
        input.push(b'\n');
        input.extend_from_slice(&[0xff, 0xfe, b'\n']);
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#);
        input.push(b'\n');
        let lines = serve(&mut srv, &input);
        assert_eq!(lines.len(), 3);
        assert!(
            lines[0].contains("-32600")
                && lines[1].contains("-32700")
                && lines[2].contains(r#""id":9"#)
        );

        let q = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
        fs::write(
            dir.join("GEMINI.md"),
            "```agent-tools\npraxis: disable admin\n```\n",
        )
        .unwrap();
        let l1 = serve(&mut srv, q.as_bytes());
        assert_eq!(l1.len(), 2);
        assert!(
            l1[0] == LIST_CHANGED
                && !l1[1].contains("praxis_replay")
                && l1[1].contains("praxis_distill")
        );

        fs::write(
            dir.join("AGENTS.md"),
            "```agent-tools\npraxis: disable admin\n```\n",
        )
        .unwrap();
        assert_eq!(serve(&mut srv, q.as_bytes()).len(), 1);

        fs::write(
            dir.join("AGENTS.md"),
            "```agent-tools\npraxis: tools   admin\n```\n",
        )
        .unwrap();
        let l2 = serve(&mut srv, q.as_bytes());
        assert_eq!(l2.len(), 2);
        assert!(
            l2[0] == LIST_CHANGED
                && l2[1].contains("praxis_replay")
                && !l2[1].contains("praxis_distill")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
