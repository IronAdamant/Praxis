//! Standalone host hook configuration emitters (`claude`, `agy`, `grok`, `generic`).

use std::fmt;

use crate::schema::PraxisError;
use crate::velum::json::JsonValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostKind {
    Claude,
    Agy,
    Grok,
    Generic,
}

impl HostKind {
    pub const ALL: &'static [Self] = &[Self::Claude, Self::Agy, Self::Grok, Self::Generic];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Agy => "agy",
            Self::Grok => "grok",
            Self::Generic => "generic",
        }
    }

    pub fn parse(s: &str) -> Result<Self, PraxisError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "agy" => Ok(Self::Agy),
            "grok" => Ok(Self::Grok),
            "generic" => Ok(Self::Generic),
            _ => Err(PraxisError::parse(format!(
                "invalid HostKind: '{s}' (expected claude|agy|grok|generic)"
            ))),
        }
    }

    pub fn target_path(self) -> &'static str {
        match self {
            Self::Claude => ".claude/settings.json",
            Self::Agy => ".agents/hooks.json",
            Self::Grok => ".grok/hooks.toml",
            Self::Generic => "scripts/praxis-wrap.sh",
        }
    }
}

impl fmt::Display for HostKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn is_mem_harness_mode() -> bool {
    std::env::var("MEM_HARNESS").ok().as_deref() == Some("1")
}

pub fn render_hook_config(host: HostKind, praxis_bin: &str, mem_harness_mode: bool) -> JsonValue {
    let bin = normalize_bin(praxis_bin);
    let qbin = shell_quote(bin);
    let mode = if mem_harness_mode {
        "mem_harness"
    } else {
        "standalone"
    };

    let mut entries = vec![
        ("host", JsonValue::Str(host.as_str().into())),
        ("target_path", JsonValue::Str(host.target_path().into())),
        ("mode", JsonValue::Str(mode.into())),
    ];

    match host {
        HostKind::Claude | HostKind::Agy => {
            let h = host.as_str();
            let hooks = JsonValue::object(vec![
                ("SessionStart", hook_entry(select_cmd(&qbin, h, "main"))),
                (
                    "SubagentStart",
                    hook_entry(select_cmd(&qbin, h, "subagent")),
                ),
                ("SubagentStop", hook_entry(stop_cmd(&qbin, h, "subagent"))),
                ("Stop", hook_entry(stop_cmd(&qbin, h, "main"))),
            ]);
            entries.push(("config", JsonValue::object(vec![("hooks", hooks)])));
        }
        HostKind::Grok => {
            let session_start = select_cmd(&qbin, "grok", "main");
            let subagent_start = select_cmd(&qbin, "grok", "subagent");
            let subagent_stop =
                format!("{qbin} ingest --host grok --role subagent --from-siblings --json");
            let stop = format!("{qbin} ingest --host grok --role main --from-siblings --json");
            let abnormal_stop = format!("{qbin} ingest --host grok --terminated-abnormally --json");
            let toml = format!(
                concat!(
                    "[hooks.praxis]\n",
                    "host = \"grok\"\n",
                    "session_start = {}\n",
                    "subagent_start = {}\n",
                    "subagent_stop = {}\n",
                    "stop = {}\n",
                    "abnormal_stop = {}\n",
                ),
                toml_str(&session_start),
                toml_str(&subagent_start),
                toml_str(&subagent_stop),
                toml_str(&stop),
                toml_str(&abnormal_stop),
            );
            entries.push((
                "config",
                JsonValue::object(vec![
                    ("session_start", JsonValue::Str(session_start)),
                    ("subagent_start", JsonValue::Str(subagent_start)),
                    ("subagent_stop", JsonValue::Str(subagent_stop)),
                    ("stop", JsonValue::Str(stop)),
                    ("abnormal_stop", JsonValue::Str(abnormal_stop)),
                ]),
            ));
            entries.push(("toml", JsonValue::Str(toml)));
        }
        HostKind::Generic => {
            let run_cmd = format!("{qbin} run -- <cmd>");
            let select_c = format!("{qbin} select --host standalone --budget-bytes 2400 --json");
            let ingest_c =
                format!("{qbin} ingest --host standalone --from-log \"$EPISODE_LOG\" --json");
            let abnormal_c =
                format!("{qbin} ingest --host standalone --terminated-abnormally --json");
            let script = render_generic_script(bin, mem_harness_mode);
            entries.push((
                "config",
                JsonValue::object(vec![
                    ("run_command", JsonValue::Str(run_cmd)),
                    ("select_command", JsonValue::Str(select_c)),
                    ("ingest_command", JsonValue::Str(ingest_c)),
                    ("abnormal_ingest_command", JsonValue::Str(abnormal_c)),
                ]),
            ));
            entries.push(("script", JsonValue::Str(script)));
        }
    }

    if !mem_harness_mode {
        entries.push(("setup_hint", JsonValue::Str(standalone_hint(host, &qbin))));
        entries.push((
            "standalone_notes",
            JsonValue::Array(vec![
                JsonValue::Str(format!(
                    "Run `{qbin} init` once in your repo to create .praxis/ \
                     (auto-excluded in .git/info/exclude)."
                )),
                JsonValue::Str(
                    "Override store locations via PRAXIS_DIR (project) and PRAXIS_HOME (global)."
                        .into(),
                ),
            ]),
        ));
    }

    JsonValue::object(entries)
}

fn select_cmd(qbin: &str, host: &str, role: &str) -> String {
    format!("{qbin} select --host {host} --role {role} --budget-bytes 2400 --json")
}

fn stop_cmd(qbin: &str, host: &str, role: &str) -> String {
    format!(
        "if [ \"${{PRAXIS_TERMINATED_ABNORMALLY:-0}}\" = \"1\" ] \
         || [ \"${{PRAXIS_EXIT_CODE:-0}}\" != \"0\" ]; \
         then {qbin} ingest --host {host} --role {role} --terminated-abnormally --json; \
         else {qbin} ingest --host {host} --role {role} --from-siblings --json; fi"
    )
}

fn hook_entry(cmd: String) -> JsonValue {
    JsonValue::Array(vec![JsonValue::object(vec![
        ("matcher", JsonValue::Str(String::new())),
        (
            "hooks",
            JsonValue::Array(vec![JsonValue::object(vec![
                ("type", JsonValue::Str("command".into())),
                ("command", JsonValue::Str(cmd)),
            ])]),
        ),
    ])])
}

fn render_generic_script(bin: &str, mem_harness_mode: bool) -> String {
    let qbin = shell_quote(bin);
    let header = if mem_harness_mode {
        "#!/usr/bin/env sh\nset -eu\n".to_string()
    } else {
        format!("#!/usr/bin/env sh\nset -eu\n# Usage: {qbin} run -- <cmd> [args...]\n")
    };
    format!(
        concat!(
            "{header}",
            "PRAXIS_BIN={qbin}\n",
            "EPISODE_LOG=\"${{TMPDIR:-/tmp}}/praxis-episode-$$.log\"\n",
            "COMPLETED=0\n",
            "on_abort() {{\n",
            "  if [ \"$COMPLETED\" -eq 0 ]; then\n",
            "    \"$PRAXIS_BIN\" ingest --host standalone --terminated-abnormally ",
            "--json >/dev/null 2>&1 || true\n",
            "  fi\n",
            "  rm -f \"$EPISODE_LOG\"\n",
            "}}\n",
            "trap on_abort INT TERM HUP EXIT\n",
            "\"$PRAXIS_BIN\" select --host standalone --budget-bytes 2400 --json >/dev/null || true\n",
            "if \"$@\" >\"$EPISODE_LOG\" 2>&1; then\n",
            "  COMPLETED=1\n",
            "  \"$PRAXIS_BIN\" ingest --host standalone --from-log \"$EPISODE_LOG\" ",
            "--json >/dev/null || true\n",
            "else\n",
            "  RC=$?\n",
            "  COMPLETED=1\n",
            "  \"$PRAXIS_BIN\" ingest --host standalone --from-log \"$EPISODE_LOG\" ",
            "--terminated-abnormally --json >/dev/null 2>&1 || true\n",
            "  exit \"$RC\"\n",
            "fi\n",
        ),
        header = header,
        qbin = qbin,
    )
}

fn standalone_hint(host: HostKind, qbin: &str) -> String {
    match host {
        HostKind::Claude => format!(
            "Merge `config` into .claude/settings.json to wire SessionStart/SubagentStart/SubagentStop/Stop for `{qbin}`."
        ),
        HostKind::Agy => format!(
            "Merge `config` into .agents/hooks.json to wire SessionStart/SubagentStart/SubagentStop/Stop for `{qbin}`."
        ),
        HostKind::Grok => format!(
            "Append `toml` into .grok/hooks.toml (or your Grok Build hook config) to enable `{qbin}`."
        ),
        HostKind::Generic => format!(
            "Save `script` (chmod +x) or invoke `{qbin} run -- <cmd>` to wrap any CLI agent with abnormal-exit capture."
        ),
    }
}

fn normalize_bin(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "praxis"
    } else {
        trimmed
    }
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn toml_str(s: &str) -> String {
    JsonValue::Str(s.to_string()).to_json_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::toml;

    #[test]
    fn host_kind_roundtrip_and_invalid() {
        for kind in HostKind::ALL {
            assert_eq!(HostKind::parse(kind.as_str()).unwrap(), *kind);
            assert_eq!(
                HostKind::parse(&kind.as_str().to_uppercase()).unwrap(),
                *kind
            );
        }
        assert!(HostKind::parse("unknown-host").is_err());
    }

    #[test]
    fn render_claude_and_agy_hooks() {
        for (kind, target) in [
            (HostKind::Claude, ".claude/settings.json"),
            (HostKind::Agy, ".agents/hooks.json"),
        ] {
            let v = render_hook_config(kind, "praxis", false);
            assert_eq!(
                v.get("target_path").and_then(JsonValue::as_str),
                Some(target)
            );
            assert!(v.get("setup_hint").is_some());
            assert!(v.get("standalone_notes").is_some());
            let hooks = v.get("config").and_then(|c| c.get("hooks")).unwrap();
            for ev in ["SessionStart", "SubagentStart", "SubagentStop", "Stop"] {
                assert!(hooks.get(ev).is_some(), "missing {ev}");
            }
            let stop_json = hooks.get("Stop").unwrap().to_json_string();
            assert!(stop_json.contains("--terminated-abnormally"));
            assert!(stop_json.contains("ingest"));
            let start_json = hooks.get("SessionStart").unwrap().to_json_string();
            assert!(start_json.contains("select"));

            let mh = render_hook_config(kind, "/opt/bin/praxis", true);
            assert_eq!(
                mh.get("mode").and_then(JsonValue::as_str),
                Some("mem_harness")
            );
            assert!(mh.get("setup_hint").is_none());
            assert!(mh.get("standalone_notes").is_none());
        }
    }

    #[test]
    fn render_grok_and_generic_hooks() {
        let grok = render_hook_config(HostKind::Grok, "praxis", false);
        let toml_str_val = grok.get("toml").and_then(JsonValue::as_str).unwrap();
        let parsed = toml::parse(toml_str_val).unwrap();
        assert_eq!(
            toml::get_path(&parsed, "hooks.praxis.host").and_then(toml::TomlValue::as_str),
            Some("grok")
        );
        assert!(toml_str_val.contains("--terminated-abnormally"));

        let generic = render_hook_config(HostKind::Generic, "/my dir/praxis", false);
        let script = generic.get("script").and_then(JsonValue::as_str).unwrap();
        assert!(script.contains("trap on_abort"));
        assert!(script.contains("--terminated-abnormally"));
        assert!(script.contains("run -- <cmd>"));
        assert!(script.contains("'/my dir/praxis'"));

        let generic_mh = render_hook_config(HostKind::Generic, "", true);
        assert!(generic_mh.get("setup_hint").is_none());
        assert!(generic_mh.get("standalone_notes").is_none());
        let script_mh = generic_mh
            .get("script")
            .and_then(JsonValue::as_str)
            .unwrap();
        assert!(!script_mh.contains("# Usage:"));
        assert!(script_mh.contains("PRAXIS_BIN=praxis"));

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};
            let mut child = Command::new("sh")
                .arg("-n")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            assert!(child.wait().unwrap().success());
        }
    }
}
