//! Idea 1.7 (Law G6 Oracle Hygiene) & Idea 1.8 (Law G8 Orthogonal Authorship).
//!
//! First principles:
//! - Law G6: Raw-text `grep`/`rg`/regex positive structural checks over source
//!   code are brittle to comments, strings, and formatting. Flag them unless
//!   the oracle uses AST/code-only tooling (`chisel check-presence --mode
//!   code-only`, `ast-grep`, or a compiler AST/linter).
//! - Law G8: Bespoke oracles promoted to `active` must carry orthogonal
//!   authorship (`author_agent != gate_author != red_team_verifier`) after
//!   Unicode NFKC + invisible-stripping + prefix canonicalization so the
//!   producer never grades or red-teams its own verification gate.

use crate::schema::{OracleKind, OraclePack};
use crate::velum::json::JsonValue;
use crate::velum::unicode::{is_invisible, tombstone_canonical};

#[path = "oracle_hygiene_scan.rs"]
#[forbid(unsafe_code)]
mod scan;
use scan::{
    is_env_assign, snippet_uses_raw_text_search, split_shell_segments,
    strip_unquoted_shell_comments,
};

const CODE_EXTS: &str = concat!(
    ".rs .py .pyi .ts .tsx .mts .cts .js .jsx .mjs .cjs .go .java ",
    ".c .cc .cpp .cxx .h .hpp .cs .rb .kt .kts .swift .php .zig .scala .ex .exs .sh .bash .ps1 .sql"
);
const CODE_DIRS: &str = concat!(
    "src lib crates pkg cmd app internal packages modules tests test spec ",
    "bin scripts services core server client web api backend frontend include components"
);
const NON_CODE_EXTS: &str =
    ".md .markdown .mdx .txt .rst .adoc .json .toml .yaml .yml .lock .log .csv";

/// Result of Law G6 oracle hygiene validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HygieneReport {
    pub ok: bool,
    pub law: &'static str,
    pub violations: Vec<String>,
}

impl HygieneReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("ok", JsonValue::Bool(self.ok)),
            ("law", JsonValue::Str(self.law.into())),
            (
                "violations",
                JsonValue::Array(
                    self.violations
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Result of Law G8 orthogonal authorship validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorshipReport {
    pub ok: bool,
    pub author_agent: Option<String>,
    pub gate_author: Option<String>,
    pub red_team_verifier: Option<String>,
    pub violations: Vec<String>,
}

impl AuthorshipReport {
    pub fn to_json(&self) -> JsonValue {
        let opt = |v: &Option<String>| v.clone().map_or(JsonValue::Null, JsonValue::Str);
        JsonValue::object(vec![
            ("ok", JsonValue::Bool(self.ok)),
            ("author_agent", opt(&self.author_agent)),
            ("gate_author", opt(&self.gate_author)),
            ("red_team_verifier", opt(&self.red_team_verifier)),
            (
                "violations",
                JsonValue::Array(
                    self.violations
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Effective probe type aligned with `oracle::run_oracle` dispatch.
fn effective_probe_type(pack: &OraclePack) -> &str {
    pack.spec
        .get("probe_type")
        .and_then(JsonValue::as_str)
        .unwrap_or(match pack.kind {
            OracleKind::ProbatioFaultPack => "probatio_fault_pack",
            OracleKind::ChiselGuard => "chisel_always_run",
            OracleKind::CommandProbe => "command_probe",
            OracleKind::ContractVector => "path_confinement_probe",
            OracleKind::BuiltinInvariant => "unknown",
        })
}

/// Built-in probes that do not perform raw-text positive structural source regex checks.
fn is_exempt_builtin_probe(pack: &OraclePack) -> bool {
    if pack.spec.get("oracle_cmd").is_some() || pack.spec.get("self_test_cmd").is_some() {
        return false;
    }
    matches!(
        effective_probe_type(pack),
        "cargo_zero_deps"
            | "diff_suppression_scan"
            | "path_confinement_probe"
            | "probatio_fault_pack"
            | "chisel_always_run"
            | "bilanx_replay"
    )
}

/// True when `pack` is a non-exempt bespoke command-executing oracle
/// (`CommandProbe`, `command_probe`, `readonly_fs_diff`, or declares
/// `oracle_cmd`/`self_test_cmd`/`commands`/`binary`).
pub fn is_bespoke_command_oracle(pack: &OraclePack) -> bool {
    if is_exempt_builtin_probe(pack) {
        return false;
    }
    let pt = effective_probe_type(pack);
    pack.kind == OracleKind::CommandProbe
        || matches!(pt, "command_probe" | "readonly_fs_diff")
        || pack.spec.get("oracle_cmd").is_some()
        || pack.spec.get("self_test_cmd").is_some()
        || pack.spec.get("commands").is_some()
        || pack.spec.get("binary").is_some()
}

/// Validate an [`OraclePack`] against Law G6 (no raw-text grep/rg/regex
/// positive structural checks over source code without AST/code-only tooling).
pub fn validate_oracle_hygiene(pack: &OraclePack) -> HygieneReport {
    if is_exempt_builtin_probe(pack) {
        return HygieneReport {
            ok: true,
            law: "G6",
            violations: Vec::new(),
        };
    }

    let mut snippets = Vec::new();
    collect_command_strings(&pack.spec, &mut snippets);
    let clean_snippets: Vec<String> = snippets
        .iter()
        .map(|s| strip_unquoted_shell_comments(&s.to_ascii_lowercase()))
        .collect();
    let joined = clean_snippets.join("\n");
    let targets_source = targets_source_code(pack, &clean_snippets, &joined);

    let mut violations = Vec::new();
    if targets_source {
        let mut raw_snippet_found = false;
        let mut any_sanctioned = false;
        let mut all_sanctioned = !clean_snippets.is_empty();
        for low in &clean_snippets {
            if snippet_uses_raw_text_search(low) {
                raw_snippet_found = true;
            }
            let parts = split_shell_segments(low, false);
            let mut snip_sanctioned = false;
            for part in parts {
                if uses_sanctioned_ast_tool(&part) {
                    snip_sanctioned = true;
                    any_sanctioned = true;
                }
            }
            if !snip_sanctioned {
                all_sanctioned = false;
            }
        }
        let spec_level_raw = has_spec_level_raw_regex(&pack.spec);
        if raw_snippet_found || (spec_level_raw && !(any_sanctioned && all_sanctioned)) {
            violations.push(
                "Law G6 violation: oracle uses raw-text grep/rg/regex positive structural checks over source code; replace with `chisel check-presence --mode code-only`, `ast-grep`, or a compiler AST/linter".into(),
            );
        }
    }

    HygieneReport {
        ok: violations.is_empty(),
        law: "G6",
        violations,
    }
}

fn format_argv_for_scan(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|p| {
            let needs_quote = p.contains(';')
                || p.contains('|')
                || p.contains('&')
                || p.contains('\n')
                || p.contains(' ');
            if needs_quote && !p.starts_with('"') && !p.starts_with('\'') {
                let esc = p.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{esc}\"")
            } else {
                (*p).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Collect executable command strings from `spec` (excluding pattern-only metadata fields
/// like `regex` / `pattern` so sanctioned AST tools with auxiliary `regex` metadata pass P-P2-11).
fn collect_command_strings(spec: &JsonValue, out: &mut Vec<String>) {
    let binary = spec
        .get("binary")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut saw_commands = false;

    for key in ["command", "script", "check_cmd"] {
        if let Some(s) = spec.get(key).and_then(JsonValue::as_str) {
            if !s.trim().is_empty() {
                out.push(s.to_string());
            }
        }
    }
    for key in ["commands", "oracle_cmd", "self_test_cmd"] {
        match spec.get(key) {
            Some(JsonValue::Str(s)) if !s.trim().is_empty() => {
                if key == "commands" {
                    saw_commands = true;
                    match binary {
                        Some(b) => out.push(format!("{b} {s}")),
                        None => out.push(s.clone()),
                    }
                } else {
                    out.push(s.clone());
                }
            }
            Some(JsonValue::Array(arr)) => {
                if key != "commands" && !arr.iter().any(|v| matches!(v, JsonValue::Array(_))) {
                    let joined: Vec<&str> = arr.iter().filter_map(JsonValue::as_str).collect();
                    if !joined.is_empty() {
                        out.push(format_argv_for_scan(&joined));
                    }
                    continue;
                }
                for item in arr {
                    match item {
                        JsonValue::Str(s) if !s.trim().is_empty() => {
                            if key == "commands" {
                                saw_commands = true;
                                match binary {
                                    Some(b) => out.push(format!("{b} {s}")),
                                    None => out.push(s.clone()),
                                }
                            } else {
                                out.push(s.clone());
                            }
                        }
                        JsonValue::Array(sub) => {
                            let joined: Vec<&str> =
                                sub.iter().filter_map(JsonValue::as_str).collect();
                            if !joined.is_empty() {
                                if key == "commands" {
                                    saw_commands = true;
                                }
                                out.push(format_argv_for_scan(&joined));
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(b) = binary.filter(|_| !saw_commands) {
        out.push(b.to_string());
    }
}

fn is_code_dir_token(raw: &str) -> bool {
    let low = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'))
        .replace('\\', "/");
    let low = low.trim_start_matches("./").trim_end_matches('/');
    CODE_DIRS.split(' ').any(|dir| {
        low == dir
            || low.starts_with(&format!("{dir}/"))
            || low.contains(&format!("/{dir}/"))
            || low.ends_with(&format!("/{dir}"))
    })
}

fn is_non_code_target(raw: &str) -> bool {
    let low = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'))
        .replace('\\', "/");
    let low = low.trim_start_matches("./").trim_end_matches('/');
    low == "docs"
        || low.starts_with("docs/")
        || low.contains("/docs/")
        || NON_CODE_EXTS.split(' ').any(|ext| low.ends_with(ext))
}

fn is_repo_wide_scope(raw: &str) -> bool {
    let low = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .replace('\\', "/");
    if matches!(
        low.as_str(),
        "**" | "*" | "." | "./" | "**/*" | "./**" | "./*"
    ) || is_code_dir_token(&low)
    {
        return true;
    }
    low.strip_prefix("**/")
        .is_some_and(|rest| !NON_CODE_EXTS.split(' ').any(|ext| rest.ends_with(ext)))
}

fn targets_source_code(pack: &OraclePack, clean_snippets: &[String], joined_lower: &str) -> bool {
    if !pack.match_spec.languages.is_empty() {
        return true;
    }
    let has_code_glob = pack.match_spec.path_globs.iter().any(|g| {
        let low = g.replace('\\', "/").to_ascii_lowercase();
        is_repo_wide_scope(&low) || CODE_EXTS.split(' ').any(|ext| low.contains(ext))
    });
    if has_code_glob {
        return true;
    }
    let tokens: Vec<&str> = clean_snippets
        .iter()
        .flat_map(|s| s.split_whitespace())
        .collect();
    if tokens.iter().any(|t| is_repo_wide_scope(t))
        || CODE_EXTS.split(' ').any(|tok| joined_lower.contains(tok))
        || CODE_DIRS
            .split(' ')
            .any(|d| joined_lower.contains(&format!("{d}/")))
        || pack.spec.get("regex").is_some()
        || pack.spec.get("grep_pattern").is_some()
        || pack.spec.get("regex_pattern").is_some()
    {
        return true;
    }
    // P-P2-4: default bespoke non-doc command probes with empty `path_globs` to source-targeting
    // unless every path-like target in the command is explicitly a documentation/non-code file.
    pack.match_spec.path_globs.is_empty()
        && is_bespoke_command_oracle(pack)
        && !tokens.iter().any(|t| is_non_code_target(t))
}

/// True when the segment's executable is a sanctioned AST/code-only tool (P-P2-11 fixed).
pub(super) fn is_sanctioned_ast_binary(segment_lower: &str) -> bool {
    let mut words = segment_lower
        .split_whitespace()
        .skip_while(|w| is_env_assign(w));
    let Some(first_raw) = words.next() else {
        return false;
    };
    let trimmed = first_raw.trim_matches(|c| c == '"' || c == '\'');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let first = base.strip_suffix(".exe").unwrap_or(base);
    let second = words.next().unwrap_or("");
    if first == "chisel"
        && segment_lower.contains("check-presence")
        && (segment_lower.contains("--mode code-only")
            || segment_lower.contains("--mode=code-only"))
    {
        return true;
    }
    (first == "cargo" && second == "clippy")
        || (first == "go" && second == "vet")
        || matches!(
            first,
            "ast-grep"
                | "sg"
                | "rustc"
                | "eslint"
                | "ruff"
                | "mypy"
                | "pyright"
                | "tsc"
                | "clang-tidy"
                | "semgrep"
        )
}

fn uses_sanctioned_ast_tool(segment_lower: &str) -> bool {
    is_sanctioned_ast_binary(segment_lower)
        || segment_lower.contains("tree-sitter")
        || segment_lower.contains("syn::parse")
}

fn has_spec_level_raw_regex(spec: &JsonValue) -> bool {
    if spec.get("grep_pattern").is_some()
        || spec.get("regex_pattern").is_some()
        || spec.get("regex").is_some()
    {
        return true;
    }
    spec.get("probe_type")
        .and_then(JsonValue::as_str)
        .is_some_and(|pt| {
            let l = pt.to_ascii_lowercase();
            l.contains("regex") || l.contains("grep")
        })
}

/// Canonicalize an authorship identity via NFKC, invisible stripping, fixpoint casefold,
/// and whitespace collapse (`velum::unicode::tombstone_canonical`), then strip leading
/// identity prefixes (`@`, `agent:`, `user:`, `human:`, `person:`, `bot:`).
fn canonicalize_author_id(raw: &str) -> String {
    let mut s = tombstone_canonical(raw);
    loop {
        let t = s.trim();
        let next = t
            .strip_prefix('@')
            .or_else(|| t.strip_prefix("agent:"))
            .or_else(|| t.strip_prefix("user:"))
            .or_else(|| t.strip_prefix("human:"))
            .or_else(|| t.strip_prefix("person:"))
            .or_else(|| t.strip_prefix("bot:"));
        match next {
            Some(rest) => s = rest.trim().to_string(),
            None => return t.to_string(),
        }
    }
}

/// Validate orthogonal authorship (`author_agent`, `gate_author`, `red_team_verifier`)
/// requiring pairwise distinct `Producer != Gate Author != Hostile Red-Teamer`.
pub fn validate_orthogonal_authorship(
    pack: &OraclePack,
    require_complete: bool,
) -> AuthorshipReport {
    let src = pack.spec.get("authorship").unwrap_or(&pack.spec);
    let read_role = |primary: &str, alias: Option<&str>| -> Option<String> {
        let from = |k: &str| {
            src.get(k)
                .or_else(|| pack.spec.get(k))
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        from(primary).or_else(|| alias.and_then(from))
    };

    let author_agent = read_role("author_agent", Some("producer_agent"));
    let gate_author = read_role("gate_author", None);
    let red_team_verifier = read_role("red_team_verifier", Some("hostile_red_teamer"));

    let mut violations = Vec::new();
    let any_present =
        author_agent.is_some() || gate_author.is_some() || red_team_verifier.is_some();

    if require_complete || any_present {
        if author_agent.is_none() {
            violations.push("missing orthogonal authorship field: author_agent".into());
        }
        if gate_author.is_none() {
            violations.push("missing orthogonal authorship field: gate_author".into());
        }
        if red_team_verifier.is_none() {
            violations.push("missing orthogonal authorship field: red_team_verifier".into());
        }
    }

    let check_role = |role_name: &str,
                      val: &Option<String>,
                      out: &mut Vec<String>|
     -> Option<String> {
        let raw = val.as_deref()?;
        if raw.chars().any(|ch| is_invisible(ch) || ch.is_control()) {
            out.push(format!(
                "Law G8 violation: {role_name} contains disallowed invisible or control Unicode characters"
            ));
        }
        let canon = canonicalize_author_id(raw);
        if canon.is_empty() {
            out.push(format!(
                "Law G8 violation: {role_name} is empty after canonicalization"
            ));
            return None;
        }
        Some(canon)
    };

    let norm_a = check_role("author_agent", &author_agent, &mut violations);
    let norm_g = check_role("gate_author", &gate_author, &mut violations);
    let norm_r = check_role("red_team_verifier", &red_team_verifier, &mut violations);

    if let (Some(a), Some(g)) = (&norm_a, &norm_g) {
        if a == g {
            violations.push(format!(
                "Law G8 violation: author_agent ({a:?}) must differ from gate_author ({g:?})"
            ));
        }
    }
    if let (Some(a), Some(r)) = (&norm_a, &norm_r) {
        if a == r {
            violations.push(format!(
                "Law G8 violation: author_agent ({a:?}) must differ from red_team_verifier ({r:?})"
            ));
        }
    }
    if let (Some(g), Some(r)) = (&norm_g, &norm_r) {
        if g == r {
            violations.push(format!(
                "Law G8 violation: gate_author ({g:?}) must differ from red_team_verifier ({r:?})"
            ));
        }
    }

    AuthorshipReport {
        ok: violations.is_empty(),
        author_agent,
        gate_author,
        red_team_verifier,
        violations,
    }
}
