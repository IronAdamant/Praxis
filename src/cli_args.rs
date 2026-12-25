//! Strict zero-dependency CLI argument parser for `praxis`.

use std::path::PathBuf;

use praxis::hooks::HostKind;
use praxis::promote::PromoteTarget;
use praxis::schema::{CanaryArm, ErrorCode, LessonKind, LessonState, PraxisError, RiskTier};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputMode {
    #[default]
    Json,
    Human,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleAction {
    List,
    Run,
    Add,
    Register,
    Verify,
    Export,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TombstoneAction {
    List,
    Add,
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Version,
    Help,
    Init,
    Ready,
    Select,
    Ingest,
    Distill,
    Evaluate,
    TestPlan,
    Oracle(OracleAction),
    Inspect,
    Stats,
    Promote,
    Revert,
    Approve,
    CandidatesImport,
    Lessons,
    Reject,
    Tombstone(TombstoneAction),
    Replay,
    Hook,
    Doctor,
    Run,
    ConstitutionEdit,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Opts {
    pub global: bool,
    pub dry_run: bool,
    pub shadow: bool,
    pub from_siblings: bool,
    pub terminated_abnormally: bool,
    pub clean_head_check: bool,
    pub allow_quarantined: bool,
    pub record: bool,
    pub include_canary: bool,
    pub files: Vec<String>,
    pub error_keys: Vec<String>,
    pub injected_lessons: Vec<String>,
    pub injected_oracles: Vec<String>,
    pub cmd: Vec<String>,
    pub role: Option<String>,
    pub model_id: Option<String>,
    pub provider: Option<String>,
    pub host: Option<String>,
    pub agent_id: Option<String>,
    pub task: String,
    pub id: Option<String>,
    pub episode_token: Option<String>,
    pub rationale: Option<String>,
    pub base: String,
    pub domain: Option<String>,
    pub summary: String,
    pub reason: String,
    pub bin: String,
    pub budget_bytes: Option<usize>,
    pub cohort_size: Option<u32>,
    pub risk_tier: Option<RiskTier>,
    pub canary_arm: Option<CanaryArm>,
    pub state: Option<LessonState>,
    pub target: Option<PromoteTarget>,
    pub kind: LessonKind,
    pub host_kind: Option<HostKind>,
    pub file: Option<PathBuf>,
    pub sig: Option<PathBuf>,
    pub allowed_signers: Option<PathBuf>,
    pub episode_file: Option<PathBuf>,
    pub from_log: Option<PathBuf>,
    pub attestation: Option<PathBuf>,
    pub submit_file: Option<PathBuf>,
    pub bundle: Option<PathBuf>,
    pub constitution: Option<PathBuf>,
    pub memory_dir: Option<PathBuf>,
    pub relatum_dir: Option<PathBuf>,
    pub markdown_file: Option<PathBuf>,
    pub heading: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub project_root: Option<PathBuf>,
    pub allow_home_root: bool,
    pub verbose: bool,
}

type Res<T> = Result<T, PraxisError>;
fn usage(m: impl Into<String>) -> PraxisError {
    PraxisError::new(ErrorCode::UsageError, m)
}
fn as_u<T>(r: Res<T>) -> Res<T> {
    r.map_err(|e| usage(e.message))
}
fn csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(Into::into)
        .collect()
}
fn pbool(f: &str, s: &str) -> Res<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(usage(format!("invalid boolean for {f}: '{s}'"))),
    }
}
fn pnum<T: std::str::FromStr>(f: &str, s: &str) -> Res<T> {
    s.trim()
        .parse::<T>()
        .map_err(|_| usage(format!("invalid integer for {f}: '{s}'")))
}

fn allowed_flags(cmd: Command) -> &'static str {
    match cmd {
        Command::Init => "--global",
        Command::Ready | Command::Stats | Command::Doctor | Command::Version | Command::Help => "",
        Command::Select => concat!(
            "--files --role --risk-tier --model-id --provider ",
            "--host --task --error-keys --budget-bytes --include-canary"
        ),
        Command::Ingest => concat!(
            "--episode-file --from-siblings --from-log --attestation ",
            "--terminated-abnormally --episode-token --injected-lessons ",
            "--injected-oracles --agent-id --role --model-id --provider ",
            "--host --files --canary-arm --risk-tier --shadow"
        ),
        Command::Distill => "--dry-run --submit-file",
        Command::Evaluate => "--dry-run --cohort-size --rationale --cohort-rationale",
        Command::TestPlan => "--base --files --risk-tier",
        Command::Oracle(_) => "--id --file --clean-head-check --allow-quarantined --record",
        Command::Inspect => "--state --id --limit --offset",
        Command::Promote => "--id --target --domain",
        Command::Revert => "--id --reason",
        Command::Approve => "--id",
        Command::CandidatesImport => "--memory-dir --relatum-dir --markdown --heading --dry-run",
        Command::Lessons => "--state",
        Command::Reject => "--id --reason",
        Command::Tombstone(_) => "--kind --error-keys --summary --reason",
        Command::Replay => "--bundle --constitution",
        Command::Hook => "--host --bin",
        Command::Run => "--files --role --model-id --provider --host --agent-id",
        Command::ConstitutionEdit => "--file --sig --global --allowed-signers",
    }
}

fn apply_flag(cmd: Command, o: &mut Opts, k: &str, v: Option<String>) -> Res<()> {
    if is_bool_flag(k) {
        if v.is_some() {
            return Err(usage(format!("{k} does not take a value")));
        }
        match k {
            "--global" => o.global = true,
            "--dry-run" => o.dry_run = true,
            "--shadow" => o.shadow = true,
            "--from-siblings" => o.from_siblings = true,
            "--terminated-abnormally" => o.terminated_abnormally = true,
            "--clean-head-check" => o.clean_head_check = true,
            "--allow-quarantined" => o.allow_quarantined = true,
            "--record" => o.record = true,
            "--allow-home-root" => o.allow_home_root = true,
            "--verbose" => o.verbose = true,
            _ => {}
        }
        return Ok(());
    }
    let val = v.ok_or_else(|| usage(format!("missing value for {k}")))?;
    match k {
        "--include-canary" => o.include_canary = pbool(k, &val)?,
        "--files" => o.files.extend(csv(&val)),
        "--error-keys" => o.error_keys.extend(csv(&val)),
        "--injected-lessons" => o.injected_lessons.extend(csv(&val)),
        "--injected-oracles" => o.injected_oracles.extend(csv(&val)),
        "--role" => o.role = Some(val),
        "--model-id" => o.model_id = Some(val),
        "--provider" => o.provider = Some(val),
        "--host" if cmd == Command::Hook => o.host_kind = Some(as_u(HostKind::parse(&val))?),
        "--host" => o.host = Some(val),
        "--agent-id" => o.agent_id = Some(val),
        "--task" => o.task = val,
        "--id" => o.id = Some(val),
        "--episode-token" => o.episode_token = Some(val),
        "--rationale" | "--cohort-rationale" => o.rationale = Some(val),
        "--base" => o.base = val,
        "--domain" => o.domain = Some(val),
        "--summary" => o.summary = val,
        "--reason" => o.reason = val,
        "--bin" => o.bin = val,
        "--budget-bytes" => o.budget_bytes = Some(pnum(k, &val)?),
        "--cohort-size" => o.cohort_size = Some(pnum(k, &val)?),
        "--risk-tier" => o.risk_tier = Some(as_u(RiskTier::parse(&val))?),
        "--canary-arm" => o.canary_arm = Some(as_u(CanaryArm::parse(&val))?),
        "--state" => o.state = Some(as_u(LessonState::parse(&val))?),
        "--target" => o.target = Some(PromoteTarget::parse(&val)?),
        "--kind" => o.kind = as_u(LessonKind::parse(&val))?,
        "--file" => o.file = Some(PathBuf::from(val)),
        "--sig" => o.sig = Some(PathBuf::from(val)),
        "--allowed-signers" => o.allowed_signers = Some(PathBuf::from(val)),
        "--episode-file" => o.episode_file = Some(PathBuf::from(val)),
        "--from-log" => o.from_log = Some(PathBuf::from(val)),
        "--attestation" => o.attestation = Some(PathBuf::from(val)),
        "--submit-file" => o.submit_file = Some(PathBuf::from(val)),
        "--bundle" => o.bundle = Some(PathBuf::from(val)),
        "--constitution" => o.constitution = Some(PathBuf::from(val)),
        "--memory-dir" => o.memory_dir = Some(PathBuf::from(val)),
        "--relatum-dir" => o.relatum_dir = Some(PathBuf::from(val)),
        "--markdown" => o.markdown_file = Some(PathBuf::from(val)),
        "--heading" => o.heading = Some(val),
        "--limit" => o.limit = Some(pnum(k, &val)?),
        "--offset" => o.offset = Some(pnum(k, &val)?),
        "--project-root" => o.project_root = Some(PathBuf::from(val)),
        _ => return Err(usage(format!("unknown flag '{k}'"))),
    }
    Ok(())
}

fn is_bool_flag(k: &str) -> bool {
    matches!(
        k,
        "--global"
            | "--dry-run"
            | "--shadow"
            | "--from-siblings"
            | "--terminated-abnormally"
            | "--clean-head-check"
            | "--allow-quarantined"
            | "--record"
            | "--allow-home-root"
            | "--verbose"
    )
}

pub fn parse_args(args: &[String]) -> Res<(OutputMode, Command, Opts)> {
    let (mut mode, mut i) = (OutputMode::Json, 0);
    while let Some(a) = args.get(i).map(String::as_str) {
        match a {
            "--json" => mode = OutputMode::Json,
            "--human" => mode = OutputMode::Human,
            "--version" | "-V" | "version" => return Ok((mode, Command::Version, Opts::default())),
            "--help" | "-h" | "help" => return Ok((mode, Command::Help, Opts::default())),
            _ => break,
        }
        i += 1;
    }
    let Some(sub) = args.get(i).map(String::as_str) else {
        return Err(usage("missing command (run `praxis --help`)"));
    };
    i += 1;
    let cmd = match sub {
        "init" => Command::Init,
        "ready" => Command::Ready,
        "select" => Command::Select,
        "ingest" => Command::Ingest,
        "distill" => Command::Distill,
        "evaluate" => Command::Evaluate,
        "test-plan" => Command::TestPlan,
        "inspect" => Command::Inspect,
        "stats" => Command::Stats,
        "promote" => Command::Promote,
        "revert" => Command::Revert,
        "approve" => Command::Approve,
        "lessons" => Command::Lessons,
        "reject" => Command::Reject,
        "candidates" => match args.get(i).map(String::as_str) {
            Some("--help" | "-h") => return Ok((mode, Command::Help, Opts::default())),
            Some("import") => (i += 1, Command::CandidatesImport).1,
            Some(x) => {
                return Err(usage(format!(
                    "invalid candidates action '{x}' (expected import)"
                )))
            }
            None => return Err(usage("candidates requires action: import")),
        },
        "replay" => Command::Replay,
        "hook" => Command::Hook,
        "doctor" => Command::Doctor,
        "run" => Command::Run,
        "constitution-edit" => Command::ConstitutionEdit,
        "oracle" => match args.get(i).map(String::as_str) {
            Some("--help" | "-h") => return Ok((mode, Command::Help, Opts::default())),
            Some("list") => (i += 1, Command::Oracle(OracleAction::List)).1,
            Some("run") => (i += 1, Command::Oracle(OracleAction::Run)).1,
            Some("add") => (i += 1, Command::Oracle(OracleAction::Add)).1,
            Some("register") => (i += 1, Command::Oracle(OracleAction::Register)).1,
            Some("verify") => (i += 1, Command::Oracle(OracleAction::Verify)).1,
            Some("export") => (i += 1, Command::Oracle(OracleAction::Export)).1,
            Some(x) => return Err(usage(format!("invalid oracle action '{x}'"))),
            None => {
                return Err(usage(
                    "oracle requires action: list|run|add|register|verify|export",
                ))
            }
        },
        "tombstone" => match args.get(i).map(String::as_str) {
            Some("--help" | "-h") => return Ok((mode, Command::Help, Opts::default())),
            Some("list") => (i += 1, Command::Tombstone(TombstoneAction::List)).1,
            Some("add") => (i += 1, Command::Tombstone(TombstoneAction::Add)).1,
            Some("check") => (i += 1, Command::Tombstone(TombstoneAction::Check)).1,
            Some(x) => return Err(usage(format!("invalid tombstone action '{x}'"))),
            None => return Err(usage("tombstone requires action: list|add|check")),
        },
        other => return Err(usage(format!("unknown command '{other}'"))),
    };
    let mut o = Opts {
        include_canary: true,
        base: "HEAD".into(),
        bin: "praxis".into(),
        ..Default::default()
    };
    let allow = allowed_flags(cmd);
    while let Some(raw) = args.get(i).map(String::as_str) {
        i += 1;
        if cmd == Command::Run && raw == "--" {
            o.cmd = args[i..].to_vec();
            break;
        }
        let (k, iv) = raw
            .starts_with("--")
            .then(|| raw.split_once('='))
            .flatten()
            .map_or((raw, None), |(a, b)| (a, Some(b)));
        match k {
            "--json" if iv.is_none() => mode = OutputMode::Json,
            "--human" if iv.is_none() => mode = OutputMode::Human,
            "--help" | "-h" if iv.is_none() => return Ok((mode, Command::Help, Opts::default())),
            p if matches!(cmd, Command::Oracle(_)) && !p.starts_with('-') && o.id.is_none() => {
                o.id = Some(p.into());
            }
            _ if allow.split_whitespace().any(|f| f == k)
                || matches!(k, "--project-root" | "--allow-home-root" | "--verbose") =>
            {
                let v = if is_bool_flag(k) {
                    iv.map(Into::into)
                } else {
                    match iv {
                        Some(s) => Some(s.into()),
                        None => {
                            let nxt = args.get(i).cloned();
                            if nxt.is_some() {
                                i += 1;
                            }
                            nxt
                        }
                    }
                };
                apply_flag(cmd, &mut o, k, v)?;
            }
            _ => return Err(usage(format!("unknown argument '{raw}'"))),
        }
    }
    match cmd {
        Command::Promote if o.id.is_none() => return Err(usage("promote requires --id <id>")),
        Command::Approve if o.id.is_none() => return Err(usage("approve requires --id <id>")),
        Command::Revert if o.id.is_none() || o.reason.is_empty() => {
            return Err(usage("revert requires --id <id> --reason <text>"));
        }
        Command::Reject if o.id.is_none() || o.reason.is_empty() => {
            return Err(usage("reject requires --id <id> --reason <text>"));
        }
        Command::CandidatesImport
            if o.memory_dir.is_none() && o.relatum_dir.is_none() && o.markdown_file.is_none() =>
        {
            return Err(usage(
                "candidates import requires --memory-dir, --relatum-dir, or --markdown + --heading",
            ));
        }
        Command::Replay if o.bundle.is_none() => {
            return Err(usage("replay requires --bundle <path>"))
        }
        Command::Hook if o.host_kind.is_none() => {
            return Err(usage("hook requires --host <claude|agy|grok|generic>"));
        }
        Command::Run if o.cmd.is_empty() => return Err(usage("run requires `-- <cmd...>`")),
        Command::ConstitutionEdit if o.file.is_none() || o.sig.is_none() => {
            return Err(usage(
                "constitution-edit requires --file <toml> --sig <sig>",
            ));
        }
        _ => {}
    }
    Ok((mode, cmd, o))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sv(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parse_all_commands_flags_and_errors() {
        assert_eq!(parse_args(&sv(&["--version"])).unwrap().1, Command::Version);
        assert_eq!(parse_args(&sv(&["-V"])).unwrap().1, Command::Version);
        assert_eq!(parse_args(&sv(&["version"])).unwrap().1, Command::Version);
        assert_eq!(parse_args(&sv(&["--help"])).unwrap().1, Command::Help);
        let (m, c, o) = parse_args(&sv(&["init", "--global", "--human"])).unwrap();
        assert_eq!((m, c, o.global), (OutputMode::Human, Command::Init, true));
        let (m, c, o) = parse_args(&sv(&[
            "select",
            "--files=a.rs,b.rs",
            "--risk-tier",
            "R2",
            "--include-canary=false",
            "--budget-bytes",
            "1500",
            "--host",
            "claude",
            "--json",
        ]))
        .unwrap();
        assert_eq!(
            (
                m,
                c,
                o.files.len(),
                o.risk_tier,
                o.include_canary,
                o.budget_bytes
            ),
            (
                OutputMode::Json,
                Command::Select,
                2,
                Some(RiskTier::R2),
                false,
                Some(1500)
            )
        );
        let (_, c, o) = parse_args(&sv(&[
            "ingest",
            "--terminated-abnormally",
            "--episode-token",
            "ep_1",
            "--injected-lessons",
            "lsn_a,lsn_b",
            "--shadow",
            "--canary-arm",
            "treatment",
        ]))
        .unwrap();
        assert!(
            c == Command::Ingest
                && o.terminated_abnormally
                && o.shadow
                && o.injected_lessons.len() == 2
                && o.canary_arm == Some(CanaryArm::Treatment)
        );
        let (_, c, o) =
            parse_args(&sv(&["run", "--role", "builder", "--", "echo", "--help"])).unwrap();
        assert_eq!((c, o.cmd), (Command::Run, sv(&["echo", "--help"])));
        for bad in [
            &[][..],
            &["bogus"],
            &["init", "--files", "a.rs"],
            &["promote"],
            &["revert", "--id", "lsn_1"],
            &["replay"],
            &["hook"],
            &["run", "--role", "main"],
            &["oracle", "bad"],
            &["tombstone", "bad"],
            &["constitution-edit", "--file", "a"],
        ] {
            assert_eq!(
                parse_args(&sv(bad)).unwrap_err().code,
                ErrorCode::UsageError,
                "for {bad:?}"
            );
        }
    }
}
