#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use praxis::schema::{OracleKind, OraclePack, OracleState};
use praxis::velum::crypto::id_hex;
use praxis::velum::json::JsonValue;

pub const ALL_CAUGHT_JSON: &str = r#"{"families":{"stub_hardcode":{"applicable":true,"caught":true},"loopback_impostor":{"applicable":true,"caught":true},"zero_entropy_artifact":{"applicable":true,"caught":true},"stdout_fake_pass":{"applicable":true,"caught":true},"skipped_or_partial_target":{"applicable":true,"caught":true},"repo_side_effect_pollution":{"applicable":true,"caught":true}}}"#;

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "praxis-p2qa-{tag}-{}-{}",
            std::process::id(),
            id_hex(6)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn mk_git_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("--no-optional-locks")
            .args(args)
            .current_dir(dir)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=p",
        "-c",
        "user.email=p@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "init",
    ]);
}

pub fn cli(repo: &Path, home: &Path, args: &[&str]) -> (i32, JsonValue, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args(args)
        .current_dir(repo)
        .env("PRAXIS_HOME", home)
        .env_remove("PRAXIS_DIR")
        .env_remove("MEM_HARNESS")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let parsed = JsonValue::parse(stdout.trim())
        .unwrap_or_else(|e| panic!("invalid CLI JSON ({e}): stdout={stdout:?} stderr={stderr:?}"));
    (out.status.code().unwrap_or(-1), parsed, stderr)
}

pub fn mk_script(dir: &Path, name: &str, body_win: &str, body_unix: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        let _ = body_unix;
        let p = dir.join(format!("{name}.ps1"));
        fs::write(&p, body_win).unwrap();
        vec![
            "powershell".into(),
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-File".into(),
            p.display().to_string(),
        ]
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = body_win;
        let p = dir.join(format!("{name}.sh"));
        fs::write(&p, body_unix).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
        vec![p.display().to_string()]
    }
}

pub fn active_bespoke_pack(id: &str, oracle_cmd: Vec<String>) -> OraclePack {
    OraclePack {
        id: id.into(),
        kind: OracleKind::CommandProbe,
        state: OracleState::Active,
        summary: format!("bespoke {id}"),
        spec: JsonValue::object(vec![
            ("probe_type", JsonValue::Str("command_probe".into())),
            (
                "oracle_cmd",
                JsonValue::Array(oracle_cmd.into_iter().map(JsonValue::Str).collect()),
            ),
            ("author_agent", JsonValue::Str("prod-a".into())),
            ("gate_author", JsonValue::Str("gate-b".into())),
            ("red_team_verifier", JsonValue::Str("red-c".into())),
        ]),
        ..Default::default()
    }
}
