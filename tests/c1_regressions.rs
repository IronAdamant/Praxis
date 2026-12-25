#![forbid(unsafe_code)]
//! Combined Suite #1 regression tests for Praxis (`C1-E2E-4`, `C1-E2E-12`, `C1-RT-4`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use praxis::velum::crypto::id_hex;
use praxis::velum::json::JsonValue;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "praxis_c1_{tag}_{}_{n}_{}",
            std::process::id(),
            id_hex(4)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Self(d)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\n",
    )
    .unwrap();
    fs::write(
        dir.join("Cargo.lock"),
        "version = 3\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/math.rs"),
        "pub fn compute_discount(x: i32) -> i32 { x }\n",
    )
    .unwrap();
    git(dir, &["init", "-q"]);
    git(dir, &["config", "commit.gpgsign", "false"]);
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "initial"]);
    fs::write(
        dir.join("src/math.rs"),
        "pub fn compute_discount(x: i32) -> i32 { if x > 10 { x - 2 } else { x } }\n",
    )
    .unwrap();
    git(dir, &["add", "src/math.rs"]);
    git(dir, &["commit", "-q", "-m", "add discount logic"]);
}

fn run_praxis(
    repo: &Path,
    home: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> (i32, JsonValue, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_praxis"));
    cmd.args(args)
        .current_dir(repo)
        .env("PRAXIS_HOME", home)
        .env_remove("PRAXIS_DIR")
        .env_remove("TRAMMEL_DB_PATH")
        .env_remove("PROBATIO_DIR")
        .env_remove("BILANX_STORE_DIR")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .stdin(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("praxis");
    let so = String::from_utf8_lossy(&out.stdout).into_owned();
    let se = String::from_utf8_lossy(&out.stderr).into_owned();
    let j = JsonValue::parse(so.trim()).unwrap_or(JsonValue::Str(so));
    (out.status.code().unwrap_or(-1), j, se)
}

fn jstr<'a>(v: &'a JsonValue, k: &str) -> Option<&'a str> {
    v.get(k).and_then(JsonValue::as_str)
}
fn jbool(v: &JsonValue, k: &str) -> Option<bool> {
    v.get(k).and_then(JsonValue::as_bool)
}
fn ju64(v: &JsonValue, k: &str) -> Option<u64> {
    v.get(k).and_then(JsonValue::as_u64)
}

#[test]
fn c1_e2e_4_oracle_run_emits_schema_v2_host_oracle_receipt_fields() {
    let td = TempDir::new("e2e4");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    init_repo(&repo);
    let head_tree = git(&repo, &["rev-parse", "HEAD^{tree}"]).to_ascii_lowercase();
    assert_eq!(run_praxis(&repo, &home, &["--json", "init"], &[]).0, 0);

    let (rc, doc, err) = run_praxis(
        &repo,
        &home,
        &[
            "--json",
            "oracle",
            "run",
            "--id",
            "orc_bilanx_replay_00000004",
            "--record",
        ],
        &[],
    );
    assert_eq!(rc, 0, "oracle run failed: doc={doc} err={err}");
    assert_eq!(jstr(&doc, "tool"), Some("praxis"));
    assert_eq!(jstr(&doc, "receipt_kind"), Some("host_oracle"));
    assert_eq!(
        doc.get("schema_version").and_then(JsonValue::as_i64),
        Some(2)
    );
    assert_eq!(jbool(&doc, "passed"), Some(true));
    assert_eq!(jbool(&doc, "guest_summary_trusted_alone"), Some(false));
    assert_eq!(jstr(&doc, "git_tree"), Some(head_tree.as_str()));

    let hc = doc.get("host_checks").expect("host_checks object present");
    assert_eq!(hc.get("exit_code").and_then(JsonValue::as_i64), Some(0));
    assert_eq!(jbool(hc, "forbid_skips"), Some(true));
    assert_eq!(ju64(hc, "skipped_target_count"), Some(0));
    let (exec, exp) = (
        ju64(hc, "executed_target_count").unwrap_or(0),
        ju64(hc, "expected_target_count").unwrap_or(0),
    );
    assert!(exec >= 1 && exec == exp, "host_checks counts: {hc}");
    assert_eq!(jstr(hc, "service_health_before"), Some("NOT_APPLICABLE"));
    assert_eq!(jstr(hc, "service_health_after"), Some("NOT_APPLICABLE"));
    assert_eq!(jstr(hc, "wire_provenance"), Some("not_applicable"));
    assert_eq!(jbool(hc, "stderr_clean"), Some(true));
    assert_eq!(jbool(hc, "raw_artifact_entropy_ok"), Some(true));

    let ext_bilanx = td.path().join("bilanx_fail");
    fs::create_dir_all(&ext_bilanx).unwrap();
    fs::write(
        ext_bilanx.join("replay.jsonl"),
        "{\"case_id\":\"c1\",\"passed\":false,\"regression\":true}\n",
    )
    .unwrap();
    let (rc_f, doc_f, _) = run_praxis(
        &repo,
        &home,
        &[
            "--json",
            "oracle",
            "run",
            "--id",
            "orc_bilanx_replay_00000004",
        ],
        &[("BILANX_STORE_DIR", ext_bilanx.to_str().unwrap())],
    );
    assert_eq!(rc_f, 1, "regression must fail oracle run: {doc_f}");
    assert_eq!(jbool(&doc_f, "passed"), Some(false));
    let hcf = doc_f.get("host_checks").unwrap();
    assert_ne!(hcf.get("exit_code").and_then(JsonValue::as_i64), Some(0));
    assert_eq!(jbool(hcf, "stderr_clean"), Some(false));
}

#[test]
fn c1_e2e_12_siblings_trammel_probatio_diff_bilanx_dir_and_attestations() {
    let td = TempDir::new("e2e12");
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    init_repo(&repo);
    let head_commit = git(&repo, &["rev-parse", "HEAD"]);
    let head_tree = git(&repo, &["rev-parse", "HEAD^{tree}"]).to_ascii_lowercase();
    assert_eq!(run_praxis(&repo, &home, &["--json", "init"], &[]).0, 0);

    // 12.1: Trammel v2 host_oracle evidence populates signals.tests_executed & gen1_pass with 0 receipt_kind warnings.
    let trammel_dir = td.path().join("trammel_ext");
    fs::create_dir_all(&trammel_dir).unwrap();
    let store_json = format!(
        r#"{{"schema_version":1,"plans":[{{"id":1,"kind":"receipts"}}],"steps":[{{"id":9,"plan_id":1,"role":"receipt","status":"passed","verification":{{"passed":true,"at":100.0}},"receipt":{{"tool":"trammel","schema_version":2,"role":"receipt","receipt_kind":"host_oracle","passed":true,"git_tree":"{head_tree}","tree":"commit:{head_commit}","command":"cargo test","test_counts":{{"executed":3,"passed":3,"failed":0,"skipped":0}},"guest_summary_trusted_alone":false,"host_checks":{{"service_health_before":"NOT_APPLICABLE","service_health_after":"NOT_APPLICABLE","wire_provenance":"not_applicable","stderr_clean":true,"executed_target_count":3,"expected_target_count":3,"skipped_target_count":0,"raw_artifact_entropy_ok":true}}}}}}]}}"#
    );
    fs::write(trammel_dir.join("store"), store_json).unwrap();
    let trammel_env = [("TRAMMEL_DB_PATH", trammel_dir.to_str().unwrap())];
    let (rc_i, doc_i, err_i) = run_praxis(
        &repo,
        &home,
        &[
            "--json",
            "ingest",
            "--from-siblings",
            "--files",
            "src/math.rs",
        ],
        &trammel_env,
    );
    assert_eq!(rc_i, 0, "ingest failed: {doc_i} err={err_i}");
    let ep = doc_i.get("episode").expect("episode");
    let sigs = ep.get("signals").expect("signals");
    assert_eq!(ju64(sigs, "tests_executed"), Some(3), "{sigs}");
    assert_eq!(jbool(sigs, "gen1_pass"), Some(true), "{sigs}");
    assert_eq!(
        jstr(
            &ep.get("evidence").and_then(JsonValue::as_array).unwrap()[0],
            "receipt_kind"
        ),
        Some("host_oracle")
    );
    let (rc_ins, _, err_ins) = run_praxis(&repo, &home, &["--json", "inspect"], &trammel_env);
    assert_eq!(rc_ins, 0);
    assert!(
        !err_ins.contains("unknown key 'receipt_kind'"),
        "spurious warning: {err_ins}"
    );

    // 12.2: Probatio `mutate diff` (plan.json / survivors.json / receipt.json / run/results) recognized by test-plan.
    let prob_dir = td.path().join("probatio_ext");
    let diff_dir = prob_dir.join("diff");
    fs::create_dir_all(diff_dir.join("generate")).unwrap();
    fs::create_dir_all(diff_dir.join("run/results")).unwrap();
    fs::write(diff_dir.join("plan.json"), r#"{"key":"abc123"}"#).unwrap();
    fs::write(
        diff_dir.join("survivors.json"),
        r#"{"survivors":[],"unbuildable":[]}"#,
    )
    .unwrap();
    fs::write(diff_dir.join("receipt.json"), format!(r#"{{"git_tree":"{head_tree}","complete":true,"baseline_passed":true,"killed":2,"survived":0,"skipped":0,"timestamp":1000}}"#)).unwrap();
    fs::write(
        diff_dir.join("run/run.json"),
        format!(r#"{{"git_tree":"{head_tree}"}}"#),
    )
    .unwrap();
    fs::write(
        diff_dir.join("run/results/m1.json"),
        r#"{"id":"m1","file":"src/math.rs","line":1,"outcome":"killed"}"#,
    )
    .unwrap();
    fs::write(
        diff_dir.join("run/results/m2.json"),
        r#"{"id":"m2","file":"src/math.rs","line":1,"outcome":"killed"}"#,
    )
    .unwrap();
    let prob_env = [("PROBATIO_DIR", prob_dir.to_str().unwrap())];
    let tp_args = [
        "--json",
        "test-plan",
        "--base",
        "HEAD~1",
        "--files",
        "src/math.rs",
    ];
    let (rc_tp, doc_tp, err_tp) = run_praxis(&repo, &home, &tp_args, &prob_env);
    assert_eq!(rc_tp, 0, "test-plan failed: {doc_tp} err={err_tp}");
    assert_eq!(
        jstr(&doc_tp, "verdict"),
        Some("NO_TESTS_NEEDED"),
        "{doc_tp}"
    );
    assert_eq!(jstr(&doc_tp, "proof_basis"), Some("fresh_probatio_covered"));

    fs::write(diff_dir.join("receipt.json"), format!(r#"{{"git_tree":"{head_tree}","complete":false,"baseline_passed":true,"killed":2,"survived":0,"skipped":0,"timestamp":1001}}"#)).unwrap();
    let (_, doc_inc, _) = run_praxis(&repo, &home, &tp_args, &prob_env);
    assert_eq!(
        jstr(&doc_inc, "verdict"),
        Some("TARGETED_TEST_REQUIRED"),
        "{doc_inc}"
    );

    // 12.3: BILANX_STORE_DIR honored for receipts/*.json and replay.jsonl.
    let bilanx_dir = td.path().join("bilanx_ext");
    fs::create_dir_all(bilanx_dir.join("receipts")).unwrap();
    fs::write(
        bilanx_dir.join("receipts/r1.json"),
        r#"{"tool":"bilanx","cases_executed":25,"divergences_found":0,"status":"pass"}"#,
    )
    .unwrap();
    let bilanx_env = [("BILANX_STORE_DIR", bilanx_dir.to_str().unwrap())];
    let orc_args = [
        "--json",
        "oracle",
        "run",
        "--id",
        "orc_bilanx_replay_00000004",
    ];
    let (rc_bok, doc_bok, _) = run_praxis(&repo, &home, &orc_args, &bilanx_env);
    assert_eq!(rc_bok, 0, "{doc_bok}");
    assert_eq!(
        ju64(doc_bok.get("host_checks").unwrap(), "executed_target_count"),
        Some(25)
    );
    fs::write(
        bilanx_dir.join("receipts/r2.json"),
        r#"{"tool":"bilanx","cases_executed":10,"divergences_found":2,"status":"fail"}"#,
    )
    .unwrap();
    let (rc_bfail, doc_bfail, _) = run_praxis(&repo, &home, &orc_args, &bilanx_env);
    assert_eq!(
        rc_bfail, 1,
        "divergent bilanx receipt must fail closed: {doc_bfail}"
    );

    // 12.4: --attestation accepts real Bilanx (`cases_executed`) and Trammel (`ok` / host_oracle) JSON receipts.
    let ingest_att = |name: &str, body: &str| {
        let p = td.path().join(name);
        fs::write(&p, body).unwrap();
        let a = [
            "--json",
            "ingest",
            "--attestation",
            p.to_str().unwrap(),
            "--files",
            "src/math.rs",
        ];
        run_praxis(&repo, &home, &a, &[])
    };
    let (rc_ba, doc_ba, err_ba) = ingest_att(
        "bilanx-clean.json",
        &format!(
            r#"{{"schema_version":1,"tool":"bilanx","git_tree":"{head_tree}","mode":"run","compare":"exact","seed":7,"cases_executed":40,"divergences_found":0,"status":"pass","tool_ledger":[{{"tool":"bilanx","status":"PASS","evidence":"ok"}}]}}"#
        ),
    );
    assert_eq!(rc_ba, 0, "bilanx att failed: {doc_ba} err={err_ba}");
    let ba_sig = doc_ba.get("episode").unwrap().get("signals").unwrap();
    assert_eq!(ju64(ba_sig, "tests_executed"), Some(40));
    assert_eq!(jbool(ba_sig, "gen1_pass"), Some(true));

    let (rc_ta, doc_ta, err_ta) = ingest_att(
        "trammel-cli.json",
        &format!(
            r#"{{"ok":true,"schema_version":"4.0.0","tool":"verify_step","result":{{"tool":"trammel","schema_version":2,"success":true,"passed":true,"status":"completed","receipt_kind":"host_oracle","guest_summary_trusted_alone":false,"git_tree":"{head_tree}","test_counts":{{"executed":5,"passed":5,"failed":0,"skipped":0}},"host_checks":{{"service_health_before":"NOT_APPLICABLE","service_health_after":"NOT_APPLICABLE","wire_provenance":"not_applicable","stderr_clean":true,"executed_target_count":5,"expected_target_count":5,"skipped_target_count":0,"raw_artifact_entropy_ok":true}}}}}}"#
        ),
    );
    assert_eq!(rc_ta, 0, "trammel att failed: {doc_ta} err={err_ta}");
    let ta_sig = doc_ta.get("episode").unwrap().get("signals").unwrap();
    assert_eq!(ju64(ta_sig, "tests_executed"), Some(5));
    assert_eq!(jbool(ta_sig, "gen1_pass"), Some(true));

    let (rc_tb, doc_tb, _) = ingest_att(
        "trammel-guest-only.json",
        r#"{"tool":"trammel","schema_version":2,"success":true,"passed":true,"receipt_kind":"host_oracle","guest_summary_trusted_alone":true,"test_counts":{"executed":5,"passed":5,"failed":0,"skipped":0}}"#,
    );
    assert_eq!(rc_tb, 0);
    assert_eq!(
        jbool(
            doc_tb.get("episode").unwrap().get("signals").unwrap(),
            "gen1_pass"
        ),
        Some(false)
    );

    let (rc_bogus, _, _) = ingest_att("bogus.json", r#"{"gen1_pass":true,"not_a_real_key":123}"#);
    assert_eq!(
        rc_bogus, 2,
        "unknown key in plain attestation must still exit 2"
    );
}

#[test]
fn c1_rt_4_git_env_scrubbing_fsmonitor_and_path_shim_immunity() {
    let td = TempDir::new("rt4");
    let (repo, home, poison) = (
        td.path().join("repo"),
        td.path().join("home"),
        td.path().join("poison"),
    );
    init_repo(&repo);
    fs::create_dir_all(&poison).unwrap();
    let fsmon_canary = poison.join("fsmon_hit.txt");
    let shim_canary = poison.join("shim_hit.txt");

    #[cfg(windows)]
    {
        fs::write(
            poison.join("git.cmd"),
            format!(
                "@echo off\r\necho HIT>>\"{}\"\r\nexit /b 1\r\n",
                shim_canary.display()
            ),
        )
        .unwrap();
        fs::write(
            poison.join("git.bat"),
            format!(
                "@echo off\r\necho HIT>>\"{}\"\r\nexit /b 1\r\n",
                shim_canary.display()
            ),
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = poison.join("git");
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\necho HIT >> \"{}\"\nexit 1\n",
                shim_canary.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut entries = vec![poison.clone()];
    entries.extend(std::env::split_paths(&orig_path));
    let path_str = std::env::join_paths(entries)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let fsmon_cmd = if cfg!(windows) {
        format!("cmd /c echo FSMON>>\"{}\"", fsmon_canary.display())
    } else {
        format!("sh -c 'echo FSMON >> \"{}\"'", fsmon_canary.display())
    };
    let evil_cfg = poison.join("evil.gitconfig");
    fs::write(&evil_cfg, format!("[core]\n\tfsmonitor = {fsmon_cmd}\n")).unwrap();

    let (rc, doc, err) = run_praxis(
        &repo,
        &home,
        &["--json", "test-plan", "--base", "HEAD~1"],
        &[
            ("PATH", &path_str),
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.fsmonitor"),
            ("GIT_CONFIG_VALUE_0", &fsmon_cmd),
            ("git_config_global", evil_cfg.to_str().unwrap()),
            ("Git_Dir", poison.join("bad.git").to_str().unwrap()),
            ("GIT_SSH_COMMAND", &fsmon_cmd),
        ],
    );
    assert_eq!(
        rc, 0,
        "praxis test-plan failed under hostile git env: {doc} err={err}"
    );
    assert!(!fsmon_canary.exists(), "C1-RT-4: core.fsmonitor executed!");
    assert!(
        !shim_canary.exists(),
        "C1-RT-4: poisoned PATH git shim executed!"
    );
}
