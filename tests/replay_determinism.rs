#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use praxis::constitution::Constitution;
use praxis::fitness::evaluate_gates;
use praxis::oracle::builtin_oracle_packs;
use praxis::replay::replay_jsonl;
use praxis::schema::{
    lesson_tombstone_hash, Episode, Lesson, LessonKind, LessonState, RiskTier, Transferability,
};
use praxis::select::{select_packet, SelectRequest};
use praxis::velum::crypto::random_hex;
use praxis::velum::json::JsonValue;
use praxis::velum::unicode::tombstone_canonical;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "praxis-replay-{tag}-{}-{n}-{}",
            std::process::id(),
            random_hex(4)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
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

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_conformance_vectors() -> JsonValue {
    let path = manifest_dir().join("conformance").join("vectors.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    JsonValue::parse(&raw).expect("conformance/vectors.json must be valid RFC 8259 JSON")
}

fn jstr<'a>(v: &'a JsonValue, k: &str) -> &'a str {
    v.get(k)
        .and_then(JsonValue::as_str)
        .unwrap_or_else(|| panic!("missing string field '{k}'"))
}

fn jbool(v: &JsonValue, k: &str) -> bool {
    v.get(k)
        .and_then(JsonValue::as_bool)
        .unwrap_or_else(|| panic!("missing bool field '{k}'"))
}

fn ju64(v: &JsonValue, k: &str) -> u64 {
    v.get(k)
        .and_then(JsonValue::as_u64)
        .unwrap_or_else(|| panic!("missing u64 field '{k}'"))
}

fn jstrs(v: &JsonValue, k: &str) -> Vec<String> {
    v.get(k)
        .and_then(JsonValue::as_array)
        .unwrap_or_else(|| panic!("missing array field '{k}'"))
        .iter()
        .map(|item| item.as_str().expect("string array item").to_string())
        .collect()
}

fn run_praxis_replay(cwd: &Path, home: &Path, bundle: &Path) -> (String, JsonValue) {
    let out = Command::new(env!("CARGO_BIN_EXE_praxis"))
        .args(["replay", "--bundle"])
        .arg(bundle)
        .arg("--json")
        .current_dir(cwd)
        .env("PRAXIS_HOME", home)
        .env_remove("PRAXIS_DIR")
        .env_remove("MEM_HARNESS")
        .env_remove("MEM_HARNESS_DATA_DIR")
        .output()
        .expect("spawn praxis replay");
    assert!(
        out.status.success(),
        "praxis replay failed (code {:?}): stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("UTF-8 stdout");
    let parsed = JsonValue::parse(stdout.trim()).expect("valid JSON stdout from praxis replay");
    (stdout, parsed)
}

#[test]
fn conformance_vectors_tombstones_5gates_and_replay() {
    let doc = load_conformance_vectors();
    assert_eq!(ju64(&doc, "schema_version"), 1);

    // 1. Tombstone NFKC + 23-range invisible + fixpoint-casefold + leading-whitespace vectors
    let tomb_vecs = doc
        .get("tombstone_vectors")
        .and_then(JsonValue::as_array)
        .expect("tombstone_vectors array");
    assert!(
        tomb_vecs.len() >= 5,
        "expected >= 5 tombstone conformance vectors"
    );
    let mut seen_hashes = BTreeSet::new();
    for vec_case in tomb_vecs {
        let name = jstr(vec_case, "name");
        let kind = LessonKind::parse(jstr(vec_case, "kind")).expect("valid LessonKind");
        let exp_canon = jstr(vec_case, "expected_canonical_summary");
        let exp_hash = jstr(vec_case, "expected_hash");
        assert!(
            seen_hashes.insert(exp_hash.to_string()),
            "duplicate expected tombstone hash for {name}"
        );
        let variants = vec_case
            .get("variants")
            .and_then(JsonValue::as_array)
            .expect("variants array");
        assert!(variants.len() >= 3, "{name}: expected >= 3 variants");
        for (idx, var) in variants.iter().enumerate() {
            let error_keys = jstrs(var, "error_keys");
            let summary = jstr(var, "summary");
            let actual_canon = tombstone_canonical(summary);
            assert_eq!(
                actual_canon, exp_canon,
                "tombstone_canonical mismatch in {name}[{idx}]"
            );
            let actual_hash = lesson_tombstone_hash(kind, &error_keys, summary);
            assert_eq!(
                actual_hash, exp_hash,
                "lesson_tombstone_hash mismatch in {name}[{idx}]"
            );
        }
    }

    // 2. Deterministic conjunctive 5-gate promotion pass/fail vectors
    let con = Constitution::default();
    let gate_vecs = doc
        .get("gate_vectors")
        .and_then(JsonValue::as_array)
        .expect("gate_vectors array");
    assert!(
        gate_vecs.len() >= 5,
        "expected >= 5 conjunctive gate vectors"
    );
    for vec_case in gate_vecs {
        let name = jstr(vec_case, "name");
        let lesson = Lesson::from_json(vec_case.get("lesson").unwrap()).expect("parse lesson");
        let baseline: Vec<Episode> = vec_case
            .get("baseline")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .map(|e| Episode::from_json(e).expect("parse baseline episode"))
            .collect();
        let cohort: Vec<Episode> = vec_case
            .get("cohort")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .map(|e| Episode::from_json(e).expect("parse cohort episode"))
            .collect();
        let b_refs: Vec<&Episode> = baseline.iter().collect();
        let c_refs: Vec<&Episode> = cohort.iter().collect();
        let eval = evaluate_gates(&lesson, &con, &c_refs, &b_refs);
        let exp = vec_case.get("expected").expect("expected gate object");
        assert_eq!(
            eval.gate1_yield,
            jbool(exp, "gate1_yield"),
            "{name}: gate1_yield"
        );
        assert_eq!(
            eval.gate2_mutation,
            jbool(exp, "gate2_mutation"),
            "{name}: gate2_mutation"
        );
        assert_eq!(
            eval.gate3_stability,
            jbool(exp, "gate3_stability"),
            "{name}: gate3_stability"
        );
        assert_eq!(
            eval.gate4_structure,
            jbool(exp, "gate4_structure"),
            "{name}: gate4_structure"
        );
        assert_eq!(
            eval.gate5_tokens,
            jbool(exp, "gate5_tokens"),
            "{name}: gate5_tokens"
        );
        assert_eq!(eval.all_pass, jbool(exp, "all_pass"), "{name}: all_pass");
    }

    // 3. Deterministic offline JSONL replay bundle vector (LF + CRLF parity)
    let replay_vecs = doc
        .get("replay_vectors")
        .and_then(JsonValue::as_array)
        .expect("replay_vectors array");
    assert!(!replay_vecs.is_empty(), "expected >= 1 replay vector");
    for vec_case in replay_vecs {
        let name = jstr(vec_case, "name");
        let lines = jstrs(vec_case, "bundle_lines");
        let lf_bundle = format!("{}\n", lines.join("\n"));
        let crlf_bundle = lf_bundle.replace('\n', "\r\n");

        let rep_lf = replay_jsonl(&lf_bundle, &con).expect("replay LF");
        let rep_crlf = replay_jsonl(&crlf_bundle, &con).expect("replay CRLF");
        assert_eq!(rep_lf, rep_crlf, "{name}: LF vs CRLF replay diverged");

        let exp = vec_case.get("expected").expect("expected replay object");
        assert_eq!(
            rep_lf.state_hash,
            jstr(exp, "state_hash"),
            "{name}: state_hash mismatch"
        );
        assert_eq!(
            rep_lf.transitions.len() as u64,
            ju64(exp, "transition_count"),
            "{name}: transition_count mismatch"
        );

        let exp_kpis = exp.get("kpis").expect("expected kpis");
        assert_eq!(rep_lf.kpis.episodes as u64, ju64(exp_kpis, "episodes"));
        assert_eq!(
            rep_lf.kpis.redundant_tests_avoided,
            ju64(exp_kpis, "redundant_tests_avoided")
        );
        assert_eq!(rep_lf.kpis.ratified as u64, ju64(exp_kpis, "ratified"));
        assert_eq!(rep_lf.kpis.graduated as u64, ju64(exp_kpis, "graduated"));
        assert_eq!(rep_lf.kpis.reverted as u64, ju64(exp_kpis, "reverted"));
        assert_eq!(rep_lf.kpis.tombstoned as u64, ju64(exp_kpis, "tombstoned"));
        assert_eq!(
            rep_lf.kpis.stale_anchors as u64,
            ju64(exp_kpis, "stale_anchors")
        );
        let exp_rate = exp_kpis
            .get("gen1_pass_rate")
            .and_then(JsonValue::as_f64)
            .expect("gen1_pass_rate");
        assert!((rep_lf.kpis.gen1_pass_rate - exp_rate).abs() < 1e-9);

        let exp_ls = exp
            .get("lesson_stamps")
            .and_then(JsonValue::as_object)
            .expect("lesson_stamps object");
        assert_eq!(rep_lf.lesson_stamps.len(), exp_ls.len());
        for (id, st) in exp_ls {
            assert_eq!(
                rep_lf.lesson_stamps.get(id).map(String::as_str),
                st.as_str(),
                "{name}: lesson stamp mismatch for {id}"
            );
        }

        let exp_os = exp
            .get("oracle_stamps")
            .and_then(JsonValue::as_object)
            .expect("oracle_stamps object");
        assert_eq!(rep_lf.oracle_stamps.len(), exp_os.len());
        for (id, st) in exp_os {
            assert_eq!(
                rep_lf.oracle_stamps.get(id).map(String::as_str),
                st.as_str(),
                "{name}: oracle stamp mismatch for {id}"
            );
        }
    }
}

#[test]
fn live_cli_replay_10x_and_crlf_bit_identical() {
    let doc = load_conformance_vectors();
    let vec0 = &doc.get("replay_vectors").unwrap().as_array().unwrap()[0];
    let lines = jstrs(vec0, "bundle_lines");
    let exp = vec0.get("expected").unwrap();
    let exp_hash = jstr(exp, "state_hash");

    let td = TempDir::new("cli-10x");
    let repo = td.path().join("untouched_repo");
    let home = td.path().join("home");
    fs::create_dir_all(&repo).unwrap();

    let lf_path = td.path().join("bundle_lf.jsonl");
    let crlf_path = td.path().join("bundle_crlf.jsonl");
    let lf_body = format!("{}\n", lines.join("\n"));
    let crlf_body = lf_body.replace('\n', "\r\n");
    fs::write(&lf_path, lf_body.as_bytes()).unwrap();
    fs::write(&crlf_path, crlf_body.as_bytes()).unwrap();

    let t0 = Instant::now();
    let mut first_stdout: Option<String> = None;
    for run_idx in 0..10 {
        let (stdout, parsed) = run_praxis_replay(&repo, &home, &lf_path);
        assert_eq!(
            jstr(&parsed, "state_hash"),
            exp_hash,
            "run {run_idx} state_hash mismatch"
        );
        assert_eq!(parsed.get("lesson_stamps"), exp.get("lesson_stamps"));
        assert_eq!(parsed.get("oracle_stamps"), exp.get("oracle_stamps"));
        if let Some(prev) = &first_stdout {
            assert_eq!(
                &stdout, prev,
                "run {run_idx} diverged from run 0 (not bit-identical)"
            );
        } else {
            first_stdout = Some(stdout);
        }
    }
    let ten_x_elapsed = t0.elapsed();

    // CRLF bundle produces 100% bit-identical stdout, state_hash, and stamps
    let (crlf_stdout, crlf_parsed) = run_praxis_replay(&repo, &home, &crlf_path);
    assert_eq!(
        crlf_stdout,
        first_stdout.unwrap(),
        "CRLF replay output was not bit-identical to LF replay output"
    );
    assert_eq!(jstr(&crlf_parsed, "state_hash"), exp_hash);
    println!(
        "praxis replay 10x total={:?} (avg={:?}/run), state_hash={exp_hash}",
        ten_x_elapsed,
        ten_x_elapsed / 10
    );

    // #153 read-side non-creation guarantee on untouched repo
    assert!(
        !repo.join(".praxis").exists() && !home.exists(),
        "praxis replay violated #153 by creating store directories"
    );
}

#[test]
fn select_packet_50_lessons_median_under_5ms() {
    let con = Constitution::default();
    let oracles = builtin_oracle_packs();
    let mut lessons = Vec::with_capacity(50);
    for i in 0..50usize {
        let state = match i {
            48 => LessonState::Canary,
            49 => LessonState::Graduated,
            _ => LessonState::Ratified,
        };
        let transfer = if i % 3 == 0 {
            Transferability::ModelHeuristic
        } else {
            Transferability::CodebaseFact
        };
        let glob = if i % 2 == 0 {
            "src/*store*.rs"
        } else {
            "src/*.rs"
        };
        let mut l = Lesson {
            id: format!("lsn_bench_{i:02}"),
            version: 1,
            is_current: true,
            kind: LessonKind::Heuristic,
            transferability: transfer,
            scope: "repo:bench".into(),
            state,
            summary: format!("Guard invariant #{i} for atomic store writes."),
            body: format!("Ensure handle release and fsync ordering before rename step {i}."),
            ..Default::default()
        };
        l.match_spec.languages = vec!["rust".into()];
        l.match_spec.path_globs = vec![glob.into()];
        l.match_spec.risk_tiers = vec![RiskTier::R0, RiskTier::R1, RiskTier::R2];
        l.match_spec.roles = vec!["builder".into()];
        l.match_spec.error_keys = vec![format!("os_error_{}", i % 5)];
        l.match_spec.use_for = vec!["atomic file writes".into()];
        if i % 7 == 0 {
            l.match_spec.do_not_use_for = vec!["docs formatting".into()];
        }
        l.provenance.authored_by_model = "gemini-4-neon".into();
        l.provenance.validated_on_models = vec!["gemini-4-neon".into()];
        l.telemetry.last_lift_score = Some(((i % 10) as f64) * 0.05);
        if state == LessonState::Graduated {
            l.graduated_oracle_id = Some(oracles[0].id.clone());
        }
        l.stamp = l.compute_stamp();
        lessons.push(l);
    }

    let req = SelectRequest {
        repo_root: None,
        files: vec!["src/store.rs".into()],
        role: "builder".into(),
        risk_tier: RiskTier::R1,
        provider: "google".into(),
        model_id: "gemini-4-neon".into(),
        task: "harden atomic file writes".into(),
        error_keys: vec!["os_error_0".into()],
        budget_bytes: Some(2400),
        include_canary: true,
        episode_seq: 10,
    };

    let mut timings = Vec::with_capacity(51);
    let mut baseline_ids: Option<(Vec<String>, Vec<String>)> = None;
    for _ in 0..51 {
        let t0 = Instant::now();
        let resp = select_packet(&lessons, &oracles, &con, &req, None);
        timings.push(t0.elapsed());

        assert!(resp.lessons.len() <= con.budget.max_lessons_per_select + 1);
        assert!(resp.oracles.len() <= con.budget.max_oracles_per_select);
        assert!(resp.brief_bytes <= 2400);
        let l_ids: Vec<String> = resp.lessons.iter().map(|l| l.id.clone()).collect();
        let o_ids: Vec<String> = resp.oracles.iter().map(|o| o.id.clone()).collect();
        if let Some((ref el, ref eo)) = baseline_ids {
            assert_eq!(
                (&l_ids, &o_ids),
                (el, eo),
                "select_packet non-deterministic"
            );
        } else {
            baseline_ids = Some((l_ids, o_ids));
        }
    }

    timings.sort();
    let median = timings[timings.len() / 2];
    println!(
        "select_packet(50 lessons, 51 runs): min={:?} median={:?} max={:?}",
        timings[0],
        median,
        timings[timings.len() - 1]
    );
    assert!(
        median < Duration::from_millis(5),
        "select_packet median latency {:?} exceeded 5ms budget (min={:?}, max={:?})",
        median,
        timings[0],
        timings[timings.len() - 1]
    );
}

#[test]
fn cross_os_corpus_replay_parity_if_present() {
    let fixtures = manifest_dir().join("fixtures");
    let bundle_path = fixtures.join("macos_replay_bundle.jsonl");
    let expected_path = fixtures.join("macos_replay_expected.json");
    if !bundle_path.is_file() || !expected_path.is_file() {
        return;
    }

    let raw_bundle = fs::read_to_string(&bundle_path).expect("read macos_replay_bundle.jsonl");
    let raw_expected = fs::read_to_string(&expected_path).expect("read macos_replay_expected.json");
    let expected = JsonValue::parse(&raw_expected).expect("parse macos_replay_expected.json");

    let con = Constitution::default();
    let rep_lf = replay_jsonl(&raw_bundle, &con).expect("replay corpus bundle");
    let crlf_bundle = raw_bundle.replace("\r\n", "\n").replace('\n', "\r\n");
    let rep_crlf = replay_jsonl(&crlf_bundle, &con).expect("replay CRLF corpus bundle");
    assert_eq!(rep_lf, rep_crlf, "corpus LF vs CRLF parity mismatch");

    let exp_hash = jstr(&expected, "state_hash");
    assert_eq!(rep_lf.state_hash, exp_hash, "corpus state_hash mismatch");

    if let Some(exp_ls) = expected.get("lesson_stamps").and_then(JsonValue::as_object) {
        assert_eq!(rep_lf.lesson_stamps.len(), exp_ls.len());
        for (id, st) in exp_ls {
            assert_eq!(
                rep_lf.lesson_stamps.get(id).map(String::as_str),
                st.as_str(),
                "corpus lesson stamp mismatch for {id}"
            );
        }
    }
    if let Some(exp_os) = expected.get("oracle_stamps").and_then(JsonValue::as_object) {
        assert_eq!(rep_lf.oracle_stamps.len(), exp_os.len());
        for (id, st) in exp_os {
            assert_eq!(
                rep_lf.oracle_stamps.get(id).map(String::as_str),
                st.as_str(),
                "corpus oracle stamp mismatch for {id}"
            );
        }
    }

    let td = TempDir::new("corpus-cli");
    let home = td.path().join("home");
    let (_, cli_json) = run_praxis_replay(td.path(), &home, &bundle_path);
    assert_eq!(
        jstr(&cli_json, "state_hash"),
        exp_hash,
        "live CLI corpus state_hash mismatch"
    );
    if let Some(exp_ls) = expected.get("lesson_stamps") {
        assert_eq!(cli_json.get("lesson_stamps"), Some(exp_ls));
    }
    if let Some(exp_os) = expected.get("oracle_stamps") {
        assert_eq!(cli_json.get("oracle_stamps"), Some(exp_os));
    }
}
