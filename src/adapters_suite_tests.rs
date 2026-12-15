use super::*;
use crate::velum::crypto::random_hex;

fn write_fixture(base: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let path = base.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn status_of(snap: &SuiteSnapshot, tool: &str) -> ToolStatus {
    snap.tool_ledger
        .iter()
        .find(|r| r.tool == tool)
        .unwrap()
        .status
}

#[test]
fn readonly_non_creation_all_siblings_and_honest_states() {
    let base = std::env::temp_dir().join(format!("praxis_s_{}", random_hex(8)));
    let (dir, ext) = (base.join("repo"), base.join("ext"));
    fs::create_dir_all(&dir).unwrap();

    let empty = collect_suite_snapshot_with_env(&dir, None, |_| None);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    assert_eq!(empty.tool_ledger.len(), 11);
    assert!(empty.tool_ledger.iter().all(|r| r.status != Pass));

    let tree = "0123456789abcdef0123456789abcdef01234567";
    write_fixture(
        &dir,
        ".probatio/run/run.json",
        format!(r#"{{"git_tree":"{tree}","total":2}}"#),
    );
    write_fixture(
        &dir,
        ".probatio/run/results/m1.json",
        r#"{"outcome":"killed"}"#,
    );
    write_fixture(
        &dir,
        ".probatio/run/results/m2.json",
        r#"{"outcome":"survived","file":"src/a.rs","line":9}"#,
    );
    write_fixture(
        &dir,
        ".chisel/store",
        r##"{
            "magic": "chisel-store",
            "version": 1,
            "risk_tier": "R2",
            "suppressions": ["#[ignore]"],
            "failure_classes": ["mutation_survivor"],
            "test_edges": {
                "table": 1,
                "cols": ["code_id", "test_id"],
                "dict": [true, true],
                "strings": ["src/a.rs:f", "tests/a.rs::t1"],
                "rows": [[0, 1]]
            }
        }"##,
    );
    write_fixture(
        &dir,
        ".chisel/shards/sub/store",
        r#"{
            "magic": "chisel-store",
            "version": 1,
            "test_edges": [{"code_id": "src/b.rs", "test_id": "tests/b.rs::t2"}]
        }"#,
    );
    write_fixture(&dir, ".trammel/store", r#"{"schema_version":1}"#);
    write_fixture(
        &dir,
        ".trammel/journal",
        concat!(
            r#"{"schema_version":1,"causal_fix_verified":true,"failure_capsules":["#,
            r#"{"causal_fact":"lock","forbidden_dead_end":"skip","guardrail":"retry","#,
            r#""error_key":"e1","file_glob":"src/*.rs"}]}"#,
        ),
    );
    write_fixture(
        &dir,
        ".adsertio/findings.json",
        r#"{
            "findings": [
                {"severity": "P1", "status": "verified"},
                {"severity": "P2", "status": "refuted"}
            ]
        }"#,
    );
    write_fixture(
        &dir,
        ".libellus/ledger.json",
        r#"{"tokens_in":2000,"tokens_out":200}"#,
    );
    write_fixture(
        &dir,
        ".atlas/diff_impact.json",
        r#"{"god_node_growth":true}"#,
    );
    write_fixture(
        &dir,
        ".wikifier/report.json",
        r#"{"modularity_violations":2}"#,
    );
    write_fixture(
        &dir,
        ".coordinationhub/report.json",
        r#"{"seam_defects":1}"#,
    );
    write_fixture(
        &dir,
        ".stele-context/trails.json",
        r#"{
            "trails": [{
                "status": "dead_end",
                "causal_fact": "wrong sym",
                "error_key": "sym",
                "file_glob": "src/*"
            }]
        }"#,
    );

    let snap = collect_suite_snapshot_with_env(&dir, Some(tree), |_| None);
    let pr = snap.probatio.as_ref().unwrap();
    let ch = snap.chisel.as_ref().unwrap();
    assert_eq!(
        (pr.killed, pr.survived, pr.total, pr.complete),
        (1, 1, 2, true)
    );
    assert_eq!(status_of(&snap, "probatio"), Fail);
    assert_eq!(pr.survivor_locations, vec!["src/a.rs:9".to_string()]);
    assert_eq!(ch.risk_tier, Some(RiskTier::R2));
    assert_eq!((ch.suppressions, ch.mapped_tests.len()), (1, 2));
    assert_eq!(snap.failure_capsules.len(), 2);

    let mut sig = EpisodeSignals {
        suppressions_added: 2,
        ..Default::default()
    };
    apply_suite_patch(&mut sig, &snap.signals_patch);
    assert!(sig.causal_fix_verified);
    assert!(sig.god_node_growth);
    assert_eq!(sig.suppressions_added, 2);
    assert_eq!(sig.critic_confirmed_p1, 1);
    assert_eq!(sig.critic_precision, Some(0.5));
    assert_eq!(sig.mutation_kill_rate, Some(0.5));
    assert_eq!(sig.modularity_violations, 2);
    assert_eq!(sig.seam_defects, 1);
    assert_eq!(sig.prefill_to_decode, Some(10.0));

    write_fixture(&ext, "store", b"SQLite format 3\0legacy");
    write_fixture(&ext, "legacy.db", b"SQLite format 3\0old");
    write_fixture(&ext, "findings.json", r#"{"critic_confirmed_p0":9}"#);
    let (db, f40) = (ext.join("legacy.db"), "f".repeat(40));
    let m = BTreeMap::from([("CHISEL_STORAGE_DIR", &ext), ("TRAMMEL_DB_PATH", &db)]);
    let s2 = collect_suite_snapshot_with_env(&dir, Some(&f40), |k| m.get(k).cloned().cloned());
    assert_eq!(status_of(&s2, "chisel"), UnsupportedEnv);
    assert_eq!(status_of(&s2, "trammel"), UnsupportedEnv);
    assert_eq!(status_of(&s2, "probatio"), NotRun);
    assert_eq!(s2.signals_patch.mutation_killed, None);

    let _ = fs::remove_file(dir.join(".probatio/run/run.json"));
    #[cfg(unix)]
    {
        let _ = fs::remove_dir_all(dir.join(".adsertio"));
        std::os::unix::fs::symlink(&ext, dir.join(".adsertio")).unwrap();
    }
    let s3 = collect_suite_snapshot_with_env(&dir, Some(tree), |_| None);
    assert_eq!(status_of(&s3, "probatio"), NotRun);
    assert_eq!(s3.signals_patch.mutation_killed, None);
    assert_eq!(probe_bin("stele-context"), "stele");
    assert_eq!(probe_bin("coordinationhub"), "hub");
    #[cfg(unix)]
    {
        assert_eq!(status_of(&s3, "adsertio"), Fail);
        assert_eq!(s3.signals_patch.critic_confirmed_p0, None);
    }

    let _ = fs::remove_dir_all(&base);
}
