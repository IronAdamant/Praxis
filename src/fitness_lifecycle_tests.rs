use super::*;
use crate::schema::{EvidenceRef, ModelStats, OraclePack};
use crate::velum::json::JsonValue;
use std::process::Command;

fn ep(q: u64, m: &str, arm: &str, l: Option<&str>, p: bool) -> Episode {
    let inj = l.map_or(String::new(), |id| {
        format!(r#"{{"id":"{id}","version":1,"state_at_inject":"canary"}}"#)
    });
    let tree = format!("{q:040x}");
    let j = format!(
        r#"{{"id":"ep_{q}","seq":{q},"timestamp_ms":{},"project_id":"p1","role":"builder","model_id":"{m}","canary_arm":"{arm}","git_head_tree":"{tree}","risk_tier":"R1","touched_files":["src/a.rs"],"injected_lessons":[{inj}],"signals":{{"gen1_pass":{p},"tests_executed":10,"denominator_honest":true,"mutation_kill_rate":0.9,"prefill_to_decode":10.0}}}}"#,
        q * 1000
    );
    let mut e = Episode::from_json(&JsonValue::parse(&j).unwrap()).unwrap();
    e.evidence.push(EvidenceRef {
        tool: "trammel".into(),
        pointer: format!("trammel:store#plan-1/step-{q}"),
        tree,
        passed: p,
        tests: 10,
        command: "cargo test".into(),
        ..Default::default()
    });
    e
}

fn lsn(id: &str, state: LessonState, s: &str) -> Lesson {
    Lesson {
        id: id.into(),
        scope: "repo:p1".into(),
        state,
        version: 1,
        summary: s.into(),
        ..Default::default()
    }
}

#[test]
fn floors_slots_isolation_graduation_quarantine_drift_and_pruning() {
    let (c, def, mut st) = (
        Constitution::default(),
        EvaluateOptions::default(),
        StoreState::new(),
    );
    let ev = |st: &mut StoreState, r: Option<&Path>, o: &EvaluateOptions| {
        let rep = evaluate_lifecycle(st, &c, r, o);
        rep.records.iter().for_each(|x| st.apply(x));
        rep
    };
    (1..=5).for_each(|i| {
        st.apply(&WalRecord::append_episode(ep(
            i,
            "g4",
            "none",
            None,
            i <= 3,
        )))
    });
    let (mut lc, mut lh) = (lsn("lc", Candidate, "Fix"), lsn("lh", Candidate, "Style"));
    (lc.provenance.causal_proof_count, lh.transferability) = (1, Transferability::ModelHeuristic);
    for x in [
        lc,
        lh,
        lsn("l3", Candidate, "C3"),
        lsn("lz", Candidate, "C4"),
    ] {
        st.apply(&WalRecord::upsert_lesson(x));
    }
    let fast = EvaluateOptions {
        cohort_size: Some(2),
        cohort_rationale: Some("fast".into()),
        dry_run: false,
    };
    ev(&mut st, None, &fast);
    assert_eq!(
        (
            st.lessons["lc"].telemetry.target_episodes,
            st.lessons["lh"].telemetry.target_episodes
        ),
        (3, 7)
    );
    assert_eq!(
        (
            st.lessons["lc"].telemetry.cohort_rationale.as_str(),
            st.lessons["lz"].state
        ),
        ("fast", Candidate)
    );

    // Mid-canary model switch isolation: 2 g4 + 2 cf stays Canary; 3rd g4 ratifies & opens slot for lz
    (6..=7).for_each(|i| {
        st.apply(&WalRecord::append_episode(ep(
            i,
            "g4",
            "treatment",
            Some("lc"),
            true,
        )))
    });
    (8..=9).for_each(|i| {
        st.apply(&WalRecord::append_episode(ep(
            i,
            "cf",
            "treatment",
            Some("lc"),
            true,
        )))
    });
    ev(&mut st, None, &def);
    assert_eq!(st.lessons["lc"].state, Canary);
    st.apply(&WalRecord::append_episode(ep(
        10,
        "g4",
        "treatment",
        Some("lc"),
        true,
    )));
    ev(&mut st, None, &def);
    assert_eq!(st.lessons["lc"].state, Ratified);
    assert!(st.lessons["lc"].is_active());
    assert_eq!(st.lessons["lc"].provenance.validated_on_models, vec!["g4"]);
    assert_eq!(st.lessons["lz"].state, Canary);

    // Prompt -> Mechanism graduation + Oracle auto-quarantine
    let mut o1 = OraclePack {
        id: "o1".into(),
        graduated_from_lesson_id: Some("lc".into()),
        ..Default::default()
    };
    let mut ob = OraclePack {
        id: "ob".into(),
        ..Default::default()
    };
    (o1.telemetry.catches, ob.telemetry.fixture_defect_count) = (3, 2);
    [o1, ob]
        .into_iter()
        .for_each(|x| st.apply(&WalRecord::upsert_oracle(x)));
    ev(&mut st, None, &def);
    assert_eq!(
        (st.lessons["lc"].state, st.oracles["ob"].state),
        (Graduated, OracleState::QuarantinedOracle)
    );

    // Real git StaleAnchor drift -> restore
    let dir = std::env::temp_dir().join(format!("praxis_lc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/a.rs"), "fn a(){}\n").unwrap();
    let g = |a: &str| {
        assert!(Command::new("git")
            .args(a.split(' '))
            .current_dir(&dir)
            .output()
            .unwrap()
            .status
            .success())
    };
    g("init -q");
    g("add .");
    g("-c user.name=p -c user.email=p@x commit -q -m 1");
    let mut la = lsn("la", Ratified, "A");
    la.anchor_files = vec!["src/missing.rs".into()];
    st.apply(&WalRecord::upsert_lesson(la.clone()));
    ev(&mut st, Some(&dir), &def);
    assert_eq!(st.lessons["la"].state, StaleAnchor);
    (la.anchor_files, la.state) = (vec!["src/a.rs".into()], StaleAnchor);
    st.apply(&WalRecord::upsert_lesson(la));
    ev(&mut st, Some(&dir), &def);
    assert_eq!(st.lessons["la"].state, Ratified);
    let _ = std::fs::remove_dir_all(&dir);

    // Per-model (ModelHeuristic) vs global (CodebaseFact) zero-catch pruning
    let (mut mh, mut cf) = (lsn("mh", Ratified, "M"), lsn("cf", Ratified, "F"));
    (mh.transferability, cf.telemetry.zero_catch_streak) = (Transferability::ModelHeuristic, 30);
    mh.telemetry.per_model_stats.insert(
        "cf".into(),
        ModelStats {
            injected: 30,
            zero_catch_streak: 30,
            ..Default::default()
        },
    );
    [mh, cf]
        .into_iter()
        .for_each(|x| st.apply(&WalRecord::upsert_lesson(x)));
    ev(&mut st, None, &def);
    assert!(
        st.lessons["mh"].state == Ratified
            && st.lessons["mh"].telemetry.per_model_stats["cf"].pruned
    );
    assert_eq!(st.lessons["cf"].state, Pruned);
}
