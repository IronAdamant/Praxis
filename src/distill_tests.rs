use super::*;
use crate::schema::{lesson_tombstone_hash, Tombstone};

fn js(v: &str) -> String {
    JsonValue::Str(v.into()).to_json_string()
}
fn mk_l(k: &str, s: &str, b: &str, ek: &str) -> Lesson {
    let (e, s, b) = (if ek.is_empty() { "".into() } else { js(ek) }, js(s), js(b));
    let j = format!(
        r#"{{"id":"","kind":"{k}","summary":{s},"body":{b},"match":{{"error_keys":[{e}]}}}}"#
    );
    Lesson::from_json(&JsonValue::parse(&j).unwrap()).unwrap()
}
fn mk_e(id: &str, q: u64, k: &str, r: bool, cf: bool, sn: &str) -> Episode {
    let ex = (!sn.is_empty()).then(|| format!(r#","log_snippet":{}"#, js(sn)));
    let (t, ex) = (q * 1000, ex.unwrap_or_default());
    let j = format!(
        r#"{{"id":"{id}","seq":{q},"timestamp_ms":{t},"project_id":"proj1","risk_tier":"R1","touched_files":["src\\store.rs"],"languages":["rust"],"signals":{{"causal_fix_verified":{cf}}},"failure_signatures":[{{"error_key":"{k}","file_glob":"src\\store*.rs","resolved_by_episode":{r}}}]{ex}}}"#
    );
    Episode::from_json(&JsonValue::parse(&j).unwrap()).unwrap()
}

#[test]
fn distill_validation_clusters_capsules_and_agent_drafts() {
    let (mut st, c) = (StoreState::new(), Constitution::default());
    let tok = "ghp_1234567890abcdef1234567890abcdef1234";
    let hash = lesson_tombstone_hash(AntiPattern, &["E1".into()], "Skip tests");
    let tb = Tombstone {
        hash,
        ..Default::default()
    };
    st.apply(&WalRecord::AddTombstone(tb));
    let vp = validate_and_prepare_lesson;
    let ec = |d| vp(&st, &c, d, "p1").unwrap_err().code;
    let big = "x".repeat(1201);
    assert!(ec(mk_l("heuristic", "ok", &big, "")) == ErrorCode::BodyTooLarge);
    assert!(ec(mk_l("heuristic", "ok", tok, "")) == ErrorCode::SecretRejected);
    let td = mk_l("anti_pattern", " \u{200B}ＳＫＩＰ tests ", "", "e1");
    assert!(ec(td) == ErrorCode::TombstonedPattern);
    let s = "Fix /Users/alice/r & \\\\?\\C:\\Users\\Bob\\x";
    let mut g = mk_l("heuristic", s, "Avoid /home/carol/f café", "");
    (g.scope, g.state) = ("global".into(), LessonState::Ratified);
    let p = vp(&st, &c, g, "p1").unwrap();
    assert!(p.scope == "repo:p1" && p.state == Candidate && p.body == "Avoid ~/f café");
    assert!(p.telemetry.target_episodes == 10 && p.summary.contains("~/r"));
    assert!(p.summary.contains("~\\x") && p.stamp.starts_with("sha256-c1:"));
    let sn = format!("at /Users/dev/x {tok}");
    for e in [
        mk_e("ep_1", 1, "raw_err", false, false, &sn),
        mk_e("ep_2", 2, "raw_err", false, false, ""),
        mk_e("ep_3", 3, "win_rename", true, true, ""),
    ] {
        st.apply(&WalRecord::append_episode(e));
    }
    let cap = |cf: &str, de: &str, ek: &str| {
        let mut f = FailureCapsuleData::default();
        (f.causal_fact, f.forbidden_dead_end, f.error_key) = (cf.into(), de.into(), ek.into());
        f
    };
    let cs = vec![cap(tok, "", "sec_k"), cap("", "Skip tests", "e1")];
    let opts = DistillOptions {
        dry_run: false,
        capsules: cs,
    };
    let res = distill_state(&st, &c, "proj1", &opts);
    let s0 = &res.pending_clusters[0].snippets[0];
    assert!(res.new_candidates.len() == 1 && res.pending_clusters.len() == 1);
    assert!(res.rejected_secrets == ["sec_k"] && res.rejected_tombstoned == ["e1"]);
    assert!(s0.contains("[REDACTED:github_token]") && !s0.contains("/Users/dev"));
    assert!(res.to_json().get("pending_clusters").is_some());
    res.records.iter().for_each(|r| st.apply(r));
    let d = mk_l("heuristic", "Handle raw_err", "Validate.", "raw_err");
    let recs = submit_agent_draft(&st, &c, "proj1", d).unwrap();
    assert!(recs.len() == 2 && matches!(recs[1], WalRecord::RemoveCluster { .. }));
}
