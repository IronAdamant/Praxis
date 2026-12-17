//! Deterministic offline episode bundle loader and policy replay simulator.

use std::collections::BTreeMap;

use crate::constitution::Constitution;
use crate::distill::{distill_state, DistillOptions};
use crate::fitness::{
    evaluate_immediate_reverts, evaluate_lifecycle, round6, EvaluateOptions, TransitionEvent,
};
use crate::schema::{Episode, LessonState, PraxisError, StoreState, WalRecord};
use crate::velum::json::JsonValue;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReplayKpis {
    pub episodes: usize,
    pub gen1_pass_rate: f64,
    pub redundant_tests_avoided: u64,
    pub ratified: usize,
    pub graduated: usize,
    pub reverted: usize,
    pub tombstoned: usize,
    pub stale_anchors: usize,
}

impl ReplayKpis {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("episodes", JsonValue::Int(self.episodes as i64)),
            (
                "gen1_pass_rate",
                JsonValue::Float(round6(self.gen1_pass_rate)),
            ),
            (
                "redundant_tests_avoided",
                JsonValue::Int(i64::try_from(self.redundant_tests_avoided).unwrap_or(i64::MAX)),
            ),
            ("ratified", JsonValue::Int(self.ratified as i64)),
            ("graduated", JsonValue::Int(self.graduated as i64)),
            ("reverted", JsonValue::Int(self.reverted as i64)),
            ("tombstoned", JsonValue::Int(self.tombstoned as i64)),
            ("stale_anchors", JsonValue::Int(self.stale_anchors as i64)),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReplayReport {
    pub state_hash: String,
    pub kpis: ReplayKpis,
    pub transitions: Vec<TransitionEvent>,
    pub lesson_stamps: BTreeMap<String, String>,
    pub oracle_stamps: BTreeMap<String, String>,
}

impl ReplayReport {
    pub fn to_json(&self) -> JsonValue {
        let ls = self
            .lesson_stamps
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
            .collect();
        let os = self
            .oracle_stamps
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
            .collect();
        JsonValue::object(vec![
            ("state_hash", JsonValue::Str(self.state_hash.clone())),
            ("kpis", self.kpis.to_json()),
            (
                "transitions",
                JsonValue::Array(
                    self.transitions
                        .iter()
                        .map(TransitionEvent::to_json)
                        .collect(),
                ),
            ),
            ("lesson_stamps", JsonValue::Object(ls)),
            ("oracle_stamps", JsonValue::Object(os)),
        ])
    }
}

fn parse_jsonl_line(line: &str, line_no: usize) -> Result<WalRecord, PraxisError> {
    let val = JsonValue::parse(line)
        .map_err(|e| PraxisError::parse(format!("replay line {line_no}: {e}")))?;
    if val.get("op").is_some() {
        WalRecord::from_json(&val)
            .map_err(|e| PraxisError::parse(format!("replay line {line_no}: {}", e.message)))
    } else {
        Episode::from_json(&val)
            .map(WalRecord::append_episode)
            .map_err(|e| PraxisError::parse(format!("replay line {line_no}: {}", e.message)))
    }
}

fn apply_all(state: &mut StoreState, records: &[WalRecord]) {
    for rec in records {
        state.apply(rec);
    }
}

/// Deterministic offline replay of JSONL records (supports both raw `Episode` JSON lines
/// and typed `WalRecord` JSON lines) with zero disk writes (`#153`).
pub fn replay_jsonl(bundle: &str, c: &Constitution) -> Result<ReplayReport, PraxisError> {
    let mut state = StoreState::new();
    let mut transitions = Vec::new();
    let mut pending_eval = false;
    for (idx, raw) in bundle.lines().enumerate() {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let mut rec = parse_jsonl_line(line, idx + 1)?;
        match &mut rec {
            WalRecord::AppendEpisode(ep) => {
                if ep.seq == 0 {
                    ep.seq = state.next_seq;
                }
                let ep_clone = (**ep).clone();
                state.apply(&rec);
                let rev = evaluate_immediate_reverts(&state, c, &ep_clone);
                apply_all(&mut state, &rev.records);
                transitions.extend(rev.transitions);
                let dist =
                    distill_state(&state, c, &ep_clone.project_id, &DistillOptions::default());
                apply_all(&mut state, &dist.records);
                let eval = evaluate_lifecycle(&state, c, None, &EvaluateOptions::default());
                apply_all(&mut state, &eval.records);
                transitions.extend(eval.transitions);
                pending_eval = false;
            }
            WalRecord::UpsertLesson(l) => {
                if l.stamp.is_empty() {
                    l.stamp = l.compute_stamp();
                }
                state.apply(&rec);
                pending_eval = true;
            }
            WalRecord::UpsertOracle(o) => {
                if o.stamp.is_empty() {
                    o.stamp = o.compute_stamp();
                }
                state.apply(&rec);
                pending_eval = true;
            }
            _ => {
                state.apply(&rec);
                pending_eval = true;
            }
        }
    }
    if pending_eval {
        let eval = evaluate_lifecycle(&state, c, None, &EvaluateOptions::default());
        apply_all(&mut state, &eval.records);
        transitions.extend(eval.transitions);
    }
    let episodes = state.episodes.len();
    let passing = state
        .episodes
        .iter()
        .filter(|e| e.signals.gen1_pass)
        .count();
    let gen1_pass_rate = if episodes == 0 {
        0.0
    } else {
        round6(passing as f64 / episodes as f64)
    };
    let redundant_tests_avoided = state
        .episodes
        .iter()
        .map(|e| u64::from(e.signals.redundant_tests_avoided))
        .sum();
    let count = |st: LessonState| state.lessons.values().filter(|l| l.state == st).count();
    let kpis = ReplayKpis {
        episodes,
        gen1_pass_rate,
        redundant_tests_avoided,
        ratified: count(LessonState::Ratified),
        graduated: count(LessonState::Graduated),
        reverted: count(LessonState::Reverted),
        tombstoned: count(LessonState::Tombstoned),
        stale_anchors: count(LessonState::StaleAnchor),
    };
    let lesson_stamps = state
        .lessons
        .iter()
        .map(|(id, l)| (id.clone(), l.compute_stamp()))
        .collect();
    let oracle_stamps = state
        .oracles
        .iter()
        .map(|(id, o)| (id.clone(), o.compute_stamp()))
        .collect();
    Ok(ReplayReport {
        state_hash: state.state_hash(),
        kpis,
        transitions,
        lesson_stamps,
        oracle_stamps,
    })
}

/// Canonical deterministic LF-only JSONL export of a `StoreState` for portable replay bundles.
pub fn export_bundle_jsonl(state: &StoreState) -> String {
    let mut out = String::new();
    let mut push = |rec: WalRecord| {
        out.push_str(&rec.to_json().to_json_string());
        out.push('\n');
    };
    for t in state.tombstones.values() {
        push(WalRecord::AddTombstone(t.clone()));
    }
    for o in state.oracles.values() {
        push(WalRecord::upsert_oracle(o.clone()));
    }
    let mut hist = state.lesson_history.clone();
    hist.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.version.cmp(&b.version)));
    for h in hist {
        push(WalRecord::upsert_lesson(h));
    }
    for l in state.lessons.values() {
        push(WalRecord::upsert_lesson(l.clone()));
    }
    for cl in state.pending_clusters.values() {
        push(WalRecord::UpsertCluster(cl.clone()));
    }
    let mut eps = state.episodes.clone();
    eps.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.id.cmp(&b.id)));
    for ep in eps {
        push(WalRecord::append_episode(ep));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{
        CanaryArm, EpisodeSignals, ErrorCode, FailureClass, FailureSignature, InjectedLessonRef,
        Lesson, LessonMatchSpec, OraclePack, RiskTier,
    };

    fn mk_ep(seq: u64, pass: bool, arm: CanaryArm, lsn: Option<&str>, avoided: u32) -> Episode {
        Episode {
            id: format!("ep_{seq}"),
            seq,
            timestamp_ms: seq * 1000,
            project_id: "proj_r".into(),
            role: "builder".into(),
            model_id: "gemini-4-neon".into(),
            canary_arm: arm,
            git_head_tree: format!("{seq:040x}"),
            risk_tier: RiskTier::R1,
            touched_files: vec!["src/store.rs".into()],
            languages: vec!["rust".into()],
            injected_lessons: lsn
                .map(|id| {
                    vec![InjectedLessonRef {
                        id: id.into(),
                        version: 1,
                        state_at_inject: LessonState::Canary,
                        ..Default::default()
                    }]
                })
                .unwrap_or_default(),
            signals: EpisodeSignals {
                gen1_pass: pass,
                tests_executed: 12,
                tests_passed: if pass { 12 } else { 10 },
                tests_failed: if pass { 0 } else { 2 },
                denominator_honest: true,
                mutation_kill_rate: Some(0.92),
                prefill_to_decode: Some(12.0),
                redundant_tests_avoided: avoided,
                ..Default::default()
            },
            evidence: vec![crate::schema::EvidenceRef {
                tool: "trammel".into(),
                pointer: format!("trammel:store#plan-1/step-{seq}"),
                tree: format!("{seq:040x}"),
                passed: pass,
                tests: 12,
                command: "cargo test".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn deterministic_replay_mixed_lines_crlf_parity_and_export() {
        let c = Constitution::default();
        let mut lsn = Lesson {
            id: "lsn_replay_1".into(),
            scope: "repo:proj_r".into(),
            state: LessonState::Candidate,
            summary: "Check clean rename".into(),
            body: "Drop handle before rename.".into(),
            match_spec: LessonMatchSpec {
                error_keys: vec!["os_error_5".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        lsn.provenance.causal_proof_count = 1;
        lsn.telemetry.target_episodes = 3;
        let mut orc = OraclePack {
            id: "orc_replay_1".into(),
            graduated_from_lesson_id: Some("lsn_replay_1".into()),
            ..Default::default()
        };
        orc.telemetry.catches = 3;
        let mut lines = Vec::new();
        // Mix typed WalRecord lines and raw Episode JSON lines
        lines.push(WalRecord::upsert_lesson(lsn).to_json().to_json_string());
        for i in 1..=5 {
            let mut e = mk_ep(i, i <= 3, CanaryArm::None, None, 1);
            if i == 1 {
                e.failure_signatures.push(FailureSignature {
                    failure_class: FailureClass::DeterministicRegression,
                    error_key: "os_error_5".into(),
                    file_glob: "src/store.rs".into(),
                    ..Default::default()
                });
            }
            lines.push(e.to_json().to_json_string());
        }
        // 10 treatment episodes (default target=10 when auto-admitted from Candidate)
        for i in 6..=15 {
            lines.push(
                mk_ep(i, true, CanaryArm::Treatment, Some("lsn_replay_1"), 2)
                    .to_json()
                    .to_json_string(),
            );
        }
        lines.push(WalRecord::upsert_oracle(orc).to_json().to_json_string());
        let lf_bundle = format!("{}\n", lines.join("\n"));
        let crlf_bundle = lf_bundle.replace('\n', "\r\n");

        let first = replay_jsonl(&lf_bundle, &c).unwrap();
        assert_eq!(first.kpis.episodes, 15);
        assert_eq!(first.kpis.redundant_tests_avoided, 25);
        assert_eq!(first.kpis.graduated, 1);
        assert!(first.state_hash.starts_with("sha256-c1:"));
        assert!(first.lesson_stamps.contains_key("lsn_replay_1"));
        assert!(first.oracle_stamps.contains_key("orc_replay_1"));
        assert!(first.to_json().get("state_hash").is_some());
        // Bit-identical across repeated runs AND CRLF vs LF
        for _ in 0..10 {
            assert_eq!(replay_jsonl(&lf_bundle, &c).unwrap(), first);
        }
        assert_eq!(replay_jsonl(&crlf_bundle, &c).unwrap(), first);

        // Export determinism + fail-loud corrupt line
        let mut st = StoreState::new();
        st.apply(&WalRecord::append_episode(mk_ep(
            2,
            true,
            CanaryArm::None,
            None,
            0,
        )));
        st.apply(&WalRecord::append_episode(mk_ep(
            1,
            false,
            CanaryArm::None,
            None,
            0,
        )));
        let exp1 = export_bundle_jsonl(&st);
        let exp2 = export_bundle_jsonl(&st);
        assert_eq!(exp1, exp2);
        assert!(!exp1.contains('\r'));
        assert!(exp1.find("\"seq\":1").unwrap() < exp1.find("\"seq\":2").unwrap());
        assert_eq!(
            replay_jsonl("{bad json}\n", &c).unwrap_err().code,
            ErrorCode::ParseError
        );
    }
}
