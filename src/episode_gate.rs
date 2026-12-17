//! Filter out empty episodes that carry no test run, failure, evidence, or signal change.

use crate::schema::{Episode, EpisodeSignals};

/// Return `Some(reason)` when `ep` has nothing worth recording:
/// no checked receipt, no failure signature, no injected lesson, and every signal is at its
/// default value (no tests executed, not terminated abnormally, no suppressions, etc.).
pub fn nothing_in_it(ep: &Episode) -> Option<String> {
    if !ep.evidence.is_empty()
        || !ep.failure_signatures.is_empty()
        || !ep.injected_lessons.is_empty()
    {
        return None;
    }
    let def = EpisodeSignals::default();
    if ep.signals == def {
        return Some(
            "episode not kept: no test run, no failure signature, no checked receipt, \
             no injected lesson, and no non-default signal"
                .into(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EvidenceRef, FailureSignature, InjectedLessonRef};

    #[test]
    fn empty_episode_rejected_meaningful_episodes_kept() {
        let ep = Episode::default();
        assert!(nothing_in_it(&ep).is_some());

        let mut with_tests = Episode::default();
        with_tests.signals.tests_executed = 1;
        assert!(nothing_in_it(&with_tests).is_none());

        let mut with_pass = Episode::default();
        with_pass.signals.gen1_pass = true;
        assert!(nothing_in_it(&with_pass).is_none());

        let mut with_halt = Episode::default();
        with_halt.signals.halt_escalate = true;
        assert!(nothing_in_it(&with_halt).is_none());

        let mut with_sig = Episode::default();
        with_sig
            .failure_signatures
            .push(FailureSignature::default());
        assert!(nothing_in_it(&with_sig).is_none());

        let mut with_ev = Episode::default();
        with_ev.evidence.push(EvidenceRef {
            tool: "trammel".into(),
            ..Default::default()
        });
        assert!(nothing_in_it(&with_ev).is_none());

        let mut with_inj = Episode::default();
        with_inj.injected_lessons.push(InjectedLessonRef {
            id: "lsn_1".into(),
            ..Default::default()
        });
        assert!(nothing_in_it(&with_inj).is_none());
    }
}
