//! Deterministic lesson, candidate, and repository-check selection with budgeted brief packing.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::adapters_suite::SuiteSnapshot;
use crate::constitution::Constitution;
use crate::extract_standalone::detect_languages;
use crate::git_util;
use crate::oracle::match_active_oracles;
use crate::path_norm::{glob_match, normalize_repo_rel};
use crate::reject::plain_status;
use crate::schema::{
    CanaryArm, Lesson, LessonState, OraclePack, OracleState, RiskTier, Transferability,
};
use crate::test_plan::{compute_test_plan, TestPlanRequest, TestPlanResult};
use crate::velum::crypto::uuid_v7;
use crate::velum::json::JsonValue;

#[path = "select_brief.rs"]
#[forbid(unsafe_code)]
mod brief;
use brief::{build_why_empty, pack_brief};

/// Request payload for deterministic read-only packet selection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectRequest {
    pub repo_root: Option<PathBuf>,
    pub files: Vec<String>,
    pub role: String,
    pub risk_tier: RiskTier,
    pub provider: String,
    pub model_id: String,
    pub task: String,
    pub error_keys: Vec<String>,
    pub budget_bytes: Option<usize>,
    pub include_canary: bool,
    pub episode_seq: u64,
}

/// Ranked lesson or candidate chosen for a task brief.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedLesson {
    pub id: String,
    pub version: u32,
    pub stamp: String,
    pub state: LessonState,
    pub status: String,
    pub source: Option<String>,
    pub transferability: Transferability,
    pub score: f64,
    pub provenance_tag: String,
    pub summary: String,
    pub body: String,
}

fn fin(x: f64) -> f64 {
    [0.0, x][usize::from(x.is_finite())]
}

impl SelectedLesson {
    pub fn to_json(&self) -> JsonValue {
        let s = |v: &str| JsonValue::Str(v.into());
        let mut fields = vec![
            ("id", s(&self.id)),
            ("version", JsonValue::Int(i64::from(self.version))),
            ("stamp", s(&self.stamp)),
            ("state", self.state.to_json()),
            ("status", s(&self.status)),
            ("transferability", self.transferability.to_json()),
            ("score", JsonValue::Float(fin(self.score))),
            ("provenance_tag", s(&self.provenance_tag)),
            ("summary", s(&self.summary)),
            ("body", s(&self.body)),
        ];
        if let Some(src) = &self.source {
            fields.push(("source", s(src)));
        }
        JsonValue::object(fields)
    }
}

/// Complete budgeted packet returned by [`select_packet`].
#[derive(Debug, Clone, PartialEq)]
pub struct SelectResponse {
    pub episode_token: String,
    pub canary_arm: CanaryArm,
    pub lessons: Vec<SelectedLesson>,
    pub candidates: Vec<SelectedLesson>,
    pub oracles: Vec<OraclePack>,
    pub test_policy: Option<TestPlanResult>,
    pub brief_fenced: String,
    pub brief_bytes: usize,
    pub why_empty: Option<String>,
}

impl SelectResponse {
    pub fn to_json(&self) -> JsonValue {
        let ls = self.lessons.iter().map(SelectedLesson::to_json).collect();
        let cs = self
            .candidates
            .iter()
            .map(SelectedLesson::to_json)
            .collect();
        let os = self.oracles.iter().map(OraclePack::to_json).collect();
        let tp = self.test_policy.as_ref().map(TestPlanResult::to_json);
        let bb = JsonValue::Int(i64::try_from(self.brief_bytes).unwrap_or(i64::MAX));
        let mut fields = vec![
            ("episode_token", JsonValue::Str(self.episode_token.clone())),
            ("canary_arm", self.canary_arm.to_json()),
            ("lessons", JsonValue::Array(ls)),
            ("candidates", JsonValue::Array(cs)),
            ("oracles", JsonValue::Array(os)),
            ("test_policy", tp.unwrap_or(JsonValue::Null)),
            ("brief_fenced", JsonValue::Str(self.brief_fenced.clone())),
            ("brief_bytes", bb),
        ];
        if let Some(w) = &self.why_empty {
            fields.push(("why_empty", JsonValue::Str(w.clone())));
        }
        JsonValue::object(fields)
    }
}

struct Query<'a> {
    req: &'a SelectRequest,
    files: Vec<String>,
    flo: Vec<String>,
    langs: Vec<String>,
    tlo: String,
    qtoks: Vec<String>,
}

const STOP: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "your", "you", "are",
    "not", "all", "one", "out", "run", "use", "src", "rs", "py", "ts", "js", "go", "md",
];

fn toks(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::to_ascii_lowercase)
        .filter(|t| t.len() >= 2 && !STOP.contains(&t.as_str()))
        .collect()
}

fn passes(l: &Lesson, q: &Query<'_>, ac: &mut HashMap<String, bool>) -> bool {
    let (m, mid) = (&l.match_spec, q.req.model_id.as_str());
    let is_h = l.transferability == Transferability::ModelHeuristic;
    let pms = l.telemetry.per_model_stats.get(mid);
    let pr = is_h && !mid.is_empty() && pms.is_some_and(|s| s.pruned);
    let r_hit = |r: &String| r.eq_ignore_ascii_case(&q.req.role);
    let r_ok = m.roles.is_empty() || q.req.role.is_empty() || m.roles.iter().any(r_hit);
    let rt_ok = m.risk_tiers.is_empty() || m.risk_tiers.contains(&q.req.risk_tier);
    let neg = |raw: &String| {
        let (t, tl) = (raw.trim(), raw.trim().to_ascii_lowercase());
        let th = !q.tlo.is_empty() && q.tlo.contains(&tl);
        let fh = q.flo.iter().any(|f| f.contains(&tl)) || q.files.iter().any(|f| glob_match(t, f));
        !t.is_empty() && (th || fh)
    };
    if !l.is_current || pr || !r_ok || !rt_ok || m.do_not_use_for.iter().any(neg) {
        return false;
    }
    let rsc = l.scope.is_empty() || l.scope.starts_with("repo:");
    let Some(r) = q.req.repo_root.as_deref() else {
        return true;
    };
    if !rsc || l.anchor_files.is_empty() {
        return true;
    }
    l.anchor_files.iter().any(|a| {
        *ac.entry(a.clone())
            .or_insert_with(|| git_util::anchor_exists_in_head(r, a))
    })
}

fn prov_tag(l: &Lesson, mid: &str) -> String {
    if !l.is_active() {
        if let Some(src) = &l.provenance.source {
            return format!("[candidate: {}]", src.path);
        }
        return "[candidate]".into();
    }
    let a = l.provenance.authored_by_model.as_str();
    let auth = if a.is_empty() { "unknown" } else { a };
    let val = &l.provenance.validated_on_models;
    let is_h = l.transferability == Transferability::ModelHeuristic;
    let st = l.telemetry.per_model_stats.get(mid);
    let hit =
        val.iter().any(|m| m == mid) || st.is_some_and(|s| s.lift.is_some() && s.injected > 0);
    if is_h && (mid.is_empty() || !hit) {
        return format!("[unverified on this model: from {auth}]");
    }
    let who = if val.is_empty() {
        (if is_h { mid } else { auth }).into()
    } else {
        val.join(", ")
    };
    format!("[checked on: {who}]")
}

fn frac(xs: &[String], ys: &[String], pred: impl Fn(&str, &str) -> bool) -> f64 {
    if xs.is_empty() || ys.is_empty() {
        return 0.0;
    }
    xs.iter().filter(|x| ys.iter().any(|y| pred(y, x))).count() as f64 / xs.len() as f64
}

fn score_pool<'a>(
    pool: &[&'a Lesson],
    q: &Query<'_>,
    require_match: bool,
) -> Vec<(&'a Lesson, f64)> {
    let dtok = |l: &&Lesson| {
        let mut ts: Vec<String> = l.match_spec.use_for.iter().flat_map(|s| toks(s)).collect();
        if ts.is_empty() {
            ts.extend(toks(&l.summary));
            ts.extend(toks(&l.body));
        }
        ts
    };
    let docs: Vec<Vec<String>> = pool.iter().map(dtok).collect();
    let n = docs.len().max(1) as f64;
    let avg_dl = (docs.iter().map(Vec::len).sum::<usize>() as f64 / n).max(1.0);
    let mut df: HashMap<&str, usize> = HashMap::new();
    for d in &docs {
        for t in d.iter().map(String::as_str).collect::<HashSet<_>>() {
            *df.entry(t).or_insert(0) += 1;
        }
    }
    let mut q_all: Vec<String> = q.qtoks.clone();
    if q_all.is_empty() {
        for f in &q.files {
            q_all.extend(toks(f));
        }
    }
    let qset: HashSet<&str> = q_all.iter().map(String::as_str).collect();
    let rw = [1.0, 1.15, 1.35][q.req.risk_tier as usize];
    let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    let has_query = !q.qtoks.is_empty() || !q.files.is_empty() || !q.req.error_keys.is_empty();
    let mut out = Vec::with_capacity(pool.len());
    for (i, &l) in pool.iter().enumerate() {
        let m = &l.match_spec;
        let g = frac(&q.files, &m.path_globs, glob_match);
        let ek = frac(&q.req.error_keys, &m.error_keys, eq);
        let lg = frac(&q.langs, &m.languages, eq);
        let mut bm = 0.0;
        if !qset.is_empty() && !docs[i].is_empty() {
            let mut tf: HashMap<&str, usize> = HashMap::new();
            docs[i]
                .iter()
                .for_each(|t| *tf.entry(t.as_str()).or_insert(0) += 1);
            let dl = docs[i].len() as f64;
            for &qt in &qset {
                if let Some(&c) = tf.get(qt) {
                    let dfq = *df.get(qt).unwrap_or(&1) as f64;
                    let idf = ((n - dfq + 0.5) / (dfq + 0.5) + 1.0).ln();
                    bm += idf * (c as f64 * 2.2) / (c as f64 + 1.2 * (0.25 + 0.75 * dl / avg_dl));
                }
            }
        }
        let base = 3.0 * g + 2.0 * ek + 1.5 * lg + bm;
        let scoped = (!m.path_globs.is_empty() && !q.files.is_empty())
            || (!m.languages.is_empty() && !q.langs.is_empty())
            || (!m.error_keys.is_empty() && !q.req.error_keys.is_empty());
        let keep = if require_match && has_query {
            base > 0.0
        } else {
            base > 0.0 || !scoped
        };
        if keep {
            let mid = q.req.model_id.as_str();
            let ml = l.telemetry.per_model_stats.get(mid).and_then(|s| s.lift);
            let raw_l = match l.transferability {
                Transferability::ModelHeuristic if !mid.is_empty() => ml.unwrap_or(0.0),
                Transferability::ModelHeuristic => 0.0,
                Transferability::CodebaseFact => l.telemetry.last_lift_score.unwrap_or(0.0),
            };
            let lift = fin(raw_l).clamp(-0.5, 1.0);
            out.push((l, (base * (1.0 + lift) * rw * 1e6).round() / 1e6));
        }
    }
    out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
    out
}

fn to_sel((l, score): (&Lesson, f64), mid: &str) -> SelectedLesson {
    let stamp = if l.stamp.is_empty() {
        l.compute_stamp()
    } else {
        l.stamp.clone()
    };
    let source = l.provenance.source.as_ref().map(|s| {
        if s.locator.is_empty() {
            s.path.clone()
        } else {
            format!("{}:{}", s.path, s.locator)
        }
    });
    SelectedLesson {
        id: l.id.clone(),
        version: l.version,
        stamp,
        state: l.state,
        status: plain_status(l).into(),
        source,
        transferability: l.transferability,
        score,
        provenance_tag: prov_tag(l, mid),
        summary: l.summary.clone(),
        body: l.body.clone(),
    }
}

/// Deterministically rank active lessons, candidates, and repository checks into a fenced brief.
pub fn select_packet(
    lessons: &[Lesson],
    oracles: &[OraclePack],
    c: &Constitution,
    req: &SelectRequest,
    suite: Option<&SuiteSnapshot>,
) -> SelectResponse {
    use LessonState::{Canary, Candidate, Graduated, Observed, Ratified, Tombstoned};
    let episode_token = format!("ep_{}", uuid_v7());
    let files: Vec<String> = req
        .files
        .iter()
        .map(|f| normalize_repo_rel(req.repo_root.as_deref(), f))
        .collect();
    let flo: Vec<String> = files.iter().map(|f| f.to_ascii_lowercase()).collect();
    let langs = detect_languages(&files);
    let q = Query {
        req,
        files,
        flo,
        langs,
        tlo: req.task.to_ascii_lowercase(),
        qtoks: toks(&req.task),
    };
    let (mut ac, mut act, mut can, mut cands, mut grad) =
        (HashMap::new(), vec![], vec![], vec![], vec![]);
    let (mut active_total, mut cand_total, mut rej_total) = (0usize, 0usize, 0usize);
    for l in lessons {
        if l.is_active() {
            active_total += 1;
            if passes(l, &q, &mut ac) {
                act.push(l);
            }
        } else if matches!(l.state, Candidate | Observed | Canary | Ratified) && l.is_current {
            cand_total += 1;
            if passes(l, &q, &mut ac) {
                if l.state == Canary {
                    if req.include_canary {
                        can.push(l);
                    }
                } else {
                    cands.push(l);
                }
            }
        } else if l.state == Graduated && l.graduated_oracle_id.is_some() && passes(l, &q, &mut ac)
        {
            grad.push(l);
        } else if l.state == Tombstoned || !l.is_current {
            rej_total += 1;
        }
    }
    let (b, mid) = (&c.budget, req.model_id.as_str());
    let mut r_act = score_pool(&act, &q, false);
    r_act.truncate(b.max_lessons_per_select);
    let chosen_act: Vec<_> = r_act.into_iter().map(|x| to_sel(x, mid)).collect();

    let want_c = req.include_canary && b.max_canaries_per_select > 0;
    let mut r_can = if want_c {
        score_pool(&can, &q, false)
    } else {
        vec![]
    };
    let mut chosen_cands: Vec<SelectedLesson> = Vec::new();
    let mut canary_arm = if r_can.is_empty() {
        CanaryArm::None
    } else if req.episode_seq % 2 == 0 {
        r_can.truncate(b.max_canaries_per_select);
        chosen_cands.extend(r_can.into_iter().map(|x| to_sel(x, mid)));
        CanaryArm::Treatment
    } else {
        CanaryArm::Control
    };
    let mut r_cands = score_pool(&cands, &q, true);
    let cand_cap = b.max_lessons_per_select.saturating_sub(chosen_cands.len());
    r_cands.truncate(cand_cap);
    chosen_cands.extend(r_cands.into_iter().map(|x| to_sel(x, mid)));

    let (mut chosen_o, mut seen) = (Vec::new(), HashSet::new());
    for (gl, _) in score_pool(&grad, &q, false) {
        let id = gl.graduated_oracle_id.as_deref().unwrap_or("");
        let hit = oracles
            .iter()
            .find(|o| o.state == OracleState::Active && o.id == id);
        if let Some(op) = hit.filter(|o| seen.insert(o.id.clone())) {
            chosen_o.push(op.clone());
        }
    }
    for op in match_active_oracles(oracles, &q.files, &q.langs, req.risk_tier) {
        if seen.insert(op.id.clone()) {
            chosen_o.push(op);
        }
    }
    chosen_o.truncate(b.max_oracles_per_select);

    let tp_for = |r: &Path, ov| {
        let rq = TestPlanRequest {
            repo_root: r,
            base_ref: "HEAD",
            files: &q.files,
            suite,
            oracles,
            diff_override: ov,
            caller_risk_tier: Some(req.risk_tier),
        };
        compute_test_plan(&rq).ok()
    };
    let ctx = !q.files.is_empty() || suite.is_some();
    let test_policy = match req.repo_root.as_deref() {
        Some(r) => tp_for(r, None).or_else(|| ctx.then(|| tp_for(r, Some(""))).flatten()),
        None if ctx => tp_for(Path::new("."), Some("")),
        None => None,
    };
    let mb = req
        .budget_bytes
        .map_or(b.max_brief_bytes, |x| x.min(b.max_brief_bytes));
    let (lessons_out, cands_out, oracles_out, brief_fenced) =
        pack_brief(chosen_act, chosen_cands, chosen_o, mb);
    if canary_arm == CanaryArm::Treatment && !cands_out.iter().any(|l| l.state == Canary) {
        canary_arm = CanaryArm::None;
    }
    let why_empty = (lessons_out.is_empty() && cands_out.is_empty())
        .then(|| build_why_empty(lessons, active_total, cand_total, rej_total, canary_arm));
    let brief_bytes = brief_fenced.len();
    SelectResponse {
        episode_token,
        canary_arm,
        lessons: lessons_out,
        candidates: cands_out,
        oracles: oracles_out,
        test_policy,
        brief_fenced,
        brief_bytes,
        why_empty,
    }
}

#[cfg(test)]
#[path = "select_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
