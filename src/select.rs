//! Deterministic sub-agent lesson/oracle ranking, negative-trigger filter, and budget packer (§6.1).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::adapters_suite::SuiteSnapshot;
use crate::constitution::Constitution;
use crate::extract_standalone::detect_languages;
use crate::git_util;
use crate::oracle::match_active_oracles;
use crate::path_norm::{glob_match, normalize_posix_rel};
use crate::schema::{
    CanaryArm, Lesson, LessonState, OraclePack, OracleState, RiskTier, Transferability,
};
use crate::test_plan::{compute_test_plan, TestPlanRequest, TestPlanResult};
use crate::velum::crypto::uuid_v7;
use crate::velum::fence::fence_stored_data;
use crate::velum::json::JsonValue;

/// Request payload for deterministic read-only sub-agent packet selection (`#153`).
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

/// Ranked lesson chosen for sub-agent injection with explicit model provenance.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedLesson {
    pub id: String,
    pub version: u32,
    pub stamp: String,
    pub state: LessonState,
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
        JsonValue::object(vec![
            ("id", s(&self.id)),
            ("version", JsonValue::Int(i64::from(self.version))),
            ("stamp", s(&self.stamp)),
            ("state", self.state.to_json()),
            ("transferability", self.transferability.to_json()),
            ("score", JsonValue::Float(fin(self.score))),
            ("provenance_tag", s(&self.provenance_tag)),
            ("summary", s(&self.summary)),
            ("body", s(&self.body)),
        ])
    }
}

/// Complete budgeted packet returned by [`select_packet`].
#[derive(Debug, Clone, PartialEq)]
pub struct SelectResponse {
    pub episode_token: String,
    pub canary_arm: CanaryArm,
    pub lessons: Vec<SelectedLesson>,
    pub oracles: Vec<OraclePack>,
    pub test_policy: Option<TestPlanResult>,
    pub brief_fenced: String,
    pub brief_bytes: usize,
}

impl SelectResponse {
    pub fn to_json(&self) -> JsonValue {
        let ls = self.lessons.iter().map(SelectedLesson::to_json).collect();
        let os = self.oracles.iter().map(OraclePack::to_json).collect();
        let tp = self.test_policy.as_ref().map(TestPlanResult::to_json);
        let bb = JsonValue::Int(i64::try_from(self.brief_bytes).unwrap_or(i64::MAX));
        JsonValue::object(vec![
            ("episode_token", JsonValue::Str(self.episode_token.clone())),
            ("canary_arm", self.canary_arm.to_json()),
            ("lessons", JsonValue::Array(ls)),
            ("oracles", JsonValue::Array(os)),
            ("test_policy", tp.unwrap_or(JsonValue::Null)),
            ("brief_fenced", JsonValue::Str(self.brief_fenced.clone())),
            ("brief_bytes", bb),
        ])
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

fn toks(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 2)
        .map(str::to_ascii_lowercase)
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
    let a = l.provenance.authored_by_model.as_str();
    let auth = if a.is_empty() { "unknown" } else { a };
    let val = &l.provenance.validated_on_models;
    let is_h = l.transferability == Transferability::ModelHeuristic;
    let st = l.telemetry.per_model_stats.get(mid);
    let hit =
        val.iter().any(|m| m == mid) || st.is_some_and(|s| s.lift.is_some() && s.injected > 0);
    if is_h && (mid.is_empty() || !hit) {
        return format!("[cross_model_unverified: from {auth}]");
    }
    let who = if val.is_empty() {
        (if is_h { mid } else { auth }).into()
    } else {
        val.join(", ")
    };
    format!("[validated_on: {who}]")
}

fn frac(xs: &[String], ys: &[String], pred: impl Fn(&str, &str) -> bool) -> f64 {
    if xs.is_empty() || ys.is_empty() {
        return 0.0;
    }
    xs.iter().filter(|x| ys.iter().any(|y| pred(y, x))).count() as f64 / xs.len() as f64
}

fn score_pool<'a>(pool: &[&'a Lesson], q: &Query<'_>) -> Vec<(&'a Lesson, f64)> {
    let dtok = |l: &&Lesson| l.match_spec.use_for.iter().flat_map(|s| toks(s)).collect();
    let docs: Vec<Vec<String>> = pool.iter().map(dtok).collect();
    let n = docs.len().max(1) as f64;
    let avg_dl = (docs.iter().map(Vec::len).sum::<usize>() as f64 / n).max(1.0);
    let mut df: HashMap<&str, usize> = HashMap::new();
    for d in &docs {
        for t in d.iter().map(String::as_str).collect::<HashSet<_>>() {
            *df.entry(t).or_insert(0) += 1;
        }
    }
    let qset: HashSet<&str> = q.qtoks.iter().map(String::as_str).collect();
    let rw = [1.0, 1.15, 1.35][q.req.risk_tier as usize];
    let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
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
        if base > 0.0 || !scoped {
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

fn compact(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn pack_brief(
    hdr: &str,
    cands: Vec<SelectedLesson>,
    orcs: Vec<OraclePack>,
    max_b: usize,
) -> (Vec<SelectedLesson>, Vec<OraclePack>, String) {
    let (mut raw, mut ls, mut os) = (hdr.to_string(), Vec::new(), Vec::new());
    let mut cur = fence_stored_data(&raw).len();
    let mut try_add = |s: &str| {
        let add = fence_stored_data(s).len().saturating_sub(29);
        let ok = cur + add <= max_b;
        if ok {
            raw.push_str(s);
            cur += add;
        }
        ok
    };
    for l in cands {
        let (id, stp, st, tag) = (&l.id, &l.stamp, l.state.as_str(), &l.provenance_tag);
        let (sum, bd) = (compact(&l.summary), compact(&l.body));
        let hd = format!("\n- {id}@{stp} [{st}] {tag} {sum}");
        let fl = if bd.is_empty() {
            hd.clone()
        } else {
            format!("{hd} :: {bd}")
        };
        if try_add(&fl) || try_add(&hd) {
            ls.push(l);
        }
    }
    for mut o in orcs {
        if o.stamp.is_empty() {
            o.stamp = o.compute_stamp();
        }
        let line = format!("\n* oracle {}@{} {}", o.id, o.stamp, compact(&o.summary));
        if try_add(&line) {
            os.push(o);
        }
    }
    let mut f = fence_stored_data(&raw);
    if f.len() > max_b {
        let mut e = max_b
            .saturating_sub(fence_stored_data("").len())
            .min(raw.len());
        while e > 0 && f.len() > max_b {
            while e > 0 && !raw.is_char_boundary(e) {
                e -= 1;
            }
            f = fence_stored_data(&raw[..e]);
            if f.len() > max_b {
                e = e.saturating_sub(f.len() - max_b).min(e - 1);
            }
        }
    }
    (ls, os, f)
}

fn to_sel((l, score): (&Lesson, f64), mid: &str) -> SelectedLesson {
    let stamp = if l.stamp.is_empty() {
        l.compute_stamp()
    } else {
        l.stamp.clone()
    };
    SelectedLesson {
        id: l.id.clone(),
        version: l.version,
        stamp,
        state: l.state,
        transferability: l.transferability,
        score,
        provenance_tag: prov_tag(l, mid),
        summary: l.summary.clone(),
        body: l.body.clone(),
    }
}

/// Deterministically rank lessons & active oracles into a `<stored-data>` fenced brief (`#153`).
pub fn select_packet(
    lessons: &[Lesson],
    oracles: &[OraclePack],
    c: &Constitution,
    req: &SelectRequest,
    suite: Option<&SuiteSnapshot>,
) -> SelectResponse {
    use LessonState::{Canary, Graduated, Ratified};
    let episode_token = format!("ep_{}", uuid_v7());
    let files: Vec<String> = req.files.iter().map(|f| normalize_posix_rel(f)).collect();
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
    let (mut ac, mut rat, mut can, mut grad) = (HashMap::new(), vec![], vec![], vec![]);
    for l in lessons {
        if matches!(l.state, Ratified | Canary | Graduated) && passes(l, &q, &mut ac) {
            match l.state {
                Ratified => rat.push(l),
                Canary if req.include_canary => can.push(l),
                Graduated if l.graduated_oracle_id.is_some() => grad.push(l),
                _ => {}
            }
        }
    }
    let (b, mid) = (&c.budget, req.model_id.as_str());
    let want_c = req.include_canary && b.max_canaries_per_select > 0;
    let mut r_rat = score_pool(&rat, &q);
    r_rat.truncate(b.max_lessons_per_select);
    let mut chosen_l: Vec<_> = r_rat.into_iter().map(|x| to_sel(x, mid)).collect();
    let mut r_can = if want_c { score_pool(&can, &q) } else { vec![] };
    let mut canary_arm = if r_can.is_empty() {
        CanaryArm::None
    } else if req.episode_seq % 2 == 0 {
        r_can.truncate(b.max_canaries_per_select);
        chosen_l.extend(r_can.into_iter().map(|x| to_sel(x, mid)));
        CanaryArm::Treatment
    } else {
        CanaryArm::Control
    };
    let (mut chosen_o, mut seen) = (Vec::new(), HashSet::new());
    for (gl, _) in score_pool(&grad, &q) {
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
        };
        compute_test_plan(&rq).ok()
    };
    let ctx = !q.files.is_empty() || suite.is_some();
    let test_policy = match req.repo_root.as_deref() {
        Some(r) => tp_for(r, None).or_else(|| ctx.then(|| tp_for(r, Some(""))).flatten()),
        None if ctx => tp_for(Path::new("."), Some("")),
        None => None,
    };
    let pv = test_policy.as_ref().map_or("NONE", |p| p.verdict.as_str());
    let ca = canary_arm.as_str();
    let hdr = format!("episode: {episode_token} | canary_arm: {ca} | test_policy: {pv}");
    let mb = req
        .budget_bytes
        .map_or(b.max_brief_bytes, |x| x.min(b.max_brief_bytes));
    let (lessons, oracles, mut brief_fenced) = pack_brief(&hdr, chosen_l, chosen_o, mb);
    if canary_arm == CanaryArm::Treatment && !lessons.iter().any(|l| l.state == Canary) {
        canary_arm = CanaryArm::None;
        brief_fenced = brief_fenced.replacen("canary_arm: treatment", "canary_arm: none", 1);
    }
    let brief_bytes = brief_fenced.len();
    SelectResponse {
        episode_token,
        canary_arm,
        lessons,
        oracles,
        test_policy,
        brief_fenced,
        brief_bytes,
    }
}

#[cfg(test)]
#[path = "select_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
