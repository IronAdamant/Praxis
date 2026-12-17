//! Zero-LLM failure clustering, candidate lesson synthesis, and Velum redaction/scrubbing.

use std::collections::{BTreeMap, BTreeSet};

use crate::adapters_suite::FailureCapsuleData;
use crate::constitution::Constitution;
use crate::path_norm::normalize_posix_rel;
use crate::schema::{
    Episode, ErrorCode, FailureClass, Lesson, LessonKind, LessonState,
    PendingDistillationCluster as Cluster, PraxisError, StoreState, Transferability, WalRecord,
};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;
use crate::velum::privacy::{redact, PrivacyMode};
use crate::velum::unicode::{strip_invisible, tombstone_canonical};
use LessonKind::{AntiPattern, Heuristic};
use LessonState::{Candidate, Pruned, Reverted, Tombstoned};

type Res<T> = Result<T, PraxisError>;

macro_rules! chk {
    ($ok:expr => $c:ident, $($a:tt)+) => {
        if !($ok) { return Err(PraxisError::new(ErrorCode::$c, format!($($a)+))); }
    };
}
macro_rules! jobj {
    ($($k:literal : $v:expr),+ $(,)?) => { JsonValue::object(vec![$(($k, $v)),+]) };
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DistillOptions {
    pub dry_run: bool,
    pub capsules: Vec<FailureCapsuleData>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DistillResult {
    pub new_candidates: Vec<Lesson>,
    pub pending_clusters: Vec<Cluster>,
    pub records: Vec<WalRecord>,
    pub rejected_tombstoned: Vec<String>,
    pub rejected_secrets: Vec<String>,
}

impl DistillResult {
    pub fn to_json(&self) -> JsonValue {
        let ja = JsonValue::Array;
        let sa = |v: &[String]| ja(v.iter().cloned().map(JsonValue::Str).collect());
        let nc = ja(self.new_candidates.iter().map(Lesson::to_json).collect());
        let pc = ja(self.pending_clusters.iter().map(Cluster::to_json).collect());
        let rc = ja(self.records.iter().map(WalRecord::to_json).collect());
        jobj! { "new_candidates": nc, "pending_clusters": pc, "records": rc,
        "rejected_tombstoned": sa(&self.rejected_tombstoned),
        "rejected_secrets": sa(&self.rejected_secrets) }
    }
}

pub(crate) fn norm_key(raw: &str) -> String {
    tombstone_canonical(raw)
}

pub(crate) fn truncate_utf8(s: &str, max: usize) -> String {
    let mut e = max.min(s.len());
    while e > 0 && !s.is_char_boundary(e) {
        e -= 1;
    }
    s[..e].into()
}

pub(crate) fn slugify(raw: &str, max: usize) -> String {
    let mut o = String::new();
    for ch in raw.chars() {
        match ch {
            c if c.is_ascii_alphanumeric() => o.push(c.to_ascii_lowercase()),
            _ if !o.is_empty() && !o.ends_with('_') => o.push('_'),
            _ => {}
        }
        if o.len() >= max {
            break;
        }
    }
    let t = o.trim_matches('_');
    if t.is_empty() { "lesson" } else { t }.into()
}

fn ne<'a>(a: &'a str, b: &'a str) -> &'a str {
    let t = a.trim();
    if t.is_empty() {
        b.trim()
    } else {
        t
    }
}

fn home_span(b: &[u8], i: usize) -> Option<usize> {
    let sep = |x| x == b'\\' || x == b'/';
    let ci = |o, l: &[u8]| {
        b.get(o..o + l.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(l))
    };
    if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b"_-./".contains(&b[i - 1])) {
        return None;
    }
    let vp = b.len() >= i + 4 && sep(b[i]) && b[i + 1] == b[i] && b"?.".contains(&b[i + 2]);
    let vp = vp && sep(b[i + 3]);
    let p = i + usize::from(vp) * 4;
    let w = b.len() >= p + 9 && b[p].is_ascii_alphabetic() && b[p + 1] == b':' && sep(b[p + 2]);
    let u = match () {
        _ if w && ci(p + 3, b"users") && sep(b[p + 8]) => p + 9,
        _ if !vp && b[i] == b'/' && ci(i + 1, b"users/") => i + 7,
        _ if !vp && b[i] == b'/' && ci(i + 1, b"home/") => i + 6,
        _ => return None,
    };
    let mut e = u;
    while e < b.len() && (b[e].is_ascii_alphanumeric() || b"_-.".contains(&b[e])) {
        e += 1;
    }
    (e > u).then_some(e)
}

fn has_span(s: &str) -> bool {
    s.char_indices()
        .any(|(i, _)| home_span(s.as_bytes(), i).is_some())
}

pub(crate) fn has_home_path(s: &str) -> bool {
    has_span(&strip_invisible(s))
}

pub(crate) fn scrub_home_paths(s: &str) -> String {
    if !has_home_path(s) {
        return s.into();
    }
    let w = if has_span(s) {
        s.into()
    } else {
        strip_invisible(s)
    };
    let (b, mut out, mut i) = (w.as_bytes(), String::with_capacity(w.len()), 0);
    while i < w.len() {
        if let Some(e) = home_span(b, i) {
            out.push('~');
            i = e;
        } else {
            let c = w[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn strict_redact(fld: &str, text: &str) -> Res<String> {
    let r = redact(text, PrivacyMode::Strict)
        .map_err(|e| PraxisError::new(ErrorCode::SecretRejected, format!("scan {fld}: {e}")))?;
    let mut ks: Vec<_> = r.findings.iter().map(|f| f.rule.as_str()).collect();
    ks.sort();
    ks.dedup();
    chk!(!r.rejected && ks.is_empty() => SecretRejected, "secret in {fld}: {}", ks.join(","));
    Ok(scrub_home_paths(&r.text))
}

fn sdedup_all(vs: &mut [&mut Vec<String>]) {
    for v in vs {
        v.retain(|s| !s.is_empty());
        v.sort();
        v.dedup();
    }
}

/// Validate body cap, Velum strict redaction, home-path scrub, NFKC tombstones, and repo scope.
pub fn validate_and_prepare_lesson(
    st: &StoreState,
    c: &Constitution,
    mut d: Lesson,
    pid: &str,
) -> Res<Lesson> {
    let lim = c.budget.max_lesson_body_bytes;
    chk!(!d.summary.trim().is_empty() => UsageError, "empty lesson summary");
    chk!(d.body.len() <= lim => BodyTooLarge, "body {} > {lim}", d.body.len());
    let rh = d.tombstone_hash();
    d.summary = strict_redact("summary", d.summary.trim())?;
    d.body = strict_redact("body", d.body.trim())?;
    chk!(d.body.len() <= lim => BodyTooLarge, "body {} > {lim}", d.body.len());
    let (ms, pv) = (&mut d.match_spec, &mut d.provenance);
    let ps = d.anchor_files.iter_mut().chain(&mut ms.path_globs);
    ps.for_each(|p| *p = normalize_posix_rel(p));
    ms.error_keys.iter_mut().for_each(|k| *k = k.trim().into());
    pv.origin_projects.push(pid.into());
    sdedup_all(&mut [&mut d.anchor_files, &mut ms.path_globs, &mut ms.error_keys]);
    sdedup_all(&mut [&mut ms.languages, &mut ms.roles, &mut pv.source_episodes]);
    sdedup_all(&mut [&mut pv.origin_projects, &mut pv.validated_on_models]);
    ms.risk_tiers.sort();
    ms.risk_tiers.dedup();
    let ch = d.tombstone_hash();
    let blk = st.tombstones.contains_key(&rh) || st.tombstones.contains_key(&ch);
    chk!(!blk => TombstonedPattern, "tombstoned {ch}");
    if d.id.trim().is_empty() {
        let ks = &d.match_spec.error_keys;
        let k0 = ks.first().map_or(d.summary.as_str(), String::as_str);
        let (kd, kj, sm) = (d.kind.as_str(), ks.join(","), norm_key(&d.summary));
        let h = &sha256_hex(format!("{pid}|{kd}|{kj}|{sm}").as_bytes())[..8];
        d.id = format!("lsn_{}_{h}", slugify(k0, 24));
    }
    if let Some(p) = st.lessons.get(&d.id) {
        let lr = c.revert.reverts_before_tombstone;
        chk!(p.state != Tombstoned && p.telemetry.revert_count < lr => TombstonedPattern, "tomb");
        if p.state == Reverted {
            (d.version, d.supersedes) = (p.version + 1, Some(p.id.clone()));
            d.telemetry.revert_count = p.telemetry.revert_count;
        }
    }
    (d.version, d.is_current) = (d.version.max(1), true);
    (d.scope, d.state, d.activation) = (format!("repo:{pid}"), Candidate, None);
    let t = d.telemetry.target_episodes;
    let bt = if t == 0 { c.canary.default_episodes } else { t };
    let (fl, ce) = (c.applicable_canary_floor(&d), c.canary.ceiling_episodes);
    d.telemetry.target_episodes = bt.clamp(fl, ce);
    d.stamp = d.compute_stamp();
    Ok(d)
}

#[derive(Default)]
struct Grp<'a> {
    raw: String,
    fc: Option<FailureClass>,
    eps: Vec<&'a Episode>,
    seen: BTreeSet<String>,
    globs: BTreeSet<String>,
    snips: Vec<String>,
    proofs: u32,
    flags: u8,
}

fn collect_groups<'a>(eps: &[&'a Episode]) -> BTreeMap<String, Grp<'a>> {
    let mut out: BTreeMap<String, Grp<'a>> = BTreeMap::new();
    for &ep in eps {
        let p01 = ep.signals.critic_confirmed_p0 + ep.signals.critic_confirmed_p1 > 0;
        let cfv = ep.signals.causal_fix_verified;
        for sig in &ep.failure_signatures {
            let nk = norm_key(&sig.error_key);
            if nk.is_empty() {
                continue;
            }
            let g = out.entry(nk).or_default();
            let raw = sig.error_key.trim();
            g.raw.is_empty().then(|| g.raw = raw.into());
            g.fc.get_or_insert(sig.failure_class);
            let add = g.seen.insert(ep.id.clone());
            add.then(|| g.eps.push(ep));
            let fb = ep.touched_files.first().map_or("*", String::as_str);
            let glob = normalize_posix_rel(ne(&sig.file_glob, fb));
            (!glob.is_empty()).then(|| g.globs.insert(glob.clone()));
            let cau = cfv || (sig.resolved_by_episode && p01);
            g.flags |= u8::from(sig.resolved_by_episode) | (u8::from(cau) << 1);
            g.proofs += u32::from(add && (cfv || sig.resolved_by_episode));
            if g.snips.len() < 5 {
                let x = &ep.extra;
                let ex = x.get("log_snippet").or_else(|| x.get("snippet"));
                let t = ex.and_then(JsonValue::as_str).map(str::trim);
                let t = t.filter(|s| !s.is_empty());
                let src = t.map_or_else(|| format!("{}: {} on {glob}", ep.id, g.raw), Into::into);
                let ok = redact(&src, PrivacyMode::Redact);
                let sf = match ok {
                    Ok(r) => scrub_home_paths(&r.text),
                    Err(_) => format!("{}: {} [REDACTED]", ep.id, g.raw),
                };
                let sn = truncate_utf8(&sf, 240);
                (!g.snips.contains(&sn)).then(|| g.snips.push(sn));
            }
        }
    }
    out
}

fn draft_of(
    cap: Option<&FailureCapsuleData>,
    grp: Option<&Grp<'_>>,
    nk: &str,
    lim: usize,
    ts: u64,
) -> Option<Lesson> {
    let tf = Transferability::CodebaseFact;
    let mut l = Lesson {
        transferability: tf,
        ..Default::default()
    };
    let (ms, pv) = (&mut l.match_spec, &mut l.provenance);
    let ok_g = |g: &&Grp<'_>| (g.flags & 2) != 0 || (g.seen.len() >= 2 && (g.flags & 1) != 0);
    if let Some(d) = cap {
        let (cf, de, gr) = (
            d.causal_fact.trim(),
            d.forbidden_dead_end.trim(),
            d.guardrail.trim(),
        );
        let rk = ne(&d.error_key, grp.map_or(nk, |g| &g.raw));
        l.kind = [Heuristic, AntiPattern][usize::from(!de.is_empty() && gr.is_empty())];
        let s0 = ne(ne(gr, cf), de);
        l.summary = if s0.is_empty() {
            format!("Avoid {rk}")
        } else {
            s0.into()
        };
        let it = [("Causal fact", cf), ("Avoid", de), ("Guardrail", gr)].into_iter();
        let pts: Vec<_> = it
            .filter(|&(_, v)| !v.is_empty())
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        l.body = truncate_utf8(&pts.join("\n"), lim);
        ms.error_keys.push(rk.into());
        ms.path_globs.push(d.file_glob.trim().into());
    } else {
        let g = grp.filter(ok_g)?;
        let fc = g.fc.unwrap_or_default();
        let gl: Vec<_> = g.globs.iter().take(3).cloned().collect();
        let hint = if gl.is_empty() {
            "matching files".into()
        } else {
            gl.join(", ")
        };
        let es: Vec<_> = g.seen.iter().take(5).cloned().collect();
        l.kind = [Heuristic, AntiPattern][usize::from(fc == FailureClass::DeterministicRegression)];
        l.summary = format!("Guard against {} ({}) in {hint}", g.raw, fc.as_str());
        let (rk, n, el) = (&g.raw, g.seen.len(), es.join(", "));
        l.body = truncate_utf8(
            &format!("Observed {rk} in {n} ep(s) [{el}]; fix on {hint}."),
            lim,
        );
        ms.error_keys.push(g.raw.clone());
    }
    let (mut mn, mut mx) = (u64::MAX, 0u64);
    if let Some(g) = grp {
        ms.path_globs.extend(g.globs.iter().cloned());
        pv.source_episodes.extend(g.seen.iter().cloned());
        pv.causal_proof_count = g.proofs;
        let mut mods = BTreeSet::new();
        for ep in &g.eps {
            (mn, mx) = (mn.min(ep.timestamp_ms), mx.max(ep.timestamp_ms));
            l.anchor_files.extend(ep.touched_files.iter().cloned());
            ms.languages.extend(ep.languages.iter().cloned());
            ms.risk_tiers.push(ep.risk_tier);
            ms.roles.push(ep.role.clone());
            (!ep.model_id.is_empty()).then(|| mods.insert(ep.model_id.clone()));
        }
        pv.authored_by_model = mods.into_iter().next().unwrap_or_default();
    }
    (pv.created_at_ms, pv.updated_at_ms) = if mn == u64::MAX { (ts, ts) } else { (mn, mx) };
    pv.causal_proof_count = pv.causal_proof_count.max(u32::from(cap.is_some()));
    Some(l)
}

fn rm_clusters(st: &StoreState, ks: &BTreeSet<String>, out: &mut Vec<WalRecord>) {
    for (id, cl) in &st.pending_clusters {
        ks.contains(&norm_key(&cl.error_key))
            .then(|| out.push(WalRecord::RemoveCluster { id: id.clone() }));
    }
}

/// Pure deterministic zero-LLM distillation over `(StoreState, Constitution)`.
pub fn distill_state(
    st: &StoreState,
    c: &Constitution,
    pid: &str,
    opts: &DistillOptions,
) -> DistillResult {
    let mut out = DistillResult::default();
    let ok = |e: &&Episode| pid.is_empty() || e.project_id.is_empty() || e.project_id == pid;
    let mut eps: Vec<&Episode> = st.episodes.iter().filter(ok).collect();
    eps.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.id.cmp(&b.id)));
    let max_ts = eps.iter().map(|e| e.timestamp_ms).max().unwrap_or(0);
    let groups = collect_groups(&eps);
    let mut caps: BTreeMap<String, &FailureCapsuleData> = BTreeMap::new();
    for cap in &opts.capsules {
        let ek = cap.error_key.trim();
        let fb = ne(&cap.guardrail, &cap.causal_fact);
        let k = if ek.is_empty() {
            slugify(fb, 32)
        } else {
            norm_key(ek)
        };
        (!k.is_empty()).then(|| caps.entry(k).or_insert(cap));
    }
    let (scope, mut cov) = (format!("repo:{pid}"), BTreeSet::new());
    for l in st.lessons.values() {
        let live = !matches!(l.state, Reverted | Pruned | Tombstoned);
        if live && (l.scope == scope || scope == "repo:") {
            cov.extend(l.match_spec.error_keys.iter().map(|k| norm_key(k)));
        }
    }
    let (mut work, lim) = (st.clone(), c.budget.max_lesson_body_bytes);
    let keys: BTreeSet<String> = groups.keys().chain(caps.keys()).cloned().collect();
    for nk in keys {
        if cov.contains(&nk) {
            continue;
        }
        let (grp, cap) = (groups.get(&nk), caps.get(&nk).copied());
        if let Some(d) = draft_of(cap, grp, &nk, lim, max_ts) {
            match validate_and_prepare_lesson(&work, c, d, pid) {
                Ok(l) => {
                    cov.insert(nk.clone());
                    let rec = WalRecord::UpsertLesson(l.clone());
                    work.apply(&rec);
                    out.new_candidates.push(l);
                    out.records.push(rec);
                    rm_clusters(st, &BTreeSet::from([nk]), &mut out.records);
                }
                Err(e) if e.code == ErrorCode::TombstonedPattern => {
                    out.rejected_tombstoned.push(nk)
                }
                Err(e) if e.code == ErrorCode::SecretRejected => out.rejected_secrets.push(nk),
                Err(_) => {}
            }
        } else if let Some(g) = grp.filter(|g| g.seen.len() >= 2) {
            let h = sha256_hex(format!("{pid}|{nk}").as_bytes());
            let id = format!("cl_{}_{}", slugify(&g.raw, 20), &h[..8]);
            let t0 = g.eps.iter().map(|e| e.timestamp_ms).min().unwrap_or(0);
            let t1 = g.eps.iter().map(|e| e.timestamp_ms).max().unwrap_or(0);
            let cl = Cluster {
                id,
                error_key: g.raw.clone(),
                failure_class: g.fc.unwrap_or_default(),
                episode_ids: g.seen.iter().cloned().collect(),
                file_globs: g.globs.iter().cloned().collect(),
                snippets: g.snips.clone(),
                created_at_ms: t0,
                updated_at_ms: t1,
                extra: BTreeMap::new(),
            };
            let diff = st.pending_clusters.get(&cl.id) != Some(&cl);
            diff.then(|| out.records.push(WalRecord::UpsertCluster(cl.clone())));
            out.pending_clusters.push(cl);
        }
    }
    let _ = opts.dry_run;
    out
}

/// Validate and accept a host-agent distilled draft lesson (still gated by Velum + NFKC tombstones).
pub fn submit_agent_draft(
    st: &StoreState,
    c: &Constitution,
    pid: &str,
    mut d: Lesson,
) -> Res<Vec<WalRecord>> {
    // What a draft says about its own proof is the caller's word: it is not kept.
    let (pv, t) = (&mut d.provenance, d.telemetry.target_episodes);
    (pv.causal_proof_count, pv.validated_on_models) = (0, Vec::new());
    d.telemetry = Default::default();
    d.telemetry.target_episodes = t;
    d.graduated_oracle_id = None;
    let prep = validate_and_prepare_lesson(st, c, d, pid)?;
    let ek = &prep.match_spec.error_keys;
    let ks = ek.iter().map(|k| norm_key(k)).collect();
    let mut recs = vec![WalRecord::UpsertLesson(prep)];
    rm_clusters(st, &ks, &mut recs);
    Ok(recs)
}

#[cfg(test)]
mod tests {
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
            st.apply(&WalRecord::AppendEpisode(e));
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
}
