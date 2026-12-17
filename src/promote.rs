//! Cross-repo scope firewall and read-only Relatum/Mnema/domain promotion emitters.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::activation;
use crate::constitution::Constitution;
use crate::distill::{has_home_path, norm_key, scrub_home_paths, slugify};
use crate::schema::{
    ErrorCode, Lesson, LessonKind, LessonState, PraxisError, StoreState, WalRecord,
};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;
use crate::velum::privacy::{redact, PrivacyMode};
use crate::velum::unicode::strip_invisible;

const REPO_PREFIXES: &str = "src/ tests/ test/ crates/ lib/ pkg/ cmd/ app/ internal/ packages/ modules/ config/ scripts/ fixtures/ .praxis/ .agent/ .agents/ .claude/ .git/ .swarmnotes/ .trammel/ .chisel/ .probatio/ .adsertio/ .libellus/ .mnema/";
const FILE_EXTS: &str = ".rs .py .ts .tsx .js .jsx .go .c .cc .cpp .h .hpp .java .kt .rb .cs .swift .toml .json .yaml .yml .md .sh .ps1 .sql .env .lock .wal .snap .db .txt .log .xml .html .css";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PromoteTarget {
    Relatum,
    Mnema,
    Domain,
}

impl PromoteTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relatum => "relatum",
            Self::Mnema => "mnema",
            Self::Domain => "domain",
        }
    }

    pub fn parse(s: &str) -> Result<Self, PraxisError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "relatum" => Ok(Self::Relatum),
            "mnema" => Ok(Self::Mnema),
            "domain" => Ok(Self::Domain),
            _ => Err(err(ErrorCode::UsageError, format!("invalid target '{s}'"))),
        }
    }
}

impl fmt::Display for PromoteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PromoteArtifact {
    pub target: PromoteTarget,
    pub lesson_id: String,
    pub scope: String,
    pub payload: JsonValue,
    pub records: Vec<WalRecord>,
}

impl PromoteArtifact {
    pub fn to_json(&self) -> JsonValue {
        let recs = self.records.iter().map(WalRecord::to_json).collect();
        JsonValue::object(vec![
            ("target", js(self.target.as_str())),
            ("lesson_id", js(&self.lesson_id)),
            ("scope", js(&self.scope)),
            ("payload", self.payload.clone()),
            ("records", JsonValue::Array(recs)),
        ])
    }
}

fn err(c: ErrorCode, m: impl Into<String>) -> PraxisError {
    PraxisError::new(c, m)
}

fn js(s: impl Into<String>) -> JsonValue {
    JsonValue::Str(s.into())
}

fn check_velum_strict(fld: &str, text: &str) -> Result<(), PraxisError> {
    let r = redact(text, PrivacyMode::Strict)
        .map_err(|e| err(ErrorCode::SecretRejected, format!("scan {fld}: {e}")))?;
    if r.rejected || !r.findings.is_empty() {
        let mut ks: Vec<_> = r.findings.iter().map(|f| f.rule.as_str()).collect();
        ks.sort();
        ks.dedup();
        return Err(err(
            ErrorCode::SecretRejected,
            format!("secret in {fld}: {}", ks.join(",")),
        ));
    }
    if has_home_path(text) {
        return Err(err(
            ErrorCode::SecretRejected,
            format!("home path rejected in {fld}"),
        ));
    }
    Ok(())
}

fn detect_repo_token(text: &str) -> Option<String> {
    let clean = strip_invisible(text);
    for raw in clean.split_whitespace() {
        let tok = raw.trim_matches(|c: char| "\"'`()[]{},;:".contains(c));
        if tok.is_empty() {
            continue;
        }
        let norm = tok.replace('\\', "/");
        let low = norm.to_ascii_lowercase();
        if low.starts_with("http://") || low.starts_with("https://") {
            continue;
        }
        let hash_id = low.starts_with("file://")
            || low.starts_with("repo:sha256:")
            || low
                .strip_prefix("sha256:")
                .is_some_and(|h| h.len() >= 16 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        let b = norm.as_bytes();
        let win_abs = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/';
        let abs = win_abs
            || ["//?/", "//./", "//", "./", "../", "~/"]
                .iter()
                .any(|p| norm.starts_with(p))
            || (norm.starts_with('/') && norm.len() > 1 && norm[1..].contains('/'));
        let rel = REPO_PREFIXES.split(' ').any(|p| low.starts_with(p))
            || (norm.contains('/')
                && !norm.contains('<')
                && FILE_EXTS.split(' ').any(|e| low.ends_with(e)));
        if hash_id || abs || rel {
            return Some(tok.into());
        }
    }
    None
}

/// Scrub and validate `summary` & `body` for cross-repo graduation (Scope Firewall §4.4).
pub fn scrub_for_cross_repo(summary: &str, body: &str) -> Result<(String, String), PraxisError> {
    check_velum_strict("summary", summary)?;
    check_velum_strict("body", body)?;
    for (fld, txt) in [("summary", summary), ("body", body)] {
        if let Some(tok) = detect_repo_token(txt) {
            return Err(err(
                ErrorCode::GateFailed,
                format!("repo path/id in {fld}: '{tok}'"),
            ));
        }
    }
    Ok((summary.trim().into(), body.trim().into()))
}

fn match_sig(l: &Lesson) -> (LessonKind, Vec<String>) {
    let mut ks: Vec<String> = l
        .match_spec
        .error_keys
        .iter()
        .map(|k| norm_key(k))
        .filter(|k| !k.is_empty())
        .collect();
    ks.sort();
    ks.dedup();
    if ks.is_empty() {
        ks.push(format!("sum:{}", norm_key(&l.summary)));
    }
    (l.kind, ks)
}

fn lesson_projects(l: &Lesson) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = l
        .provenance
        .origin_projects
        .iter()
        .map(|p| p.trim().into())
        .filter(|p: &String| !p.is_empty())
        .collect();
    if let Some(p) = l
        .scope
        .strip_prefix("repo:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.insert(p.into());
    }
    out
}

fn render_skill_md(l: &Lesson, sum: &str, body: &str) -> String {
    let langs = if l.match_spec.languages.is_empty() {
        "any".into()
    } else {
        l.match_spec.languages.join(", ")
    };
    let keys = if l.match_spec.error_keys.is_empty() {
        "none".into()
    } else {
        l.match_spec.error_keys.join(", ")
    };
    format!("---\nname: {}\nsource: praxis\nlesson_id: {}\nstamp: {}\nscope: {}\nlanguages: [{langs}]\nerror_keys: [{keys}]\n---\n\n# {sum}\n\n{body}\n", slugify(&l.id, 48), l.id, l.stamp, l.scope)
}

fn prepare_domain(
    local: &StoreState,
    global: Option<&StoreState>,
    c: &Constitution,
    l: &Lesson,
    domain_name: Option<&str>,
) -> Result<PromoteArtifact, PraxisError> {
    let (sum, body) = scrub_for_cross_repo(&l.summary, &l.body)?;
    let (sig, mut projects, mut models, mut srcs) =
        (match_sig(l), BTreeSet::new(), BTreeSet::new(), Vec::new());
    let all = local
        .lessons
        .values()
        .chain(global.into_iter().flat_map(|g| g.lessons.values()));
    for o in all.filter(|o| match_sig(o) == sig) {
        if matches!(o.state, LessonState::Reverted | LessonState::Tombstoned)
            || o.telemetry.revert_count > 0
        {
            return Err(err(
                ErrorCode::GateFailed,
                format!("unresolved revert on '{}'", o.id),
            ));
        }
        if o.is_active() || (o.state == LessonState::Graduated && o.activation_valid()) {
            projects.extend(lesson_projects(o));
            models.extend(o.provenance.validated_on_models.iter().cloned());
            srcs.push(o);
        }
    }
    let min_r = c.graduation.min_distinct_repos_for_domain as usize;
    if projects.len() < min_r {
        return Err(err(
            ErrorCode::GateFailed,
            format!(
                "need >= {min_r} distinct active repos (got {})",
                projects.len()
            ),
        ));
    }
    let dom = slugify(
        domain_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| l.match_spec.languages.first().map(String::as_str))
            .unwrap_or("general"),
        32,
    );
    let scope = format!("domain:{dom}");
    let seed = format!("{scope}|{}|{}", sig.0.as_str(), sig.1.join(","));
    let mut p = l.clone();
    p.id = format!("lsn_dom_{dom}_{}", &sha256_hex(seed.as_bytes())[..8]);
    (p.version, p.is_current, p.supersedes) = (1, true, None);
    (p.scope, p.state, p.summary, p.body) = (scope.clone(), LessonState::Ratified, sum, body);
    p.anchor_files.clear();
    p.match_spec
        .path_globs
        .retain(|g| !g.contains('/') || g.contains('*'));
    p.provenance.origin_projects = projects.iter().cloned().collect();
    p.provenance.validated_on_models = models.into_iter().collect();
    p.extra = BTreeMap::new();
    let ts = p
        .provenance
        .updated_at_ms
        .max(p.provenance.created_at_ms)
        .max(1);
    if !activation::inherit(&mut p, &srcs, ts) {
        return Err(err(
            ErrorCode::GateFailed,
            "cannot inherit activation: every source lesson must be active",
        ));
    }
    p.stamp = p.compute_stamp();
    let repos = projects.into_iter().map(js).collect();
    let payload = JsonValue::object(vec![
        ("format", js("praxis_domain_lesson_v1")),
        ("scope", js(&scope)),
        ("distinct_repos", JsonValue::Array(repos)),
        ("lesson", p.to_json()),
    ]);
    Ok(PromoteArtifact {
        target: PromoteTarget::Domain,
        lesson_id: p.id.clone(),
        scope,
        payload,
        records: vec![WalRecord::upsert_lesson(p)],
    })
}

/// Prepare a read-only promotion artifact for `Relatum`, `Mnema`, or cross-repo `Domain` (§4.4).
pub fn prepare_promotion(
    local: &StoreState,
    global: Option<&StoreState>,
    c: &Constitution,
    lesson_id: &str,
    target: PromoteTarget,
    domain_name: Option<&str>,
) -> Result<PromoteArtifact, PraxisError> {
    let l = local
        .lessons
        .get(lesson_id)
        .or_else(|| global.and_then(|g| g.lessons.get(lesson_id)))
        .ok_or_else(|| {
            err(
                ErrorCode::UsageError,
                format!("lesson '{lesson_id}' not found"),
            )
        })?;
    if target == PromoteTarget::Mnema && l.state == LessonState::Tombstoned {
        let prev = redact(&l.summary, PrivacyMode::Redact)
            .map_or_else(|_| "[REDACTED]".into(), |r| scrub_home_paths(&r.text));
        let payload = JsonValue::object(vec![
            ("format", js("mnema_skill_v1")),
            ("action", js("tombstone")),
            ("read_only_export", JsonValue::Bool(true)),
            ("lesson_id", js(&l.id)),
            ("tombstone_hash", js(l.tombstone_hash())),
            ("summary_preview", js(prev)),
        ]);
        return Ok(PromoteArtifact {
            target,
            lesson_id: l.id.clone(),
            scope: l.scope.clone(),
            payload,
            records: Vec::new(),
        });
    }
    let th = l.tombstone_hash();
    if l.state == LessonState::Tombstoned
        || local.tombstones.contains_key(&th)
        || global.is_some_and(|g| g.tombstones.contains_key(&th))
    {
        return Err(err(
            ErrorCode::TombstonedPattern,
            format!("'{}' tombstoned", l.id),
        ));
    }
    let ok = match target {
        PromoteTarget::Domain => l.is_active(),
        PromoteTarget::Relatum | PromoteTarget::Mnema => {
            l.is_active() || (l.state == LessonState::Graduated && l.activation_valid())
        }
    };
    if !ok || l.telemetry.revert_count > 0 {
        let why = activation::why_not_active(l).unwrap_or_else(|| l.state.as_str().into());
        return Err(err(
            ErrorCode::GateFailed,
            format!(
                "'{}' ineligible ({why}, rev={})",
                l.id, l.telemetry.revert_count
            ),
        ));
    }
    match target {
        PromoteTarget::Domain => prepare_domain(local, global, c, l, domain_name),
        PromoteTarget::Relatum => {
            check_velum_strict("summary", &l.summary)?;
            check_velum_strict("body", &l.body)?;
            let payload = JsonValue::object(vec![
                ("format", js("relatum_rule_v1")),
                ("read_only_export", JsonValue::Bool(true)),
                ("lesson_id", js(&l.id)),
                ("stamp", js(&l.stamp)),
                ("scope", js(&l.scope)),
                ("title", js(l.summary.trim())),
                ("body", js(l.body.trim())),
                ("match", l.match_spec.to_json()),
                ("provenance", l.provenance.to_json()),
            ]);
            Ok(PromoteArtifact {
                target,
                lesson_id: l.id.clone(),
                scope: l.scope.clone(),
                payload,
                records: Vec::new(),
            })
        }
        PromoteTarget::Mnema => {
            let (sum, body) = scrub_for_cross_repo(&l.summary, &l.body)?;
            let payload = JsonValue::object(vec![
                ("format", js("mnema_skill_v1")),
                ("action", js("draft")),
                ("read_only_export", JsonValue::Bool(true)),
                ("lesson_id", js(&l.id)),
                ("stamp", js(&l.stamp)),
                ("skill_md", js(render_skill_md(l, &sum, &body))),
            ]);
            Ok(PromoteArtifact {
                target,
                lesson_id: l.id.clone(),
                scope: l.scope.clone(),
                payload,
                records: Vec::new(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rat(id: &str, proj: &str, sum: &str, body: &str) -> Lesson {
        let mut l = Lesson::default();
        (l.id, l.scope, l.state, l.summary, l.body) = (
            id.into(),
            format!("repo:{proj}"),
            LessonState::Ratified,
            sum.into(),
            body.into(),
        );
        (l.match_spec.languages, l.match_spec.error_keys) =
            (vec!["rust".into()], vec!["os_error_5".into()]);
        (
            l.provenance.origin_projects,
            l.provenance.validated_on_models,
        ) = (vec![proj.into()], vec!["g4".into()]);
        l.activation = Some(crate::schema::Activation {
            by: activation::BY_PERSON.into(),
            at_ms: 1000,
            text: l.text_stamp(),
            evidence: Vec::new(),
            approver: "tester".into(),
            ..Default::default()
        });
        l.stamp = l.compute_stamp();
        l
    }

    #[test]
    fn scrub_and_scope_firewall_promotion_contract() {
        assert_eq!(
            PromoteTarget::parse("DOMAIN").unwrap(),
            PromoteTarget::Domain
        );
        assert_eq!(
            PromoteTarget::parse("bad").unwrap_err().code,
            ErrorCode::UsageError
        );
        assert!(scrub_for_cross_repo(
            "Retry EACCES/ERROR_SHARING_VIOLATION.",
            "Drop handles on macOS/Linux/Windows."
        )
        .is_ok());
        for b in [
            "ghp_1234567890abcdef1234567890abcdef1234",
            "/Users/alice/r/a.rs",
            "C:\\Users\\Bob\\a.rs",
        ] {
            assert_eq!(
                scrub_for_cross_repo("Ok", b).unwrap_err().code,
                ErrorCode::SecretRejected
            );
        }
        for b in [
            "Edit src/store.rs",
            "Match src/foo/*.rs",
            "Check crates/a/lib.rs",
            "repo:sha256:0123456789abcdef",
        ] {
            assert_eq!(
                scrub_for_cross_repo("Ok", b).unwrap_err().code,
                ErrorCode::GateFailed
            );
        }
        let (c, mut loc, mut glb) = (
            Constitution::default(),
            StoreState::new(),
            StoreState::new(),
        );
        loc.apply(&WalRecord::upsert_lesson(rat(
            "l1",
            "pa",
            "Drop handle before rename.",
            "Windows locks open files.",
        )));
        assert_eq!(
            prepare_promotion(&loc, Some(&glb), &c, "l1", PromoteTarget::Domain, None)
                .unwrap_err()
                .code,
            ErrorCode::GateFailed
        );
        let rel = prepare_promotion(&loc, None, &c, "l1", PromoteTarget::Relatum, None).unwrap();
        let mn = prepare_promotion(&loc, None, &c, "l1", PromoteTarget::Mnema, None).unwrap();
        assert!(
            rel.records.is_empty()
                && mn.records.is_empty()
                && rel.to_json().get("payload").is_some()
        );
        assert_eq!(
            mn.payload.get("action").and_then(JsonValue::as_str),
            Some("draft")
        );
        glb.apply(&WalRecord::upsert_lesson(rat(
            "l2",
            "pb",
            "Drop handle before rename.",
            "Drop first.",
        )));
        let dom = prepare_promotion(
            &loc,
            Some(&glb),
            &c,
            "l1",
            PromoteTarget::Domain,
            Some("rust"),
        )
        .unwrap();
        assert_eq!((dom.scope.as_str(), dom.records.len()), ("domain:rust", 1));
        let mut tomb = rat("lt", "pa", "Bad", "Never");
        tomb.state = LessonState::Tombstoned;
        loc.apply(&WalRecord::upsert_lesson(tomb));
        let mt = prepare_promotion(&loc, None, &c, "lt", PromoteTarget::Mnema, None).unwrap();
        assert_eq!(
            mt.payload.get("action").and_then(JsonValue::as_str),
            Some("tombstone")
        );
        assert_eq!(
            prepare_promotion(&loc, None, &c, "lt", PromoteTarget::Domain, None)
                .unwrap_err()
                .code,
            ErrorCode::TombstonedPattern
        );
    }
}
