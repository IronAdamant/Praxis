//! Candidate lesson import from memory files, Relatum `.swarmnotes`, and markdown lists.
//!
//! Every imported candidate goes through [`crate::distill::validate_and_prepare_lesson`],
//! starts in `candidate` state with `activation = None`, keeps its source provenance,
//! is idempotent across repeat imports, and is refused when matching a rejected tombstone.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::candidates_md::{
    norm_lf, parse_markdown_list, parse_memory_dir, parse_relatum_dir, RawCandidate,
};
use crate::constitution::Constitution;
use crate::distill::{slugify, validate_and_prepare_lesson};
use crate::schema::{
    ErrorCode, Lesson, LessonKind, LessonSource, LessonState, PraxisError, StoreState,
    Transferability, WalRecord, MAX_LESSON_BODY_BYTES,
};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue::{self, Array, Int, Str};

/// Source specification for importing candidate lessons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportSource {
    MemoryDir {
        path: PathBuf,
        label: String,
    },
    RelatumDir {
        path: PathBuf,
        label: String,
    },
    MarkdownList {
        path: PathBuf,
        label: String,
        heading: String,
    },
}

/// Summary of one candidate import operation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub skipped_existing: usize,
    pub skipped_tombstoned: usize,
    pub skipped_invalid: Vec<String>,
    pub records: Vec<WalRecord>,
}

impl ImportReport {
    pub fn to_json(&self) -> JsonValue {
        let arr = |xs: &[String]| Array(xs.iter().cloned().map(Str).collect());
        JsonValue::object(vec![
            ("imported_count", Int(self.imported.len() as i64)),
            ("imported_ids", arr(&self.imported)),
            ("skipped_existing", Int(self.skipped_existing as i64)),
            ("skipped_tombstoned", Int(self.skipped_tombstoned as i64)),
            ("skipped_invalid", arr(&self.skipped_invalid)),
        ])
    }
}

fn trunc_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn extract_use_for(raw: &RawCandidate) -> Vec<String> {
    let mut phrases = Vec::new();
    if !raw.summary.is_empty() {
        phrases.push(raw.summary.clone());
    }
    if !raw.tags.is_empty() {
        phrases.push(raw.tags.join(" "));
    }
    let body_snip = trunc_utf8(&raw.text, 400);
    if !body_snip.is_empty() && body_snip != raw.summary {
        phrases.push(body_snip);
    }
    phrases
}

fn build_candidate(raw: RawCandidate, project_id: &str, now_ms: u64) -> Lesson {
    let exact = norm_lf(&raw.text);
    let sha = sha256_hex(exact.as_bytes());
    let slug = slugify(&raw.summary, 24);
    let id = format!("lsn_{slug}_{}", &sha[..8]);
    let mut l = Lesson {
        id,
        version: 1,
        is_current: true,
        kind: LessonKind::Heuristic,
        transferability: Transferability::CodebaseFact,
        scope: format!("repo:{project_id}"),
        state: LessonState::Candidate,
        summary: trunc_utf8(raw.summary.trim(), 160),
        body: trunc_utf8(&exact, MAX_LESSON_BODY_BYTES),
        activation: None,
        ..Default::default()
    };
    l.match_spec.use_for = extract_use_for(&raw);
    l.provenance.authored_by_model = if raw.author.is_empty() {
        format!("import:{}", raw.kind)
    } else {
        raw.author.clone()
    };
    l.provenance.created_at_ms = now_ms;
    l.provenance.updated_at_ms = now_ms;
    l.provenance.source = Some(LessonSource {
        kind: raw.kind,
        path: raw.path,
        locator: raw.locator,
        author: raw.author,
        sha256: sha,
        text: exact,
        imported_at_ms: now_ms,
        ..Default::default()
    });
    l
}

/// Extract raw candidates from `sources`, then prepare validated WAL records against `st`
/// (and optional `global` store so imports never shadow global lessons or bypass global tombstones).
pub fn import_candidates(
    st: &StoreState,
    global: Option<&StoreState>,
    c: &Constitution,
    project_id: &str,
    sources: &[ImportSource],
    now_ms: u64,
) -> Result<ImportReport, PraxisError> {
    if sources.is_empty() {
        return Err(PraxisError::new(
            ErrorCode::UsageError,
            "pass at least one source (--memory-dir, --relatum-dir, or --markdown + --heading)",
        ));
    }
    let mut raws = Vec::new();
    for src in sources {
        match src {
            ImportSource::MemoryDir { path, label } => {
                raws.extend(parse_memory_dir(path, label)?);
            }
            ImportSource::RelatumDir { path, label } => {
                raws.extend(parse_relatum_dir(path, label)?);
            }
            ImportSource::MarkdownList {
                path,
                label,
                heading,
            } => {
                raws.extend(parse_markdown_list(path, label, heading)?);
            }
        }
    }

    let mut existing_shas: BTreeSet<String> = BTreeSet::new();
    let mut tombstoned_shas: BTreeSet<String> = BTreeSet::new();
    for l in st
        .lessons
        .values()
        .chain(global.into_iter().flat_map(|g| g.lessons.values()))
    {
        if let Some(src) = &l.provenance.source {
            if l.state == LessonState::Tombstoned {
                tombstoned_shas.insert(src.sha256.clone());
            } else {
                existing_shas.insert(src.sha256.clone());
            }
        }
    }

    let mut rep = ImportReport::default();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut working = st.clone();

    for raw in raws {
        let cand = build_candidate(raw, project_id, now_ms);
        let sha = cand
            .provenance
            .source
            .as_ref()
            .map(|s| s.sha256.clone())
            .unwrap_or_default();
        let th = cand.tombstone_hash();

        let is_tomb = |s: &StoreState| {
            s.tombstones.contains_key(&th)
                || s.lessons
                    .get(&cand.id)
                    .is_some_and(|l| l.state == LessonState::Tombstoned)
        };
        if tombstoned_shas.contains(&sha) || is_tomb(&working) || global.is_some_and(is_tomb) {
            rep.skipped_tombstoned += 1;
            continue;
        }
        if working.lessons.contains_key(&cand.id)
            || global.is_some_and(|g| g.lessons.contains_key(&cand.id))
            || existing_shas.contains(&sha)
            || !seen_ids.insert(cand.id.clone())
        {
            rep.skipped_existing += 1;
            continue;
        }

        match validate_and_prepare_lesson(&working, c, cand, project_id) {
            Ok(mut prep) => {
                // Keep imported candidates strictly in candidate state with no activation.
                prep.state = LessonState::Candidate;
                prep.activation = None;
                prep.stamp = prep.compute_stamp();
                let rec = WalRecord::upsert_lesson(prep.clone());
                working.apply(&rec);
                existing_shas.insert(sha);
                rep.imported.push(prep.id);
                rep.records.push(rec);
            }
            Err(e) if e.code == ErrorCode::TombstonedPattern => {
                rep.skipped_tombstoned += 1;
            }
            Err(e) => {
                rep.skipped_invalid.push(e.message);
            }
        }
    }
    Ok(rep)
}
