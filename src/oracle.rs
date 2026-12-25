//! Built-in portable `OraclePack` runners and Probatio/Chisel template exporters.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::extract_standalone::{detect_languages, scan_diff_suppressions};
use crate::git_util;
use crate::oracle_selftest::{
    extract_oracle_cmd_from_spec, extract_spec_commands, validate_oracle_cmd_consistency,
};
use crate::path_norm::{
    check_no_symlink_components, confine_to_root, glob_match, is_symlink_or_reparse,
    is_symlink_path, normalize_posix_rel, strip_windows_device_prefix, validate_windows_path,
    WINDOWS_MAX_PATH_SAFE,
};
use crate::privacy_guard::redact_or_mask;
use crate::proc_tree::run_cmd_bounded;
use crate::schema::{ErrorCode, OracleKind, OraclePack, OracleState, PraxisError, RiskTier};
use crate::velum::json::JsonValue;
use crate::velum::toml::{self, TomlValue};

#[path = "oracle_builtins.rs"]
#[forbid(unsafe_code)]
mod builtins;
pub use builtins::{builtin_oracle_packs, export_oracle_template};

/// Structured outcome of executing a single [`OraclePack`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OracleRunResult {
    pub oracle_id: String,
    pub passed: bool,
    pub caught_defect: bool,
    pub fixture_defect: bool,
    pub quarantined: bool,
    pub runtime_ms: u64,
    pub details: String,
    pub findings: Vec<String>,
    pub git_tree: Option<String>,
    pub exit_code: i32,
    pub expected_target_count: u64,
    pub executed_target_count: u64,
    pub skipped_target_count: u64,
    pub stderr_clean: bool,
}

impl OracleRunResult {
    pub fn to_json(&self) -> JsonValue {
        builtins::oracle_result_to_json(self)
    }
}

fn js<'a>(v: &'a JsonValue, k: &str) -> Option<&'a str> {
    v.get(k)?.as_str()
}
fn jb(v: &JsonValue, k: &str, d: bool) -> bool {
    v.get(k).and_then(JsonValue::as_bool).unwrap_or(d)
}
fn ja<'a>(v: &'a JsonValue, k: &str) -> &'a [JsonValue] {
    v.get(k).and_then(JsonValue::as_array).unwrap_or(&[])
}
fn t_tbl<'a>(v: &'a TomlValue, k: &str) -> &'a [(String, TomlValue)] {
    v.get(k).and_then(TomlValue::as_table).unwrap_or(&[])
}

/// Return true if `pack` is active and declares exact contract coverage for every touched file.
pub fn is_exact_contract_oracle(pack: &OraclePack, touched: &[String]) -> bool {
    let exp = jb(&pack.spec, "exact_contract_cover", false);
    let gs = &pack.match_spec.path_globs;
    let all = touched.iter().all(|f| gs.iter().any(|g| glob_match(g, f)));
    pack.state == OracleState::Active && !touched.is_empty() && exp && !gs.is_empty() && all
}

/// Match strictly `OracleState::Active` oracles by `path_globs`, `languages`, and `risk_tier`.
pub fn match_active_oracles(
    oracles: &[OraclePack],
    files: &[String],
    langs: &[String],
    risk: RiskTier,
) -> Vec<OraclePack> {
    let eff = if langs.is_empty() {
        detect_languages(files)
    } else {
        langs.to_vec()
    };
    let mut hits = Vec::new();
    for o in oracles.iter().filter(|o| o.state == OracleState::Active) {
        let m = &o.match_spec;
        let rt_ok = m.risk_tiers.is_empty() || m.risk_tiers.contains(&risk);
        let lh = |l: &String| m.languages.iter().any(|x| x.eq_ignore_ascii_case(l));
        let l_ok = m.languages.is_empty() || eff.is_empty() || eff.iter().any(lh);
        let gf = |f: &&String| m.path_globs.iter().any(|g| glob_match(g, f));
        let gh = if m.path_globs.is_empty() {
            usize::from(!files.is_empty() || !eff.is_empty())
        } else {
            files.iter().filter(gf).count()
        };
        if rt_ok && l_ok && (m.path_globs.is_empty() || gh > 0) {
            let ex = !is_exact_contract_oracle(o, files);
            hits.push((ex, Reverse(gh), Reverse(o.telemetry.catches), o.clone()));
        }
    }
    hits.sort_by(|a, b| (a.0, a.1, a.2, &a.3.id).cmp(&(b.0, b.1, b.2, &b.3.id)));
    hits.into_iter().map(|x| x.3).collect()
}

fn probe_type(p: &OraclePack) -> &str {
    js(&p.spec, "probe_type").unwrap_or(match p.kind {
        OracleKind::ProbatioFaultPack => "probatio_fault_pack",
        OracleKind::ChiselGuard => "chisel_always_run",
        OracleKind::CommandProbe => "command_probe",
        OracleKind::ContractVector => "path_confinement_probe",
        OracleKind::BuiltinInvariant => "unknown",
    })
}

fn confine_strict(root: &Path, raw: &str) -> Result<PathBuf, PraxisError> {
    let p = Path::new(raw);
    let out = confine_to_root(root, p)?;
    check_no_symlink_components(root, p)?;
    Ok(out)
}

fn snap_tree(root: &Path, skip_git: bool) -> Result<BTreeSet<String>, PraxisError> {
    let mut out = BTreeSet::new();
    let mut st = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, rel, d)) = st.pop() {
        if d > 64 {
            continue;
        }
        for e in fs::read_dir(&dir)?.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let sub = format!("{rel}/{n}").trim_start_matches('/').to_string();
            out.insert(sub.clone());
            let sk = (skip_git && sub == ".git")
                || matches!(sub.as_str(), ".git/objects" | "target" | "node_modules");
            let p = e.path();
            if !sk
                && fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir() && !is_symlink_or_reparse(&m))
            {
                st.push((p, sub, d + 1));
            }
        }
    }
    Ok(out)
}

fn run_ro_diff(
    sp: &JsonValue,
    root: &Path,
) -> Result<(Vec<String>, String, u64, u64, i32), String> {
    let ms = sp.get("timeout_ms").and_then(JsonValue::as_u64);
    let to = Duration::from_millis(ms.unwrap_or(15_000));
    let consistency = validate_oracle_cmd_consistency(sp);
    if !consistency.is_empty() {
        return Ok((
            consistency,
            "rejected divergent oracle_cmd/commands".into(),
            1,
            0,
            1,
        ));
    }
    let cmds = match extract_oracle_cmd_from_spec(sp) {
        Some(ocmd) => vec![ocmd],
        None => extract_spec_commands(sp),
    };
    if cmds.is_empty() {
        return Ok((
            vec!["check has no commands to run".into()],
            "ran 0 command(s)".into(),
            1,
            0,
            1,
        ));
    }
    let before = snap_tree(root, false).map_err(|e| e.to_string())?;
    let (mut f, req0) = (Vec::new(), jb(sp, "require_exit_zero", true));
    let (mut executed, mut first_err_code) = (0u64, 0i32);
    for a in &cmds {
        let j = redact_or_mask(&a.join(" "));
        match run_cmd_bounded(root, a, to) {
            Ok((_, true, _)) => {
                executed += 1;
                if first_err_code == 0 {
                    first_err_code = 124;
                }
                f.push(format!("timed out: {j}"));
            }
            Ok((c, false, e)) if req0 && c != 0 => {
                executed += 1;
                if first_err_code == 0 {
                    first_err_code = c;
                }
                f.push(format!("'{j}' exit {c}: {}", redact_or_mask(&e)));
            }
            Err(e) => {
                if first_err_code == 0 {
                    first_err_code = 1;
                }
                f.push(redact_or_mask(&e));
            }
            Ok(_) => executed += 1,
        }
    }
    let after = snap_tree(root, false).map_err(|e| e.to_string())?;
    if jb(sp, "assert_zero_new_entries", true) {
        for p in after.difference(&before) {
            f.push(format!("created entry: {p}"));
        }
    }
    if first_err_code == 0 && !f.is_empty() {
        first_err_code = 1;
    }
    Ok((
        f,
        format!("ran {} command(s)", cmds.len()),
        cmds.len() as u64,
        executed,
        first_err_code,
    ))
}

fn check_deps(doc: &TomlValue, lbl: &str, out: &mut Vec<String>) {
    for k in ["dependencies", "dev-dependencies", "build-dependencies"] {
        for (d, _) in t_tbl(doc, k) {
            out.push(format!("{lbl} [{k}] '{d}'"));
        }
    }
    for (t, tv) in t_tbl(doc, "target") {
        check_deps(tv, &format!("{lbl} [target.{t}]"), out);
    }
    if let Some(w) = doc.get("workspace") {
        for (d, _) in t_tbl(w, "dependencies") {
            out.push(format!("{lbl} [ws] '{d}'"));
        }
    }
}

fn parse_toml(root: &Path, rel: &str) -> Result<TomlValue, String> {
    let p = confine_strict(root, rel).map_err(|e| e.to_string())?;
    toml::parse(&fs::read_to_string(&p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn run_cargo_zero_deps(sp: &JsonValue, root: &Path) -> Result<(Vec<String>, String), String> {
    let mr = js(sp, "manifest").unwrap_or("Cargo.toml");
    let lr = js(sp, "lockfile").unwrap_or("Cargo.lock");
    let doc = parse_toml(root, mr).map_err(|e| format!("{mr}: {e}"))?;
    let (mut f, mut ms) = (Vec::new(), BTreeSet::new());
    check_deps(&doc, mr, &mut f);
    let mems = doc.get("workspace").and_then(|w| w.get("members"));
    if let Some(arr) = mems.and_then(TomlValue::as_array) {
        let tree = snap_tree(root, true).unwrap_or_default();
        for m in arr.iter().filter_map(TomlValue::as_str) {
            let nm = normalize_posix_rel(m);
            if nm.contains('*') {
                let ds = tree.iter().filter_map(|p| p.strip_suffix("/Cargo.toml"));
                ms.extend(ds.filter(|d| glob_match(&nm, d)).map(str::to_string));
            } else {
                ms.insert(nm);
            }
        }
    }
    for d in ms.iter().filter(|d| !d.is_empty() && d.as_str() != ".") {
        let sub = format!("{d}/Cargo.toml");
        match parse_toml(root, &sub) {
            Ok(md) => check_deps(&md, &sub, &mut f),
            Err(e) => f.push(format!("{sub}: {e}")),
        }
    }
    let extra = doc.get("package").is_some() && !ms.contains(".") && !ms.contains("");
    let ws_n = ms.len() + usize::from(extra);
    let lock_n = match parse_toml(root, lr) {
        Ok(ld) => ld
            .get("package")
            .and_then(TomlValue::as_array)
            .map_or(0, <[_]>::len),
        Err(e) => (f.push(format!("{lr}: {e}")), 0).1,
    };
    if lock_n != ws_n {
        f.push(format!("{lr} packages ({lock_n}) != crates ({ws_n})"));
    }
    Ok((f, format!("crates={ws_n}, lock={lock_n}")))
}

fn run_path_probe(sp: &JsonValue, root: &Path) -> (Vec<String>, String) {
    let mut f = Vec::new();
    for t in ["../outside.txt", "src/../../escape.rs"] {
        if confine_to_root(root, Path::new(t)).is_ok() {
            f.push(format!("traversal accepted: {t}"));
        }
    }
    if strip_windows_device_prefix(r"\\?\C:\repo\src\lib.rs") != "C:/repo/src/lib.rs" {
        f.push("Windows prefix failed".into());
    }
    let lp = "a".repeat(WINDOWS_MAX_PATH_SAFE);
    let bad = [
        r"\\?\C:\repo\con.txt",
        r"\\.\NUL",
        "src/f.rs::$DATA",
        "src/f.rs:ads",
        "src/p.toml.",
        "src/p.toml ",
        "con",
        "prn",
        "aux",
        "nul",
        "com1",
        "lpt1",
        lp.as_str(),
    ];
    for v in bad {
        if validate_windows_path(v).is_ok() {
            f.push(format!("unsafe vector accepted: {v}"));
        }
    }
    if jb(sp, "check_repo_paths", true) {
        for rel in snap_tree(root, true).unwrap_or_default() {
            let p = Path::new(&rel);
            if let Err(e) = confine_to_root(root, p).and_then(|_| validate_windows_path(&rel)) {
                f.push(format!("repo path violation '{rel}': {e}"));
            }
        }
    }
    (f, "checked path confinement and NTFS vectors".into())
}

fn chk_items(a: &[JsonValue], l: &str, k1: &str, k2: &str, a2: bool) -> (Vec<String>, String) {
    let mut f = Vec::new();
    if a.is_empty() {
        f.push(format!("{l} empty"));
    }
    let ne = |x, k| !js(x, k).unwrap_or("").trim().is_empty();
    for (i, x) in a.iter().enumerate() {
        let ok2 = (a2 && !ja(x, k2).is_empty()) || (!a2 && ne(x, k2));
        if !ne(x, k1) || !ok2 {
            f.push(format!("{l}[{i}] missing {k1}/{k2}"));
        }
    }
    (f, format!("validated {} {l}", a.len()))
}

fn run_diff_scan(sp: &JsonValue, root: &Path) -> Result<(Vec<String>, String), String> {
    let b = js(sp, "base_ref").unwrap_or("HEAD");
    let d = match js(sp, "diff_override") {
        Some(ov) => ov.to_string(),
        None => git_util::diff_unified_zero(root, b).map_err(|e| e.to_string())?,
    };
    let hs: Vec<_> = scan_diff_suppressions(&d)
        .into_iter()
        .map(|h| format!("{}:{}: '{}'", h.file, h.line, h.token))
        .collect();
    let n = hs.len();
    Ok((hs, format!("{n} suppression(s)")))
}

fn bad_target(sp: &JsonValue, root: &Path) -> Option<PraxisError> {
    if is_symlink_path(root) {
        let p = root.display().to_string();
        return Some(PraxisError::with_path(
            ErrorCode::SymlinkEscape,
            "root symlink",
            p,
        ));
    }
    for k in ["target", "manifest", "lockfile", "cwd"] {
        if let Some(e) = js(sp, k).and_then(|t| confine_strict(root, t).err()) {
            return Some(e);
        }
    }
    ja(sp, "targets")
        .iter()
        .filter_map(JsonValue::as_str)
        .find_map(|t| confine_strict(root, t).err())
}

/// Execute an [`OraclePack`] safely (`#153` non-creation; refuses symlink targets).
/// If `clean_head_check` is true and `git_util::is_clean_head(repo_root) == Ok(true)` on failure,
/// marks `fixture_defect = true` and `quarantined = true`.
pub fn run_oracle(pack: &OraclePack, repo_root: &Path, clean_head_check: bool) -> OracleRunResult {
    let t0 = Instant::now();
    let git_tree = git_util::head_tree_hash(repo_root);
    let was_clean = clean_head_check && matches!(git_util::is_clean_head(repo_root), Ok(true));
    let sp = &pack.spec;
    let uo = |r: Result<(Vec<String>, String), String>| match r {
        Ok((f, d)) => {
            let ec = i32::from(!f.is_empty());
            (f, d, 1u64, 1u64, ec)
        }
        Err(e) => (vec![e], "err".into(), 1u64, 0u64, 1i32),
    };
    let (findings, details, expected_t, executed_t, exit_code) =
        if let Some(e) = bad_target(sp, repo_root) {
            (
                vec![e.to_string()],
                format!("target rejected: {}", e.code),
                1u64,
                0u64,
                1i32,
            )
        } else {
            match probe_type(pack) {
                "readonly_fs_diff" | "command_probe" => match run_ro_diff(sp, repo_root) {
                    Ok(v) => v,
                    Err(e) => (vec![e], "err".into(), 1, 0, 1),
                },
                "cargo_zero_deps" => uo(run_cargo_zero_deps(sp, repo_root)),
                "diff_suppression_scan" => uo(run_diff_scan(sp, repo_root)),
                "bilanx_replay" => match builtins::run_bilanx_replay(sp, repo_root) {
                    Ok((f, d, n)) => {
                        let ec = i32::from(!f.is_empty());
                        (f, d, n, n, ec)
                    }
                    Err(e) => (vec![e], "err".into(), 1, 0, 1),
                },
                "path_confinement_probe" => {
                    let (f, d) = run_path_probe(sp, repo_root);
                    let ec = i32::from(!f.is_empty());
                    (f, d, 1, 1, ec)
                }
                "probatio_fault_pack" => {
                    let items = ja(sp, "faults");
                    let (f, d) = chk_items(items, "faults", "id", "kind", false);
                    let n = (items.len() as u64).max(1);
                    let ex = if items.is_empty() { 0 } else { n };
                    let ec = i32::from(!f.is_empty());
                    (f, d, n, ex, ec)
                }
                "chisel_always_run" => {
                    let items = ja(sp, "rules");
                    let (f, d) = chk_items(items, "rules", "glob", "tests", true);
                    let n = (items.len() as u64).max(1);
                    let ex = if items.is_empty() { 0 } else { n };
                    let ec = i32::from(!f.is_empty());
                    (f, d, n, ex, ec)
                }
                o => (
                    vec![format!("unsupported '{o}'")],
                    "unsupported".into(),
                    1,
                    0,
                    1,
                ),
            }
        };
    let findings: Vec<String> = findings.into_iter().map(|s| redact_or_mask(&s)).collect();
    let details = redact_or_mask(&details);
    let (passed, q) = (findings.is_empty(), !findings.is_empty() && was_clean);
    let exit_code = if passed {
        0
    } else if exit_code == 0 {
        1
    } else {
        exit_code
    };
    OracleRunResult {
        oracle_id: pack.id.clone(),
        passed,
        caught_defect: !passed && !q,
        fixture_defect: q,
        quarantined: q,
        runtime_ms: t0.elapsed().as_millis() as u64,
        details,
        findings,
        git_tree,
        exit_code,
        expected_target_count: expected_t,
        executed_target_count: executed_t,
        skipped_target_count: 0,
        stderr_clean: passed,
    }
}

/// Update [`OraclePack`] telemetry; immediately quarantines on `res.quarantined` or `fixture_defect_count >= 2`.
/// Never auto-promotes bespoke command oracles without Law G6 + Law G8 verification.
pub fn apply_oracle_run_telemetry(pack: &mut OraclePack, res: &OracleRunResult) {
    apply_oracle_run_telemetry_inner(pack, res, false);
}

/// Repo-aware telemetry update: permits a quarantined bespoke oracle to recover to `Active`
/// only after passing full Law G6 hygiene + Law G8 (`--self-test` + orthogonal authorship).
pub fn apply_oracle_run_telemetry_checked(
    pack: &mut OraclePack,
    res: &OracleRunResult,
    repo_root: &Path,
) {
    let verified = pack.state == OracleState::QuarantinedOracle
        && res.passed
        && !res.fixture_defect
        && crate::oracle_hygiene::is_bespoke_command_oracle(pack)
        && {
            let mut cand = pack.clone();
            cand.state = OracleState::Active;
            crate::oracle_selftest::validate_oracle_registration(&cand, repo_root, true, true)
                .passed
        };
    apply_oracle_run_telemetry_inner(pack, res, verified);
}

fn apply_oracle_run_telemetry_inner(
    pack: &mut OraclePack,
    res: &OracleRunResult,
    bespoke_verified: bool,
) {
    let prev = u128::from(pack.telemetry.runs);
    pack.telemetry.runs = pack.telemetry.runs.saturating_add(1);
    pack.telemetry.catches += u32::from(res.caught_defect && !res.fixture_defect);
    pack.telemetry.fixture_defect_count += u32::from(res.fixture_defect);
    let tot = u128::from(pack.telemetry.avg_runtime_ms) * prev + u128::from(res.runtime_ms);
    pack.telemetry.avg_runtime_ms = (tot / u128::from(pack.telemetry.runs)) as u64;
    if res.quarantined || (res.fixture_defect && pack.telemetry.fixture_defect_count >= 2) {
        pack.state = OracleState::QuarantinedOracle;
    } else if pack.state == OracleState::QuarantinedOracle
        && res.passed
        && !res.fixture_defect
        && (!crate::oracle_hygiene::is_bespoke_command_oracle(pack) || bespoke_verified)
    {
        pack.state = OracleState::Active;
        pack.telemetry.fixture_defect_count = 0;
    }
    pack.stamp = pack.compute_stamp();
}

#[cfg(test)]
#[path = "oracle_tests.rs"]
#[forbid(unsafe_code)]
mod tests;
