//! Built-in portable `OraclePack` runners and Probatio/Chisel template exporters.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::extract_standalone::{detect_languages, scan_diff_suppressions};
use crate::git_util;
use crate::path_norm::{
    check_no_symlink_components, confine_to_root, glob_match, is_symlink_or_reparse,
    is_symlink_path, normalize_posix_rel, strip_windows_device_prefix, validate_windows_path,
    WINDOWS_MAX_PATH_SAFE,
};
use crate::schema::{ErrorCode, OracleKind, OraclePack, OracleState, PraxisError, RiskTier};
use crate::velum::json::JsonValue;
use crate::velum::toml::{self, TomlValue};

const BUILTINS: &[&str] = &[
    r#"{"id":"orc_readonly_fs_diff_15300001","version":1,"kind":"builtin_invariant","state":"active","scope":"global","os_support":["macos","linux","windows"],"summary":"Verify read-only commands create zero files or directories in an untouched repo (#153).","match":{"languages":["rust","python","typescript","javascript","go"],"path_globs":["src/*cli*.rs","src/*mcp*.rs","src/*store*.rs","src/*select*.rs","src/*doctor*.rs","src/*test_plan*.rs"],"risk_tiers":["R1","R2"]},"spec":{"probe_type":"readonly_fs_diff","commands":[],"assert_zero_new_entries":true,"timeout_ms":15000,"exact_contract_cover":false}}"#,
    r#"{"id":"orc_cargo_zero_deps_00000002","version":1,"kind":"builtin_invariant","state":"active","scope":"domain:rust","os_support":["macos","linux","windows"],"summary":"Verify Cargo.toml dependency tables are empty and Cargo.lock package count equals workspace crate count.","match":{"languages":["rust"],"path_globs":["Cargo.toml","Cargo.lock","**/Cargo.toml"],"risk_tiers":["R0","R1","R2"]},"spec":{"probe_type":"cargo_zero_deps","manifest":"Cargo.toml","lockfile":"Cargo.lock","exact_contract_cover":true}}"#,
    r#"{"id":"orc_diff_suppression_scan_00000003","version":1,"kind":"builtin_invariant","state":"active","scope":"global","os_support":["macos","linux","windows"],"summary":"Fail on newly added lint, test, or secret-scanner bypass suppressions in git diff.","match":{"languages":["rust","python","typescript","javascript","go"],"path_globs":["src/**","tests/**","**/*.rs","**/*.py","**/*.ts","**/*.js","**/*.go"],"risk_tiers":["R1","R2"]},"spec":{"probe_type":"diff_suppression_scan","base_ref":"HEAD","exact_contract_cover":false}}"#,
    r#"{"id":"orc_path_confinement_probe_00000004","version":1,"kind":"contract_vector","state":"active","scope":"global","os_support":["macos","linux","windows"],"summary":"Verify traversal (../), symlink escape, Windows \\\\?\\, ::$DATA, trailing dot/space, reserved devices, and >=259-char path confinement.","match":{"languages":["rust","python","typescript","go"],"path_globs":["src/*path*.rs","src/*store*.rs","src/*fs*.rs","src/*lock*.rs","src/*mcp*.rs","src/*oracle*.rs"],"risk_tiers":["R1","R2"]},"spec":{"probe_type":"path_confinement_probe","check_repo_paths":true,"exact_contract_cover":false}}"#,
    r#"{"id":"orc_probatio_fault_pack_00000005","version":1,"kind":"probatio_fault_pack","state":"active","scope":"global","os_support":["macos","linux","windows"],"summary":"Generate/export reusable parameterized JSON fault templates for probatio mutate patch --faults.","match":{"languages":["rust","python","typescript","go"],"path_globs":["src/**/*.rs","src/**/*.py","src/**/*.ts","src/**/*.go"],"risk_tiers":["R1","R2"]},"spec":{"probe_type":"probatio_fault_pack","faults":[{"id":"flip_guard_bool","kind":"boolean_negate","description":"Negate branch or validation guard"},{"id":"boundary_shift","kind":"comparison_boundary","description":"Shift >= to > or <= to <"},{"id":"swallow_error","kind":"error_swallow","description":"Replace error return with default Ok"}],"exact_contract_cover":false}}"#,
    r#"{"id":"orc_chisel_always_run_00000006","version":1,"kind":"chisel_guard","state":"active","scope":"global","os_support":["macos","linux","windows"],"summary":"Generate/export reusable glob-to-guard-test mapping for AGENTS.md / Chisel.","match":{"languages":["rust","python","typescript","go"],"path_globs":["Cargo.toml","Cargo.lock","src/constitution*.rs","src/path_norm*.rs","src/mcp*.rs"],"risk_tiers":["R1","R2"]},"spec":{"probe_type":"chisel_always_run","rules":[{"glob":"Cargo.toml","tests":["tests/zero_deps.rs"]},{"glob":"Cargo.lock","tests":["tests/zero_deps.rs"]},{"glob":"src/constitution*.rs","tests":["tests/constitution_lock.rs"]},{"glob":"src/path_norm*.rs","tests":["tests/windows_paths.rs"]},{"glob":"src/mcp*.rs","tests":["tests/tool_budget.rs"]}],"exact_contract_cover":false}}"#,
];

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
}

impl OracleRunResult {
    pub fn to_json(&self) -> JsonValue {
        let fs = self.findings.iter().cloned().map(JsonValue::Str).collect();
        let ms = JsonValue::Int(i64::try_from(self.runtime_ms).unwrap_or(i64::MAX));
        JsonValue::object(vec![
            ("oracle_id", JsonValue::Str(self.oracle_id.clone())),
            ("passed", JsonValue::Bool(self.passed)),
            ("caught_defect", JsonValue::Bool(self.caught_defect)),
            ("fixture_defect", JsonValue::Bool(self.fixture_defect)),
            ("quarantined", JsonValue::Bool(self.quarantined)),
            ("runtime_ms", ms),
            ("details", JsonValue::Str(self.details.clone())),
            ("findings", JsonValue::Array(fs)),
        ])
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

/// Return all 6 built-in portable `OraclePack` templates (§3.4) with canonical `sha256-c1` stamps.
pub fn builtin_oracle_packs() -> Vec<OraclePack> {
    let mk = |r: &&str| {
        let mut p = OraclePack::from_json(&JsonValue::parse(r).unwrap()).unwrap();
        p.stamp = p.compute_stamp();
        p
    };
    BUILTINS.iter().map(mk).collect()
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

fn run_cmd(cwd: &Path, argv: &[String], to: Duration) -> Result<(i32, bool, String), String> {
    let (bin, args) = argv.split_first().ok_or("empty command")?;
    if bin.is_empty() || bin.contains('\0') {
        return Err("invalid binary".into());
    }
    let mut c = Command::new(git_util::resolve_cmd_bin(bin));
    c.args(args).current_dir(cwd).env("GIT_OPTIONAL_LOCKS", "0");
    c.env("GIT_TERMINAL_PROMPT", "0").stdin(Stdio::null());
    c.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut ch = c.spawn().map_err(|e| e.to_string())?;
    let mut ep = ch.stderr.take();
    let eh = thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(p) = ep.as_mut() {
            let _ = p.by_ref().take(65536).read_to_end(&mut b);
            let _ = io::copy(p, &mut io::sink());
        }
        b
    });
    let dl = Instant::now() + to;
    loop {
        if let Some(s) = ch.try_wait().map_err(|e| e.to_string())? {
            let eb = eh.join().unwrap_or_default();
            let msg = String::from_utf8_lossy(&eb).trim().into();
            return Ok((s.code().unwrap_or(-1), false, msg));
        }
        if Instant::now() >= dl {
            let _ = (ch.kill(), ch.wait(), eh.join());
            return Ok((-1, true, String::new()));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn run_ro_diff(sp: &JsonValue, root: &Path) -> Result<(Vec<String>, String), String> {
    let ms = sp.get("timeout_ms").and_then(JsonValue::as_u64);
    let to = Duration::from_millis(ms.unwrap_or(15_000));
    let (pfx, mut cmds) = (js(sp, "binary"), Vec::new());
    for v in ja(sp, "commands") {
        let mut t: Vec<String> = Vec::new();
        if let Some(s) = v.as_str() {
            t.extend(pfx.into_iter().chain(s.split_whitespace()).map(Into::into));
        } else if let Some(a) = v.as_array() {
            t.extend(a.iter().filter_map(JsonValue::as_str).map(Into::into));
        }
        if !t.is_empty() {
            cmds.push(t);
        }
    }
    let before = snap_tree(root, false).map_err(|e| e.to_string())?;
    let (mut f, req0) = (Vec::new(), jb(sp, "require_exit_zero", true));
    for a in &cmds {
        let j = a.join(" ");
        match run_cmd(root, a, to) {
            Ok((_, true, _)) => f.push(format!("timed out: {j}")),
            Ok((c, false, e)) if req0 && c != 0 => f.push(format!("'{j}' exit {c}: {e}")),
            Err(e) => f.push(e),
            Ok(_) => {}
        }
    }
    let after = snap_tree(root, false).map_err(|e| e.to_string())?;
    if jb(sp, "assert_zero_new_entries", true) {
        for p in after.difference(&before) {
            f.push(format!("created entry: {p}"));
        }
    }
    Ok((f, format!("ran {} command(s)", cmds.len())))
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
    let bad = r"\\?\C:\repo\con.txt|\\.\NUL|src/f.rs::$DATA|src/f.rs:ads|src/p.toml.|src/p.toml |con|prn|aux|nul|com1|lpt1";
    for v in bad.split('|').chain([lp.as_str()]) {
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
    let was_clean = clean_head_check && matches!(git_util::is_clean_head(repo_root), Ok(true));
    let sp = &pack.spec;
    let uo =
        |r: Result<(Vec<String>, String), String>| r.unwrap_or_else(|e| (vec![e], "err".into()));
    let (findings, details) = if let Some(e) = bad_target(sp, repo_root) {
        (vec![e.to_string()], format!("target rejected: {}", e.code))
    } else {
        match probe_type(pack) {
            "readonly_fs_diff" | "command_probe" => uo(run_ro_diff(sp, repo_root)),
            "cargo_zero_deps" => uo(run_cargo_zero_deps(sp, repo_root)),
            "diff_suppression_scan" => uo(run_diff_scan(sp, repo_root)),
            "path_confinement_probe" => run_path_probe(sp, repo_root),
            "probatio_fault_pack" => chk_items(ja(sp, "faults"), "faults", "id", "kind", false),
            "chisel_always_run" => chk_items(ja(sp, "rules"), "rules", "glob", "tests", true),
            o => (vec![format!("unsupported '{o}'")], "unsupported".into()),
        }
    };
    let (passed, q) = (findings.is_empty(), !findings.is_empty() && was_clean);
    OracleRunResult {
        oracle_id: pack.id.clone(),
        passed,
        caught_defect: !passed && !q,
        fixture_defect: q,
        quarantined: q,
        runtime_ms: t0.elapsed().as_millis() as u64,
        details,
        findings,
    }
}

/// Update [`OraclePack`] telemetry; immediately quarantines on `res.quarantined` or `fixture_defect_count >= 2`.
pub fn apply_oracle_run_telemetry(pack: &mut OraclePack, res: &OracleRunResult) {
    let prev = u128::from(pack.telemetry.runs);
    pack.telemetry.runs = pack.telemetry.runs.saturating_add(1);
    pack.telemetry.catches += u32::from(res.caught_defect && !res.fixture_defect);
    pack.telemetry.fixture_defect_count += u32::from(res.fixture_defect);
    let tot = u128::from(pack.telemetry.avg_runtime_ms) * prev + u128::from(res.runtime_ms);
    pack.telemetry.avg_runtime_ms = (tot / u128::from(pack.telemetry.runs)) as u64;
    if res.quarantined || pack.telemetry.fixture_defect_count >= 2 {
        pack.state = OracleState::QuarantinedOracle;
    }
    pack.stamp = pack.compute_stamp();
}

/// Export a portable Probatio, Chisel, or generic JSON template for an [`OraclePack`].
pub fn export_oracle_template(pack: &OraclePack) -> JsonValue {
    let (s, pt) = (|x: &str| JsonValue::Str(x.into()), probe_type(pack));
    let arr = |k| JsonValue::Array(ja(&pack.spec, k).to_vec());
    let mut b = vec![("format", s(pt)), ("schema_version", JsonValue::Int(1))];
    if matches!(pt, "probatio_fault_pack" | "chisel_always_run") {
        b.extend([("oracle_id", s(&pack.id)), ("stamp", s(&pack.stamp))]);
    }
    match pt {
        "probatio_fault_pack" => {
            b.push(("cli_hint", s("probatio mutate patch --faults <file>")));
            b.push(("match", pack.match_spec.to_json()));
            b.push(("faults", arr("faults")));
        }
        "chisel_always_run" => {
            let rules = arr("rules");
            let mut md = String::from("## Chisel Always-Run Guards\n");
            for r in rules.as_array().unwrap_or(&[]) {
                let a = ja(r, "tests");
                let ts: Vec<_> = a.iter().filter_map(JsonValue::as_str).collect();
                let (g, j) = (js(r, "glob").unwrap_or("*"), ts.join(", "));
                md.push_str(&format!("- `{g}` -> {j}\n"));
            }
            b.extend([("rules", rules), ("agents_md_block", JsonValue::Str(md))]);
        }
        _ => {
            b[0].1 = s("praxis_oracle_pack");
            b.push(("oracle", pack.to_json()));
        }
    }
    JsonValue::object(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::random_hex;

    fn mk_repo(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("praxis_orc_{tag}_{}", random_hex(6)));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("src")).unwrap();
        let m = "[package]\nname = \"d\"\nversion = \"0.1.0\"\n[dependencies]\n";
        let lk = "version = 3\n[[package]]\nname = \"d\"\nversion = \"0.1.0\"\n";
        fs::write(d.join("Cargo.toml"), m).unwrap();
        fs::write(d.join("Cargo.lock"), lk).unwrap();
        fs::write(d.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
        let g = |a: &str| {
            let mut cm = Command::new("git");
            cm.args(a.split(' ')).current_dir(&d);
            assert!(cm.output().unwrap().status.success());
        };
        g("init -q");
        g("add .");
        g("-c user.name=p -c user.email=p@x commit -q -m i");
        d
    }

    #[test]
    fn all_six_builtins_defects_symlinks_and_quarantine() {
        let (packs, repo, clean) = (builtin_oracle_packs(), mk_repo("six"), mk_repo("cln"));
        assert_eq!(packs.len(), 6);
        for p in &packs {
            let r = run_oracle(p, &repo, true);
            assert!(p.state == OracleState::Active && p.stamp == p.compute_stamp() && r.passed);
            assert!(!r.quarantined && r.to_json().get("passed") == Some(&JsonValue::Bool(true)));
        }
        let mut q = packs[1].clone();
        q.state = OracleState::QuarantinedOracle;
        let (fs_, ls_) = (vec!["Cargo.toml".into()], vec!["rust".into()]);
        assert!(match_active_oracles(&[q, packs[1].clone()], &fs_, &ls_, RiskTier::R1).len() == 1);
        assert!(js(&export_oracle_template(&packs[0]), "format") == Some("praxis_oracle_pack"));
        assert!(js(&export_oracle_template(&packs[4]), "format") == Some("probatio_fault_pack"));
        assert!(js(&export_oracle_template(&packs[5]), "format") == Some("chisel_always_run"));

        let mut dep = packs[1].clone();
        let bad = "[package]\nname=\"d\"\n[dependencies]\ns=\"1\"\n";
        fs::write(repo.join("Cargo.toml"), bad).unwrap();
        let df = run_oracle(&dep, &repo, true);
        apply_oracle_run_telemetry(&mut dep, &df);
        assert!(!df.passed && df.caught_defect && !df.quarantined && dep.telemetry.catches == 1);
        let sup = "#[allow(dead_code)]\npub fn ok() -> bool { true }\n";
        fs::write(repo.join("src/lib.rs"), sup).unwrap();
        assert!(dep.state == OracleState::Active && !run_oracle(&packs[2], &repo, false).passed);

        let mut ro = packs[0].clone();
        #[cfg(windows)]
        let cstr = r#"[["cmd","/C","echo x > leak.tmp"]]"#;
        #[cfg(not(windows))]
        let cstr = r#"[["sh","-c","echo x > leak.tmp"]]"#;
        ro.spec.set_key("commands", JsonValue::parse(cstr).unwrap());
        let qr = run_oracle(&ro, &clean, true);
        apply_oracle_run_telemetry(&mut ro, &qr);
        assert!(!qr.passed && qr.fixture_defect && qr.quarantined && !qr.caught_defect);

        let mut two = packs[2].clone();
        let mut fx = run_oracle(&two, &clean, false);
        (fx.passed, fx.fixture_defect, fx.quarantined) = (false, true, false);
        apply_oracle_run_telemetry(&mut two, &fx);
        assert!(ro.state == OracleState::QuarantinedOracle && two.state == OracleState::Active);
        apply_oracle_run_telemetry(&mut two, &fx);
        assert!(two.state == OracleState::QuarantinedOracle && !repo.join(".praxis").exists());

        #[cfg(unix)]
        {
            let ext = std::env::temp_dir().join(format!("praxis_ext_{}", random_hex(6)));
            fs::write(&ext, "s").unwrap();
            std::os::unix::fs::symlink(&ext, clean.join("src/esc.rs")).unwrap();
            let mut sp = packs[3].clone();
            let tgt = JsonValue::Str("src/esc.rs".into());
            sp.spec.set_key("target", tgt);
            let sr = run_oracle(&sp, &clean, false);
            assert!(!sr.passed && sr.findings.iter().any(|f| f.contains("SYMLINK_ESCAPE")));
            let _ = fs::remove_file(&ext);
        }
        let _ = (fs::remove_dir_all(&repo), fs::remove_dir_all(&clean));
    }
}
