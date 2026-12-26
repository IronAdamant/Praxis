//! Immutable constitution loader, monotonic overlay check, and OpenSSH signature lock.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::path_norm::is_symlink_or_reparse;
use crate::proc_tree::{trusted_sigillum_bin, trusted_ssh_keygen_bin};
use crate::schema::{ErrorCode, PraxisError};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::run_with_deadline;
use crate::velum::root::strip_verbatim_prefix;
use crate::velum::stamp::{self, Scheme, Stamp};
use crate::velum::toml::{self, TomlValue};

#[path = "constitution_schema.rs"]
#[forbid(unsafe_code)]
mod schema_def;
pub use schema_def::{
    BudgetConfig, CanaryConfig, Constitution, GatesConfig, GraduationConfig, PruningConfig,
    RevertConfig, SecurityConfig,
};

const SIG_NS: &[&str] = &["praxis", "sigillum", "file"];
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn err_p(c: ErrorCode, m: impl Into<String>, p: &Path) -> PraxisError {
    PraxisError::with_path(c, m, p.display().to_string())
}
fn tamp(m: impl Into<String>, p: &Path) -> PraxisError {
    err_p(ErrorCode::ConstitutionTampered, m, p)
}

#[derive(Debug, Clone, PartialEq)]
pub struct LoadedConstitution {
    pub constitution: Constitution,
    pub global_stamp: Option<String>,
    pub project_stamp: Option<String>,
    pub signature_verified: bool,
}

pub fn default_toml() -> String {
    Constitution::default().to_toml_string()
}
pub fn compute_stamp(raw: &str) -> String {
    let st = stamp::hash(raw.as_bytes(), Scheme::C1).expect("UTF-8");
    st.to_string()
}

pub fn merge_monotonic(g: &Constitution, o: &Constitution) -> Result<Constitution, PraxisError> {
    g.validate()?;
    g.check_mono(o)?;
    o.validate()?;
    let mut m = o.clone();
    m.inherit_extra(g);
    Ok(m)
}

pub fn apply_project_overlay_toml(
    g: &Constitution,
    raw: &str,
) -> Result<Constitution, PraxisError> {
    merge_monotonic(g, &parse_with_base(g, raw, true)?)
}

pub fn load_effective_readonly(
    global_dir: Option<&Path>,
    project_dir: Option<&Path>,
) -> Result<LoadedConstitution, PraxisError> {
    let mut signature_verified = false;
    let (gc, global_stamp) = load_layer(global_dir, None, &mut signature_verified)?;
    let (constitution, project_stamp) =
        load_layer(project_dir, Some(&gc), &mut signature_verified)?;
    Ok(LoadedConstitution {
        constitution,
        global_stamp,
        project_stamp,
        signature_verified,
    })
}

fn load_layer(
    dir: Option<&Path>,
    base: Option<&Constitution>,
    sig_ok: &mut bool,
) -> Result<(Constitution, Option<String>), PraxisError> {
    let fb = || (base.cloned().unwrap_or_default(), None);
    let Some(dir) = dir.filter(|d| !matches!(probe_path(d, true, false), Ok(false))) else {
        return Ok(fb());
    };
    probe_path(dir, true, false)?;
    let tp = dir.join("constitution.toml");
    let sp = dir.join("constitution.stamp");
    let f = |p: &Path| probe_path(p, false, false);
    let (t_ok, s_ok) = (f(&tp)?, f(&sp)?);
    if !t_ok {
        return if s_ok {
            Err(tamp("stamp without constitution.toml", &tp))
        } else {
            Ok(fb())
        };
    }
    let raw = String::from_utf8(fs::read(&tp)?).map_err(|e| tamp(format!("UTF-8: {e}"), &tp))?;
    let actual = compute_stamp(&raw);
    if !s_ok {
        return Err(tamp(
            "missing constitution.stamp for constitution.toml",
            &sp,
        ));
    }
    let exp_raw = {
        use std::io::Read;
        let mut buf = Vec::new();
        let f = fs::File::open(&sp).map_err(|e| tamp(format!("read stamp: {e}"), &sp))?;
        f.take(4097)
            .read_to_end(&mut buf)
            .map_err(|e| tamp(format!("read stamp: {e}"), &sp))?;
        if buf.len() > 4096 {
            return Err(tamp("constitution.stamp exceeds 4 KiB limit", &sp));
        }
        String::from_utf8(buf).map_err(|e| tamp(format!("UTF-8: {e}"), &sp))?
    };
    let exp = Stamp::parse(exp_raw.trim()).map_err(|e| tamp(e.0, &sp))?;
    let v = stamp::verify(raw.as_bytes(), &exp).map_err(|e| tamp(e.to_string(), &tp))?;
    if !v.matches {
        return Err(tamp(format!("stamp mismatch: {exp} != {}", v.actual), &tp));
    }
    let with_tp = |mut e: PraxisError| {
        if e.path.is_none() {
            e.path = Some(tp.display().to_string());
        }
        e
    };
    let c = match base {
        Some(g) => apply_project_overlay_toml(g, &raw).map_err(with_tp)?,
        None => Constitution::from_toml_str(&raw).map_err(with_tp)?,
    };
    let mut layer_sig_ok = false;
    let p2 = dir.parent().unwrap_or(dir).join(".agent/allowed_signers");
    for ap in [p2, dir.join("allowed_signers")] {
        if f(&ap)? {
            let sig = dir.join("constitution.toml.sig");
            if f(&sig)? {
                verify_constitution_sig(&tp, &sig, &ap)?;
                *sig_ok = true;
                layer_sig_ok = true;
            } else if c.security.require_sig_for_constitution_edit {
                return Err(tamp("missing constitution.toml.sig", &sig));
            }
            break;
        }
    }
    // An unsigned global rules file cannot weaken protections below built-in defaults.
    if base.is_none() && !layer_sig_ok {
        Constitution::default().check_mono(&c).map_err(|mut e| {
            e.path = Some(tp.display().to_string());
            e
        })?;
    }
    Ok((c, Some(actual)))
}

pub fn verify_constitution_sig(tp: &Path, sp: &Path, ap: &Path) -> Result<(), PraxisError> {
    let sig_bin = trusted_sigillum_bin();
    let ssh_bin = trusted_ssh_keygen_bin();
    verify_constitution_sig_with_bins(tp, sp, ap, sig_bin.as_deref(), ssh_bin.as_deref())
}

pub(crate) fn verify_constitution_sig_with_bins(
    tp: &Path,
    sp: &Path,
    ap: &Path,
    sigillum_bin: Option<&Path>,
    ssh_keygen_bin: Option<&Path>,
) -> Result<(), PraxisError> {
    for p in [tp, sp, ap] {
        if !probe_path(p, false, false)? {
            return Err(tamp("missing required file", p));
        }
    }
    let raw = fs::read(tp).map_err(|e| tamp(e.to_string(), tp))?;
    let c1 = stamp::canonicalise(&raw, Scheme::C1).map_err(|e| tamp(e.to_string(), tp))?;
    let stxt = fs::read_to_string(ap).map_err(|e| tamp(e.to_string(), ap))?;
    let has_pr = stxt
        .lines()
        .any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    if !has_pr {
        return Err(tamp("allowed_signers has no principals", ap));
    }
    let (tp_c, sp_c, ap_c) = (
        strip_verbatim_prefix(tp),
        strip_verbatim_prefix(sp),
        strip_verbatim_prefix(ap),
    );
    let (Some(ts), Some(ss), Some(as_)) = (tp_c.to_str(), sp_c.to_str(), ap_c.to_str()) else {
        return Err(err_p(ErrorCode::PathConfinement, "non-UTF-8 path", tp));
    };
    let pls: &[&[u8]] = if c1 == raw { &[&c1] } else { &[&c1, &raw] };
    // Never inherit caller PATH, SystemRoot, or ProgramData; derive Win32 runtime vars from OS.
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut env_owned: Vec<(&str, String)> = vec![("PATH", String::new())];
    #[cfg(windows)]
    if let Some(sys_dir) = crate::oslock::windows_system_dir() {
        if let Some(win_root) = sys_dir.parent().and_then(Path::to_str) {
            env_owned.push(("SystemRoot", win_root.to_string()));
        }
        if let Some(pd) = crate::oslock::windows_program_data(&sys_dir).to_str() {
            env_owned.push(("ProgramData", pd.to_string()));
        }
    }
    let ev: Vec<(&str, &str)> = env_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let run = |bin: &Path, args: &[&str], st| -> Result<Vec<u8>, String> {
        let bstr = bin
            .to_str()
            .ok_or_else(|| "non-UTF-8 binary path".to_string())?;
        let o = run_with_deadline(bstr, args, st, Duration::from_secs(10), 65536, &ev)
            .map_err(|e| e.to_string())?;
        if !o.timed_out && o.exit_code == 0 {
            return Ok(o.stdout);
        }
        let m = [&o.stdout, &o.stderr][usize::from(!o.stderr.is_empty())];
        Err(String::from_utf8_lossy(m).trim().into())
    };
    let mut last = String::new();
    if let Some(sig_bin) = sigillum_bin {
        for (i, _) in pls.iter().enumerate() {
            for ns in SIG_NS {
                let mut a = vec!["verify-sig", "--signers", as_, "--sig", ss];
                a.extend(["--namespace", ns]);
                (i == 1).then(|| a.push("--raw"));
                a.push(ts);
                let Err(e) = run(sig_bin, &a, None) else {
                    return Ok(());
                };
                last = e;
            }
        }
        return Err(tamp(format!("sigillum verify-sig failed: {last}"), sp));
    }
    if let Some(ssh_bin) = ssh_keygen_bin {
        let fa = ["-Y", "find-principals", "-s", ss, "-f", as_];
        let out = String::from_utf8_lossy(&run(ssh_bin, &fa, None).map_err(|e| tamp(e, sp))?)
            .into_owned();
        for pr in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
            for pl in pls {
                for ns in SIG_NS {
                    let a = ["-Y", "verify", "-f", as_, "-I", pr, "-n", ns, "-s", ss];
                    let Err(e) = run(ssh_bin, &a, Some(pl)) else {
                        return Ok(());
                    };
                    last = e;
                }
            }
        }
        return Err(tamp(format!("ssh-keygen verify failed: {last}"), sp));
    }
    Err(tamp(
        "neither trusted sigillum nor trusted ssh-keygen found",
        sp,
    ))
}

pub fn write_initial_constitution(dir: &Path, c: &Constitution) -> Result<String, PraxisError> {
    c.validate()?;
    probe_path(dir, true, true)?;
    let tp = dir.join("constitution.toml");
    let sp = dir.join("constitution.stamp");
    probe_path(&tp, false, false)?;
    probe_path(&sp, false, false)?;
    let raw = c.to_toml_string();
    let stamp = compute_stamp(&raw);
    atomic_write(dir, &tp, &raw)?;
    atomic_write(dir, &sp, &format!("{stamp}\n"))?;
    Ok(stamp)
}

fn probe_path(p: &Path, dir: bool, create: bool) -> Result<bool, PraxisError> {
    let bad = [ErrorCode::ConstitutionTampered, ErrorCode::IoError][usize::from(dir)];
    match fs::symlink_metadata(p) {
        Ok(m) if is_symlink_or_reparse(&m) => Err(err_p(ErrorCode::SymlinkEscape, "symlink", p)),
        Ok(m) if (dir && m.is_dir()) || (!dir && m.file_type().is_file()) => Ok(true),
        Ok(_) => Err(err_p(bad, "bad file type", p)),
        Err(e) if e.kind() == ErrorKind::NotFound && dir && create => {
            fs::create_dir_all(p)?;
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn atomic_write(dir: &Path, dst: &Path, text: &str) -> Result<(), PraxisError> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".const.tmp.{}.{seq}", std::process::id()));
    let res = (|| {
        let mut f = File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        crate::oslock::fsync_file(&f)?;
        drop(f);
        crate::oslock::atomic_rename(&tmp, dst)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn parse_with_base(base: &Constitution, raw: &str, ov: bool) -> Result<Constitution, PraxisError> {
    let root = toml::parse(raw).map_err(|e| PraxisError::parse(e.to_string()))?;
    let es = root.as_table().ok_or_else(|| PraxisError::parse("root"))?;
    let (mut c, mut seen) = (base.clone(), Vec::new());
    c.apply_root(es, &mut seen)?;
    if ov && !seen.contains(&"canary.default_episodes") {
        let fl = c.canary.causal_floor_episodes;
        c.canary.default_episodes = c.canary.default_episodes.max(fl);
    }
    if !ov {
        c.validate()?;
    }
    Ok(c)
}

fn fmt_key(k: &str) -> String {
    let ok = |x: u8| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'-');
    if !k.is_empty() && k.bytes().all(ok) {
        return k.into();
    }
    JsonValue::Str(k.into()).to_json_string()
}
fn fmt_val(v: &TomlValue) -> String {
    match v {
        TomlValue::Array(a) => {
            let p: Vec<_> = a.iter().map(fmt_val).collect();
            format!("[{}]", p.join(", "))
        }
        TomlValue::Table(t) => {
            let f = |(k, x): &(String, TomlValue)| format!("{} = {}", fmt_key(k), fmt_val(x));
            format!("{{ {} }}", t.iter().map(f).collect::<Vec<_>>().join(", "))
        }
        _ => toml_to_json(v).to_json_string(),
    }
}
fn toml_to_json(v: &TomlValue) -> JsonValue {
    let f = |(k, x): &(String, TomlValue)| (k.clone(), toml_to_json(x));
    match v {
        TomlValue::Str(s) => JsonValue::Str(s.clone()),
        TomlValue::Int(n) => JsonValue::Int(*n),
        TomlValue::Float(x) if x.is_finite() => JsonValue::Float(*x),
        TomlValue::Float(_) => JsonValue::Null,
        TomlValue::Bool(b) => JsonValue::Bool(*b),
        TomlValue::Array(a) => JsonValue::Array(a.iter().map(toml_to_json).collect()),
        TomlValue::Table(t) => JsonValue::Object(t.iter().map(f).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Lesson;
    use std::process::Command;

    #[test]
    fn constitution_contract_and_sig() {
        let d = Constitution::default();
        assert_eq!(Constitution::from_toml_str(&default_toml()).unwrap(), d);
        assert_eq!(compute_stamp("a = 1\r\n"), compute_stamp("a = 1\n"));
        assert!(compute_stamp(&default_toml()).starts_with("sha256-c1:"));
        let raw = "f = 42\n[gates]\nf_g = true\n[ft]\nk = \"v\"\n";
        let c = Constitution::from_toml_str(raw).unwrap();
        assert_eq!(Constitution::from_toml_str(&c.to_toml_string()).unwrap(), c);
        assert!(c.to_json().get("f").is_some());
        let ov = |s| apply_project_overlay_toml(&d, s);
        let wc = ErrorCode::ConstitutionWeakeningRefused;
        let tc = ErrorCode::ConstitutionTampered;
        let t = "[canary]\ncausal_floor_episodes = 5\n[gates]\nmin_recurrence_drop = 0.65\n[budget]\nmax_brief_bytes = 2000\n";
        let (m, mut l) = (ov(t).unwrap(), Lesson::default());
        assert_eq!(m.canary.causal_floor_episodes, 5);
        assert_eq!(m.budget.max_brief_bytes, 2000);
        let fl = |x: &Lesson| d.applicable_canary_floor(x);
        assert_eq!(fl(&l), 7);
        l.provenance.causal_proof_count = 1;
        assert_eq!(fl(&l), 3);
        (l.provenance.causal_proof_count, l.match_spec.error_keys) = (0, vec!["E1".into()]);
        assert_eq!(fl(&l), 3);
        (l.match_spec.error_keys, l.graduated_oracle_id) = (vec![], Some("orc_1".into()));
        assert_eq!(fl(&l), 3);
        let bad = concat!(
            "[gates]\nrequire_zero_suppressions = false|[gates]\nmax_mutation_kill_drop = 1.5|",
            "[gates]\nmax_mutation_kill_drop = 0.03|[gates]\nmin_recurrence_drop = -0.1|",
            "[canary]\ncausal_floor_episodes = 0|[canary]\nceiling_episodes = 60|",
            "[budget]\nmax_brief_bytes = 3000|[security]\nprotected_paths = [\"constitution.toml\"]|",
            "[security]\nrequire_sig_for_constitution_edit = false",
        );
        for w in bad.split('|') {
            assert_eq!(ov(w).unwrap_err().code, wc);
        }

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("praxis_ct_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let miss = dir.join("untouched");
        let ro = load_effective_readonly(Some(&miss), Some(&miss)).unwrap();
        assert_eq!((ro.constitution, miss.exists()), (d.clone(), false));
        let st = write_initial_constitution(&dir, &d).unwrap();
        let proj = dir.join("proj");
        write_initial_constitution(&proj, &m).unwrap();
        let both = load_effective_readonly(Some(&dir), Some(&proj)).unwrap();
        assert_eq!(both.global_stamp.as_deref(), Some(st.as_str()));
        assert!(both.constitution.budget.max_brief_bytes == 2000 && both.project_stamp.is_some());
        let ld = |p: &Path| load_effective_readonly(Some(p), None);
        let bad_t = format!("{}\n# x\n", default_toml());
        fs::write(dir.join("constitution.toml"), bad_t).unwrap();
        assert_eq!(ld(&dir).unwrap_err().code, tc);
        if let Some(ssh_bin) = trusted_ssh_keygen_bin() {
            write_initial_constitution(&dir, &d).unwrap();
            let (k, tp) = (dir.join("k"), dir.join("constitution.toml"));
            let (ks, ts) = (k.to_str().unwrap(), tp.to_str().unwrap());
            let run = |a: &[&str]| {
                let mut cmd = Command::new(&ssh_bin);
                cmd.args(a).status().unwrap().success()
            };
            let sign = |p: &str| assert!(run(&["-Y", "sign", "-f", ks, "-n", "praxis", p]));
            let ga = ["-q", "-t", "ed25519", "-N", "", "-f", ks, "-C", "p@t"];
            assert!(run(&ga));
            let sline = format!("p@t {}", fs::read_to_string(dir.join("k.pub")).unwrap());
            fs::write(dir.join("allowed_signers"), &sline).unwrap();
            assert_eq!(ld(&dir).unwrap_err().code, tc);
            sign(ts);
            assert!(ld(&dir).unwrap().signature_verified);
            fs::create_dir_all(dir.join(".agent")).unwrap();
            fs::write(dir.join(".agent/allowed_signers"), &sline).unwrap();
            fs::write(proj.join("allowed_signers"), "rogue ssh-ed25519 AAAA").unwrap();
            sign(proj.join("constitution.toml").to_str().unwrap());
            assert!(ld(&proj).unwrap().signature_verified);
            fs::write(dir.join("constitution.toml.sig"), "bad").unwrap();
            assert_eq!(ld(&dir).unwrap_err().code, tc);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
