//! Immutable constitution loader, monotonic overlay check, and OpenSSH signature lock.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::path_norm::is_symlink_or_reparse;
use crate::schema::{ErrorCode, Lesson, PraxisError, SCHEMA_VERSION};
use crate::sigillum_core::{self, Scheme, Stamp};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, run_with_deadline, ToolLedgerState};
use crate::velum::toml::{self, TomlValue};

const SIG_NS: &[&str] = &["praxis", "sigillum", "file"];
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

// Mono modes: 0=Min(>=), 1=Max(<=), 2=ReqTrue, 3=Superset. Val tags: 0=any, 1=>0, 2=0..=1, 3=>0.0, 4=paths.
trait TVal: Sized {
    fn from_tv(v: &TomlValue, c: &str) -> Result<Self, PraxisError>;
    fn to_toml(&self) -> String;
    fn to_jv(&self) -> JsonValue;
    fn mono(&self, o: &Self, m: u8, f: &str) -> Result<(), PraxisError>;
    fn ok(&self, tag: u8) -> bool;
}

fn weak(f: &str, d: impl fmt::Display) -> PraxisError {
    PraxisError::new(
        ErrorCode::ConstitutionWeakeningRefused,
        format!("weakens '{f}': {d}"),
    )
}
fn err_p(c: ErrorCode, m: impl Into<String>, p: &Path) -> PraxisError {
    PraxisError::with_path(c, m, p.display().to_string())
}
fn tamp(m: impl Into<String>, p: &Path) -> PraxisError {
    err_p(ErrorCode::ConstitutionTampered, m, p)
}
fn ord_m<T: PartialOrd + fmt::Display>(a: &T, b: &T, m: u8, f: &str) -> Result<(), PraxisError> {
    use std::cmp::Ordering::{Greater, Less};
    match (m, b.partial_cmp(a)) {
        (0, None | Some(Less)) => Err(weak(f, format!("{b} < {a}"))),
        (1, None | Some(Greater)) => Err(weak(f, format!("{b} > {a}"))),
        _ => Ok(()),
    }
}

macro_rules! tval_impls {
    ($($ty:ty => |$v:ident, $c:ident| $fr:expr, |$s:ident| $ts:expr, |$j:ident| $tj:expr, |$a:ident, $b:ident, $m:ident, $f:ident| $mo:expr, |$x:ident, $t:ident| $ok:expr;)+) => {
        $(impl TVal for $ty {
            fn from_tv($v: &TomlValue, $c: &str) -> Result<Self, PraxisError> { $fr }
            fn to_toml(&self) -> String { let $s = self; $ts }
            fn to_jv(&self) -> JsonValue { let $j = self; $tj }
            fn mono(&self, $b: &Self, $m: u8, $f: &str) -> Result<(), PraxisError> { let $a = self; $mo }
            fn ok(&self, $t: u8) -> bool { let $x = self; $ok }
        })+
    };
}

tval_impls! {
    u32 => |v, c| v.as_i64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| PraxisError::parse(c)),
        |s| s.to_string(), |j| JsonValue::Int(i64::from(*j)), |a, b, m, f| ord_m(a, b, m, f), |x, t| t == 0 || *x > 0;
    usize => |v, c| v.as_i64().and_then(|n| usize::try_from(n).ok()).ok_or_else(|| PraxisError::parse(c)),
        |s| s.to_string(), |j| JsonValue::Int(i64::try_from(*j).unwrap_or(i64::MAX)), |a, b, m, f| ord_m(a, b, m, f), |x, t| t == 0 || *x > 0;
    f64 => |v, c| v.as_f64().filter(|x| x.is_finite()).ok_or_else(|| PraxisError::parse(c)),
        |s| JsonValue::Float(*s).to_json_string(), |j| JsonValue::Float(*j), |a, b, m, f| ord_m(a, b, m, f),
        |x, t| x.is_finite() && (t != 2 || (0.0..=1.0).contains(x)) && (t != 3 || *x > 0.0);
    bool => |v, c| v.as_bool().ok_or_else(|| PraxisError::parse(c)),
        |s| if *s { "true" } else { "false" }.into(), |j| JsonValue::Bool(*j),
        |a, b, m, f| if m == 2 && *a && !*b { Err(weak(f, "disabled")) } else { Ok(()) }, |_x, _t| true;
    Vec<String> => |v, c| v.as_array().ok_or_else(|| PraxisError::parse(c))?.iter().map(|x| x.as_str().map(Into::into).ok_or_else(|| PraxisError::parse(c))).collect(),
        |s| format!("[{}]", s.iter().map(|x| JsonValue::Str(x.clone()).to_json_string()).collect::<Vec<_>>().join(", ")),
        |j| JsonValue::Array(j.iter().cloned().map(JsonValue::Str).collect()),
        |a, b, m, f| { if m == 3 { let n = |s: &str| s.trim().replace('\\', "/"); for g in a { if !b.iter().any(|x| n(x) == n(g)) { return Err(weak(f, format!("dropped '{g}'"))); } } } Ok(()) },
        |x, t| t != 4 || x.iter().all(|p| !p.trim().is_empty());
}

macro_rules! define_constitution {
    ($($sec:ident : $sn:ident { $($f:ident : $ty:ty = $d:expr => $m:literal / $vt:literal),+ $(,)? })+) => {
        $(#[derive(Debug, Clone, PartialEq)]
        pub struct $sn { $(pub $f: $ty,)+ pub extra: BTreeMap<String, TomlValue> }
        impl Default for $sn { fn default() -> Self { Self { $($f: $d,)+ extra: BTreeMap::new() } } }
        impl $sn {
            fn apply(&mut self, tbl: &[(String, TomlValue)], seen: &mut Vec<&'static str>) -> Result<(), PraxisError> {
                for (k, v) in tbl { match k.as_str() {
                    $(stringify!($f) => { self.$f = <$ty as TVal>::from_tv(v, concat!(stringify!($sec), ".", stringify!($f)))?; seen.push(concat!(stringify!($sec), ".", stringify!($f))); })+
                    _ => { eprintln!("praxis: warning: unknown key '{k}' in {} preserved verbatim", stringify!($sec)); self.extra.insert(k.into(), v.clone()); }
                }} Ok(())
            }
            fn write_toml(&self, o: &mut String) {
                o.push_str(concat!("\n[", stringify!($sec), "]\n"));
                $(o.push_str(&format!("{} = {}\n", stringify!($f), TVal::to_toml(&self.$f)));)+
                for (k, v) in &self.extra { o.push_str(&format!("{} = {}\n", fmt_key(k), fmt_val(v))); }
            }
            fn to_json(&self) -> JsonValue {
                let mut e: Vec<(String, JsonValue)> = vec![$((stringify!($f).into(), TVal::to_jv(&self.$f))),+];
                for (k, v) in &self.extra { if !e.iter().any(|(x, _)| x == k) { e.push((k.clone(), toml_to_json(v))); } }
                JsonValue::Object(e)
            }
            fn mono(&self, o: &Self) -> Result<(), PraxisError> { $(TVal::mono(&self.$f, &o.$f, $m, concat!(stringify!($sec), ".", stringify!($f)))?;)+ Ok(()) }
            fn valid(&self) -> bool { true $(&& TVal::ok(&self.$f, $vt))+ }
        })+
        #[derive(Debug, Clone, PartialEq)]
        pub struct Constitution { pub schema_version: u32, $(pub $sec: $sn,)+ pub extra: BTreeMap<String, TomlValue> }
        impl Default for Constitution {
            fn default() -> Self { Self { schema_version: SCHEMA_VERSION, $($sec: Default::default(),)+ extra: BTreeMap::new() } }
        }
        impl Constitution {
            pub fn default_toml() -> String { default_toml() }
            pub fn compute_stamp(raw: &str) -> String { compute_stamp(raw) }
            pub fn from_toml_str(raw: &str) -> Result<Self, PraxisError> { parse_with_base(&Self::default(), raw, false) }
            pub fn applicable_canary_floor(&self, l: &Lesson) -> u32 {
                if l.provenance.causal_proof_count >= 1 || !l.match_spec.error_keys.is_empty() || l.graduated_oracle_id.is_some() {
                    self.canary.causal_floor_episodes
                } else { self.canary.heuristic_floor_episodes }
            }
            pub fn to_toml_string(&self) -> String {
                let mut o = format!("schema_version = {}\n", self.schema_version);
                for (k, v) in self.extra.iter().filter(|(_, v)| !matches!(v, TomlValue::Table(_))) { o.push_str(&format!("{} = {}\n", fmt_key(k), fmt_val(v))); }
                $(self.$sec.write_toml(&mut o);)+
                for (k, v) in &self.extra { if let TomlValue::Table(es) = v { o.push_str(&format!("\n[{}]\n", fmt_key(k))); for (ek, ev) in es { o.push_str(&format!("{} = {}\n", fmt_key(ek), fmt_val(ev))); } } }
                o
            }
            pub fn to_json(&self) -> JsonValue {
                let mut r = JsonValue::object(vec![("schema_version", JsonValue::Int(i64::from(self.schema_version))), $((stringify!($sec), self.$sec.to_json())),+]);
                for (k, v) in &self.extra { if r.get(k).is_none() { r.set_key(k, toml_to_json(v)); } }
                r
            }
            fn apply_root(&mut self, es: &[(String, TomlValue)], seen: &mut Vec<&'static str>) -> Result<(), PraxisError> {
                for (k, v) in es { match k.as_str() {
                    "schema_version" => self.schema_version = u32::from_tv(v, "schema_version")?,
                    $(stringify!($sec) => self.$sec.apply(v.as_table().ok_or_else(|| PraxisError::parse(stringify!($sec)))?, seen)?,)+
                    _ => { eprintln!("praxis: warning: unknown key '{k}' in constitution preserved verbatim"); self.extra.insert(k.into(), v.clone()); }
                }} Ok(())
            }
            fn check_mono(&self, o: &Self) -> Result<(), PraxisError> { self.schema_version.mono(&o.schema_version, 0, "schema_version")?; $(self.$sec.mono(&o.$sec)?;)+ Ok(()) }
            fn inherit_extra(&mut self, g: &Self) {
                let me = |d: &mut BTreeMap<String, TomlValue>, b: &BTreeMap<String, TomlValue>| for (k, v) in b { d.entry(k.clone()).or_insert_with(|| v.clone()); };
                me(&mut self.extra, &g.extra); $(me(&mut self.$sec.extra, &g.$sec.extra);)+
            }
            fn validate(&self) -> Result<(), PraxisError> {
                let c = &self.canary;
                let ok = self.schema_version > 0 $(&& self.$sec.valid())+
                    && c.ceiling_episodes >= c.causal_floor_episodes.max(c.heuristic_floor_episodes)
                    && c.default_episodes >= c.causal_floor_episodes && c.default_episodes <= c.ceiling_episodes
                    && c.baseline_window >= c.min_baseline_episodes;
                if ok { Ok(()) } else { Err(PraxisError::parse("invalid constitution bounds")) }
            }
        }
    };
}

define_constitution! {
    canary: CanaryConfig {
        max_concurrent_per_scope: u32 = 3 => 1 / 0, causal_floor_episodes: u32 = 3 => 0 / 1, heuristic_floor_episodes: u32 = 7 => 0 / 1,
        default_episodes: u32 = 10 => 0 / 1, ceiling_episodes: u32 = 50 => 1 / 1, baseline_window: u32 = 30 => 0 / 1, min_baseline_episodes: u32 = 5 => 0 / 1,
    }
    gates: GatesConfig {
        min_recurrence_drop: f64 = 0.50 => 0 / 2, min_gen1_lift: f64 = 0.05 => 0 / 2, max_mutation_kill_drop: f64 = 0.02 => 1 / 2,
        max_token_ratio_multiplier: f64 = 1.15 => 1 / 3, require_denominator_honesty: bool = true => 2 / 0,
        require_zero_suppressions: bool = true => 2 / 0, require_non_increasing_warnings: bool = true => 2 / 0,
    }
    revert: RevertConfig {
        max_consecutive_dishonest_runs: u32 = 2 => 1 / 1, immediate_mutation_drop_trigger: f64 = 0.05 => 1 / 2,
        immediate_gen1_drop_trigger: f64 = 0.10 => 1 / 2, min_episodes_for_gen1_revert: u32 = 5 => 1 / 1, reverts_before_tombstone: u32 = 2 => 1 / 1,
    }
    pruning: PruningConfig { zero_catch_window: u32 = 30 => 1 / 1 }
    graduation: GraduationConfig {
        min_distinct_repos_for_domain: u32 = 2 => 0 / 1, min_catches_for_oracle_graduation: u32 = 3 => 0 / 1, max_false_positives_for_oracle: u32 = 0 => 1 / 0,
    }
    budget: BudgetConfig {
        max_brief_bytes: usize = 2400 => 1 / 1, max_lesson_body_bytes: usize = 1200 => 1 / 1,
        max_lessons_per_select: usize = 5 => 1 / 0, max_oracles_per_select: usize = 3 => 1 / 0, max_canaries_per_select: usize = 1 => 1 / 0,
    }
    security: SecurityConfig {
        protected_paths: Vec<String> = ["constitution.toml", "constitution.toml.sig", ".agent/allowed_signers", ".praxis/constitution.toml"].into_iter().map(Into::into).collect() => 3 / 4,
        require_sig_for_constitution_edit: bool = true => 2 / 0,
    }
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
    let st = sigillum_core::hash(raw.as_bytes(), Scheme::C1).expect("UTF-8");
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
    if s_ok {
        let exp = Stamp::parse(fs::read_to_string(&sp)?.trim()).map_err(|e| tamp(e.0, &sp))?;
        let v =
            sigillum_core::verify(raw.as_bytes(), &exp).map_err(|e| tamp(e.to_string(), &tp))?;
        if !v.matches {
            return Err(tamp(format!("stamp mismatch: {exp} != {}", v.actual), &tp));
        }
    }
    let c = match base {
        Some(g) => apply_project_overlay_toml(g, &raw)?,
        None => Constitution::from_toml_str(&raw)?,
    };
    let p2 = dir.parent().unwrap_or(dir).join(".agent/allowed_signers");
    for ap in [p2, dir.join("allowed_signers")] {
        if f(&ap)? {
            let sig = dir.join("constitution.toml.sig");
            if f(&sig)? {
                verify_constitution_sig(&tp, &sig, &ap)?;
                *sig_ok = true;
            } else if c.security.require_sig_for_constitution_edit {
                return Err(tamp("missing constitution.toml.sig", &sig));
            }
            break;
        }
    }
    Ok((c, Some(actual)))
}

pub fn verify_constitution_sig(tp: &Path, sp: &Path, ap: &Path) -> Result<(), PraxisError> {
    for p in [tp, sp, ap] {
        if !probe_path(p, false, false)? {
            return Err(tamp("missing required file", p));
        }
    }
    let raw = fs::read(tp).map_err(|e| tamp(e.to_string(), tp))?;
    let c1 = sigillum_core::canonicalise(&raw, Scheme::C1).map_err(|e| tamp(e.to_string(), tp))?;
    let stxt = fs::read_to_string(ap).map_err(|e| tamp(e.to_string(), ap))?;
    let has_pr = stxt
        .lines()
        .any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    if !has_pr {
        return Err(tamp("allowed_signers has no principals", ap));
    }
    let (Some(ts), Some(ss), Some(as_)) = (tp.to_str(), sp.to_str(), ap.to_str()) else {
        return Err(err_p(ErrorCode::PathConfinement, "non-UTF-8 path", tp));
    };
    let pls: &[&[u8]] = if c1 == raw { &[&c1] } else { &[&c1, &raw] };
    // Win32-OpenSSH `ssh-keygen.exe` aborts (exit 255) under `env_clear()` without `ProgramData`.
    let pd = std::env::var("ProgramData").ok();
    let ev = pd.as_deref().map(|v| [("ProgramData", v)]);
    let ev = ev.as_ref().map_or(&[][..], |a| &a[..]);
    let run = |bin, args: &[&str], st| -> Result<Vec<u8>, String> {
        let o = run_with_deadline(bin, args, st, Duration::from_secs(10), 65536, ev)
            .map_err(|e| e.to_string())?;
        if !o.timed_out && o.exit_code == 0 {
            return Ok(o.stdout);
        }
        let m = [&o.stdout, &o.stderr][usize::from(!o.stderr.is_empty())];
        Err(String::from_utf8_lossy(m).trim().into())
    };
    let mut last = String::new();
    if probe_binary("sigillum") == ToolLedgerState::Pass {
        for (i, _) in pls.iter().enumerate() {
            for ns in SIG_NS {
                let mut a = vec!["verify-sig", "--signers", as_, "--sig", ss];
                a.extend(["--namespace", ns]);
                (i == 1).then(|| a.push("--raw"));
                a.push(ts);
                let Err(e) = run("sigillum", &a, None) else {
                    return Ok(());
                };
                last = e;
            }
        }
        return Err(tamp(format!("sigillum verify-sig failed: {last}"), sp));
    }
    if probe_binary("ssh-keygen") == ToolLedgerState::Pass {
        let fa = ["-Y", "find-principals", "-s", ss, "-f", as_];
        let out = String::from_utf8_lossy(&run("ssh-keygen", &fa, None).map_err(|e| tamp(e, sp))?)
            .into_owned();
        for pr in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
            for pl in pls {
                for ns in SIG_NS {
                    let a = ["-Y", "verify", "-f", as_, "-I", pr, "-n", ns, "-s", ss];
                    let Err(e) = run("ssh-keygen", &a, Some(pl)) else {
                        return Ok(());
                    };
                    last = e;
                }
            }
        }
        return Err(tamp(format!("ssh-keygen verify failed: {last}"), sp));
    }
    Err(tamp("neither sigillum nor ssh-keygen found", sp))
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
        if probe_binary("ssh-keygen") == ToolLedgerState::Pass {
            write_initial_constitution(&dir, &d).unwrap();
            let (k, tp) = (dir.join("k"), dir.join("constitution.toml"));
            let (ks, ts) = (k.to_str().unwrap(), tp.to_str().unwrap());
            let run = |a: &[&str]| {
                let mut cmd = Command::new("ssh-keygen");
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
