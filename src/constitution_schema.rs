//! Constitution TOML schema, value codecs, and monotonic-tightening rules.

use std::collections::BTreeMap;
use std::fmt;

use crate::schema::{ErrorCode, Lesson, PraxisError, SCHEMA_VERSION};
use crate::velum::json::JsonValue;
use crate::velum::toml::TomlValue;

use super::{compute_stamp, default_toml, fmt_key, fmt_val, parse_with_base, toml_to_json};

// Monotonic modes: 0 = Min (>=), 1 = Max (<=), 2 = ReqTrue, 3 = Superset.
// Validation tags: 0 = any, 1 = >0, 2 = 0..=1, 3 = >0.0, 4 = non-empty paths.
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

fn ord_m<T: PartialOrd + fmt::Display>(a: &T, b: &T, m: u8, f: &str) -> Result<(), PraxisError> {
    use std::cmp::Ordering::{Greater, Less};
    match (m, b.partial_cmp(a)) {
        (0, None | Some(Less)) => Err(weak(f, format!("{b} < {a}"))),
        (1, None | Some(Greater)) => Err(weak(f, format!("{b} > {a}"))),
        _ => Ok(()),
    }
}

impl TVal for u32 {
    fn from_tv(v: &TomlValue, c: &str) -> Result<Self, PraxisError> {
        v.as_i64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| PraxisError::parse(c))
    }
    fn to_toml(&self) -> String {
        self.to_string()
    }
    fn to_jv(&self) -> JsonValue {
        JsonValue::Int(i64::from(*self))
    }
    fn mono(&self, o: &Self, m: u8, f: &str) -> Result<(), PraxisError> {
        ord_m(self, o, m, f)
    }
    fn ok(&self, tag: u8) -> bool {
        tag == 0 || *self > 0
    }
}

impl TVal for usize {
    fn from_tv(v: &TomlValue, c: &str) -> Result<Self, PraxisError> {
        v.as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| PraxisError::parse(c))
    }
    fn to_toml(&self) -> String {
        self.to_string()
    }
    fn to_jv(&self) -> JsonValue {
        JsonValue::Int(i64::try_from(*self).unwrap_or(i64::MAX))
    }
    fn mono(&self, o: &Self, m: u8, f: &str) -> Result<(), PraxisError> {
        ord_m(self, o, m, f)
    }
    fn ok(&self, tag: u8) -> bool {
        tag == 0 || *self > 0
    }
}

impl TVal for f64 {
    fn from_tv(v: &TomlValue, c: &str) -> Result<Self, PraxisError> {
        v.as_f64()
            .filter(|x| x.is_finite())
            .ok_or_else(|| PraxisError::parse(c))
    }
    fn to_toml(&self) -> String {
        JsonValue::Float(*self).to_json_string()
    }
    fn to_jv(&self) -> JsonValue {
        JsonValue::Float(*self)
    }
    fn mono(&self, o: &Self, m: u8, f: &str) -> Result<(), PraxisError> {
        ord_m(self, o, m, f)
    }
    fn ok(&self, tag: u8) -> bool {
        self.is_finite() && (tag != 2 || (0.0..=1.0).contains(self)) && (tag != 3 || *self > 0.0)
    }
}

impl TVal for bool {
    fn from_tv(v: &TomlValue, c: &str) -> Result<Self, PraxisError> {
        v.as_bool().ok_or_else(|| PraxisError::parse(c))
    }
    fn to_toml(&self) -> String {
        if *self { "true" } else { "false" }.into()
    }
    fn to_jv(&self) -> JsonValue {
        JsonValue::Bool(*self)
    }
    fn mono(&self, o: &Self, m: u8, f: &str) -> Result<(), PraxisError> {
        if m == 2 && *self && !*o {
            Err(weak(f, "disabled"))
        } else {
            Ok(())
        }
    }
    fn ok(&self, _tag: u8) -> bool {
        true
    }
}

impl TVal for Vec<String> {
    fn from_tv(v: &TomlValue, c: &str) -> Result<Self, PraxisError> {
        let arr = v.as_array().ok_or_else(|| PraxisError::parse(c))?;
        arr.iter()
            .map(|x| {
                x.as_str()
                    .map(Into::into)
                    .ok_or_else(|| PraxisError::parse(c))
            })
            .collect()
    }
    fn to_toml(&self) -> String {
        let items: Vec<String> = self
            .iter()
            .map(|x| JsonValue::Str(x.clone()).to_json_string())
            .collect();
        format!("[{}]", items.join(", "))
    }
    fn to_jv(&self) -> JsonValue {
        JsonValue::Array(self.iter().cloned().map(JsonValue::Str).collect())
    }
    fn mono(&self, o: &Self, m: u8, f: &str) -> Result<(), PraxisError> {
        if m == 3 {
            let norm = |s: &str| s.trim().replace('\\', "/");
            for g in self {
                if !o.iter().any(|x| norm(x) == norm(g)) {
                    return Err(weak(f, format!("dropped '{g}'")));
                }
            }
        }
        Ok(())
    }
    fn ok(&self, tag: u8) -> bool {
        tag != 4 || self.iter().all(|p| !p.trim().is_empty())
    }
}

macro_rules! define_constitution {
    (
        $(
            $sec:ident : $sn:ident {
                $($f:ident : $ty:ty = $d:expr => $m:literal / $vt:literal),+ $(,)?
            }
        )+
    ) => {
        $(
            #[derive(Debug, Clone, PartialEq)]
            pub struct $sn {
                $(pub $f: $ty,)+
                pub extra: BTreeMap<String, TomlValue>,
            }
            impl Default for $sn {
                fn default() -> Self {
                    Self {
                        $($f: $d,)+
                        extra: BTreeMap::new(),
                    }
                }
            }
            impl $sn {
                fn apply(
                    &mut self,
                    tbl: &[(String, TomlValue)],
                    seen: &mut Vec<&'static str>,
                ) -> Result<(), PraxisError> {
                    for (k, v) in tbl {
                        match k.as_str() {
                            $(
                                stringify!($f) => {
                                    let ctx = concat!(stringify!($sec), ".", stringify!($f));
                                    self.$f = <$ty as TVal>::from_tv(v, ctx)?;
                                    seen.push(ctx);
                                }
                            )+
                            _ => {
                                eprintln!(
                                    "praxis: warning: unknown key '{k}' in {} preserved verbatim",
                                    stringify!($sec)
                                );
                                self.extra.insert(k.into(), v.clone());
                            }
                        }
                    }
                    Ok(())
                }
                fn write_toml(&self, o: &mut String) {
                    o.push_str(concat!("\n[", stringify!($sec), "]\n"));
                    $(
                        o.push_str(&format!(
                            "{} = {}\n",
                            stringify!($f),
                            TVal::to_toml(&self.$f)
                        ));
                    )+
                    for (k, v) in &self.extra {
                        o.push_str(&format!("{} = {}\n", fmt_key(k), fmt_val(v)));
                    }
                }
                fn to_json(&self) -> JsonValue {
                    let mut e: Vec<(String, JsonValue)> = vec![
                        $((stringify!($f).into(), TVal::to_jv(&self.$f))),+
                    ];
                    for (k, v) in &self.extra {
                        if !e.iter().any(|(x, _)| x == k) {
                            e.push((k.clone(), toml_to_json(v)));
                        }
                    }
                    JsonValue::Object(e)
                }
                fn mono(&self, o: &Self) -> Result<(), PraxisError> {
                    $(
                        let ctx = concat!(stringify!($sec), ".", stringify!($f));
                        TVal::mono(&self.$f, &o.$f, $m, ctx)?;
                    )+
                    Ok(())
                }
                fn valid(&self) -> bool {
                    true $(&& TVal::ok(&self.$f, $vt))+
                }
            }
        )+

        #[derive(Debug, Clone, PartialEq)]
        pub struct Constitution {
            pub schema_version: u32,
            $(pub $sec: $sn,)+
            pub extra: BTreeMap<String, TomlValue>,
        }
        impl Default for Constitution {
            fn default() -> Self {
                Self {
                    schema_version: SCHEMA_VERSION,
                    $($sec: Default::default(),)+
                    extra: BTreeMap::new(),
                }
            }
        }
        impl Constitution {
            pub fn default_toml() -> String {
                default_toml()
            }
            pub fn compute_stamp(raw: &str) -> String {
                compute_stamp(raw)
            }
            pub fn from_toml_str(raw: &str) -> Result<Self, PraxisError> {
                parse_with_base(&Self::default(), raw, false)
            }
            pub fn applicable_canary_floor(&self, l: &Lesson) -> u32 {
                let causal = l.provenance.causal_proof_count >= 1
                    || !l.match_spec.error_keys.is_empty()
                    || l.graduated_oracle_id.is_some();
                if causal {
                    self.canary.causal_floor_episodes
                } else {
                    self.canary.heuristic_floor_episodes
                }
            }
            pub fn to_toml_string(&self) -> String {
                let mut o = format!("schema_version = {}\n", self.schema_version);
                let top_scalars = self
                    .extra
                    .iter()
                    .filter(|(_, v)| !matches!(v, TomlValue::Table(_)));
                for (k, v) in top_scalars {
                    o.push_str(&format!("{} = {}\n", fmt_key(k), fmt_val(v)));
                }
                $(self.$sec.write_toml(&mut o);)+
                for (k, v) in &self.extra {
                    if let TomlValue::Table(es) = v {
                        o.push_str(&format!("\n[{}]\n", fmt_key(k)));
                        for (ek, ev) in es {
                            o.push_str(&format!("{} = {}\n", fmt_key(ek), fmt_val(ev)));
                        }
                    }
                }
                o
            }
            pub fn to_json(&self) -> JsonValue {
                let mut r = JsonValue::object(vec![
                    ("schema_version", JsonValue::Int(i64::from(self.schema_version))),
                    $((stringify!($sec), self.$sec.to_json())),+
                ]);
                for (k, v) in &self.extra {
                    if r.get(k).is_none() {
                        r.set_key(k, toml_to_json(v));
                    }
                }
                r
            }
            pub(super) fn apply_root(
                &mut self,
                es: &[(String, TomlValue)],
                seen: &mut Vec<&'static str>,
            ) -> Result<(), PraxisError> {
                for (k, v) in es {
                    match k.as_str() {
                        "schema_version" => {
                            self.schema_version = u32::from_tv(v, "schema_version")?;
                        }
                        $(
                            stringify!($sec) => {
                                let tbl = v
                                    .as_table()
                                    .ok_or_else(|| PraxisError::parse(stringify!($sec)))?;
                                self.$sec.apply(tbl, seen)?;
                            }
                        )+
                        _ => {
                            eprintln!(
                                "praxis: warning: unknown key '{k}' in constitution preserved verbatim"
                            );
                            self.extra.insert(k.into(), v.clone());
                        }
                    }
                }
                Ok(())
            }
            pub(super) fn check_mono(&self, o: &Self) -> Result<(), PraxisError> {
                self.schema_version
                    .mono(&o.schema_version, 0, "schema_version")?;
                $(self.$sec.mono(&o.$sec)?;)+
                Ok(())
            }
            pub(super) fn inherit_extra(&mut self, g: &Self) {
                let merge = |d: &mut BTreeMap<String, TomlValue>, b: &BTreeMap<String, TomlValue>| {
                    for (k, v) in b {
                        d.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                };
                merge(&mut self.extra, &g.extra);
                $(merge(&mut self.$sec.extra, &g.$sec.extra);)+
            }
            pub(super) fn validate(&self) -> Result<(), PraxisError> {
                let c = &self.canary;
                let max_floor = c.causal_floor_episodes.max(c.heuristic_floor_episodes);
                let ok = self.schema_version > 0
                    $(&& self.$sec.valid())+
                    && c.ceiling_episodes >= max_floor
                    && c.default_episodes >= c.causal_floor_episodes
                    && c.default_episodes <= c.ceiling_episodes
                    && c.baseline_window >= c.min_baseline_episodes;
                if ok {
                    Ok(())
                } else {
                    Err(PraxisError::parse("invalid constitution bounds"))
                }
            }
        }
    };
}

fn default_protected_paths() -> Vec<String> {
    [
        "constitution.toml",
        "constitution.toml.sig",
        ".agent/allowed_signers",
        ".praxis/constitution.toml",
    ]
    .into_iter()
    .map(Into::into)
    .collect()
}

define_constitution! {
    canary: CanaryConfig {
        max_concurrent_per_scope: u32 = 3 => 1 / 0,
        causal_floor_episodes: u32 = 3 => 0 / 1,
        heuristic_floor_episodes: u32 = 7 => 0 / 1,
        default_episodes: u32 = 10 => 0 / 1,
        ceiling_episodes: u32 = 50 => 1 / 1,
        baseline_window: u32 = 30 => 0 / 1,
        min_baseline_episodes: u32 = 5 => 0 / 1,
    }
    gates: GatesConfig {
        min_recurrence_drop: f64 = 0.50 => 0 / 2,
        min_gen1_lift: f64 = 0.05 => 0 / 2,
        max_mutation_kill_drop: f64 = 0.02 => 1 / 2,
        max_token_ratio_multiplier: f64 = 1.15 => 1 / 3,
        require_denominator_honesty: bool = true => 2 / 0,
        require_zero_suppressions: bool = true => 2 / 0,
        require_non_increasing_warnings: bool = true => 2 / 0,
    }
    revert: RevertConfig {
        max_consecutive_dishonest_runs: u32 = 2 => 1 / 1,
        immediate_mutation_drop_trigger: f64 = 0.05 => 1 / 2,
        immediate_gen1_drop_trigger: f64 = 0.10 => 1 / 2,
        min_episodes_for_gen1_revert: u32 = 5 => 1 / 1,
        reverts_before_tombstone: u32 = 2 => 1 / 1,
    }
    pruning: PruningConfig {
        zero_catch_window: u32 = 30 => 1 / 1,
    }
    graduation: GraduationConfig {
        min_distinct_repos_for_domain: u32 = 2 => 0 / 1,
        min_catches_for_oracle_graduation: u32 = 3 => 0 / 1,
        max_false_positives_for_oracle: u32 = 0 => 1 / 0,
    }
    budget: BudgetConfig {
        max_brief_bytes: usize = 2400 => 1 / 1,
        max_lesson_body_bytes: usize = 1200 => 1 / 1,
        max_lessons_per_select: usize = 5 => 1 / 0,
        max_oracles_per_select: usize = 3 => 1 / 0,
        max_canaries_per_select: usize = 1 => 1 / 0,
    }
    security: SecurityConfig {
        protected_paths: Vec<String> = default_protected_paths() => 3 / 4,
        require_sig_for_constitution_edit: bool = true => 2 / 0,
    }
}
