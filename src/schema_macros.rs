//! Strict JSON codec trait and schema codegen macros for `schema.rs`.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, OnceLock};

use crate::schema::PraxisError;
use crate::velum::json::JsonValue;

/// Emit an unknown-key preservation warning to stderr at most once per `(ctx, key)`
/// per process so repeated WAL/JSON reloads do not spam stderr on every tool call.
pub(crate) fn warn_unknown_key_once(ctx: &str, key: &str) {
    static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let tag = format!("{ctx}\0{key}");
    let guard = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    let newly_inserted = guard
        .lock()
        .map(|mut set| set.insert(tag))
        .unwrap_or(true);
    if newly_inserted {
        eprintln!("praxis: warning: unknown key '{key}' in {ctx} preserved verbatim");
    }
}

pub(super) trait JVal: Sized {
    fn to_jv(&self) -> JsonValue;
    fn from_jv(v: &JsonValue, ctx: &str) -> Result<Self, PraxisError>;
}

impl JVal for bool {
    fn to_jv(&self) -> JsonValue {
        JsonValue::Bool(*self)
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        v.as_bool()
            .ok_or_else(|| PraxisError::parse(format!("expected bool for {c}")))
    }
}

impl JVal for u32 {
    fn to_jv(&self) -> JsonValue {
        JsonValue::Int(i64::from(*self))
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        v.as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| PraxisError::parse(format!("expected u32 for {c}")))
    }
}

impl JVal for i32 {
    fn to_jv(&self) -> JsonValue {
        JsonValue::Int(i64::from(*self))
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        v.as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| PraxisError::parse(format!("expected i32 for {c}")))
    }
}

impl JVal for u64 {
    fn to_jv(&self) -> JsonValue {
        JsonValue::Int(i64::try_from(*self).unwrap_or(i64::MAX))
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        v.as_u64()
            .filter(|&n| n <= i64::MAX as u64)
            .ok_or_else(|| PraxisError::parse(format!("expected u64 (<= i64::MAX) for {c}")))
    }
}

impl JVal for f64 {
    fn to_jv(&self) -> JsonValue {
        if self.is_finite() {
            JsonValue::Float(*self)
        } else {
            JsonValue::Null
        }
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        match v.as_f64() {
            Some(f) if f.is_finite() => Ok(f),
            _ => Err(PraxisError::parse(format!("expected finite f64 for {c}"))),
        }
    }
}

impl JVal for String {
    fn to_jv(&self) -> JsonValue {
        JsonValue::Str(self.clone())
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        v.as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| PraxisError::parse(format!("expected string for {c}")))
    }
}

impl JVal for JsonValue {
    fn to_jv(&self) -> JsonValue {
        self.clone()
    }
    fn from_jv(v: &JsonValue, _c: &str) -> Result<Self, PraxisError> {
        Ok(v.clone())
    }
}

impl<T: JVal> JVal for Option<T> {
    fn to_jv(&self) -> JsonValue {
        self.as_ref().map_or(JsonValue::Null, JVal::to_jv)
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        if matches!(v, JsonValue::Null) {
            Ok(None)
        } else {
            T::from_jv(v, c).map(Some)
        }
    }
}

impl<T: JVal> JVal for Vec<T> {
    fn to_jv(&self) -> JsonValue {
        JsonValue::Array(self.iter().map(JVal::to_jv).collect())
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        let arr = v
            .as_array()
            .ok_or_else(|| PraxisError::parse(format!("expected array for {c}")))?;
        arr.iter()
            .enumerate()
            .map(|(i, x)| T::from_jv(x, &format!("{c}[{i}]")))
            .collect()
    }
}

impl<T: JVal> JVal for BTreeMap<String, T> {
    fn to_jv(&self) -> JsonValue {
        let entries = self.iter().map(|(k, v)| (k.clone(), v.to_jv())).collect();
        JsonValue::Object(entries)
    }
    fn from_jv(v: &JsonValue, c: &str) -> Result<Self, PraxisError> {
        let obj = v
            .as_object()
            .ok_or_else(|| PraxisError::parse(format!("expected object for {c}")))?;
        obj.iter()
            .map(|(k, val)| Ok((k.clone(), T::from_jv(val, &format!("{c}.{k}"))?)))
            .collect()
    }
}

macro_rules! str_enums {
    (
        $(
            $mode:ident $(#[$meta:meta])* pub enum $name:ident {
                $($(#[$vm:meta])* $var:ident => $str:literal),+ $(,)?
            }
        )+
    ) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
            pub enum $name {
                $($(#[$vm])* $var),+
            }
            impl $name {
                pub const ALL: &'static [Self] = &[$(Self::$var),+];
                pub fn as_str(self) -> &'static str {
                    match self { $(Self::$var => $str),+ }
                }
                pub fn parse(s: &str) -> Result<Self, PraxisError> {
                    match str_enums!(@n $mode, s).as_ref() {
                        $($str => Ok(Self::$var),)+
                        _ => Err(PraxisError::parse(format!(
                            "invalid {}: '{s}'",
                            stringify!($name)
                        ))),
                    }
                }
                pub fn to_json(self) -> JsonValue {
                    JsonValue::Str(self.as_str().into())
                }
                pub fn from_json(v: &JsonValue) -> Result<Self, PraxisError> {
                    v.as_str()
                        .ok_or_else(|| {
                            PraxisError::parse(concat!(
                                "expected string for ",
                                stringify!($name)
                            ))
                        })
                        .and_then(Self::parse)
                }
            }
            impl fmt::Display for $name {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(self.as_str())
                }
            }
            impl JVal for $name {
                fn to_jv(&self) -> JsonValue {
                    self.to_json()
                }
                fn from_jv(v: &JsonValue, _c: &str) -> Result<Self, PraxisError> {
                    Self::from_json(v)
                }
            }
        )+
    };
    (@n exact, $s:ident) => { $s };
    (@n upper, $s:ident) => { $s.to_ascii_uppercase() };
}

macro_rules! json_structs {
    (
        $(
            pub struct $name:ident {
                $($req:ident $field:ident $(@ $key:literal)? : $ty:ty $(= $def:expr)?),* $(,)?
            }
        )+
    ) => {
        $(
            #[derive(Debug, Clone, PartialEq)]
            pub struct $name {
                $(pub $field: $ty,)*
                pub extra: BTreeMap<String, JsonValue>,
            }
            impl Default for $name {
                fn default() -> Self {
                    Self {
                        $($field: json_structs!(@d $($def)?),)*
                        extra: BTreeMap::new(),
                    }
                }
            }
            impl $name {
                pub fn to_json(&self) -> JsonValue {
                    let mut entries: Vec<(String, JsonValue)> = Vec::new();
                    $(
                        if json_structs!(@keep $req, self.$field, $ty) {
                            entries.push((
                                json_structs!(@k $field $($key)?).into(),
                                JVal::to_jv(&self.$field),
                            ));
                        }
                    )*
                    for (k, v) in &self.extra {
                        if !entries.iter().any(|(ek, _)| ek == k) {
                            entries.push((k.clone(), v.clone()));
                        }
                    }
                    JsonValue::Object(entries)
                }
                pub fn from_json(val: &JsonValue) -> Result<Self, PraxisError> {
                    let entries = val.as_object().ok_or_else(|| {
                        PraxisError::parse(concat!("expected object for ", stringify!($name)))
                    })?;
                    $(let mut $field: Option<$ty> = None;)*
                    let mut extra = BTreeMap::new();
                    for (k, v) in entries {
                        match k.as_str() {
                            $(
                                json_structs!(@k $field $($key)?) => {
                                    let ctx = concat!(
                                        stringify!($name),
                                        ".",
                                        json_structs!(@k $field $($key)?)
                                    );
                                    $field = Some(<$ty as JVal>::from_jv(v, ctx)?);
                                }
                            )*
                            _ => {
                                crate::schema::macros::warn_unknown_key_once(
                                    stringify!($name),
                                    k,
                                );
                                extra.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    Ok(Self {
                        $(
                            $field: json_structs!(
                                @u $req,
                                $field,
                                $name,
                                json_structs!(@k $field $($key)?),
                                json_structs!(@d $($def)?)
                            ),
                        )*
                        extra,
                    })
                }
            }
            impl JVal for $name {
                fn to_jv(&self) -> JsonValue {
                    self.to_json()
                }
                fn from_jv(v: &JsonValue, _c: &str) -> Result<Self, PraxisError> {
                    Self::from_json(v)
                }
            }
        )+
    };
    (@k $f:ident) => { stringify!($f) };
    (@k $f:ident $k:literal) => { $k };
    // `lean` fields are left out of the JSON while they hold their default, so adding one
    // changes no stamp or state hash of a record that does not use it.
    (@keep lean, $v:expr, $t:ty) => { $v != <$t as Default>::default() };
    (@keep $r:ident, $v:expr, $t:ty) => { true };
    (@d) => { Default::default() };
    (@d $d:expr) => { $d };
    (@u req, $f:ident, $n:ident, $k:expr, $d:expr) => {
        $f.ok_or_else(|| {
            PraxisError::parse(concat!(
                "missing required key '",
                $k,
                "' in ",
                stringify!($n)
            ))
        })?
    };
    (@u $r:ident, $f:ident, $n:ident, $k:expr, $d:expr) => {
        match $f {
            Some(v) => v,
            None => $d,
        }
    };
}
