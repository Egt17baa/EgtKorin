// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Only the documented JSON shapes of `serde`-derived input types.
//!
//! A derived `Deserialize` also accepts a struct as a sequence of its field values
//! (`[1,"Apache-2.0",[]]` for `{"format":1,"license":"Apache-2.0","trackers":[]}`) and a unit
//! enum variant as a one-key object (`{"ads":null}` for `"ads"`). Every format the engine reads
//! is objects and plain strings, so those other forms are input nobody documented and nobody
//! checks (CI fuzz run 50164668136, `tracker_db`). [`strict_json!`](crate::strict_json) closes
//! them on a type derived with `#[serde(remote = "Self")]`: the derive then writes inherent
//! `deserialize`/`serialize` functions instead of the trait impls, and the macro writes the trait
//! impls around them.
//!
//! - `strict_json!(object T)`: `Deserialize` that asks for a map and hands it to the derived
//!   code; any other JSON value (an array included) is an `invalid type` error.
//! - `strict_json!(name T)`: `Deserialize` that accepts only a string, then the derived code
//!   picks the variant (an unknown name stays an `unknown variant` error).
//! - `strict_json!(serialize T)`: `Serialize` through the derived code, unchanged, for a type
//!   that also derives it (`remote` applies to both derives).
//!
//! [`value`] is the same rule for a document read as a [`serde_json::Value`] and checked by hand:
//! there `serde_json` would keep the last of two equal keys silently.
//!
//! If `#[serde(remote = "Self")]` is missing, `<T>::deserialize` is the trait method itself and
//! the build fails (unbounded generic recursion), so the macro cannot silently loop.

#[doc(hidden)]
pub use serde as __serde;

/// See the [module documentation](crate::strict_json).
#[macro_export]
macro_rules! strict_json {
    (object $t:ty) => {
        impl<'de> $crate::strict_json::__serde::Deserialize<'de> for $t {
            fn deserialize<D: $crate::strict_json::__serde::Deserializer<'de>>(
                d: D,
            ) -> ::core::result::Result<Self, D::Error> {
                struct V;
                impl<'de> $crate::strict_json::__serde::de::Visitor<'de> for V {
                    type Value = $t;

                    fn expecting(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                        f.write_str("a JSON object")
                    }

                    fn visit_map<A: $crate::strict_json::__serde::de::MapAccess<'de>>(
                        self,
                        map: A,
                    ) -> ::core::result::Result<$t, A::Error> {
                        // The inherent function of `#[serde(remote = "Self")]`.
                        <$t>::deserialize(
                            $crate::strict_json::__serde::de::value::MapAccessDeserializer::new(
                                map,
                            ),
                        )
                    }
                }
                d.deserialize_map(V)
            }
        }
    };
    (name $t:ty) => {
        impl<'de> $crate::strict_json::__serde::Deserialize<'de> for $t {
            fn deserialize<D: $crate::strict_json::__serde::Deserializer<'de>>(
                d: D,
            ) -> ::core::result::Result<Self, D::Error> {
                struct V;
                impl<'de> $crate::strict_json::__serde::de::Visitor<'de> for V {
                    type Value = $t;

                    fn expecting(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                        f.write_str("a JSON string")
                    }

                    fn visit_str<E: $crate::strict_json::__serde::de::Error>(
                        self,
                        s: &str,
                    ) -> ::core::result::Result<$t, E> {
                        // The inherent function of `#[serde(remote = "Self")]`.
                        <$t>::deserialize(
                            $crate::strict_json::__serde::de::value::StrDeserializer::<E>::new(s),
                        )
                    }
                }
                d.deserialize_str(V)
            }
        }
    };
    (serialize $t:ty) => {
        impl $crate::strict_json::__serde::Serialize for $t {
            fn serialize<S: $crate::strict_json::__serde::Serializer>(
                &self,
                s: S,
            ) -> ::core::result::Result<S::Ok, S::Error> {
                // The inherent function of `#[serde(remote = "Self")]`.
                <$t>::serialize(self, s)
            }
        }
    };
}

/// A JSON document read into a [`serde_json::Value`] like `serde_json::from_slice`, except
/// that an object with a repeated key is an error (`serde_json` keeps the last value
/// silently). For inputs read as a `Value` and checked by hand (`korin lists build`'s
/// `sources.json`), so that a duplicate key cannot hide a value from one reader and show it to
/// another (decisions-7 §18.4).
///
/// # Errors
///
/// What `serde_json::from_slice` rejects, and `duplicate key "<k>"`.
pub fn value(bytes: &[u8]) -> serde_json::Result<serde_json::Value> {
    use serde::Deserialize as _;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = Unique::deserialize(&mut de)?;
    de.end()?;
    Ok(v.0)
}

/// A [`serde_json::Value`] whose objects have no repeated key.
pub(crate) struct Unique(pub(crate) serde_json::Value);

impl<'de> serde::Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
    type Value = Unique;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Unique, E> {
        Ok(Unique(b.into()))
    }

    fn visit_i64<E>(self, n: i64) -> Result<Unique, E> {
        Ok(Unique(n.into()))
    }

    fn visit_u64<E>(self, n: u64) -> Result<Unique, E> {
        Ok(Unique(n.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, n: f64) -> Result<Unique, E> {
        serde_json::Number::from_f64(n)
            .map(|n| Unique(n.into()))
            .ok_or_else(|| E::custom("not a finite number"))
    }

    fn visit_str<E>(self, s: &str) -> Result<Unique, E> {
        Ok(Unique(s.into()))
    }

    fn visit_string<E>(self, s: String) -> Result<Unique, E> {
        Ok(Unique(s.into()))
    }

    fn visit_unit<E>(self) -> Result<Unique, E> {
        Ok(Unique(serde_json::Value::Null))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
        let mut out = Vec::new();
        while let Some(Unique(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Unique(out.into()))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(serde::de::Error::custom(format!("duplicate key {k:?}")));
            }
            let Unique(v) = map.next_value()?;
            out.insert(k, v);
        }
        Ok(Unique(out.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::value;

    #[test]
    fn value_is_from_slice_without_repeated_keys() {
        let ok = br#" {"a":[1,-2,3.5,true,null,"\u00e9"],"b":{"c":{}}} "#;
        assert_eq!(
            value(ok).expect("ok"),
            serde_json::from_slice::<serde_json::Value>(ok).expect("ok")
        );
        for bad in [
            &br#"{"a":1,"a":1}"#[..],
            br#"{"a":1,"\u0061":2}"#,
            br#"[{"b":{"c":1,"c":1}}]"#,
            br#"{"a":1} x"#,
            br#"{"a":NaN}"#,
            b"\xef\xbb\xbf{}",
        ] {
            assert!(value(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
