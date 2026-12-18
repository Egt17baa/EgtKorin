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
