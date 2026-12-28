/*
   OxiRush
   Copyright 2025-2026 Valentin D'Emmanuele

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

//! Shared NAS information element format and value-access macros.

// ── NAS IE format macros ────────────────────────────────────────────────────
//
// Each macro defines a struct of the value of an IE, with `new()`, `Encode`
// and `Decode`. An IE type is its value: it encodes as the IE is in a
// message without its IEI, which is that of the message table and which the
// message writes (TS 24.007 §11.2.1.1).

/// The struct of an IE type whose value is a `$value`, with `new()`.
macro_rules! nas_ie_struct {
    // `secret`: octets that can hold a key or a password. `Debug` prints
    // their length, and an error does not show what a tree writes.
    ($(#[$meta:meta])* $name:ident, $doc:literal, octets, secret) => {
        crate::common::nas_ie_struct!($(#[$meta])* $name, $doc, octets, own_debug);
        impl core::fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::common::display::hidden_octets(f, stringify!($name), &self.value)
            }
        }
    };
    // The same, with a `Debug` that the type writes.
    ($(#[$meta:meta])* $name:ident, $doc:literal, octets, own_debug) => {
        crate::common::nas_ie_struct!(@octets [$(#[$meta])* #[derive(Clone, PartialEq, Eq)]]
            $name, $doc, true);
    };
    ($(#[$meta:meta])* $name:ident, $doc:literal, octets) => {
        crate::common::nas_ie_struct!(@octets [$(#[$meta])* #[derive(Debug, Clone, PartialEq, Eq)]]
            $name, $doc, false);
    };
    // A value of one or two octets: the IE is `Copy`, as its value is.
    ($(#[$meta:meta])* $name:ident, $doc:literal, $value:ty) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name {
            #[doc = $doc]
            pub value: $value,
        }
        impl $name {
            /// Creates the IE from its value.
            pub fn new(value: $value) -> Self {
                Self { value }
            }

            /// The IE without a value yet.
            #[allow(dead_code)]
            pub(crate) fn blank() -> Self {
                Self { value: Default::default() }
            }
        }
        oxirush_utils::owned_as_itself!($name);
        #[cfg(feature = "tree")]
        crate::common::readable::readable!(struct $name { value });
        #[cfg(feature = "tree")]
        crate::common::message_tree::ie_tree!($name, <$name>::blank(), false);
    };
    // Octets, which a decoded IE borrows from what it is decoded from.
    (@octets [$($attributes:tt)*] $name:ident, $doc:literal, $secret:literal) => {
        $($attributes)*
        pub struct $name<'a> {
            #[doc = $doc]
            pub value: crate::common::Octets<'a>,
        }
        pastey::paste! {
            #[doc = concat!("A [`", stringify!($name), "`] that borrows nothing. See `into_owned`.")]
            pub type [<Owned $name>] = $name<'static>;
        }
        impl<'a> $name<'a> {
            /// Creates the IE from the octets of its value. It borrows a slice.
            pub fn new(value: impl Into<crate::common::Octets<'a>>) -> Self {
                Self { value: value.into() }
            }

            /// The IE without a value yet.
            #[allow(dead_code)]
            pub(crate) fn blank() -> Self {
                Self { value: Default::default() }
            }

            /// Copies the octets that the IE borrows, so that you can keep it.
            pub fn into_owned(self) -> $name<'static> {
                $name { value: self.value.into_owned() }
            }
        }
        impl oxirush_utils::fields::IntoOwned for $name<'_> {
            type Owned = $name<'static>;
            fn into_owned(self) -> $name<'static> {
                $name::into_owned(self)
            }
        }
        #[cfg(feature = "tree")]
        crate::common::readable::readable!(struct $name<'a> { value });
        #[cfg(feature = "tree")]
        crate::common::message_tree::ie_tree!($name<'a>, $name::blank(), $secret);
    };
}

/// An IE whose value is one octet: a type 3 IE of one octet, or a type 1 IE.
///
/// The value of a type 1 IE is a half octet, in bits 4 to 1. A message puts it
/// beside its IEI, or beside the half octet that shares its octet. If the IE is
/// alone in its octet, bits 8 to 5 of the value are the spare half octet.
macro_rules! nas_ie_v {
    ($(#[$meta:meta])* $name:ident) => {
        crate::common::nas_ie_struct!(
            $(#[$meta])* $name,
            "The octet of the value. A half octet is in bits 4 to 1.",
            u8
        );
        #[cfg(all(test, feature = "tree"))]
        impl crate::common::IeFormat for $name {
            const FORMAT: &'static str = "v";
        }
        impl Encode for $name {
            fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
                buffer.push(self.value);
                Ok(())
            }
            fn encoded_len(&self) -> usize {
                1
            }
        }
        impl crate::common::Encodes for $name {}
        impl<'a> Decode<'a> for $name {
            fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
            ) -> Result<Self> {
                Ok(Self { value: buffer.take(1)?[0] })
            }
        }
    };
}

/// An IE whose value is two octets, read as a number.
macro_rules! nas_ie_v_u16 {
    ($(#[$meta:meta])* $name:ident) => {
        crate::common::nas_ie_struct!($(#[$meta])* $name, "The two octets of the value, as a number.", u16);
        #[cfg(all(test, feature = "tree"))]
        impl crate::common::IeFormat for $name {
            const FORMAT: &'static str = "v_u16";
        }
        impl Encode for $name {
            fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
                buffer.extend_from_slice(&self.value.to_be_bytes());
                Ok(())
            }
            fn encoded_len(&self) -> usize {
                2
            }
        }
        impl crate::common::Encodes for $name {}
        impl<'a> Decode<'a> for $name {
            fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
            ) -> Result<Self> {
                let octets = buffer.take(2)?;
                Ok(Self { value: u16::from_be_bytes([octets[0], octets[1]]) })
            }
        }
    };
}

/// An IE whose value is `$len` octets (type 3).
macro_rules! nas_ie_v_fixed {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        crate::common::nas_ie_struct!($(#[$meta])* $name, "The octets of the value, without the IEI and the length.", octets);
        #[cfg(all(test, feature = "tree"))]
        impl crate::common::IeFormat for $name<'_> {
            const FORMAT: &'static str = "v_fixed";
        }
        impl Encode for $name<'_> {
            fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
                if self.value.len() != $len {
                    return Err(Error::EncodingError(format!(
                        "invalid {}: expected {} octets, found {}",
                        stringify!($name), $len, self.value.len()
                    )));
                }
                buffer.extend_from_slice(&self.value);
                Ok(())
            }
            fn encoded_len(&self) -> usize {
                self.value.len()
            }
        }
        impl crate::common::Encodes for $name<'_> {
            fn encodes(&self) -> bool {
                self.value.len() == $len
            }
        }
        impl<'a> Decode<'a> for $name<'a> {
            fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
            ) -> Result<Self> {
                Ok(Self { value: M::octets(buffer.take($len)?) })
            }
        }
    };
}

/// An IE whose value follows a length indicator of one octet (type 4).
macro_rules! nas_ie_lv {
    (@codec $name:ident) => {
        impl Encode for $name<'_> {
            fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
                let Ok(length) = u8::try_from(self.value.len()) else {
                    return Err(Error::EncodingError(format!(
                        "invalid {}: expected at most 255 octets, found {}",
                        stringify!($name), self.value.len()
                    )));
                };
                buffer.push(length);
                buffer.extend_from_slice(&self.value);
                Ok(())
            }
            fn encoded_len(&self) -> usize {
                1 + self.value.len()
            }
        }
        impl crate::common::Encodes for $name<'_> {
            fn encodes(&self) -> bool {
                u8::try_from(self.value.len()).is_ok()
            }
        }
        impl<'a> Decode<'a> for $name<'a> {
            fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
            ) -> Result<Self> {
                let length = usize::from(buffer.take(1)?[0]);
                Ok(Self { value: M::octets(buffer.take(length)?) })
            }
        }
    };
    // `secret` or `own_debug`: see `nas_ie_struct`.
    ($(#[$meta:meta])* $name:ident $(, $secret:ident)?) => {
        crate::common::nas_ie_struct!($(#[$meta])* $name, "The octets of the value, without the IEI and the length.", octets $(, $secret)?);
        crate::common::nas_ie_lv!(@codec $name);
        #[cfg(all(test, feature = "tree"))]
        impl crate::common::IeFormat for $name<'_> {
            const FORMAT: &'static str = "lv";
        }
    };
}

/// An IE whose value follows a length indicator of two octets (type 6).
macro_rules! nas_ie_lve {
    (@codec $name:ident) => {
        impl Encode for $name<'_> {
            fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
                let Ok(length) = u16::try_from(self.value.len()) else {
                    return Err(Error::EncodingError(format!(
                        "invalid {}: expected at most 65535 octets, found {}",
                        stringify!($name), self.value.len()
                    )));
                };
                buffer.extend_from_slice(&length.to_be_bytes());
                buffer.extend_from_slice(&self.value);
                Ok(())
            }
            fn encoded_len(&self) -> usize {
                2 + self.value.len()
            }
        }
        impl crate::common::Encodes for $name<'_> {
            fn encodes(&self) -> bool {
                u16::try_from(self.value.len()).is_ok()
            }
        }
        impl<'a> Decode<'a> for $name<'a> {
            fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
            ) -> Result<Self> {
                let length = buffer.take(2)?;
                let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
                Ok(Self { value: M::octets(buffer.take(length)?) })
            }
        }
    };
    // `secret` or `own_debug`: see `nas_ie_struct`.
    ($(#[$meta:meta])* $name:ident $(, $secret:ident)?) => {
        crate::common::nas_ie_struct!($(#[$meta])* $name, "The octets of the value, without the IEI and the length.", octets $(, $secret)?);
        crate::common::nas_ie_lve!(@codec $name);
        #[cfg(all(test, feature = "tree"))]
        impl crate::common::IeFormat for $name<'_> {
            const FORMAT: &'static str = "lve";
        }
    };
}

/// Adds a getter and a setter for each flag of an IE.
///
/// An entry has the name of the flag, the index of its octet in the value, and
/// its bit (1 is the least significant). The getter returns `false` if the
/// octet is missing. The setter adds zero octets as needed. The `half_octet`
/// form is for an IE whose value is a `u8`.
#[allow(unused_macros)]
macro_rules! nas_ie_flags {
    ($name:ident { $( $(#[$doc:meta])* $flag:ident: $octet:literal, $bit:literal; )* }) => {
        crate::common::nas_ie_flags!(@named [<'a>] [$name<'a>] { $($flag)* });
        impl $name<'_> {
            pastey::paste! { $(
                $(#[$doc])*
                pub fn $flag(&self) -> bool {
                    self.value
                        .get($octet)
                        .is_some_and(|octet| octet & (1 << ($bit - 1)) != 0)
                }

                #[doc = concat!("Sets [`Self::", stringify!($flag), "`], and adds zero octets to the value if needed.")]
                pub fn [<set_ $flag>](&mut self, value: bool) {
                    if self.value.len() <= $octet {
                        self.value.resize($octet + 1, 0);
                    }
                    if value {
                        self.value[$octet] |= 1 << ($bit - 1);
                    } else {
                        self.value[$octet] &= !(1 << ($bit - 1));
                    }
                }
            )* }
        }
    };
    // The flags by name, for the value of the IE in a tree.
    (@named [$($generics:tt)*] [$ty:ty] { $($flag:ident)* }) => {
        #[cfg(feature = "tree")]
        impl $($generics)* crate::common::message_tree::Flags for $ty {
            const FLAG_TAKES: &'static [(&'static str, &'static oxirush_utils::tree::Takes)] =
                &[$((crate::common::names::name!(stringify!($flag)), &oxirush_utils::tree::Takes::Flag)),*];

            fn flags(&self) -> Vec<(&'static str, bool)> {
                vec![$((crate::common::names::name!(stringify!($flag)), self.$flag())),*]
            }

            fn set_flag(&mut self, name: &str, value: bool) -> bool {
                pastey::paste! { $(
                    if name == crate::common::names::name!(stringify!($flag)) {
                        self.[<set_ $flag>](value);
                        return true;
                    }
                )* }
                false
            }

            fn is_empty(&self) -> bool {
                crate::common::message_tree::FlagOctets::none(&self.value)
            }
        }
    };
    ($name:ident half_octet { $( $(#[$doc:meta])* $flag:ident: $bit:literal; )* }) => {
        crate::common::nas_ie_flags!(@named [] [$name] { $($flag)* });
        impl $name {
            pastey::paste! { $(
                $(#[$doc])*
                pub fn $flag(&self) -> bool {
                    self.value & (1 << ($bit - 1)) != 0
                }

                #[doc = concat!("Sets [`Self::", stringify!($flag), "`].")]
                pub fn [<set_ $flag>](&mut self, value: bool) {
                    if value {
                        self.value |= 1 << ($bit - 1);
                    } else {
                        self.value &= !(1 << ($bit - 1));
                    }
                }
            )* }
        }
    };
}

/// `Default` for an IE of flags: each bit of its octet is zero.
macro_rules! no_flag {
    ($(#[$doc:meta])* $name:ident) => {
        crate::common::no_flag!(@default [$(#[$doc])*] $name, 0);
    };
    ($(#[$doc:meta])* $name:ident<'_>) => {
        crate::common::no_flag!(@default [$(#[$doc])*] $name<'_>, [0]);
    };
    (@default [$($doc:tt)*] $name:ty, $value:expr) => {
        impl Default for $name {
            $($doc)*
            fn default() -> Self {
                Self::new($value)
            }
        }
    };
}

/// Whether `encode_into` takes an IE: a value that its format has no length
/// for is an error there.
pub(crate) trait Encodes {
    fn encodes(&self) -> bool {
        true
    }
}

/// The format of an IE type, as the macro that writes it says it: what the
/// fuzz dictionaries are written from.
#[cfg(all(test, feature = "tree"))]
pub(crate) trait IeFormat {
    const FORMAT: &'static str;
}

pub(crate) use {
    nas_ie_flags, nas_ie_lv, nas_ie_lve, nas_ie_struct, nas_ie_v, nas_ie_v_fixed, nas_ie_v_u16,
    no_flag,
};
