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

//! Why a typed value cannot be built from what its constructor was given.

use core::fmt;
use oxirush_utils::identity::Algorithm;

/// Why a constructor or a setter refused a value.
///
/// ```
/// use oxirush_nas::nas_5gs::TimeZone;
/// use oxirush_nas::ValueFault;
///
/// // A time zone is at most 79 quarters of an hour from UTC
/// let error = TimeZone::from_quarter_hours(80).unwrap_err();
/// assert_eq!(error.member, "time-zone");
/// assert_eq!(error.fault, ValueFault::Range { given: 80, min: -79, max: 79 });
/// assert_eq!(error.to_string(), "invalid time-zone: expected -79 to 79, found 80");
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueError {
    /// The part of the IE that was refused, by its name in a tree.
    pub member: &'static str,
    /// The index of the list entry that contains the member, if there is one.
    pub entry: Option<usize>,
    /// The entry of the outer list, for a member in a list in a list.
    outer: Option<usize>,
    /// What is wrong with the member.
    pub fault: ValueFault,
}

/// What is wrong with the member of a [`ValueError`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueFault {
    /// The number is out of range.
    Range {
        /// The number that was given.
        given: i128,
        /// The smallest number that is allowed.
        min: i128,
        /// The largest number that is allowed.
        max: i128,
    },
    /// There are too few or too many octets, digits or characters.
    Length {
        /// The number that was given.
        given: usize,
        /// The smallest number that is allowed.
        min: usize,
        /// The largest number that is allowed. `usize::MAX` if only the length
        /// of the IE limits it.
        max: usize,
        /// What is counted, such as `"octets"` or `"digits"`.
        unit: &'static str,
    },
    /// The list has too few or too many entries.
    Count {
        /// The number of entries that was given.
        given: usize,
        /// The smallest number of entries that is allowed.
        min: usize,
        /// The largest number of entries that is allowed. `usize::MAX` if only
        /// the length of the IE limits it.
        max: usize,
    },
    /// The list contains a value twice.
    Repeated {
        /// The value.
        given: i128,
    },
    /// A character is not allowed.
    Character {
        /// The character that was given.
        given: char,
        /// The characters that are allowed.
        expected: &'static str,
    },
    /// The number is not one of the allowed numbers.
    Value {
        /// The number that was given.
        given: i128,
        /// What is allowed.
        expected: &'static str,
    },
    /// The member is wrong for another reason, such as the other members.
    Combination {
        /// What was expected, such as "`mapped-sst` with it".
        rule: &'static str,
    },
    /// The APN or DNN breaks a network name rule in TS 23.003.
    NetworkName(&'static str),
    /// The identity is not valid. The error of oxirush-utils says why.
    Identity(oxirush_utils::identity::Error),
}

impl ValueError {
    /// `member` is `given`, outside `min` to `max`.
    pub(crate) fn range(
        member: &'static str,
        given: impl Into<i128>,
        min: impl Into<i128>,
        max: impl Into<i128>,
    ) -> Self {
        let (given, min, max) = (given.into(), min.into(), max.into());
        Self::of(member, ValueFault::Range { given, min, max })
    }

    /// `member` has `given` of `unit`, outside `min` to `max`.
    pub(crate) fn length(
        member: &'static str,
        unit: &'static str,
        given: usize,
        min: usize,
        max: usize,
    ) -> Self {
        let fault = ValueFault::Length {
            given,
            min,
            max,
            unit,
        };
        Self::of(member, fault)
    }

    /// `member` has `given` entries, outside `min` to `max`.
    pub(crate) fn count(member: &'static str, given: usize, min: usize, max: usize) -> Self {
        Self::of(member, ValueFault::Count { given, min, max })
    }

    /// `member` has `given` twice.
    pub(crate) fn repeated(member: &'static str, given: impl Into<i128>) -> Self {
        let given = given.into();
        Self::of(member, ValueFault::Repeated { given })
    }

    /// `member` has the character `given`, which is none of `expected`.
    pub(crate) fn character(member: &'static str, given: char, expected: &'static str) -> Self {
        Self::of(member, ValueFault::Character { given, expected })
    }

    /// `member` is `given`, and not `expected`.
    pub(crate) fn value(
        member: &'static str,
        given: impl Into<i128>,
        expected: &'static str,
    ) -> Self {
        let given = given.into();
        Self::of(member, ValueFault::Value { given, expected })
    }

    /// `member` does not go with the others: `rule` says how they go.
    pub(crate) fn combination(member: &'static str, rule: &'static str) -> Self {
        Self::of(member, ValueFault::Combination { rule })
    }

    pub(crate) fn network_name(member: &'static str, reason: &'static str) -> Self {
        Self::of(member, ValueFault::NetworkName(reason))
    }

    fn of(member: &'static str, fault: ValueFault) -> Self {
        Self {
            member,
            entry: None,
            outer: None,
            fault,
        }
    }

    /// The error of a member of the entry `entry` of a list. An error that
    /// has an entry has that of the inner list.
    pub(crate) fn at(mut self, entry: usize) -> Self {
        match self.entry {
            None => self.entry = Some(entry),
            Some(_) => self.outer = Some(entry),
        }
        self
    }

    /// The error of the member itself, for a constructor that was given one
    /// list and wrote it as the only entry of another.
    pub(crate) fn without_entry(mut self) -> Self {
        (self.entry, self.outer) = (None, None);
        self
    }

    /// The entry of each list, the outer one first.
    #[cfg(feature = "tree")]
    pub(crate) fn entries(&self) -> impl Iterator<Item = usize> + use<> {
        self.outer.into_iter().chain(self.entry)
    }

    /// The error under the name `member`, for a constructor that calls
    /// another with a member of its own.
    pub(crate) fn of_member(mut self, member: &'static str) -> Self {
        self.member = member;
        self
    }
}

/// Converts the error of an identity to the fault of this crate that says the
/// same, if there is one.
impl From<oxirush_utils::identity::Error> for ValueError {
    fn from(error: oxirush_utils::identity::Error) -> Self {
        use oxirush_utils::identity::Fault;
        let fault = match error.fault {
            Fault::Length {
                given,
                min,
                max,
                unit,
            } => ValueFault::Length {
                given,
                min,
                max,
                unit,
            },
            Fault::Range { given, max } => ValueFault::Range {
                given: given.into(),
                min: 0,
                max: max.into(),
            },
            Fault::Value { given, expected } => ValueFault::Value {
                given: given.into(),
                expected,
            },
            Fault::Character { given, expected } => ValueFault::Character { given, expected },
            _ => ValueFault::Identity(error),
        };
        Self::of(error.member, fault)
    }
}

/// `given` if it is `min` to `max`, as the member `member`.
pub(crate) fn within<T: Into<i128> + Copy + PartialOrd>(
    member: &'static str,
    given: T,
    min: T,
    max: T,
) -> Result<T, ValueError> {
    match min <= given && given <= max {
        true => Ok(given),
        false => Err(ValueError::range(member, given, min, max)),
    }
}

/// The number of a coded value for a field of `bits` bits, as the member
/// `member`. An `Other` can hold a number that the field cannot.
pub(crate) fn coded(
    member: &'static str,
    given: impl Into<u8>,
    bits: u32,
) -> Result<u8, ValueError> {
    within(member, given.into(), 0, ((1u16 << bits) - 1) as u8)
}

/// `From` an enum for the IE whose value it is, so that a message takes the
/// enum itself.
///
/// The IE has the value in the lowest `$bits` bits of its octet. An `Other`
/// can hold a number that does not fit. The IE then has one more bit set, so
/// that `check()` reports it: a half octet has more than 4 bits, and an octet
/// has its spare bit 8.
macro_rules! from_value {
    ($value:ty => $name:ident $(, $bits:literal)?) => {
        crate::common::from_value!(@from $value => $name, |octet| octet, 0x10 $(, $bits)?);
    };
    ($value:ty => $name:ident<'_> $(, $bits:literal)?) => {
        crate::common::from_value!(@from $value => $name<'_>, |octet| [octet], 0x80 $(, $bits)?);
    };
    (@from $value:ty => $name:ty, $octets:expr, $mark:literal $(, $bits:literal)?) => {
        impl From<$value> for $name {
            /// Creates the IE from its value, with each other bit zero.
            $(
                #[doc = ""]
                #[doc = concat!("`check()` reports a number of more than ", stringify!($bits), " bits.")]
            )?
            fn from(value: $value) -> Self {
                let octet = u8::from(value);
                $(let octet = crate::common::marked(octet, $bits, $mark);)?
                Self::new($octets(octet))
            }
        }
    };
}

/// `code`, with the bits of `mark` if it has more than `bits` bits.
pub(crate) fn marked(code: u8, bits: u32, mark: u8) -> u8 {
    match code >> bits {
        0 => code,
        _ => code | mark,
    }
}

pub(crate) use from_value;

/// `given` if it is `min` to `max`, as the member `member`: a number that
/// is a `usize`, as that of the elements a list is said to have.
pub(crate) fn within_usize(
    member: &'static str,
    given: usize,
    min: usize,
    max: usize,
) -> Result<usize, ValueError> {
    within(member, given as u64, min as u64, max as u64).map(|_| given)
}

/// Whether `given` of `unit` are `min` to `max`, as the member `member`.
pub(crate) fn sized(
    member: &'static str,
    unit: &'static str,
    given: usize,
    min: usize,
    max: usize,
) -> Result<(), ValueError> {
    match min <= given && given <= max {
        true => Ok(()),
        false => Err(ValueError::length(member, unit, given, min, max)),
    }
}

/// Whether `given` entries are `min` to `max`, as the member `member`.
pub(crate) fn counted(
    member: &'static str,
    given: usize,
    min: usize,
    max: usize,
) -> Result<(), ValueError> {
    match min <= given && given <= max {
        true => Ok(()),
        false => Err(ValueError::count(member, given, min, max)),
    }
}

/// The bit of a PDU session or of an EPS bearer in the two octets of a status:
/// `None` for an identity outside 1 to 15, and for a missing octet.
pub(crate) fn identity_bit(octets: &[u8], identity: u8) -> Option<bool> {
    let octet = octets.get(usize::from(identity / 8))?;
    (1..=15)
        .contains(&identity)
        .then_some(octet >> (identity % 8) & 1 != 0)
}

/// The two octets with the bits of `identities`, each a `member`. An error
/// names the entry: 0, whose bit is spare, or an identity above 15.
pub(crate) fn identity_bits(
    member: &'static str,
    identities: impl Iterator<Item = u8>,
) -> Result<[u8; 2], ValueError> {
    let mut octets = [0; 2];
    for (entry, identity) in identities.enumerate() {
        within(member, identity, 1, 15).map_err(|error| error.at(entry))?;
        octets[usize::from(identity / 8)] |= 1 << (identity % 8);
    }
    Ok(octets)
}

/// The limits `min` to `max`, as an error says what it expected: "expected 3",
/// "expected 2 or 3", "expected at least 4", "expected 1 to 15".
fn limits(f: &mut fmt::Formatter<'_>, min: i128, max: i128, unbounded: bool) -> fmt::Result {
    match (min == max, unbounded) {
        (true, _) => write!(f, "expected {min}"),
        (_, true) => write!(f, "expected at least {min}"),
        _ if min + 1 == max => write!(f, "expected {min} or {max}"),
        _ => write!(f, "expected {min} to {max}"),
    }
}

/// What `unit` names in the plural, for `count` of them: "octet", "octets in a
/// label", "entry".
fn unit_of(f: &mut fmt::Formatter<'_>, count: usize, unit: &str) -> fmt::Result {
    let (word, rest) = unit.split_at(unit.find(' ').unwrap_or(unit.len()));
    match (count, word.strip_suffix("ies"), word.strip_suffix('s')) {
        (1, Some(stem), _) => write!(f, " {stem}y{rest}"),
        (1, None, Some(stem)) => write!(f, " {stem}{rest}"),
        _ => write!(f, " {unit}"),
    }
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The error of an identity names the identity itself
        let identity = matches!(self.fault, ValueFault::Identity(_));
        if !identity {
            write!(f, "invalid {}", self.member)?;
        }
        match (self.entry, self.outer) {
            (None, _) => {}
            (Some(entry), _) if identity => write!(f, "entry {entry}")?,
            (Some(entry), None) => write!(f, " in entry {entry}")?,
            (Some(entry), Some(outer)) => write!(f, " in entry {entry} of entry {outer}")?,
        }
        if !identity || self.entry.is_some() {
            f.write_str(": ")?;
        }
        let number_of = |f: &mut fmt::Formatter<'_>, given, min: usize, max: usize, unit| {
            let unbounded = max == usize::MAX;
            limits(f, min as i128, max as i128, unbounded)?;
            unit_of(f, if unbounded { min } else { max }, unit)?;
            write!(f, ", found {given}")
        };
        match self.fault {
            ValueFault::Range { given, min, max } => {
                limits(f, min, max, false)?;
                write!(f, ", found {given}")
            }
            ValueFault::Length {
                given,
                min,
                max,
                unit,
            } => number_of(f, given, min, max, unit),
            ValueFault::Count { given, min, max } => number_of(f, given, min, max, "entries"),
            ValueFault::Repeated { given } => {
                write!(f, "expected each value once, found {given} twice")
            }
            ValueFault::Character { given, expected } => {
                write!(f, "expected {expected}, found {given:?}")
            }
            ValueFault::Value { given, expected } => {
                write!(f, "expected {expected}, found {given}")
            }
            ValueFault::Combination { rule } => write!(f, "expected {rule}"),
            ValueFault::NetworkName(reason) => f.write_str(reason),
            ValueFault::Identity(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for ValueError {}

/// The error of a reader of the IE `what`, whose `octets` are not what it
/// `expected`.
#[cold]
pub(crate) fn malformed(what: &str, expected: &str, octets: &[u8]) -> super::Error {
    let found = octets.len();
    super::Error::DecodingError(format!(
        "invalid {what}: expected {expected}, found {found} octets"
    ))
}

/// The value `parsed` from the `octets` of the IE `what`, or the error that
/// they are not what it `expected`.
pub(crate) fn whole<T>(
    parsed: Option<T>,
    what: &str,
    expected: &str,
    octets: &[u8],
) -> super::Result<T> {
    parsed.ok_or_else(|| malformed(what, expected, octets))
}

/// The algorithm of `code`, or the error that says of which use `what` it is
/// none.
pub(crate) fn algorithm(what: &str, code: u8) -> super::Result<Algorithm> {
    Algorithm::try_from(code).map_err(|_| {
        super::Error::DecodingError(format!(
            "invalid {what} algorithm: expected 0 to 3, found {code}"
        ))
    })
}

/// The octet of a capability with the bits of `algorithms`: bit 8 is that of
/// algorithm 0.
pub(crate) fn algorithm_octet(algorithms: &[Algorithm]) -> u8 {
    (algorithms.iter()).fold(0, |octet, &algorithm| octet | 0x80 >> u8::from(algorithm))
}

/// Whether the octet of a capability has the bit of the algorithm `number`, 0
/// to 7.
pub(crate) fn has_algorithm(octet: u8, number: impl Into<u8>) -> bool {
    octet & 0x80 >> number.into() != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelude::*;

    #[test]
    fn a_refusal_says_the_member_what_it_was_given_and_the_limit() {
        let text = |error: ValueError| error.to_string();
        assert_eq!(
            text(ValueError::range("pdu-session-identity", 16, 1, 15)),
            "invalid pdu-session-identity: expected 1 to 15, found 16"
        );
        assert_eq!(
            text(ValueError::length("mcc", "digits", 2, 3, 3)),
            "invalid mcc: expected 3 digits, found 2"
        );
        assert_eq!(
            text(ValueError::length("res", "octets", 2, 4, usize::MAX)),
            "invalid res: expected at least 4 octets, found 2"
        );
        // One of them is in the singular
        assert_eq!(
            text(ValueError::length("mnc", "digits", 1, 2, 3)),
            "invalid mnc: expected 2 or 3 digits, found 1"
        );
        assert_eq!(
            text(ValueError::length("dnn", "octets in a label", 1, 2, 63)),
            "invalid dnn: expected 2 to 63 octets in a label, found 1"
        );
        assert_eq!(
            text(ValueError::count("plmns", 1, 2, 15)),
            "invalid plmns: expected 2 to 15 entries, found 1"
        );
        assert_eq!(
            text(ValueError::count("numbers", 0, 1, 15).at(2)),
            "invalid numbers in entry 2: expected 1 to 15 entries, found 0"
        );
        assert_eq!(
            text(ValueError::repeated("pdu-session-identity", 5)),
            "invalid pdu-session-identity: expected each value once, found 5 twice"
        );
        assert_eq!(
            text(ValueError::character("digits", 'x', "decimal digits")),
            "invalid digits: expected decimal digits, found 'x'"
        );
        assert_eq!(
            text(ValueError::value("rate", 5, "10 or more")),
            "invalid rate: expected 10 or more, found 5"
        );
        assert_eq!(
            text(ValueError::combination(
                "presentation",
                "`screening` with it"
            )),
            "invalid presentation: expected `screening` with it"
        );
        // An entry of a list in an entry of a list
        let inner = ValueError::count("tacs", 0, 1, 16).at(1).at(4);
        assert_eq!(inner.entry, Some(1));
        assert_eq!(
            text(inner),
            "invalid tacs in entry 1 of entry 4: expected 1 to 16 entries, found 0"
        );
        assert_eq!(within("ebi", 5_u8, 1, 15), Ok(5));
        assert!(sized("res", "octets", 3, 4, 16).is_err());
        assert!(counted("plmns", 16, 1, 15).is_err());
    }

    /// The error of an identity is the refusal that says the same.
    #[test]
    fn an_error_of_an_identity_is_the_refusal_that_says_the_same() {
        use oxirush_utils::identity::ProtectionScheme;
        let range = ValueError::from(ProtectionScheme::new(16).unwrap_err());
        assert_eq!(
            range.fault,
            ValueFault::Range {
                given: 16,
                min: 0,
                max: 15
            }
        );
        let value = ValueError::from(ProtectionScheme::new(5).unwrap_err());
        assert_eq!(
            value.fault,
            ValueFault::Value {
                given: 5,
                expected: "0 to 2 or 12 to 15"
            }
        );
    }
}
