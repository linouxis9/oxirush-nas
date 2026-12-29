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

//! The readable form of the typed values, for the tree of a message.
//!
//! [`Readable`] gives a value the names and the notations that a reader
//! expects:
//!
//! - a name in lower case with hyphens
//! - a PLMN identity as `"208-93"`, and an IP address as its text
//! - a tracking area code as a number
//! - other octets in hexadecimal
//!
//! Reading accepts a name in any case and with any separator, a number also as
//! a `"0x…"` string, and octets also as a list of numbers. An unknown name is
//! an error.

use crate::common::refusal::Refusal;
use crate::prelude::*;
use core::net::{Ipv4Addr, Ipv6Addr};
use oxirush_utils::identity::Rates;
use oxirush_utils::tree::{ErrorKind, Map, Takes, Tree, Value};

/// The letters and the digits of a name, in lower case: those of any way to
/// write it.
pub(crate) fn letters(name: &str) -> String {
    letters_of(name).map(char::from).collect()
}

/// [`letters`], one at a time.
pub(crate) fn letters_of(name: &str) -> impl DoubleEndedIterator<Item = u8> + '_ {
    (name.bytes().filter(u8::is_ascii_alphanumeric)).map(|octet| octet.to_ascii_lowercase())
}

/// Whether two names are the same: they are written alike, but for their
/// case and their separators, or they have the same letters and digits.
pub(crate) fn same_name(one: &str, other: &str) -> bool {
    if one == other {
        return true;
    }
    let (mut letters, mut others) = (letters_of(one), letters_of(other));
    match (letters.next(), others.next()) {
        (Some(first), Some(other)) => first == other && letters.eq(others),
        // Names without letters: their separators decide.
        (None, None) => oxirush_utils::tree::named(&[one], other).is_some(),
        _ => false,
    }
}

/// The one of `names` that `name` is: the one written like it, if any.
pub(crate) fn named<'a, T: AsRef<str>>(names: &'a [T], name: &str) -> Option<&'a T> {
    oxirush_utils::tree::named(names, name).map(|at| &names[at])
}

/// The one of `names` that `name` is, or an error that lists them.
pub(crate) fn known(
    name: &str,
    names: &'static [&'static str],
    what: &str,
) -> Result<usize, Refusal> {
    oxirush_utils::tree::named(names, name).ok_or_else(|| unknown(name, names, what))
}

/// The refusal of `name`, which is none of `names`. `what` is what the names are.
#[cold]
pub(crate) fn unknown(name: &str, names: &[&str], what: &str) -> Refusal {
    let refusal = Refusal::from(none_of(name, names, what));
    match what {
        "IE" | "member" => refusal.named(ErrorKind::NoSuchMember, name),
        _ => refusal,
    }
}

std::thread_local! {
    /// Whether the errors hide the values ([`hiding`]).
    static HIDDEN: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Calls `read`. If `hide`, its errors do not show a value that a tree writes. They
/// show a name that is like one of those that exist.
pub(crate) fn hiding<T>(hide: bool, read: impl FnOnce() -> T) -> T {
    struct Restored(bool);
    impl Drop for Restored {
        fn drop(&mut self) {
            HIDDEN.set(self.0);
        }
    }
    let _restored = Restored(HIDDEN.replace(hide || HIDDEN.get()));
    read()
}

/// Whether an error must not show a value that a tree writes: inside [`hiding`].
pub(crate) fn hides() -> bool {
    HIDDEN.get()
}

/// `value` in an error, as a tree writes it: its type inside [`hiding`].
pub(crate) fn written(value: &Value) -> String {
    match HIDDEN.get() {
        true => type_of(value).into(),
        false => value.to_string(),
    }
}

/// `value` in an error, as [`to_value`] gives it. Inside [`hiding`], each text of
/// octets is their number.
pub(crate) fn typed(value: &Value) -> String {
    fn hide(value: &mut Value) {
        match value {
            Value::String(text) => {
                let digits = text.strip_prefix("0x").unwrap_or(text);
                if let Some(octets) = oxirush_utils::tree::unhex(digits) {
                    *value = crate::common::display::Hidden(octets.len())
                        .to_string()
                        .into();
                }
            }
            Value::Array(items) => items.iter_mut().for_each(hide),
            Value::Object(members) => members.values_mut().for_each(hide),
            _ => {}
        }
    }
    let mut value = value.clone();
    if HIDDEN.get() {
        hide(&mut value);
    }
    value.to_string()
}

/// The type of `value`, for an error.
pub(crate) fn type_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
    }
}

/// The error for `name`, which is none of `names`: it lists them, or of
/// many it gives the nearest, as oxirush-utils says of the names of a type
/// ([`oxirush_utils::tree::nearest`]), or those that start as it does: the
/// name of a timer IE ends in `-value`.
pub(crate) fn none_of(name: &str, names: &[&str], what: &str) -> String {
    // A text that is like none of the names can be a secret
    let no = match HIDDEN.get() && oxirush_utils::tree::nearest(names, name, 1).is_empty() {
        true => format!("unknown {what}"),
        false => format!("unknown {what} {name:?}"),
    };
    if names.is_empty() {
        return format!("{no}: there is none");
    }
    let count = names.len();
    if count <= LISTED {
        return format!("{no}, expected one of {}", quoted(names));
    }
    let mut near = oxirush_utils::tree::nearest(names, name, 3);
    if near.is_empty() {
        let written = letters(name);
        near = (names.iter())
            .filter(|known| !written.is_empty() && letters(known).starts_with(&written))
            .copied()
            .take(3)
            .collect();
    }
    match near.is_empty() {
        true => format!(
            "{no}, expected one of {} and {} more",
            quoted(&names[..8]),
            count - 8
        ),
        false => format!("{no}, expected one of {count}, such as {}", quoted(&near)),
    }
}

/// `names` in an error, each in backticks.
pub(crate) fn quoted(names: &[&str]) -> String {
    let names: Vec<_> = names.iter().map(|name| format!("`{name}`")).collect();
    names.join(", ")
}

/// How many names an error lists whole, as oxirush-utils lists them: of
/// more, it gives the nearest.
const LISTED: usize = 12;

/// The readable form of a value: how a tree shows it, and how it is read from a
/// tree.
///
/// A struct is an object of its members. An enum is the name of its variant, or
/// an object of that name with what the variant holds. An option is `null` or
/// its value. A list of octets is their hexadecimal, or their notation.
///
/// [`readable!`](crate::common::readable) writes it for a struct or an enum of
/// the crate.
pub(crate) trait Readable: Sized {
    /// The readable form of the value, which the member or the variant
    /// `held` holds: that name says how octets are shown.
    fn shown(&self, held: &'static str) -> Value;

    /// The octet that the value is: a sequence of them is shown as octets.
    fn octet(&self) -> Option<u8> {
        None
    }

    /// The value that `value` writes.
    fn read(value: &Value) -> Result<Self, Refusal>;

    /// The value of a member that is not written, where it may be left out.
    fn missing() -> Option<Self> {
        None
    }

    /// What its readable form takes, as [`read`](Self::read) reads it.
    const TAKES: &'static Takes;

    /// What a tree writes for a value that is a name or a number, for an error.
    const OR_NUMBER: &'static str = "a name or a number";

    /// Whether it is an octet, which a sequence of them is shown as octets
    /// of, as [`octet`](Self::octet) gives it.
    const OCTET: bool = false;
}

/// What the readable form of a member that `member` reads of `S` takes:
/// the type of a member of a struct, or of a variant of an enum, which its
/// name alone does not give.
pub(crate) const fn takes_of<S, T: Readable>(member: fn(&S) -> &T) -> &'static Takes {
    let _ = member;
    T::TAKES
}

/// What the readable form of a value that `member` returns of `S` takes:
/// a member of an IE that a getter gives.
pub(crate) const fn takes_of_value<S, T: Readable>(member: fn(&S) -> T) -> &'static Takes {
    let _ = member;
    T::TAKES
}

/// What a number from `least` to `most` takes.
const fn number_takes(least: i128, most: i128) -> Takes {
    match least {
        0 => Takes::Number(most as u64),
        _ => Takes::Signed(least as i64, most as i64),
    }
}

/// What a sequence of `T` takes: octets for a sequence of octets, of
/// `octets` where it has a fixed number of them, and a list otherwise.
const fn sequence_takes<T: Readable>(octets: Option<usize>) -> Takes {
    match T::OCTET {
        true => Takes::Octets(octets),
        false => Takes::List(T::TAKES),
    }
}

/// The readable form of a typed value.
pub(crate) fn to_value<T: Readable>(value: &T) -> Result<Value, Refusal> {
    Ok(value.shown(""))
}

/// The typed value of a readable form.
pub(crate) fn from_value<T: Readable>(value: &Value) -> Result<T, Refusal> {
    T::read(value)
}

/// The error of a value that is not of the kind `expected`.
pub(crate) fn invalid_type(value: &Value, expected: &str) -> Refusal {
    let found = match value {
        Value::Array(_) | Value::Object(_) => type_of(value).into(),
        value => written(value),
    };
    format!("expected {expected}, found {found}").into()
}

pub(crate) fn expected_list(value: &Value) -> Refusal {
    invalid_type(value, "a list").classified(ErrorKind::NotAList)
}

/// Octets as the member or the variant `name` shows them.
pub(crate) fn octets_of(name: &'static str, octets: &[u8]) -> Value {
    let is = |names: &[&str]| {
        let letters =
            || (name.bytes().filter(u8::is_ascii_alphanumeric)).map(|c| c.to_ascii_lowercase());
        names.iter().any(|known| letters().eq(known.bytes()))
    };
    let length = octets.len();
    if is(&["mcc", "mnc"]) {
        // The digits of a PLMN identity, without the filler.
        (octets.iter().filter(|digit| **digit <= 9))
            .map(|digit| char::from(b'0' + digit))
            .collect::<String>()
            .into()
    } else if is(&["tac", "tacs", "firsttac"]) && (1..=8).contains(&length) {
        (octets.iter())
            .fold(0_u64, |number, octet| number << 8 | u64::from(*octet))
            .into()
    } else if length == 4
        && is(&[
            "address",
            "addr",
            "mask",
            "ipv4",
            "ipv4address",
            "source",
            "destination",
        ])
    {
        (Ipv4Addr::from(<[u8; 4]>::try_from(octets).unwrap_or_default()))
            .to_string()
            .into()
    } else if length == 16
        && is(&[
            "address",
            "mask",
            "ipv6",
            "source",
            "destination",
            "smfipv6linklocaladdress",
        ])
    {
        (Ipv6Addr::from(<[u8; 16]>::try_from(octets).unwrap_or_default()))
            .to_string()
            .into()
    } else if is(&[
        "qfis",
        "payloadtypes",
        "nssrgvalues",
        "connectioncapabilityidentifiers",
    ]) {
        // Identifiers that are a list of numbers and not a string of octets.
        octets.to_vec().into()
    } else {
        oxirush_utils::tree::hex(octets).into()
    }
}

/// A sequence of values that the member or the variant `held` holds: a
/// list, or the octets it is made of.
pub(crate) fn sequence<'a, T: Readable + 'a>(
    held: &'static str,
    items: impl IntoIterator<Item = &'a T>,
) -> Value {
    let mut shown = Vec::new();
    let mut octets = Some(Vec::new());
    for item in items {
        match (&mut octets, item.octet()) {
            (Some(octets), Some(octet)) => octets.push(octet),
            _ => octets = None,
        }
        shown.push(item.shown(held));
    }
    match octets {
        Some(octets) if !octets.is_empty() => octets_of(held, &octets),
        _ => shown.into(),
    }
}

/// Read each of the values of a sequence of `length` of them that `value`
/// writes, in their order: a list of as many, or as many octets in
/// hexadecimal, a number or an IP address. A text or a list that is longer
/// is not read up to the length.
pub(crate) fn each_item(
    value: &Value,
    length: usize,
    mut read: impl FnMut(&Value) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    match value {
        Value::Array(items) if items.len() == length => entries(items, read),
        Value::Array(_) => {
            Err(format!("expected a list of {length}, found {}", written(value)).into())
        }
        value => match octets_from(value, Some(length)) {
            Some(octets) if octets.len() == length => {
                (octets.into_iter()).try_for_each(|octet| read(&Value::from(octet)))
            }
            _ if length == 1 => Err(format!("expected one octet, found {}", written(value)).into()),
            _ => Err(format!("expected {length} octets, found {}", written(value)).into()),
        },
    }
}

/// The two values of a pair that `value` writes, as [`each_item`] reads them.
pub(crate) fn pair_items<A: Readable, B: Readable>(value: &Value) -> Result<(A, B), Refusal> {
    let (mut first, mut second) = (None, None);
    let mut at = 0;
    each_item(value, 2, |item| {
        match at {
            0 => first = Some(A::read(item)?),
            _ => second = Some(B::read(item)?),
        }
        at += 1;
        Ok(())
    })?;
    Ok((first.expect("two items"), second.expect("two items")))
}

/// The variant `variant` with what it holds, `contents`.
pub(crate) fn tagged(variant: &'static str, contents: Value) -> Value {
    Map::from_iter([(variant.into(), contents)]).into()
}

/// The members of a struct, by the names that they print as.
pub(crate) struct Members {
    members: Map,
}

impl Members {
    pub(crate) fn new() -> Self {
        Self {
            members: Map::new(),
        }
    }

    /// The member `name` of the struct, with its value.
    pub(crate) fn put<T: Readable>(&mut self, name: &'static str, value: &T) {
        self.members.push(name, value.shown(name));
    }

    /// The member `name` of the struct, with the value `shown` in its form.
    pub(crate) fn put_shown(&mut self, name: &'static str, shown: Value) {
        self.members.push(name, shown);
    }

    pub(crate) fn finish(self) -> Value {
        self.members.into()
    }
}

/// The values of the members `fields` of a struct that `value` writes, by
/// their places among the fields: an object of them by name, however each
/// is written, or a list of them in their order. `name` is the name of the
/// struct, as an error says what was expected.
pub(crate) fn members<'v>(
    value: &'v Value,
    name: &str,
    fields: &'static [&'static str],
) -> Result<Vec<Option<&'v Value>>, Refusal> {
    let mut read = vec![None; fields.len()];
    members_into(value, name, fields, &mut read)?;
    Ok(read)
}

/// [`members`] into `read`, a place for each of `fields`.
pub(crate) fn members_into<'v>(
    value: &'v Value,
    name: &str,
    fields: &'static [&'static str],
    read: &mut [Option<&'v Value>],
) -> Result<(), Refusal> {
    match value {
        Value::Object(members) => {
            for (member, value) in members {
                let at = known(member, fields, "member")?;
                if read[at].is_some() {
                    return Err(Refusal::duplicate(fields[at]));
                }
                read[at] = Some(value);
            }
        }
        Value::Array(items) => {
            if items.len() != fields.len() {
                return Err(format!(
                    "invalid {name}: expected {} members, found a list of {}",
                    fields.len(),
                    items.len()
                )
                .into());
            }
            for (at, item) in items.iter().enumerate() {
                read[at] = Some(item);
            }
        }
        value => {
            return Err(invalid_type(value, &format!("an object ({name})")));
        }
    }
    Ok(())
}

/// The member `field` of a struct, which `value` writes or leaves out.
pub(crate) fn member<T: Readable>(value: Option<&Value>, field: &str) -> Result<T, Refusal> {
    match value {
        Some(value) => T::read(value).map_err(|error| error.at(field)),
        None => T::missing().ok_or_else(|| Refusal::missing(field)),
    }
}

/// The items of a list, each read by `read`. An error has the place of its entry.
fn entries(
    items: &[Value],
    mut read: impl FnMut(&Value) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    (items.iter().enumerate())
        .try_for_each(|(entry, item)| read(item).map_err(|error| error.at(entry)))
}

/// The variant of an enum of the variants `variants` that `value` writes,
/// by its place among them, and what it holds if it is written with it.
pub(crate) fn variant<'v>(
    value: &'v Value,
    variants: &'static [&'static str],
) -> Result<(usize, Option<&'v Value>), Refusal> {
    let (name, contents) = match value {
        Value::String(name) => (&**name, None),
        Value::Object(members) if members.len() == 1 => {
            let (name, contents) = members.iter().next().expect("one member");
            (name, Some(contents))
        }
        value => {
            return Err(Refusal::from(format!(
                "expected a name, or a name with its contents, found {}",
                written(value)
            )));
        }
    };
    Ok((known(name, variants, "name")?, contents))
}

/// A variant `name` without contents, which `contents` gives or not.
pub(crate) fn unit_variant(name: &str, contents: Option<&Value>) -> Result<(), Refusal> {
    match contents {
        None | Some(Value::Null) => Ok(()),
        Some(contents) => Err(format!(
            "expected `{name}` without contents, found {}",
            written(contents)
        )
        .into()),
    }
}

/// The number that a `"0x…"` string writes.
fn hexadecimal(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

/// The octets that a text or a number writes, `length` of them where the
/// value has a fixed length: hexadecimal, an IP address, or a number.
fn octets_from(value: &Value, length: Option<usize>) -> Option<Vec<u8>> {
    let number = |number: u64| {
        let length = length?;
        let octets = number.to_be_bytes();
        let (zeros, octets) = octets.split_at(octets.len().checked_sub(length)?);
        zeros.iter().all(|zero| *zero == 0).then(|| octets.to_vec())
    };
    match value {
        Value::Number(_) => number(value.as_u64()?),
        Value::String(text) => match (length, hexadecimal(text)) {
            (Some(_), Some(written)) => number(written),
            (Some(4), _) if text.contains('.') => {
                Some(text.parse::<Ipv4Addr>().ok()?.octets().to_vec())
            }
            (Some(16), _) if text.contains(':') => {
                Some(text.parse::<Ipv6Addr>().ok()?.octets().to_vec())
            }
            _ => oxirush_utils::tree::unhex(text.strip_prefix("0x").unwrap_or(text)),
        },
        _ => None,
    }
}

/// The whole number that `value` writes, also as a `"0x…"` string, of a
/// type whose values are `range`, which holds it if `unsigned` or `signed`
/// gives it.
fn whole<T>(
    value: &Value,
    range: (&dyn core::fmt::Display, &dyn core::fmt::Display),
    unsigned: impl Fn(u64) -> Option<T>,
    signed: impl Fn(i64) -> Option<T>,
) -> Result<T, Refusal> {
    // The range is written out only for an error.
    let (least, most) = range;
    let outside = |number: &dyn core::fmt::Display| -> Refusal {
        format!("expected a number from {least} to {most}, found {number}").into()
    };
    if let Some(number) = value.as_str().and_then(hexadecimal) {
        return unsigned(number).ok_or_else(|| outside(&number));
    }
    let expected = || format!("a number from {least} to {most}");
    match value {
        Value::Number(number) => match (number.as_u64(), number.as_i64()) {
            (Some(number), _) => unsigned(number).ok_or_else(|| outside(&number)),
            (_, Some(number)) => signed(number).ok_or_else(|| outside(&number)),
            _ => Err(invalid_type(value, &expected())),
        },
        value => Err(invalid_type(value, &expected())),
    }
}

macro_rules! readable_number {
    ($($ty:ident),+) => {$(
        impl Readable for $ty {
            const TAKES: &'static Takes = &number_takes($ty::MIN as i128, $ty::MAX as i128);

            fn shown(&self, _: &'static str) -> Value {
                (*self).into()
            }

            fn read(value: &Value) -> Result<Self, Refusal> {
                whole(
                    value,
                    (&$ty::MIN, &$ty::MAX),
                    |number| $ty::try_from(number).ok(),
                    |number| $ty::try_from(number).ok(),
                )
            }
        }
    )+};
}

readable_number!(u16, u32, u64, i8, i16, i32, i64);

impl Readable for u8 {
    const TAKES: &'static Takes = &Takes::Number(255);
    const OCTET: bool = true;

    fn shown(&self, _: &'static str) -> Value {
        (*self).into()
    }

    fn octet(&self) -> Option<u8> {
        Some(*self)
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        whole(
            value,
            (&0, &255),
            |number| u8::try_from(number).ok(),
            |number| u8::try_from(number).ok(),
        )
    }
}

/// The identities that are a number of one octet: a tree has the number.
macro_rules! readable_identity {
    ($($name:ident)+) => {$(
        impl Readable for oxirush_utils::identity::$name {
            const TAKES: &'static Takes = u8::TAKES;

            fn shown(&self, name: &'static str) -> Value {
                self.0.shown(name)
            }

            fn read(value: &Value) -> Result<Self, Refusal> {
                u8::read(value).map(Self)
            }
        }
    )+};
}

readable_identity!(PduSessionId EpsBearerId Pti);

/// The rates of an AMBR, with the members of their tree.
impl Readable for Rates {
    const TAKES: &'static Takes =
        &Takes::Members(None, &[("dl-kbps", u64::TAKES), ("ul-kbps", u64::TAKES)]);

    fn shown(&self, _: &'static str) -> Value {
        self.to_tree()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        let mut read = [None; 2];
        members_into(value, "Rates", &["dl-kbps", "ul-kbps"], &mut read)?;
        let [downlink, uplink] = read;
        Ok(Self {
            downlink: member(downlink, "dl-kbps")?,
            uplink: member(uplink, "ul-kbps")?,
        })
    }
}

impl Readable for usize {
    const TAKES: &'static Takes = &Takes::Number(usize::MAX as u64);

    fn shown(&self, _: &'static str) -> Value {
        (*self as u64).into()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        whole(
            value,
            (&0, &usize::MAX),
            |number| usize::try_from(number).ok(),
            |number| usize::try_from(number).ok(),
        )
    }
}

impl Readable for bool {
    const TAKES: &'static Takes = &Takes::Flag;

    fn shown(&self, _: &'static str) -> Value {
        (*self).into()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        value
            .as_bool()
            .ok_or_else(|| invalid_type(value, "true or false"))
    }

    /// A flag that a tree does not write is not set.
    fn missing() -> Option<Self> {
        Some(false)
    }
}

impl Readable for String {
    const TAKES: &'static Takes = &Takes::Text;

    fn shown(&self, _: &'static str) -> Value {
        self.clone().into()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        (value.as_str().map(str::to_owned)).ok_or_else(|| invalid_type(value, "a string"))
    }
}

impl Readable for Ipv4Addr {
    const TAKES: &'static Takes = &Takes::Ipv4;

    fn shown(&self, _: &'static str) -> Value {
        self.to_string().into()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        let text = (value.as_str()).ok_or_else(|| invalid_type(value, "an IPv4 address"))?;
        text.parse()
            .map_err(|_| invalid_type(value, "an IPv4 address"))
    }
}

impl Readable for Ipv6Addr {
    const TAKES: &'static Takes = &Takes::Ipv6;

    fn shown(&self, _: &'static str) -> Value {
        self.to_string().into()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        let text = (value.as_str()).ok_or_else(|| invalid_type(value, "an IPv6 address"))?;
        text.parse()
            .map_err(|_| invalid_type(value, "an IPv6 address"))
    }
}

impl Readable for core::net::IpAddr {
    const TAKES: &'static Takes = &Takes::OneOf(&[&Takes::Ipv4, &Takes::Ipv6]);

    fn shown(&self, _: &'static str) -> Value {
        self.to_string().into()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        let text = (value.as_str()).ok_or_else(|| invalid_type(value, "an IP address"))?;
        text.parse()
            .map_err(|_| invalid_type(value, "an IP address"))
    }
}

impl<T: Readable> Readable for Option<T> {
    const TAKES: &'static Takes = T::TAKES;

    fn shown(&self, held: &'static str) -> Value {
        match self {
            Some(value) => value.shown(held),
            None => Value::Null,
        }
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        match value {
            Value::Null => Ok(None),
            value => T::read(value).map(Some),
        }
    }

    fn missing() -> Option<Self> {
        Some(None)
    }
}

impl<T: Readable> Readable for Box<T> {
    const TAKES: &'static Takes = T::TAKES;
    const OCTET: bool = T::OCTET;

    fn shown(&self, held: &'static str) -> Value {
        (**self).shown(held)
    }

    fn octet(&self) -> Option<u8> {
        (**self).octet()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        T::read(value).map(Box::new)
    }

    fn missing() -> Option<Self> {
        T::missing().map(Box::new)
    }
}

impl<T: Readable> Readable for Vec<T> {
    const TAKES: &'static Takes = &sequence_takes::<T>(None);

    fn shown(&self, held: &'static str) -> Value {
        sequence(held, self)
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        match (value, octets_from(value, None)) {
            (Value::String(_), Some(octets)) => (octets.into_iter())
                .map(|octet| T::read(&octet.into()))
                .collect(),
            (Value::Array(items), _) => {
                let mut read = Vec::with_capacity(items.len());
                entries(items, |item| T::read(item).map(|item| read.push(item)))?;
                Ok(read)
            }
            (value, _) => Err(expected_list(value)),
        }
    }
}

impl<T: Readable, const N: usize> Readable for [T; N] {
    const TAKES: &'static Takes = &sequence_takes::<T>(Some(N));

    fn shown(&self, held: &'static str) -> Value {
        sequence(held, self)
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        let mut read: [Option<T>; N] = core::array::from_fn(|_| None);
        let mut at = 0;
        each_item(value, N, |item| {
            read[at] = Some(T::read(item)?);
            at += 1;
            Ok(())
        })?;
        Ok(read.map(|item| item.expect("each item is read")))
    }
}

impl<A: Readable, B: Readable> Readable for (A, B) {
    const TAKES: &'static Takes = match (A::OCTET, B::OCTET) {
        (true, true) => &Takes::Octets(Some(2)),
        _ => &Takes::List(&Takes::OneOf(&[A::TAKES, B::TAKES])),
    };

    fn shown(&self, held: &'static str) -> Value {
        // A pair of octets is the two octets.
        match (self.0.octet(), self.1.octet()) {
            (Some(first), Some(second)) => octets_of(held, &[first, second]),
            _ => Value::Array(vec![self.0.shown(held), self.1.shown(held)]),
        }
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        pair_items(value)
    }
}

impl Readable for crate::common::Octets<'_> {
    const TAKES: &'static Takes = &Takes::Octets(None);

    fn shown(&self, held: &'static str) -> Value {
        sequence(held, self.as_slice())
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        Vec::<u8>::read(value).map(Self::from)
    }
}

/// [`Readable`] for a struct or an enum of the crate, from the names of its
/// members or of its variants and what each holds:
///
/// - `struct Name { member, member as form }`: a member `as` a module `form` of
///   [`forms`](crate::common::forms) is shown and read by it. `then function`
///   after the members completes the value that was read, where a member that is
///   not written depends on another.
/// - `struct Name(Type)` for a struct that holds one value, shown as it.
/// - `enum Name { Unit, Newtype(Type), Struct { member, .. } }`.
macro_rules! readable {
    // A struct of named members.
    (struct $name:ident $(<$life:lifetime>)? { $($member:ident $(as $form:ident)?),* $(,)? } $(then $complete:path)?) => {
        impl$(<$life>)? $crate::common::readable::Readable for $name$(<$life>)? {
            const TAKES: &'static oxirush_utils::tree::Takes = &oxirush_utils::tree::Takes::Members(None, &[
                $((
                    $crate::common::names::name!(stringify!($member)),
                    $crate::common::readable::readable!(@takes $name, $member $(as $form)?),
                ),)*
            ]);

            #[allow(unused_variables)]
            fn shown(&self, held: &'static str) -> oxirush_utils::tree::Value {
                let mut members = $crate::common::readable::Members::new();
                $($crate::common::readable::readable!(@put members, self.$member, $member $(as $form)?);)*
                members.finish()
            }

            #[allow(unused_variables)]

            fn read(value: &oxirush_utils::tree::Value) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                const FIELDS: &[&str] = &[$($crate::common::names::name!(stringify!($member))),*];
                #[allow(unused_variables, unused_mut)]
                let mut slots = [None; FIELDS.len()];
                $crate::common::readable::members_into(value, stringify!($name), FIELDS, &mut slots)?;
                let mut read = slots.into_iter();
                let read = Self {
                    $($member: $crate::common::readable::readable!(@read read, $member $(as $form)?),)*
                };
                $(let read = $complete(read);)?
                Ok(read)
            }
        }
    };
    // A struct of one value, which it is shown as.
    (struct $name:ident ($ty:ty $(as $form:ident)? $(,)?)) => {
        impl $crate::common::readable::Readable for $name {
            const TAKES: &'static oxirush_utils::tree::Takes =
                $crate::common::readable::readable!(@takes_of [$($form)?] $ty);
            const OCTET: bool = $crate::common::readable::readable!(@octet_of [$($form)?] $ty);

            #[allow(unused_variables)]
            fn shown(&self, held: &'static str) -> oxirush_utils::tree::Value {
                $crate::common::readable::readable!(@show held, [$($form)?] self.0)
            }

            #[allow(unused_variables)]

            fn octet(&self) -> Option<u8> {
                $crate::common::readable::readable!(@octet [$($form)?] self.0)
            }

            #[allow(unused_variables)]

            fn read(value: &oxirush_utils::tree::Value) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                Ok(Self($crate::common::readable::readable!(@value value, $ty $(as $form)?)))
            }
        }
    };
    // An enum.
    (enum $name:ident { $($variants:tt)* }) => {
        $crate::common::readable::readable!(@enum $name (contents, held)
            [] [] [] [] [] $($variants)*);
    };

    // The $variants of an enum, one at a time: what shows each, what reads
    // it by its place, and the names of the $variants.
    (@enum $name:ident ($contents:ident, $held:ident) [$($show:tt)*] [$($read:tt)*] [$($names:tt)*] [$($units:tt)*] [$($forms:tt)*]
        $variant:ident = $rename:literal { $($member:ident $(as $form:ident)?),* $(,)? } $(, $($rest:tt)*)?) => {
        $crate::common::readable::readable!(@enum $name ($contents, $held)
            [$($show)* Self::$variant { $($member),* } => {
                let mut members = $crate::common::readable::Members::new();
                $($crate::common::readable::readable!(@put members, *$member, $member $(as $form)?);)*
                $crate::common::readable::tagged($crate::common::names::name!($rename), members.finish())
            }]
            [$($read)* $rename => {
                const FIELDS: &[&str] = &[$($crate::common::names::name!(stringify!($member))),*];
                let $contents = $contents.unwrap_or(&oxirush_utils::tree::Value::Null);
                #[allow(unused_variables, unused_mut)]
                let mut slots = [None; FIELDS.len()];
                $crate::common::readable::members_into($contents, "", FIELDS, &mut slots)?;
                let mut read = slots.into_iter();
                Ok($name::$variant {
                    $($member: $crate::common::readable::readable!(@read read, $member $(as $form)?),)*
                })
            }]
            [$($names)* ($rename)]
            [$($units)*]
            [$($forms)* (&oxirush_utils::tree::Takes::Members(None, &[(
                $crate::common::names::name!($rename),
                &oxirush_utils::tree::Takes::Members(None, &[$((
                    $crate::common::names::name!(stringify!($member)),
                    $crate::common::readable::readable!(@variant $name, $variant, $member $(as $form)?),
                ),)*]),
            )]))]
            $($($rest)*)?);
    };
    (@enum $name:ident ($contents:ident, $held:ident) [$($show:tt)*] [$($read:tt)*] [$($names:tt)*] [$($units:tt)*] [$($forms:tt)*]
        $variant:ident { $($member:ident $(as $form:ident)?),* $(,)? } $(, $($rest:tt)*)?) => {
        $crate::common::readable::readable!(@enum $name ($contents, $held)
            [$($show)* Self::$variant { $($member),* } => {
                let mut members = $crate::common::readable::Members::new();
                $($crate::common::readable::readable!(@put members, *$member, $member $(as $form)?);)*
                $crate::common::readable::tagged($crate::common::names::name!(stringify!($variant)), members.finish())
            }]
            [$($read)* stringify!($variant) => {
                const FIELDS: &[&str] = &[$($crate::common::names::name!(stringify!($member))),*];
                let $contents = $contents.unwrap_or(&oxirush_utils::tree::Value::Null);
                #[allow(unused_variables, unused_mut)]
                let mut slots = [None; FIELDS.len()];
                $crate::common::readable::members_into($contents, "", FIELDS, &mut slots)?;
                let mut read = slots.into_iter();
                Ok($name::$variant {
                    $($member: $crate::common::readable::readable!(@read read, $member $(as $form)?),)*
                })
            }]
            [$($names)* (stringify!($variant))]
            [$($units)*]
            [$($forms)* (&oxirush_utils::tree::Takes::Members(None, &[(
                $crate::common::names::name!(stringify!($variant)),
                &oxirush_utils::tree::Takes::Members(None, &[$((
                    $crate::common::names::name!(stringify!($member)),
                    $crate::common::readable::readable!(@variant $name, $variant, $member $(as $form)?),
                ),)*]),
            )]))]
            $($($rest)*)?);
    };
    (@enum $name:ident ($contents:ident, $held:ident) [$($show:tt)*] [$($read:tt)*] [$($names:tt)*] [$($units:tt)*] [$($forms:tt)*]
        $variant:ident ($ty:ty $(as $form:ident)? $(,)?) $(, $($rest:tt)*)?) => {
        $crate::common::readable::readable!(@enum $name ($contents, $held)
            [$($show)* Self::$variant(value) => $crate::common::readable::tagged(
                $crate::common::names::name!(stringify!($variant)),
                $crate::common::readable::readable!(
                    @show $crate::common::names::name!(stringify!($variant)),
                    [$($form)?] *value
                ),
            ),]
            [$($read)* stringify!($variant) => {
                let $contents = $contents.unwrap_or(&oxirush_utils::tree::Value::Null);
                Ok($name::$variant($crate::common::readable::readable!(@value $contents, $ty $(as $form)?)))
            }]
            [$($names)* (stringify!($variant))]
            [$($units)*]
            [$($forms)* (&oxirush_utils::tree::Takes::Members(None, &[(
                $crate::common::names::name!(stringify!($variant)),
                $crate::common::readable::readable!(@takes_of [$($form)?] $ty),
            )]))]
            $($($rest)*)?);
    };
    (@enum $name:ident ($contents:ident, $held:ident) [$($show:tt)*] [$($read:tt)*] [$($names:tt)*] [$($units:tt)*] [$($forms:tt)*]
        $variant:ident $(, $($rest:tt)*)?) => {
        $crate::common::readable::readable!(@enum $name ($contents, $held)
            [$($show)* Self::$variant => oxirush_utils::tree::Value::from(
                $crate::common::names::name!(stringify!($variant)),
            ),]
            [$($read)* stringify!($variant) => {
                $crate::common::readable::unit_variant($crate::common::names::name!(stringify!($variant)), $contents)?;
                Ok($name::$variant)
            }]
            [$($names)* (stringify!($variant))]
            [$($units)* ($crate::common::names::name!(stringify!($variant)))]
            [$($forms)*]
            $($($rest)*)?);
    };
    (@enum $name:ident ($contents:ident, $held:ident) [$($show:tt)*] [$($read:tt)*] [$(($names:expr))*] [$(($units:expr))*] [$(($forms:expr))*]) => {
        impl $crate::common::readable::Readable for $name {
            const TAKES: &'static oxirush_utils::tree::Takes =
                $crate::common::readable::readable!(@one_of [$($units),*] [$($forms),*]);

            #[allow(unused_variables)]
            fn shown(&self, $held: &'static str) -> oxirush_utils::tree::Value {
                match self {
                    $($show)*
                }
            }

            #[allow(unused_variables)]

            fn read(value: &oxirush_utils::tree::Value) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                const VARIANTS: &[&str] = &[$($names),*];
                const NAMES: &[&str] = &[$($crate::common::names::name!($names)),*];
                fn holding(
                    at: usize,
                    $contents: Option<&oxirush_utils::tree::Value>,
                ) -> core::result::Result<$name, $crate::common::refusal::Refusal> {
                    match VARIANTS[at] {
                        $($read)*
                        _ => unreachable!(),
                    }
                }
                let (at, contents) = $crate::common::readable::variant(value, NAMES)?;
                holding(at, contents).map_err(|error| match contents {
                    Some(_) => error.at(NAMES[at]),
                    None => error,
                })
            }
        }
    };

    // What an enum takes: the names of its variants of no value, then each
    // variant of a value, as an object of its name.
    (@one_of [$($units:expr),+] []) => {
        &oxirush_utils::tree::Takes::Named(&[$($units),+])
    };
    (@one_of [] [$($forms:expr),+]) => {
        &oxirush_utils::tree::Takes::OneOf(&[$($forms),+])
    };
    (@one_of [$($units:expr),+] [$($forms:expr),+]) => {
        &oxirush_utils::tree::Takes::OneOf(&[&oxirush_utils::tree::Takes::Named(&[$($units),+]), $($forms),+])
    };
    // What a member takes: its type's, or its form's.
    (@takes $name:ident, $member:ident) => {
        $crate::common::readable::takes_of::<$name, _>(|value| &value.$member)
    };
    (@takes $name:ident, $member:ident as $form:ident) => {
        $crate::common::forms::$form::takes_member::<$name, _>(|value| &value.$member)
    };
    (@variant $name:ident, $variant:ident, $member:ident) => {
        $crate::common::readable::takes_of::<$name, _>(|value| match value {
            $name::$variant { $member, .. } => $member,
            #[allow(unreachable_patterns)]
            _ => unreachable!(),
        })
    };
    (@variant $name:ident, $variant:ident, $member:ident as $form:ident) => {
        $crate::common::forms::$form::takes_member::<$name, _>(|value| match value {
            $name::$variant { $member, .. } => $member,
            #[allow(unreachable_patterns)]
            _ => unreachable!(),
        })
    };
    (@takes_of [] $ty:ty) => {
        <$ty as $crate::common::readable::Readable>::TAKES
    };
    (@takes_of [$form:ident] $ty:ty) => {
        $crate::common::forms::$form::of(core::marker::PhantomData::<$ty>)
    };
    (@octet_of [] $ty:ty) => {
        <$ty as $crate::common::readable::Readable>::OCTET
    };
    (@octet_of [$form:ident] $ty:ty) => {
        false
    };
    // A member of a struct: shown and read, by its form.
    (@put $members:ident, $value:expr, $member:ident) => {
        $members.put($crate::common::names::name!(stringify!($member)), &$value)
    };
    (@put $members:ident, $value:expr, $member:ident as $form:ident) => {
        $members.put_shown($crate::common::names::name!(stringify!($member)), $crate::common::forms::$form::shown(&$value))
    };
    (@read $read:ident, $member:ident) => {
        $crate::common::readable::member($read.next().flatten(), $crate::common::names::name!(stringify!($member)))?
    };
    (@read $read:ident, $member:ident as $form:ident) => {
        match $read.next().flatten() {
            Some(value) => $crate::common::forms::$form::read(value)
                .map_err(|error| error.at($crate::common::names::name!(stringify!($member))))?,
            None => $crate::common::forms::$form::missing()
                .ok_or_else(|| $crate::common::refusal::Refusal::missing($crate::common::names::name!(stringify!($member))))?,
        }
    };
    // The value of a struct of one value, or of a variant.
    (@show $held:expr, [] $value:expr) => {
        $crate::common::readable::Readable::shown(&$value, $held)
    };
    (@show $held:expr, [$form:ident] $value:expr) => {
        $crate::common::forms::$form::shown(&$value)
    };
    (@octet [] $value:expr) => {
        $crate::common::readable::Readable::octet(&$value)
    };
    (@octet [$form:ident] $value:expr) => {
        None
    };
    (@value $value:ident, $ty:ty) => {
        <$ty as $crate::common::readable::Readable>::read($value)?
    };
    (@value $value:ident, $ty:ty as $form:ident) => {
        $crate::common::forms::$form::read($value)?
    };
}

pub(crate) use readable;

/// `Tree` of oxirush-utils for each of the types named, which are
/// [`Readable`], and through it `Serialize` and `Deserialize`: the serde form
/// of such a type is its readable form, which is what a tree has of it.
macro_rules! serde_by_readable {
    // After `secret`, the types that can hold a key or a password: their
    // errors do not show what is written.
    (secret $($name:ty),+ $(,)?) => {
        $crate::common::readable::serde_by_readable!(@each true, $($name),+);
    };
    ($($name:ty),+ $(,)?) => {
        $crate::common::readable::serde_by_readable!(@each false, $($name),+);
    };
    (@each $secret:literal, $($name:ty),+) => {$(
        impl oxirush_utils::tree::Tree for $name {
            const NAME: &'static str = stringify!($name);

            fn to_tree(&self) -> oxirush_utils::tree::Value {
                $crate::common::readable::Readable::shown(self, "")
            }

            fn from_tree(
                value: &oxirush_utils::tree::Value,
                reading: &mut oxirush_utils::tree::Reading,
            ) -> core::result::Result<Self, oxirush_utils::tree::Refused> {
                let read = || $crate::common::readable::Readable::read(value);
                $crate::common::readable::hiding($secret, read).map_err(|error| error.record(reading, value))
            }
        }

        oxirush_utils::impl_serde!($name);
    )+};
}

pub(crate) use serde_by_readable;

/// The place among `variants`, which print as `names`, of the one that
/// `name` is: the variant itself, or the name it prints as, however it is
/// written.
pub(crate) fn index_of(
    variants: &'static [&'static str],
    names: &'static [&'static str],
    name: &str,
) -> Option<usize> {
    (variants.iter().position(|variant| *variant == name))
        .or_else(|| oxirush_utils::tree::named(names, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::message_tree::{PlmnText, TaiForm};
    use crate::common::names::printed;
    use crate::nas_5gs::*;
    use oxirush_utils::tree;

    /// A value of a fixed number of octets is read from that number of
    /// them: a text or a list that is longer was read up to it, with no
    /// error. The lengths are those that the typed values have.
    #[test]
    fn a_value_of_a_fixed_length_is_read_from_that_length() {
        macro_rules! lengths {
            ($($n:literal)+) => {$(
                let text = |octets: usize| tree!("5a".repeat(octets));
                let list = |octets: usize| tree!(vec![0x5a; octets]);
                assert_eq!(from_value::<[u8; $n]>(&text($n)), Ok([0x5a; $n]));
                assert_eq!(from_value::<[u8; $n]>(&list($n)), Ok([0x5a; $n]));
                for wrong in [$n - 1, $n + 1, 2 * $n] {
                    let written = text(wrong);
                    let refused = Err(format!("expected {} octets, found {written}", $n).into());
                    assert_eq!(from_value::<[u8; $n]>(&written), refused);
                    assert_eq!(from_value::<Option<[u8; $n]>>(&written), refused.map(Some));
                    let written = list(wrong);
                    let refused = Err(format!("expected a list of {}, found {written}", $n).into());
                    assert_eq!(from_value::<[u8; $n]>(&written), refused);
                }
            )+};
        }
        lengths!(2 3 4 5 6 8 16 32);
        // A number is its octets, with the zeros before them, and a number
        // that has more is refused
        assert_eq!(from_value::<[u8; 3]>(&tree!("0x0102")), Ok([0, 1, 2]));
        assert_eq!(from_value::<[u8; 3]>(&tree!(258)), Ok([0, 1, 2]));
        let refused = Err("expected 3 octets, found \"0x01020304\"".into());
        assert_eq!(from_value::<[u8; 3]>(&tree!("0x01020304")), refused);
        // A list of another thing than octets has its number of them too
        let refused = Err("expected a list of 2, found [1,2,3]".into());
        assert_eq!(from_value::<(u8, u16)>(&tree!([1, 2, 3])), refused);
        assert_eq!(from_value::<(u8, u16)>(&tree!([1, 2])), Ok((1, 2)));
    }

    #[test]
    fn names_print_in_lower_case_with_hyphens() {
        for (name, expected) in [
            ("InitialRegistration", "initial-registration"),
            ("fgs_registration_type", "5gs-registration-type"),
            ("fg_s_tmsi", "5g-s-tmsi"),
            ("FiveGmmStatus", "5gmm-status"),
            ("FiveGSServicesNotAllowed", "5gs-services-not-allowed"),
            ("FiveQi", "5qi"),
            ("five_qi", "5qi"),
            ("5qi", "5qi"),
            ("N1ModeNotAllowed", "n1-mode-not-allowed"),
            ("N1SmInformation", "n1-sm-information"),
            ("STmsi", "s-tmsi"),
            ("IPv4v6", "ipv4v6"),
            ("NEA0", "nea0"),
            ("amf_region_id", "amf-region-id"),
            ("5GS registration type", "5gs-registration-type"),
            ("ThreeGppAndNon3Gpp", "3gpp-and-non-3gpp"),
            ("non_3gpp_access", "non-3gpp-access"),
            (
                "PlainFiveGsNasMessageNotSecurityProtected",
                "plain-5gs-nas-message-not-security-protected",
            ),
            (
                "RedirectionToFiveGcnRequired",
                "redirection-to-5gcn-required",
            ),
            (
                "MobileOriginatingCsFallbackOr1xCsFallback",
                "mobile-originating-cs-fallback-or-1x-cs-fallback",
            ),
            ("Ipv4v6", "ipv4v6"),
        ] {
            assert_eq!(printed(name), expected);
        }
        assert!(same_name("Initial_Registration", "initial registration"));
        assert!(same_name("INITIAL-REGISTRATION", "InitialRegistration"));
        assert!(same_name("5gmm_cause", "5GMM cause"));
        assert!(!same_name("fgmm_cause", "5GMM cause"));
        assert!(!same_name("initial-registration", "registration"));
    }

    #[test]
    fn typed_values_read_and_write_in_their_usual_notation() {
        // The members of a GUTI, as the tree of a mobile identity has them
        #[derive(Debug, PartialEq)]
        struct Guti {
            plmn: Plmn,
            amf_region_id: u8,
            amf_set_id: u16,
            amf_pointer: u8,
            tmsi: u32,
        }

        #[cfg(feature = "tree")]
        crate::common::readable::readable!(struct Guti { plmn as plmn, amf_region_id, amf_set_id, amf_pointer, tmsi });
        let plmn = crate::common::plmn_at(&[0x02, 0xf8, 0x39]).unwrap();
        let guti = Guti {
            plmn,
            amf_region_id: 1,
            amf_set_id: 1,
            amf_pointer: 2,
            tmsi: 0x1122_3344,
        };
        let readable = tree!({"plmn": "208-93", "amf-region-id": 1, "amf-set-id": 1,
            "amf-pointer": 2, "tmsi": 0x1122_3344});
        assert_eq!(to_value(&guti).unwrap(), readable);
        assert_eq!(from_value::<Guti>(&readable).unwrap(), guti);
        // Names in any case, numbers also in hexadecimal.
        let written = tree!({"PLMN": "208-93", "AMF region ID": "0x01", "amf_set_id": 1,
            "AmfPointer": 2, "tmsi": "0x11223344"});
        assert_eq!(from_value::<Guti>(&written).unwrap(), guti);
        let plmn_text = PlmnText(crate::common::plmn_at(&[0x13, 0x00, 0x14]).unwrap());
        assert_eq!(
            to_value(&plmn_text).unwrap(),
            oxirush_utils::tree!("310-410")
        );

        let tai = TaiForm(tai_of(plmn, [0, 0, 1]).unwrap());
        assert_eq!(to_value(&tai).unwrap(), tree!({"plmn": "208-93", "tac": 1}));
        for tac in [tree!(1), tree!("0x1")] {
            let written = tree!({"plmn": "208-93", "tac": tac});
            assert!(from_value::<TaiForm<Tai5gs>>(&written).unwrap() == tai);
        }
        let snssai = SNssaiContents {
            sst: 1,
            sd: Some([1, 2, 3]),
            mapped_sst: None,
            mapped_sd: None,
        };
        let readable = tree!({"sst": 1, "sd": "010203", "mapped-sst": null, "mapped-sd": null});
        assert_eq!(to_value(&snssai).unwrap(), readable);
        assert_eq!(
            from_value::<SNssaiContents>(&tree!({"sst": 1, "sd": "010203"})).unwrap(),
            snssai
        );

        assert_eq!(
            to_value(&GmmCauseValue::Congestion).unwrap(),
            oxirush_utils::tree!("congestion")
        );
        for name in ["congestion", "Congestion", "CONGESTION"] {
            assert_eq!(
                from_value::<GmmCauseValue>(&tree!(name)).unwrap(),
                GmmCauseValue::Congestion
            );
        }
        let entry = TaiListEntry::OnePlmnNonConsecutive {
            plmn,
            tacs: vec![1, 2],
        };
        let readable = tree!({"one-plmn-non-consecutive": {"plmn": "208-93", "tacs": [1, 2]}});
        assert_eq!(to_value(&entry).unwrap(), readable);
        assert_eq!(from_value::<TaiListEntry>(&readable).unwrap(), entry);
    }

    #[test]
    fn a_name_or_a_member_that_does_not_exist_is_an_error() {
        let error = from_value::<GmmCauseValue>(&tree!("congestio")).unwrap_err();
        assert_eq!(
            error.reason(),
            "unknown name \"congestio\", expected one of 50, such as `congestion`"
        );
        let error = from_value::<SNssaiContents>(&tree!({"sst": 1, "sdd": "010203"})).unwrap_err();
        assert_eq!(
            error.reason(),
            "unknown member \"sdd\", expected one of `sst`, `sd`, `mapped-sst`, `mapped-sd`"
        );
        for plmn in ["20893", "208-9", "2a8-93", ""] {
            assert!(from_value::<PlmnText>(&tree!(plmn)).is_err(), "{plmn}");
        }
        assert!(from_value::<TaiForm<Tai5gs>>(&tree!({"plmn": "208-93", "tac": 1 << 24})).is_err());
        assert!(from_value::<GmmCauseValue>(&tree!({"congestion": 1})).is_err());
    }

    /// An error shows a number or a text as it is, and names a list or an object.
    #[test]
    fn an_error_says_what_the_value_is() {
        for (value, found) in [
            (tree!(null), "null"),
            (tree!(true), "true"),
            (tree!(-5), "-5"),
            (tree!(1.5), "1.5"),
            (tree!("text"), "\"text\""),
            (tree!([1]), "a list"),
            (tree!({"a": 1}), "an object"),
        ] {
            assert_eq!(
                invalid_type(&value, "a number").reason(),
                format!("expected a number, found {found}")
            );
        }
        // A number above the largest `i64` is read as a `usize` where it holds one
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            from_value::<usize>(&tree!(9_223_372_036_854_775_808_u64)),
            Ok(9_223_372_036_854_775_808)
        );
    }

    /// Octets are shown as what the member that holds them is: the digits of a PLMN
    /// identity, a number, an IP address or a list of numbers, and hexadecimal otherwise.
    #[test]
    fn octets_are_shown_as_what_their_member_is() {
        assert_eq!(octets_of("mcc", &[2, 0, 8]), tree!("208"));
        assert_eq!(octets_of("mnc", &[9, 3, 0x0f]), tree!("93"));
        assert_eq!(octets_of("tac", &[0x01, 0x02, 0x03]), tree!(0x010203));
        assert_eq!(octets_of("tac", &[0; 9]), tree!("000000000000000000"));
        assert_eq!(octets_of("address", &[10, 0, 0, 1]), tree!("10.0.0.1"));
        let mut ipv6 = [0; 16];
        ipv6[15] = 1;
        assert_eq!(octets_of("ipv6", &ipv6), tree!("::1"));
        assert_eq!(octets_of("qfis", &[1, 2]), tree!([1, 2]));
        assert_eq!(octets_of("value", &[1, 2]), tree!("0102"));
        // A sequence or a pair of octets, also in a box, is shown as its octets
        assert_eq!(
            to_value(&vec![Box::new(1u8), Box::new(2u8)]),
            Ok(tree!("0102"))
        );
        assert_eq!(to_value(&(1u8, 2u8)), Ok(tree!("0102")));
        // and read from what each kind of member writes
        let read = |value: Value, length: usize| {
            let mut octets = Vec::new();
            each_item(&value, length, |item| {
                octets.push(item.as_u64().unwrap() as u8);
                Ok(())
            })
            .map(|()| octets)
        };
        assert_eq!(read(tree!("::1"), 16), Ok(ipv6.to_vec()));
        assert_eq!(read(tree!("10.0.0.1"), 4), Ok(vec![10, 0, 0, 1]));
        assert_eq!(
            read(tree!("0102"), 1),
            Err("expected one octet, found \"0102\"".into())
        );
        assert_eq!(pair_items::<u8, u8>(&tree!([1, 2])), Ok((1, 2)));
    }

    /// A member that may be left out is absent when it is.
    #[test]
    fn a_member_that_may_be_left_out_is_absent() {
        assert_eq!(<Box<Option<u8>>>::missing(), Some(Box::new(None)));
    }

    /// A struct written as a list has one item for each of its members.
    #[test]
    fn a_struct_written_as_a_list_has_an_item_for_each_member() {
        let fields: &'static [&'static str] = &["first", "second"];
        let written = tree!([1, 2]);
        let read = members(&written, "Pair", fields).unwrap();
        assert_eq!(read, [Some(&tree!(1)), Some(&tree!(2))]);
        assert_eq!(
            members(&tree!([1]), "Pair", fields),
            Err("invalid Pair: expected 2 members, found a list of 1".into())
        );
        assert_eq!(
            members(&tree!([1]), "One", &fields[..1]).map(|read| read.len()),
            Ok(1)
        );
        assert_eq!(
            members(&tree!([1, 2, 3]), "Pair", fields),
            Err("invalid Pair: expected 2 members, found a list of 3".into())
        );
    }
}
