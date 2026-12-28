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

//! Why a value of a tree cannot be read or written, and its place.

use crate::common::readable::same_name;
use crate::common::{Error, ValueError};
use crate::prelude::*;
use oxirush_utils::tree::{self, ErrorKind, Reading, Value, escape};

/// Why a value of a tree was refused. Its place grows as the error returns through the
/// members and the entries that hold the value, and is then that of a [`tree::Error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal(Box<Refused>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Refused {
    why: String,
    place: String,
    kind: ErrorKind,
    member: Option<String>,
}

/// The place of the tree of a message.
const ROOT: &str = "/nas";

impl Refusal {
    fn new(why: String, place: String) -> Self {
        Self(Box::new(Refused {
            why,
            place,
            kind: ErrorKind::Value,
            member: None,
        }))
    }

    #[cold]
    pub(crate) fn classified(mut self, kind: ErrorKind) -> Self {
        self.0.kind = kind;
        self
    }

    /// The refusal of the member `name`, which the errors may have to hide.
    #[cold]
    pub(crate) fn named(mut self, kind: ErrorKind, name: &str) -> Self {
        self.0.kind = kind;
        if !crate::common::readable::hides() {
            self.0.member = Some(name.to_owned());
        }
        self
    }

    #[cold]
    pub(crate) fn missing(name: &str) -> Self {
        Self::absent(name, "missing member")
    }

    /// The refusal of a value without the member `name`, with the place that the member
    /// would have. The name is that of the type, and shows nothing of the value.
    #[cold]
    pub(crate) fn absent(name: &str, why: impl Into<String>) -> Self {
        let mut refusal = Self::new(why.into(), String::new());
        refusal.0.kind = ErrorKind::MissingMember;
        refusal.0.member = Some(name.to_owned());
        refusal.at(name)
    }

    #[cold]
    pub(crate) fn duplicate(name: &str) -> Self {
        Self::from(format!("duplicate member `{name}`")).named(ErrorKind::Value, name)
    }

    /// The refusal of a value whose member or entry `step` is what was refused.
    #[cold]
    pub(crate) fn at(mut self, step: impl core::fmt::Display) -> Self {
        let step = step.to_string();
        self.0.place.insert_str(0, &format!("/{}", escape(&step)));
        self
    }

    /// The refusal of `value`, from which a constructor got what it refused
    /// with `error`. The place is that of the member or the entry that the error
    /// names, if `value` has exactly one.
    #[cold]
    pub(crate) fn of(error: ValueError, value: &Value) -> Self {
        match place_of(&error, value) {
            Some(place) => Self::new(error.without_entry().to_string(), place),
            None => error.to_string().into(),
        }
    }

    /// The refusal at the member `step`, if there is one and the refusal has no place.
    pub(crate) fn or_at(self, step: Option<&str>) -> Self {
        match step {
            Some(step) if self.0.place.is_empty() => self.at(step),
            _ => self,
        }
    }

    #[cfg(test)]
    pub(crate) fn reason(&self) -> &str {
        &self.0.why
    }

    /// The reason, and the place in the tree of a message.
    pub(crate) fn text(&self) -> String {
        format!("{} at {ROOT}{}", self.0.why, self.0.place)
    }

    /// The refusal of a tree that is both `one` and `other`, for a tree that is
    /// one of two messages. The place is that of `other`.
    pub(crate) fn either(one: &str, first: &Self, other: &str, second: &Self) -> Self {
        let mut result = second.clone();
        result.0.why = format!("{one}: {}; {other}: {}", first.text(), second.0.why);
        result
    }

    /// Records the refusal in `reading`, which reads `value`.
    pub(crate) fn record(self, reading: &mut Reading, value: &Value) -> tree::Refused {
        fn below(
            reading: &mut Reading,
            value: &Value,
            place: &str,
            kind: ErrorKind,
            why: String,
        ) -> tree::Refused {
            let Some(place) = place.strip_prefix('/') else {
                return reading.refuse(kind, why);
            };
            let (step, rest) = place.split_at(place.find('/').unwrap_or(place.len()));
            // `within` escapes the step
            let step = step.replace("~1", "/").replace("~0", "~");
            let refused = |value: &Value, reading: &mut Reading| {
                Err::<(), _>(below(reading, value, rest, kind, why))
            };
            reading.within(step, value, refused).unwrap_err()
        }
        below(reading, value, &self.0.place, self.0.kind, self.0.why)
    }
}

/// The place in `value` of the member or the entry that `error` names, if
/// there is exactly one.
fn place_of(error: &ValueError, value: &Value) -> Option<String> {
    let mut found = vec![(String::new(), value)];
    // From the entry of the outer list to the one of the inner list
    for entry in error.entries() {
        found = (found.iter())
            .flat_map(|(place, value)| entries_at(place, value, entry))
            .collect();
    }
    let members: Vec<_> = (found.iter())
        .flat_map(|(place, value)| members_named(place, value, error.member))
        .collect();
    let entries = || -> Vec<_> { found.iter().map(|(place, _)| place.clone()).collect() };
    // The entries of the list that the error names, or else of any list
    let of_member = || -> Vec<_> {
        let list = |place: &str| place.rsplit('/').nth(1).map(str::to_owned);
        (entries().into_iter())
            .filter(|place| list(place).is_some_and(|list| same_name(&list, error.member)))
            .collect()
    };
    let one = |places: Vec<String>| match places.len() {
        1 => places.into_iter().next(),
        _ => None,
    };
    let entry = || one(of_member()).or_else(|| one(entries()));
    match error.entries().next() {
        Some(_) => one(members).or_else(entry),
        None => one(members),
    }
}

/// The entries `entry` of the lists in `value`, with their places. `at` is the place of
/// `value`.
fn entries_at<'v>(at: &str, value: &'v Value, entry: usize) -> Vec<(String, &'v Value)> {
    let mut found = Vec::new();
    if let Some(item) = value.as_array().and_then(|items| items.get(entry)) {
        found.push((format!("{at}/{entry}"), item));
    }
    for (place, inner) in inside(at, value) {
        found.extend(entries_at(&place, inner, entry));
    }
    found
}

/// The places in `value` of the members `name`.
fn members_named(at: &str, value: &Value, name: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (place, inner) in inside(at, value) {
        let last = place.rsplit('/').next().unwrap_or_default();
        match value.is_object() && same_name(last, name) {
            true => found.push(place),
            false => found.extend(members_named(&place, inner, name)),
        }
    }
    found
}

/// The members or the entries of `value`, with their places.
fn inside<'v>(at: &str, value: &'v Value) -> Vec<(String, &'v Value)> {
    match value {
        Value::Object(members) => (members.iter())
            .map(|(name, member)| (format!("{at}/{}", escape(name)), member))
            .collect(),
        Value::Array(items) => (items.iter().enumerate())
            .map(|(entry, item)| (format!("{at}/{entry}"), item))
            .collect(),
        _ => Vec::new(),
    }
}

impl From<String> for Refusal {
    #[cold]
    fn from(why: String) -> Self {
        Self::new(why, String::new())
    }
}

impl From<&str> for Refusal {
    #[cold]
    fn from(why: &str) -> Self {
        why.to_owned().into()
    }
}

/// Converts a value error without a containing tree.
impl From<ValueError> for Refusal {
    fn from(error: ValueError) -> Self {
        error.to_string().into()
    }
}

impl From<tree::Error> for Refusal {
    fn from(error: tree::Error) -> Self {
        Self(Box::new(Refused {
            why: error.reason().to_owned(),
            place: error.at().to_owned(),
            kind: error.kind(),
            member: error.member().map(str::to_owned),
        }))
    }
}

/// The refusal of a message in a container that does not encode. The error has
/// the place from the tree of that message, if it has one.
impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        match error {
            Error::Tree(error) => {
                let mut refusal = Self::from(error);
                if refusal.0.place.starts_with(ROOT) {
                    refusal.0.place.drain(..ROOT.len());
                }
                refusal
            }
            Error::EncodingError(why) => why.into(),
            other => other.to_string().into(),
        }
    }
}

impl From<Refusal> for Error {
    fn from(Refusal(refused): Refusal) -> Self {
        let place = format!("{ROOT}{}", refused.place);
        let error = tree::Error::new(refused.kind, place, refused.why);
        Self::Tree(match refused.member {
            Some(member) => error.with_member(member),
            None => error,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxirush_utils::tree;

    #[test]
    fn the_place_of_a_constructor_error_is_in_the_value_that_it_was_given() {
        let place = |error: ValueError, value: &Value| Refusal::of(error, value).text();
        let range = |given: u8| ValueError::range("sst", given, 0, 1);
        // An entry with the member, and an entry that is the wrong value itself
        let slices = tree!([{"sst": 1}, {"sst": 2}]);
        assert_eq!(
            place(range(2).at(1), &slices),
            "invalid sst: expected 0 or 1, found 2 at /nas/1/sst"
        );
        assert_eq!(
            place(range(16).at(1), &tree!([5, 16])),
            "invalid sst: expected 0 or 1, found 16 at /nas/1"
        );
        // A member of the value, and a list of its members
        assert_eq!(
            place(range(2), &tree!({"SST": 2, "sd": "010203"})),
            "invalid sst: expected 0 or 1, found 2 at /nas/SST"
        );
        assert_eq!(
            place(range(2).at(1), &tree!({"plmn": "208-93", "ssts": [1, 2]})),
            "invalid sst: expected 0 or 1, found 2 at /nas/ssts/1"
        );
        // An entry of a list in an entry of a list
        let lists = tree!([[{"sst": 1}, {"sst": 1}], [{"sst": 1}, {"sst": 2}]]);
        assert_eq!(
            place(range(2).at(1).at(1), &lists),
            "invalid sst: expected 0 or 1, found 2 at /nas/1/1/sst"
        );
        // Two members of the name: the error keeps the entry that it has
        let two = tree!([{"sst": 1}, {"one": {"sst": 1}, "other": {"sst": 2}}]);
        assert_eq!(
            place(range(2).at(1), &two),
            "invalid sst: expected 0 or 1, found 2 at /nas/1"
        );
        // Nothing of the name
        assert_eq!(
            place(range(2), &tree!({"sd": "010203"})),
            "invalid sst: expected 0 or 1, found 2 at /nas"
        );
    }

    #[test]
    fn an_error_of_a_message_in_a_container_is_read_with_its_place() {
        let refusal = Refusal::from("expected a number")
            .at("sst")
            .at(0)
            .at("allowed-nssai");
        let error = Error::from(refusal);
        assert_eq!(
            error.to_string(),
            "cannot encode: expected a number at /nas/allowed-nssai/0/sst"
        );
        let outer = Refusal::from(error).at("nas-message-container");
        assert_eq!(
            outer.text(),
            "expected a number at /nas/nas-message-container/allowed-nssai/0/sst"
        );
    }
}
