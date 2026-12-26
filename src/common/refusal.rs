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

/// Why a NAS tree was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TreeErrorKind {
    /// A required header field is missing.
    MissingHeader,
    /// A mandatory information element is missing.
    MissingIe,
    /// A member of an IE value is missing.
    MissingMember,
    /// The message has no IE with this name.
    UnknownIe,
    /// The value has no member with this name.
    UnknownMember,
    /// A named value or variant has no such name.
    UnknownName,
    /// The same member was supplied twice.
    DuplicateMember,
    /// This IE must be written as octets.
    OctetsOnly,
    /// The value requires an object of named members.
    ExpectedObject,
    /// The value requires a list.
    ExpectedList,
    /// The value requires a variant name, with its contents if applicable.
    ExpectedVariant,
    /// The value cannot be read or encoded.
    Value,
    /// A path operation failed.
    Path(ErrorKind),
}

/// An error reading or editing a NAS message tree.
///
/// Match [`Self::kind`] to handle a specific error. Use [`Self::path`] and
/// [`Self::member`] to identify the field without parsing the error text.
///
/// ```
/// use oxirush_nas::{Error, TreeErrorKind, nas_5gs::Message, tree};
///
/// let tree = tree!({"message-type": "5gmm-status"});
/// let Error::Tree(error) = Message::from_tree(tree).unwrap_err() else {
///     unreachable!()
/// };
/// assert_eq!(error.kind(), TreeErrorKind::MissingIe);
/// assert_eq!(error.path(), "/nas");
/// assert_eq!(error.member(), Some("5gmm-cause"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal(Box<Refused>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Refused {
    why: String,
    place: String,
    kind: TreeErrorKind,
    member: Option<String>,
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())?;
        if !self.path().is_empty() {
            write!(f, " at {}", self.path())?;
        }
        Ok(())
    }
}

impl core::error::Error for Refusal {}

/// The place of the tree of a message.
const ROOT: &str = "/nas";

impl Refusal {
    fn new(why: String, place: String) -> Self {
        Self(Box::new(Refused {
            why,
            place,
            kind: TreeErrorKind::Value,
            member: None,
        }))
    }

    /// Returns the reason as a category.
    pub fn kind(&self) -> TreeErrorKind {
        self.0.kind
    }

    /// Returns the path of the value. For a missing or unknown member, this
    /// is the path of the containing object.
    pub fn path(&self) -> &str {
        &self.0.place
    }

    /// Returns the member or name that caused the error, when known.
    ///
    /// An error in a sensitive field omits names supplied by the caller.
    /// A missing field has a name from the schema, which is safe to report.
    pub fn member(&self) -> Option<&str> {
        self.0.member.as_deref()
    }

    /// Returns the diagnostic without its path.
    pub fn reason(&self) -> &str {
        &self.0.why
    }

    #[cold]
    pub(crate) fn classified(mut self, kind: TreeErrorKind) -> Self {
        self.0.kind = kind;
        self
    }

    #[cold]
    pub(crate) fn named(mut self, kind: TreeErrorKind, name: &str) -> Self {
        self.0.kind = kind;
        if !crate::common::readable::hides() {
            self.0.member = Some(name.to_owned());
        }
        self
    }

    #[cold]
    pub(crate) fn missing(kind: TreeErrorKind, name: &str) -> Self {
        // The name is part of the schema even when the value is sensitive.
        let mut detail = Self::from(format!("missing `{name}`")).classified(kind);
        detail.0.member = Some(name.to_owned());
        detail
    }

    #[cold]
    pub(crate) fn duplicate(name: &str) -> Self {
        Self::from(format!("duplicate member `{name}`")).named(TreeErrorKind::DuplicateMember, name)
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

    /// The reason, and the place in the tree of a message.
    pub(crate) fn text(&self) -> String {
        format!("{} at {ROOT}{}", self.0.why, self.0.place)
    }

    /// The refusal of a tree that is both `one` and `other`, for a tree that is
    /// one of two messages. The place is that of `other`.
    pub(crate) fn either(one: &str, first: &Self, other: &str, second: &Self) -> Self {
        let mut result = second.clone();
        result.0.why = format!("{one}: {}; {other}: {}", first.text(), second.reason());
        result
    }

    /// Records the refusal in `reading`, which reads `value`.
    pub(crate) fn record(self, reading: &mut Reading, value: &Value) -> tree::Refused {
        fn below(reading: &mut Reading, value: &Value, place: &str, why: String) -> tree::Refused {
            let Some(place) = place.strip_prefix('/') else {
                return reading.refuse(ErrorKind::Value, why);
            };
            let (step, rest) = place.split_at(place.find('/').unwrap_or(place.len()));
            // `within` escapes the step
            let step = step.replace("~1", "/").replace("~0", "~");
            let refused = |value: &Value, reading: &mut Reading| {
                Err::<(), _>(below(reading, value, rest, why))
            };
            reading.within(step, value, refused).unwrap_err()
        }
        below(reading, value, &self.0.place, self.0.why)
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
        let mut detail = Self::new(error.reason().to_owned(), error.at().to_owned());
        detail.0.kind = TreeErrorKind::Path(error.kind());
        detail
    }
}

/// The refusal of a message in a container that does not encode. The error has
/// the place from the tree of that message, if it has one.
impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        match error {
            Error::Tree(mut detail) => {
                if detail.0.place.starts_with(ROOT) {
                    detail.0.place.drain(..ROOT.len());
                }
                detail
            }
            Error::EncodingError(why) => why.into(),
            other => other.to_string().into(),
        }
    }
}

impl From<Refusal> for Error {
    fn from(mut refusal: Refusal) -> Self {
        refusal.0.place.insert_str(0, ROOT);
        Self::Tree(refusal)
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
