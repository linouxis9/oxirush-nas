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

//! Raw information elements preserved while decoding.

use crate::prelude::*;

/// An IE that a decoder did not read: unknown, repeated, malformed or out of
/// sequence.
///
/// `Debug` prints the length of the data and not the data, because an ignored
/// IE can contain a key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnknownIe<'a> {
    /// The IEI, as it was received.
    pub iei: u8,
    /// The octets after the IEI, with the length field if there is one.
    pub data: &'a [u8],
}

impl core::fmt::Debug for UnknownIe<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnknownIe")
            .field("iei", &format_args!("{:#04x}", self.iei))
            .field("data", &format_args!("{} octets", self.data.len()))
            .finish()
    }
}

impl UnknownIe<'_> {
    /// Returns whether a receiver must understand this IE (TS 24.007 §11.2.5).
    ///
    /// These are the IEIs `00` to `0f`, `7e` and `7f`. A receiver that does not
    /// know such an IE answers with cause #96 (§7.5.1). `Message::decode`
    /// accepts the message, and `Message::comprehended` refuses it.
    pub fn is_comprehension_required(&self) -> bool {
        self.iei <= 0x0f || matches!(self.iei, 0x7e | 0x7f)
    }

    /// The IEI as the table of a message has it. That of a type 1 IE is its
    /// bits 8 to 5.
    pub(crate) fn table_iei(&self) -> u8 {
        table_iei(self.iei)
    }
}

/// The IEs of a message that the decoder did not read, in the order of the
/// message.
///
/// They are the unknown IEs, and the known ones that a receiver ignores:
/// repeated, malformed or out of sequence. The message encodes them again. If
/// you remove an IE from the message, its repetitions and the IEs that were out
/// of sequence with it are not encoded: a receiver would now read them.
///
/// ```
/// use oxirush_nas::nas_5gs::Message;
///
/// // REGISTRATION COMPLETE, then an IE that its table does not have
/// let mut message = Message::decode(&[0x7e, 0x00, 0x43, 0x6a, 0x01, 0x05])?;
/// let unknown: Vec<_> = message.unknown_ies().iter().collect();
/// assert_eq!((unknown[0].iei, unknown[0].data), (0x6a, &[0x01, 0x05][..]));
/// # let _ = &mut message;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UnknownIes {
    /// Each IE after its length. The length counts the IEI and the data. It has
    /// seven bits an octet, the lowest first, and bit 8 is set on all octets
    /// but the last.
    octets: Vec<u8>,
}

impl UnknownIes {
    /// Creates an empty list.
    pub const fn new() -> Self {
        Self { octets: Vec::new() }
    }

    /// Returns the number of IEs. It reads the whole list.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns whether the list is empty.
    pub fn is_empty(&self) -> bool {
        self.octets.is_empty()
    }

    /// Adds an IE at the end. `data` is the octets after the IEI.
    pub fn push(&mut self, iei: u8, data: &[u8]) {
        self.length(1 + data.len());
        self.octets.push(iei);
        self.octets.extend_from_slice(data);
    }

    /// Add the IE `ie`, its IEI first: one octet at least.
    pub(crate) fn push_raw(&mut self, ie: &[u8]) {
        if let Some((iei, data)) = ie.split_first() {
            self.push(*iei, data);
        }
    }

    /// Write the length `length` of an IE.
    fn length(&mut self, mut length: usize) {
        while length >= 0x80 {
            self.octets.push(length as u8 | 0x80);
            length >>= 7;
        }
        self.octets.push(length as u8);
    }

    /// Returns an iterator over the IEs, in the order of the message.
    pub fn iter(&self) -> UnknownIesIter<'_> {
        UnknownIesIter {
            octets: &self.octets,
        }
    }

    /// Returns the IE at index `at`. It reads the list up to there.
    pub fn get(&self, at: usize) -> Option<UnknownIe<'_>> {
        self.iter().nth(at)
    }

    /// Removes every IE.
    pub fn clear(&mut self) {
        self.octets.clear();
    }
}

impl core::fmt::Debug for UnknownIes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a UnknownIes {
    type Item = UnknownIe<'a>;
    type IntoIter = UnknownIesIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> FromIterator<UnknownIe<'a>> for UnknownIes {
    fn from_iter<T: IntoIterator<Item = UnknownIe<'a>>>(ies: T) -> Self {
        let mut all = Self::new();
        for ie in ies {
            all.push(ie.iei, ie.data);
        }
        all
    }
}

/// No IE: what a message that keeps none has.
pub(crate) static NO_UNKNOWN_IES: UnknownIes = UnknownIes::new();

/// An iterator over an [`UnknownIes`].
#[derive(Debug, Clone)]
pub struct UnknownIesIter<'a> {
    octets: &'a [u8],
}

impl<'a> Iterator for UnknownIesIter<'a> {
    type Item = UnknownIe<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (mut length, mut shift) = (0usize, 0);
        loop {
            let (octet, rest) = self.octets.split_first()?;
            self.octets = rest;
            length |= usize::from(octet & 0x7f) << shift;
            shift += 7;
            if octet & 0x80 == 0 {
                break;
            }
        }
        let (ie, rest) = self.octets.split_at_checked(length)?;
        self.octets = rest;
        let (iei, data) = ie.split_first()?;
        Some(UnknownIe { iei: *iei, data })
    }
}

/// The readable form of the IEs: a list of `{"iei": .., "data": ".."}`,
/// as that of a list of structs.
#[cfg(feature = "tree")]
impl crate::common::readable::Readable for UnknownIes {
    const TAKES: &'static oxirush_utils::tree::Takes =
        &oxirush_utils::tree::Takes::List(&oxirush_utils::tree::Takes::Members(
            None,
            &[
                ("iei", &oxirush_utils::tree::Takes::Number(255)),
                ("data", &oxirush_utils::tree::Takes::Octets(None)),
            ],
        ));

    fn shown(&self, _: &'static str) -> oxirush_utils::tree::Value {
        use crate::common::readable::Members;
        let ies = self.iter().map(|ie| {
            let mut members = Members::new();
            members.put("iei", &ie.iei);
            members.put_shown("data", crate::common::readable::sequence("data", ie.data));
            members.finish()
        });
        oxirush_utils::tree::Value::Array(ies.collect())
    }

    fn read(
        value: &oxirush_utils::tree::Value,
    ) -> core::result::Result<Self, crate::common::refusal::Refusal> {
        use crate::common::readable::{expected_list, member, members};
        let items = (value.as_array()).ok_or_else(|| expected_list(value))?;
        let mut ies = UnknownIes::new();
        for (at, item) in items.iter().enumerate() {
            let read = || {
                let read = members(item, "UnknownIe", &["iei", "data"])?;
                Ok((member(read[0], "iei")?, member(read[1], "data")?))
            };
            let read: Result<(u8, Vec<u8>), crate::common::refusal::Refusal> = read();
            let (iei, data) = read.map_err(|error| error.at(at))?;
            ies.push(iei, &data);
        }
        Ok(ies)
    }

    fn missing() -> Option<Self> {
        Some(UnknownIes::new())
    }
}

/// Where an optional IE of a decoded message came, among the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Placed {
    /// The IE of the table that has this IEI.
    Known(u8),
    /// The next of the IEs that the table has no place for: an IEI that it
    /// does not have.
    Unknown,
    /// The next of those IEs: one of an IEI of the table, which the
    /// receiver ignored.
    Ignored(IgnoredIeReason),
}

/// The order in which the optional IEs of a decoded message came, when it
/// is another than that of the table: one or two octets an IE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IeOrder(Vec<u8>);

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct IeOrder(Vec<u8>));

impl IeOrder {
    /// The order of no IE: that of the table.
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    /// Whether it is the order of the table, with no IE beside those of
    /// the table.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn push(&mut self, entry: Placed) {
        match entry {
            Placed::Known(iei) => self.0.extend_from_slice(&[0, iei]),
            Placed::Unknown => self.0.push(1),
            Placed::Ignored(IgnoredIeReason::Malformed) => self.0.push(2),
            Placed::Ignored(IgnoredIeReason::Repeated) => self.0.push(3),
            Placed::Ignored(IgnoredIeReason::OutOfSequence) => self.0.push(4),
        }
    }

    /// The entries, in the order of the message. What is no entry ends
    /// them: an order is read from a document too.
    pub(crate) fn iter(&self) -> impl Iterator<Item = Placed> + '_ {
        let mut octets = self.0.iter().copied();
        core::iter::from_fn(move || {
            Some(match octets.next()? {
                0 => Placed::Known(octets.next()?),
                1 => Placed::Unknown,
                2 => Placed::Ignored(IgnoredIeReason::Malformed),
                3 => Placed::Ignored(IgnoredIeReason::Repeated),
                4 => Placed::Ignored(IgnoredIeReason::OutOfSequence),
                _ => return None,
            })
        })
    }
}

/// Why a known optional IE was ignored by the receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IgnoredIeReason {
    /// The IE was malformed or cut short.
    Malformed,
    /// Another occurrence of the IE came first.
    Repeated,
    /// An IE from a later row of the message table came first.
    OutOfSequence,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum IgnoredIeReason {
        Malformed,
        Repeated,
        OutOfSequence,
    }
);

impl IgnoredIeReason {
    /// Returns the reason as shown in the message.
    pub fn name(self) -> &'static str {
        match self {
            Self::Repeated => "repeated",
            Self::Malformed => "malformed",
            Self::OutOfSequence => "out of sequence",
        }
    }
}

/// The IEI of an IE that a receiver ignored, and why: `None` for an IE that
/// the table of the message does not have. `0x5e malformed`.
pub(crate) struct IgnoredIe(pub u8, pub Option<IgnoredIeReason>);

impl core::fmt::Display for IgnoredIe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let reason = self.1.map_or("unknown", IgnoredIeReason::name);
        write!(f, "0x{:02x} {reason}", self.0)
    }
}

/// The IEI of an IE whose first octet is `octet`: the bits 8 to 5 of a type 1
/// IE, whose bits 4 to 1 are its value.
pub(crate) fn table_iei(octet: u8) -> u8 {
    match octet {
        0x80.. => octet & 0xf0,
        iei => iei,
    }
}

/// Total length of the IE at the start of `buffer`, from the IEI alone, by
/// the TS 24.007 §11.2.4 format rule: bit 8 set is a one-octet type 1 or
/// type 2 IE, IEIs from `tlve_start` to 0x7F are type 6 (TLV-E), and the
/// others are type 4 (TLV).
pub(crate) fn generic_ie_length(buffer: &[u8], tlve_start: u8) -> crate::common::Result<usize> {
    let (&iei, rest) = buffer.split_first().ok_or_else(crate::common::too_short)?;
    let length = if iei >= 0x80 {
        1
    } else if (tlve_start..=0x7f).contains(&iei) {
        let [high, low] = *rest
            .first_chunk::<2>()
            .ok_or_else(crate::common::too_short)?;
        3 + usize::from(u16::from_be_bytes([high, low]))
    } else {
        2 + usize::from(*rest.first().ok_or_else(crate::common::too_short)?)
    };
    if buffer.len() < length {
        return Err(crate::common::Error::BufferTooShort);
    }
    Ok(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The IEs are kept one after the other with their lengths, of one octet or more,
    /// and given back as they came.
    #[test]
    fn the_ies_are_given_back_as_they_came() {
        let (short, long, longer) = (vec![1; 5], vec![2; 200], vec![3; 20_000]);
        let mut ies = UnknownIes::new();
        ies.push(0x70, &short);
        ies.push(0x71, &long);
        ies.push(0x72, &longer);
        let read: Vec<(u8, &[u8])> = ies.iter().map(|ie| (ie.iei, ie.data)).collect();
        let written: [(u8, &[u8]); 3] = [(0x70, &short), (0x71, &long), (0x72, &longer)];
        assert_eq!(read, written);
        let copied: UnknownIes = ies.iter().collect();
        assert_eq!(copied, ies);
        ies.clear();
        assert!(ies.is_empty());
    }

    /// The readable form of the IEs is read back, and none is what a message that is
    /// written without them has.
    #[cfg(feature = "tree")]
    #[test]
    fn the_readable_form_of_the_ies_is_read_back() {
        use crate::common::readable::{Readable, from_value, to_value};
        let mut ies = UnknownIes::new();
        ies.push(0x70, &[1, 2]);
        assert_eq!(from_value::<UnknownIes>(&to_value(&ies).unwrap()), Ok(ies));
        assert_eq!(UnknownIes::missing(), Some(UnknownIes::new()));
    }
}
