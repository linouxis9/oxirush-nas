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

//! Shared NAS message struct and codec macros.

use crate::common::{
    Error, IeFault, IeOrder, IgnoredIe, IgnoredIeReason, Placed, Reader, Result, Severity,
    UnknownIe, UnknownIes, ValidationError, generic_ie_length, table_iei,
};
use crate::prelude::*;

// ── Codec of the optional part ─────────────────────────────────────────────────
//
// What does not depend on the type of a field is compiled once here;
// `nas_message!` expands to the calls and to one closure over the fields.

/// IEIs of the optional IEs of a message, one group per IE in table order.
pub(crate) type IeiTable = &'static [&'static [u8]];

/// The place in a table of each IEI: `NO_IE` for one that the table does
/// not have.
pub(crate) type IeiIndex = [u8; 256];

const NO_IE: u8 = u8::MAX;

/// The index of the table `table`.
pub(crate) const fn iei_index(table: IeiTable) -> IeiIndex {
    assert!(table.len() <= 64, "a message has at most 64 optional IEs");
    let mut index = [NO_IE; 256];
    let mut at = 0;
    while at < table.len() {
        let group = table[at];
        let mut alias = 0;
        while alias < group.len() {
            index[group[alias] as usize] = at as u8;
            alias += 1;
        }
        at += 1;
    }
    index
}

/// The place in its table of `iei`, by the index of the table.
fn place_of(index: &IeiIndex, iei: u8) -> Option<usize> {
    Some(index[usize::from(iei)])
        .filter(|at| *at != NO_IE)
        .map(usize::from)
}

/// Decodes a mandatory IE. It returns an error for an IE that is missing, cut
/// short or malformed (§7.5.1 of TS 24.301 and TS 24.501).
///
/// With a list in `faults`, it keeps an IE that has octets and is too short or
/// malformed, and adds the error to the list. So a receiver can read the rest
/// of a message that it refuses.
#[inline]
pub(crate) fn decode_mandatory_ie<'i, T>(
    buffer: &mut &'i [u8],
    ie: &'static crate::IeName,
    min_length: usize,
    decode: impl FnOnce(&mut &'i [u8]) -> Result<T>,
    receivable: impl FnOnce(&T) -> bool,
    reason: impl FnOnce(&T) -> Option<String>,
    faults: crate::common::Faults<'_, '_>,
) -> Result<T> {
    let before = buffer.len();
    let value = decode(buffer).map_err(|error| undecoded(ie, error, before))?;
    let too_short = before - buffer.len() < min_length;
    if too_short || !receivable(&value) {
        let (fault, reason) = match too_short {
            true => (IeFault::TooShort, None),
            false => (IeFault::Syntax, reason(&value)),
        };
        keep_or_refuse(ie, fault, reason, faults)?;
    }
    Ok(value)
}

/// The error of a mandatory IE that is not decoded, from `octets` octets.
#[cold]
fn undecoded(ie: &'static crate::IeName, error: Error, octets: usize) -> Error {
    let fault = match error {
        Error::BufferTooShort if octets == 0 => IeFault::Missing,
        Error::BufferTooShort => IeFault::Truncated,
        _ => IeFault::Syntax,
    };
    let reason = None;
    Error::InvalidMandatoryIe { ie, fault, reason }
}

/// Adds the error of a mandatory IE that has its octets to the list of
/// `faults`, or returns it without a list.
#[cold]
fn keep_or_refuse(
    ie: &'static crate::IeName,
    fault: IeFault,
    reason: Option<String>,
    faults: crate::common::Faults<'_, '_>,
) -> Result<()> {
    let reason = reason.map(Box::new);
    let error = Error::InvalidMandatoryIe { ie, fault, reason };
    match &mut faults.faults {
        Some(faults) => {
            faults.push(error);
            Ok(())
        }
        None => Err(error),
    }
}

/// The IEs that were kept so far, as the order that a decoded message keeps:
/// each by the first IEI of its place in the table, in the order of the
/// table, which is the order they came in.
fn kept_so_far(table: IeiTable, kept: u64, order: &mut IeOrder) {
    for (at, group) in table.iter().enumerate() {
        if kept >> at & 1 == 1 {
            order.push(Placed::Known(group[0]));
        }
    }
}

/// What decodes the IE of an IEI of the table of a message, from a copy of
/// the buffer that is still at the IEI. The last argument says whether it may
/// keep the value in its field, and it returns whether it did.
pub(crate) type DecodeKnown<'a, 'i> = dyn FnMut(u8, &mut &'i [u8], bool) -> Result<bool> + 'a;

/// Decodes the optional part of a message into the fields that `known` assigns,
/// `unknown_ies` and `order`.
///
/// `known` decodes the IE at a place of the table. It keeps the first IE of its
/// kind, if it is in sequence or `options` accepts it out of sequence.
///
/// `order` stays empty if the message has its optional IEs in the order of the
/// table, each with the first IEI of its place. The fields then write the
/// octets back without it. It is filled from the first IE that is unknown,
/// ignored, or under another IEI.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_optional_ies<'i>(
    buffer: &mut &'i [u8],
    table: IeiTable,
    index: &IeiIndex,
    tlve_start: u8,
    options: crate::common::DecodeOptions,
    unknown_ies: &mut UnknownIes,
    order: &mut IeOrder,
    known: &mut DecodeKnown<'_, 'i>,
) -> Result<()> {
    // The places of the table that had an IE, and those whose IE was kept.
    let mut seen = 0_u64;
    let mut in_table_order = order.is_empty();
    // A tree can append raw IEs to an existing optional part.
    if !in_table_order {
        for entry in order.iter() {
            if let Placed::Known(iei) = entry
                && let Some(at) = place_of(index, iei)
            {
                seen |= 1 << at;
            }
        }
    }
    let mut kept = seen;
    while let Some(&peek) = buffer.first() {
        let iei = table_iei(peek);
        let at = index[usize::from(iei)];
        if at == NO_IE {
            if in_table_order {
                in_table_order = false;
                kept_so_far(table, kept, order);
            }
            let raw = buffer.split_to(unknown_ie_length(buffer, peek, tlve_start)?);
            order.push(Placed::Unknown);
            unknown_ies.push_raw(raw);
            continue;
        }
        // Only the first occurrence is handled (§7.6.3), and an
        // out-of-sequence IE is ignored (§7.6.2).
        let place = 1_u64 << at;
        let repeated = seen & place != 0;
        let out_of_sequence = seen >> at > 1;
        seen |= place;
        let first = !repeated && (!out_of_sequence || options.out_of_sequence);
        // An ignored IE is still decoded, on the copy, to find where its
        // known format ends. A truncated one is syntactically incorrect and
        // therefore absent (§7.7.1): it takes the rest of the PDU.
        let mut probe = *buffer;
        let decoded = known(iei, &mut probe, first);
        if matches!(decoded, Ok(true)) {
            *buffer = probe;
            // Another IEI of the place, and an IE taken out of sequence,
            // are given back in the order they came.
            if in_table_order && (iei != table[usize::from(at)][0] || out_of_sequence) {
                in_table_order = false;
                kept_so_far(table, kept, order);
            }
            kept |= place;
            if !in_table_order {
                order.push(Placed::Known(iei));
            }
            continue;
        }
        if in_table_order {
            in_table_order = false;
            kept_so_far(table, kept, order);
        }
        // The raw octets are retained for diagnostics and relay.
        let reason = if repeated {
            IgnoredIeReason::Repeated
        } else if out_of_sequence {
            IgnoredIeReason::OutOfSequence
        } else {
            IgnoredIeReason::Malformed
        };
        let length = match decoded {
            Ok(_) => buffer.len() - probe.len(),
            Err(_) => buffer.len(),
        };
        let raw = buffer.split_to(length);
        order.push(Placed::Ignored(reason));
        unknown_ies.push_raw(raw);
    }
    Ok(())
}

/// The length of the unknown IE at the front of `buffer`, whose first octet is
/// `peek`, by the format rule of TS 24.007 §11.2.4. Its octets are kept for
/// re-encoding. One encoded as "comprehension required" is kept too, flagged by
/// `UnknownIe::is_comprehension_required`: the receiver, not the decoder,
/// answers it (TS 24.301/24.501 §7.5.1).
fn unknown_ie_length(buffer: &[u8], peek: u8, tlve_start: u8) -> Result<usize> {
    match generic_ie_length(buffer, tlve_start) {
        Ok(length) => Ok(length),
        // A malformed unknown non-comprehension-required IE is
        // ignored (§7.6.1). Its boundary is unknowable, so the rest
        // of the PDU is retained as that IE.
        Err(_) if !(peek <= 0x0f || matches!(peek, 0x7e | 0x7f)) => Ok(buffer.len()),
        // A comprehension-required one that is cut short has no
        // boundary to keep it by: invalid mandatory information.
        Err(_) => Err(Error::UnknownIeCutShort {
            iei: peek,
            octets: buffer.len(),
        }),
    }
}

/// The optional part of a message, where it has IEs that the table has no place for, or
/// others in an order of their own.
pub(crate) struct OptionalPart<'m> {
    pub(crate) table: IeiTable,
    pub(crate) index: &'static IeiIndex,
    /// The IEs of the table that the message has, a bit for each place.
    pub(crate) present: u64,
    pub(crate) unknown_ies: &'m UnknownIes,
    pub(crate) order: &'m IeOrder,
}

/// An IE of the optional part of a message, as `encode` writes it.
pub(crate) enum OptionalIe<'m> {
    /// The IE of the table that has this IEI.
    Known(u8),
    /// An IE of `unknown_ies`, and why the receiver ignored it if its IEI is one of the
    /// table.
    Kept(UnknownIe<'m>, Option<IgnoredIeReason>),
}

impl<'m> OptionalPart<'m> {
    /// Calls `visit` with each IE that the message writes, in the order in
    /// which it writes them.
    ///
    /// A message that nobody changed since it was decoded writes the IEs as
    /// they came. If one was changed, a receiver reads each IE that the message
    /// has, and no other:
    ///
    /// - An added IE comes before the first IE of a later place of the table
    ///   (§8.1). It also comes before an ignored IE of its own place, which a
    ///   receiver would read instead (§7.6.3).
    /// - An added IE comes before a last IE that is cut short, which takes all
    ///   the octets that follow.
    /// - An IE that was ignored as a repetition or as out of sequence is left
    ///   out if the message no longer has the IE that made it one.
    pub(crate) fn visit(&self, mut visit: impl FnMut(OptionalIe<'m>) -> Result<()>) -> Result<()> {
        // The places of the table that the order has an IE of, and its last entry.
        let (mut ordered, mut last) = (0_u64, 0);
        for (number, entry) in self.order.iter().enumerate() {
            if let Placed::Known(iei) = entry
                && let Some(at) = place_of(self.index, iei)
            {
                ordered |= 1 << at;
            }
            last = number;
        }
        // The IEs that were added, and the places that a receiver has seen.
        let (mut added, mut seen) = (self.present & !ordered, 0_u64);
        let mut kept = self.unknown_ies.iter();
        for (number, entry) in self.order.iter().enumerate() {
            match entry {
                Placed::Known(iei) => {
                    let Some(at) = place_of(self.index, iei) else {
                        continue;
                    };
                    self.add_before(at, &mut added, &mut seen, &mut visit)?;
                    if self.present >> at & 1 == 1 {
                        seen |= 1 << at;
                        visit(OptionalIe::Known(iei))?;
                    }
                }
                Placed::Unknown | Placed::Ignored(_) => {
                    let Some(ie) = kept.next() else {
                        continue;
                    };
                    let at = place_of(self.index, ie.table_iei());
                    let before = match number == last {
                        true => self.table.len(),
                        false => at.map_or(0, |at| at + 1),
                    };
                    self.add_before(before, &mut added, &mut seen, &mut visit)?;
                    let reason = match entry {
                        Placed::Ignored(reason) => Some(reason),
                        _ => None,
                    };
                    let ignored = match (reason, at) {
                        (Some(IgnoredIeReason::Repeated), Some(at)) => seen >> at & 1 == 1,
                        (Some(IgnoredIeReason::OutOfSequence), Some(at)) => seen >> at != 0,
                        _ => true,
                    };
                    if ignored {
                        seen |= at.map_or(0, |at| 1 << at);
                        visit(OptionalIe::Kept(ie, reason))?;
                    }
                }
            }
        }
        self.add_before(self.table.len(), &mut added, &mut seen, &mut visit)?;
        // The IEs that were added to `unknown_ies` follow.
        for ie in kept {
            visit(OptionalIe::Kept(ie, None))?;
        }
        Ok(())
    }

    /// Give `visit` the IEs of `added` that have a place before `place`.
    fn add_before(
        &self,
        place: usize,
        added: &mut u64,
        seen: &mut u64,
        visit: &mut impl FnMut(OptionalIe<'m>) -> Result<()>,
    ) -> Result<()> {
        while *added != 0 && (added.trailing_zeros() as usize) < place {
            let at = added.trailing_zeros() as usize;
            *added &= *added - 1;
            *seen |= 1 << at;
            visit(OptionalIe::Known(self.table[at][0]))?;
        }
        Ok(())
    }

    /// Keep the order and original IEIs of the named fields when replacing raw IEs.
    #[cfg(feature = "tree")]
    pub(crate) fn named_order(&self) -> IeOrder {
        let mut order = IeOrder::new();
        let _ = self.visit(|ie| {
            if let OptionalIe::Known(iei) = ie {
                order.push(Placed::Known(iei));
            }
            Ok(())
        });
        order
    }

    /// The IEs of `unknown_ies` that the message writes, each with why a receiver ignored it.
    pub(crate) fn ignored(&self) -> Vec<IgnoredIe> {
        let mut ignored = Vec::new();
        // The visitor returns no error.
        let _ = self.visit(|ie| {
            if let OptionalIe::Kept(ie, reason) = ie {
                ignored.push(IgnoredIe(ie.iei, reason));
            }
            Ok(())
        });
        ignored
    }

    /// The octets of the IEs of `unknown_ies` that the message writes.
    pub(crate) fn kept_len(&self) -> usize {
        let mut length = 0;
        let _ = self.visit(|ie| {
            if let OptionalIe::Kept(ie, _) = ie {
                length += 1 + ie.data.len();
            }
            Ok(())
        });
        length
    }

    /// The IEs of `unknown_ies` that the message writes, and the order in which it writes
    /// its optional IEs.
    #[cfg(feature = "tree")]
    pub(crate) fn kept(&self) -> (UnknownIes, IeOrder) {
        let (mut unknown_ies, mut order) = (UnknownIes::new(), IeOrder::new());
        let _ = self.visit(|ie| {
            match ie {
                OptionalIe::Known(iei) => order.push(Placed::Known(iei)),
                OptionalIe::Kept(ie, reason) => {
                    unknown_ies.push(ie.iei, ie.data);
                    order.push(reason.map_or(Placed::Unknown, Placed::Ignored));
                }
            }
            Ok(())
        });
        (unknown_ies, order)
    }

    /// Encode the optional part. `known` encodes the IE of the table that has an IEI.
    pub(crate) fn encode_into(
        &self,
        buffer: &mut Vec<u8>,
        known: &dyn Fn(&mut Vec<u8>, u8) -> Result<()>,
    ) -> Result<()> {
        self.visit(|ie| match ie {
            OptionalIe::Known(iei) => known(buffer, iei),
            OptionalIe::Kept(ie, _) => {
                buffer.push(ie.iei);
                buffer.extend_from_slice(ie.data);
                Ok(())
            }
        })
    }

    /// The findings on the IEs that a receiver ignores. Each is an error of the sender
    /// (§7.5.1).
    pub(crate) fn findings(&self) -> Vec<ValidationError> {
        let mut findings = crate::common::Bounded::new();
        let mut furthest = 0;
        let _ = self.visit(|ie| {
            match ie {
                OptionalIe::Known(iei) => {
                    let at = place_of(self.index, iei).unwrap_or(0);
                    let current = self.table[at][0];
                    if iei != current {
                        findings.error("optional_ies", || {
                            format!(
                                "expected IEI 0x{current:02x}, found 0x{iei:02x} of an earlier \
                                 version of the specification"
                            )
                        });
                    }
                    if at < furthest {
                        findings.error("optional_ies", || {
                            format!("IEI 0x{iei:02x} is not in the order of the message table")
                        });
                    }
                    furthest = furthest.max(at);
                }
                OptionalIe::Kept(ie, Some(reason)) => findings.error("unknown_ies", || {
                    format!("IEI 0x{:02x} was ignored as {}", ie.iei, reason.name())
                }),
                OptionalIe::Kept(ie, None) if place_of(self.index, ie.table_iei()).is_some() => {
                    findings.error("unknown_ies", || {
                        format!(
                            "IEI 0x{:02x} was ignored as malformed, repeated, or out of sequence",
                            ie.iei
                        )
                    });
                }
                OptionalIe::Kept(..) => {}
            }
            Ok(())
        });
        findings.into_findings()
    }
}

/// The sender check finding of an IE that breaks `rule`, a rule of a
/// sender: what a sender writes there.
pub(crate) fn invalid_ie(field: &'static str, rule: &str) -> ValidationError {
    ValidationError {
        severity: Severity::Error,
        field,
        message: format!("expected {rule}"),
    }
}

/// The findings of the sender rules of the IEs of a message.
pub(crate) struct SenderFindings {
    rules: Vec<ValidationError>,
    /// The findings of the lengths of the message table, which follow those of
    /// the rules.
    lengths: Vec<ValidationError>,
}

impl SenderFindings {
    /// No finding yet.
    pub(crate) fn new() -> Self {
        Self {
            rules: Vec::new(),
            lengths: Vec::new(),
        }
    }

    /// Checks the IE `ie` of the field `field` against the rules of its type,
    /// then against its lengths in the message table.
    ///
    /// `length` is its length in the message, or `None` if it does not encode.
    /// The lengths of the table have the IEI and the length octets. An IE that
    /// breaks both rules has one finding.
    #[inline]
    pub(crate) fn ie(
        &mut self,
        field: &'static str,
        ie: &impl crate::common::IeRules,
        table: Option<(usize, usize)>,
        length: Option<usize>,
    ) {
        if let Some(finding) = ie.sender_finding(field) {
            self.rules.push(finding);
        } else if let Some(rule) = ie.sender_length_fault() {
            self.rules.push(invalid_ie(field, &rule));
        } else if let Some((least, most)) = table
            && !length.is_some_and(|length| (least..=most).contains(&length))
        {
            self.outside(field, least, most);
        }
    }

    #[cold]
    fn outside(&mut self, field: &'static str, least: usize, most: usize) {
        // A table that gives no upper limit has `usize::MAX` for it.
        let octets = crate::common::octet_range(least, most);
        let message = format!("expected {octets} in the message");
        self.lengths.push(ValidationError {
            severity: Severity::Error,
            field,
            message,
        });
    }

    /// The findings, those of the rules first.
    pub(crate) fn into_findings(self) -> Vec<ValidationError> {
        crate::common::joined(self.rules, self.lengths)
    }
}

/// Pair each retained IE with its recorded reason. Entries for known
/// fields have no corresponding item in the raw list.
pub(crate) fn ignored_ies(
    body: Option<&dyn AnyBody>,
) -> impl Iterator<Item = (UnknownIe<'_>, Option<IgnoredIeReason>)> {
    let mut reasons = body
        .into_iter()
        .flat_map(|body| body.ie_order().iter())
        .filter_map(|entry| match entry {
            Placed::Known(_) => None,
            Placed::Ignored(reason) => Some(Some(reason)),
            Placed::Unknown => Some(None),
        });
    body.into_iter()
        .flat_map(|body| body.unknown_ies().iter())
        .map(move |ie| (ie, reasons.next().flatten()))
}

/// The error of an optional IE that is not in `body`, or that the decoder ignored.
#[cold]
pub(crate) fn missing(ie: &'static crate::IeName, ieis: &[u8], body: &dyn AnyBody) -> Missing {
    let ignored = ignored_ies(Some(body)).find(|(kept, _)| ieis.contains(&kept.table_iei()));
    Missing {
        ie,
        ignored: ignored.and_then(|(_, reason)| reason),
    }
}

/// The error of the method of an optional IE: the message does not have the IE.
///
/// ```
/// use oxirush_nas::nas_5gs::{Message, RegistrationReject};
///
/// let reject = Message::decode(&[0x7e, 0x00, 0x44, 0x16])?;
/// let error = reject.body::<RegistrationReject>()?.eap_message().unwrap_err();
/// assert_eq!(error.to_string(), "missing eap-message in RegistrationReject");
/// # Ok::<(), oxirush_nas::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Missing {
    /// The IE and its message.
    pub ie: &'static crate::IeName,
    /// Why the decoder ignored the IE, or `None` if it is absent.
    ///
    /// The octets of an ignored IE are in the `unknown_ies` of the message.
    pub ignored: Option<IgnoredIeReason>,
}

impl core::fmt::Display for Missing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let what = self.ignored.map_or("missing", IgnoredIeReason::name);
        write!(f, "{what} {} in {}", self.ie, self.ie.message)
    }
}

impl core::error::Error for Missing {}

/// What the message enums use of every message struct, so that each enum
/// lists its variants once. `nas_message!` implements it.
pub(crate) trait AnyBody: crate::common::Encode + crate::common::Validate {
    /// Writes the text of the message. `carried` says whether a container
    /// carries the message.
    fn show(&self, f: &mut core::fmt::Formatter<'_>, carried: bool) -> core::fmt::Result;
    /// Unknown IEs and ignored known IEs, as decoded.
    fn unknown_ies(&self) -> &UnknownIes;
    /// The wire order and the reasons for skipping optional IEs.
    fn ie_order(&self) -> &IeOrder;
    /// Findings on the optional IEs that a receiver ignores.
    fn ie_order_findings(&self) -> Vec<ValidationError>;
    /// Visit the IEs that the message has, for its tree.
    #[cfg(feature = "tree")]
    fn ies(
        &self,
        scope: crate::common::message_tree::Scope,
        visit: &mut crate::common::message_tree::Visit<'_>,
    );
    /// Give `visit` the name, as a tree prints it, of each optional IE that
    /// the message does not have, and its place among the IEs of the message.
    #[cfg(feature = "tree")]
    fn absent(&self, visit: &mut dyn FnMut(&'static str, usize));
    /// Give `visit` the name, as a tree prints it, of each IE that the
    /// message has, in the order of its table.
    #[cfg(feature = "tree")]
    fn present(&self, visit: &mut dyn FnMut(&'static str));
    /// The IEs of [`unknown_ies`](Self::unknown_ies) that the message
    /// writes, and the order of its optional IEs.
    #[cfg(feature = "tree")]
    fn kept(&self) -> (UnknownIes, IeOrder);
    /// Give the message the IEs `unknown_ies` for those that its table has
    /// no place for, and its optional IEs the order `order`. The empty order
    /// has the IEs of the table first.
    #[cfg(feature = "tree")]
    fn set_kept(&mut self, kept: (UnknownIes, IeOrder));
    /// Read raw IEs after the named fields. Repeated and out-of-sequence
    /// IEs must keep their reason when the next edit removes a field.
    #[cfg(feature = "tree")]
    fn read_raw_ies(&mut self, raw: &[u8]) -> Result<()>;
    /// The field whose IE prints as `name`, to write it.
    #[cfg(feature = "tree")]
    fn slot(&mut self, name: &str) -> Option<&mut dyn crate::common::message_tree::Slot>;
    /// Encode the first `count` mandatory IEs of the message, in the order
    /// of its table: the message that ends before the next one. A mandatory
    /// IE of half an octet that shares its octet with the IE before it
    /// cannot be the first that the message lacks.
    #[cfg(feature = "tree")]
    fn encode_mandatory(&self, buffer: &mut Vec<u8>, count: usize) -> Result<()>;
    /// The name, as a tree prints it, of the first IE that `encode_into` does not take.
    #[cfg(feature = "tree")]
    fn refused_ie(&self) -> Option<&'static str>;
}

// ── Macros ─────────────────────────────────────────────────────────────────────

/// Implement `Default` for a `nas_message!`-defined struct only when it has
/// no mandatory fields (so `new()` takes no arguments).
macro_rules! nas_message_impl_default {
    ($name:ident) => {
        impl Default for $name<'_> {
            fn default() -> Self {
                Self::new()
            }
        }
    };
    ($name:ident, $first:ident $(, $rest:ident)*) => {};
}

/// Define a NAS message struct with mandatory and optional fields.
///
/// Defines: struct definition, `new()` constructor, builder/accessor methods
/// for optional fields, and `Encode`/`Decode` trait implementations.
///
/// Optional field annotations:
/// - (none)       The IEI of the table, then the IE as its type encodes it:
///   a value, or a length indicator and a value (types 3, 4 and 6)
/// - `[tv1]`      Type 1: the IEI in bits 8 to 5 of one octet and the value
///   in its bits 4 to 1. The IEI is written as the octet with a value of
///   zero (`0xB0` for the IEI `B-`)
/// - ``{wire_len MIN, MAX}`` whole-IE length from the message table, with
///   the IEI. A receiver enforces only `MIN`; sender validation enforces the
///   full range.
///
/// Mandatory field annotations:
/// - (none)              The IE as its type encodes it
/// - `[low_half_first]`  The half octet in bits 4 to 1 of an octet that the
///   next field shares
/// - `[high_half_last]`  The half octet in bits 8 to 5 of that octet
/// - ``{wire_len MIN, MAX}`` Whole-field length from the message table.
macro_rules! nas_message {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            mandatory {
                $($mfield:ident : $mtype:ty $([$mattr:ident])?
                    $({wire_len $mmin:tt, $($mmax:tt)+})? ),* $(,)?
            }
            optional {
                $($( $iei:literal )|+ => $ofield:ident : $otype:ty $([$oattr:ident])?
                    $({wire_len $omin:tt, $($omax:tt)+})? ),* $(,)?
            }
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone)]
        pub struct $name<'a> {
            $(
                #[doc = concat!(
                    "A mandatory [`", stringify!($mtype), "`]."
                    $(, " It has ", nas_message!(@octets $mmin, $($mmax)+), " in the message.")?
                )]
                pub $mfield: $mtype,
            )*
            $(
                #[doc = concat!(
                    "An optional [`", stringify!($otype), "`], IEI `",
                    stringify!($($iei)|+), "`."
                    $(, " It has ", nas_message!(@octets $omin, $($omax)+),
                        " in the message, with the IEI.")?
                )]
                pub $ofield: Option<$otype>,
            )*
            /// The IEs that the decoder did not read: unknown, repeated,
            /// malformed or out of sequence. `encode` writes them back.
            pub unknown_ies: UnknownIes,
            optional_ie_order: crate::common::IeOrder,
            // The lifetime of the octets that the IEs borrow, for a message of
            // none.
            borrowed: core::marker::PhantomData<&'a [u8]>,
        }

        pastey::paste! {
            #[doc = concat!("A [`", stringify!($name), "`] that borrows nothing. See `into_owned`.")]
            pub type [<Owned $name>] = $name<'static>;
        }

        impl $name<'_> {
            /// Copies the octets that the message borrows, so that you can keep
            /// it.
            pub fn into_owned(self) -> $name<'static> {
                $name {
                    $( $mfield: oxirush_utils::fields::IntoOwned::into_owned(self.$mfield), )*
                    $( $ofield: oxirush_utils::fields::IntoOwned::into_owned(self.$ofield), )*
                    unknown_ies: self.unknown_ies,
                    optional_ie_order: self.optional_ie_order,
                    borrowed: core::marker::PhantomData,
                }
            }
        }

        impl oxirush_utils::fields::IntoOwned for $name<'_> {
            type Owned = $name<'static>;
            fn into_owned(self) -> $name<'static> {
                $name::into_owned(self)
            }
        }

        impl core::fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name))
                    $( .field(stringify!($mfield), &self.$mfield) )*
                    $( .field(stringify!($ofield), &self.$ofield) )*
                    .field("unknown_ies", &self.unknown_ies)
                    .field("optional_ie_order", &self.optional_ie_order)
                    .finish()
            }
        }

        impl PartialEq for $name<'_> {
            fn eq(&self, other: &Self) -> bool {
                true
                    $(&& self.$mfield == other.$mfield)*
                    $(&& self.$ofield == other.$ofield)*
                    && self.unknown_ies == other.unknown_ies
            }
        }

        impl<'a> $name<'a> {
            crate::common::check_method!();

            /// Creates the message from its mandatory IEs, in the order of the
            /// message table.
            ///
            /// An IE is a value of its type, or of a type that converts into it, such as the
            /// value of a cause. No value is refused: [`check()`](Self::check) reports a number
            /// that does not fit into its IE.
            pub fn new( $($mfield: impl Into<$mtype>),* ) -> Self {
                Self {
                    $( $mfield: $mfield.into(), )*
                    $( $ofield: None, )*
                    unknown_ies: UnknownIes::new(),
                    optional_ie_order: crate::common::IeOrder::new(),
                    borrowed: core::marker::PhantomData,
                }
            }

            pastey::paste! {
                $(
                    #[doc = concat!("Sets the mandatory IE `", stringify!($mfield), "`.")]
                    pub fn [< set_ $mfield >](&mut self, value: impl Into<$mtype>) -> &mut Self {
                        self.$mfield = value.into();
                        self
                    }

                    #[doc = concat!("Returns the message with the mandatory IE `", stringify!($mfield), "` set.")]
                    pub fn [< with_ $mfield >](mut self, value: impl Into<$mtype>) -> Self {
                        self.$mfield = value.into();
                        self
                    }
                )*

                $(
                    #[doc = concat!("Returns the optional IE `", stringify!($ofield), "`, or [`Missing`](crate::Missing).")]
                    pub fn $ofield(&self) -> core::result::Result<&$otype, crate::Missing> {
                        self.$ofield.as_ref().ok_or_else(|| {
                            let ie = &crate::IeName {
                                message: stringify!($name),
                                field: stringify!($ofield),
                            };
                            crate::common::missing(ie, &[$($iei),+], self)
                        })
                    }

                    #[doc = concat!("Sets the optional IE `", stringify!($ofield), "`.")]
                    pub fn [< set_ $ofield >](&mut self, value: impl Into<$otype>) -> &mut Self {
                        self.$ofield = Some(value.into());
                        self
                    }

                    #[doc = concat!("Returns the message with the optional IE `", stringify!($ofield), "` set.")]
                    pub fn [< with_ $ofield >](mut self, value: impl Into<$otype>) -> Self {
                        self.$ofield = Some(value.into());
                        self
                    }

                    #[doc = concat!("Removes the optional IE `", stringify!($ofield), "` and returns it.")]
                    pub fn [< clear_ $ofield >](&mut self) -> Option<$otype> {
                        self.$ofield.take()
                    }
                )*
            }
        }

        nas_message_impl_default!($name $(, $mfield)*);

        impl<'a> $name<'a> {
            const OPTIONAL_IEIS: crate::common::IeiTable = &[$(&[$($iei),+]),*];
            const OPTIONAL_IEI_INDEX: &'static crate::common::IeiIndex =
                &crate::common::iei_index(Self::OPTIONAL_IEIS);

            /// The optional part of the message.
            #[allow(unused_assignments, unused_mut, unused_variables)]
            fn optional_part(&self) -> crate::common::OptionalPart<'_> {
                // A table has at most 64 optional IEs: one bit each
                let mut present = 0_u64;
                let mut place = 0_u32;
                $(
                    present |= u64::from(self.$ofield.is_some()) << place;
                    place += 1;
                )*
                crate::common::OptionalPart {
                    table: Self::OPTIONAL_IEIS,
                    index: Self::OPTIONAL_IEI_INDEX,
                    present,
                    unknown_ies: &self.unknown_ies,
                    order: &self.optional_ie_order,
                }
            }

            /// Findings on the optional IEs that a receiver ignores.
            pub(crate) fn ie_order_findings(&self) -> Vec<crate::common::ValidationError> {
                // Without an order of its own, a message has its IEs in the order of
                // the table, and a decoded one ignored none.
                match self.optional_ie_order.is_empty() && self.unknown_ies.is_empty() {
                    true => Vec::new(),
                    false => self.optional_part().findings(),
                }
            }

            /// The findings of the sender rules of the IE types of the
            /// fields ([`IeRules`](crate::common::IeRules)).
            pub(crate) fn sender_check_findings(&self) -> Vec<crate::common::ValidationError> {
                #[allow(unused_imports)]
                use crate::common::Encodes;
                #[allow(unused_mut)]
                let mut findings = crate::common::SenderFindings::new();
                $(
                    findings.ie(
                        stringify!($mfield),
                        &self.$mfield,
                        nas_message!(@length $({wire_len $mmin, $($mmax)+})?),
                        nas_message!(@encodes &self.$mfield $(, $mattr)?)
                            .then(|| nas_message!(@len_mand self, $mfield $(, $mattr)?)),
                    );
                )*
                $(
                    if let Some(ie) = &self.$ofield {
                        findings.ie(
                            stringify!($ofield),
                            ie,
                            nas_message!(@length $({wire_len $omin, $($omax)+})?),
                            nas_message!(@encodes ie $(, $oattr)?)
                                .then(|| nas_message!(@len_opt ie $(, $oattr)?)),
                        );
                    }
                )*
                findings.into_findings()
            }
        }

        #[cfg(feature = "tree")]
        impl<'a> $name<'a> {
            /// The names of the fields as a tree prints them, mandatory
            /// ones first.
            pub(crate) const PRINTED_FIELDS: &'static [&'static str] = &[
                $(crate::common::names::name!(stringify!($mfield)),)*
                $(crate::common::names::name!(stringify!($ofield)),)*
            ];

            /// The optional IEs of the table, for the fuzz dictionaries: the
            /// IEIs and the field as the table writes them, the format of
            /// the type, and the least length in the message as written.
            #[cfg(test)]
            pub(crate) const DICTIONARY_IES: &'static [(&'static [&'static str], &'static str, &'static str, Option<&'static str>)] = &[
                $((
                    &[$(stringify!($iei)),+],
                    stringify!($ofield),
                    <$otype as crate::common::IeFormat>::FORMAT,
                    nas_message!(@least $({wire_len $omin, $($omax)+})?),
                ),)*
            ];

            /// The rows of the table of the message, in the order of
            /// [`PRINTED_FIELDS`](Self::PRINTED_FIELDS).
            pub(crate) const IES: &'static [crate::IeRow] = &[
                $(crate::IeRow {
                    name: crate::common::names::name!(stringify!($mfield)),
                    iei: &[],
                    mandatory: true,
                    length: nas_message!(@length $({wire_len $mmin, $($mmax)+})?),
                    takes: <$mtype as crate::common::message_tree::IeTakes>::IE_TAKES,
                },)*
                $(crate::IeRow {
                    name: crate::common::names::name!(stringify!($ofield)),
                    iei: &[$($iei),+],
                    mandatory: false,
                    length: nas_message!(@length $({wire_len $omin, $($omax)+})?),
                    takes: <$otype as crate::common::message_tree::IeTakes>::IE_TAKES,
                },)*
            ];

            /// The message with none of its optional IEs, and each of its
            /// mandatory IEs without octets, as a tree that describes the
            /// message alone writes it.
            pub(crate) fn blank_message() -> Self {
                Self::new($(<$mtype>::blank()),*)
            }

            /// Decodes a message that ends before a mandatory IE. The missing
            /// IEs are blank in the message. Their names follow in the order of
            /// the table.
            ///
            /// It returns `None` if no mandatory IE is missing, or if one is
            /// cut short or malformed.
            // `M` makes no octets for a message without IEs.
            #[allow(unused_variables, unused_mut, clippy::extra_unused_type_parameters)]
            pub(crate) fn decode_incomplete<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
                faults: crate::common::Faults<'_, '_>,
            ) -> Option<(Self, Vec<crate::IeName>)> {
                #[allow(unused_imports)]
                use crate::common::Reader;
                let mut missing = Vec::new();
                $(
                    let $mfield = match missing.is_empty() {
                        true => match nas_message!(@mandatory buffer, faults, $name, $mfield, $mtype,
                            [$($mattr)?], [$($mmin)?])
                        {
                            Ok(value) => value,
                            Err(Error::InvalidMandatoryIe { ie, fault: crate::common::IeFault::Missing, .. }) => {
                                missing.push(*ie);
                                <$mtype>::blank()
                            }
                            Err(_) => return None,
                        },
                        false => {
                            missing.push(crate::IeName {
                                message: stringify!($name),
                                field: stringify!($mfield),
                            });
                            <$mtype>::blank()
                        }
                    };
                )*
                match missing.is_empty() {
                    true => None,
                    false => Some((Self::new( $($mfield),* ), missing)),
                }
            }
        }

        impl crate::common::AnyBody for $name<'_> {
            fn show(&self, f: &mut core::fmt::Formatter<'_>, carried: bool) -> core::fmt::Result {
                f.write_str(stringify!($name))?;
                #[allow(unused_mut)]
                let mut items = crate::common::display::Items::new(f, carried);
                $( items.ie(crate::common::names::name!(stringify!($mfield)), &self.$mfield)?; )*
                $(
                    if let Some(ie) = &self.$ofield {
                        items.ie(crate::common::names::name!(stringify!($ofield)), ie)?;
                    }
                )*
                if !self.unknown_ies.is_empty() {
                    items.ignored(&self.optional_part().ignored())?;
                }
                items.end()
            }
            fn unknown_ies(&self) -> &UnknownIes {
                &self.unknown_ies
            }
            fn ie_order(&self) -> &crate::common::IeOrder {
                &self.optional_ie_order
            }
            fn ie_order_findings(&self) -> Vec<crate::common::ValidationError> {
                Self::ie_order_findings(self)
            }
            #[cfg(feature = "tree")]
            #[allow(unused_variables, unused_mut, unused_assignments)]
            fn ies(&self, scope: crate::common::message_tree::Scope, visit: &mut crate::common::message_tree::Visit<'_>) {
                #[allow(unused_imports)]
                use crate::common::message_tree::{DecodedProbe, Field, ViaDecoded, ViaNoDecoded};
                let printed = Self::PRINTED_FIELDS;
                let mut place = 0;
                $(
                    visit(Field {
                        name: stringify!($mfield),
                        printed: printed[place],
                        octets: &self.$mfield.value,
                        ie: (&DecodedProbe(&self.$mfield)).decoded_ie(),
                        optional: false,
                        scope,
                    });
                    place += 1;
                )*
                $(
                    if let Some(ie) = &self.$ofield {
                        visit(Field {
                            name: stringify!($ofield),
                            printed: printed[place],
                            octets: &ie.value,
                            ie: (&DecodedProbe(ie)).decoded_ie(),
                            optional: true,
                            scope,
                        });
                    }
                    place += 1;
                )*
            }
            #[cfg(feature = "tree")]
            #[allow(unused_variables, unused_mut, unused_assignments)]
            fn absent(&self, visit: &mut dyn FnMut(&'static str, usize)) {
                let printed = Self::PRINTED_FIELDS;
                let mut place = 0;
                $(
                    let _ = stringify!($mfield);
                    place += 1;
                )*
                $(
                    if self.$ofield.is_none() {
                        visit(printed[place], place);
                    }
                    place += 1;
                )*
            }
            #[cfg(feature = "tree")]
            #[allow(unused_variables, unused_mut, unused_assignments)]
            fn present(&self, visit: &mut dyn FnMut(&'static str)) {
                let printed = Self::PRINTED_FIELDS;
                let mut place = 0;
                $(
                    let _ = stringify!($mfield);
                    visit(printed[place]);
                    place += 1;
                )*
                $(
                    if self.$ofield.is_some() {
                        visit(printed[place]);
                    }
                    place += 1;
                )*
            }
            #[cfg(feature = "tree")]
            fn kept(&self) -> (UnknownIes, crate::common::IeOrder) {
                self.optional_part().kept()
            }
            #[cfg(feature = "tree")]
            fn set_kept(&mut self, kept: (UnknownIes, crate::common::IeOrder)) {
                (self.unknown_ies, self.optional_ie_order) = kept;
            }
            #[cfg(feature = "tree")]
            fn read_raw_ies(&mut self, mut raw: &[u8]) -> Result<()> {
                self.optional_ie_order = self.optional_part().named_order();
                self.unknown_ies = UnknownIes::new();
                match crate::common::Keeping::decode_optional_ies::<oxirush_utils::fields::Copying>(
                    self, &mut raw, crate::common::DecodeOptions::STRICT,
                ) {
                    // A tree can deliberately write an unknown IE without
                    // its last octets. Decoding the wire still refuses it.
                    Err(crate::common::Error::UnknownIeCutShort { .. }) => {
                        self.unknown_ies.push_raw(raw);
                        self.optional_ie_order.push(crate::common::Placed::Unknown);
                        Ok(())
                    }
                    result => result,
                }
            }
            #[cfg(feature = "tree")]
            #[allow(unused_variables, unused_mut, unused_assignments)]
            fn encode_mandatory(&self, buffer: &mut Vec<u8>, count: usize) -> Result<()> {
                let mut place = 0;
                $(
                    if place == count {
                        return nas_message!(@end_before $mfield $(, $mattr)?);
                    }
                    nas_message!(@encode_mand buffer, self, $mfield $(, $mattr)?);
                    place += 1;
                )*
                Ok(())
            }
            #[cfg(feature = "tree")]
            fn refused_ie(&self) -> Option<&'static str> {
                #[allow(unused_imports)]
                use crate::common::Encodes;
                $(
                    if !nas_message!(@encodes &self.$mfield $(, $mattr)?) {
                        return Some(crate::common::names::name!(stringify!($mfield)));
                    }
                )*
                $(
                    if self.$ofield.as_ref().is_some_and(|ie| !nas_message!(@encodes ie $(, $oattr)?)) {
                        return Some(crate::common::names::name!(stringify!($ofield)));
                    }
                )*
                None
            }
            #[cfg(feature = "tree")]
            #[allow(unused_variables, unused_mut, unused_assignments)]
            fn slot(&mut self, name: &str) -> Option<&mut dyn crate::common::message_tree::Slot> {
                let at = Self::PRINTED_FIELDS.iter().position(|printed| *printed == name)?;
                let mut place = 0;
                $(
                    if place == at {
                        return Some(&mut self.$mfield);
                    }
                    place += 1;
                )*
                $(
                    if place == at {
                        return Some(&mut self.$ofield);
                    }
                    place += 1;
                )*
                None
            }
        }

        /// The name of the message, then each IE that it has, by its name, as
        /// its type shows it. The IEs that a receiver ignored follow by their
        /// IEIs: `ignored: [0x5e malformed, 0x6a unknown]`.
        impl core::fmt::Display for $name<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::common::AnyBody::show(self, f, false)
            }
        }

        impl Encode for $name<'_> {
            fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
                $( nas_message!(@encode_mand buffer, self, $mfield $(, $mattr)?); )*
                // The usual message has its IEs in the order of its table
                if self.optional_ie_order.is_empty() && self.unknown_ies.is_empty() {
                    $(
                        if let Some(value) = &self.$ofield {
                            let iei = nas_message!(@canonical_iei $($iei)|+);
                            nas_message!(@encode_opt buffer, value, iei, $ofield $(, $oattr)?);
                        }
                    )*
                    return Ok(());
                }
                #[allow(unused_variables)]
                let known = |buffer: &mut Vec<u8>, iei: u8| -> Result<()> {
                    match iei {
                        $( $($iei)|+ => {
                            if let Some(value) = &self.$ofield {
                                nas_message!(@encode_opt buffer, value, iei, $ofield $(, $oattr)?);
                            }
                        } )*
                        _ => {}
                    }
                    Ok(())
                };
                self.optional_part().encode_into(buffer, &known)
            }

            #[allow(unused_mut)]
            fn encoded_len(&self) -> usize {
                let mut length = 0;
                $( length += nas_message!(@len_mand self, $mfield $(, $mattr)?); )*
                $(
                    if let Some(value) = &self.$ofield {
                        length += nas_message!(@len_opt value $(, $oattr)?);
                    }
                )*
                if !self.unknown_ies.is_empty() {
                    length += self.optional_part().kept_len();
                }
                length
            }

            #[allow(unused_mut)]
            fn encoded_capacity(&self) -> usize {
                // The optional IEs of a length of one octet, each at its longest,
                // up to 128 octets in all
                const SHORT: usize = {
                    let all = 0 $( + nas_message!(@short $($($omax)+)?) )*;
                    if all < 128 { all } else { 128 }
                };
                let mut length = SHORT;
                $( length += nas_message!(@len_mand self, $mfield $(, $mattr)?); )*
                $(
                    if nas_message!(@long $($($omax)+)?) && let Some(value) = &self.$ofield {
                        length += nas_message!(@len_opt value $(, $oattr)?);
                    }
                )*
                length + self.unknown_ies.iter().map(|ie| 1 + ie.data.len()).sum::<usize>()
            }
        }

        impl<'a> crate::common::Keeping<'a> for $name<'a> {
            // A message without IEs uses none of its arguments.
            #[allow(unused_variables)]
            fn decode_mandatory_ies<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
                faults: crate::common::Faults<'_, '_>,
            ) -> Result<Self> {
                #[allow(unused_imports)]
                use crate::common::Reader;
                $(
                    let $mfield = nas_message!(@mandatory buffer, faults, $name, $mfield, $mtype,
                        [$($mattr)?], [$($mmin)?])?;
                )*
                Ok(Self::new( $($mfield),* ))
            }

            fn decode_optional_ies<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                &mut self,
                buffer: &mut &'i [u8],
                options: crate::common::DecodeOptions,
            ) -> Result<()> {
                #[allow(unused_imports)]
                use crate::common::Reader;
                let mut unknown_ies = UnknownIes::new();
                let mut order = core::mem::take(&mut self.optional_ie_order);
                // A value the receiver does not accept is treated as not
                // present, and its IE is kept with the unknown IEs.
                #[allow(unused_variables)]
                let mut known = |iei: u8, probe: &mut &'i [u8], first: bool| {
                    // The closure holds the message, not each of its fields.
                    let message = &mut *self;
                    let before = probe.len();
                    match iei {
                        $( $($iei)|+ => {
                            let value: $otype = nas_message!(@decode_opt probe, $otype $(, $oattr)?);
                            let kept = first
                                && nas_message!(@receivable &value, $ofield)
                                $(&& before - probe.len() >= $omin)?;
                            if kept {
                                message.$ofield = Some(value);
                            }
                            Ok(kept)
                        } )*
                        _ => Ok(false),
                    }
                };
                let result = crate::common::decode_optional_ies(
                    buffer,
                    Self::OPTIONAL_IEIS,
                    Self::OPTIONAL_IEI_INDEX,
                    UNKNOWN_TLVE_START,
                    options,
                    &mut unknown_ies,
                    &mut order,
                    &mut known,
                );
                // Keep the parsed prefix even if a final raw IE was cut short.
                if !order.is_empty() {
                    self.unknown_ies = unknown_ies;
                    self.optional_ie_order = order;
                }
                result
            }
        }

        impl<'a> Decode<'a> for $name<'a> {
            fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
            ) -> Result<Self> {
                crate::common::decode_keeping::<Self, M>(buffer, &mut crate::common::Reading::strict())
            }

            fn decode_lenient_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                buffer: &mut &'i [u8],
                faults: &mut Vec<Error>,
            ) -> Result<Self> {
                crate::common::decode_keeping::<Self, M>(buffer, &mut crate::common::Reading::keeping(faults, crate::common::DecodeOptions::STRICT))
            }
        }
    };

    (@canonical_iei $first:literal $(| $rest:literal)*) => {
        $first
    };

    // A mandatory IE from the front of the buffer, as `decode_mandatory_ie`
    // reads it: the attribute of its half octet and its least length, if any.
    (@mandatory $buffer:ident, $faults:ident, $name:ident, $mfield:ident, $mtype:ty,
        [$($mattr:ident)?], [$($mmin:expr)?]) => {
        crate::common::decode_mandatory_ie(
            $buffer,
            &crate::IeName {
                message: stringify!($name),
                field: stringify!($mfield),
            },
            nas_message!(@min $($mmin)?),
            |buffer| Ok(nas_message!(@decode_mand buffer, $mtype $(, $mattr)?)),
            |value: &$mtype| nas_message!(@receivable value, $mfield),
            |value: &$mtype| nas_message!(@reason value, $mfield),
            $faults,
        )
    };

    // The length of an IE in words. A macro cannot compare two numbers: an exact
    // length has a row of its own.
    (@octets 1, 1) => { "1 octet" };
    (@octets 2, 2) => { "2 octets" };
    (@octets 3, 3) => { "3 octets" };
    (@octets 4, 4) => { "4 octets" };
    (@octets 5, 5) => { "5 octets" };
    (@octets 6, 6) => { "6 octets" };
    (@octets 7, 7) => { "7 octets" };
    (@octets 8, 8) => { "8 octets" };
    (@octets 9, 9) => { "9 octets" };
    (@octets 10, 10) => { "10 octets" };
    (@octets 11, 11) => { "11 octets" };
    (@octets 12, 12) => { "12 octets" };
    (@octets 13, 13) => { "13 octets" };
    (@octets 14, 14) => { "14 octets" };
    (@octets 16, 16) => { "16 octets" };
    (@octets 17, 17) => { "17 octets" };
    (@octets 18, 18) => { "18 octets" };
    (@octets 20, 20) => { "20 octets" };
    (@octets $min:tt, usize::MAX) => { concat!("at least ", stringify!($min), " octets") };
    (@octets $min:tt, $max:tt) => {
        concat!(stringify!($min), " to ", stringify!($max), " octets")
    };
    // Minimum whole-IE length a receiver enforces: that of `wire_len`, if any.
    (@min) => { 0 };
    (@min $min:expr) => { $min };

    // Whether the message encodes the IE. One that has a half octet has four
    // bits.
    (@encodes $ie:expr) => { Encodes::encodes($ie) };
    (@encodes $ie:expr, $half:ident) => { $ie.value <= 0x0f };

    // The length of an IE in the message, its IEI included, where the table
    // of the message gives it.
    (@least) => { None };
    (@least {wire_len $min:expr, $max:expr}) => { Some(stringify!($min)) };
    (@length) => { None };
    (@length {wire_len $min:expr, $max:expr}) => { Some(($min, $max)) };
    // Whether a receiver accepts the decoded value of `$field`: its type's
    // syntax and minimum-length checks, for the types that have them.
    (@reason $value:expr, $field:ident) => {
        crate::common::IeRules::receiver_check($value, stringify!($field)).err().flatten()
    };
    (@receivable $value:expr, $field:ident) => {
        crate::common::IeRules::receiver_check($value, stringify!($field)).is_ok()
            && crate::common::IeRules::receiver_length_ok($value)
    };

    // ── Internal encode rules ──────────────────────────────────────────────

    // What @encode_opt and @encode_mand write.
    (@len_opt $value:ident) => { 1 + $value.encoded_len() };
    (@len_opt $value:ident, tv1) => {{ let _ = $value; 1 }};
    (@len_mand $self:ident, $field:ident, low_half_first) => { 1 };
    (@len_mand $self:ident, $field:ident, high_half_last) => { 0 };
    (@len_mand $self:ident, $field:ident) => { $self.$field.encoded_len() };
    // An optional IE whose table gives it at most 257 octets, a length of one
    // octet: its longest, which encoded_capacity counts without reading it.
    (@short $max:expr) => { if $max <= 257 { $max } else { 0 } };
    (@short) => { 0 };
    (@long $max:expr) => { $max > 257 };
    (@long) => { true };

    // An optional IE of type 3, 4 or 6: its IEI, then the IE as its type
    // encodes it.
    (@encode_opt $buf:ident, $value:ident, $iei:expr, $field:ident) => {
        $buf.push($iei);
        $value.encode_into($buf)?;
    };

    // An optional IE of type 1: the IEI in bits 8 to 5 and the value in
    // bits 4 to 1 of one octet.
    (@encode_opt $buf:ident, $value:ident, $iei:expr, $field:ident, tv1) => {
        if $value.value > 0x0f {
            return Err(crate::common::wide_half_octet(
                $value.value,
                crate::common::names::name!(stringify!($field)),
            ));
        }
        $buf.push($iei | $value.value);
    };

    // Mandatory half octets share one octet; the first field writes it and
    // the second adds its bits. TS 24.301 and TS 24.501 chapter 8 list the
    // half octet of bits 4 to 1 first.
    (@encode_mand $buf:ident, $self:ident, $field:ident, low_half_first) => {
        if $self.$field.value > 0x0f {
            return Err(crate::common::wide_half_octet(
                $self.$field.value,
                crate::common::names::name!(stringify!($field)),
            ));
        }
        $buf.push($self.$field.value);
    };
    (@encode_mand $buf:ident, $self:ident, $field:ident, high_half_last) => {
        if $self.$field.value > 0x0f {
            return Err(crate::common::wide_half_octet(
                $self.$field.value,
                crate::common::names::name!(stringify!($field)),
            ));
        }
        if let Some(octet) = $buf.last_mut() {
            *octet |= $self.$field.value << 4;
        }
    };
    (@encode_mand $buf:ident, $self:ident, $field:ident) => {
        $self.$field.encode_into($buf)?;
    };

    // A message ends before a mandatory IE where an octet ends: not before
    // the half octet of bits 8 to 5, which shares its octet with the one
    // before it.
    (@end_before $field:ident, high_half_last) => {
        Err(Error::EncodingError(format!(
            "a message cannot end before `{}`, which shares an octet with the IE before it",
            crate::common::names::name!(stringify!($field))
        )))
    };
    (@end_before $field:ident $(, $attr:ident)?) => {
        Ok(())
    };

    // ── Internal decode rules ──────────────────────────────────────────────

    // The first field of an octet of two half octets reads it and leaves it
    // to the second.
    (@decode_mand $buf:ident, $ty:ty, low_half_first) => {
        <$ty>::new($buf.first().ok_or_else(crate::common::too_short)? & 0x0F)
    };
    (@decode_mand $buf:ident, $ty:ty, high_half_last) => {
        <$ty>::new($buf.take(1)?[0] >> 4)
    };
    (@decode_mand $buf:ident, $ty:ty) => {
        <$ty as Decode<'a>>::decode_from_with::<M>($buf)?
    };

    // An optional IE is decoded where its IEI was read, which is still there.
    (@decode_opt $buf:ident, $ty:ty) => {{
        $buf.advance(1);
        <$ty as Decode<'a>>::decode_from_with::<M>($buf)?
    }};
    (@decode_opt $buf:ident, $ty:ty, tv1) => {
        <$ty>::new($buf.get_u8() & 0x0F)
    };
}

/// Define a NAS message with no known fields while preserving unknown IEs.
macro_rules! nas_message_empty {
    ($(#[$meta:meta])* $name:ident) => {
        nas_message! {
            $(#[$meta])*
            pub struct $name {
                mandatory {}
                optional {}
            }
        }
    };
}

/// The messages of a sublayer, from the table of their types: each type with
/// its code and the struct of its message.
///
/// The macro writes the enum of the messages, each in a box, and the enum of
/// the types, with `Unknown` for another code. It also writes the conversions
/// between them, the function that decodes the struct of a type, and
/// [`MessageBody`](crate::MessageBody) for each struct: `of Message::Gmm` is the variant that
/// has the enum after its header.
///
/// A type that several messages share follows the table: its code, the function
/// that decodes one of its messages, and those messages.
macro_rules! nas_messages {
    (
        $(#[$message_meta:meta])*
        $vis:vis enum $message:ident of $pdu:ident::$sublayer:ident;
        $(#[$type_meta:meta])*
        $type_vis:vis enum $kind:ident;
        {
            $($(#[$vmeta:meta])* $variant:ident = $code:literal => $body:ident),+ $(,)?
        }
        $(
            $(#[$smeta:meta])*
            $shared:ident = $scode:literal by $decoder:ident {
                $($(#[$svmeta:meta])* $svariant:ident => $sbody:ident),+ $(,)?
            }
        )*
    ) => {
        $(#[$message_meta])*
        #[non_exhaustive]
        #[derive(Debug, Clone, PartialEq)]
        #[allow(clippy::large_enum_variant)]
        $vis enum $message<'a> {
            $($(#[$vmeta])* $variant(Box<$body<'a>>),)+
            $($($(#[$svmeta])* $svariant(Box<$sbody<'a>>),)+)*
        }

        pastey::paste! {
            #[doc = concat!("A [`", stringify!($message), "`] that borrows nothing. See `into_owned`.")]
            $vis type [<Owned $message>] = $message<'static>;
        }

        impl $message<'_> {
            crate::common::check_method!();

            /// Copies the octets that the message borrows, so that you can keep
            /// it.
            pub fn into_owned(self) -> $message<'static> {
                match self {
                    $(Self::$variant(message) => $message::$variant(Box::new(message.into_owned())),)+
                    $($(Self::$svariant(message) => $message::$svariant(Box::new(message.into_owned())),)+)*
                }
            }
        }

        impl oxirush_utils::fields::IntoOwned for $message<'_> {
            type Owned = $message<'static>;
            fn into_owned(self) -> $message<'static> {
                $message::into_owned(self)
            }
        }

        $(#[$type_meta])*
        #[non_exhaustive]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        $type_vis enum $kind {
            $($(#[$vmeta])* $variant,)+
            $($(#[$smeta])* $shared,)*
            /// A message type this codec does not define, with its code.
            Unknown(u8),
        }

        impl $kind {
            /// The types of the table, then those that several messages share.
            #[cfg(feature = "tree")]
            pub(crate) const ALL: &[Self] = &[$(Self::$variant,)+ $(Self::$shared,)*];

            /// The names of the types of [`Self::ALL`], in its order.
            #[cfg(feature = "tree")]
            pub(crate) const NAMES: &[&str] = &[
                $(crate::common::names::name!(stringify!($variant)),)+
                $(crate::common::names::name!(stringify!($shared)),)*
            ];
        }

        impl From<u8> for $kind {
            fn from(code: u8) -> Self {
                match code {
                    $($code => Self::$variant,)+
                    $($scode => Self::$shared,)*
                    _ => Self::Unknown(code),
                }
            }
        }

        impl From<$kind> for u8 {
            fn from(kind: $kind) -> u8 {
                match kind {
                    $($kind::$variant => $code,)+
                    $($kind::$shared => $scode,)*
                    $kind::Unknown(code) => code,
                }
            }
        }

        $(
            impl<'a> From<$body<'a>> for $message<'a> {
                fn from(message: $body<'a>) -> Self {
                    Self::$variant(Box::new(message))
                }
            }
        )+
        $($(
            impl<'a> From<$sbody<'a>> for $message<'a> {
                fn from(message: $sbody<'a>) -> Self {
                    Self::$svariant(Box::new(message))
                }
            }
        )+)*

        $(
            impl<'a> $crate::MessageBody for $body<'a> {
                type Message = $pdu<'a>;
                type MessageType = $kind;
                const MESSAGE_TYPE: $kind = $kind::$variant;
                const NAME: &'static str = stringify!($body);

                fn __of(message: &Self::Message) -> Option<&Self> {
                    match message {
                        $pdu::$sublayer(_, $message::$variant(body)) => Some(body),
                        _ => None,
                    }
                }

                fn __of_mut(message: &mut Self::Message) -> Option<&mut Self> {
                    match message {
                        $pdu::$sublayer(_, $message::$variant(body)) => Some(body),
                        _ => None,
                    }
                }
            }
        )+
        $($(
            impl<'a> $crate::MessageBody for $sbody<'a> {
                type Message = $pdu<'a>;
                type MessageType = $kind;
                const MESSAGE_TYPE: $kind = $kind::$shared;
                const NAME: &'static str = stringify!($sbody);

                fn __of(message: &Self::Message) -> Option<&Self> {
                    match message {
                        $pdu::$sublayer(_, $message::$svariant(body)) => Some(body),
                        _ => None,
                    }
                }

                fn __of_mut(message: &mut Self::Message) -> Option<&mut Self> {
                    match message {
                        $pdu::$sublayer(_, $message::$svariant(body)) => Some(body),
                        _ => None,
                    }
                }
            }
        )+)*

        /// Formats the message: its name and its IEs.
        impl core::fmt::Display for $message<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                self.any_body().show(f, false)
            }
        }

        /// Formats the name of the type.
        impl core::fmt::Display for $kind {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{self:?}")
            }
        }

        impl<'a> $message<'a> {
            /// Returns the type of the message.
            pub fn message_type(&self) -> $kind {
                match self {
                    $(Self::$variant(_) => $kind::$variant,)+
                    $($(Self::$svariant(_) => $kind::$shared,)+)*
                }
            }

            /// Returns the names of the IEs of the message, as its tree has
            /// them, in the order of the message table.
            ///
            /// The IEs in `unknown_ies` are not in the list.
            #[cfg(feature = "tree")]
            pub fn present_ies(&self) -> Vec<&'static str> {
                let mut names = Vec::new();
                self.any_body().present(&mut |name| names.push(name));
                names
            }

            /// The name of the struct of the message.
            pub(crate) fn name(&self) -> &'static str {
                match self {
                    $(Self::$variant(_) => stringify!($body),)+
                    $($(Self::$svariant(_) => stringify!($sbody),)+)*
                }
            }

            /// The message struct of the variant.
            pub(crate) fn any_body(&self) -> &dyn $crate::common::AnyBody {
                match self {
                    $(Self::$variant(message) => &**message,)+
                    $($(Self::$svariant(message) => &**message,)+)*
                }
            }

            /// The types of the table and of the messages that share one, with
            /// their codes, and the optional IEs of each message: what the
            /// fuzz dictionaries are written from.
            #[cfg(all(test, feature = "tree"))]
            pub(crate) const DICTIONARY: (&'static [(&'static str, u8)], &'static [&'static [(&'static [&'static str], &'static str, &'static str, Option<&'static str>)]]) = (
                &[$((stringify!($variant), $code),)+ $((stringify!($shared), $scode),)*],
                &[$(<$body<'static>>::DICTIONARY_IES,)+ $($(<$sbody<'static>>::DICTIONARY_IES,)+)*],
            );

            /// The variants, as the code writes them.
            #[cfg(feature = "tree")]
            const VARIANTS: &'static [&'static str] = &[$(stringify!($variant),)+ $($(stringify!($svariant),)+)*];

            /// The variants, as a tree prints them.
            #[cfg(feature = "tree")]
            const PRINTED: &'static [&'static str] = &[
                $($crate::common::names::name!(stringify!($variant)),)+
                $($($crate::common::names::name!(stringify!($svariant)),)+)*
            ];

            /// The message of the variant that `kind` names, as the code or a
            /// tree writes it, as a tree that describes it alone starts from
            /// ([`blank_message`](Self::blank_message)).
            #[cfg(feature = "tree")]
            #[allow(unused_assignments)]
            pub(crate) fn blank_named(kind: &str) -> Option<Self> {
                let at = $crate::common::readable::index_of(Self::VARIANTS, Self::PRINTED, kind)?;
                let mut place = 0;
                $(
                    if place == at {
                        return Some(Self::$variant(Box::new(<$body>::blank_message())));
                    }
                    place += 1;
                )+
                $($(
                    if place == at {
                        return Some(Self::$svariant(Box::new(<$sbody>::blank_message())));
                    }
                    place += 1;
                )+)*
                None
            }

            /// The rows of the table of the message of the variant that `kind`
            /// names, mandatory ones first.
            #[cfg(feature = "tree")]
            pub(crate) fn ies_named(kind: &str) -> Option<&'static [crate::IeRow]> {
                const IES: &[&[crate::IeRow]] = &[
                    $(<$body<'static>>::IES,)+ $($(<$sbody<'static>>::IES,)+)*
                ];
                let at = $crate::common::readable::index_of(Self::VARIANTS, Self::PRINTED, kind)?;
                Some(IES[at])
            }

            /// The names of the IEs of the message of the variant that `kind`
            /// names, as a tree prints them, mandatory ones first.
            #[cfg(feature = "tree")]
            pub(crate) fn fields_named(kind: &str) -> Option<&'static [&'static str]> {
                const FIELDS: &[&[&str]] = &[
                    $(<$body<'static>>::PRINTED_FIELDS,)+ $($(<$sbody<'static>>::PRINTED_FIELDS,)+)*
                ];
                let at = $crate::common::readable::index_of(Self::VARIANTS, Self::PRINTED, kind)?;
                Some(FIELDS[at])
            }

            /// The message struct of the variant, to change it.
            #[cfg(feature = "tree")]
            pub(crate) fn any_body_mut(&mut self) -> &mut dyn $crate::common::AnyBody {
                match self {
                    $(Self::$variant(message) => &mut **message,)+
                    $($(Self::$svariant(message) => &mut **message,)+)*
                }
            }

            /// The message of the type `kind` of `buffer`, where it ends
            /// before a mandatory IE: its message with a blank IE in the
            /// place of each that it ends before, and those IEs. A type that
            /// several messages share has none: its direction tells which
            /// message it is, and the caller reads that one.
            #[cfg(feature = "tree")]
            pub(crate) fn decode_incomplete<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                kind: $kind,
                buffer: &mut &'i [u8],
                faults: $crate::common::Faults<'_, '_>,
            ) -> Option<(Self, Vec<$crate::common::IeName>)> {
                match kind {
                    $($kind::$variant => <$body>::decode_incomplete::<M>(buffer, faults)
                        .map(|(message, missing)| (Self::$variant(Box::new(message)), missing)),)+
                    $($kind::$shared => None,)*
                    $kind::Unknown(_) => None,
                }
            }

            /// The message of the type `kind` from the front of `buffer`,
            /// decoded strictly or keeping the faults of its mandatory IEs.
            pub(crate) fn decode_keeping<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                kind: $kind,
                buffer: &mut &'i [u8],
                faults: $crate::common::Faults<'_, '_>,
            ) -> $crate::common::Result<Self> {
                match kind {
                    $($kind::$variant => $crate::common::decode_boxed::<$body<'a>, M>(buffer, faults)
                        .map(Self::$variant),)+
                    $($kind::$shared => $decoder::<M>(buffer, faults),)*
                    $kind::Unknown(code) => Err($crate::common::Error::UnknownMessageType(code)),
                }
            }
        }

        #[cfg(feature = "tree")]
        $crate::common::readable::readable!(enum $kind { $($variant,)+ $($shared,)* Unknown(u8) });
        #[cfg(feature = "tree")]
        $crate::common::readable::serde_by_readable!($kind);
    };
}

/// The methods of `Message` that return the struct of a message by its type. `body_name()` of
/// `Message` is what an error calls the message.
macro_rules! body_methods {
    ($(#[$example:meta])*) => {
        /// Returns the body of the message, if it is a `T`.
        ///
        $(#[$example])*
        ///
        /// # Errors
        ///
        /// It is another message. A message with a security header is one too. To read it
        /// without a check of its MAC, call [`innermost`](Self::innermost) first.
        pub fn body<T>(&self) -> core::result::Result<&T, $crate::WrongMessage>
        where
            T: $crate::MessageBody<Message = Self>,
        {
            T::__of(self).ok_or($crate::WrongMessage {
                expected: T::NAME,
                found: Some(self.body_name()),
            })
        }

        /// Returns the body of the message, if it is a `T`, to change it.
        ///
        /// # Errors
        ///
        /// The same as for [`body`](Self::body).
        pub fn body_mut<T>(&mut self) -> core::result::Result<&mut T, $crate::WrongMessage>
        where
            T: $crate::MessageBody<Message = Self>,
        {
            let found = Some(self.body_name());
            T::__of_mut(self).ok_or($crate::WrongMessage {
                expected: T::NAME,
                found,
            })
        }
    };
}

pub(crate) use {
    body_methods, nas_message, nas_message_empty, nas_message_impl_default, nas_messages,
};
