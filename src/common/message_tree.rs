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

//! The tree of a message: its header, and each IE by the name of the
//! specification. An IE has its value, or its `octets` in hexadecimal if the
//! value does not write the IE back.

use crate::common::readable::{self, letters, letters_of, same_name};
use crate::common::refusal::Refusal;
use crate::common::ts24008::{Pco, PcoEntry};
use crate::common::{Direction, Encode, Error, Plmn, ValueError, within};
use crate::nas_5gs::{
    GsmCauseValue, QosFlowDescription, QosFlowDescriptions, QosRule, QosRules, SNssai,
    SNssaiContents, SessionAmbr,
};
use crate::prelude::*;
use alloc::borrow::Cow;
use core::any::Any;
use core::net::{Ipv4Addr, Ipv6Addr};
use oxirush_utils::identity::{EpsBearerId, Rates};
use oxirush_utils::tree::{self, ErrorKind, Map, Value};
use readable::Readable;

/// An IE type whose octets have a value: what its typed accessors return,
/// in the readable form of [`readable`].
pub(crate) trait Decoded: Readable + Valued + Clone + PartialEq {
    /// What the value of the IE takes, as [`with_decoded`](Self::with_decoded)
    /// reads it.
    const VALUE_TAKES: &'static tree::Takes;

    /// The value of the octets in `scope`; `None` when they have none. The
    /// value of a container is the tree of its message.
    fn decoded(&self, scope: Scope) -> Option<Value>;

    /// This IE with the octets of `value`, in `scope`. The IE that comes
    /// back decodes to `value`: what an IE cannot carry is an error.
    fn with_decoded(&self, value: &Value, scope: Scope) -> Result<Self, Refusal>;

    /// The IE without octets yet, as a message that is written alone has it
    /// before its value is written.
    fn unwritten() -> Self;

    /// The IE that stands for all IEs that mean the same as this one. It is the
    /// IE itself if its value decides its octets.
    ///
    /// If the value leaves some octets open, such as the unit of a timer, it is
    /// the form that the encoder writes. A tree shows the value of an IE that
    /// its value writes back to this form, and the octets of any other.
    fn meant(&self, _scope: Scope) -> Self {
        self.clone()
    }

    /// The value of the IE where it writes the IE back alone, as
    /// [`Ie::written_back`] says of it; `None` where the IE has its octets.
    fn shown_value(&self, scope: Scope) -> Option<Value> {
        let value = self.decoded(scope)?;
        let written = Self::unwritten().with_decoded(&value, scope).ok()?;
        (written.meant(scope) == self.meant(scope)).then_some(value)
    }

    /// The octets of the IE that `names` names in the message that this IE
    /// carries ([`ie_octets`]); `None` for an IE that carries no message.
    fn octets_inside(&self, _names: &[String], _scope: Scope) -> Option<Found> {
        None
    }

    /// What the tests compare with what Wireshark reads of the IE: its
    /// value, and for a container the reading of its message.
    #[cfg(test)]
    fn reading(&self, scope: Scope) -> Option<Value> {
        self.decoded(scope)
    }
}

/// Reads the value of an IE of the type `T` with `read`. If the IE can hold a
/// secret, the error does not show what is written. A container reads the tree
/// of its message, whose IEs hide their own.
fn hiding<T: Decoded, V>(read: impl FnOnce() -> V) -> V {
    let message = matches!(T::VALUE_TAKES, tree::Takes::Message);
    readable::hiding(T::SECRET && !message, read)
}

/// An IE of a message, as a tree shows it, in the [`Scope`] of the message.
pub(crate) trait Ie {
    /// The value of the IE; `None` when its octets have none.
    fn value(&self, scope: Scope) -> Option<Value>;

    /// The IE with the octets of `value`, of the type of the field of the
    /// message that holds this one ([`Slot::put`]).
    fn encoded_ie(&self, value: &Value, scope: Scope) -> Result<Box<dyn Any>, Refusal>;

    /// The value of the octets of the IE that `value` writes.
    #[cfg(test)]
    fn encoded_value(&self, value: &Value, scope: Scope) -> Result<Option<Value>, Refusal>;

    /// Whether `value` writes this IE back: the IE that it writes alone,
    /// without octets before it, means what this one means.
    fn written_back(&self, value: &Value, scope: Scope) -> bool;

    /// The value of the IE where it writes the IE back; `None` where the IE
    /// has its octets.
    fn shown_value(&self, scope: Scope) -> Option<Value> {
        let value = self.value(scope)?;
        self.written_back(&value, scope).then_some(value)
    }

    /// The IE that stands for all those that mean what this one means,
    /// when it is another than this one.
    fn meant(&self, scope: Scope) -> Option<Box<dyn Any>>;

    /// The octets of the IE that `names` names in the message that this IE
    /// carries; `None` for an IE that carries no message.
    fn octets_inside(&self, names: &[String], scope: Scope) -> Option<Found>;

    /// [`Decoded::reading`].
    #[cfg(test)]
    fn reading(&self, scope: Scope) -> Option<Value>;
}

impl<T: Decoded> Ie for T {
    fn value(&self, scope: Scope) -> Option<Value> {
        self.decoded(scope)
    }

    fn encoded_ie(&self, value: &Value, scope: Scope) -> Result<Box<dyn Any>, Refusal> {
        Ok(Box::new(
            hiding::<T, _>(|| self.with_decoded(value, scope))?.kept(),
        ))
    }

    #[cfg(test)]
    fn encoded_value(&self, value: &Value, scope: Scope) -> Result<Option<Value>, Refusal> {
        Ok(self.with_decoded(value, scope)?.decoded(scope))
    }

    fn written_back(&self, value: &Value, scope: Scope) -> bool {
        let written = T::unwritten().with_decoded(value, scope);
        written.is_ok_and(|written| written.meant(scope) == Decoded::meant(self, scope))
    }

    fn shown_value(&self, scope: Scope) -> Option<Value> {
        Decoded::shown_value(self, scope)
    }

    fn meant(&self, scope: Scope) -> Option<Box<dyn Any>> {
        let meant = Decoded::meant(self, scope);
        (meant != *self).then(|| Box::new(meant.kept()) as Box<dyn Any>)
    }

    fn octets_inside(&self, names: &[String], scope: Scope) -> Option<Found> {
        Decoded::octets_inside(self, names, scope)
    }

    #[cfg(test)]
    fn reading(&self, scope: Scope) -> Option<Value> {
        Decoded::reading(self, scope)
    }
}

/// Probe that yields a field as an [`Ie`] with a value when its type
/// implements [`Decoded`] and `None` otherwise (autoref specialization over
/// concrete types).
pub(crate) struct DecodedProbe<'a, T>(pub &'a T);

/// Selected for a field type that implements [`Decoded`].
pub(crate) trait ViaDecoded<'a> {
    fn decoded_ie(&self) -> Option<&'a dyn Ie>;
}

impl<'a, T: Decoded> ViaDecoded<'a> for DecodedProbe<'a, T> {
    fn decoded_ie(&self) -> Option<&'a dyn Ie> {
        Some(self.0)
    }
}

/// Fallback for a field type whose octets have no value.
pub(crate) trait ViaNoDecoded<'a> {
    fn decoded_ie(&self) -> Option<&'a dyn Ie>;
}

impl<'a, T> ViaNoDecoded<'a> for &DecodedProbe<'a, T> {
    fn decoded_ie(&self) -> Option<&'a dyn Ie> {
        None
    }
}

/// Probe that yields how an IE of the type `T` is written from its value,
/// when `T` implements [`Decoded`], and `None` otherwise.
pub(crate) struct WrittenProbe<T>(pub core::marker::PhantomData<T>);

/// How the IE that a value writes is made.
pub(crate) type Writer<T> = fn(&Value) -> Result<T, Refusal>;

/// Selected for an IE type that implements [`Decoded`].
pub(crate) trait ViaWritten<T> {
    fn writer(&self) -> Option<Writer<T>>;
}

impl<T: Decoded> ViaWritten<T> for WrittenProbe<T> {
    fn writer(&self) -> Option<Writer<T>> {
        Some(|value| hiding::<T, _>(|| T::unwritten().with_decoded(value, Scope::NONE)))
    }
}

/// Fallback for an IE type whose octets have no value.
pub(crate) trait ViaNoWritten<T> {
    fn writer(&self) -> Option<Writer<T>>;
}

impl<T> ViaNoWritten<T> for &WrittenProbe<T> {
    fn writer(&self) -> Option<Writer<T>> {
        None
    }
}

/// The tree of an IE alone, `ie` where its type has a value, whose value
/// field is `octets`: its value where that writes it back, or else its
/// octets.
pub(crate) fn ie_shown(ie: Option<&dyn Ie>, octets: &dyn Shown) -> Value {
    let shown = ie.and_then(|ie| ie.shown_value(Scope::NONE));
    shown.map_or_else(
        || oxirush_utils::tree!({ "octets": octets.hex() }),
        without_absent,
    )
}

/// The IE of the type `T` that the tree `value` of an IE writes: by its
/// `octets`, or by its value with `writer` where the type has one.
pub(crate) fn ie_written<T: Valued>(
    value: &Value,
    writer: Option<Writer<T>>,
) -> Result<T, Refusal> {
    let octets = value.as_object().filter(|value| value.len() == 1);
    if let Some(octets) = octets.and_then(|value| value.get("octets")) {
        let mut ie = T::blank();
        let octets = octets_value(octets, ie.octets().size())?;
        ie.octets().set(&octets);
        return Ok(ie);
    }
    match writer {
        Some(write) => write(value),
        None => Err("expected the `octets` of the IE, whose value cannot be read".into()),
    }
}

/// `Tree` for an IE type, and through it `Serialize` and `Deserialize`.
///
/// The macro writes what the tree of a message shows of the IE, and the octets
/// of the IE in a message. `$blank` is the IE without a value. `$secret` says
/// whether it can hold a key or a password.
macro_rules! ie_tree {
    ($name:ident $(<$life:lifetime>)?, $blank:expr, $secret:literal) => {
        impl$(<$life>)? $crate::common::message_tree::Valued for $name$(<$life>)? {
            const SECRET: bool = $secret;
            type Kept = <Self as oxirush_utils::fields::IntoOwned>::Owned;

            fn blank() -> Self {
                $blank
            }

            fn octets(&mut self) -> &mut dyn $crate::common::message_tree::Shown {
                &mut self.value
            }

            fn kept(self) -> Self::Kept {
                oxirush_utils::fields::IntoOwned::into_owned(self)
            }

            fn from_kept(kept: Self::Kept) -> Self {
                kept
            }
        }

        impl$(<$life>)? oxirush_utils::tree::Tree for $name$(<$life>)? {
            const NAME: &'static str = stringify!($name);

            fn to_tree(&self) -> oxirush_utils::tree::Value {
                #[allow(unused_imports)]
                use $crate::common::message_tree::{DecodedProbe, ViaDecoded, ViaNoDecoded};
                $crate::common::message_tree::ie_shown(
                    (&DecodedProbe(self)).decoded_ie(),
                    &self.value,
                )
            }

            fn from_tree(
                value: &oxirush_utils::tree::Value,
                reading: &mut oxirush_utils::tree::Reading,
            ) -> core::result::Result<Self, oxirush_utils::tree::Refused> {
                #[allow(unused_imports)]
                use $crate::common::message_tree::{ViaNoWritten, ViaWritten, WrittenProbe};
                let writer = (&WrittenProbe::<Self>(core::marker::PhantomData)).writer();
                $crate::common::message_tree::ie_written(value, writer)
                    .map_err(|error| error.record(reading, value))
            }
        }

        oxirush_utils::impl_serde!($name$(<$life>)?);
    };
}

pub(crate) use ie_tree;

/// An IE that a message has, as its tree reads it.
#[derive(Clone, Copy)]
pub(crate) struct Field<'a> {
    /// The name of the field of the message struct.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) name: &'static str,
    /// The name as a tree prints it.
    pub(crate) printed: &'static str,
    /// The value of the IE: its octets.
    pub(crate) octets: &'a dyn Shown,
    /// The IE, if its octets have a value.
    pub(crate) ie: Option<&'a dyn Ie>,
    /// Whether the IE is optional.
    pub(crate) optional: bool,
    /// Where the IE is.
    pub(crate) scope: Scope,
}

/// The `value` field of an IE struct: a number of one or two octets, or
/// octets.
pub(crate) trait Shown {
    /// How many octets a value that is a number has: another size is that
    /// of a string of octets.
    fn size(&self) -> usize;

    /// The octets in hexadecimal.
    fn hex(&self) -> String;

    /// Give the value the octets `octets`, which [`octets_value`] read for
    /// its size.
    fn set(&mut self, octets: &[u8]);
}

impl Shown for u8 {
    fn size(&self) -> usize {
        1
    }

    fn hex(&self) -> String {
        format!("{self:02x}")
    }

    fn set(&mut self, octets: &[u8]) {
        *self = octets[0];
    }
}

impl Shown for u16 {
    fn size(&self) -> usize {
        2
    }

    fn hex(&self) -> String {
        format!("{self:04x}")
    }

    fn set(&mut self, octets: &[u8]) {
        *self = u16::from_be_bytes([octets[0], octets[1]]);
    }
}

impl Shown for Vec<u8> {
    fn size(&self) -> usize {
        usize::MAX
    }

    fn hex(&self) -> String {
        oxirush_utils::tree::hex(self)
    }

    fn set(&mut self, octets: &[u8]) {
        *self = octets.to_vec();
    }
}

impl Shown for crate::common::Octets<'_> {
    fn size(&self) -> usize {
        usize::MAX
    }

    fn hex(&self) -> String {
        oxirush_utils::tree::hex(self)
    }

    fn set(&mut self, octets: &[u8]) {
        *self = crate::common::Octets::from(octets).into_owned();
    }
}

/// The octets that `octets`, in hexadecimal, write in the value of an IE
/// whose value is a number of `size` octets, or octets.
pub(crate) fn octets_value(octets: &Value, size: usize) -> Result<Vec<u8>, Refusal> {
    let written = (octets.as_str())
        .and_then(oxirush_utils::tree::unhex)
        .ok_or_else(|| Refusal::from("expected octets in hexadecimal").at("octets"))?;
    let refused = |why: String| Err(Refusal::from(why).at("octets"));
    match size {
        1 | 2 if written.len() == size => Ok(written),
        1 => refused(format!("expected one octet, found {octets}")),
        2 => refused(format!("expected two octets, found {octets}")),
        _ => Ok(written),
    }
}

/// The octets of `written`, the member `name` of a tree, which has `octets` alone.
pub(crate) fn octets_member(written: &Value, name: &str) -> Result<Vec<u8>, Refusal> {
    let octets = (written.as_object().filter(|written| written.len() == 1))
        .and_then(|written| written.get("octets"));
    let read = match octets {
        Some(octets) => octets_value(octets, 0),
        None => Err("expected `octets` alone".into()),
    };
    read.map_err(|error| error.at(name))
}

/// What visits the IEs that a message has.
pub(crate) type Visit<'a> = dyn FnMut(Field<'_>) + 'a;

/// An IE type, as a message holds it: [`ie_tree`] implements it.
pub(crate) trait Valued: Sized {
    /// Whether the octets can hold a key or a password.
    const SECRET: bool;

    /// The IE that borrows nothing, which a tree writes into a message as a
    /// value of `'static`.
    type Kept: 'static;

    /// The IE without octets.
    fn blank() -> Self;

    /// The value field of the IE.
    fn octets(&mut self) -> &mut dyn Shown;

    /// The IE, which borrows nothing.
    fn kept(self) -> Self::Kept;

    /// The IE of `kept`.
    fn from_kept(kept: Self::Kept) -> Self;
}

/// A field of a message struct that a tree writes: a mandatory IE, or an
/// optional one that the message may not have.
pub(crate) trait Slot {
    /// Give the field the IE `ie`, of its type: `false` for one of another.
    fn put(&mut self, ie: Box<dyn Any>) -> bool;

    /// Take an optional IE out of the message.
    fn clear(&mut self);

    /// Give the message an optional IE that it does not have, without
    /// octets.
    fn add(&mut self);

    /// Give the IE the octets `octets`.
    fn set_octets(&mut self, octets: &[u8]);
}

impl<T: Valued> Slot for T {
    fn put(&mut self, ie: Box<dyn Any>) -> bool {
        ie.downcast::<T::Kept>()
            .map(|ie| *self = T::from_kept(*ie))
            .is_ok()
    }

    fn clear(&mut self) {}

    fn add(&mut self) {}

    fn set_octets(&mut self, octets: &[u8]) {
        self.octets().set(octets);
    }
}

impl<T: Valued> Slot for Option<T> {
    fn put(&mut self, ie: Box<dyn Any>) -> bool {
        ie.downcast::<T::Kept>()
            .map(|ie| *self = Some(T::from_kept(*ie)))
            .is_ok()
    }

    fn clear(&mut self) {
        *self = None;
    }

    fn add(&mut self) {
        self.get_or_insert_with(T::blank);
    }

    fn set_octets(&mut self, octets: &[u8]) {
        self.get_or_insert_with(T::blank).octets().set(octets);
    }
}

/// A message enum: its header and the IEs of the message struct in it,
/// read through a security header.
pub(crate) trait TreeMessage: Clone + PartialEq + Encode {
    /// Visit the IEs that the message struct has, in `scope`.
    fn ies(&self, scope: Scope, visit: &mut Visit<'_>);

    /// The message struct, read through a security header: `None` for what
    /// has none.
    fn any_body(&self) -> Option<&dyn crate::common::AnyBody>;

    /// [`Self::body`], to change it.
    fn any_body_mut(&mut self) -> Option<&mut dyn crate::common::AnyBody>;

    /// The field of the message struct whose IE prints as `name`, read
    /// through a security header.
    fn slot(&mut self, name: &str) -> Option<&mut dyn Slot> {
        self.any_body_mut()?.slot(name)
    }

    /// The readable serde form of the header of the plain message, read
    /// through a security header: `None` for what has no message struct.
    fn header(&self) -> Option<Value>;

    /// The MAC and the offset of the first octet it covers.
    fn protected(&self) -> Option<(u32, usize)>;

    /// The readable serde form of the header that protects the message,
    /// with that of the octets of a message that is ciphered.
    fn protection(&self) -> Option<(Value, Option<Value>)>;

    /// Give the plain message, read through a security header, the header
    /// of the readable serde form `header`.
    fn set_header(&mut self, header: &Value) -> Result<(), Refusal>;

    /// Give the message the security header of the readable serde form
    /// `header`, and a message that is ciphered the octets of the readable
    /// serde form `ciphered`.
    fn set_protection(&mut self, header: &Value, ciphered: Option<&Value>) -> Result<(), Refusal>;

    /// The message of the variant `family` of the enum that holds the
    /// message struct of the variant `kind`, as a tree that describes it
    /// alone starts from: its header as the readable serde form makes it
    /// blank, and the message with nothing in it yet. `None` where the
    /// family has no such message.
    fn blank_of(family: &str, kind: &str) -> Option<Self>;

    /// The variants of the enum that hold a plain message.
    const FAMILIES: &'static [&'static str];

    /// The fields of the header that the message type decides, with their
    /// values. A tree leaves them out.
    ///
    /// `message-type` names the message, in the IE `container` or alone.
    fn decided(
        container: Option<&str>,
        kind: Option<&Value>,
    ) -> Result<Vec<(&'static str, Value)>, Refusal>;

    /// This message, which has nothing in it yet, ready for the members
    /// `members` of a tree: with the IE that says how another one is read.
    fn prepared(self, _members: &Map) -> Self {
        self
    }

    /// The name that the field `field` of a header reads as for the number
    /// `number`, if the field is one of names and has one for it.
    fn header_name(_field: &str, _number: u64) -> Option<Value> {
        None
    }

    /// The fields of a header that a tree may leave out. Such a field keeps
    /// the value that the message has, which is zero in a message that a
    /// tree describes alone.
    const SPARE: &'static [&'static str] = &[];

    /// Why the header of this plain message is not one that the message is
    /// sent with.
    fn refused_header(&self) -> Option<Refusal> {
        None
    }

    /// Whether the security header of this message encodes, if it has one.
    fn protection_encodes(&self) -> bool {
        true
    }

    /// The members of the tree of a message that has no table, as
    /// [`ie_octets`] reads them.
    fn fields(&self) -> Vec<(&'static str, Entry)> {
        Vec::new()
    }
}

/// The names that the tree of a message has: the fields `header` of its
/// header, and the IEs that `ies` gives of the message structs of the
/// variants `kinds`. There are none when there is no such variant.
pub(crate) fn names(
    header: &[&str],
    kinds: &[&str],
    ies: fn(&str) -> Option<&'static [&'static str]>,
) -> Vec<String> {
    let mut names = Vec::new();
    for kind in kinds {
        let Some(ies) = ies(kind) else {
            continue;
        };
        for name in header.iter().chain(ies) {
            if !names.iter().any(|known| known == name) {
                names.push((*name).to_owned());
            }
        }
    }
    names
}

/// Where a tree is: who sent the message, if its type says so, and how many
/// containers the message is in.
///
/// The direction decides how the units of the protocol configuration options
/// are read. A container that is too deep is not read as a message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Scope {
    sent: Option<Direction>,
    inside: usize,
}

impl Scope {
    /// An IE alone, or a message that is in no container.
    pub(crate) const NONE: Self = Self {
        sent: None,
        inside: 0,
    };

    /// What an edit is told of a message that is too far in.
    pub(crate) const REFUSED: &'static str =
        "too many containers inside each other (write the `octets` of the message)";

    /// The IEs of a message in this place that was sent in `direction`, or
    /// of one whose type does not say.
    pub(crate) fn sent_by(self, direction: Option<Direction>) -> Self {
        Self {
            sent: direction,
            ..self
        }
    }

    /// The direction of the message whose IEs are visited.
    pub(crate) fn direction(self) -> Option<Direction> {
        self.sent
    }

    /// The place of the message in a container of this one: `None` where a
    /// container is no longer read as its message.
    pub(crate) fn inside(self) -> Option<Self> {
        (self.inside < NESTED).then_some(Self {
            inside: self.inside + 1,
            ..self
        })
    }
}

/// The value of an extended emergency number list (TS 24.301 §9.9.3.37A,
/// TS 24.501 §9.11.3.26): where the list is valid, and its numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtendedEmergencyNumbers {
    /// Whether the list is valid only in the PLMN that it came from, and
    /// not in the whole country.
    pub(crate) valid_only_in_plmn: bool,
    /// The numbers, in their order.
    pub(crate) numbers: Vec<crate::common::ts24301::ExtendedEmergencyNumber>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ExtendedEmergencyNumbers { valid_only_in_plmn, numbers });

/// The rates of an AMBR as a tree writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RatesForm {
    dl_kbps: u64,
    ul_kbps: u64,
}

crate::common::readable::readable!(struct RatesForm { dl_kbps, ul_kbps });

impl From<Rates> for RatesForm {
    fn from(rates: Rates) -> Self {
        Self {
            dl_kbps: rates.downlink,
            ul_kbps: rates.uplink,
        }
    }
}

impl From<RatesForm> for Rates {
    fn from(form: RatesForm) -> Self {
        Self {
            uplink: form.ul_kbps,
            downlink: form.dl_kbps,
        }
    }
}

/// A unit of the protocol configuration options (TS 24.008 §10.5.6.3): a
/// container of the additional parameters list by the name that Table
/// 10.5.154 gives its identifier in the direction of the message. A
/// container that has no name here, and the packet of a configuration
/// protocol, is its identifier and its octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigurationUnit {
    // What the MS asks for or says of itself: no contents.
    PCscfIpv6AddressRequest,
    ImCnSubsystemSignallingFlag,
    DnsServerIpv6AddressRequest,
    MsSupportOfNetworkRequestedBearerControl,
    IpAddressAllocationViaNasSignalling,
    Ipv4AddressAllocationViaDhcpv4,
    PCscfIpv4AddressRequest,
    DnsServerIpv4AddressRequest,
    MsisdnRequest,
    Ipv4LinkMtuRequest,
    MsSupportOfLocalAddressInTft,
    PCscfReselectionSupport,
    NonIpLinkMtuRequest,
    EthernetFramePayloadMtuRequest,
    // What the network gives.
    PCscfIpv6Address(Ipv6Addr),
    DnsServerIpv6Address(Ipv6Addr),
    SelectedBearerControlMode(BearerControlMode),
    PCscfIpv4Address(Ipv4Addr),
    DnsServerIpv4Address(Ipv4Addr),
    Ipv4LinkMtu(u16),
    NetworkSupportOfLocalAddressInTft,
    NonIpLinkMtu(u16),
    EthernetFramePayloadMtu(u16),
    // The PDU session of a PDN connection (TS 24.501 §6.1.4.1, TS 23.502
    // §4.11.1.5): of the UE, the identity of the session that it allocated
    // and a 5GSM cause; of the network, the parameters of the session that
    // the connection maps to, each the value part of the IE of TS 24.501 of
    // its name, and the PLMN of the S-NSSAI.
    PduSessionId(u8),
    FgsmCause(GsmCauseValue),
    SNssai {
        sst: u8,
        sd: Option<[u8; 3]>,
        mapped_sst: Option<u8>,
        mapped_sd: Option<[u8; 3]>,
        plmn: PlmnText,
    },
    QosRules(Vec<QosRule>),
    SessionAmbr(RatesForm),
    QosFlowDescriptions(Vec<QosFlowDescription>),
    /// Another protocol or container.
    Container {
        identifier: u16,
        contents: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum ConfigurationUnit { PCscfIpv6AddressRequest, ImCnSubsystemSignallingFlag, DnsServerIpv6AddressRequest, MsSupportOfNetworkRequestedBearerControl, IpAddressAllocationViaNasSignalling, Ipv4AddressAllocationViaDhcpv4, PCscfIpv4AddressRequest, DnsServerIpv4AddressRequest, MsisdnRequest, Ipv4LinkMtuRequest, MsSupportOfLocalAddressInTft, PCscfReselectionSupport, NonIpLinkMtuRequest, EthernetFramePayloadMtuRequest, PCscfIpv6Address(Ipv6Addr), DnsServerIpv6Address(Ipv6Addr), SelectedBearerControlMode(BearerControlMode), PCscfIpv4Address(Ipv4Addr), DnsServerIpv4Address(Ipv4Addr), Ipv4LinkMtu(u16), NetworkSupportOfLocalAddressInTft, NonIpLinkMtu(u16), EthernetFramePayloadMtu(u16), PduSessionId(u8), FgsmCause(GsmCauseValue), SNssai { sst, sd, mapped_sst, mapped_sd, plmn }, QosRules(Vec<QosRule>), SessionAmbr(RatesForm), QosFlowDescriptions(Vec<QosFlowDescription>), Container { identifier, contents } });

/// The selected bearer control mode (TS 24.008 Table 10.5.154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BearerControlMode {
    MsOnly,
    MsNw,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum BearerControlMode {
        MsOnly,
        MsNw,
    }
);

impl ConfigurationUnit {
    /// The unit that `entry` is in a message sent in `direction`.
    fn of(entry: &PcoEntry, direction: Direction) -> Self {
        use Direction::{Downlink, Uplink};
        let contents = entry.contents.as_slice();
        let ipv6 = || <[u8; 16]>::try_from(contents).ok().map(Ipv6Addr::from);
        let ipv4 = || <[u8; 4]>::try_from(contents).ok().map(Ipv4Addr::from);
        let number = || <[u8; 2]>::try_from(contents).ok().map(u16::from_be_bytes);
        let identifier = u16::from(entry.identifier);
        let unit = match (direction, identifier, contents) {
            (_, 0x0002, []) => Some(Self::ImCnSubsystemSignallingFlag),
            (Uplink, 0x0001, []) => Some(Self::PCscfIpv6AddressRequest),
            (Uplink, 0x0003, []) => Some(Self::DnsServerIpv6AddressRequest),
            (Uplink, 0x0005, []) => Some(Self::MsSupportOfNetworkRequestedBearerControl),
            (Uplink, 0x000a, []) => Some(Self::IpAddressAllocationViaNasSignalling),
            (Uplink, 0x000b, []) => Some(Self::Ipv4AddressAllocationViaDhcpv4),
            (Uplink, 0x000c, []) => Some(Self::PCscfIpv4AddressRequest),
            (Uplink, 0x000d, []) => Some(Self::DnsServerIpv4AddressRequest),
            (Uplink, 0x000e, []) => Some(Self::MsisdnRequest),
            (Uplink, 0x0010, []) => Some(Self::Ipv4LinkMtuRequest),
            (Uplink, 0x0011, []) => Some(Self::MsSupportOfLocalAddressInTft),
            (Uplink, 0x0012, []) => Some(Self::PCscfReselectionSupport),
            (Uplink, 0x0015, []) => Some(Self::NonIpLinkMtuRequest),
            (Uplink, 0x0020, []) => Some(Self::EthernetFramePayloadMtuRequest),
            (Downlink, 0x0001, _) => ipv6().map(Self::PCscfIpv6Address),
            (Downlink, 0x0003, _) => ipv6().map(Self::DnsServerIpv6Address),
            (Downlink, 0x0005, [1]) => {
                Some(Self::SelectedBearerControlMode(BearerControlMode::MsOnly))
            }
            (Downlink, 0x0005, [2]) => {
                Some(Self::SelectedBearerControlMode(BearerControlMode::MsNw))
            }
            (Downlink, 0x000c, _) => ipv4().map(Self::PCscfIpv4Address),
            (Downlink, 0x000d, _) => ipv4().map(Self::DnsServerIpv4Address),
            (Downlink, 0x0010, _) => number().map(Self::Ipv4LinkMtu),
            (Downlink, 0x0011, []) => Some(Self::NetworkSupportOfLocalAddressInTft),
            (Downlink, 0x0015, _) => number().map(Self::NonIpLinkMtu),
            (Downlink, 0x0020, _) => number().map(Self::EthernetFramePayloadMtu),
            // A unit of a PDU session has a name where it writes its contents
            // back: an edit of the options changes no other unit. A session
            // AMBR has it where each rate is in the largest unit that holds
            // it, as the crate writes it.
            (Uplink, 0x001a | 0x0022, _) | (Downlink, 0x001b..=0x001d | 0x001f, _) => {
                Self::of_session(identifier, contents)
                    .filter(|unit| unit.entry(direction).is_ok_and(|was| was == *entry))
            }
            _ => None,
        };
        unit.unwrap_or_else(|| Self::Container {
            identifier,
            contents: contents.to_vec(),
        })
    }

    /// The unit of a PDU session that the container of `identifier` with
    /// `contents` is, if its contents are the value of one.
    fn of_session(identifier: u16, contents: &[u8]) -> Option<Self> {
        match (identifier, contents) {
            (0x001a, [identity @ 1..=15]) => Some(Self::PduSessionId(*identity)),
            (0x0022, [cause]) => GsmCauseValue::named(*cause).map(Self::FgsmCause),
            (0x001b, _) => {
                let (s_nssai, plmn) = contents.split_at(contents.len().checked_sub(3)?);
                let s_nssai = SNssai::new(s_nssai.to_vec()).parsed()?;
                Some(Self::SNssai {
                    sst: s_nssai.sst,
                    sd: s_nssai.sd,
                    mapped_sst: s_nssai.mapped_sst,
                    mapped_sd: s_nssai.mapped_sd,
                    plmn: PlmnText(crate::common::plmn_at(plmn)?),
                })
            }
            (0x001c, _) => {
                let rules = QosRules::new(contents.to_vec());
                (rules.validate_strict().is_ok()).then(|| Self::QosRules(rules.rules()))
            }
            (0x001d, _) => {
                let rates = SessionAmbr::new(contents.to_vec()).parsed()?;
                Some(Self::SessionAmbr(rates.into()))
            }
            (0x001f, _) => (QosFlowDescriptions::new(contents.to_vec()).parsed())
                .map(Self::QosFlowDescriptions),
            _ => None,
        }
    }

    /// The container that the unit is in a message sent in `direction`, or
    /// why it is none: a unit of the other direction.
    fn entry(&self, direction: Direction) -> Result<PcoEntry, Refusal> {
        use Direction::{Downlink, Uplink};
        let value = |octets: Result<Vec<u8>, ValueError>| {
            octets.map_err(|error| {
                let written = readable::to_value(self).unwrap_or_default();
                Refusal::of(error, &written)
            })
        };
        let (sent, identifier, contents) = match self {
            Self::ImCnSubsystemSignallingFlag => (None, 0x0002, Vec::new()),
            Self::PCscfIpv6AddressRequest => (Some(Uplink), 0x0001, Vec::new()),
            Self::DnsServerIpv6AddressRequest => (Some(Uplink), 0x0003, Vec::new()),
            Self::MsSupportOfNetworkRequestedBearerControl => (Some(Uplink), 0x0005, Vec::new()),
            Self::IpAddressAllocationViaNasSignalling => (Some(Uplink), 0x000a, Vec::new()),
            Self::Ipv4AddressAllocationViaDhcpv4 => (Some(Uplink), 0x000b, Vec::new()),
            Self::PCscfIpv4AddressRequest => (Some(Uplink), 0x000c, Vec::new()),
            Self::DnsServerIpv4AddressRequest => (Some(Uplink), 0x000d, Vec::new()),
            Self::MsisdnRequest => (Some(Uplink), 0x000e, Vec::new()),
            Self::Ipv4LinkMtuRequest => (Some(Uplink), 0x0010, Vec::new()),
            Self::MsSupportOfLocalAddressInTft => (Some(Uplink), 0x0011, Vec::new()),
            Self::PCscfReselectionSupport => (Some(Uplink), 0x0012, Vec::new()),
            Self::NonIpLinkMtuRequest => (Some(Uplink), 0x0015, Vec::new()),
            Self::EthernetFramePayloadMtuRequest => (Some(Uplink), 0x0020, Vec::new()),
            Self::PCscfIpv6Address(address) => (Some(Downlink), 0x0001, address.octets().to_vec()),
            Self::DnsServerIpv6Address(address) => {
                (Some(Downlink), 0x0003, address.octets().to_vec())
            }
            Self::SelectedBearerControlMode(mode) => {
                let mode = match mode {
                    BearerControlMode::MsOnly => 1,
                    BearerControlMode::MsNw => 2,
                };
                (Some(Downlink), 0x0005, vec![mode])
            }
            Self::PCscfIpv4Address(address) => (Some(Downlink), 0x000c, address.octets().to_vec()),
            Self::DnsServerIpv4Address(address) => {
                (Some(Downlink), 0x000d, address.octets().to_vec())
            }
            Self::Ipv4LinkMtu(octets) => (Some(Downlink), 0x0010, octets.to_be_bytes().to_vec()),
            Self::NetworkSupportOfLocalAddressInTft => (Some(Downlink), 0x0011, Vec::new()),
            Self::NonIpLinkMtu(octets) => (Some(Downlink), 0x0015, octets.to_be_bytes().to_vec()),
            Self::EthernetFramePayloadMtu(octets) => {
                (Some(Downlink), 0x0020, octets.to_be_bytes().to_vec())
            }
            Self::PduSessionId(identity) => (Some(Uplink), 0x001a, vec![*identity]),
            Self::FgsmCause(cause) => (Some(Uplink), 0x0022, vec![u8::from(*cause)]),
            Self::SNssai {
                sst,
                sd,
                mapped_sst,
                mapped_sd,
                plmn,
            } => {
                let s_nssai = SNssaiContents::new(*sst, *sd, *mapped_sst, *mapped_sd);
                let mut contents = value(s_nssai.to_snssai().map(|ie| ie.value.to_vec()))?;
                contents.extend(plmn.0.to_nas_octets());
                (Some(Downlink), 0x001b, contents)
            }
            Self::QosRules(rules) => {
                let rules = value(QosRules::from_rules(rules).map(|ie| ie.value.to_vec()))?;
                (Some(Downlink), 0x001c, rules)
            }
            Self::SessionAmbr(ambr) => {
                let ambr = SessionAmbr::from_kbps(ambr.clone().into());
                (
                    Some(Downlink),
                    0x001d,
                    value(ambr.map(|ie| ie.value.to_vec()))?,
                )
            }
            Self::QosFlowDescriptions(descriptions) => {
                let descriptions = QosFlowDescriptions::from_descriptions(descriptions);
                (
                    Some(Downlink),
                    0x001f,
                    value(descriptions.map(|ie| ie.value.to_vec()))?,
                )
            }
            Self::Container {
                identifier,
                contents,
            } => (None, *identifier, contents.clone()),
        };
        match sent {
            Some(sent) if sent != direction => {
                let expected = Self::named(identifier, direction);
                let (name, sent, direction) = (self.name(), towards(sent), towards(direction));
                let found = format!("found `{name}` of the direction {sent}");
                let why = match expected {
                    Some(expected) => {
                        format!("expected `{expected}` in the direction {direction}, {found}")
                    }
                    None => format!(
                        "expected a unit of the direction {direction}, {found}, and no unit has \
                         its identifier 0x{identifier:04x}"
                    ),
                };
                Err(why.into())
            }
            _ => Ok(PcoEntry {
                identifier: identifier.into(),
                contents,
            }),
        }
    }

    /// The name of the unit, as a tree prints it.
    fn name(&self) -> String {
        match readable::to_value(self) {
            Ok(Value::String(name)) => name.into_owned(),
            Ok(Value::Object(unit)) => unit.keys().next().map(str::to_string).unwrap_or_default(),
            _ => String::new(),
        }
    }

    /// The name of the unit that `identifier` is in a message sent in
    /// `direction`, if it has one there: that of the unit which [`Self::of`]
    /// reads in contents of the lengths that the units have.
    fn named(identifier: u16, direction: Direction) -> Option<String> {
        ([&[][..], &[1], &[0; 2], &[0; 4], &[0; 16]].into_iter())
            .map(|contents| {
                let entry = PcoEntry {
                    identifier: identifier.into(),
                    contents: contents.to_vec(),
                };
                Self::of(&entry, direction)
            })
            .find(|unit| !matches!(unit, Self::Container { .. }))
            .map(|unit| unit.name())
    }

    /// The units of `pco`, of a message sent in `direction`.
    pub(crate) fn units(pco: &Pco, direction: Direction) -> Vec<Self> {
        (pco.entries.iter())
            .map(|entry| Self::of(entry, direction))
            .collect()
    }

    /// The options that have `units` in the message of `scope`, and its
    /// direction; or why they are none.
    pub(crate) fn options(units: &[Self], scope: Scope) -> Result<(Pco, Direction), Refusal> {
        let direction = scope.direction().ok_or(
            "the message type does not give the direction, which the names of the units depend \
             on (write the `octets`)",
        )?;
        let entries = (units.iter().enumerate())
            .map(|(at, unit)| unit.entry(direction).map_err(|error| error.at(at)));
        let options = Pco {
            configuration_protocol: 0,
            entries: entries.collect::<Result<_, _>>()?,
        };
        Ok((options, direction))
    }

    /// Why no IE has `options` in a message sent in `direction`: a
    /// container that cannot have its contents there, or what `error` says
    /// of the octets of a unit or of the units together.
    pub(crate) fn unfit(options: &Pco, direction: Direction, error: ValueError) -> Refusal {
        let wrong = (options.entries.iter()).position(|entry| !entry.is_well_formed(direction));
        let Some(at) = wrong else {
            return error.into();
        };
        let entry = &options.entries[at];
        let why = format!(
            "invalid container 0x{:04x}: the contents `{}` are not allowed in the direction {}",
            u16::from(entry.identifier),
            entry.shown(),
            towards(direction)
        );
        Refusal::from(why).at(at)
    }
}

/// A direction in the words of the specifications.
fn towards(direction: Direction) -> &'static str {
    match direction {
        Direction::Uplink => "UE to network",
        Direction::Downlink => "network to UE",
    }
}

/// [`Decoded`] for the IE types of the protocol configuration options. Its
/// value is the units of the options, read by the direction of the message.
///
/// Options without a known direction, and octets that the units do not write
/// back, have no value. A unit that the options cannot have is an error with
/// the reason.
macro_rules! configuration_options_ie {
    ($($ie:ty),+ $(,)?) => {$(
        impl $crate::common::message_tree::Decoded for $ie {
            const VALUE_TAKES: &'static oxirush_utils::tree::Takes = <Vec<$crate::common::message_tree::ConfigurationUnit> as $crate::common::readable::Readable>::TAKES;

            fn unwritten() -> Self {
                <$ie>::blank()
            }

            fn decoded(&self, scope: $crate::common::message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
                use $crate::common::readable::{from_value, to_value};
                use $crate::common::message_tree::ConfigurationUnit;
                let direction = scope.direction()?;
                let options = self.pco(direction).ok()?;
                if <$ie>::from_pco(&options, direction).ok()?.value != self.value {
                    return None;
                }
                // What is shown is what the same units, read back, write.
                let units = ConfigurationUnit::units(&options, direction);
                let value = to_value(&units).ok()?;
                let read: Vec<ConfigurationUnit> = from_value(&value).ok()?;
                (read == units).then_some(value)
            }

            fn with_decoded(
                &self,
                value: &oxirush_utils::tree::Value,
                scope: $crate::common::message_tree::Scope,
            ) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                use $crate::common::readable::{from_value, to_value};
                use $crate::common::message_tree::{ConfigurationUnit, carried};
                let units: Vec<ConfigurationUnit> = from_value(value)?;
                let written = to_value(&units)?;
                let (options, direction) = ConfigurationUnit::options(&units, scope)?;
                let new = <$ie>::from_pco(&options, direction)
                    .map_err(|error| ConfigurationUnit::unfit(&options, direction, error))?;
                carried(new, &written, scope)
            }
        }
    )+};
}

/// The messages that containers may carry inside one another and that are
/// still read as messages: a container further in has its octets alone. No
/// message of TS 24.501 or TS 24.301 nests this deep, and the octets of a
/// peer may: a tree is built by a function that calls itself for the message
/// of a container.
const NESTED: usize = 8;

/// The octets of a message that is ciphered, as its readable serde form has
/// them: in hexadecimal.
pub(crate) fn octets_shown(octets: &[u8]) -> Value {
    match octets.is_empty() {
        true => Value::Array(Vec::new()),
        false => oxirush_utils::tree::hex(octets).into(),
    }
}

/// The member of a tree for the header that protects a message.
const SECURITY_HEADER: &str = "security-header";

/// The member of a tree for a message that is ciphered: its octets.
const CIPHERED: &str = "ciphered-message";

/// The member of a tree for the IEs that the message table has no place for:
/// the octets of each, with the IEI, in the order in which they came.
///
/// They are one text, with a space between two IEs. A message can have tens of
/// thousands, and a list would have a value for each.
const UNKNOWN_IES: &str = "unknown-ies";

/// The text of the member of a tree for the IEs `unknown`.
fn unknown_text(unknown: &crate::common::UnknownIes) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::new();
    for ie in unknown.iter() {
        if !text.is_empty() {
            text.push(' ');
        }
        for octet in [ie.iei].iter().chain(ie.data) {
            text.push(char::from(DIGITS[usize::from(octet >> 4)]));
            text.push(char::from(DIGITS[usize::from(octet & 0x0f)]));
        }
    }
    text
}

/// The IEs that the member `written` of a tree has, each by its octets.
fn unknown_ies(written: &Value) -> Result<crate::common::UnknownIes, Refusal> {
    let refused = || {
        Refusal::from(
            "expected the octets of each IE in hexadecimal, with its IEI first and a space \
             between two IEs",
        )
    };
    let text = match Form::of(written)? {
        Form::Value(Value::String(text)) => text,
        _ => return Err(refused()),
    };
    let mut ies = crate::common::UnknownIes::new();
    // The octets of one IE at a time, in one buffer for all of them.
    let mut octets = Vec::new();
    for ie in text.split(' ').filter(|_| !text.is_empty()) {
        octets.clear();
        if ie.is_empty() || ie.len() % 2 != 0 {
            return Err(refused());
        }
        for pair in ie.as_bytes().chunks(2) {
            let digit = |digit: u8| char::from(digit).to_digit(16);
            match (digit(pair[0]), digit(pair[1])) {
                (Some(high), Some(low)) => octets.push((high << 4 | low) as u8),
                _ => return Err(refused()),
            }
        }
        ies.push_raw(&octets);
    }
    Ok(ies)
}

/// What a member of a tree writes of an IE or of a field.
enum Form<'v> {
    /// Its value.
    Value(&'v Value),
    /// Its octets, `{"octets": "…"}`.
    Octets(&'v Value),
}

impl<'v> Form<'v> {
    /// What the member `written` writes: `null` writes nothing.
    fn of(written: &'v Value) -> Result<Self, Refusal> {
        let octets = written.as_object().filter(|written| written.len() == 1);
        match octets.and_then(|written| written.get("octets")) {
            Some(Value::Null) => {
                Err("expected a value or the `octets` of the IE, found null".into())
            }
            Some(octets) => Ok(Self::Octets(octets)),
            None if written.is_null() => Err("expected a value or the `octets` of the IE, found \
                                              null"
                .into()),
            None => Ok(Self::Value(written)),
        }
    }
}

/// What a tree that is written into a message is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The tree of a message that it describes alone.
    Alone,
    /// The tree of a message that it describes alone, and that may end
    /// before a mandatory IE: each mandatory IE that it leaves out is blank.
    Incomplete,
    /// The members of the tree of the message that an edit changes
    /// ([`edits`]): every other member is the one of the message.
    Edit,
}

/// What a tree has of a member of the message written into.
enum Taken {
    /// What it writes.
    Written(Value),
    /// Nothing, or a member that an edit takes out: the member is left out.
    Out,
    /// No member in an edit: the member is kept.
    Kept,
}

/// Whether `kind` is a `message-type` as a tree writes one.
fn is_type_written(kind: &Value) -> bool {
    kind.is_string() || kind.as_u64().is_some()
}

/// The `message-type` that the members `members` of a tree write, as a name
/// or the number of one.
fn written_type(members: &Map) -> Result<Option<&Value>, Refusal> {
    match (members.iter()).find(|(name, _)| same_name(name, "message-type")) {
        Some((_, kind)) if is_type_written(kind) => Ok(Some(kind)),
        Some((_, other)) => {
            let expected = "a name or a number";
            Err(readable::invalid_type(other, expected).at("message-type"))
        }
        None => Ok(None),
    }
}

/// What the tree of a message refuses before any of its IEs is written: a
/// `message-type` that names no message of `M`, in the IE `container` or
/// alone, and the same in the messages of its containers, which are not
/// more than [`NESTED`] deep.
fn typed<M: TreeMessage>(
    members: &Map,
    container: Option<&str>,
    scope: Scope,
) -> Result<Vec<(&'static str, Value)>, Refusal> {
    let given = M::decided(container, written_type(members)?)?;
    for (name, written) in members {
        if let Some(inner) = message_of(written) {
            let inside = scope.inside().ok_or(Scope::REFUSED)?;
            typed::<M>(inner, Some(name), inside).map_err(|error| error.at(name))?;
        }
    }
    Ok(given)
}

/// The members of `written` where it is the tree of a message in a
/// container: it has a `message-type`.
fn message_of(written: &Value) -> Option<&Map> {
    let members = written.as_object()?;
    (members.get("message-type"))
        .is_some_and(is_type_written)
        .then_some(members)
}

/// The refusal of the `message-type` `kind`, which names no message.
pub(crate) fn unknown_type(kind: impl core::fmt::Debug) -> Refusal {
    Refusal::from(format!("unknown message {kind:?}")).at("message-type")
}

/// The name of the `message-type` `kind` that a tree writes, by its name or
/// by the number that a message of `M` has a name for.
pub(crate) fn type_named<M: TreeMessage>(kind: &Value) -> Result<String, Refusal> {
    match kind.as_u64() {
        Some(number) => M::header_name("message-type", number)
            .and_then(|named| named.as_str().map(str::to_string))
            .ok_or_else(|| unknown_type(number)),
        None => Ok(kind.as_str().unwrap_or_default().to_string()),
    }
}

/// The members of the tree of a plain message of `M`, and the name of its
/// `message-type`, if it has one. It adds what the type decides and the tree
/// leaves out.
pub(crate) fn typed_members<M: TreeMessage>(
    tree: Value,
    scope: Scope,
) -> Result<(Map, Option<String>), Refusal> {
    let Value::Object(mut members) = tree else {
        return Err("expected an object with a `message-type` and the IEs by name".into());
    };
    let given = typed::<M>(&members, None, scope)?;
    let kind = written_type(&members)?.map(type_named::<M>).transpose()?;
    for (field, value) in given {
        if !members.keys().any(|name| same_name(name, field)) {
            members.insert(field, value);
        }
    }
    Ok((members, kind))
}

/// The message of the kind `kind` that the members `members` of a tree
/// write alone: `kind` names a message struct in one of the variants
/// `families` of `M`.
pub(crate) fn alone<M: TreeMessage>(
    families: &[&str],
    kind: &str,
    members: Map,
    scope: Scope,
) -> Result<M, Refusal> {
    for family in families {
        if let Some(blank) = M::blank_of(family, kind) {
            return written(
                &blank.prepared(&members),
                members,
                Mode::Alone,
                scope,
                &mut Vec::new(),
            );
        }
    }
    Err(unknown_type(kind))
}

/// [`alone`] of the tree of a message that may end before a mandatory IE:
/// the message, with a blank IE in the place of each mandatory IE that the
/// tree leaves out, and the names of those IEs, in the order of its table.
pub(crate) fn incomplete<M: TreeMessage>(
    families: &[&str],
    kind: &str,
    members: Map,
    scope: Scope,
) -> Result<(M, Vec<&'static str>), Refusal> {
    for family in families {
        if let Some(blank) = M::blank_of(family, kind) {
            let mut missing = Vec::new();
            let blank = blank.prepared(&members);
            let message = written(&blank, members, Mode::Incomplete, scope, &mut missing)?;
            return Ok((message, missing));
        }
    }
    Err(unknown_type(kind))
}

/// The octets of the IEs of `message`, which ends before the first of `missing`, the
/// mandatory IEs that its tree leaves out.
pub(crate) fn start<M: TreeMessage>(
    message: &M,
    missing: &[&'static str],
) -> Result<Vec<u8>, Refusal> {
    let body = message.any_body().ok_or("expected a plain message")?;
    let mut octets = Vec::new();
    match body.encode_mandatory(&mut octets, ends_before(body, missing)?) {
        Ok(()) => Ok(octets),
        Err(error) => {
            // An IE that is left out has no octets, which some IEs do not take.
            let refused = body.refused_ie().filter(|ie| !missing.contains(ie));
            Err(Refusal::from(error).or_at(refused))
        }
    }
}

/// The number of mandatory IEs of `body` that a message has where it ends
/// before the first of `missing`, the mandatory IEs that its tree leaves
/// out: those IEs are the last of its table, and the tree writes no IE
/// after them, mandatory or optional.
fn ends_before(
    body: &dyn crate::common::AnyBody,
    missing: &[&'static str],
) -> Result<usize, Refusal> {
    let Some(first) = missing.first() else {
        return Err("every mandatory IE is there (use `from_tree`)".into());
    };
    let (mut mandatory, mut optional) = (Vec::new(), Vec::new());
    body.ies(Scope::NONE, &mut |field| match field.optional {
        true => optional.push(field.printed),
        false => mandatory.push(field.printed),
    });
    let at = (mandatory.iter())
        .position(|name| name == first)
        .unwrap_or(mandatory.len());
    let after = (mandatory[at..].iter())
        .find(|name| !missing.contains(name))
        .or(optional.first());
    if let Some(after) = after {
        return Err(format!("expected no IE after the missing `{first}`, found `{after}`").into());
    }
    if !body.unknown_ies().is_empty() {
        return Err(
            format!("expected no IE after the missing `{first}`, found `{UNKNOWN_IES}`").into(),
        );
    }
    Ok(at)
}

/// The message that the tree `tree` of a container writes alone: its
/// `message-type` names it.
pub(crate) fn contained<M: TreeMessage>(tree: &Value, scope: Scope) -> Result<M, Refusal> {
    const EXPECTED: &str = "expected the `message-type` of the message in the container";
    if !tree.is_object() {
        return Err(EXPECTED.into());
    }
    let (members, kind) = typed_members::<M>(tree.clone(), scope)?;
    let kind = kind.ok_or(EXPECTED)?;
    let message: M = alone(M::FAMILIES, &kind, members, scope)?;
    match message.refused_header() {
        Some(refused) => Err(refused),
        None => Ok(message),
    }
}

/// `message` as the tree `tree` edits it ([`edits`]).
pub(crate) fn edited<M: TreeMessage>(
    message: &M,
    tree: &Value,
    scope: Scope,
) -> Result<M, Refusal> {
    let edits = edits::<M>(self::tree(message, scope), tree.clone(), scope)?;
    with_edits(message, edits, scope)
}

/// `value` without the members that it has not: a value has `null` for
/// each, and a tree leaves them out.
pub(crate) fn without_absent(mut value: Value) -> Value {
    fn strip(value: &mut Value) {
        match value {
            Value::Object(members) => {
                members.retain(|_, member| !member.is_null());
                members.values_mut().for_each(strip);
            }
            Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    strip(&mut value);
    value
}

/// The fields of the header `header` of a message of `M` that its type
/// does not decide, in the IE `container` or alone.
fn undecided<M: TreeMessage>(header: Value, container: Option<&str>) -> Map {
    let Value::Object(mut fields) = without_absent(header) else {
        return Map::new();
    };
    let given = M::decided(container, fields.get("message-type")).unwrap_or_default();
    fields.retain(|name, value| {
        !given
            .iter()
            .any(|(field, given)| *field == name && given == value)
    });
    fields
}

/// The tree of `message`: the header, the IEs, then the IEs that the table has
/// no place for.
///
/// The header is without what the type decides. An IE has its value if that
/// writes it back ([`Ie::shown_value`]), and else its octets. A message that is
/// written from the tree means the same as `message` ([`meant`]).
pub(crate) fn tree<M: TreeMessage>(message: &M, scope: Scope) -> Value {
    tree_of(message, scope, None)
}

/// The IE of a message that a path names, after `/nas`: `None` for a path that names
/// none, or several (`*`), or that is not a path of a message, whose whole tree a
/// selection walks.
pub(crate) fn ie_of_path(path: &oxirush_utils::tree::Path) -> Option<&str> {
    match path.segments() {
        [nas, ie, ..] if oxirush_utils::tree::same_name(nas, "nas") && ie != "*" => Some(ie),
        _ => None,
    }
}

/// Select raw IE octets directly. Other paths need the value of the
/// selected IE, or the whole tree for a wildcard.
pub(crate) fn select_at<M: TreeMessage>(
    message: &M,
    path: &tree::Path,
) -> Result<Vec<Value>, tree::Error> {
    let named = ie_of_path(path);
    if let (Some(name), [_, _, last]) = (named, path.segments())
        && tree::same_name(last, "octets")
    {
        let mut octets = None;
        message.ies(Scope::NONE, &mut |field| {
            if tree::same_name(field.printed, name) {
                octets = Some(field.octets.hex());
            }
        });
        if let Some(octets) = octets {
            return Ok(vec![octets.into()]);
        }
    }
    let tree = tree_of(message, Scope::NONE, named);
    crate::paths::of_message(&tree, path, |ie| ie_octets(message, ie))
}

/// [`tree`], with its header and, of its IEs, only those that `wanted` names as a path
/// writes the name of an IE: a selection of a path that names one IE reads the same
/// values, and makes the tree of that IE alone. The tree of each IE is the one that
/// [`tree`] makes.
pub(crate) fn tree_of<M: TreeMessage>(message: &M, scope: Scope, wanted: Option<&str>) -> Value {
    let wants =
        |name: &str| wanted.is_none_or(|wanted| oxirush_utils::tree::same_name(wanted, name));
    let mut tree = Map::new();
    if let Some((header, ciphered)) = message.protection() {
        let header = undecided::<M>(header, Some(SECURITY_HEADER));
        tree.insert(SECURITY_HEADER, header);
        if let Some(octets) = ciphered {
            let octets = Map::from_iter([("octets".into(), octets)]);
            tree.insert(CIPHERED, octets);
        }
    }
    let Some(header) = message.header() else {
        return tree.into();
    };
    tree.extend(undecided::<M>(header, None));
    message.ies(scope, &mut |field| {
        if !wants(field.printed) {
            return;
        }
        let value = (field.ie)
            .and_then(|ie| ie.shown_value(field.scope))
            .map_or_else(
                || Map::from_iter([("octets".into(), field.octets.hex().into())]).into(),
                without_absent,
            );
        tree.insert(field.printed, value);
    });
    let body = (message.any_body()).filter(|body| !body.unknown_ies().is_empty());
    if let Some(body) = body.filter(|_| wants(UNKNOWN_IES)) {
        let (unknown, _) = body.kept();
        if !unknown.is_empty() {
            tree.insert(UNKNOWN_IES, unknown_text(&unknown));
        }
    }
    tree.into()
}

/// The message that stands for all messages that mean the same as `message`.
///
/// Each IE has the form of [`Decoded::meant`]. The IEs of the table are in the
/// order of the table. The others follow in the order in which they came. Two
/// messages mean the same if this function returns the same message for both.
pub(crate) fn meant<M: TreeMessage>(message: &M, scope: Scope) -> M {
    let mut forms = Vec::new();
    message.ies(scope, &mut |field| {
        if let Some(meant) = field.ie.and_then(|ie| ie.meant(field.scope)) {
            forms.push((field.printed, meant));
        }
    });
    let mut meant = message.clone();
    for (name, ie) in forms {
        if let Some(slot) = meant.slot(name) {
            slot.put(ie);
        }
    }
    if let Some(body) = meant.any_body_mut() {
        let (unknown, _) = body.kept();
        body.set_kept((unknown, crate::common::IeOrder::new()));
    }
    meant
}

/// Takes one top-level member, rejecting another spelling of its name.
pub(crate) fn take_member(tree: &mut Value, entry: &str) -> Result<Option<Value>, Refusal> {
    let Some(members) = tree.as_object_mut() else {
        return Ok(None);
    };
    let name = {
        let mut matches = members.keys().filter(|name| same_name(name, entry));
        let Some(name) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(Refusal::duplicate(name));
        }
        name.to_string()
    };
    Ok(members.shift_remove(&name))
}

/// The security header of the tree `tree`, the octets of a ciphered message,
/// and the tree of the plain message.
///
/// The first two are in their serde forms. A plain message has no security
/// header.
#[allow(clippy::type_complexity)]
pub(crate) fn protection_of(
    mut tree: Value,
) -> Result<(Option<(Value, Option<Vec<u8>>)>, Value), Refusal> {
    let header = take_member(&mut tree, SECURITY_HEADER)?;
    let ciphered = take_member(&mut tree, CIPHERED)?;
    let ciphered = match ciphered {
        Some(written) => Some(octets_member(&written, CIPHERED)?),
        None => None,
    };
    match (header, ciphered) {
        (None, None) => Ok((None, tree)),
        (None, Some(_)) => {
            Err(format!("expected a `{SECURITY_HEADER}` with `{CIPHERED}`, found none").into())
        }
        (Some(_), Some(_)) if tree.as_object().is_some_and(|members| !members.is_empty()) => Err(
            format!("expected only `{SECURITY_HEADER}` and `{CIPHERED}` in a ciphered message")
                .into(),
        ),
        (Some(header), ciphered) => Ok((Some((header, ciphered)), tree)),
    }
}

/// The header of the type `H` that `header` writes: its fields, and those
/// of `given` that it leaves out, which the system decides.
pub(crate) fn security_header<H: Readable>(
    header: &Value,
    given: &[(&'static str, Value)],
) -> Result<H, Refusal> {
    let mut header = header.clone();
    if let Value::Object(fields) = &mut header {
        for (field, value) in given {
            if !fields.keys().any(|name| same_name(name, field)) {
                fields.insert(*field, value.clone());
            }
        }
    }
    readable::from_value(&header).map_err(|error: Refusal| error.at(SECURITY_HEADER))
}

/// Refuses `message`, which a tree wrote, if it does not encode.
pub(crate) fn encodes<M: TreeMessage>(message: &M) -> Result<(), Refusal> {
    match message.encode() {
        Ok(_) => Ok(()),
        Err(error) => Err(unencoded(error, message)),
    }
}

/// The refusal of `message`, which a tree wrote and which `error` says does not encode.
/// Its place is that of the IE that does not encode, or of the security header.
#[cold]
pub(crate) fn unencoded<M: TreeMessage>(error: Error, message: &M) -> Refusal {
    if let Some(refused) = message.refused_header() {
        return refused;
    }
    let refused = match message.protection_encodes() {
        true => message.any_body().and_then(|body| body.refused_ie()),
        false => Some(SECURITY_HEADER),
    };
    Refusal::from(error).or_at(refused)
}

/// The refusal of a tree with a security header, for a message that ends before a
/// mandatory IE.
pub(crate) fn protected_incomplete() -> Refusal {
    let why = "expected no security header for a message that ends before a mandatory IE";
    Refusal::from(why).at(SECURITY_HEADER)
}

/// `tree`, the tree of a message, with its member `name`, found however it is written,
/// as `value`, or without it for `None`.
pub(crate) fn with_member(tree: &Value, name: &str, value: Option<Value>) -> Value {
    let mut tree = tree.clone();
    if let Value::Object(members) = &mut tree {
        let known = members
            .keys()
            .find(|key| same_name(key, name))
            .map(|key| key.to_string());
        match (known, value) {
            (Some(known), Some(value)) => {
                members.insert(known, value);
            }
            (Some(known), None) => {
                members.shift_remove(&known);
            }
            (None, Some(value)) => {
                members.insert(name.to_string(), value);
            }
            (None, None) => {}
        }
    }
    tree
}

/// The members that the tree `tree` writes as an edit of a message of `M`
/// whose tree is `before`: each member that the tree changes, as the tree
/// writes it, and `None` for each member that the tree leaves out. A member
/// that the tree leaves as it is is not one of them.
pub(crate) fn edits<M: TreeMessage>(
    before: Value,
    tree: Value,
    scope: Scope,
) -> Result<Entries, Refusal> {
    let (Value::Object(before), Value::Object(members)) = (before, tree) else {
        return Err("expected an object of the IEs by name".into());
    };
    // Check duplicate names before dropping unchanged members.
    let mut edits = Entries::of(members)?;
    for (name, old) in before {
        if let Some(at) = edits.find(&name) {
            let member = &mut edits.members[at].1;
            if matches!(member, Some(Some(value)) if *value == old) {
                *member = None;
            }
        } else {
            let ends = ends(&name);
            edits.starts |= letter_bit(ends.0);
            edits.ends.push(ends);
            edits.members.push((name, Some(None)));
        }
    }
    for (name, member) in &mut edits.members {
        let Some(Some(written)) = member else {
            continue;
        };
        // A security header has the fields that the system decides, which a
        // tree leaves out.
        if same_name(name, SECURITY_HEADER)
            && let Value::Object(fields) = written
        {
            for (field, value) in M::decided(Some(SECURITY_HEADER), None)? {
                if !fields.keys().any(|name| same_name(name, field)) {
                    fields.insert(field, value);
                }
            }
        }
        if let Some(inner) = message_of(written) {
            let inside = scope.inside().ok_or(Scope::REFUSED)?;
            typed::<M>(inner, Some(name), inside).map_err(|error| error.at(name))?;
        }
    }
    Ok(edits)
}

/// The message that the members `edits` of the tree of `original` write
/// ([`edits`]).
pub(crate) fn with_edits<M: TreeMessage>(
    original: &M,
    edits: Entries,
    scope: Scope,
) -> Result<M, Refusal> {
    // An edit that changes nothing leaves the message as it is.
    if edits.is_empty() {
        return Ok(original.clone());
    }
    let mut message = written_entries(original, edits, Mode::Edit, scope, &mut Vec::new())?;
    // A repetition of an IE that the edit takes out goes with it.
    if let Some(body) = (message.any_body_mut()).filter(|body| !body.unknown_ies().is_empty()) {
        let kept = body.kept();
        body.set_kept(kept);
    }
    checked_edit(original, message)
}

/// Check the final encoding, including every retained IE. Message equality
/// alone does not account for the order of those IEs.
pub(crate) fn checked_edit<M: TreeMessage>(original: &M, message: M) -> Result<M, Refusal> {
    let encoded = |m: &M| m.encode().map_err(|error| unencoded(error, m));
    let bytes = encoded(&message)?;
    if let Some((code, start)) = message.protected()
        && original.protected() == Some((code, start))
        && bytes[start..] != encoded(original)?[start..]
    {
        let why = "expected the code of the edited message (or an edit of the plain message), \
                   found the code of the message before the edit";
        let error = Refusal::from(why).at("message-authentication-code");
        // The short EPS SERVICE REQUEST starts at the first octet. Its
        // short MAC follows the protected octets and is unchanged here.
        return Err(if start == 0 {
            error
        } else {
            error.at(SECURITY_HEADER)
        });
    }
    Ok(message)
}

/// What the IE that `names` names in a message has, found by [`ie_octets`]:
/// its octets, `None` for an optional IE that the message does not have, or
/// why it has none.
pub(crate) type Found = Result<Option<Value>, (ErrorKind, String)>;

/// A member of the tree of a message, as [`ie_octets`] reads it.
pub(crate) enum Entry {
    /// A field of a header, or a member without octets of its own.
    Field,
    /// Octets of the message that are no IE.
    Octets(Value),
    /// The IE at this place among those that the message has.
    Ie(usize),
    /// An optional IE that the message does not have.
    Absent,
}

/// The octets of the IE that `path` names in `message`, as the message has
/// them: `/nas`, then an IE, then for a container an IE of its message.
/// `None` for an optional IE that the message does not have.
pub(crate) fn ie_octets<M: TreeMessage>(
    message: &M,
    path: &str,
) -> Result<Option<Value>, tree::Error> {
    let error = |kind, reason: String| tree::Error::new(kind, path, reason);
    let segments = tree::segments(path)?;
    match segments.split_first() {
        Some((root, names)) if same_name(root, "nas") && !names.is_empty() => {
            octets_at(message, names, Scope::NONE).map_err(|(kind, reason)| error(kind, reason))
        }
        _ => Err(error(
            ErrorKind::Path,
            "expected the path of an IE, `/nas/<ie>`".into(),
        )),
    }
}

/// [`ie_octets`] in `message`, of the IE that `names` names, in `scope`.
pub(crate) fn octets_at<M: TreeMessage>(message: &M, names: &[String], scope: Scope) -> Found {
    let mut entries = message.fields();
    if let Some((_, ciphered)) = message.protection() {
        entries.push((SECURITY_HEADER, Entry::Field));
        if let Some(ciphered) = ciphered {
            entries.push((CIPHERED, Entry::Octets(ciphered)));
        }
    }
    let header = message.header();
    let fields = header.iter().flat_map(Value::as_object).flatten();
    entries.extend(fields.map(|(name, _)| (name, Entry::Field)));
    let mut place = 0;
    message.ies(scope, &mut |field| {
        entries.push((field.printed, Entry::Ie(place)));
        place += 1;
    });
    if let Some(body) = message.any_body() {
        body.absent(&mut |name, _| entries.push((name, Entry::Absent)));
        if !body.unknown_ies().is_empty() {
            entries.push((UNKNOWN_IES, Entry::Field));
        }
    }
    let name = &names[0];
    let all: Vec<&str> = entries.iter().map(|(name, _)| *name).collect();
    let Some(at) = oxirush_utils::tree::named(&all, name) else {
        return Err((
            ErrorKind::NoSuchMember,
            format!("the message has no IE `{name}`"),
        ));
    };
    let (name, entry) = entries.swap_remove(at);
    let inside = || (ErrorKind::Refused, format!("`{name}` holds no message"));
    match (entry, &names[1..]) {
        (Entry::Absent, _) => Ok(None),
        (Entry::Octets(octets), []) => Ok(Some(octets)),
        (Entry::Field, []) => Err((
            ErrorKind::Refused,
            format!("`{name}` is a field of a header and has no octets of its own"),
        )),
        (Entry::Ie(at), rest) => {
            let mut found = None;
            let mut place = 0;
            message.ies(scope, &mut |field| {
                if place == at {
                    found = match rest {
                        [] => Some(Ok(Some(field.octets.hex().into()))),
                        rest => field.ie.and_then(|ie| ie.octets_inside(rest, field.scope)),
                    };
                }
                place += 1;
            });
            found.unwrap_or_else(|| Err(inside()))
        }
        _ => Err(inside()),
    }
}

/// The members of a tree, which are found by their names however these are
/// written: by the letters of a name ([`letters`]). A member that is `None`
/// is one that an edit takes out.
pub(crate) struct Entries {
    /// Each member by its name, in the order of the tree, until it is taken.
    members: Vec<(Cow<'static, str>, Option<Option<Value>>)>,
    /// The first and the last letter of the name of each member: names of
    /// the same letters have the same.
    ends: Vec<Ends>,
    /// The first letter of each name, as a bit of its code (0 for a name
    /// without letters), whether its member is still there or not: a name
    /// that starts with another is found without a search.
    starts: u128,
}

/// The first and the last letter of a name, 0 for a name without letters.
type Ends = (u8, u8);

/// The first and the last letter of `name`.
fn ends(name: &str) -> Ends {
    let mut letters = letters_of(name);
    let first = letters.next().unwrap_or(0);
    (first, letters.next_back().unwrap_or(first))
}

impl Entries {
    /// Check names once, before reading or editing the message.
    fn of(members: Map) -> Result<Self, Refusal> {
        // At most 64 optional IEs. The mandatory IEs, header fields and
        // unknown-ies together take fewer than 16 more slots in either system.
        if members.len() > 80 {
            return Err(
                format!("too many members in a NAS message, found {}", members.len()).into(),
            );
        }
        let members: Vec<_> = members
            .into_iter()
            .map(|(name, member)| (name, Some(Some(member))))
            .collect();
        let ends: Vec<_> = (members.iter()).map(|(name, _)| ends(name)).collect();
        // The first member that a later one names again, as the later one
        // that comes first has it.
        for (at, (name, _)) in members.iter().enumerate() {
            let twice = (0..at)
                .rev()
                .find(|&before| ends[before] == ends[at] && same_name(&members[before].0, name));
            if let Some(before) = twice {
                return Err(Refusal::duplicate(&members[before].0));
            }
        }
        let starts = (ends.iter()).fold(0, |starts, (first, _)| starts | letter_bit(*first));
        Ok(Self {
            members,
            ends,
            starts,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.members.iter().all(|(_, member)| member.is_none())
    }

    /// The changes to a message without an IE table.
    pub(crate) fn changes(self) -> impl Iterator<Item = (Cow<'static, str>, Option<Value>)> {
        self.members
            .into_iter()
            .filter_map(|(name, member)| member.map(|value| (name, value)))
    }

    /// The place of the member that `name` names, if it is still there. No
    /// two members have the same letters.
    fn find(&self, name: &str) -> Option<usize> {
        let first = letters_of(name).next().unwrap_or(0);
        if self.starts & letter_bit(first) == 0 {
            return None;
        }
        let ends = ends(name);
        let members = self.ends.iter().zip(&self.members);
        members.into_iter().position(|(its, (member, value))| {
            *its == ends && value.is_some() && same_name(member, name)
        })
    }

    /// The member that `name` names, taken out.
    fn remove(&mut self, name: &str) -> Option<Option<Value>> {
        self.find(name).and_then(|at| self.members[at].1.take())
    }

    /// The name of the first member left, in the order of the letters.
    fn first(self) -> Option<Cow<'static, str>> {
        let left = self
            .members
            .into_iter()
            .filter(|(_, member)| member.is_some());
        left.map(|(name, _)| name).min_by_key(|name| letters(name))
    }
}

/// The bit of the first letter `letter` of a name, which is ASCII, in
/// [`Entries`]: bit 0 for a name without letters.
fn letter_bit(letter: u8) -> u128 {
    1 << (letter & 0x7f)
}

/// The message that `members` write: `original` as an edit changes it, or
/// alone a message that has nothing but what the tree writes.
fn written<M: TreeMessage>(
    original: &M,
    members: Map,
    mode: Mode,
    scope: Scope,
    missing: &mut Vec<&'static str>,
) -> Result<M, Refusal> {
    let entries = Entries::of(members)?;
    written_entries(original, entries, mode, scope, missing)
}

/// [`written`] of the members `entries`.
fn written_entries<M: TreeMessage>(
    original: &M,
    mut entries: Entries,
    mode: Mode,
    scope: Scope,
    missing: &mut Vec<&'static str>,
) -> Result<M, Refusal> {
    let (alone, edit) = (mode != Mode::Edit, mode == Mode::Edit);
    // The message is edited in place: each field that the tree writes is
    // checked first, and then written, in the order of the fields of the
    // message, header first.
    let received = original;
    let mut message = original.clone();
    // The header that protects the message is written whole, as a field of
    // a header is, and a message that is ciphered by its octets.
    let mut protection = None;
    if let Some((kept, ciphered)) = original.protection() {
        // What an edit does not write is the message's own.
        let header = match entries.remove(SECURITY_HEADER) {
            None => kept,
            Some(None) => {
                return Err(Refusal::missing(SECURITY_HEADER));
            }
            Some(Some(written)) => match Form::of(&written) {
                Ok(Form::Value(_)) => written,
                Ok(Form::Octets(_)) => {
                    return Err(
                        Refusal::from("expected a value, found `octets`").at(SECURITY_HEADER)
                    );
                }
                Err(error) => return Err(error.at(SECURITY_HEADER)),
            },
        };
        let octets = match ciphered {
            Some(kept) => Some(match entries.remove(CIPHERED) {
                None => kept,
                Some(written) => {
                    let octets = octets_member(&written.unwrap_or_default(), CIPHERED)?;
                    oxirush_utils::tree::hex(&octets).into()
                }
            }),
            None => None,
        };
        protection = Some((header, octets));
    }
    // A member that an edit takes out is left out, and one that an edit does
    // not have is kept as the message has it.
    let take = |entries: &mut Entries, name: &str| match entries.remove(name) {
        Some(Some(entry)) => Taken::Written(entry),
        Some(None) => Taken::Out,
        None if edit => Taken::Kept,
        None => Taken::Out,
    };
    // The IEs that the table of the message has no place for, when the tree
    // lists them.
    let unknown = match take(&mut entries, UNKNOWN_IES) {
        Taken::Written(written) => {
            Some(unknown_ies(&written).map_err(|error| error.at(UNKNOWN_IES))?)
        }
        Taken::Out if edit => Some(crate::common::UnknownIes::new()),
        _ => None,
    };
    let mut failure: Option<Refusal> = None;
    let mut header = message.header();
    for (name, value) in header.iter_mut().flat_map(Value::as_object_mut).flatten() {
        let written = match take(&mut entries, name) {
            Taken::Kept => continue,
            Taken::Written(written) => Some(written),
            Taken::Out => None,
        };
        match written.as_ref().map(Form::of) {
            // A field that reads as a name takes the number of one too.
            Some(Ok(Form::Value(written))) => {
                let named = match (&*value, written.as_u64()) {
                    (Value::String(_), Some(number)) => M::header_name(name, number),
                    _ => None,
                };
                *value = named.unwrap_or_else(|| written.clone());
            }
            Some(Err(error)) => refuse(&mut failure, error.at(name)),
            None if M::SPARE.contains(&name) => {}
            None if alone => refuse(&mut failure, Refusal::missing(name)),
            _ => refuse(
                &mut failure,
                Refusal::from("expected a value, found `octets`").at(name),
            ),
        }
    }
    // An optional IE that the message does not have stays out when the
    // tree leaves it out. One that a member left writes is added without a
    // value, and then written as any other.
    let mut added = Vec::new();
    if let Some(body) = original.any_body() {
        body.absent(&mut |name, _| {
            let Some(at) = entries.find(name) else {
                return;
            };
            match &entries.members[at].1 {
                Some(None) => entries.members[at].1 = None,
                _ => {
                    if let Some(slot) = message.slot(name) {
                        slot.add();
                        added.push(name);
                    }
                }
            }
        });
    }
    // What the tree writes of each IE: taken out, its octets, or the value
    // to write it from.
    let mut cleared = Vec::new();
    let mut octets_written = Vec::new();
    let mut values = Vec::new();
    message.ies(scope, &mut |visited| {
        let (name, optional) = (visited.printed, visited.optional);
        // An IE that the tree leaves out is taken out of the message.
        let written = match take(&mut entries, name) {
            Taken::Kept => return,
            Taken::Written(written) => written,
            Taken::Out if optional => return cleared.push(name),
            Taken::Out if mode == Mode::Incomplete => return missing.push(name),
            Taken::Out if alone => {
                return refuse(&mut failure, Refusal::missing(name));
            }
            Taken::Out => {
                let why = format!("cannot remove the mandatory IE `{name}`");
                return refuse(&mut failure, Refusal::absent(name, why));
            }
        };
        // What is written of an IE that is added is written, whatever it
        // is, and so is each IE of a message that the tree describes
        // alone: octets that happen to be those of an IE without a value
        // are still the ones to send.
        let fresh = alone || added.contains(&name);
        match Form::of(&written) {
            Err(error) => refuse(&mut failure, error.at(name)),
            Ok(Form::Octets(octets)) => {
                if fresh || *octets != Value::from(visited.octets.hex()) {
                    match octets_value(octets, visited.octets.size()) {
                        Ok(octets) => octets_written.push((name, octets)),
                        Err(error) => refuse(&mut failure, error.at(name)),
                    }
                }
            }
            Ok(Form::Value(value)) => {
                let value_of = || visited.ie.and_then(|ie| ie.value(visited.scope));
                if fresh || Some(value) != value_of().as_ref() {
                    values.push((name, written));
                }
            }
        }
    });
    if let Some(name) = entries.first() {
        // The IEs of the message, which the error lists.
        let mut ie_names = Vec::new();
        message.ies(scope, &mut |visited| ie_names.push(visited.printed));
        if let Some(body) = message.any_body() {
            body.absent(&mut |absent, _| ie_names.push(absent));
        }
        return Err(readable::unknown(&name, &ie_names, "IE"));
    }
    if let Some(failure) = failure {
        return Err(failure);
    }
    if let Some((header, octets)) = &protection {
        message.set_protection(header, octets.as_ref())?;
    }
    if let Some(header) = &header {
        message.set_header(header)?;
    }
    for name in cleared {
        if let Some(slot) = message.slot(name) {
            slot.clear();
        }
    }
    for (name, octets) in octets_written {
        if let Some(slot) = message.slot(name) {
            slot.set_octets(&octets);
        }
    }
    if values.is_empty() {
        return with_unknown_ies(message, received, unknown);
    }
    // The IEs of the values, encoded once the octets that are written are
    // the message's: an IE that says how another is read is among them.
    let mut encoded = Vec::new();
    message.ies(scope, &mut |visited| {
        let name = visited.printed;
        let Some(at) = values.iter().position(|(written, _)| *written == name) else {
            return;
        };
        let (_, value) = values.swap_remove(at);
        let Some(ie) = visited.ie else {
            let why = "expected the `octets` of the IE, which has no value to write";
            refuse(
                &mut failure,
                Refusal::from(why)
                    .classified(ErrorKind::OctetsOnly)
                    .at(name),
            );
            return;
        };
        match ie.encoded_ie(&value, visited.scope) {
            Ok(ie) => encoded.push((name, ie)),
            Err(error) => refuse(&mut failure, error.at(name)),
        }
    });
    if let Some(failure) = failure {
        return Err(failure);
    }
    for (name, ie) in encoded {
        if let Some(slot) = message.slot(name) {
            slot.put(ie);
        }
    }
    with_unknown_ies(message, received, unknown)
}

/// Keeps `refusal` in `failure`, if it is the first: what is wrong with an IE can come
/// from an IE before it.
fn refuse(failure: &mut Option<Refusal>, refusal: Refusal) {
    failure.get_or_insert(refusal);
}

/// An edit of `unknown-ies` replaces the raw IEs at the end of the message.
fn with_unknown_ies<M: TreeMessage>(
    mut message: M,
    received: &M,
    unknown: Option<crate::common::UnknownIes>,
) -> Result<M, Refusal> {
    let Some(unknown) = unknown else {
        return Ok(message);
    };
    let kept = received.any_body().map(|body| body.kept().0);
    if kept.is_none_or(|kept| kept != unknown) {
        match message.any_body_mut() {
            Some(body) => {
                let mut raw = Vec::new();
                for ie in unknown.iter() {
                    raw.push(ie.iei);
                    raw.extend_from_slice(ie.data);
                }
                body.read_raw_ies(&raw)
                    .map_err(|error| Refusal::from(error).at(UNKNOWN_IES))?;
                if *body.unknown_ies() != unknown {
                    let why = "expected one ignored IE per entry, found octets that change the decoded fields or IE boundaries";
                    return Err(Refusal::from(why).at(UNKNOWN_IES));
                }
            }
            None if !unknown.is_empty() => {
                return Err(format!(
                    "a message without IEs of its own cannot have `{UNKNOWN_IES}`"
                )
                .into());
            }
            None => {}
        }
    }
    Ok(message)
}

/// How the value of an IE type of [`decoded_ie`] is read from its octets
/// and written in them.
pub(crate) struct Coded<T, F> {
    /// The value of the octets, if they have one.
    pub(crate) decode: fn(&T) -> Option<F>,
    /// The IE with the octets of the value, from the IE that it is written
    /// over.
    pub(crate) encode: fn(&T, F) -> Result<T, ValueError>,
}

impl<T: Decoded, F: Readable + Clone + PartialEq> Coded<T, F> {
    /// The value of `ie` as its readable form gives it, if it writes the IE
    /// back. Octets that `decode` reads and `encode` does not write have no
    /// value.
    ///
    /// The readable form can say less than the decoded value: a timer in a list
    /// is its seconds, whatever its unit.
    pub(crate) fn value(&self, ie: &T) -> Option<F> {
        self.read(ie).map(|(value, _)| value)
    }

    /// The readable form of the value of `ie` ([`Self::value`]).
    pub(crate) fn tree(&self, ie: &T) -> Option<Value> {
        self.read(ie).map(|(_, tree)| tree)
    }

    /// The value of `ie` ([`Self::value`]) and its readable form.
    fn read(&self, ie: &T) -> Option<(F, Value)> {
        self.read_back(ie, (self.decode)(ie)?)
    }

    /// The value that the readable form of `decoded` gives, and that form, if
    /// the value writes `ie` back.
    fn read_back(&self, ie: &T, decoded: F) -> Option<(F, Value)> {
        let tree = readable::to_value(&decoded).ok()?;
        let value: F = readable::from_value(&tree).ok()?;
        self.writes_back(ie, &value).then_some((value, tree))
    }

    /// Whether encoding `value` over `ie` gives an IE that reads as it.
    fn writes_back(&self, ie: &T, value: &F) -> bool {
        let Ok(again) = (self.encode)(ie, value.clone()) else {
            return false;
        };
        again == *ie || self.reads(&again, value)
    }

    /// Whether `ie` has the value `value`, which was read from a readable
    /// form: the same value, or one of the same readable form.
    fn reads(&self, ie: &T, value: &F) -> bool {
        let Some(decoded) = (self.decode)(ie) else {
            return false;
        };
        // A value read from a readable form shows a form that reads as it
        // again: an IE that decodes to it reads as it without reading it.
        if decoded == *value {
            let reads = self.writes_back(ie, value);
            debug_assert_eq!(reads, self.reads_back(ie, decoded, value));
            return reads;
        }
        self.reads_back(ie, decoded, value)
    }

    /// Whether `ie`, which decodes to `decoded`, has the value `value`, read
    /// back from the readable form of `decoded`.
    fn reads_back(&self, ie: &T, decoded: F, value: &F) -> bool {
        match self.read_back(ie, decoded) {
            Some((read, _)) if read == *value => true,
            Some((read, _)) => readable::to_value(&read).ok() == readable::to_value(value).ok(),
            None => false,
        }
    }

    /// The value of `ie` where it writes the IE back alone, as
    /// [`Ie::written_back`] says of it: the IE that the value writes means
    /// what `ie` means; `by_value` says of an IE whose value says all that
    /// its octets mean without deciding them.
    pub(crate) fn shown(&self, ie: &T, by_value: fn(&T) -> bool, scope: Scope) -> Option<Value> {
        let (value, tree) = self.read(ie)?;
        let new = (self.encode)(&T::unwritten(), value.clone()).ok()?;
        // The IE itself has the value that was read of it, and means what it
        // means.
        let back = new == *ie
            || ((by_value(ie) || by_value(&new))
                && self.reads(&new, &value)
                && new.meant(scope) == ie.meant(scope));
        back.then_some(tree)
    }

    /// The IE that stands for those that mean what `ie` means, where
    /// `by_value` says that its value says all that they mean.
    pub(crate) fn meant(&self, ie: &T, by_value: fn(&T) -> bool) -> T {
        let written = || (self.encode)(&T::unwritten(), self.value(ie)?).ok();
        match by_value(ie) {
            true => written().unwrap_or_else(|| ie.clone()),
            false => ie.clone(),
        }
    }

    /// `ie` with the octets of the readable form `value`, if it reads as
    /// that value.
    pub(crate) fn built(&self, ie: &T, value: &Value, scope: Scope) -> Result<T, Refusal> {
        let typed: F = readable::from_value(value)?;
        let new = (self.encode)(ie, typed.clone()).map_err(|error| Refusal::of(error, value))?;
        match self.reads(&new, &typed) {
            true => Ok(new),
            false => carried(new, &readable::to_value(&typed)?, scope),
        }
    }
}

/// Why the value `value` does not write an IE, which it leaves with
/// `octets` octets where the IE has more.
pub(crate) fn too_short(value: &Value, octets: usize) -> Refusal {
    let why = match value.as_object().is_some_and(Map::is_empty) {
        true => format!("expected at least one member of the IE, found {value}"),
        false => format!(
            "expected a member for each octet of the IE, found {} for {octets} of them",
            readable::written(value)
        ),
    };
    why.into()
}

/// `ie`, if `written` is the value its octets have; else what they have.
pub(crate) fn carried<T: Decoded>(ie: T, written: &Value, scope: Scope) -> Result<T, Refusal> {
    match ie.decoded(scope) {
        Some(carried) if carried == *written => Ok(ie),
        Some(carried) => Err(format!(
            "cannot write {}: the IE would read as {}",
            readable::typed(written),
            readable::typed(&carried)
        )
        .into()),
        None => {
            let octets = readable::to_value(&ie)?;
            let octets = octets.get("value").unwrap_or(&octets);
            Err(format!(
                "cannot write {}: the IE would have the octets {}, which read as no value",
                readable::typed(written),
                readable::typed(octets)
            )
            .into())
        }
    }
}

/// The members of a value that is an object, for the macros below.
pub(crate) fn members(value: &Value) -> Result<&Map, Refusal> {
    (value.as_object()).ok_or_else(|| {
        let found = readable::type_of(value);
        Refusal::from(format!(
            "expected an object of the members of the IE, found {found}"
        ))
    })
}

/// The algorithms that the octets of a capability have the bits of, by number.
pub(crate) fn supported(octets: &[u8]) -> Vec<u16> {
    let bits = octets
        .iter()
        .flat_map(|octet| (0..8).map(move |bit| octet & 0x80 >> bit != 0));
    (0..)
        .zip(bits)
        .filter_map(|(number, set)| set.then_some(number))
        .collect()
}

/// Octets as the numbers they are, where an IE has a list of identities.
pub(crate) fn numbers(octets: &[u8]) -> Vec<u16> {
    octets.iter().copied().map(u16::from).collect()
}

/// The octets of a list of numbers, each a `member` that is `min` to `max`.
pub(crate) fn octets(
    member: &'static str,
    numbers: &[u16],
    min: u8,
    max: u8,
) -> Result<Vec<u8>, ValueError> {
    (numbers.iter().enumerate())
        .map(|(entry, number)| {
            within(member, *number, min.into(), max.into())
                .map(|number| number as u8)
                .map_err(|error| error.at(entry))
        })
        .collect()
}

/// A value that is a name where the specification has one, else a number:
/// a coded value, or a timer that runs or is `deactivated`.
#[derive(Clone, PartialEq)]
pub(crate) enum Code<E, N = u8> {
    Name(E),
    Number(N),
}

impl<E, N> Code<E, N> {
    /// `number`, by the name it has, if any.
    pub(crate) fn of(name: Option<E>, number: N) -> Self {
        name.map_or(Self::Number(number), Self::Name)
    }
}

impl<E: readable::Readable, N: readable::Readable> readable::Readable for Code<E, N> {
    const TAKES: &'static tree::Takes = &tree::Takes::OneOf(&[E::TAKES, N::TAKES]);

    fn shown(&self, held: &'static str) -> Value {
        match self {
            Self::Name(name) => name.shown(held),
            Self::Number(number) => number.shown(held),
        }
    }

    /// A number, also written `"0x…"`, is read as one and anything else as
    /// a name, so that the error for a name that does not exist lists those
    /// that do.
    fn read(value: &Value) -> Result<Self, Refusal> {
        let hexadecimal = |text: &str| text.starts_with("0x") || text.starts_with("0X");
        if value.is_number() || value.as_str().is_some_and(hexadecimal) {
            return N::read(value).map(Self::Number);
        }
        // A name that has contents is the one member of an object
        if value.is_object() && !matches!(E::TAKES, tree::Takes::Named(_)) {
            return E::read(value).map(Self::Name);
        }
        let text = (value.as_str()).ok_or_else(|| readable::invalid_type(value, E::OR_NUMBER))?;
        // A number in a text, as the specifications write a cause
        match text.strip_prefix('#').unwrap_or(text).parse::<u64>() {
            Ok(number) => {
                let example = match readable::hides() {
                    true => String::new(),
                    false => format!(", as {number}"),
                };
                let found = readable::written(value);
                Err(format!("expected a number without quotes{example}, found {found}").into())
            }
            Err(_) => E::read(value).map(Self::Name),
        }
    }
}

/// The value of a GPRS timer: its seconds, or that it is deactivated.
pub(crate) type Timer = Code<Deactivated, u64>;

/// A PLMN identity as a tree writes it: `"208-93"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlmnText(pub(crate) Plmn);

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct PlmnText(Plmn as plmn));

/// The PLMN identities of a list, as a tree writes them.
pub(crate) fn plmn_texts(plmns: Vec<Plmn>) -> Vec<PlmnText> {
    plmns.into_iter().map(PlmnText).collect()
}

/// The PLMN identities that a tree writes.
pub(crate) fn plmns(texts: &[PlmnText]) -> Vec<Plmn> {
    texts.iter().map(|text| text.0).collect()
}

/// A tracking area identity of either system as a tree writes it:
/// `{"plmn": "208-93", "tac": 1}`.
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct TaiForm<T>(pub(crate) T);

impl<T: crate::common::plmn::TaiParts> readable::Readable for TaiForm<T> {
    const TAKES: &'static tree::Takes =
        crate::common::forms::tai::of(core::marker::PhantomData::<T>);

    fn shown(&self, _: &'static str) -> Value {
        crate::common::forms::tai::shown(&self.0)
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        crate::common::forms::tai::read(value).map(Self)
    }
}

/// The name of a timer that does not run.
#[derive(Clone, PartialEq)]
pub(crate) enum Deactivated {
    Deactivated,
}

impl readable::Readable for Deactivated {
    const TAKES: &'static tree::Takes = &tree::Takes::Named(&["deactivated"]);
    const OR_NUMBER: &'static str = "a number of seconds or \"deactivated\"";

    fn shown(&self, _: &'static str) -> Value {
        "deactivated".into()
    }

    fn read(value: &Value) -> Result<Self, Refusal> {
        match value
            .as_str()
            .is_some_and(|name| same_name(name, "deactivated"))
        {
            true => Ok(Self::Deactivated),
            false => Err(readable::invalid_type(value, Self::OR_NUMBER)),
        }
    }
}

/// The single-bit flags of an IE type, as `nas_ie_flags!` lists them.
pub(crate) trait Flags {
    /// Every flag by its name, each a flag in a tree.
    const FLAG_TAKES: &'static [(&'static str, &'static tree::Takes)];

    /// Every flag by its name.
    fn flags(&self) -> Vec<(&'static str, bool)>;

    /// Set the flag `name`; `false` when the IE has no such flag.
    fn set_flag(&mut self, name: &str, value: bool) -> bool;

    /// Whether the IE has no octet of flags yet.
    fn is_empty(&self) -> bool;
}

/// A row of the table of a message (chapter 8 of TS 24.501 and TS 24.301).
///
/// ```
/// use oxirush_nas::nas_5gs::GmmMessageType;
/// use oxirush_nas::tree::Takes;
///
/// let accept = GmmMessageType::RegistrationAccept.ies();
/// let t3512 = accept.iter().find(|ie| ie.name == "t3512-value").ok_or("no such IE")?;
/// assert_eq!((t3512.iei, t3512.mandatory, t3512.length), (&[0x5e][..], false, Some((3, 3))));
/// // Its seconds, or that it is deactivated.
/// assert!(matches!(
///     t3512.takes,
///     Takes::OneOf([Takes::Named(["deactivated"]), Takes::Number(_)])
/// ));
/// # Ok::<(), &str>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IeRow {
    /// The name of the IE in the tree of the message.
    pub name: &'static str,
    /// The IEIs of an optional IE. Empty for a mandatory one.
    pub iei: &'static [u8],
    /// Whether the IE is mandatory.
    pub mandatory: bool,
    /// The smallest and the largest number of octets of the IE in the message,
    /// with its IEI. The largest is `usize::MAX` if the table has no limit.
    pub length: Option<(usize, usize)>,
    /// The values that the IE takes in the tree of the message. Every IE also
    /// takes `{"octets": …}`.
    pub takes: &'static tree::Takes,
}

/// A message that ends before a mandatory IE, as `read_incomplete` of a 5G or
/// 4G `Message` returns it.
///
/// ```
/// use oxirush_nas::nas_eps::Message;
/// use oxirush_nas::{DecodeOptions, Incomplete, tree};
///
/// // ATTACH REQUEST that ends after its EPS attach type and its NAS key set
/// // identifier, before its EPS mobile identity
/// let octets = [0x07, 0x41, 0x71];
/// let read: Option<Incomplete> = Message::read_incomplete(&octets, DecodeOptions::STRICT);
/// let read = read.ok_or("not incomplete")?;
/// assert_eq!(read.missing[0].to_string(), "eps-mobile-identity");
/// assert_eq!(read.tree.get("eps-attach-type"), Some(&tree!("eps-attach")));
///
/// // It writes back the octets that it was read from
/// assert_eq!(Message::write_incomplete(read.tree)?, octets);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incomplete {
    /// The tree of the message, without the missing IEs.
    pub tree: Value,
    /// The missing mandatory IEs, in the order of the message table.
    pub missing: Vec<crate::common::IeName>,
}

impl Incomplete {
    /// The tree `tree` of a message whose IEs `missing` are blank, without
    /// those IEs.
    pub(crate) fn of(mut tree: Value, missing: Vec<crate::common::IeName>) -> Self {
        if let Some(members) = tree.as_object_mut() {
            for ie in &missing {
                members.shift_remove(&ie.to_string());
            }
        }
        Self { tree, missing }
    }
}

/// The rows of the messages of the variants `kinds`, each IE once.
pub(crate) fn ies(kinds: &[&str], ies: fn(&str) -> Option<&'static [IeRow]>) -> Vec<IeRow> {
    let mut rows: Vec<IeRow> = Vec::new();
    for row in kinds.iter().filter_map(|kind| ies(kind)).flatten() {
        if !rows.iter().any(|known| known.name == row.name) {
            rows.push(*row);
        }
    }
    rows
}

/// What the value of an IE type takes in the tree of a message: the value
/// of a type whose octets have one ([`Decoded`]), or `{"octets": …}`.
pub(crate) trait IeTakes {
    const IE_TAKES: &'static tree::Takes;
}

impl<T: Decoded> IeTakes for T {
    const IE_TAKES: &'static tree::Takes = T::VALUE_TAKES;
}

/// What an IE whose tree is its octets alone takes.
pub(crate) const OCTETS_ALONE: &tree::Takes =
    &tree::Takes::Members(None, &[("octets", &tree::Takes::Octets(None))]);

/// [`IeTakes`] of the IE types whose tree is their octets alone.
macro_rules! octets_alone {
    ($($ie:ty),+ $(,)?) => {$(
        impl $crate::common::message_tree::IeTakes for $ie {
            const IE_TAKES: &'static oxirush_utils::tree::Takes = $crate::common::message_tree::OCTETS_ALONE;
        }
    )+};
}

pub(crate) use octets_alone;

/// The members of `first` then those of `second`, `N` of them: what the
/// value of an IE of members and flags takes.
pub(crate) const fn joined<const N: usize>(
    first: &[(&'static str, &'static tree::Takes)],
    second: &[(&'static str, &'static tree::Takes)],
) -> [(&'static str, &'static tree::Takes); N] {
    let mut all = [("", &tree::Takes::Flag); N];
    let mut at = 0;
    while at < first.len() {
        all[at] = first[at];
        at += 1;
    }
    while at < N {
        all[at] = second[at - first.len()];
        at += 1;
    }
    all
}

/// The octets of the flags and the fields of an IE: a half octet is always
/// there.
pub(crate) trait FlagOctets {
    fn none(&self) -> bool;

    /// One more octet of zeros; `false` for octets that do not grow.
    fn longer(&mut self) -> bool;

    /// Without the last octet, when it is zero and more than `least`
    /// octets are there; `false` when the octets stay as they are.
    fn shorter(&mut self, least: usize) -> bool;

    /// How many bits there are.
    fn bits(&self) -> usize;

    /// The bit `bit`, counted from the lowest of the first octet.
    fn bit(&self, bit: usize) -> bool;

    /// Change the bit `bit`.
    fn flip(&mut self, bit: usize);
}

impl FlagOctets for crate::common::Octets<'_> {
    fn none(&self) -> bool {
        self.is_empty()
    }

    fn longer(&mut self) -> bool {
        self.push(0);
        true
    }

    fn shorter(&mut self, least: usize) -> bool {
        let last = self.len() > least && self.last() == Some(&0);
        if last {
            self.truncate(self.len() - 1);
        }
        last
    }

    fn bits(&self) -> usize {
        8 * self.len()
    }

    fn bit(&self, bit: usize) -> bool {
        self[bit / 8] >> (bit % 8) & 1 == 1
    }

    fn flip(&mut self, bit: usize) {
        self[bit / 8] ^= 1 << (bit % 8);
    }
}

impl FlagOctets for u8 {
    fn none(&self) -> bool {
        false
    }

    fn longer(&mut self) -> bool {
        false
    }

    fn shorter(&mut self, _: usize) -> bool {
        false
    }

    fn bits(&self) -> usize {
        8
    }

    fn bit(&self, bit: usize) -> bool {
        *self >> bit & 1 == 1
    }

    fn flip(&mut self, bit: usize) {
        *self ^= 1 << bit;
    }
}

/// An IE type that [`fields_ie!`] gives a value: its octets.
pub(crate) trait Fields: Clone {
    fn octets(&mut self) -> &mut dyn FlagOctets;
}

/// What the setter of a member says of the value that it wrote: nothing, and
/// the member is read back to see that the IE has it, or whether the IE has
/// it exactly as it was written.
pub(crate) trait Wrote {
    /// Whether the IE has the value exactly as it was written, or why the
    /// setter refuses it.
    fn exact(self) -> Result<bool, ValueError>;
}

impl Wrote for () {
    fn exact(self) -> Result<bool, ValueError> {
        Ok(false)
    }
}

impl Wrote for bool {
    fn exact(self) -> Result<bool, ValueError> {
        Ok(self)
    }
}

impl<T: Wrote> Wrote for Result<T, ValueError> {
    fn exact(self) -> Result<bool, ValueError> {
        self?.exact()
    }
}

/// Write the coded value of a field of `ie`: by its name with `named`, the
/// setter of the type, or as the number that `raw` reads back. A number is
/// the code itself, whether the specification names it or not: `true` when
/// the IE has it, which then reads as its name if it has one.
pub(crate) fn write_code<T: Fields + Readable, E>(
    ie: &mut T,
    code: Code<E>,
    named: fn(&mut T, E),
    raw: fn(&T) -> u8,
) -> bool {
    match code {
        Code::Name(name) => {
            named(ie, name);
            false
        }
        Code::Number(number) => {
            set_number(ie, number, raw);
            raw(ie) == number
        }
    }
}

/// Writes `number` in the bits that `raw` reads. It is for a code without a
/// name, which has no setter.
///
/// It tries which bits change what `raw` reads, and takes the first combination
/// that reads as `number`. It does nothing if there is none.
fn set_number<T: Fields + Readable>(ie: &mut T, number: u8, raw: fn(&T) -> u8) {
    let field = |ie: &mut T| -> Vec<usize> {
        let read = raw(ie);
        let mut bits = Vec::new();
        for bit in 0..ie.octets().bits() {
            ie.octets().flip(bit);
            if raw(ie) != read {
                bits.push(bit);
            }
            ie.octets().flip(bit);
        }
        bits
    };
    let mut written = ie.clone();
    let mut bits = field(&mut written);
    // A field beyond the octets that the IE has: a setter gives it them,
    // and the length that they have.
    for _ in 0..16 {
        if !bits.is_empty() || !written.octets().longer() {
            break;
        }
        bits = field(&mut written);
    }
    if bits.is_empty() || bits.len() > 8 {
        return;
    }
    for combination in 0..1_u16 << bits.len() {
        for (at, bit) in bits.iter().enumerate() {
            if written.octets().bit(*bit) != (combination >> at & 1 == 1) {
                written.octets().flip(*bit);
            }
        }
        if raw(&written) == number {
            *ie = written;
            return;
        }
    }
}

/// Set the flag `name` of `ie` as the member of a value has it. In an IE
/// that is `built` from the value, every flag written has its octet.
pub(crate) fn set_flag<T: Flags>(
    ie: &mut T,
    name: &str,
    value: &Value,
    built: bool,
) -> Result<(), Refusal> {
    let flags = ie.flags();
    let names: Vec<_> = flags.iter().map(|(flag, _)| *flag).collect();
    let Some(flag) = readable::named(&names, name) else {
        return Err(format!(
            "unknown member {name:?}, expected one of {}",
            readable::quoted(&names)
        )
        .into());
    };
    let current = flags.contains(&(*flag, true));
    let value =
        (value.as_bool()).ok_or_else(|| readable::invalid_type(value, "true or false").at(flag))?;
    // A flag that is as written is left alone: setting one extends the
    // value up to its octet.
    if (built || current != value)
        && !(ie.set_flag(flag, value) && ie.flags().contains(&(*flag, value)))
    {
        let why = format!("cannot write {value}: it would read as {}", !value);
        return Err(Refusal::from(why).at(flag));
    }
    Ok(())
}

/// [`Decoded`] for an IE type: its value is a `$form`, which `$decode`
/// reads and `$encode` builds the IE of. Octets that `$decode` reads and
/// `$encode` does not build have no value: what a tree shows can be
/// written.
macro_rules! decoded_ie {
    ($ie:ty: $form:ty, $decode:expr, $encode:expr) => {
        $crate::common::message_tree::decoded_ie!($ie: $form, $decode, $encode, meant: |_| false);
    };
    // After `meant:`, when the value of an IE says all that its octets mean,
    // though it does not decide them: the IE then stands with all those of
    // its value, in the form that the value is written in.
    ($ie:ty: $form:ty, $decode:expr, $encode:expr, meant: $meant:expr) => {
        impl $ie {
            /// How the value of the IE is read and written.
            const CODED: $crate::common::message_tree::Coded<Self, $form> =
                $crate::common::message_tree::Coded { decode: $decode, encode: $encode };
        }

        impl $crate::common::message_tree::Decoded for $ie {
            const VALUE_TAKES: &'static oxirush_utils::tree::Takes = <$form as $crate::common::readable::Readable>::TAKES;

            fn unwritten() -> Self {
                <$ie>::blank()
            }

            fn meant(&self, _: $crate::common::message_tree::Scope) -> Self {
                Self::CODED.meant(self, $meant)
            }

            fn decoded(&self, _: $crate::common::message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
                Self::CODED.tree(self)
            }

            fn with_decoded(
                &self,
                value: &oxirush_utils::tree::Value,
                scope: $crate::common::message_tree::Scope,
            ) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                Self::CODED.built(self, value, scope)
            }

            fn shown_value(
                &self,
                scope: $crate::common::message_tree::Scope,
            ) -> Option<oxirush_utils::tree::Value> {
                Self::CODED.shown(self, $meant, scope)
            }
        }
    };
}

/// [`Decoded`] for an IE type that is one coded value in a `u8`: `$name`
/// reads the name and `$from` builds the IE of a name. A number that does
/// not encode back from its name stays a number, and a number that is
/// written is the code, whether it has a name or not.
macro_rules! code_ie {
    ($ie:ty, $code:ty, $name:expr, $from:expr) => {
        impl $crate::common::message_tree::Decoded for $ie {
            const VALUE_TAKES: &'static oxirush_utils::tree::Takes =
                <$crate::common::message_tree::Code<$code> as $crate::common::readable::Readable>::TAKES;

            fn unwritten() -> Self {
                <$ie>::blank()
            }
            fn decoded(
                &self,
                _: $crate::common::message_tree::Scope,
            ) -> Option<oxirush_utils::tree::Value> {
                let name: fn(&$ie) -> Option<$code> = $name;
                let from: fn($code) -> _ = $from;
                let name = name(self).filter(|code| from(*code).value == self.value);
                let code = $crate::common::message_tree::Code::of(name, self.value);
                $crate::common::readable::to_value(&code).ok()
            }

            fn with_decoded(
                &self,
                value: &oxirush_utils::tree::Value,
                scope: $crate::common::message_tree::Scope,
            ) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                use $crate::common::message_tree::Code;
                let from: fn($code) -> _ = $from;
                match $crate::common::readable::from_value::<Code<$code>>(value)? {
                    Code::Name(code) => {
                        let written =
                            $crate::common::readable::to_value(&Code::<$code>::Name(code))?;
                        $crate::common::message_tree::carried(from(code), &written, scope)
                    }
                    Code::Number(number) => {
                        let new = <$ie>::new(number);
                        match new.value == number {
                            true => Ok(new),
                            false => Err(format!(
                                "cannot write {number}: the IE would read as {}",
                                new.value
                            ).into()),
                        }
                    }
                }
            }
        }
    };
}

/// [`Decoded`] for an IE type whose octets are one named value: `$get`
/// reads the name and `$from` builds the IE of a name. Octets that are not
/// those of their name have no value.
macro_rules! named_ie {
    ($ie:ty, $name:ty, $get:expr, $from:expr) => {
        $crate::common::message_tree::decoded_ie!(
            $ie: $name,
            |ie| {
                let get: fn(&$ie) -> Option<$name> = $get;
                let from: fn($name) -> core::result::Result<_, $crate::common::ValueError> = $from;
                get(ie).filter(|name| from(*name).is_ok_and(|named| named.value == ie.value))
            },
            |_, name| {
                let from: fn($name) -> core::result::Result<_, $crate::common::ValueError> = $from;
                from(name)
            }
        );
    };
}

/// [`Decoded`] for an IE type with several typed fields. Its value is an object
/// of `"member": getter, setter;`, and of the flags of the type after `flags`.
///
/// Encoding sets each member that differs from the IE, and every member of an
/// IE without octets. After `exact`, octets that the members do not write back
/// have no value, such as digits that are no digits.
macro_rules! fields_ie {
    ($ie:ident $(<$life:lifetime>)? { $($key:literal: $get:expr, $set:expr;)* } $($flags:ident)?) => {
        impl $crate::common::message_tree::Fields for $ie$(<$life>)? {
            fn octets(&mut self) -> &mut dyn $crate::common::message_tree::FlagOctets {
                &mut self.value
            }
        }

        impl $ie$(<$life>)? {
            /// `onto` with the members of this IE written in it, as a value
            /// that has them writes them: every member where `built`, and
            /// else those that differ. `None` where a member is not written
            /// as it is.
            fn members_onto(&self, mut onto: Self, built: bool) -> Option<Self> {
                $(
                    let get: fn(&Self) -> _ = $get;
                    let set: fn(&mut Self, _) -> _ = $set;
                    let member = get(self);
                    if built || get(&onto) != member {
                        #[allow(clippy::let_unit_value)]
                        let wrote = set(&mut onto, member.clone());
                        let exact = $crate::common::message_tree::Wrote::exact(wrote).ok()?;
                        if !exact && get(&onto) != member {
                            return None;
                        }
                    }
                )*
                $crate::common::message_tree::fields_ie!(@onto self, onto, built $(, $flags)?);
                Some(onto)
            }
        }

        impl $crate::common::message_tree::Decoded for $ie$(<$life>)? {
            const VALUE_TAKES: &'static oxirush_utils::tree::Takes =
                $crate::common::message_tree::fields_ie!(@takes $ie { $($key: $get;)* } $($flags)?);

            fn unwritten() -> Self {
                <$ie>::blank()
            }

            fn meant(&self, _: $crate::common::message_tree::Scope) -> Self {
                $crate::common::message_tree::fields_ie!(@meant self $(, $flags)?)
            }

            fn decoded(&self, _: $crate::common::message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
                #[allow(unused_mut)]
                let mut members = oxirush_utils::tree::Map::new();
                $(
                    let get: fn(&Self) -> _ = $get;
                    let member = $crate::common::readable::to_value(&get(self)).ok()?;
                    members.insert($key, member);
                )*
                $crate::common::message_tree::fields_ie!(@flags self, members $(, $flags)?);
                let members: oxirush_utils::tree::Value = members.into();
                $crate::common::message_tree::fields_ie!(@shown self, members $(, $flags)?)
            }

            fn with_decoded(
                &self,
                value: &oxirush_utils::tree::Value,
                _: $crate::common::message_tree::Scope,
            ) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                #[allow(unused_imports)]
                use $crate::common::readable::{from_value, same_name, to_value};
                let mut ie = self.clone();
                // An IE without octets is built from the value: a member
                // that is written has its octet, whatever it is.
                #[allow(unused_variables)]
                let built = $crate::common::message_tree::FlagOctets::none(&self.value);
                for (name, written) in $crate::common::message_tree::members(value)? {
                    $(
                        if same_name(name, $key) {
                            let get: fn(&Self) -> _ = $get;
                            let set: fn(&mut Self, _) -> _ = $set;
                            if built || to_value(&get(&ie))? != *written {
                                let typed = from_value(written).map_err(|error| error.at($key))?;
                                let typed_form = to_value(&typed)?;
                                // A setter that says nothing of what it wrote
                                // is checked by what the IE now reads as.
                                #[allow(clippy::let_unit_value)]
                                let wrote = set(&mut ie, typed);
                                let exact = $crate::common::message_tree::Wrote::exact(wrote)
                                    .map_err(|error| $crate::common::refusal::Refusal::of(error, written).at($key))?;
                                let now = to_value(&get(&ie))?;
                                if !exact && now != typed_form {
                                    let why = format!("cannot write {written}: it would read as {now}");
                                    return Err($crate::common::refusal::Refusal::from(why).at($key));
                                }
                            }
                            continue;
                        }
                    )*
                    $crate::common::message_tree::fields_ie!(@member [$($key),*] self, ie, name, written $(, $flags)?);
                }
                // An IE that is built has the octets of the members that are
                // written: a value that writes none says nothing of the IE,
                // and one that leaves it with fewer octets than the IE is
                // received with writes too few of them.
                #[allow(unused_imports)]
                use $crate::common::IeRules;
                if built {
                    $crate::common::message_tree::fields_ie!(@shortest ie $(, $flags)?);
                }
                if built
                    && ($crate::common::message_tree::members(value)?.is_empty()
                        || !ie.receiver_length_ok())
                {
                    let bits = $crate::common::message_tree::Fields::octets(&mut ie).bits();
                    return Err($crate::common::message_tree::too_short(value, bits / 8));
                }
                Ok(ie)
            }

            // What `written_back` says of the value of the IE, on the typed
            // members.
            fn shown_value(
                &self,
                scope: $crate::common::message_tree::Scope,
            ) -> Option<oxirush_utils::tree::Value> {
                #[allow(unused_imports)]
                use $crate::common::IeRules;
                use $crate::common::message_tree::Decoded;
                let value = Decoded::decoded(self, scope)?;
                #[allow(unused_mut)]
                let mut ie = self.members_onto(Self::unwritten(), true)?;
                $crate::common::message_tree::fields_ie!(@shortest ie $(, $flags)?);
                let none = value.as_object().is_none_or(oxirush_utils::tree::Map::is_empty);
                (!none && ie.receiver_length_ok() && Decoded::meant(&ie, scope) == Decoded::meant(self, scope))
                    .then_some(value)
            }
        }

        #[cfg(test)]
        pastey::paste! {
            /// The IE is built from its value, with the octets of every
            /// member: from nothing, and from each octet.
            #[test]
            fn [<$ie:snake _is_built_from_its_value>]() {
                use $crate::common::message_tree::tests::{Octet, built_from_nothing, built_from_value};
                built_from_nothing(<$ie>::blank());
                for octet in 0..=255_u8 {
                    // The digits of a time are decimal.
                    let decimal = octet & 0x0f <= 9 && octet >> 4 <= 9;
                    if !decimal && stringify!($ie).contains("Time") {
                        continue;
                    }
                    let mut ie = <$ie>::blank();
                    ie.value = Octet::of(octet);
                    built_from_value(<$ie>::blank(), ie);
                }
            }
        }
    };
    (@meant $ie:ident) => {
        $ie.clone()
    };
    (@meant $ie:ident, exact) => {
        $ie.clone()
    };
    // Octets of flags at the end that are all zero say what their absence
    // says: none of their flags is set.
    (@meant $ie:ident, flags) => {{
        let mut meant = $ie.clone();
        while $crate::common::message_tree::Fields::octets(&mut meant).shorter(0) {}
        meant
    }};
    (@shortest $ie:ident) => {};
    (@shortest $ie:ident, exact) => {};
    // An IE of flags that a value builds is the shortest that carries the
    // flags that are set and that is still an IE of its type: one that the
    // checks of the type take, for its length and as a sender writes it,
    // and that has an octet. Every type of flags has such a check.
    (@shortest $ie:ident, flags) => {
        let mut shorter = $ie.clone();
        while $crate::common::message_tree::Fields::octets(&mut shorter).shorter(1) {
            if shorter.receiver_length_ok() && shorter.sender_ok() {
                $ie = shorter.clone();
            }
        }
    };
    // What the value takes: each member by what its getter returns, and
    // after `flags` each flag of the IE.
    (@takes $ie:ident { $($key:literal: $get:expr;)* } flags) => {
        &oxirush_utils::tree::Takes::Members(None, &$crate::common::message_tree::joined::<{
            0 $(+ { let _ = $key; 1 })* + <$ie as $crate::common::message_tree::Flags>::FLAG_TAKES.len()
        }>(
            &[$(($key, $crate::common::readable::takes_of_value::<$ie, _>($get)),)*],
            <$ie as $crate::common::message_tree::Flags>::FLAG_TAKES,
        ))
    };
    (@takes $ie:ident { $($key:literal: $get:expr;)* } $($exact:ident)?) => {
        &oxirush_utils::tree::Takes::Members(None, &[$(($key, $crate::common::readable::takes_of_value::<$ie, _>($get)),)*])
    };
    (@flags $ie:ident, $members:ident) => {};
    (@flags $ie:ident, $members:ident, exact) => {};
    (@flags $ie:ident, $members:ident, flags) => {
        for (flag, value) in $crate::common::message_tree::Flags::flags($ie) {
            $members.insert(flag, value);
        }
    };
    (@shown $ie:ident, $members:ident) => {
        Some($members)
    };
    (@shown $ie:ident, $members:ident, flags) => {
        Some($members)
    };
    // What a tree shows can be written: octets that the members do not give
    // back, in an IE of the same length, have no value.
    (@shown $ie:ident, $members:ident, exact) => {{
        // An IE without octets reads as the zeros that it is built from.
        if $crate::common::message_tree::FlagOctets::none(&$ie.value) {
            return Some($members);
        }
        let mut blank = $ie.clone();
        let octets = $crate::common::message_tree::Fields::octets(&mut blank);
        for bit in 0..octets.bits() {
            if octets.bit(bit) {
                octets.flip(bit);
            }
        }
        let again = $ie.members_onto(blank, false)?;
        (again.value == $ie.value).then_some($members)
    }};
    (@onto $from:ident, $onto:ident, $built:ident) => {};
    (@onto $from:ident, $onto:ident, $built:ident, exact) => {};
    (@onto $from:ident, $onto:ident, $built:ident, flags) => {
        for (flag, on) in $crate::common::message_tree::Flags::flags($from) {
            let current = $crate::common::message_tree::Flags::flags(&$onto).contains(&(flag, true));
            if ($built || current != on)
                && !($crate::common::message_tree::Flags::set_flag(&mut $onto, flag, on)
                    && $crate::common::message_tree::Flags::flags(&$onto).contains(&(flag, on)))
            {
                return None;
            }
        }
    };
    (@member [$($key:literal),*] $from:ident, $ie:ident, $name:ident, $written:ident $(, exact)?) => {
        return Err($crate::common::readable::unknown($name, &[$($key),*], "member"))
    };
    (@member [$($key:literal),*] $from:ident, $ie:ident, $name:ident, $written:ident, flags) => {
        // An IE without octets is built from the value.
        let built = $crate::common::message_tree::Flags::is_empty($from);
        $crate::common::message_tree::set_flag(&mut $ie, $name, $written, built)?
    };
}

/// [`Decoded`] for an IE type that `$from` builds from the values of its
/// getters. Its value is an object of `member: type`, or `member: type =
/// getter` if the getter has another name.
///
/// A member that is not written keeps the value of the IE. It is absent if the
/// IE has none and its type allows it.
macro_rules! built_ie {
    ($ie:ty, $from:expr, { $($key:ident: $ty:ty $(= $get:expr)?),+ $(,)? }) => {
        impl $crate::common::message_tree::Decoded for $ie {
            const VALUE_TAKES: &'static oxirush_utils::tree::Takes = &oxirush_utils::tree::Takes::Members(None, &[
                $(($crate::common::names::name!(stringify!($key)), <$ty as $crate::common::readable::Readable>::TAKES),)+
            ]);

            fn unwritten() -> Self {
                <$ie>::blank()
            }
            fn decoded(&self, _: $crate::common::message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
                // The members that the getters read, and the IE that `$from`
                // builds of them.
                let read = |ie: &Self| -> Option<(oxirush_utils::tree::Value, Option<Self>)> {
                    let mut members = oxirush_utils::tree::Map::new();
                    $(
                        let $key: $ty = $crate::common::message_tree::built_ie!(@get ie, $key $(, $get)?)?;
                        let member = $crate::common::readable::to_value(&$key).ok()?;
                        let name = $crate::common::names::name!(stringify!($key));
                        members.push(name, member);
                    )+
                    let from: fn(
                        $($ty),+
                    ) -> core::result::Result<Self, $crate::common::ValueError> = $from;
                    Some((members.into(), from($($key),+).ok()))
                };
                // Octets that are read and that `$from` does not build have
                // no value: what a tree shows can be written.
                let (members, built) = read(self)?;
                let built = built?;
                // An IE built as this one reads as it.
                if built == *self {
                    return Some(members);
                }
                (read(&built)?.0 == members).then_some(members)
            }

            fn with_decoded(
                &self,
                value: &oxirush_utils::tree::Value,
                scope: $crate::common::message_tree::Scope,
            ) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                use $crate::common::readable::{from_value, same_name, to_value};
                let written = $crate::common::message_tree::members(value)?;
                const NAMES: &[&str] = &[$($crate::common::names::name!(stringify!($key))),+];
                if let Some(name) = (written.keys())
                    .find(|name| !NAMES.iter().any(|known| same_name(known, name)))
                {
                    return Err($crate::common::readable::unknown(name, NAMES, "member"));
                }
                let mut members = oxirush_utils::tree::Map::new();
                $(
                    let $key: $ty = match (written.iter())
                        .find(|(name, _)| same_name(name, $crate::common::names::name!(stringify!($key))))
                    {
                        Some((_, member)) => {
                            let name = $crate::common::names::name!(stringify!($key));
                            from_value(member).map_err(|error| error.at(name))?
                        }
                        // The IE's own, or none where it may have none: a
                        // tree leaves out a member that a value has not
                        None => $crate::common::message_tree::built_ie!(@get self, $key $(, $get)?)
                            .or_else(<$ty as $crate::common::readable::Readable>::missing)
                            .ok_or_else(|| {
                                let name = $crate::common::names::name!(stringify!($key));
                                $crate::common::refusal::Refusal::missing(name)
                            })?,
                    };
                    let name = $crate::common::names::name!(stringify!($key));
                    members.push(name, to_value(&$key)?);
                )+
                let from: fn(
                    $($ty),+
                ) -> core::result::Result<Self, $crate::common::ValueError> = $from;
                let new = from($($key),+)
                    .map_err(|error| $crate::common::refusal::Refusal::of(error, value))?;
                $crate::common::message_tree::carried(new, &members.into(), scope)
            }
        }
    };
    (@get $ie:ident, $key:ident) => {
        Some($ie.$key())
    };
    (@get $ie:ident, $key:ident, $get:expr) => {{
        let get: fn(&Self) -> Option<_> = $get;
        get($ie)
    }};
}

/// [`Decoded`] for GPRS timer IE types: the seconds that the unit and the
/// count give, encoded with the unit that holds them.
macro_rules! timer_ie {
    ($($ie:ty),+ $(,)?) => {$(
        $crate::common::message_tree::decoded_ie!(
            $ie: $crate::common::message_tree::Timer,
            |ie| {
                use $crate::common::ts24008::GprsTimerValue;
                use $crate::common::message_tree::{Code, Deactivated};
                Some(match Option::<GprsTimerValue>::from(ie.value())? {
                    GprsTimerValue::Deactivated => Code::Name(Deactivated::Deactivated),
                    GprsTimerValue::Seconds(seconds) => Code::Number(seconds),
                })
            },
            |_, timer| match timer {
                $crate::common::message_tree::Code::Name(_) => Ok(<$ie>::deactivated()),
                $crate::common::message_tree::Code::Number(seconds) => <$ie>::from_seconds(seconds),
            },
            // The octet of a timer is its unit and its count, and all that
            // it means is the time that they give.
            meant: |ie| $crate::common::message_tree::Shown::hex(&ie.value).len() == 2
        );
    )+};
}

/// [`Decoded`] for an IE type that is a list `$decode` parses leniently and
/// `$encode` builds: its value is the list when it encodes back to the
/// octets, so that a list cut short has none.
macro_rules! listed_ie {
    ($ie:ty: $entry:ty, $decode:ident, $encode:expr) => {
        $crate::common::message_tree::decoded_ie!(
            $ie: Vec<$entry>,
            |ie| {
                let encode: fn(
                    &[$entry],
                ) -> core::result::Result<_, $crate::common::ValueError> = $encode;
                let entries = ie.$decode();
                (encode(&entries).ok()?.value == ie.value).then_some(entries)
            },
            |_, entries| {
                let encode: fn(
                    &[$entry],
                ) -> core::result::Result<_, $crate::common::ValueError> = $encode;
                encode(&entries)
            }
        );
    };
}

/// [`Decoded`] for an IE type that carries a plain NAS message, which
/// `$decode` reads and `$encode` carries: its value is the tree of the
/// message.
macro_rules! container_ie {
    ($ie:ty: $message:ty, $decode:expr, $encode:expr) => {
        impl $crate::common::message_tree::Decoded for $ie {
            const VALUE_TAKES: &'static oxirush_utils::tree::Takes =
                &oxirush_utils::tree::Takes::Message;

            fn unwritten() -> Self {
                <$ie>::blank()
            }

            fn decoded(
                &self,
                scope: $crate::common::message_tree::Scope,
            ) -> Option<oxirush_utils::tree::Value> {
                let decode: fn(&Self) -> Option<$message> = $decode;
                let inside = scope.inside()?;
                Some($crate::common::message_tree::tree(&decode(self)?, inside))
            }

            fn with_decoded(
                &self,
                value: &oxirush_utils::tree::Value,
                scope: $crate::common::message_tree::Scope,
            ) -> core::result::Result<Self, $crate::common::refusal::Refusal> {
                let decode: fn(&Self) -> Option<$message> = $decode;
                let encode: fn(&$message) -> $crate::common::Result<Self> = $encode;
                let inside = scope
                    .inside()
                    .ok_or($crate::common::message_tree::Scope::REFUSED)?;
                let message = match decode(self) {
                    Some(message) => $crate::common::message_tree::edited(&message, value, inside)?,
                    // A container without octets carries what the tree names.
                    None if self.value.is_empty() => {
                        $crate::common::message_tree::contained(value, inside)?
                    }
                    None => {
                        return Err(
                            "the octets are not a plain message (write the `octets`)".into()
                        );
                    }
                };
                encode(&message)
                    .map_err(|error| $crate::common::message_tree::unencoded(error, &message))
            }

            // The container of the message that stands for those that mean
            // what the one it carries means.
            fn meant(&self, scope: $crate::common::message_tree::Scope) -> Self {
                let decode: fn(&Self) -> Option<$message> = $decode;
                let encode: fn(&$message) -> $crate::common::Result<Self> = $encode;
                let Some(inside) = scope.inside() else {
                    return self.clone();
                };
                (decode(self).map(|message| $crate::common::message_tree::meant(&message, inside)))
                    .and_then(|message| encode(&message).ok())
                    .unwrap_or_else(|| self.clone())
            }

            fn octets_inside(
                &self,
                names: &[String],
                scope: $crate::common::message_tree::Scope,
            ) -> Option<$crate::common::message_tree::Found> {
                let decode: fn(&Self) -> Option<$message> = $decode;
                let inside = scope.inside()?;
                Some($crate::common::message_tree::octets_at(
                    &decode(self)?,
                    names,
                    inside,
                ))
            }

            #[cfg(test)]
            fn reading(
                &self,
                scope: $crate::common::message_tree::Scope,
            ) -> Option<oxirush_utils::tree::Value> {
                let decode: fn(&Self) -> Option<$message> = $decode;
                Some($crate::wireshark_tests::read(
                    &decode(self)?,
                    scope.inside()?,
                ))
            }
        }
    };
}

/// The values of the IEs that TS 24.501 and TS 24.301 have alike, for the types of
/// the protocol whose module calls it.
macro_rules! shared_ies {
    () => {
        decoded_ie!(
            KeySetIdentifier: KeySetIdentifierValue,
            |ie| Some(ie.key_set_identifier()),
            |ie, identifier| {
                let mut ie = ie.clone();
                ie.set_key_set_identifier(identifier).map(|()| ie)
            }
        );
    };
}

pub(crate) use {
    built_ie, code_ie, configuration_options_ie, container_ie, decoded_ie, fields_ie, listed_ie,
    named_ie, shared_ies, timer_ie,
};

/// The values of the IE types that one NAS specification defines and the other
/// reuses, one type for both protocols.
mod shared_types {
    use super::*;
    use crate::common::message_tree;
    use crate::common::ts24008::*;
    use crate::common::ts24301::*;
    use crate::common::types::*;

    /// A network name and whether the country initials are to be added to it.
    #[derive(Clone, PartialEq)]
    struct NetworkNameForm {
        name: String,
        add_ci: bool,
    }

    #[cfg(feature = "tree")]
    crate::common::readable::readable!(struct NetworkNameForm { name, add_ci });

    configuration_options_ie!(ExtendedProtocolConfigurationOptions<'_>);
    named_ie!(
        WusAssistanceInformation<'_>,
        UePagingProbability,
        |ie| ie.paging_probability(),
        WusAssistanceInformation::from_paging_probability
    );
    fields_ie!(TimeZoneAndTime<'_> {
        "year": |ie| ie.year(), |ie, year: u8| {
            ie.set_year(year);
        };
        "month": |ie| ie.month(), |ie, month: u8| {
            ie.set_month(month);
        };
        "day": |ie| ie.day(), |ie, day: u8| {
            ie.set_day(day);
        };
        "hour": |ie| ie.hour(), |ie, hour: u8| {
            ie.set_hour(hour);
        };
        "minute": |ie| ie.minute(), |ie, minute: u8| {
            ie.set_minute(minute);
        };
        "second": |ie| ie.second(), |ie, second: u8| {
            ie.set_second(second);
        };
        "time-zone-quarter-hours":
            |ie| ie.timezone_quarter_hours(),
            |ie, quarters: i8| ie.set_timezone_quarter_hours(quarters).map(|_| ());
    } exact);
    built_ie!(RegistrationWaitRange<'_>, Self::from_range, {
        min_seconds: u64 = |ie| ie.min_seconds(),
        max_seconds: u64 = |ie| ie.max_seconds(),
    });
    decoded_ie!(
        PlmnList<'_>: Vec<message_tree::PlmnText>,
        |ie| ie.is_well_formed().then(|| message_tree::plmn_texts(ie.plmns())),
        |_, plmns| PlmnList::from_plmns(&message_tree::plmns(&plmns))
    );
    decoded_ie!(
        PlmnIdentity<'_>: message_tree::PlmnText,
        |ie| ie.plmn().map(message_tree::PlmnText),
        |_, plmn| Ok(PlmnIdentity::from(plmn.0))
    );
    timer_ie!(GprsTimer);
    timer_ie!(GprsTimer2<'_>);
    timer_ie!(GprsTimer3<'_>);
    decoded_ie!(
        TimeZone: i8,
        |ie| ie.is_well_formed().then(|| ie.quarter_hours()),
        |_, quarter_hours| TimeZone::from_quarter_hours(quarter_hours)
    );
    decoded_ie!(
        SupportedCodecList<'_>: Vec<(u8, Vec<u8>)>,
        |ie| ie.parsed(),
        |_, bitmaps| SupportedCodecList::from_codec_bitmaps(&bitmaps)
    );
    built_ie!(UnavailabilityInformation<'_>, Self::from_fields, {
        due_to_discontinuous_coverage: bool = |ie| ie.due_to_discontinuous_coverage(),
        period_duration: Option<u32> = |ie| Some(ie.period_duration()),
        start_of_period: Option<u32> = |ie| Some(ie.start_of_period()),
    });
    built_ie!(UnavailabilityConfiguration<'_>, Self::from_fields, {
        end_of_period_report_needed: bool = |ie| ie.end_of_period_report_needed(),
        period_duration: Option<u32> = |ie| Some(ie.period_duration()),
        start_of_period: Option<u32> = |ie| Some(ie.start_of_period()),
    });
    decoded_ie!(
        ListOfPlmnsToBeUsedInDisasterCondition<'_>: Vec<crate::common::message_tree::PlmnText>,
        |ie| ie.is_well_formed().then(|| crate::common::message_tree::plmn_texts(ie.plmns())),
        |_, plmns| ListOfPlmnsToBeUsedInDisasterCondition::from_plmns(
            &crate::common::message_tree::plmns(&plmns)
        )
    );
    decoded_ie!(
        UeRadioCapabilityId<'_>: String,
        |ie| ie.id_string(),
        |_, id| UeRadioCapabilityId::from_id_string(&id)
    );
    decoded_ie!(
        NetworkName<'_>: NetworkNameForm,
        |ie| Some(NetworkNameForm {
            name: ie.name()?,
            add_ci: ie.add_ci(),
        }),
        |_, name| Ok(NetworkName::from_name(&name.name).with_add_ci(name.add_ci))
    );
    decoded_ie!(
        EmergencyNumberList<'_>: Vec<EmergencyNumber>,
        |ie| ie.parsed(),
        |_, numbers| EmergencyNumberList::from_numbers(&numbers)
    );
    decoded_ie!(
        ServingPlmnRateControl<'_>: u16,
        |ie| ie.rate(),
        |_, rate| ServingPlmnRateControl::from_rate(rate)
    );
    decoded_ie!(
        EpsBearerContextStatus<'_>: Vec<EpsBearerId>,
        |ie| Some(ie.active_bearers()),
        |_, bearers| EpsBearerContextStatus::from_bearers(&bearers)
    );
    decoded_ie!(
        ExtendedEmergencyNumberList<'_>: crate::common::message_tree::ExtendedEmergencyNumbers,
        |ie| {
            Some(crate::common::message_tree::ExtendedEmergencyNumbers {
                valid_only_in_plmn: ie.valid_only_in_plmn()?,
                numbers: ie.parsed()?,
            })
        },
        |_, list| {
            ExtendedEmergencyNumberList::from_numbers(list.valid_only_in_plmn, &list.numbers)
        }
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::common::Direction;
    use crate::nas_5gs;
    use crate::nas_eps;

    /// The part of `value` that the JSON pointer `pointer` names.
    fn pointer_mut<'v>(value: &'v mut Value, pointer: &str) -> Option<&'v mut Value> {
        pointer
            .split('/')
            .skip(1)
            .try_fold(value, |value, part| match value {
                Value::Object(members) => members.get_mut(part),
                Value::Array(items) => items.get_mut(part.parse::<usize>().ok()?),
                _ => None,
            })
    }

    fn pointers(form: &Value, path: String, found: &mut Vec<String>) {
        match form {
            Value::Object(object) => (object.iter())
                .for_each(|(key, value)| pointers(value, format!("{path}/{key}"), found)),
            Value::Array(array) => (array.iter().enumerate())
                .for_each(|(index, value)| pointers(value, format!("{path}/{index}"), found)),
            _ => {}
        }
        found.push(path);
    }

    /// The value of `ie` encodes back to an IE that has it. Whatever takes
    /// the place of a part of it, the encoder answers and what it answers
    /// has a value.
    pub(crate) fn exercise<T: Decoded>(ie: T) {
        let Some(value) = ie.decoded(Scope::NONE) else {
            panic!("no value of {}", core::any::type_name::<T>());
        };
        exercise_value(ie, value)
    }

    /// [`exercise`] for any octets: they may have no value. One that they
    /// have encodes back, as a name or as the number that has none.
    pub(crate) fn sweep<T: Decoded>(ie: T) {
        if let Some(value) = ie.decoded(Scope::NONE) {
            exercise_value(ie, value)
        }
    }

    std::thread_local! {
        static PARTS: core::cell::Cell<bool> = const { core::cell::Cell::new(true) };
    }

    /// Whether the values that follow also have each of their parts
    /// replaced: a sweep of every octet does it for a few of them.
    pub(crate) fn replace_parts(on: bool) {
        PARTS.set(on);
    }

    /// An IE without octets that is built from the value it shows has the
    /// octets of that value: none of its members is left out as the zero
    /// that the IE had.
    pub(crate) fn built_from_nothing<T: Decoded>(blank: T) {
        let name = core::any::type_name::<T>();
        let value = blank
            .decoded(Scope::NONE)
            .unwrap_or_else(|| panic!("{name}"));
        let built = (blank.with_decoded(&value, Scope::NONE))
            .unwrap_or_else(|error| panic!("{name}: {}", error.text()));
        let form = readable::to_value(&built).unwrap();
        let octets = match &form["value"] {
            Value::String(octets) => !octets.is_empty(),
            value => value.is_number(),
        };
        assert!(octets, "{name}: {value} has no octets in {form}");
        assert_eq!(built.decoded(Scope::NONE), Some(value), "{name}");
    }

    /// The value that `ie` shows builds an IE that has it from one without
    /// octets: every member is written, a code without a name by its number.
    pub(crate) fn built_from_value<T: Decoded>(blank: T, ie: T) {
        let name = core::any::type_name::<T>();
        let Some(value) = ie.decoded(Scope::NONE) else {
            return;
        };
        let built = (blank.with_decoded(&value, Scope::NONE))
            .unwrap_or_else(|error| panic!("{name}: {value}: {}", error.text()));
        assert_eq!(built.decoded(Scope::NONE).as_ref(), Some(&value), "{name}");
        // A name is shown for the code that it writes: the IE that is built
        // has no bit that `ie` does not have, which may have spare ones.
        let octet = |ie: &T| match &readable::to_value(ie).unwrap()["value"] {
            Value::Number(octet) => octet.as_u64(),
            Value::String(octets) if octets.len() == 2 => u64::from_str_radix(octets, 16).ok(),
            _ => None,
        };
        if let (Some(built), Some(ie)) = (octet(&built), octet(&ie)) {
            assert_eq!(
                built & ie,
                built,
                "{name}: {value} is {built:#x}, was {ie:#x}"
            );
        }
    }

    /// One octet, as the value of an IE type that has one or several.
    pub(crate) trait Octet {
        fn of(octet: u8) -> Self;
    }

    impl Octet for u8 {
        fn of(octet: u8) -> Self {
            octet
        }
    }

    impl Octet for crate::common::Octets<'_> {
        fn of(octet: u8) -> Self {
            [octet].into()
        }
    }

    fn exercise_value<T: Decoded>(ie: T, value: Value) {
        let name = core::any::type_name::<T>();
        let encoded = (ie.with_decoded(&value, Scope::NONE))
            .unwrap_or_else(|error| panic!("{name}: {value}: {}", error.text()));
        assert_eq!(encoded.decoded(Scope::NONE).as_ref(), Some(&value));
        // A tree writes the IE from one that has nothing, and leaves out
        // what the value has not
        let tree = without_absent(value.clone());
        let written = (T::unwritten().with_decoded(&tree, Scope::NONE))
            .unwrap_or_else(|error| panic!("{name}, from nothing: {tree}: {}", error.text()));
        assert_eq!(
            written.decoded(Scope::NONE).as_ref(),
            Some(&value),
            "{name}"
        );
        if !PARTS.get() {
            return;
        }
        let mut found = Vec::new();
        pointers(&value, String::new(), &mut found);
        // A sample of the parts of a value with many, such as a capability.
        let step = found.len().div_ceil(24);
        for pointer in found.into_iter().step_by(step) {
            for part in [
                oxirush_utils::tree!(255),
                oxirush_utils::tree!(65_536),
                oxirush_utils::tree!(1_u64 << 40),
                oxirush_utils::tree!(-1),
                oxirush_utils::tree!("x"),
                oxirush_utils::tree!("0x7fffffffffff"),
                oxirush_utils::tree!("999-999"),
                oxirush_utils::tree!([]),
                oxirush_utils::tree!([300, 300, 300]),
                oxirush_utils::tree!({}),
                oxirush_utils::tree!(true),
                Value::Null,
            ] {
                let mut edited = value.clone();
                *pointer_mut(&mut edited, &pointer).unwrap() = part;
                if let Ok(encoded) = ie.with_decoded(&edited, Scope::NONE) {
                    assert!(encoded.decoded(Scope::NONE).is_some(), "{edited}");
                }
            }
        }
    }

    /// Whatever takes the place of a part of the value `value` of `ie`, the
    /// encoder answers, and what it takes has a value: an author writes
    /// what no parser gives.
    fn written_wrong(ie: &dyn Ie, value: &Value, scope: Scope) {
        let mut found = Vec::new();
        pointers(value, String::new(), &mut found);
        // A sample of the parts of a value with many.
        let step = found.len().div_ceil(12);
        for pointer in found.into_iter().step_by(step) {
            for part in [
                oxirush_utils::tree!(255),
                oxirush_utils::tree!(1_u64 << 40),
                oxirush_utils::tree!(-1),
                oxirush_utils::tree!("x"),
                oxirush_utils::tree!("0x7fffffffffff"),
                oxirush_utils::tree!([]),
                oxirush_utils::tree!([300, 300, 300]),
                oxirush_utils::tree!({}),
                Value::Null,
            ] {
                let mut edited = value.clone();
                *pointer_mut(&mut edited, &pointer).unwrap() = part;
                if let Ok(read) = ie.encoded_value(&edited, scope) {
                    assert!(read.is_some(), "{edited}");
                }
            }
        }
    }

    /// The values of the IEs of `message`.
    fn values<M: TreeMessage>(message: &M) -> Vec<Option<Value>> {
        let mut values = Vec::new();
        message.ies(Scope::NONE, &mut |field| {
            values.push(field.ie.and_then(|ie| ie.value(field.scope)));
        });
        values
    }

    /// Encode every value of `message` back: how many IEs it has, how many
    /// have a value, and how many give other octets than they were decoded
    /// from. Each IE that is encoded has the value it was encoded from.
    fn encode_back<M: TreeMessage + PartialEq + core::fmt::Debug>(
        message: &M,
        name: &str,
    ) -> [usize; 3] {
        let whole = tree(message, Scope::NONE);
        assert_eq!(
            &edited(message, &whole, Scope::NONE).unwrap(),
            message,
            "{name}"
        );
        let mut counts = [0; 3];
        let mut encoded = Vec::new();
        message.ies(Scope::NONE, &mut |visited| {
            let (field, ie, scope) = (visited.name, visited.ie, visited.scope);
            counts[0] += 1;
            let Some((ie, value)) = ie.and_then(|ie| Some((ie, ie.value(scope)?))) else {
                return;
            };
            counts[1] += 1;
            written_wrong(ie, &value, scope);
            let ie = (ie.encoded_ie(&value, scope))
                .unwrap_or_else(|error| panic!("{name} {field}: {}", error.text()));
            encoded.push((visited.printed, ie));
        });
        for (field, ie) in encoded {
            let mut written = message.clone();
            assert!(written.slot(field).unwrap().put(ie), "{name} {field}");
            counts[2] += usize::from(written != *message);
            assert_eq!(values(&written), values(message), "{name} {field}");
        }
        counts
    }

    fn fixtures(file: &str) -> impl Iterator<Item = (&str, Vec<u8>)> {
        file.lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| line.split_once('\t').unwrap())
            .map(|(name, hex)| (name, hex::decode(hex).unwrap()))
    }

    #[test]
    fn the_values_of_the_fixtures_encode_back() {
        let mut counts = [0; 3];
        for (name, wire) in fixtures(include_str!("../../tests/fixtures/nas-5gs.tsv")) {
            let message = nas_5gs::Message::decode(&wire).unwrap();
            let message = encode_back(&message, name);
            (0..3).for_each(|index| counts[index] += message[index]);
        }
        assert_eq!(
            counts,
            [279, 264, 22],
            "5GS: IEs, with a value, other octets"
        );
        let mut counts = [0; 3];
        for (name, wire) in fixtures(include_str!("../../tests/fixtures/nas-eps.tsv")) {
            let direction = if name.starts_with("DetachRequestUeTerminated") {
                Direction::Downlink
            } else {
                Direction::Uplink
            };
            let message = nas_eps::Message::decode_with(
                &wire,
                crate::DecodeOptions::STRICT.with_direction(direction),
            )
            .unwrap();
            let message = encode_back(&message, name);
            (0..3).for_each(|index| counts[index] += message[index]);
        }
        assert_eq!(
            counts,
            [198, 185, 3],
            "EPS: IEs, with a value, other octets"
        );
    }

    #[test]
    fn a_tree_alone_has_the_header_and_every_mandatory_ie() {
        use crate::nas_5gs::Message;
        use oxirush_utils::tree;
        let from = |tree: Value| Message::from_tree(tree);
        let error = from(tree!({"message-type": "5gmm-status"})).unwrap_err();
        assert!(
            error
                .to_string()
                .ends_with("missing member at /nas/5gmm-cause"),
            "{error}"
        );
        let tree = tree!({"message-type": "5gmm-status", "5gmm-cause": {"octets": "16"}});
        assert_eq!(
            from(tree.clone()).unwrap().encode().unwrap(),
            [0x7e, 0, 0x64, 0x16]
        );
        let mut more = tree;
        more["t3512-value"] = tree!(60);
        let error = from(more).unwrap_err().to_string();
        assert!(
            error.contains("unknown IE \"t3512-value\", expected one of `5gmm-cause`"),
            "{error}"
        );
    }

    #[test]
    fn an_ie_of_flags_that_a_tree_adds_has_the_octet_of_each_flag_written() {
        use oxirush_utils::tree;
        let request = crate::nas_5gs::Message::from_tree(tree!({
            "message-type": "registration-request",
            "5gs-registration-type": {"octets": "09"},
            "ngksi": {"octets": "07"},
            "5gs-mobile-identity": {"octets": "0199f907000000000000001002"},
            "5gmm-capability": {"s1-mode": false, "lpp": false},
            "ue-status": {"s1-mode-reg": false, "n1-mode-reg": false},
        }))
        .unwrap();
        assert_eq!(
            hex::encode(request.encode().unwrap()),
            "7e004179000d0199f9070000000000000010021001002b0100"
        );
    }

    #[test]
    fn a_container_of_a_tree_alone_carries_the_message_that_its_tree_names() {
        use crate::nas_5gs::GmmMessage;
        use oxirush_utils::tree;
        let transport = crate::nas_5gs::Message::from_tree(tree!({
            "message-type": "ul-nas-transport",
            "payload-container-type": "n1-sm-information",
            "payload-container": {
                "pdu-session-identity": 5,
                "procedure-transaction-identity": 1,
                "message-type": "pdu-session-release-request",
                "5gsm-cause": "regular-deactivation",
            },
            "pdu-session-id": 5,
        }))
        .unwrap();
        let wire = transport.encode().unwrap();
        assert_eq!(
            oxirush_utils::tree::hex(&wire),
            "7e00670100062e0501d15924120 5".replace(' ', "")
        );
        let nas_5gs::Message::Gmm(_, GmmMessage::UlNasTransport(transport)) = transport else {
            panic!("{transport:?}");
        };
        let inner = transport.decode_5gsm().unwrap();
        assert_eq!(
            inner.to_tree()["5gsm-cause"],
            oxirush_utils::tree!("regular-deactivation")
        );
    }
}
