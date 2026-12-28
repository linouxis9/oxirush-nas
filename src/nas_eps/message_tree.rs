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

//! The tree of an EPS message and the values of its IEs.

use crate::common::message_tree::{self, TreeMessage, Visit};
use crate::common::readable::{from_value, same_name};
use crate::common::refusal::Refusal;
use crate::common::{Direction, Encode, Error, Result};
use crate::nas_eps::{EmmMessage, EmmMessageType, EsmMessage, EsmMessageType, Message};
use crate::nas_eps::{EmmTransport, ServiceRequest};
use crate::prelude::*;
use alloc::borrow::Cow;
use oxirush_utils::tree::Error as Tree;

/// Who sends an ESM message, where its type says so (TS 24.301 §8.3): the
/// units of its protocol configuration options are read by it.
fn sent(message: &EsmMessage) -> Option<Direction> {
    use EsmMessage as M;
    match message {
        M::ActivateDedicatedEpsBearerContextAccept(_)
        | M::ActivateDedicatedEpsBearerContextReject(_)
        | M::ActivateDefaultEpsBearerContextAccept(_)
        | M::ActivateDefaultEpsBearerContextReject(_)
        | M::BearerResourceAllocationRequest(_)
        | M::BearerResourceModificationRequest(_)
        | M::DeactivateEpsBearerContextAccept(_)
        | M::EsmInformationResponse(_)
        | M::ModifyEpsBearerContextAccept(_)
        | M::ModifyEpsBearerContextReject(_)
        | M::PdnConnectivityRequest(_)
        | M::PdnDisconnectRequest(_)
        | M::RemoteUeReport(_) => Some(Direction::Uplink),
        M::ActivateDedicatedEpsBearerContextRequest(_)
        | M::ActivateDefaultEpsBearerContextRequest(_)
        | M::BearerResourceAllocationReject(_)
        | M::BearerResourceModificationReject(_)
        | M::DeactivateEpsBearerContextRequest(_)
        | M::EsmInformationRequest(_)
        | M::ModifyEpsBearerContextRequest(_)
        | M::Notification(_)
        | M::PdnConnectivityReject(_)
        | M::PdnDisconnectReject(_)
        | M::RemoteUeReportResponse(_) => Some(Direction::Downlink),
        // Sent by either.
        M::EsmDummyMessage(_) | M::EsmStatus(_) | M::EsmDataTransport(_) => None,
    }
}

impl TreeMessage for Message<'_> {
    fn ies(&self, scope: message_tree::Scope, visit: &mut Visit<'_>) {
        let scope = scope.sent_by(match self {
            Self::Esm(_, message) => sent(message),
            _ => None,
        });
        match self {
            Self::Emm(_, message) => message.any_body().ies(scope, visit),
            Self::Esm(_, message) => message.any_body().ies(scope, visit),
            Self::SecurityProtected(_, inner) => inner.ies(scope, visit),
            Self::ServiceRequest(_) | Self::EmmTransport(_) | Self::Opaque(_) => {}
        }
    }

    fn any_body(&self) -> Option<&dyn crate::common::AnyBody> {
        Self::any_body(self)
    }

    fn any_body_mut(&mut self) -> Option<&mut dyn crate::common::AnyBody> {
        match self {
            Self::Emm(_, message) => Some(message.any_body_mut()),
            Self::Esm(_, message) => Some(message.any_body_mut()),
            Self::SecurityProtected(_, inner) => inner.any_body_mut(),
            Self::ServiceRequest(_) | Self::EmmTransport(_) | Self::Opaque(_) => None,
        }
    }

    fn header(&self) -> Option<oxirush_utils::tree::Value> {
        match self {
            Self::Emm(header, _) => crate::common::readable::to_value(header).ok(),
            Self::Esm(header, _) => crate::common::readable::to_value(header).ok(),
            Self::SecurityProtected(_, inner) => inner.header(),
            Self::ServiceRequest(_) | Self::EmmTransport(_) | Self::Opaque(_) => None,
        }
    }

    fn protection(
        &self,
    ) -> Option<(
        oxirush_utils::tree::Value,
        Option<oxirush_utils::tree::Value>,
    )> {
        let Self::SecurityProtected(header, inner) = self else {
            return None;
        };
        let ciphered = match &**inner {
            Self::Opaque(octets) => Some(message_tree::octets_shown(octets)),
            _ => None,
        };
        Some((crate::common::readable::to_value(header).ok()?, ciphered))
    }

    fn blank_of(family: &str, kind: &str) -> Option<Self> {
        use crate::nas_eps::{EmmHeader, EsmHeader};
        match family {
            "Emm" => {
                let message = EmmMessage::blank_named(kind)?;
                Some(Self::Emm(EmmHeader::new(message.message_type()), message))
            }
            "Esm" => {
                let message = EsmMessage::blank_named(kind)?;
                Some(Self::Esm(
                    EsmHeader::new(message.message_type(), EpsBearerId(0), Pti(0)),
                    message,
                ))
            }
            _ => None,
        }
    }

    fn protected(&self) -> Option<(u32, usize)> {
        let header = match self {
            Self::SecurityProtected(header, _) => header,
            Self::EmmTransport(transport) => &transport.security_header,
            Self::ServiceRequest(request) => {
                return Some((u32::from(request.message_authentication_code), 0));
            }
            _ => return None,
        };
        Some((header.message_authentication_code, header.encoded_len() - 1))
    }

    fn set_header(
        &mut self,
        header: &oxirush_utils::tree::Value,
    ) -> core::result::Result<(), Refusal> {
        use crate::common::readable::from_value;
        match self {
            Self::Emm(written, _) => *written = from_value(header)?,
            Self::Esm(written, _) => *written = from_value(header)?,
            Self::SecurityProtected(_, inner) => return inner.set_header(header),
            Self::ServiceRequest(_) | Self::EmmTransport(_) | Self::Opaque(_) => {}
        }
        Ok(())
    }

    fn protection_encodes(&self) -> bool {
        match self {
            Self::SecurityProtected(header, _) => header.encode().is_ok(),
            _ => true,
        }
    }

    fn set_protection(
        &mut self,
        header: &oxirush_utils::tree::Value,
        ciphered: Option<&oxirush_utils::tree::Value>,
    ) -> core::result::Result<(), Refusal> {
        if let Self::SecurityProtected(written, inner) = self {
            *written = message_tree::security_header(header, &[])?;
            if let (Self::Opaque(octets), Some(ciphered)) = (&mut **inner, ciphered) {
                *octets = from_value(ciphered)?;
            }
        }
        Ok(())
    }

    const FAMILIES: &'static [&'static str] = &["Emm", "Esm"];

    fn decided(
        container: Option<&str>,
        kind: Option<&oxirush_utils::tree::Value>,
    ) -> core::result::Result<Vec<(&'static str, oxirush_utils::tree::Value)>, Refusal> {
        decided(container, kind)
    }

    fn refused_header(&self) -> Option<Refusal> {
        use crate::nas_eps::SecurityHeaderType::PlainNasMessageNotSecurityProtected;
        let discriminator = |written: u8, sublayer: &str, is: u8| {
            (written != is).then(|| {
                Refusal::from(format!(
                    "expected {is} for {sublayer} message, found {written}"
                ))
                .at("protocol-discriminator")
            })
        };
        match self {
            Self::Emm(header, _) => discriminator(header.protocol_discriminator, "an EMM", 7)
                .or_else(|| {
                    let written = crate::common::readable::to_value(&header.security_header_type);
                    let written = written.ok()?;
                    (header.security_header_type != PlainNasMessageNotSecurityProtected).then(
                        || {
                            Refusal::from(format!(
                                "expected \"plain-nas-message-not-security-protected\", found \
                                 {written} (write `security-header` for a protected message)"
                            ))
                            .at("security-header-type")
                        },
                    )
                }),
            Self::Esm(header, _) => discriminator(header.protocol_discriminator, "an ESM", 2)
                .or_else(|| {
                    let bearer = header.eps_bearer_identity;
                    (bearer.0 > 15).then(|| {
                        Refusal::from(format!("expected 0 to 15, found {bearer}"))
                            .at("eps-bearer-identity")
                    })
                }),
            _ => None,
        }
    }

    fn fields(&self) -> Vec<(&'static str, message_tree::Entry)> {
        use message_tree::Entry::{Field, Octets};
        match self {
            Self::ServiceRequest(request) => vec![
                ("protocol-discriminator", Field),
                ("security-header-type", Field),
                (
                    "ksi-and-sequence-number",
                    Octets(oxirush_utils::tree::octets(&[
                        request.ksi_and_sequence_number
                    ])),
                ),
                (
                    "message-authentication-code",
                    Octets(oxirush_utils::tree::octets(
                        &request.message_authentication_code.to_be_bytes(),
                    )),
                ),
            ],
            Self::EmmTransport(transport) => {
                let mut fields = vec![("security-header", Field)];
                if let Some(octets) = &transport.protected_payload {
                    fields.push((
                        "ciphered-message",
                        Octets(oxirush_utils::tree::octets(octets)),
                    ));
                }
                if let Some(octets) = &transport.data_container {
                    fields.push((
                        EmmTransport::DATA_CONTAINER,
                        Octets(oxirush_utils::tree::octets(octets)),
                    ));
                }
                fields
            }
            _ => Vec::new(),
        }
    }

    fn header_name(field: &str, number: u64) -> Option<oxirush_utils::tree::Value> {
        let number = u8::try_from(number).ok()?;
        match field {
            "security-header-type" => {
                let named = crate::nas_eps::SecurityHeaderType::try_from(number).ok()?;
                crate::common::readable::to_value(&named).ok()
            }
            // The types of EMM and of ESM have no number in common, and a
            // number that is of neither has no name.
            "message-type" => match EmmMessageType::from(number) {
                EmmMessageType::Unknown(_) => {
                    let named = EsmMessageType::from(number);
                    crate::common::readable::to_value(&named).ok()
                }
                named => crate::common::readable::to_value(&named).ok(),
            }
            .filter(oxirush_utils::tree::Value::is_string),
            _ => None,
        }
    }
}

impl Message<'_> {
    /// The plain message that a tree writes alone, which its `message-type`
    /// names, or a SERVICE REQUEST, which has none.
    fn plain(tree: oxirush_utils::tree::Value, direction: Option<Direction>) -> Result<Self> {
        let (members, named) =
            message_tree::typed_members::<Self>(tree, message_tree::Scope::NONE)?;
        let Some(named) = named else {
            if !members
                .keys()
                .any(|name| same_name(name, "ksi-and-sequence-number"))
            {
                return Err(Refusal::absent(
                    "message-type",
                    "expected a tree with a `message-type`",
                )
                .into());
            }
            let members = members
                .into_iter()
                .map(|(name, written)| (name, Some(written)));
            let request = ServiceRequest::new(0, 0).written(members, true);
            return (request.map(Self::ServiceRequest))
                .map_err(Error::from)
                .and_then(sendable);
        };
        let alone = |family: &str, kind: &str| {
            message_tree::alone(&[family], kind, members.clone(), message_tree::Scope::NONE)
        };
        match message_type_place(&named) {
            Some((0, place)) => match emm_types().nth(place) {
                Some(EmmMessageType::DetachRequest) => {
                    let uplink = || alone("Emm", "DetachRequestUeOriginating");
                    let downlink = || alone("Emm", "DetachRequestUeTerminated");
                    match direction {
                        Some(Direction::Uplink) => uplink(),
                        Some(Direction::Downlink) => downlink(),
                        None => {
                            uplink().or_else(|up| downlink().map_err(|down| neither(&up, &down)))
                        }
                    }
                }
                Some(kind) => alone("Emm", &format!("{kind:?}")),
                None => Err(message_tree::unknown_type(&named)),
            },
            Some((_, place)) => match esm_types().nth(place) {
                Some(kind) => alone("Esm", &format!("{kind:?}")),
                None => Err(message_tree::unknown_type(&named)),
            },
            None => Err(no_message(&named)),
        }
        .map_err(Error::from)
        .and_then(sendable)
    }

    /// Encodes the tree of a message that ends before a mandatory IE.
    ///
    /// The tree has the IEs of the message up to its end, and no optional IE,
    /// as [`Self::read_incomplete`] returns it. [`Self::from_tree`] refuses
    /// such a tree, and a receiver refuses such a message (§7.5.1). Use this
    /// method to test a receiver.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::Message;
    /// use oxirush_nas::{DecodeOptions, tree};
    ///
    /// // ATTACH ACCEPT that ends after its T3412 value of one minute, before
    /// // its TAI list
    /// let t3412 = tree!({"octets": "21"});
    /// let tree = tree!({"message-type": "attach-accept", "eps-attach-result": "eps-only", "t3412-value": t3412});
    /// let octets = Message::write_incomplete(tree)?;
    /// assert_eq!(octets, [0x07, 0x42, 0x01, 0x21]);
    /// let read = Message::read_incomplete(&octets, DecodeOptions::STRICT).ok_or("not incomplete")?;
    /// assert_eq!(read.tree["t3412-value"], tree!(60));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the tree:
    ///
    /// - has every mandatory IE, or an IE after the first missing one
    /// - ends in the middle of an octet, before the second of two IEs of half
    ///   an octet
    /// - has no `message-type`
    /// - has a `security-header`
    /// - is wrong in another way that [`Self::from_tree`] refuses
    pub fn write_incomplete(tree: oxirush_utils::tree::Value) -> Result<Vec<u8>> {
        let (protection, tree) = message_tree::protection_of(tree)?;
        if protection.is_some() {
            return Err(message_tree::protected_incomplete().into());
        }
        let (members, named) =
            message_tree::typed_members::<Self>(tree, message_tree::Scope::NONE)?;
        let named = named.ok_or_else(|| {
            Refusal::absent("message-type", "expected a tree with a `message-type`")
        })?;
        let incomplete = |family: &str, kind: &str| {
            message_tree::incomplete::<Self>(
                &[family],
                kind,
                members.clone(),
                message_tree::Scope::NONE,
            )
            .and_then(|(message, missing)| {
                let body = message_tree::start(&message, &missing)?;
                Ok((message, body))
            })
        };
        let (message, body) = match message_type_place(&named) {
            Some((0, place)) => match emm_types().nth(place) {
                // A tree of neither message is refused as each of the two.
                Some(EmmMessageType::DetachRequest) => {
                    incomplete("Emm", "DetachRequestUeOriginating").or_else(|from_ue| {
                        let to_ue = incomplete("Emm", "DetachRequestUeTerminated");
                        to_ue.map_err(|to_ue| neither(&from_ue, &to_ue))
                    })
                }
                Some(kind) => incomplete("Emm", &format!("{kind:?}")),
                None => Err(message_tree::unknown_type(&named)),
            },
            Some((_, place)) => match esm_types().nth(place) {
                Some(kind) => incomplete("Esm", &format!("{kind:?}")),
                None => Err(message_tree::unknown_type(&named)),
            },
            None => Err(no_message(&named)),
        }?;
        if let Some(refused) = message.refused_header() {
            return Err(refused.into());
        }
        let mut octets = Vec::with_capacity(3 + body.len());
        match &message {
            Self::Emm(header, _) => header.encode_into(&mut octets)?,
            Self::Esm(header, _) => header.encode_into(&mut octets)?,
            _ => return Err(Refusal::from("expected a plain message").into()),
        }
        octets.extend(body);
        Ok(octets)
    }
}

/// The refusal of the tree of a DETACH REQUEST that is neither the one that the
/// UE sends nor the one that the network sends.
fn neither(from_ue: &Refusal, to_ue: &Refusal) -> Refusal {
    Refusal::either("from the UE", from_ue, "to the UE", to_ue)
}

/// The fields of the header of an EMM message, as a tree names them.
pub(crate) const EMM_HEADER: [&str; 3] = [
    "protocol-discriminator",
    "security-header-type",
    "message-type",
];

/// The fields of the header of an ESM message, as a tree names them.
pub(crate) const ESM_HEADER: [&str; 4] = [
    "protocol-discriminator",
    "eps-bearer-identity",
    "procedure-transaction-identity",
    "message-type",
];

/// The message types of EMM, in the order of their numbers.
fn emm_types() -> impl Iterator<Item = EmmMessageType> {
    EmmMessageType::ALL.iter().copied()
}

/// The message types of ESM, in the order of their numbers.
fn esm_types() -> impl Iterator<Item = EsmMessageType> {
    EsmMessageType::ALL.iter().copied()
}

/// The family of the message type that `kind` names, EMM (0) or ESM (1), and
/// its place among the types of the family.
fn message_type_place(kind: &str) -> Option<(usize, usize)> {
    let families = [EmmMessageType::NAMES, EsmMessageType::NAMES];
    (families.iter().enumerate())
        .find_map(|(family, names)| Some((family, oxirush_utils::tree::named(names, kind)?)))
}

impl EmmTransport<'_> {
    /// The member of a tree for a data container that is not ciphered.
    const DATA_CONTAINER: &'static str = "data-container";

    /// The tree of an EMM TRANSPORT: its `security-header`, and its
    /// container, as the `octets` of a `ciphered-message` or, once it was
    /// deciphered, of a `data-container`.
    fn tree(&self) -> oxirush_utils::tree::Value {
        let octets =
            |octets: &[u8]| oxirush_utils::tree!({ "octets": oxirush_utils::tree::hex(octets) });
        let header = crate::common::readable::to_value(&self.security_header);
        let header = message_tree::without_absent(header.unwrap_or_default());
        let mut tree = oxirush_utils::tree!({ "security-header": header });
        if let Some(ciphered) = &self.protected_payload {
            tree["ciphered-message"] = octets(ciphered);
        }
        if let Some(data) = &self.data_container {
            tree[Self::DATA_CONTAINER] = octets(data);
        }
        tree
    }

    /// The EMM TRANSPORT of a tree: its header, the octets of a container
    /// that is ciphered, and what else the tree has.
    fn of_tree(
        header: crate::nas_eps::SecurityHeader,
        ciphered: Option<Vec<u8>>,
        rest: &oxirush_utils::tree::Value,
    ) -> core::result::Result<Self, Refusal> {
        if header.security_header_type
            != crate::nas_eps::SecurityHeaderType::SecurityHeaderForTheEmmTransportMessage
        {
            let why = "expected \"security-header-for-the-emm-transport-message\" for an EMM \
                       TRANSPORT (use `from_tree` for a message under another header)";
            return Err(Refusal::from(why)
                .at("security-header-type")
                .at("security-header"));
        }
        let (mut ciphered, mut data) = (ciphered, None);
        for (name, written) in rest.as_object().into_iter().flatten() {
            // A member that is null is one left out.
            if written.is_null() {
                continue;
            }
            let octets = (written.as_object().filter(|written| written.len() == 1))
                .and_then(|written| written.get("octets"))
                .map(|octets| {
                    message_tree::octets_value(octets, 0).map_err(|error| error.at(name))
                });
            match octets {
                Some(octets) if same_name(name, "ciphered-message") => {
                    if ciphered.replace(octets?).is_some() {
                        return Err(Refusal::duplicate("ciphered-message"));
                    }
                }
                Some(octets) if same_name(name, Self::DATA_CONTAINER) => {
                    if data.replace(octets?).is_some() {
                        return Err(Refusal::duplicate("data-container"));
                    }
                }
                _ => {
                    return Err(format!(
                        "unknown member `{name}` of an EMM TRANSPORT, expected a \
                         `security-header`, and the `octets` of a `ciphered-message` or of a `{}`",
                        Self::DATA_CONTAINER
                    )
                    .into());
                }
            }
        }
        if ciphered.is_some() && data.is_some() {
            return Err(format!(
                "expected a `ciphered-message` or a `{}` in an EMM TRANSPORT, found both",
                Self::DATA_CONTAINER
            )
            .into());
        }
        Ok(Self {
            security_header: header,
            data_container: data.map(Into::into),
            protected_payload: ciphered.map(Into::into),
        })
    }
}

/// The names of the fields of the short header of a SERVICE REQUEST.
const SERVICE_REQUEST: [&str; 4] = [
    "protocol-discriminator",
    "security-header-type",
    "ksi-and-sequence-number",
    "message-authentication-code",
];

impl ServiceRequest {
    /// The tree of a SERVICE REQUEST: its fields but those that its type
    /// decides.
    fn tree(&self) -> oxirush_utils::tree::Value {
        use oxirush_utils::tree;
        let octet = self.ksi_and_sequence_number;
        let mut members = Vec::new();
        if self.security_header_type != 12 {
            members.push(("security-header-type", tree!(self.security_header_type)));
        }
        members.push((
            "ksi-and-sequence-number",
            tree!({"ksi": octet >> 5, "sequence-number": octet & 0x1f}),
        ));
        let code = format!("{:04x}", self.message_authentication_code);
        members.push(("message-authentication-code", tree!({ "octets": code })));
        let members = members
            .into_iter()
            .map(|(name, value)| (name.into(), value));
        tree::Value::from(tree::Map::from_iter(members))
    }

    /// This request as the members `members` of a tree write it, or with
    /// `alone` the one that has nothing but what they write. A member that
    /// is `None` is left out.
    fn written(
        &self,
        members: impl IntoIterator<Item = (Cow<'static, str>, Option<oxirush_utils::tree::Value>)>,
        alone: bool,
    ) -> core::result::Result<Self, Refusal> {
        let mut request = self.clone();
        let mut left: Vec<_> = SERVICE_REQUEST.to_vec();
        for (name, written) in members {
            let Some(at) = left.iter().position(|field| same_name(field, &name)) else {
                return Err(crate::common::readable::unknown(
                    &name,
                    &SERVICE_REQUEST,
                    "IE",
                ));
            };
            let Some(written) = written else {
                continue;
            };
            let field = left.swap_remove(at);
            (request.write(field, &written)).map_err(|error| error.at(field))?;
        }
        match left.first().filter(|_| alone) {
            Some(field) => Err(Refusal::missing(field)),
            None => Ok(request),
        }
    }

    /// Writes the field `field` from its value `written` in a tree.
    fn write(
        &mut self,
        field: &str,
        written: &oxirush_utils::tree::Value,
    ) -> core::result::Result<(), Refusal> {
        let octets = (written.as_object().filter(|written| written.len() == 1))
            .and_then(|written| written.get("octets"));
        if written.is_null() || octets.is_some_and(|octets| octets.is_null()) {
            return Err("expected a value or the `octets` of the IE, found null".into());
        }
        match (field, octets) {
            ("protocol-discriminator", None) => {
                if from_value::<u8>(written) != Ok(7) {
                    let why = format!("expected 7, the discriminator of EMM, found {written}");
                    return Err(why.into());
                }
            }
            ("security-header-type", None) => {
                const NAME: &str = "security-header-for-the-service-request-message";
                let named = written.as_str().is_some_and(|name| same_name(name, NAME));
                self.security_header_type = match named {
                    true => 12,
                    false => from_value(written).unwrap_or_default(),
                };
                if !(12..=15).contains(&self.security_header_type) {
                    return Err(format!("expected {NAME:?} or 12 to 15, found {written}").into());
                }
            }
            ("ksi-and-sequence-number", None) => {
                const PARTS: [(&str, u8); 2] = [("ksi", 7), ("sequence-number", 31)];
                let mut parts = [0_u8; 2];
                for (part, written) in message_tree::members(written)? {
                    let at = PARTS.iter().position(|(known, _)| same_name(known, part));
                    let at = at.ok_or_else(|| {
                        let known = PARTS.map(|(known, _)| known);
                        crate::common::readable::unknown(part, &known, "member")
                    })?;
                    let (name, max) = PARTS[at];
                    let number = from_value(written).map_err(|error: Refusal| error.at(name))?;
                    crate::common::within(name, number, 0, max)
                        .map_err(|error| Refusal::from(error).at(name))?;
                    parts[at] = number;
                }
                self.ksi_and_sequence_number = parts[0] << 5 | parts[1];
            }
            ("ksi-and-sequence-number", Some(octets)) => {
                self.ksi_and_sequence_number = message_tree::octets_value(octets, 1)?[0];
            }
            ("message-authentication-code", Some(octets)) => {
                let octets = message_tree::octets_value(octets, 2)?;
                self.message_authentication_code = u16::from_be_bytes([octets[0], octets[1]]);
            }
            ("message-authentication-code", None) => {
                return Err(format!("expected `octets`, found {written}").into());
            }
            _ => return Err("expected a value, found `octets`".into()),
        }
        Ok(())
    }
}

/// What the type of an EPS message decides of its header, as a tree leaves
/// it out: the protocol discriminator of its sublayer, and for EMM a plain
/// security header type. A message without a `message-type` is a SERVICE
/// REQUEST, whose security header type is its own.
pub(crate) fn decided(
    container: Option<&str>,
    kind: Option<&oxirush_utils::tree::Value>,
) -> core::result::Result<Vec<(&'static str, oxirush_utils::tree::Value)>, Refusal> {
    use oxirush_utils::tree;
    // An EPS security header has no field that the system decides.
    if container.is_some_and(|ie| same_name(ie, "security-header")) {
        return Ok(vec![]);
    }
    let Some(kind) = kind else {
        return Ok(vec![
            ("protocol-discriminator", tree!(7)),
            (
                "security-header-type",
                tree!("security-header-for-the-service-request-message"),
            ),
        ]);
    };
    let kind = &message_tree::type_named::<Message>(kind)?;
    match message_type_place(kind).map(|(family, _)| family) {
        Some(0) => Ok(vec![
            ("protocol-discriminator", tree!(7)),
            (
                "security-header-type",
                tree!("plain-nas-message-not-security-protected"),
            ),
        ]),
        Some(_) => Ok(vec![("protocol-discriminator", tree!(2))]),
        None => Err(no_message(kind)),
    }
}

/// Whether `kind` names an EPS message.
pub(crate) fn is_message(kind: &str) -> bool {
    message_type_place(kind).is_some()
}

/// The error for `kind`, which names no EPS message: the 5GS message that
/// it names, or the nearest names.
fn no_message(kind: &str) -> Refusal {
    let why = match crate::nas_5gs::message_tree::is_message(kind) {
        true => format!("unknown EPS message {kind:?} (it is a 5GS message: use `nas_5gs`)"),
        false => {
            let kinds: Vec<&str> = (EmmMessageType::NAMES.iter().chain(EsmMessageType::NAMES))
                .copied()
                .collect();
            crate::common::readable::none_of(kind, &kinds, "message")
        }
    };
    Refusal::from(why).at("message-type")
}

impl Message<'_> {
    /// Returns whether two messages mean the same.
    ///
    /// Their optional IEs can be in another order, and their octets can differ
    /// where [`Self::to_tree`] says so, such as in the unit of a timer. `==`
    /// compares the octets of each IE.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::Message;
    ///
    /// // ATTACH REJECT with a T3346 value of twelve minutes, counted in minutes
    /// // and in units of six minutes
    /// let minutes = Message::decode(&[0x07, 0x44, 0x16, 0x5f, 0x01, 0x2c])?;
    /// let decihours = Message::decode(&[0x07, 0x44, 0x16, 0x5f, 0x01, 0x42])?;
    /// assert!(minutes != decihours && minutes.means_the_same(&decihours));
    ///
    /// let eleven = Message::decode(&[0x07, 0x44, 0x16, 0x5f, 0x01, 0x2b])?;
    /// assert!(!minutes.means_the_same(&eleven));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn means_the_same(&self, other: &Self) -> bool {
        message_tree::meant(self, message_tree::Scope::NONE)
            == message_tree::meant(other, message_tree::Scope::NONE)
    }

    /// Returns the tree of the message.
    ///
    /// The tree has the `message-type`, the fields of the header, and each IE
    /// by its name. It leaves out the optional IEs that the message does not
    /// have and what the type decides: the protocol discriminator, and a plain
    /// security header type. A SERVICE REQUEST has no `message-type`.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::Message;
    /// use oxirush_nas::tree;
    ///
    /// // ATTACH REJECT with cause #22.
    /// let reject = Message::decode(&[0x07, 0x44, 0x16])?;
    /// let tree = tree!({"message-type": "attach-reject", "emm-cause": "congestion"});
    /// assert_eq!(reject.to_tree(), tree);
    /// assert_eq!(Message::from_tree(tree)?, reject);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// - An IE without a readable value is `{"octets": "…"}`. So is one with
    ///   octets that its value does not show, such as a spare bit that is set.
    /// - The message in a container is its own tree.
    /// - The security header of a protected message is `security-header`. A
    ///   ciphered message is `ciphered-message`.
    /// - The IEs that the decoder did not read are one text in `unknown-ies`,
    ///   in hexadecimal.
    ///
    /// [`Self::from_tree`] returns a message that means the same
    /// ([`Self::means_the_same`]). Its octets can differ in:
    ///
    /// - the unit of a GPRS timer of one octet
    /// - the partial lists of a tracking area identity list
    /// - the zeros at the end of a capability
    /// - the order of the optional IEs, and the IEI of an IE that has two
    ///
    /// [`Self::with_tree`] keeps the octets of every IE that you do not change.
    pub fn to_tree(&self) -> oxirush_utils::tree::Value {
        match self {
            Self::ServiceRequest(request) => request.tree(),
            Self::EmmTransport(transport) => transport.tree(),
            message => message_tree::tree(message, message_tree::Scope::NONE),
        }
    }

    /// Creates the message that a tree describes. The tree has the form of
    /// [`Self::to_tree`].
    ///
    /// The `message-type` is a name or a number. An IE is a value, or
    /// `{"octets": "…"}` for its octets. The tree can leave out what `to_tree`
    /// leaves out, and a flag that is not set. It must have the other fields of
    /// the header, such as the `eps-bearer-identity` and the
    /// `procedure-transaction-identity` of an ESM message.
    ///
    /// With a `security-header`, the tree describes a protected message. It
    /// must include the message authentication code. This method copies the
    /// code without checking it. Rebuilding the inner message can change its
    /// octets. Protect the plain message again before sending it.
    ///
    /// [`Self::encode`] encodes the result, except for a plain message or a
    /// `data-container` under a header that says that it is ciphered. A
    /// security context encrypts that one.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown name, a value that its IE cannot carry,
    /// or a missing mandatory IE. The error has the path of the value.
    pub fn from_tree(tree: oxirush_utils::tree::Value) -> Result<Self> {
        Self::read_tree(tree, None)
    }

    /// Builds a message as [`Self::from_tree`] does, using `direction` to
    /// select the form of DETACH REQUEST (TS 24.301 §8.2.11). Other message
    /// types are unchanged.
    ///
    /// # Errors
    ///
    /// Reports only the error of the selected form. A field used in the
    /// other direction is an unknown IE or member.
    pub fn from_tree_with_direction(
        tree: oxirush_utils::tree::Value,
        direction: Direction,
    ) -> Result<Self> {
        Self::read_tree(tree, Some(direction))
    }

    fn read_tree(tree: oxirush_utils::tree::Value, direction: Option<Direction>) -> Result<Self> {
        let (protection, tree) = message_tree::protection_of(tree)?;
        let Some((header, ciphered)) = protection else {
            return Self::plain(tree, direction);
        };
        let header: crate::nas_eps::SecurityHeader = message_tree::security_header(&header, &[])?;
        // An EMM TRANSPORT is its header and a container.
        if header.security_header_type
            == crate::nas_eps::SecurityHeaderType::SecurityHeaderForTheEmmTransportMessage
        {
            let transport = EmmTransport::of_tree(header, ciphered, &tree);
            return (transport.map(Self::EmmTransport))
                .map_err(Error::from)
                .and_then(sendable);
        }
        let message = match ciphered {
            Some(octets) => Self::Opaque(octets.into()),
            None => Self::plain(tree, direction)?,
        };
        sendable(Self::SecurityProtected(header, Box::new(message)))
    }

    /// Returns the values at a path of the [tree](Self::to_tree) of the
    /// message.
    ///
    /// `octets` after the name of an IE gives the octets of its value in
    /// hexadecimal, without the IEI and the length.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::Message;
    /// use oxirush_nas::tree;
    ///
    /// // ATTACH REJECT with EMM cause #3
    /// let reject = Message::decode(&[0x07, 0x44, 0x03])?;
    /// assert_eq!(reject.select("/nas/emm-cause")?, [tree!("illegal-ue")]);
    /// assert_eq!(reject.select("/nas/emm-cause/octets")?, [tree!("03")]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The same as [`paths::select`](crate::paths::select). It also returns an
    /// error for `octets` after a field of the header.
    pub fn select(
        &self,
        path: &str,
    ) -> core::result::Result<Vec<oxirush_utils::tree::Value>, oxirush_utils::tree::Error> {
        self.select_at(&oxirush_utils::tree::Path::new(path)?)
    }

    /// Returns the values at a path in `tree`, which must be the
    /// [tree](Self::to_tree) of the message.
    ///
    /// Use this method when you already have the tree of a message.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::Message;
    /// use oxirush_nas::tree;
    ///
    /// // ATTACH REJECT with EMM cause #3
    /// let reject = Message::decode(&[0x07, 0x44, 0x03])?;
    /// let tree = reject.to_tree();
    /// assert_eq!(reject.select_in(&tree, "/nas/emm-cause")?, [tree!("illegal-ue")]);
    /// assert_eq!(reject.select_in(&tree, "/nas/emm-cause/octets")?, [tree!("03")]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The same as [`Self::select`].
    pub fn select_in(
        &self,
        tree: &oxirush_utils::tree::Value,
        path: &str,
    ) -> core::result::Result<Vec<oxirush_utils::tree::Value>, oxirush_utils::tree::Error> {
        let path = oxirush_utils::tree::Path::new(path)?;
        crate::paths::of_message(tree, &path, |ie| message_tree::ie_octets(self, ie))
    }

    /// Returns the values at a parsed path.
    ///
    /// Reuse a parsed path when reading the same IE in many messages.
    /// A path to `octets` reads a top-level IE without decoding its value.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::Message;
    /// use oxirush_nas::tree;
    ///
    /// // ATTACH REJECT with EMM cause #3
    /// let reject = Message::decode(&[0x07, 0x44, 0x03])?;
    /// let cause = tree::Path::new("/nas/emm-cause")?;
    /// assert_eq!(reject.select_at(&cause)?, reject.select("/nas/emm-cause")?);
    /// assert_eq!(reject.select_at(&cause)?, [tree!("illegal-ue")]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The same as [`Self::select`].
    pub fn select_at(
        &self,
        path: &oxirush_utils::tree::Path,
    ) -> core::result::Result<Vec<oxirush_utils::tree::Value>, oxirush_utils::tree::Error> {
        if matches!(self, Self::ServiceRequest(_) | Self::EmmTransport(_)) {
            return crate::paths::of_message(&self.to_tree(), path, |ie| {
                message_tree::ie_octets(self, ie)
            });
        }
        message_tree::select_at(self, path)
    }

    /// Returns the message with the changes of an edited [tree](Self::to_tree).
    ///
    /// An IE that the tree does not change keeps its octets. An IE that the
    /// message does not have is added. An IE that the tree does not have is
    /// removed, with its repetitions and the IEs that were out of sequence with
    /// it, which the decoder ignored.
    ///
    /// [`Self::encode`] encodes the result, and
    /// [`check()`](Self::check) says whether a
    /// sender may send it.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::Message;
    /// use oxirush_nas::tree;
    ///
    /// // ATTACH REJECT with EMM cause #3
    /// let reject = Message::decode(&[0x07, 0x44, 0x03])?;
    /// let mut tree = reject.to_tree();
    /// tree["emm-cause"] = tree!("congestion");
    /// let edited = reject.with_tree(tree)?;
    /// assert_eq!(edited.encode()?, [0x07, 0x44, 0x16]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown name, a value that its IE cannot carry,
    /// or a missing mandatory IE.
    ///
    /// It rejects a change to the sequence number or any other protected
    /// octet if the message authentication code stays the same. It does not
    /// verify a replacement code.
    pub fn with_tree(&self, tree: oxirush_utils::tree::Value) -> Result<Self> {
        let before = self.to_tree();
        let edited = match self {
            // A message that has no table: its fields.
            Self::ServiceRequest(request) => {
                let edits = message_tree::edits::<Self>(before, tree, message_tree::Scope::NONE);
                edits.and_then(|edits| {
                    request
                        .written(edits.changes(), false)
                        .map(Self::ServiceRequest)
                })
            }
            Self::EmmTransport(_) => {
                let mut rest = tree;
                let header = message_tree::take_member(&mut rest, "security-header")?
                    .ok_or_else(|| Refusal::missing("security-header"))?;
                let header = message_tree::security_header(&header, &[])?;
                EmmTransport::of_tree(header, None, &rest).map(Self::EmmTransport)
            }
            message => {
                let scope = message_tree::Scope::NONE;
                let edits = message_tree::edits::<Self>(before, tree, scope)?;
                return Ok(message_tree::with_edits(message, edits, scope)?);
            }
        }?;
        if edited == *self {
            return Ok(edited);
        }
        Ok(message_tree::checked_edit(self, edited)?)
    }

    /// Sets the IE `name` from the tree of its value, or removes an optional IE
    /// with `None`.
    ///
    /// It does what [`Self::with_tree`] does for one member of the tree, and is
    /// faster: it builds only the tree of that IE.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::Message;
    /// use oxirush_nas::tree;
    ///
    /// // ATTACH REJECT with EMM cause #3
    /// let mut reject = Message::decode(&[0x07, 0x44, 0x03])?;
    /// reject.set_ie("emm-cause", Some(tree!("congestion")))?;
    /// assert_eq!(reject.encode()?, [0x07, 0x44, 0x16]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The same as [`Self::with_tree`]. The message is then unchanged.
    pub fn set_ie(&mut self, name: &str, value: Option<oxirush_utils::tree::Value>) -> Result<()> {
        // A message without a table is written from its whole tree.
        if matches!(self, Self::ServiceRequest(_) | Self::EmmTransport(_)) {
            let tree = message_tree::with_member(&self.to_tree(), name, value);
            *self = self.with_tree(tree)?;
            return Ok(());
        }
        let scope = message_tree::Scope::NONE;
        let before = message_tree::tree_of(self, scope, Some(name));
        let tree = message_tree::with_member(&before, name, value);
        let edits = message_tree::edits::<Self>(before, tree, scope)?;
        if !edits.is_empty() {
            *self = message_tree::with_edits(self, edits, scope)?;
        }
        Ok(())
    }
}

/// Returns the message that a tree wrote, or an error if it cannot be sent.
///
/// The error for a header that a plain message cannot have has the name of the
/// member. Two messages are accepted although they have no octets before a
/// security context encrypts them: one under a security header that says that
/// it is ciphered, and an EMM TRANSPORT with a plain container.
fn sendable(message: Message) -> Result<Message> {
    use crate::nas_eps::SecurityHeaderType::{
        IntegrityProtectedAndCiphered, IntegrityProtectedAndCipheredWithNewEpsSecurityContext,
        IntegrityProtectedAndPartiallyCipheredNasMessage,
    };
    let to_cipher = match &message {
        Message::SecurityProtected(header, inner) => {
            matches!(
                header.security_header_type,
                IntegrityProtectedAndCiphered
                    | IntegrityProtectedAndCipheredWithNewEpsSecurityContext
                    | IntegrityProtectedAndPartiallyCipheredNasMessage
            ) && !matches!(**inner, Message::Opaque(_))
        }
        Message::EmmTransport(transport) => transport.data_container.is_some(),
        _ => false,
    };
    match message.refused_header() {
        Some(refused) => Err(refused.into()),
        None if to_cipher => Ok(message),
        None => {
            message_tree::encodes(&message)?;
            Ok(message)
        }
    }
}

/// The tables of the messages with the name `message`.
fn tables(message: &str) -> crate::paths::Tables {
    // The type of a DETACH REQUEST is two messages, and a SERVICE REQUEST and an
    // EMM TRANSPORT have no table
    let of = |name| EmmMessage::ies_named(name).map(|rows| (&EMM_HEADER[..], rows));
    match message {
        _ if same_name(message, "DetachRequest") => {
            let both = ["DetachRequestUeOriginating", "DetachRequestUeTerminated"];
            both.into_iter().filter_map(of).collect()
        }
        _ if same_name(message, "ServiceRequest") => vec![(&SERVICE_REQUEST, &[])],
        _ if same_name(message, "EmmTransport") => {
            vec![(&["security-header", EmmTransport::DATA_CONTAINER], &[])]
        }
        _ => {
            let esm = EsmMessage::ies_named(message).map(|rows| (&ESM_HEADER[..], rows));
            of(message).into_iter().chain(esm).collect()
        }
    }
}

/// Checks that `path` can select a value in a message of this type.
///
/// Use it to check a path before there is a message. `message` is the name of
/// the message, such as `AttachReject`. Only letters and digits are compared,
/// without case.
///
/// Two things are not checked: a path into the message of a container, and
/// whether a list is long enough for a position.
///
/// # Errors
///
/// - There is no message of this name.
/// - The message cannot have the IE, or its value cannot have the member.
///
/// ```
/// use oxirush_nas::nas_eps::check_path;
///
/// check_path("AttachReject", "/nas/emm-cause")?;
///
/// let error = check_path("AttachReject", "/nas/tai-list").unwrap_err();
/// assert_eq!(
///     error.to_string(),
///     "a message `AttachReject` has no IE `tai-list` at /nas/tai-list"
/// );
/// # Ok::<(), oxirush_nas::tree::Error>(())
/// ```
pub fn check_path(message: &str, path: &str) -> core::result::Result<(), Tree> {
    crate::paths::selectable(&tables(message), message, path).map(|_| ())
}

/// Returns the names that the value at `path` can have.
///
/// Returns `None` for a value without names, such as an identity.
///
/// # Errors
///
/// Those of [`check_path`].
///
/// ```
/// use oxirush_nas::nas_eps::enumerated_at;
///
/// let causes = enumerated_at("AttachReject", "/nas/emm-cause")?.unwrap_or_default();
/// assert!(causes.contains(&"illegal-ue"));
/// # Ok::<(), oxirush_nas::tree::Error>(())
/// ```
pub fn enumerated_at(
    message: &str,
    path: &str,
) -> core::result::Result<Option<&'static [&'static str]>, Tree> {
    let places = crate::paths::selectable(&tables(message), message, path)?;
    Ok(crate::paths::enumerated(&places))
}

impl EmmMessageType {
    /// Returns the rows of the table of the message, mandatory IEs first. A
    /// DETACH REQUEST has those of the UE and of the network.
    ///
    /// It is empty for an unknown type.
    pub fn ies(self) -> Vec<crate::IeRow> {
        use crate::nas_eps::EmmMessage;
        match self {
            Self::DetachRequest => {
                use crate::nas_eps::{NetworkDetachType, UeDetachType};
                use message_tree::Decoded;
                use oxirush_utils::tree::Takes;
                const TAKES: &Takes =
                    &Takes::OneOf(&[UeDetachType::VALUE_TAKES, NetworkDetachType::VALUE_TAKES]);
                let mut rows = message_tree::ies(
                    &["DetachRequestUeOriginating", "DetachRequestUeTerminated"],
                    EmmMessage::ies_named,
                );
                for row in rows.iter_mut().filter(|row| row.name == "detach-type") {
                    row.takes = TAKES;
                }
                rows
            }
            _ => message_tree::ies(&[&format!("{self:?}")], EmmMessage::ies_named),
        }
    }

    /// Returns the names that the tree of a message of this type can have: the
    /// fields of the header, then the IEs.
    ///
    /// It is empty for an unknown type.
    pub fn names(self) -> Vec<String> {
        use crate::nas_eps::EmmMessage;
        match self {
            Self::DetachRequest => message_tree::names(
                &EMM_HEADER,
                &["DetachRequestUeOriginating", "DetachRequestUeTerminated"],
                EmmMessage::fields_named,
            ),
            _ => message_tree::names(
                &EMM_HEADER,
                &[&format!("{self:?}")],
                EmmMessage::fields_named,
            ),
        }
    }
}

impl EsmMessageType {
    /// Returns the rows of the table of the message, mandatory IEs first.
    ///
    /// It is empty for an unknown type.
    pub fn ies(self) -> Vec<crate::IeRow> {
        message_tree::ies(&[&format!("{self:?}")], EsmMessage::ies_named)
    }

    /// Returns the names that the tree of a message of this type can have: the
    /// fields of the header, then the IEs.
    ///
    /// It is empty for an unknown type.
    pub fn names(self) -> Vec<String> {
        message_tree::names(
            &ESM_HEADER,
            &[&format!("{self:?}")],
            EsmMessage::fields_named,
        )
    }
}

// ── Values ─────────────────────────────────────────────────────────────────
//
// Each is what the typed accessors of the IE return, and is encoded back
// by the matching constructor or setters.

use crate::common::message_tree::{
    Code, RatesForm, built_ie, code_ie, configuration_options_ie, container_ie, decoded_ie,
    fields_ie, named_ie, shared_ies, supported, timer_ie, write_code,
};
use crate::common::ts24301::KeySetIdentifierValue;
use crate::nas_eps::*;
use core::net::IpAddr;
use oxirush_utils::identity::{EpsBearerId, Pti};

// The IEs that TS 24.501 and TS 24.301 have alike.
shared_ies!();

// The IEs whose tree is their octets alone.
message_tree::octets_alone!(
    AdditionalInformation<'_>,
    GenericMessageContainer<'_>,
    HashMme<'_>,
    LcsClientIdentity<'_>,
    LlcServiceAccessPointIdentifier,
    MessageContainer<'_>,
    MobileStationClassmark3<'_>,
    Nonce<'_>,
    QualityOfService<'_>,
    UeCoarseLocationInformation<'_>,
    UserDataContainer<'_>,
);

// The units of the protocol configuration options, by the direction of the
// message.
configuration_options_ie!(ProtocolConfigurationOptions<'_>);

// A container of a plain NAS message: the tree of the message.
container_ie!(
    EsmMessageContainer<'_>: Message,
    |ie| ie.decode_as_esm_message().ok(),
    |message| EsmMessageContainer::from_esm_message(message)
);
container_ie!(
    ReplayedNasMessageContainer<'_>: Message,
    |ie| ie.decode_as_emm_message().ok(),
    |message| ReplayedNasMessageContainer::from_emm_message(message)
);

// One coded value.
/// The identity that an IDENTITY REQUEST asks for (TS 24.008 Table
/// 10.5.142), by its name.
#[derive(Clone, Copy)]
enum IdentityTypeName {
    Imsi,
    Imei,
    Imeisv,
    Tmsi,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum IdentityTypeName {
        Imsi,
        Imei,
        Imeisv,
        Tmsi,
    }
);

code_ie!(
    IdentityType2,
    IdentityTypeName,
    |ie| match ie.identity_type_strict()? {
        IdentityType::Imsi => Some(IdentityTypeName::Imsi),
        IdentityType::Imei => Some(IdentityTypeName::Imei),
        IdentityType::Imeisv => Some(IdentityTypeName::Imeisv),
        IdentityType::Tmsi => Some(IdentityTypeName::Tmsi),
        _ => None,
    },
    |name| IdentityType2::new(match name {
        IdentityTypeName::Imsi => IdentityType::Imsi,
        IdentityTypeName::Imei => IdentityType::Imei,
        IdentityTypeName::Imeisv => IdentityType::Imeisv,
        IdentityTypeName::Tmsi => IdentityType::Tmsi,
    } as u8)
);
named_ie!(
    EpsAdditionalRequestResult<'_>,
    PagingRestrictionDecision,
    |ie| ie.paging_restriction_decision(),
    EpsAdditionalRequestResult::from_paging_restriction_decision
);
named_ie!(
    NotificationIndicator<'_>,
    NotificationIndicatorValue,
    |ie| ie.indicator(),
    |name| Ok(NotificationIndicator::from(name))
);

// The fields of an octet.
fields_ie!(SecurityAlgorithms {
    "ciphering":
        |ie| Code::of(CipheringAlgorithm::named(ie.ciphering_raw()), ie.ciphering_raw()),
        |ie, code: Code<CipheringAlgorithm>| write_code(
            ie,
            code,
            |ie, name| {
                ie.set_ciphering_raw(u8::from(name));
            },
            |ie| ie.ciphering_raw(),
        );
    "integrity":
        |ie| Code::of(IntegrityAlgorithm::named(ie.integrity_raw()), ie.integrity_raw()),
        |ie, code: Code<IntegrityAlgorithm>| write_code(
            ie,
            code,
            |ie, name| {
                ie.set_integrity_raw(u8::from(name));
            },
            |ie| ie.integrity_raw(),
        );
});

// The flags of an indication, by the names of its accessors.
built_ie!(ConnectivityType, |lipa| Ok(Self::from_lipa(lipa)), { is_lipa: bool });
built_ie!(ControlPlaneOnlyIndication, Self::from_cpoi, { cpoi: bool });
built_ie!(CsfbResponse, |accepted| Ok(Self::from_accepted(accepted)), {
    accepted: bool = |ie| ie.accepted()
});
built_ie!(
    LcsIndicator,
    |mt_lr: bool| {
        let rule = "true (leave the IE out for false)";
        mt_lr.then(Self::mt_lr).ok_or(ValueError::combination("is-mt-lr", rule))
    },
    { is_mt_lr: bool }
);
built_ie!(
    UeRadioCapabilityIdAvailability<'_>,
    |available| Ok(Self::from_available(available)),
    { is_available: bool = |ie| ie.is_available() }
);
built_ie!(TransactionIdentifier<'_>, Self::from_ti, {
    ti_flag: bool = |ie| ie.ti_flag(),
    ti_value: u8 = |ie| ie.ti_value(),
});
// The unit of the extended T3412 value says whether the IE counts at all,
// so it reads with the count and not as seconds.

/// The lists of algorithms that the two capabilities have, and those of `$more`.
macro_rules! capability_ie {
    ($name:ident { $($more:tt)* }) => {
        fields_ie!($name<'_> {
            "eea": |ie| supported(&[ie.eea_byte()]), |ie, algorithms: Vec<u16>| {
                (0..8).for_each(|algorithm: u8| {
                    ie.set_algorithm_bit(0, algorithm, algorithms.contains(&algorithm.into()));
                });
                Ok(())
            };
            "eia": |ie| supported(&[ie.eia_byte() & 0xfe]), |ie, algorithms: Vec<u16>| {
                (0..7).for_each(|algorithm: u8| {
                    ie.set_algorithm_bit(1, algorithm, algorithms.contains(&algorithm.into()));
                });
                Ok(())
            };
            "uea": |ie| supported(&[ie.uea_byte().unwrap_or(0)]), |ie, algorithms: Vec<u16>| {
                (0..8).try_for_each(|algorithm| {
                    ie.set_uea(algorithm, algorithms.contains(&algorithm.into())).map(|_| ())
                })
            };
            "uia": |ie| supported(&[ie.uia_byte().unwrap_or(0)]), |ie, algorithms: Vec<u16>| {
                (1..8).try_for_each(|algorithm| {
                    ie.set_uia(algorithm, algorithms.contains(&algorithm.into())).map(|_| ())
                })
            };
            $($more)*
        } flags);
    };
}
capability_ie!(UeNetworkCapability {});
capability_ie!(UeSecurityCapability {
    "gea": |ie| supported(&[ie.gea_byte().unwrap_or(0)]), |ie, algorithms: Vec<u16>| {
        (1..8).try_for_each(|algorithm| {
            ie.set_gea(algorithm, algorithms.contains(&algorithm.into())).map(|_| ())
        })
    };
});
fields_ie!(UeAdditionalSecurityCapability<'_> {
    "ea": |ie| supported(&ie.ea_bits().unwrap_or(0).to_be_bytes()), |ie, algorithms: Vec<u16>| {
        (0..16).for_each(|algorithm: u16| {
            ie.set_bit(algorithm.into(), algorithms.contains(&algorithm));
        });
        Ok(())
    };
    "ia": |ie| supported(&ie.ia_bits().unwrap_or(0).to_be_bytes()), |ie, algorithms: Vec<u16>| {
        (0..16).for_each(|algorithm: u16| {
            ie.set_bit(usize::from(algorithm) + 16, algorithms.contains(&algorithm));
        });
        Ok(())
    };
});

/// The identity of an EPS mobile identity, by its type of identity.
#[derive(Clone, PartialEq)]
enum EpsMobileIdentityForm {
    Imsi(String),
    Imei(String),
    Guti(GutiForm),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum EpsMobileIdentityForm {
        Imsi(String),
        Imei(String),
        Guti(GutiForm),
    }
);

/// A GUTI by its parts, as a tree writes it.
#[derive(Clone, PartialEq)]
struct GutiForm {
    plmn: crate::common::Plmn,
    mme_group_id: u16,
    mme_code: u8,
    m_tmsi: u32,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct GutiForm { plmn as plmn, mme_group_id, mme_code, m_tmsi });

decoded_ie!(
    EpsMobileIdentity<'_>: EpsMobileIdentityForm,
    |ie| Some(match ie.identity_type()? {
        MobileIdentityTypeEps::Imsi => EpsMobileIdentityForm::Imsi(ie.as_imsi()?.to_string()),
        MobileIdentityTypeEps::Imei => EpsMobileIdentityForm::Imei(ie.as_imei()?.to_string()),
        MobileIdentityTypeEps::Guti => {
            let guti = ie.as_guti()?;
            EpsMobileIdentityForm::Guti(GutiForm {
                plmn: guti.plmn(),
                mme_group_id: guti.mme_group_id(),
                mme_code: guti.mme_code(),
                m_tmsi: guti.m_tmsi(),
            })
        }
        _ => return None,
    }),
    |_, identity| match identity {
        EpsMobileIdentityForm::Imsi(imsi) => EpsMobileIdentity::from_imsi(&imsi),
        EpsMobileIdentityForm::Imei(imei) => EpsMobileIdentity::from_imei(&imei),
        EpsMobileIdentityForm::Guti(guti) => Ok(EpsMobileIdentity::from(GutiEps::new(
            guti.plmn,
            guti.mme_group_id,
            guti.mme_code,
            guti.m_tmsi,
        ))),
    }
);

/// The identity of a mobile identity of TS 24.008, by its type of identity.
#[derive(Clone, PartialEq)]
enum MobileIdentityForm {
    NoIdentity,
    Imsi(String),
    Imei(String),
    Imeisv(String),
    Tmsi(u32),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum MobileIdentityForm {
        NoIdentity,
        Imsi(String),
        Imei(String),
        Imeisv(String),
        Tmsi(u32),
    }
);

decoded_ie!(
    MobileIdentity<'_>: MobileIdentityForm,
    |ie| {
        if ie.is_no_identity() {
            return Some(MobileIdentityForm::NoIdentity);
        }
        (ie.as_imsi().map(|imsi| MobileIdentityForm::Imsi(imsi.to_string())))
            .or_else(|| ie.as_imei().map(|imei| MobileIdentityForm::Imei(imei.to_string())))
            .or_else(|| (ie.as_imeisv()).map(|imeisv| MobileIdentityForm::Imeisv(imeisv.to_string())))
            .or_else(|| ie.as_tmsi().map(MobileIdentityForm::Tmsi))
    },
    |_, identity| match identity {
        MobileIdentityForm::NoIdentity => Ok(MobileIdentity::from_no_identity()),
        MobileIdentityForm::Imsi(imsi) => MobileIdentity::from_imsi(&imsi),
        MobileIdentityForm::Imei(imei) => MobileIdentity::from_imei(&imei),
        MobileIdentityForm::Imeisv(imeisv) => MobileIdentity::from_imeisv(&imeisv),
        MobileIdentityForm::Tmsi(tmsi) => Ok(MobileIdentity::from_tmsi(tmsi)),
    }
);

// Tracking areas and PLMNs.
decoded_ie!(
    TrackingAreaIdentityList<'_>: Vec<TaiListEntry>,
    |ie| ie.receiver_syntax_is_valid().then(|| ie.entries()),
    |_, entries| TrackingAreaIdentityList::from_entries(&entries)
);
decoded_ie!(
    TrackingAreaIdentity<'_>: message_tree::TaiForm<TaiEps>,
    |ie| ie.tai().map(message_tree::TaiForm),
    |_, tai| Ok(TrackingAreaIdentity::from(tai.0))
);
decoded_ie!(
    LocationAreaIdentification<'_>: Lai,
    |ie| ie.lai(),
    |_, lai| Ok(LocationAreaIdentification::from(lai))
);

// Timers, names and numbers.
timer_ie!(T3412Value);
decoded_ie!(
    AccessPointName<'_>: String,
    |ie| ie.as_string(),
    |_, name| AccessPointName::from_string(&name)
);

decoded_ie!(DcnId<'_>: u16, |ie| ie.dcn_id(), |_, identity| Ok(DcnId::from_dcn_id(identity)));
decoded_ie!(
    NetworkResourceIdentifierContainer<'_>: u16,
    |ie| ie.nri(),
    |_, nri| NetworkResourceIdentifierContainer::from_nri(nri)
);
decoded_ie!(
    PTmsiSignature<'_>: u32,
    |ie| ie.p_tmsi_signature(),
    |_, signature| PTmsiSignature::from_p_tmsi_signature(signature)
);
decoded_ie!(
    LinkedEpsBearerIdentity: EpsBearerId,
    |ie| Some(EpsBearerId(ie.value & 0x0f)),
    |_, identity| {
        crate::common::within("linked-eps-bearer-identity", identity.0, 1, 15)?;
        Ok(LinkedEpsBearerIdentity::from(identity))
    }
);
decoded_ie!(
    ImsiOffset<'_>: u16,
    |ie| ie.imsi_offset(),
    |_, offset| Ok(ImsiOffset::from_imsi_offset(offset))
);
decoded_ie!(SsCode: u8, |ie| Some(ie.code()), |_, code| Ok(SsCode::from_code(code)));
decoded_ie!(
    CipheringKeySequenceNumber: u8,
    |ie| ie.key_sequence_number_strict(),
    |_, number| match number {
        7 => {
            let expected = "0 to 6 (write the `octets` for 7, no key available)";
            Err(ValueError::value("key-sequence", number, expected))
        }
        number => CipheringKeySequenceNumber::from_key_sequence_number(number),
    }
);
decoded_ie!(
    PacketFlowIdentifier<'_>: PacketFlowId,
    |ie| ie.pfi(),
    |_, pfi| PacketFlowIdentifier::from_pfi(pfi)
);
decoded_ie!(
    PkmfAddress<'_>: IpAddr,
    |ie| ie.address(),
    |_, address| Ok(PkmfAddress::from(address))
);

// Bearers: the identities a status has the bits of, and what a bearer has.
decoded_ie!(
    HeaderCompressionConfigurationStatus<'_>: Vec<EpsBearerId>,
    |ie| ie.is_well_formed().then(|| ie.not_used_ebis()),
    |_, bearers| HeaderCompressionConfigurationStatus::from_not_used_ebis(&bearers)
);
decoded_ie!(
    PdnAddress<'_>: PdnAddressValue,
    |ie| ie.pdn_address(),
    |_, address| Ok(PdnAddress::from(address))
);
decoded_ie!(
    ApnAggregateMaximumBitRate<'_>: RatesForm,
    |ie| ie.parsed().map(RatesForm::from),
    |_, rates| ApnAggregateMaximumBitRate::from_kbps(rates.into())
);
decoded_ie!(
    ExtendedApnAggregateMaximumBitRate<'_>: ExtendedApnAmbr,
    |ie| ie.parsed_ambr(),
    |_, ambr| Ok(ExtendedApnAggregateMaximumBitRate::from(ambr))
);
macro_rules! eps_qos_view {
    ($($ie:ty),+) => {$(
        decoded_ie!($ie: EpsQos, |ie| ie.parsed(), |_, qos| <$ie>::from_qos(qos));
    )+};
}
eps_qos_view!(EpsQualityOfService<'_>);
decoded_ie!(
    ExtendedQualityOfService<'_>: ExtendedEpsQos,
    |ie| ie.parsed(),
    |_, qos| Ok(ExtendedQualityOfService::from(qos))
);
decoded_ie!(TrafficFlowTemplate<'_>: Tft, |ie| ie.tft().ok(), |_, tft| TrafficFlowTemplate::from_tft(&tft));
decoded_ie!(
    TrafficFlowAggregateDescription<'_>: Tft,
    |ie| ie.tft().ok(),
    |_, tft| TrafficFlowAggregateDescription::from_tft(&tft)
);

// Capabilities: every flag by its name, and the algorithms by number.

// The parts of an IE that its constructor takes.
built_ie!(
    HeaderCompressionConfiguration<'_>,
    |profiles, max_cid, setup: Option<IpHdrCompAdditionalSetupType>, container: Option<Vec<u8>>| {
        match (setup, container) {
            (None, None) => Self::from_profiles(profiles, max_cid),
            (Some(setup), container) => Self::from_profiles_with_additional_setup(
                profiles,
                max_cid,
                setup,
                &container.unwrap_or_default(),
            ),
            (None, Some(_)) => {
                let rule = "`additional-setup-type` with it";
                Err(ValueError::combination("additional-setup-container", rule))
            }
        }
    },
    {
        profiles: IpHdrCompProfiles = |ie| ie.is_well_formed().then(|| ie.profiles()),
        max_cid: u16,
        additional_setup_type: Option<IpHdrCompAdditionalSetupType> =
            |ie| Some(ie.additional_setup_type_value()),
        additional_setup_container: Option<Vec<u8>> =
            |ie| Some(ie.additional_setup_container().map(<[u8]>::to_vec)),
    }
);
built_ie!(
    PagingRestriction<'_>,
    |restriction_type, bearers: Vec<EpsBearerId>| Self::from_restriction(restriction_type, &bearers),
    {
        restriction_type: PagingRestrictionType =
            |ie| ie.restriction_type().filter(|_| ie.is_well_formed()),
        unrestricted_ebis: Vec<EpsBearerId> =
            |ie| Some(ie.unrestricted_ebis().unwrap_or_default()),
    }
);
built_ie!(
    SAndFSatelliteOperationParameters<'_>,
    |wait_time, uplink_delivery_time, monitoring_list: SAndFMonitoringList| {
        Self::from_fields(wait_time, uplink_delivery_time, &monitoring_list)
    },
    {
        wait_time: Option<u16> = |ie| ie.is_well_formed().then(|| ie.wait_time()),
        uplink_delivery_time: Option<u32> = |ie| Some(ie.uplink_delivery_time()),
        monitoring_list: SAndFMonitoringList = |ie| ie.monitoring_list(),
    }
);

/// The value of a CLI: the calling party number, with the names of its
/// codes. Octet 3a has the two indicators, or neither is there.
#[derive(Clone, PartialEq)]
struct CallingNumber {
    type_of_number: CallingPartyTypeOfNumber,
    numbering_plan: CallingPartyNumberingPlan,
    presentation: Option<CallingPartyPresentation>,
    screening: Option<CallingPartyScreening>,
    digits: String,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct CallingNumber { type_of_number, numbering_plan, presentation, screening, digits });

decoded_ie!(
    Cli<'_>: CallingNumber,
    |ie| {
        let number = ie.number()?;
        let indicators = match number.presentation_screening {
            Some(_) => Some(number.presentation_screening_values()?),
            None => None,
        };
        Some(CallingNumber {
            type_of_number: number.type_of_number_value()?,
            numbering_plan: number.numbering_plan_value()?,
            presentation: indicators.map(|(presentation, _)| presentation),
            screening: indicators.map(|(_, screening)| screening),
            digits: number.digits,
        })
    },
    |_, number| {
        let presentation_screening = match (number.presentation, number.screening) {
            (Some(presentation), Some(screening)) => Some((u8::from(presentation), u8::from(screening))),
            (None, None) => None,
            (Some(_), None) => {
                let rule = "`screening` with it: octet 3a has both";
                return Err(ValueError::combination("presentation", rule));
            }
            (None, Some(_)) => {
                let rule = "`presentation` with it: octet 3a has both";
                return Err(ValueError::combination("screening", rule));
            }
        };
        Cli::from_number(&CallingPartyNumber {
            type_of_number: u8::from(number.type_of_number),
            numbering_plan: u8::from(number.numbering_plan),
            presentation_screening,
            digits: number.digits,
        })
    }
);

// Lists and containers that their constructors build from the entries that
// are parsed. What an author writes is built and read back: a value that
// the IE does not then have is refused.
decoded_ie!(
    NbifomContainer<'_>: Vec<NbifomParameter>,
    |ie| ie.parsed(),
    |_, parameters| NbifomContainer::from_parameters(&parameters)
);
decoded_ie!(
    CipheringKeyData<'_>: Vec<CipheringDataSet>,
    |ie| ie.is_well_formed().then(|| ie.data_sets()),
    |_, sets| CipheringKeyData::from_data_sets(&sets)
);
decoded_ie!(
    RemoteUeContextList<'_>: Vec<RemoteUeContext>,
    |ie| ie.parsed(),
    |_, contexts| RemoteUeContextList::from_contexts(&contexts)
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::message_tree::tests::{exercise, replace_parts, sweep};

    #[test]
    fn values_encode_back_and_take_nothing_unchecked() {
        // Every octet has a value that encodes back, or none; the parts of
        // the values of a few are replaced too.
        for value in 0..=255_u8 {
            replace_parts([1, 0x16, 0x79, 0xff].contains(&value));
            let half = value & 0x0f;
            sweep(HeaderCompressionConfiguration::new(vec![value; 3]));
            sweep(HeaderCompressionConfiguration::new(vec![
                value & 0x7f,
                0,
                value,
                value & 7,
                value,
            ]));
            sweep(PagingRestriction::new(vec![half]));
            sweep(PagingRestriction::new(vec![3, value & 0xfe, value]));
            // The flags alone, and with what they indicate
            sweep(SAndFSatelliteOperationParameters::new(vec![value & 0x0c]));
            sweep(SAndFSatelliteOperationParameters::new(vec![
                value & 0x0b,
                0,
                value,
                0,
                1,
                value,
                1,
                value,
            ]));
            sweep(EmmCause::new(value));
            sweep(EsmCause::new(value));
            sweep(EpsAttachType::new(half));
            sweep(EpsAttachResult::new(half));
            sweep(EpsUpdateResult::new(half));
            sweep(EpsUpdateType::new(half));
            sweep(ServiceType::new(half));
            sweep(ControlPlaneServiceType::new(half));
            sweep(IdentityType2::new(half));
            sweep(RequestType::new(half));
            sweep(PdnType::new(half));
            sweep(UeDetachType::new(half));
            sweep(NetworkDetachType::new(half));
            sweep(KeySetIdentifier::new(half));
            sweep(SecurityAlgorithms::new(value));
            sweep(T3412Value::new(value));
            sweep(GprsTimer::new(value));
            sweep(GprsTimer2::new(vec![value]));
            sweep(GprsTimer3::new(vec![value]));
            sweep(T3412ExtendedValue::new(vec![value]));
            sweep(UeNetworkCapability::new(vec![value; 2]));
            sweep(UeNetworkCapability::new(vec![value; 13]));
            sweep(UeSecurityCapability::new(vec![value; 2]));
            sweep(UeSecurityCapability::new(vec![value; 5]));
            sweep(UeAdditionalSecurityCapability::new(vec![value; 4]));
            sweep(N1UeNetworkCapability::new(vec![value]));
            sweep(EpsNetworkFeatureSupport::new(vec![value; 2]));
            sweep(MsNetworkCapability::new(vec![value; 3]));
            sweep(EpsBearerContextStatus::new(vec![value & 0xfe, value]));
            sweep(HeaderCompressionConfigurationStatus::new(vec![
                value & 0xe0,
                value,
            ]));
            sweep(AdditionalUpdateType::new(half));
            sweep(ConnectivityType::new(half));
            sweep(ControlPlaneOnlyIndication::new(half));
            sweep(CsfbResponse::new(half));
            sweep(EsmInformationTransferFlag::new(half));
            sweep(ExtendedEmmCause::new(half));
            sweep(LcsIndicator::new(value));
            sweep(GutiType::new(half));
            sweep(PagingIdentity::new(half));
            sweep(TmsiStatus::new(half));
            sweep(UeInformationRequest::new(half));
            sweep(UeRadioCapabilityIdAvailability::new(vec![value]));
            sweep(UeRadioCapabilityIdRequest::new(vec![value]));
            sweep(UeRadioCapabilityInformationUpdateNeeded::new(half));
            sweep(VoiceDomainPreferenceAndUeUsageSetting::new(vec![value]));
            sweep(TransactionIdentifier::new(vec![value]));
            sweep(DrxParameter::new(vec![value, value]));
            sweep(RegistrationWaitRange::new(vec![value, value]));
            sweep(ExtendedDrxParameters::new(vec![value]));
            sweep(TimeZoneAndTime::new(vec![value & 0x11; 7]));
            sweep(DcnId::new(vec![value, value]));
            sweep(NetworkResourceIdentifierContainer::new(vec![
                value,
                value & 0xc0,
            ]));
            sweep(PTmsiSignature::new(vec![value; 3]));
            sweep(LinkedEpsBearerIdentity::new(half));
            sweep(ImsiOffset::new(vec![value, value]));
            sweep(SsCode::new(value));
            sweep(PacketFlowIdentifier::new(vec![value & 0x7f]));
            sweep(NbS1DrxParameter::new(vec![value]));
            sweep(EpsAdditionalRequestResult::new(vec![value]));
            sweep(NotificationIndicator::new(vec![value]));
            sweep(WusAssistanceInformation::new(vec![value]));
            sweep(ImeisvRequest::new(half));
            sweep(RadioPriority::new(half));
            sweep(CipheringKeySequenceNumber::new(half));
            sweep(UnavailabilityInformation::new(vec![
                value & 0x1f,
                0,
                0,
                value,
            ]));
            sweep(UnavailabilityConfiguration::new(vec![
                value & 0x1f,
                0,
                0,
                value,
            ]));
        }
        replace_parts(true);
        let plmn = [0x02, 0xf8, 0x39];
        let octets = |parts: &[&[u8]]| parts.concat();
        exercise(EpsMobileIdentity::from_imsi("208930000000001").unwrap());
        exercise(EpsMobileIdentity::from_imei("356938035643809").unwrap());
        exercise(EpsMobileIdentity::new(octets(&[
            &[0xf6],
            &plmn,
            &[0x80, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44],
        ])));
        exercise(MobileIdentity::from_imsi("208930000000001").unwrap());
        exercise(MobileIdentity::from_imei("356938035643809").unwrap());
        exercise(MobileIdentity::from_imeisv("3569380356438091").unwrap());
        exercise(MobileIdentity::from_tmsi(0x1122_3344));
        exercise(MobileIdentity::from_no_identity());
        for list in [
            octets(&[&[0x01], &plmn, &[0, 1, 0, 2]]),
            octets(&[&[0x21], &plmn, &[0, 1]]),
            octets(&[&[0x41], &plmn, &[0, 1], &plmn, &[0, 2]]),
        ] {
            exercise(TrackingAreaIdentityList::new(list));
        }
        exercise(TrackingAreaIdentity::new(octets(&[&plmn, &[0, 1]])));
        exercise(LocationAreaIdentification::new(octets(&[&plmn, &[0, 1]])));
        exercise(PlmnList::new(octets(&[&plmn, &[0x02, 0x18, 0x39]])));
        exercise(PlmnIdentity::new(plmn));
        exercise(AccessPointName::new(b"\x08internet".to_vec()));
        exercise(PdnAddress::new(vec![1, 10, 0, 0, 1]));
        exercise(PdnAddress::new(vec![
            3, 1, 2, 3, 4, 5, 6, 7, 8, 10, 0, 0, 1,
        ]));
        exercise(ApnAggregateMaximumBitRate::new(vec![0x5e, 0x5e]));
        exercise(ExtendedApnAggregateMaximumBitRate::new(vec![
            3, 0, 100, 3, 0, 50,
        ]));
        exercise(EpsQualityOfService::new(vec![9]));
        exercise(EpsQualityOfService::new(vec![1, 0x40, 0x40, 0x40, 0x40]));
        exercise(ExtendedQualityOfService::new(vec![
            3, 0, 1, 0, 1, 3, 0, 1, 0, 1,
        ]));
        // Create new TFT: one uplink packet filter matching protocol 17.
        exercise(TrafficFlowTemplate::new(vec![0x21, 0x21, 0, 2, 0x30, 17]));
        exercise(NetworkName::from_name("Open5GS"));
        exercise(TimeZone::new(0x40));
        exercise(EmergencyNumberList::new(vec![3, 0x1f, 0x11, 0xf2]));
        exercise(PkmfAddress::new(vec![1, 10, 0, 0, 1]));
        exercise(SupportedCodecList::new(vec![4, 2, 0x60, 0]));
        // A container of a PDN CONNECTIVITY REQUEST.
        exercise(EsmMessageContainer::new(vec![0x02, 0x01, 0xd0, 0x31]));
    }
}

/// The serde form of a message is its tree: [`Message::to_tree`], and
/// [`Message::from_tree`] the other way.
impl oxirush_utils::tree::Tree for Message<'_> {
    const NAME: &'static str = "Message";

    fn to_tree(&self) -> oxirush_utils::tree::Value {
        Message::to_tree(self)
    }

    fn from_tree(
        value: &oxirush_utils::tree::Value,
        reading: &mut oxirush_utils::tree::Reading,
    ) -> core::result::Result<Self, oxirush_utils::tree::Refused> {
        Message::from_tree(value.clone())
            .map_err(|error| Refusal::from(error).record(reading, value))
    }
}

oxirush_utils::impl_serde!(Message<'a>);
