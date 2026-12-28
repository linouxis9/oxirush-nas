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

//! The tree of a 5GS message and the values of its IEs.

use crate::common::message_tree::{self, Ie, TreeMessage, Visit};
use crate::common::readable;
use crate::common::refusal::Refusal;
use crate::common::{AnyBody, Direction, Encode, Error, Result};
use crate::nas_5gs::{GmmMessage, GmmMessageType, GsmMessage, GsmMessageType, Message};
use crate::prelude::*;
use oxirush_utils::identity::{ProtectionScheme, Pti};
use oxirush_utils::tree::Error as Tree;

/// Visit the IEs of `body` in `scope`, with `ie` in the place of the field
/// `field`.
fn with_ie(
    body: &dyn AnyBody,
    field: &str,
    ie: &dyn Ie,
    scope: message_tree::Scope,
    visit: &mut Visit<'_>,
) {
    body.ies(scope, &mut |visited| {
        let ie = if visited.name == field {
            Some(ie)
        } else {
            visited.ie
        };
        visit(message_tree::Field { ie, ..visited })
    });
}

/// Visit the IEs of the NAS TRANSPORT `body` in `scope`: the payload container
/// type `kind` says what its payload container `container` carries.
fn transported(
    body: &dyn AnyBody,
    kind: &crate::nas_5gs::PayloadContainerType,
    container: &crate::nas_5gs::PayloadContainer,
    scope: message_tree::Scope,
    visit: &mut Visit<'_>,
) {
    use crate::nas_5gs::PayloadContainerKind as Kind;
    match kind.kind() {
        Kind::N1SmInformation => {
            let container = N1SmContainer(container);
            with_ie(body, "payload_container", &container, scope, visit);
        }
        Kind::MultiplePayloads => {
            let container = MultiplePayloads(container);
            with_ie(body, "payload_container", &container, scope, visit);
        }
        _ => body.ies(scope, visit),
    }
}

/// Who sends a 5GSM message, where its type says so (TS 24.501 §8.3): the
/// units of its protocol configuration options are read by it.
fn sent(message: &GsmMessage) -> Option<Direction> {
    use GsmMessage as M;
    match message {
        M::PduSessionEstablishmentRequest(_)
        | M::PduSessionAuthenticationComplete(_)
        | M::PduSessionModificationRequest(_)
        | M::PduSessionModificationComplete(_)
        | M::PduSessionModificationCommandReject(_)
        | M::PduSessionReleaseRequest(_)
        | M::PduSessionReleaseComplete(_)
        | M::ServiceLevelAuthenticationComplete(_)
        | M::RemoteUeReport(_) => Some(Direction::Uplink),
        M::PduSessionEstablishmentAccept(_)
        | M::PduSessionEstablishmentReject(_)
        | M::PduSessionAuthenticationCommand(_)
        | M::PduSessionAuthenticationResult(_)
        | M::PduSessionModificationReject(_)
        | M::PduSessionModificationCommand(_)
        | M::PduSessionReleaseReject(_)
        | M::PduSessionReleaseCommand(_)
        | M::ServiceLevelAuthenticationCommand(_)
        | M::RemoteUeReportResponse(_) => Some(Direction::Downlink),
        // A 5GSM STATUS is sent by either.
        M::FiveGsmStatus(_) => None,
    }
}

impl TreeMessage for Message<'_> {
    fn ies(&self, scope: message_tree::Scope, visit: &mut Visit<'_>) {
        let scope = scope.sent_by(match self {
            Self::Gsm(_, message) => sent(message),
            _ => None,
        });
        match self {
            Self::Gmm(_, GmmMessage::UlNasTransport(transport)) => transported(
                &**transport,
                &transport.payload_container_type,
                &transport.payload_container,
                scope,
                visit,
            ),
            Self::Gmm(_, GmmMessage::DlNasTransport(transport)) => transported(
                &**transport,
                &transport.payload_container_type,
                &transport.payload_container,
                scope,
                visit,
            ),
            Self::Gmm(_, message) => message.any_body().ies(scope, visit),
            Self::Gsm(_, message) => message.any_body().ies(scope, visit),
            Self::SecurityProtected(_, inner) => inner.ies(scope, visit),
            Self::Opaque(_) => {}
        }
    }

    fn any_body(&self) -> Option<&dyn AnyBody> {
        Self::any_body(self)
    }

    fn any_body_mut(&mut self) -> Option<&mut dyn AnyBody> {
        match self {
            Self::Gmm(_, message) => Some(message.any_body_mut()),
            Self::Gsm(_, message) => Some(message.any_body_mut()),
            Self::SecurityProtected(_, inner) => inner.any_body_mut(),
            Self::Opaque(_) => None,
        }
    }

    fn header(&self) -> Option<oxirush_utils::tree::Value> {
        match self {
            Self::Gmm(header, _) => readable::to_value(header).ok(),
            Self::Gsm(header, _) => readable::to_value(header).ok(),
            Self::SecurityProtected(_, inner) => inner.header(),
            Self::Opaque(_) => None,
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
        Some((readable::to_value(header).ok()?, ciphered))
    }

    fn blank_of(family: &str, kind: &str) -> Option<Self> {
        use crate::nas_5gs::{GmmHeader, GsmHeader};
        match family {
            "Gmm" => {
                let message = GmmMessage::blank_named(kind)?;
                Some(Self::Gmm(GmmHeader::new(message.message_type()), message))
            }
            "Gsm" => {
                let message = GsmMessage::blank_named(kind)?;
                Some(Self::Gsm(
                    GsmHeader::new(message.message_type(), PduSessionId(0), Pti(0)),
                    message,
                ))
            }
            _ => None,
        }
    }

    fn protected(&self) -> Option<(u32, usize)> {
        let Self::SecurityProtected(header, _) = self else {
            return None;
        };
        Some((header.message_authentication_code, header.encoded_len() - 1))
    }

    fn set_header(
        &mut self,
        header: &oxirush_utils::tree::Value,
    ) -> core::result::Result<(), Refusal> {
        match self {
            Self::Gmm(written, _) => *written = readable::from_value(header)?,
            Self::Gsm(written, _) => *written = readable::from_value(header)?,
            Self::SecurityProtected(_, inner) => return inner.set_header(header),
            Self::Opaque(_) => {}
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
                *octets = readable::from_value(ciphered)?;
            }
        }
        Ok(())
    }

    const FAMILIES: &'static [&'static str] = &["Gmm", "Gsm"];

    fn decided(
        container: Option<&str>,
        kind: Option<&oxirush_utils::tree::Value>,
    ) -> core::result::Result<Vec<(&'static str, oxirush_utils::tree::Value)>, Refusal> {
        decided(container, kind)
    }

    const SPARE: &'static [&'static str] = &["spare-half-octet"];

    fn refused_header(&self) -> Option<Refusal> {
        use crate::nas_5gs::SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected;
        let discriminator = |written: u8, sublayer: &str, is: u8| {
            (written != is).then(|| {
                Refusal::from(format!(
                    "expected {is} for a {sublayer} message, found {written}"
                ))
                .at("extended-protocol-discriminator")
            })
        };
        match self {
            Self::Gmm(header, _) => {
                discriminator(header.extended_protocol_discriminator, "5GMM", 126)
                    .or_else(|| {
                        let written = readable::to_value(&header.security_header_type).ok()?;
                        (header.security_header_type != PlainFiveGsNasMessageNotSecurityProtected)
                            .then(|| {
                                Refusal::from(format!(
                                    "expected \"plain-5gs-nas-message-not-security-protected\", \
                                     found {written} (write `security-header` for a protected \
                                     message)"
                                ))
                                .at("security-header-type")
                            })
                    })
                    .or_else(|| {
                        let spare = header.spare_half_octet;
                        (spare > 15).then(|| {
                            Refusal::from(format!("expected 0 to 15, found {spare}"))
                                .at("spare-half-octet")
                        })
                    })
            }
            Self::Gsm(header, _) => {
                discriminator(header.extended_protocol_discriminator, "5GSM", 46)
            }
            _ => None,
        }
    }

    fn header_name(field: &str, number: u64) -> Option<oxirush_utils::tree::Value> {
        let number = u8::try_from(number).ok()?;
        match field {
            "security-header-type" => {
                let named = crate::nas_5gs::SecurityHeaderType::try_from(number).ok()?;
                readable::to_value(&named).ok()
            }
            // The types of 5GMM and of 5GSM have no number in common, and a
            // number that is of neither has no name.
            "message-type" => match GmmMessageType::from(number) {
                GmmMessageType::Unknown(_) => {
                    readable::to_value(&GsmMessageType::from(number)).ok()
                }
                named => readable::to_value(&named).ok(),
            }
            .filter(oxirush_utils::tree::Value::is_string),
            _ => None,
        }
    }

    fn prepared(mut self, members: &oxirush_utils::tree::Map) -> Self {
        // The payload container is read as its type says.
        let kind = match &mut self {
            Self::Gmm(_, GmmMessage::UlNasTransport(transport)) => {
                &mut transport.payload_container_type
            }
            Self::Gmm(_, GmmMessage::DlNasTransport(transport)) => {
                &mut transport.payload_container_type
            }
            _ => return self,
        };
        let written = (members.iter())
            .find(|(name, _)| readable::same_name(name, "payload-container-type"))
            .map(|(_, written)| written);
        if let Some(Ok(written)) = written.map(|value| {
            message_tree::Decoded::with_decoded(kind, value, message_tree::Scope::NONE)
        }) {
            *kind = written;
        }
        self
    }
}

impl Message<'_> {
    /// The plain message that a tree writes alone, which its `message-type`
    /// names.
    fn plain(tree: oxirush_utils::tree::Value) -> Result<Self> {
        let (members, family, kind) = Self::typed(tree)?;
        message_tree::alone(&[family], &kind, members, message_tree::Scope::NONE)
            .map_err(Error::from)
            .and_then(sendable)
    }

    /// The members of the tree of a plain message, the family of its type
    /// and the name of its type.
    fn typed(
        tree: oxirush_utils::tree::Value,
    ) -> Result<(oxirush_utils::tree::Map, &'static str, String)> {
        let (members, named) =
            message_tree::typed_members::<Self>(tree, message_tree::Scope::NONE)?;
        let named = named.ok_or_else(|| {
            Refusal::absent("message-type", "expected a tree with a `message-type`")
        })?;
        let (family, kind) = match message_type_place(&named) {
            Some((0, place)) => (
                "Gmm",
                gmm_types().nth(place).map(|kind| format!("{kind:?}")),
            ),
            Some((_, place)) => (
                "Gsm",
                gsm_types().nth(place).map(|kind| format!("{kind:?}")),
            ),
            None => return Err(no_message(&named).into()),
        };
        let kind = kind.ok_or_else(|| message_tree::unknown_type(&named))?;
        Ok((members, family, kind))
    }

    /// Encodes the tree of a message that ends before a mandatory IE.
    ///
    /// The tree has the IEs of the message up to its end, and no optional IE,
    /// as [`Self::read_incomplete`] returns it. [`Self::from_tree`] refuses
    /// such a tree, and a receiver refuses such a message (§7.5.1). Use this
    /// method to test a receiver.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::Message;
    /// use oxirush_nas::{DecodeOptions, tree};
    ///
    /// // AUTHENTICATION REQUEST that ends after its ngKSI, before its ABBA
    /// let tree = tree!({"message-type": "authentication-request", "ngksi": {"native": 1}});
    /// let octets = Message::write_incomplete(tree.clone())?;
    /// assert_eq!(octets, [0x7e, 0x00, 0x56, 0x01]);
    /// let read = Message::read_incomplete(&octets, DecodeOptions::STRICT);
    /// assert_eq!(read.map(|read| read.tree), Some(tree));
    ///
    /// // A mandatory IE after one that it lacks is refused
    /// let tree = tree!({"message-type": "authentication-request", "abba": {"octets": "0000"}});
    /// assert!(Message::write_incomplete(tree).is_err());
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
    /// - has a `security-header`
    /// - is wrong in another way that [`Self::from_tree`] refuses
    pub fn write_incomplete(tree: oxirush_utils::tree::Value) -> Result<Vec<u8>> {
        let (protection, tree) = message_tree::protection_of(tree)?;
        if protection.is_some() {
            return Err(message_tree::protected_incomplete().into());
        }
        let (members, family, kind) = Self::typed(tree)?;
        let (message, missing) =
            message_tree::incomplete::<Self>(&[family], &kind, members, message_tree::Scope::NONE)?;
        if let Some(refused) = message.refused_header() {
            return Err(refused.into());
        }
        let body = message_tree::start(&message, &missing)?;
        let mut octets = Vec::with_capacity(4 + body.len());
        match &message {
            Self::Gmm(header, _) => header.encode_into(&mut octets)?,
            Self::Gsm(header, _) => header.encode_into(&mut octets)?,
            _ => return Err(Refusal::from("expected a plain message").into()),
        }
        octets.extend(body);
        Ok(octets)
    }
}

/// Returns the message that a tree wrote, or an error if it cannot be sent.
///
/// The error for a header that a plain message cannot have has the name of the
/// member. A message under a security header that says that it is ciphered is
/// accepted, although it has no octets before a security context encrypts it.
fn sendable(message: Message) -> Result<Message> {
    use crate::nas_5gs::SecurityHeaderType::{
        IntegrityProtectedAndCiphered, IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext,
    };
    let to_cipher = matches!(
        &message,
        Message::SecurityProtected(header, inner) if matches!(
            header.security_header_type,
            IntegrityProtectedAndCiphered | IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
        ) && !matches!(**inner, Message::Opaque(_))
    );
    match message.refused_header() {
        Some(refused) => Err(refused.into()),
        None if to_cipher => Ok(message),
        None => {
            message_tree::encodes(&message)?;
            Ok(message)
        }
    }
}

/// The fields of the header of a 5GMM message, as a tree names them.
pub(crate) const GMM_HEADER: [&str; 4] = [
    "extended-protocol-discriminator",
    "security-header-type",
    "spare-half-octet",
    "message-type",
];

/// The fields of the header of a 5GSM message, as a tree names them.
pub(crate) const GSM_HEADER: [&str; 4] = [
    "extended-protocol-discriminator",
    "pdu-session-identity",
    "procedure-transaction-identity",
    "message-type",
];

/// The message types of 5GMM, in the order of their numbers.
fn gmm_types() -> impl Iterator<Item = GmmMessageType> {
    GmmMessageType::ALL.iter().copied()
}

/// The message types of 5GSM, in the order of their numbers.
fn gsm_types() -> impl Iterator<Item = GsmMessageType> {
    GsmMessageType::ALL.iter().copied()
}

/// The family of the message type that `kind` names, 5GMM (0) or 5GSM (1), and
/// its place among the types of the family.
fn message_type_place(kind: &str) -> Option<(usize, usize)> {
    let families = [GmmMessageType::NAMES, GsmMessageType::NAMES];
    (families.iter().enumerate())
        .find_map(|(family, names)| Some((family, oxirush_utils::tree::named(names, kind)?)))
}

/// The fields of the header that the type of a 5G message decides: the extended
/// protocol discriminator, and for 5GMM a plain security header type. A tree
/// leaves them out.
///
/// The message in an EPS NAS message container is a 4G message, and so is a
/// container in it.
fn decided(
    container: Option<&str>,
    kind: Option<&oxirush_utils::tree::Value>,
) -> core::result::Result<Vec<(&'static str, oxirush_utils::tree::Value)>, Refusal> {
    use oxirush_utils::tree;
    const EPS: [&str; 3] = [
        "eps-nas-message-container",
        "esm-message-container",
        "replayed-nas-message-container",
    ];
    if container.is_some_and(|ie| EPS.iter().any(|eps| readable::same_name(ie, eps))) {
        return crate::nas_eps::message_tree::decided(None, kind);
    }
    // A security protected 5GS NAS message is one of 5GMM (§9.1.1).
    if container.is_some_and(|ie| readable::same_name(ie, "security-header")) {
        return Ok(vec![
            ("extended-protocol-discriminator", tree!(126)),
            ("spare-half-octet", tree!(0)),
        ]);
    }
    let kind = kind.ok_or_else(|| Refusal::absent("message-type", "expected a `message-type`"))?;
    let kind = &message_tree::type_named::<Message>(kind)?;
    match message_type_place(kind).map(|(family, _)| family) {
        Some(0) => Ok(vec![
            ("extended-protocol-discriminator", tree!(126)),
            (
                "security-header-type",
                tree!("plain-5gs-nas-message-not-security-protected"),
            ),
            ("spare-half-octet", tree!(0)),
        ]),
        Some(_) => Ok(vec![("extended-protocol-discriminator", tree!(46))]),
        None => Err(no_message(kind)),
    }
}

/// Whether `kind` names a 5GS message.
pub(crate) fn is_message(kind: &str) -> bool {
    message_type_place(kind).is_some()
}

/// The error for `kind`, which names no 5GS message: the EPS message that
/// it names, or the nearest names.
fn no_message(kind: &str) -> Refusal {
    let why = match crate::nas_eps::message_tree::is_message(kind) {
        true => format!("unknown 5GS message {kind:?} (it is an EPS message: use `nas_eps`)"),
        false => {
            let kinds: Vec<&str> = (GmmMessageType::NAMES.iter().chain(GsmMessageType::NAMES))
                .copied()
                .collect();
            readable::none_of(kind, &kinds, "message")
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
    /// use oxirush_nas::nas_5gs::Message;
    ///
    /// // REGISTRATION REJECT with a T3346 value of twelve minutes, counted in minutes
    /// // and in units of six minutes
    /// let minutes = Message::decode(&[0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2c])?;
    /// let decihours = Message::decode(&[0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x42])?;
    /// assert!(minutes != decihours && minutes.means_the_same(&decihours));
    ///
    /// let eleven = Message::decode(&[0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2b])?;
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
    /// have and what the type decides: the extended protocol discriminator, and
    /// a plain security header type.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::Message;
    /// use oxirush_nas::tree;
    ///
    /// // 5GMM STATUS with cause #22.
    /// let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
    /// let tree = tree!({"message-type": "5gmm-status", "5gmm-cause": "congestion"});
    /// assert_eq!(status.to_tree(), tree);
    /// assert_eq!(Message::from_tree(tree)?, status);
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
    /// - the unit of a session AMBR
    /// - the zeros at the end of a capability
    /// - the order of the optional IEs, and the IEI of an IE that has two
    ///
    /// [`Self::with_tree`] keeps the octets of every IE that you do not change.
    pub fn to_tree(&self) -> oxirush_utils::tree::Value {
        message_tree::tree(self, message_tree::Scope::NONE)
    }

    /// Creates the message that a tree describes. The tree has the form of
    /// [`Self::to_tree`].
    ///
    /// The `message-type` is a name or a number. An IE is a value, or
    /// `{"octets": "…"}` for its octets. The tree can leave out what `to_tree`
    /// leaves out, and a flag that is not set. It must have the other fields of
    /// the header, such as the `pdu-session-identity` and the
    /// `procedure-transaction-identity` of a 5GSM message.
    ///
    /// With a `security-header`, the tree describes a protected message. It
    /// must include the message authentication code. This method copies the
    /// code without checking it. Rebuilding the inner message can change its
    /// octets. Protect the plain message again before sending it.
    ///
    /// [`Self::encode`] encodes the result, except for a plain message under a
    /// header that says that it is ciphered. A security context encrypts that
    /// one.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown name, a value that its IE cannot carry,
    /// or a missing mandatory IE. The error has the path of the value.
    pub fn from_tree(tree: oxirush_utils::tree::Value) -> Result<Self> {
        let (protection, tree) = message_tree::protection_of(tree)?;
        let Some((header, ciphered)) = protection else {
            return Self::plain(tree);
        };
        let given = decided(Some("security-header"), None)?;
        let header: crate::nas_5gs::SecurityHeader =
            message_tree::security_header(&header, &given)?;
        let message = match ciphered {
            Some(octets) => Self::Opaque(octets.into()),
            None => Self::plain(tree)?,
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
    /// use oxirush_nas::nas_5gs::Message;
    /// use oxirush_nas::tree;
    ///
    /// // REGISTRATION ACCEPT with a 5G-GUTI
    /// let octets = hex::decode("7e0042010177000bf202f8390100421122334415020101")?;
    /// let accept = Message::decode(&octets)?;
    /// let tmsi = accept.select("/nas/5g-guti/guti/tmsi")?;
    /// assert_eq!(tmsi, [tree!(0x1122_3344)]);
    ///
    /// // The tree has the value of the 5G-GUTI, and the message its octets
    /// let guti = accept.select("/nas/5g-guti/octets")?;
    /// assert_eq!(guti, [tree!("f202f83901004211223344")]);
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
    /// use oxirush_nas::nas_5gs::Message;
    /// use oxirush_nas::tree;
    ///
    /// // REGISTRATION ACCEPT with a 5G-GUTI
    /// let octets = hex::decode("7e0042010177000bf202f8390100421122334415020101")?;
    /// let accept = Message::decode(&octets)?;
    /// let tree = accept.to_tree();
    /// let tmsi = accept.select_in(&tree, "/nas/5g-guti/guti/tmsi")?;
    /// assert_eq!(tmsi, accept.select("/nas/5g-guti/guti/tmsi")?);
    /// let guti = accept.select_in(&tree, "/nas/5g-guti/octets")?;
    /// assert_eq!(guti, [tree!("f202f83901004211223344")]);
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
    /// use oxirush_nas::nas_5gs::Message;
    /// use oxirush_nas::tree;
    ///
    /// // REGISTRATION ACCEPT with a 5G-GUTI
    /// let octets = hex::decode("7e0042010177000bf202f8390100421122334415020101")?;
    /// let accept = Message::decode(&octets)?;
    /// let tmsi = tree::Path::new("/nas/5g-guti/guti/tmsi")?;
    /// assert_eq!(accept.select_at(&tmsi)?, accept.select("/nas/5g-guti/guti/tmsi")?);
    /// assert_eq!(accept.select_at(&tmsi)?, [tree!(0x1122_3344)]);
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
    /// use oxirush_nas::nas_5gs::Message;
    /// use oxirush_nas::tree;
    ///
    /// // 5GMM STATUS with cause #22
    /// let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
    /// let mut tree = status.to_tree();
    /// tree["5gmm-cause"] = tree!("illegal-ue");
    /// let edited = status.with_tree(tree)?;
    /// assert_eq!(edited.encode()?, [0x7e, 0x00, 0x64, 0x03]);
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
        let edits = message_tree::edits::<Self>(self.to_tree(), tree, message_tree::Scope::NONE)?;
        Ok(message_tree::with_edits(
            self,
            edits,
            message_tree::Scope::NONE,
        )?)
    }

    /// Sets the IE `name` from the tree of its value, or removes an optional IE
    /// with `None`.
    ///
    /// It does what [`Self::with_tree`] does for one member of the tree, and is
    /// faster: it builds only the tree of that IE.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::Message;
    /// use oxirush_nas::tree;
    ///
    /// // 5GMM STATUS with cause #22
    /// let mut status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
    /// status.set_ie("5gmm-cause", Some(tree!("illegal-ue")))?;
    /// assert_eq!(status.encode()?, [0x7e, 0x00, 0x64, 0x03]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The same as [`Self::with_tree`]. The message is then unchanged.
    pub fn set_ie(&mut self, name: &str, value: Option<oxirush_utils::tree::Value>) -> Result<()> {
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

/// The tables of the messages with the name `message`.
fn tables(message: &str) -> crate::paths::Tables {
    let gmm = GmmMessage::ies_named(message).map(|rows| (&GMM_HEADER[..], rows));
    let gsm = GsmMessage::ies_named(message).map(|rows| (&GSM_HEADER[..], rows));
    gmm.into_iter().chain(gsm).collect()
}

/// Checks that `path` can select a value in a message of this type.
///
/// Use it to check a path before there is a message. `message` is the name of
/// the message, such as `RegistrationReject`. Only letters and digits are compared,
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
/// use oxirush_nas::nas_5gs::check_path;
///
/// check_path("RegistrationReject", "/nas/5gmm-cause")?;
/// check_path("RegistrationAccept", "/nas/allowed-nssai/0/sst")?;
///
/// let error = check_path("RegistrationReject", "/nas/allowed-nssai").unwrap_err();
/// assert_eq!(
///     error.to_string(),
///     "a message `RegistrationReject` has no IE `allowed-nssai` at /nas/allowed-nssai"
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
/// use oxirush_nas::nas_5gs::enumerated_at;
///
/// let causes = enumerated_at("RegistrationReject", "/nas/5gmm-cause")?.unwrap_or_default();
/// assert!(causes.contains(&"illegal-ue"));
/// assert_eq!(enumerated_at("RegistrationAccept", "/nas/allowed-nssai/0/sst")?, None);
/// # Ok::<(), oxirush_nas::tree::Error>(())
/// ```
pub fn enumerated_at(
    message: &str,
    path: &str,
) -> core::result::Result<Option<&'static [&'static str]>, Tree> {
    let places = crate::paths::selectable(&tables(message), message, path)?;
    Ok(crate::paths::enumerated(&places))
}

impl GmmMessageType {
    /// Returns the rows of the table of the message, mandatory IEs first.
    ///
    /// It is empty for an unknown type.
    pub fn ies(self) -> Vec<crate::IeRow> {
        message_tree::ies(&[&format!("{self:?}")], GmmMessage::ies_named)
    }

    /// Returns the IEs that a UE with a security context sends in cleartext in
    /// an initial NAS message (§4.4.6), or `None` if this type is not one.
    ///
    /// The other IEs go into the NAS message container.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::GmmMessageType;
    ///
    /// let cleartext: &[&str] = &["ngksi", "service-type", "5g-s-tmsi"];
    /// assert_eq!(GmmMessageType::ServiceRequest.cleartext_ies(), Some(cleartext));
    /// assert_eq!(GmmMessageType::RegistrationComplete.cleartext_ies(), None);
    /// ```
    pub fn cleartext_ies(self) -> Option<&'static [&'static str]> {
        Some(match self {
            Self::RegistrationRequest => &[
                "5gs-registration-type",
                "ngksi",
                "5gs-mobile-identity",
                "ue-security-capability",
                "additional-guti",
                "ue-status",
                "eps-nas-message-container",
                "nid",
                "ue-determined-plmn-with-disaster-condition",
            ],
            Self::DeregistrationRequestUeOriginating => {
                &["de-registration-type", "ngksi", "5gs-mobile-identity"]
            }
            Self::ServiceRequest => &["ngksi", "service-type", "5g-s-tmsi"],
            Self::ControlPlaneServiceRequest => &[
                "control-plane-service-type",
                "ngksi",
                "ciot-small-data-container",
            ],
            _ => return None,
        })
    }

    /// Returns the names that the tree of a message of this type can have: the
    /// fields of the header, then the IEs.
    ///
    /// It is empty for an unknown type.
    pub fn names(self) -> Vec<String> {
        message_tree::names(
            &GMM_HEADER,
            &[&format!("{self:?}")],
            GmmMessage::fields_named,
        )
    }
}

impl GsmMessageType {
    /// Returns the rows of the table of the message, mandatory IEs first.
    ///
    /// It is empty for an unknown type.
    pub fn ies(self) -> Vec<crate::IeRow> {
        message_tree::ies(&[&format!("{self:?}")], GsmMessage::ies_named)
    }

    /// Returns the names that the tree of a message of this type can have: the
    /// fields of the header, then the IEs.
    ///
    /// It is empty for an unknown type.
    pub fn names(self) -> Vec<String> {
        message_tree::names(
            &GSM_HEADER,
            &[&format!("{self:?}")],
            GsmMessage::fields_named,
        )
    }
}

// ── Values ─────────────────────────────────────────────────────────────────
//
// Each is what the typed accessors of the IE return, and is encoded back
// by the matching constructor or setters.

use crate::common::message_tree::{
    Code, RatesForm, built_ie, code_ie, container_ie, decoded_ie, fields_ie, listed_ie, named_ie,
    numbers, octets, shared_ies, supported, timer_ie, write_code,
};
use crate::common::ts24301::KeySetIdentifierValue;
use crate::common::{decode_labels, encode_labels, within};
use crate::nas_5gs::*;
use core::net::{Ipv4Addr, Ipv6Addr};

// The IEs that TS 24.501 and TS 24.301 have alike.
shared_ies!();

// The IEs whose tree is their octets alone.
message_tree::octets_alone!(
    crate::common::types::AuthenticationFailureParameter<'_>,
    crate::common::types::AuthenticationParameterAutn<'_>,
    crate::common::types::AuthenticationParameterRand<'_>,
    crate::common::types::AuthenticationResponseParameter<'_>,
    Abba<'_>,
    AdditionalInformation<'_>,
    AtsssContainer<'_>,
    Non3GppDeviceInformation<'_>,
    PortManagementInformationContainer<'_>,
);

/// The payload container accepts the tree of a 5GSM message for N1 SM
/// information, a list of entries for multiple payloads, and octets.
impl message_tree::IeTakes for PayloadContainer<'_> {
    const IE_TAKES: &'static oxirush_utils::tree::Takes = {
        use crate::nas_5gs::MultiplePayloadEntry;
        use oxirush_utils::tree::Takes;
        &Takes::OneOf(&[
            &Takes::Message,
            &Takes::Members(
                None,
                &[(
                    "entries",
                    &Takes::List(&Takes::Members(
                        None,
                        &[
                            (
                                "payload-container-type",
                                crate::common::forms::tree::takes_member::<MultiplePayloadEntry, _>(
                                    |entry| &entry.payload_container_type,
                                ),
                            ),
                            (
                                "optional-ies",
                                crate::common::readable::takes_of::<MultiplePayloadEntry, _>(
                                    |entry| &entry.optional_ies,
                                ),
                            ),
                            (
                                "contents",
                                &Takes::OneOf(&[&Takes::Message, message_tree::OCTETS_ALONE]),
                            ),
                        ],
                    )),
                )],
            ),
            message_tree::OCTETS_ALONE,
        ])
    };
}

/// A payload container of the type "N1 SM information": a 5GSM message.
struct N1SmContainer<'a>(&'a PayloadContainer<'a>);

impl N1SmContainer<'_> {
    fn message(&self) -> Option<Message<'_>> {
        crate::nas_5gs::payload::n1_sm_message(&self.0.value).ok()
    }

    /// The container that the tree `value` of its message writes in
    /// `scope`, and that message.
    fn written(
        &self,
        value: &oxirush_utils::tree::Value,
        scope: message_tree::Scope,
    ) -> core::result::Result<(OwnedPayloadContainer, OwnedMessage), Refusal> {
        let inside = scope.inside().ok_or(message_tree::Scope::REFUSED)?;
        let message = match self.message() {
            Some(message) => message_tree::edited(&message, value, inside)?,
            // A container without octets carries what the tree names.
            None if self.0.value.is_empty() => message_tree::contained(value, inside)?,
            None => return Err("the octets are not a 5GSM message (write the `octets`)".into()),
        };
        let octets =
            (message.encode()).map_err(|error| message_tree::unencoded(error, &message))?;
        Ok((PayloadContainer::new(octets), message.into_owned()))
    }

    /// The container of the message that stands for those that mean what
    /// the one it carries means.
    fn meant_container(&self, scope: message_tree::Scope) -> Option<OwnedPayloadContainer> {
        let meant = message_tree::meant(&self.message()?, scope.inside()?);
        meant.encode().ok().map(PayloadContainer::new)
    }
}

impl Ie for N1SmContainer<'_> {
    fn value(&self, scope: message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
        Some(message_tree::tree(&self.message()?, scope.inside()?))
    }

    fn encoded_ie(
        &self,
        value: &oxirush_utils::tree::Value,
        scope: message_tree::Scope,
    ) -> core::result::Result<Box<dyn core::any::Any>, Refusal> {
        Ok(Box::new(self.written(value, scope)?.0))
    }

    #[cfg(test)]
    fn encoded_value(
        &self,
        value: &oxirush_utils::tree::Value,
        scope: message_tree::Scope,
    ) -> core::result::Result<Option<oxirush_utils::tree::Value>, Refusal> {
        let (_, message) = self.written(value, scope)?;
        let inside = scope.inside().ok_or(message_tree::Scope::REFUSED)?;
        Ok(Some(message_tree::tree(&message, inside)))
    }

    fn written_back(&self, value: &oxirush_utils::tree::Value, scope: message_tree::Scope) -> bool {
        // The container that the tree of the message writes alone carries a
        // message that means what this one means.
        let written = N1SmContainer(&PayloadContainer::blank()).written(value, scope);
        let meant = written
            .ok()
            .and_then(|(written, _)| N1SmContainer(&written).meant_container(scope));
        meant.is_some() && meant == self.meant_container(scope)
    }

    fn meant(&self, scope: message_tree::Scope) -> Option<Box<dyn core::any::Any>> {
        let meant = self.meant_container(scope)?;
        (meant != *self.0).then(|| Box::new(meant) as Box<dyn core::any::Any>)
    }

    fn octets_inside(
        &self,
        names: &[String],
        scope: message_tree::Scope,
    ) -> Option<message_tree::Found> {
        Some(message_tree::octets_at(
            &self.message()?,
            names,
            scope.inside()?,
        ))
    }

    #[cfg(test)]
    fn reading(&self, scope: message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
        Some(crate::wireshark_tests::read(
            &self.message()?,
            scope.inside()?,
        ))
    }
}

/// A payload container of the type "multiple payloads" (§9.11.3.39).
///
/// Its `entries` have a `payload-container-type`, `optional-ies` if there are
/// any, and `contents`. The contents of an entry of N1 SM information are the
/// tree of its 5GSM message. Other contents are `octets`.
struct MultiplePayloads<'a>(&'a PayloadContainer<'a>);

impl MultiplePayloads<'_> {
    /// The entries of the container, where they encode back to its octets.
    fn container(&self) -> Option<MultiplePayloadContainer> {
        let container = self.0.decode_as_multiple_payload_container().ok()?;
        (container.encode().ok()?.as_slice() == self.0.value.as_slice()).then_some(container)
    }

    /// The tree of the container in `scope`.
    fn tree(&self, scope: message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
        let mut entries = Vec::new();
        for entry in self.container()?.entries {
            let oxirush_utils::tree::Value::Object(mut members) =
                readable::to_value(&entry).ok()?
            else {
                return None;
            };
            if entry.optional_ies.is_empty() {
                members.shift_remove("optional-ies");
            }
            let octets = oxirush_utils::tree::hex(&entry.contents);
            let message = (entry.payload_container_type.is_n1_sm())
                .then(|| N1SmContainer(&PayloadContainer::new(entry.contents)).value(scope))
                .flatten();
            let contents = message.unwrap_or_else(|| oxirush_utils::tree!({ "octets": octets }));
            members.insert("contents", contents);
            entries.push(oxirush_utils::tree::Value::from(members));
        }
        Some(oxirush_utils::tree!({ "entries": entries }))
    }

    /// The container that the tree `value` writes in `scope`: an entry at
    /// the place of one of N1 SM information that the container has edits
    /// the message of that one.
    fn written(
        &self,
        value: &oxirush_utils::tree::Value,
        scope: message_tree::Scope,
    ) -> core::result::Result<OwnedPayloadContainer, Refusal> {
        use oxirush_utils::tree::Value;
        let had = match self.container() {
            Some(container) => container.entries,
            None if self.0.value.is_empty() => Vec::new(),
            None => {
                return Err(
                    "the octets are not a multiple payloads container (write the `octets`)".into(),
                );
            }
        };
        let members = message_tree::members(value)?;
        if let Some(name) = (members.keys()).find(|name| !readable::same_name(name, "entries")) {
            return Err(format!("unknown member {name:?}, expected `entries`").into());
        }
        let Some(Value::Array(items)) = members.values().next() else {
            return Err("expected `entries`, the list of the payload container entries".into());
        };
        let mut entries = Vec::with_capacity(items.len());
        for (at, item) in items.iter().enumerate() {
            let entry = Self::entry(item, had.get(at), scope)
                .map_err(|error| error.at(at).at("entries"))?;
            entries.push(entry);
        }
        PayloadContainer::from_multiple_payload_container(&MultiplePayloadContainer::new(entries))
            .map_err(|error| Refusal::from(error).at("entries"))
    }

    /// The entry that the tree `item` writes in `scope`, over the entry
    /// `had` at its place.
    fn entry(
        item: &oxirush_utils::tree::Value,
        had: Option<&MultiplePayloadEntry>,
        scope: message_tree::Scope,
    ) -> core::result::Result<MultiplePayloadEntry, Refusal> {
        use oxirush_utils::tree::Value;
        // The type and the optional IEs as the entry reads them, and the
        // contents by what the type says.
        let mut members = message_tree::members(item)?.clone();
        let name = (members.keys())
            .find(|name| readable::same_name(name, "contents"))
            .map(str::to_owned)
            .ok_or_else(|| Refusal::missing("contents"))?;
        let contents = members.shift_remove(&name).unwrap_or_default();
        members.insert("contents", Value::Array(Vec::new()));
        if !(members.keys()).any(|name| readable::same_name(name, "optional-ies")) {
            members.insert("optional-ies", Value::Array(Vec::new()));
        }
        let mut entry: MultiplePayloadEntry = readable::from_value(&members.into())?;
        let octets = contents.as_object().filter(|contents| contents.len() == 1);
        entry.contents = match octets.and_then(|octets| octets.get("octets")) {
            Some(octets) => {
                message_tree::octets_value(octets, 0).map_err(|error| error.at("contents"))?
            }
            None if entry.payload_container_type.is_n1_sm() => {
                let had = had.filter(|had| had.payload_container_type.is_n1_sm());
                let had =
                    PayloadContainer::new(had.map(|had| had.contents.clone()).unwrap_or_default());
                let (written, _) = N1SmContainer(&had)
                    .written(&contents, scope)
                    .map_err(|error| error.at("contents"))?;
                written.value.to_vec()
            }
            None => {
                let why = "expected `octets` in an entry that is not N1 SM information";
                return Err(Refusal::from(why).at("contents"));
            }
        };
        Ok(entry)
    }

    /// The container that stands for those that mean what this one means:
    /// the message of each entry of N1 SM information in the form that
    /// stands for those that mean what it means.
    fn meant_container(&self, scope: message_tree::Scope) -> Option<OwnedPayloadContainer> {
        let mut container = self.container()?;
        for entry in &mut container.entries {
            let contents = PayloadContainer::new(core::mem::take(&mut entry.contents));
            let meant = (entry.payload_container_type.is_n1_sm())
                .then(|| N1SmContainer(&contents).meant_container(scope))
                .flatten();
            entry.contents = meant.unwrap_or(contents).value.to_vec();
        }
        PayloadContainer::from_multiple_payload_container(&container).ok()
    }
}

impl Ie for MultiplePayloads<'_> {
    fn value(&self, scope: message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
        self.tree(scope)
    }

    fn encoded_ie(
        &self,
        value: &oxirush_utils::tree::Value,
        scope: message_tree::Scope,
    ) -> core::result::Result<Box<dyn core::any::Any>, Refusal> {
        Ok(Box::new(self.written(value, scope)?))
    }

    #[cfg(test)]
    fn encoded_value(
        &self,
        value: &oxirush_utils::tree::Value,
        scope: message_tree::Scope,
    ) -> core::result::Result<Option<oxirush_utils::tree::Value>, Refusal> {
        Ok(MultiplePayloads(&self.written(value, scope)?).tree(scope))
    }

    fn written_back(&self, value: &oxirush_utils::tree::Value, scope: message_tree::Scope) -> bool {
        // The container that the tree writes alone means what this one means.
        let written = MultiplePayloads(&PayloadContainer::blank()).written(value, scope);
        let meant = written
            .ok()
            .and_then(|written| MultiplePayloads(&written).meant_container(scope));
        meant.is_some() && meant == self.meant_container(scope)
    }

    fn meant(&self, scope: message_tree::Scope) -> Option<Box<dyn core::any::Any>> {
        let meant = self.meant_container(scope)?;
        (meant != *self.0).then(|| Box::new(meant) as Box<dyn core::any::Any>)
    }

    // The paths of a message take the members of a container's value for no
    // IEs: the octets of an IE in the message of an entry are not selected.
    fn octets_inside(&self, _: &[String], _: message_tree::Scope) -> Option<message_tree::Found> {
        None
    }

    #[cfg(test)]
    fn reading(&self, scope: message_tree::Scope) -> Option<oxirush_utils::tree::Value> {
        self.tree(scope)
    }
}

// The units of the protocol configuration options, by the direction of the
// message.

// A container of a plain NAS message: the tree of the message.
container_ie!(
    MessageContainer<'_>: Message,
    |ie| (ie.decode_as_nas_message().ok())
        .filter(|message| matches!(message, Message::Gmm(..))),
    |message| MessageContainer::from_nas_message(message)
);
container_ie!(
    EpsNasMessageContainer<'_>: crate::nas_eps::Message,
    |ie| ie.decode_as_eps_message().ok(),
    |message| EpsNasMessageContainer::from_eps_message(message)
);

// One coded value.
// A type that no identity is asked for by is written as the code that it is
// read as, so that the refusal says what the IE would be.
/// The identity that an IDENTITY REQUEST asks for (TS 24.501 §9.11.3.3), by
/// its name.
#[derive(Clone, Copy)]
enum IdentityTypeName {
    NoIdentity,
    Suci,
    Guti,
    Imei,
    STmsi,
    Imeisv,
    MacAddress,
    Eui64,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum IdentityTypeName {
        NoIdentity,
        Suci,
        Guti,
        Imei,
        STmsi,
        Imeisv,
        MacAddress,
        Eui64,
    }
);

impl IdentityTypeName {
    const ALL: [(Self, MobileIdentityType5gs); 8] = [
        (Self::NoIdentity, MobileIdentityType5gs::NoIdentity),
        (Self::Suci, MobileIdentityType5gs::Suci),
        (Self::Guti, MobileIdentityType5gs::Guti),
        (Self::Imei, MobileIdentityType5gs::Imei),
        (Self::STmsi, MobileIdentityType5gs::STmsi),
        (Self::Imeisv, MobileIdentityType5gs::Imeisv),
        (Self::MacAddress, MobileIdentityType5gs::MacAddress),
        (Self::Eui64, MobileIdentityType5gs::Eui64),
    ];
}

code_ie!(
    IdentityType,
    IdentityTypeName,
    |ie| {
        let identity = ie.identity_type_strict()?;
        let found = IdentityTypeName::ALL
            .iter()
            .find(|(_, kind)| *kind == identity);
        found.map(|(name, _)| *name)
    },
    |name| {
        let found = IdentityTypeName::ALL
            .iter()
            .find(|(known, _)| *known as u8 == name as u8);
        let identity = found.map_or(MobileIdentityType5gs::Suci, |(_, kind)| *kind);
        IdentityType::from(identity)
    }
);
// An identity that is assigned with the number of one that is not is written
// as that number, so that the refusal says what the IE would be.
code_ie!(
    ProseRelayTransactionIdentity,
    ProseRelayTransactionIdentityValue,
    |ie| ie.identity(),
    |identity| ProseRelayTransactionIdentity::new(match identity {
        ProseRelayTransactionIdentityValue::Unassigned => 0,
        ProseRelayTransactionIdentityValue::Assigned(number) => number,
        ProseRelayTransactionIdentityValue::Reserved => 0xff,
    })
);
named_ie!(Rsn<'_>, RsnValue, |ie| ie.rsn(), |name| Ok(Rsn::from(name)));
named_ie!(
    AdditionalRequestResult<'_>,
    PagingRestrictionDecision,
    |ie| ie.paging_restriction_decision(),
    AdditionalRequestResult::from_paging_restriction_decision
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
fields_ie!(EpsNasSecurityAlgorithms {
    "ciphering":
        |ie| Code::of(crate::common::ts24301::CipheringAlgorithm::named(ie.ciphering_raw()), ie.ciphering_raw()),
        |ie, code: Code<crate::common::ts24301::CipheringAlgorithm>| write_code(
            ie,
            code,
            |ie, name| {
                ie.set_ciphering_raw(u8::from(name));
            },
            |ie| ie.ciphering_raw(),
        );
    "integrity":
        |ie| Code::of(crate::common::ts24301::IntegrityAlgorithm::named(ie.integrity_raw()), ie.integrity_raw()),
        |ie, code: Code<crate::common::ts24301::IntegrityAlgorithm>| write_code(
            ie,
            code,
            |ie, name| {
                ie.set_integrity_raw(u8::from(name));
            },
            |ie| ie.integrity_raw(),
        );
});

// The flags of an indication, by the names of its accessors.
built_ie!(ControlPlaneOnlyIndication, Self::from_cpoi, { cpoi: bool });
built_ie!(
    Aun3DeviceSecurityKey<'_>,
    |askt, key: Vec<u8>| Self::from_typed(askt, &key),
    {
        askt: Aun3DeviceSecurityKeyType = |ie| ie.askt(),
        key: Vec<u8> = |ie| ie.key().map(<[u8]>::to_vec),
    }
);

// The parts of an IE that its constructor takes.
built_ie!(
    IpHeaderCompressionConfiguration<'_>,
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
    |restriction_type, psis: Vec<PduSessionId>| Self::from_restriction(restriction_type, &psis),
    {
        restriction_type: PagingRestrictionType =
            |ie| ie.restriction_type().filter(|_| ie.is_well_formed()),
        unrestricted_psis: Vec<PduSessionId> =
            |ie| Some(ie.unrestricted_psis().unwrap_or_default()),
    }
);
built_ie!(
    TnanInformation<'_>,
    |tngf_id: Option<Vec<u8>>, ssid: Option<String>| {
        let mut ie = Self::new(Vec::new());
        ie.set_tngf_id(tngf_id.as_deref())?
            .set_ssid(ssid.as_ref().map(String::as_bytes))?;
        Ok(ie)
    },
    {
        tngf_id: Option<Vec<u8>> = |ie| match ie.tngf_id_indicator() {
            true => Some(Some(ie.tngf_id()?.to_vec())),
            false => Some(None),
        },
        ssid: Option<String> = |ie| match ie.ssid_indicator() {
            true => String::from_utf8(ie.ssid()?.to_vec()).ok().map(Some),
            false => Some(None),
        },
    }
);

/// What an LP-WUS PS assistance information is, by its type.
#[derive(Clone, PartialEq)]
enum LpWuspsAssistance {
    PagingSubgroupId(u8),
    UePagingProbabilityInformation(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum LpWuspsAssistance {
        PagingSubgroupId(u8),
        UePagingProbabilityInformation(u8),
    }
);

decoded_ie!(
    LpWuspsAssistanceInformation<'_>: LpWuspsAssistance,
    |ie| (ie.paging_subgroup_id().map(LpWuspsAssistance::PagingSubgroupId)).or_else(|| {
        let information = ie.ue_paging_probability_information();
        information.map(LpWuspsAssistance::UePagingProbabilityInformation)
    }),
    |_, assistance| match assistance {
        LpWuspsAssistance::PagingSubgroupId(id) => Self::from_paging_subgroup_id(id),
        LpWuspsAssistance::UePagingProbabilityInformation(information) => {
            Self::from_ue_paging_probability_information(information)
        }
    }
);
// The correctionField of IEEE Std 1588: a number of 2^-16 ns.
decoded_ie!(
    UeDsTtResidenceTime<'_>: i64,
    |ie| {
        let field = ie.correction_field().filter(|_| ie.is_well_formed())?;
        Some(i64::from_le_bytes(field.wire_bytes()))
    },
    |_, field| {
        let field = DsTtCorrectionField::from_wire_bytes(field.to_le_bytes());
        Ok(Self::from(field))
    }
);

/// The identity of a 5GS mobile identity, by its type of identity.
#[derive(Clone, PartialEq)]
enum MobileIdentityForm {
    NoIdentity,
    Suci(SuciForm),
    Guti(GutiForm),
    Imei(String),
    STmsi(STmsiForm),
    Imeisv(String),
    MacAddress { address: [u8; 6], mauri: bool },
    Eui64([u8; 8]),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum MobileIdentityForm { NoIdentity, Suci(SuciForm), Guti(GutiForm), Imei(String), STmsi(STmsiForm), Imeisv(String), MacAddress { address, mauri }, Eui64([u8; 8]) });

/// A 5G-GUTI by its parts, as a tree writes it.
#[derive(Clone, PartialEq)]
struct GutiForm {
    plmn: Plmn,
    amf_region_id: u8,
    amf_set_id: u16,
    amf_pointer: u8,
    tmsi: u32,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct GutiForm { plmn as plmn, amf_region_id, amf_set_id, amf_pointer, tmsi });

/// A 5G-S-TMSI by its parts, as a tree writes it.
#[derive(Clone, PartialEq)]
struct STmsiForm {
    amf_set_id: u16,
    amf_pointer: u8,
    tmsi: u32,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct STmsiForm { amf_set_id, amf_pointer, tmsi });

/// The protection scheme of a SUCI by its name (TS 33.501 Annex C.1), or the
/// identifier of a scheme of the operator.
#[derive(PartialEq, Clone, Copy)]
enum SchemeName {
    Null,
    ProfileA,
    ProfileB,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum SchemeName {
        Null,
        ProfileA,
        ProfileB,
    }
);

/// A SUCI with its digits: the MSIN of the null scheme, else the output of
/// the protection scheme; or the text of a NAI.
#[derive(Clone, PartialEq)]
enum SuciForm {
    Imsi {
        plmn: Plmn,
        routing_indicator: String,
        protection_scheme: message_tree::Code<SchemeName>,
        home_network_public_key_id: u8,
        msin: Option<String>,
        scheme_output: Option<Vec<u8>>,
    },
    Nai(String),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum SuciForm { Imsi { plmn as plmn, routing_indicator, protection_scheme, home_network_public_key_id, msin, scheme_output }, Nai(String) });

impl SuciForm {
    fn of(suci: Suci) -> Self {
        match suci {
            Suci::Nai(suci) => Self::Nai(suci.to_string()),
            Suci::Imsi(suci) => {
                let scheme = suci.protection_scheme();
                let name = match scheme.identifier() {
                    0 => Some(SchemeName::Null),
                    1 => Some(SchemeName::ProfileA),
                    2 => Some(SchemeName::ProfileB),
                    _ => None,
                };
                Self::Imsi {
                    plmn: suci.plmn(),
                    routing_indicator: suci.routing_indicator().to_string(),
                    protection_scheme: message_tree::Code::of(name, scheme.identifier()),
                    home_network_public_key_id: suci.home_network_public_key_identifier(),
                    msin: suci.msin().map(String::from),
                    scheme_output: suci.concealed_output().map(<[u8]>::to_vec),
                }
            }
        }
    }

    fn suci(self) -> core::result::Result<Suci, ValueError> {
        Ok(match self {
            Self::Nai(nai) => Suci::Nai(nai.parse()?),
            Self::Imsi {
                plmn,
                routing_indicator,
                protection_scheme,
                home_network_public_key_id,
                msin,
                scheme_output,
            } => {
                let routing_indicator = RoutingIndicator::new(&routing_indicator)?;
                let scheme = ProtectionScheme::new(match protection_scheme {
                    message_tree::Code::Name(SchemeName::Null) => 0,
                    message_tree::Code::Name(SchemeName::ProfileA) => 1,
                    message_tree::Code::Name(SchemeName::ProfileB) => 2,
                    message_tree::Code::Number(identifier) => identifier,
                })?;
                Suci::Imsi(match (msin, scheme_output) {
                    (Some(msin), None) if scheme.is_null() => {
                        let key = home_network_public_key_id;
                        if key != 0 {
                            let member = "home-network-public-key-id";
                            return Err(ValueError::value(member, key, "0 with the null scheme"));
                        }
                        ImsiSuci::null(plmn, routing_indicator, &msin)?
                    }
                    (None, Some(output)) => ImsiSuci::concealed(
                        plmn,
                        routing_indicator,
                        scheme,
                        home_network_public_key_id,
                        output,
                    )?,
                    _ => {
                        let rule = "either `msin` with the null scheme, or `scheme-output` with \
                                    another scheme";
                        return Err(ValueError::combination("msin", rule));
                    }
                })
            }
        })
    }
}

decoded_ie!(
    MobileIdentity<'_>: MobileIdentityForm,
    |ie| Some(match ie.identity_type()? {
        MobileIdentityType5gs::NoIdentity => MobileIdentityForm::NoIdentity,
        MobileIdentityType5gs::Suci => MobileIdentityForm::Suci(SuciForm::of(ie.as_suci()?)),
        MobileIdentityType5gs::Guti => {
            let guti = ie.as_guti()?;
            MobileIdentityForm::Guti(GutiForm {
                plmn: guti.plmn(),
                amf_region_id: guti.amf_region_id(),
                amf_set_id: guti.amf_set_id(),
                amf_pointer: guti.amf_pointer(),
                tmsi: guti.tmsi(),
            })
        }
        MobileIdentityType5gs::Imei => MobileIdentityForm::Imei(ie.as_imei()?.to_string()),
        MobileIdentityType5gs::STmsi => {
            let s_tmsi = ie.as_s_tmsi()?;
            MobileIdentityForm::STmsi(STmsiForm {
                amf_set_id: s_tmsi.amf_set_id(),
                amf_pointer: s_tmsi.amf_pointer(),
                tmsi: s_tmsi.tmsi(),
            })
        }
        MobileIdentityType5gs::Imeisv => MobileIdentityForm::Imeisv(ie.as_imeisv()?.to_string()),
        MobileIdentityType5gs::MacAddress => MobileIdentityForm::MacAddress {
            address: ie.as_mac_address()?,
            mauri: ie.mauri()?,
        },
        MobileIdentityType5gs::Eui64 => MobileIdentityForm::Eui64(ie.as_eui64()?),
        _ => return None,
    }),
    |_, identity| match identity {
        MobileIdentityForm::NoIdentity => Ok(MobileIdentity::from_no_identity()),
        MobileIdentityForm::Suci(suci) => MobileIdentity::from_suci(&suci.suci()?),
        MobileIdentityForm::Guti(guti) => {
            let GutiForm {
                plmn,
                amf_region_id,
                amf_set_id,
                amf_pointer,
                tmsi,
            } = guti;
            let guti = Guti5g::new(plmn, amf_region_id, amf_set_id, amf_pointer, tmsi)?;
            Ok(MobileIdentity::from(guti))
        }
        MobileIdentityForm::Imei(imei) => MobileIdentity::from_imei(&imei),
        MobileIdentityForm::STmsi(s_tmsi) => {
            let s_tmsi = STmsi5g::new(s_tmsi.amf_set_id, s_tmsi.amf_pointer, s_tmsi.tmsi)?;
            Ok(MobileIdentity::from(s_tmsi))
        }
        MobileIdentityForm::Imeisv(imeisv) => MobileIdentity::from_imeisv(&imeisv),
        MobileIdentityForm::MacAddress { address, mauri } => {
            Ok(MobileIdentity::from_mac_address_with_mauri(address, mauri))
        }
        MobileIdentityForm::Eui64(eui64) => Ok(MobileIdentity::from_eui64(eui64)),
    }
);

/// An EAP packet (RFC 3748 §4) without its length, which the octets give.
#[derive(Clone, PartialEq)]
struct EapPacket {
    code: EapCode,
    identifier: u8,
    r#type: Option<message_tree::Code<EapType>>,
    /// The octets after the type, or after the header of a packet without a type.
    contents: Option<Vec<u8>>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    struct EapPacket { code, identifier, r#type, contents } then EapPacket::normal
);

impl EapPacket {
    /// The packet with the name of its type, if it has one, and without contents of no octets.
    fn normal(mut self) -> Self {
        if let Some(message_tree::Code::Number(number)) = self.r#type {
            self.r#type = Some(message_tree::Code::of(EapType::named(number), number));
        }
        self.contents = self.contents.filter(|contents| !contents.is_empty());
        self
    }
}

decoded_ie!(
    EapMessage<'_>: EapPacket,
    |ie| {
        ie.validate_strict().ok()?;
        let (header, rest) = ie.value.split_at(4);
        let code = ie.eap_code()?;
        let (kind, contents) = match code {
            EapCode::Request | EapCode::Response => {
                let (&kind, contents) = rest.split_first()?;
                (Some(message_tree::Code::Number(kind)), contents)
            }
            _ => (None, rest),
        };
        let packet = EapPacket {
            code,
            identifier: header[1],
            r#type: kind,
            contents: Some(contents.to_vec()),
        };
        Some(packet.normal())
    },
    |_, packet| {
        let mut octets = vec![u8::from(packet.code), packet.identifier, 0, 0];
        let contents = packet.contents.unwrap_or_default();
        match (packet.code, packet.r#type) {
            (EapCode::Request | EapCode::Response, Some(kind)) => octets.push(match kind {
                message_tree::Code::Name(name) => u8::from(name),
                message_tree::Code::Number(number) => number,
            }),
            (EapCode::Request | EapCode::Response, None) => {
                return Err(ValueError::combination("type", "one in a request and in a response"));
            }
            (_, Some(_)) => {
                return Err(ValueError::combination("type", "none in an EAP packet of this code"));
            }
            (EapCode::Success | EapCode::Failure, None) if !contents.is_empty() => {
                let rule = "none in a success and in a failure";
                return Err(ValueError::combination("contents", rule));
            }
            (_, None) => {}
        }
        octets.extend(&contents);
        let length = u16::try_from(octets.len())
            .map_err(|_| ValueError::length("contents", "octets", contents.len(), 0, 0xffff - 5))?;
        octets[2..4].copy_from_slice(&length.to_be_bytes());
        Ok(EapMessage::new(octets))
    }
);
decoded_ie!(
    DsTtEthernetPortMacAddress<'_>: [u8; 6],
    |ie| ie.mac_address(),
    |_, address| Ok(DsTtEthernetPortMacAddress::from_mac_address(address))
);

/// The algorithms a UE security capability has the bits of, by number.
#[derive(Clone, PartialEq)]
struct SecurityCapability {
    ea: Vec<u16>,
    ia: Vec<u16>,
    eea: Option<Vec<u16>>,
    eia: Option<Vec<u16>>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SecurityCapability { ea, ia, eea, eia });

/// The octet of a capability with the bits of the `algorithms` of `member`,
/// 0 in bit 8.
fn algorithm_bits(
    member: &'static str,
    algorithms: &[u16],
) -> core::result::Result<u8, ValueError> {
    (algorithms.iter().enumerate()).try_fold(0, |bits, (entry, algorithm)| {
        let algorithm = within(member, *algorithm, 0, 7).map_err(|error| error.at(entry))?;
        Ok(bits | 0x80u8 >> algorithm)
    })
}

decoded_ie!(
    UeSecurityCapability<'_>: SecurityCapability,
    |ie| {
        let eps = ie.has_eps_algorithms();
        Some(SecurityCapability {
            ea: supported(&[ie.ea_byte()]),
            ia: supported(&[ie.ia_byte()]),
            eea: eps.then(|| supported(&[ie.eea_byte()])),
            eia: eps.then(|| supported(&[ie.eia_byte()])),
        })
    },
    |_, capability| {
        let ea = algorithm_bits("ea", &capability.ea)?;
        let ia = algorithm_bits("ia", &capability.ia)?;
        Ok(match (capability.eea, capability.eia) {
            (None, None) => UeSecurityCapability::new([ea, ia]),
            (eea, eia) => UeSecurityCapability::new([
                ea,
                ia,
                algorithm_bits("eea", &eea.unwrap_or_default())?,
                algorithm_bits("eia", &eia.unwrap_or_default())?,
            ]),
        })
    }
);

/// The S-NSSAIs of `contents`, each of the entry that it is.
fn snssais<'a>(
    contents: impl Iterator<Item = &'a SNssaiContents>,
) -> core::result::Result<Vec<OwnedSNssai>, ValueError> {
    (contents.enumerate())
        .map(|(entry, contents)| contents.to_snssai().map_err(|error| error.at(entry)))
        .collect()
}

// Slices, tracking areas and PLMNs.
decoded_ie!(SNssai<'_>: SNssaiContents, |ie| ie.parsed(), |_, contents| contents.to_snssai());
decoded_ie!(
    Nssai<'_>: Vec<SNssaiContents>,
    |ie| ie.parsed(),
    |_, contents| Nssai::from_snssais(&snssais(contents.iter())?)
);
decoded_ie!(
    MappedNssai<'_>: Vec<SNssaiContents>,
    |ie| ie.parsed(),
    |_, contents| MappedNssai::from_snssais(&snssais(contents.iter())?)
);

/// A rejected S-NSSAI and the cause of its rejection.
#[derive(Clone, PartialEq)]
struct RejectedSNssai {
    cause: RejectedNssaiCause,
    s_nssai: SNssaiContents,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct RejectedSNssai { cause, s_nssai });

decoded_ie!(
    RejectedNssai<'_>: Vec<RejectedSNssai>,
    |ie| ie.receiver_syntax_is_valid().then(|| {
        (ie.entries().into_iter())
            .map(|(cause, s_nssai)| RejectedSNssai { cause, s_nssai })
            .collect()
    }),
    |_, rejected| {
        let snssais = snssais(rejected.iter().map(|one| &one.s_nssai))?;
        let entries: Vec<_> = rejected.iter().map(|one| one.cause).zip(&snssais).collect();
        RejectedNssai::from_entries(&entries)
    }
);
decoded_ie!(
    TrackingAreaIdentity<'_>: message_tree::TaiForm<Tai5gs>,
    |ie| ie.tai().map(message_tree::TaiForm),
    |_, tai| match Tai5gs::is_assignable_tac(tai.0.tac()) {
        true => Ok(TrackingAreaIdentity::from(tai.0)),
        false => {
            let assigned = "a TAC of 24 bits other than 0 and 0xfffffe, which mark a deleted TAI";
            Err(ValueError::value("tac", tai.0.tac(), assigned))
        }
    }
);
decoded_ie!(
    TrackingAreaIdentityList<'_>: Vec<TaiListEntry>,
    |ie| ie.receiver_syntax_is_valid().then(|| ie.entries()),
    |_, entries| TrackingAreaIdentityList::from_entries(&entries)
);
decoded_ie!(
    LadnIndication<'_>: Vec<String>,
    |ie| ie.dnn_values().iter().map(|dnn| decode_labels(dnn)).collect(),
    |_, dnns| {
        let dnns: core::result::Result<Vec<_>, _> = (dnns.iter().enumerate())
            .map(|(entry, dnn)| encode_labels("dnn", dnn, 100).map_err(|error| error.at(entry)))
            .collect();
        LadnIndication::from_dnn_values(&dnns?)
    }
);

// Timers, names and numbers.
timer_ie!(T3512Value<'_>);
decoded_ie!(Dnn<'_>: String, |ie| ie.as_string(), |_, name| Dnn::from_string(&name));
decoded_ie!(Nid<'_>: String, |ie| Some(ie.nid_value()), |_, nid| Nid::from_nid_value(&nid));
decoded_ie!(
    SmPduDnRequestContainer<'_>: String,
    |ie| ie.as_utf8_str().map(str::to_string),
    |_, text| Ok(SmPduDnRequestContainer::from_str(&text).into_owned())
);

decoded_ie!(
    PduSessionIdentity2: PduSessionId,
    |ie| Some(ie.pdu_session_id()),
    |_, identity| Ok(PduSessionIdentity2::from(identity))
);
decoded_ie!(
    PduSessionPairId<'_>: u8,
    |ie| ie.pair_id(),
    |_, identity| Ok(PduSessionPairId::from_pair_id(identity))
);
decoded_ie!(
    MaximumNumberOfSupportedPacketFilters<'_>: u16,
    |ie| ie.is_well_formed().then(|| ie.max_filters()),
    |_, filters| MaximumNumberOfSupportedPacketFilters::from_max_filters(filters)
);
decoded_ie!(
    N1ModeToS1ModeNasTransparentContainer: u8,
    |ie| Some(ie.sequence_number()),
    |_, number| Ok(N1ModeToS1ModeNasTransparentContainer::from_sequence_number(number))
);

/// The fields of an intra N1 mode NAS transparent container (TS 24.501
/// §9.11.2.6). The algorithms and the ngKSI are coded as in a SECURITY MODE
/// COMMAND, whose names they have.
#[derive(Clone, PartialEq)]
struct IntraN1ModeFields {
    message_authentication_code: u32,
    selected_nas_security_algorithms: SecurityAlgorithms,
    k_amf_change_flag: bool,
    ngksi: KeySetIdentifier,
    sequence_number: u8,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct IntraN1ModeFields { message_authentication_code, selected_nas_security_algorithms as tree, k_amf_change_flag, ngksi as tree, sequence_number });

decoded_ie!(
    IntraN1ModeNasTransparentContainer<'_>: IntraN1ModeFields,
    |ie| {
        (ie.value.len() == 7).then_some(())?;
        Some(IntraN1ModeFields {
            message_authentication_code: ie.message_authentication_code()?,
            selected_nas_security_algorithms: ie.security_algorithms()?,
            k_amf_change_flag: ie.k_amf_change_flag()?,
            ngksi: ie.key_set_identifier()?,
            sequence_number: ie.sequence_number()?,
        })
    },
    |_, fields| Ok(IntraN1ModeNasTransparentContainer::from_fields(
        fields.message_authentication_code,
        fields.selected_nas_security_algorithms,
        fields.k_amf_change_flag,
        fields.ngksi,
        fields.sequence_number,
    ))
);

/// The fields of an S1 mode to N1 mode NAS transparent container (TS 24.501
/// §9.11.2.9), named as those of [`IntraN1ModeFields`]. Its octets 9 and 10
/// are spare.
#[derive(Clone, PartialEq)]
struct S1ModeToN1ModeFields {
    message_authentication_code: u32,
    selected_nas_security_algorithms: SecurityAlgorithms,
    ncc: u8,
    ngksi: KeySetIdentifier,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct S1ModeToN1ModeFields { message_authentication_code, selected_nas_security_algorithms as tree, ncc, ngksi as tree });

decoded_ie!(
    S1ModeToN1ModeNasTransparentContainer<'_>: S1ModeToN1ModeFields,
    |ie| {
        (ie.value.len() == 8).then_some(())?;
        Some(S1ModeToN1ModeFields {
            message_authentication_code: ie.message_authentication_code()?,
            selected_nas_security_algorithms: ie.security_algorithms()?,
            ncc: ie.ncc()?,
            ngksi: ie.key_set_identifier()?,
        })
    },
    |_, fields| S1ModeToN1ModeNasTransparentContainer::from_fields(
        fields.message_authentication_code,
        fields.selected_nas_security_algorithms,
        fields.ncc,
        fields.ngksi,
    )
);
decoded_ie!(
    TimeDuration<'_>: u32,
    |ie| ie.seconds(),
    |_, seconds| TimeDuration::from_seconds(seconds)
);
decoded_ie!(
    EcnMarkingForL4sIndication<'_>: Vec<u16>,
    |ie| Some(numbers(ie.qri_values())),
    |_, qris| {
        let qris = octets("qri", &qris, 1, 255)?;
        EcnMarkingForL4sIndication::from_qri_values(&qris).map(EcnMarkingForL4sIndication::into_owned)
    }
);

// Sessions: the identities a status has the bits of, and what a session has.
decoded_ie!(
    PduSessionStatus<'_>: Vec<PduSessionId>,
    |ie| Some(ie.active_sessions()),
    |_, sessions| PduSessionStatus::from_sessions(&sessions)
);
decoded_ie!(
    UplinkDataStatus<'_>: Vec<PduSessionId>,
    |ie| Some(ie.sessions_with_data()),
    |_, sessions| UplinkDataStatus::from_sessions(&sessions)
);
decoded_ie!(
    AllowedPduSessionStatus<'_>: Vec<PduSessionId>,
    |ie| Some(ie.allowed_sessions()),
    |_, sessions| AllowedPduSessionStatus::from_sessions(&sessions)
);
decoded_ie!(
    PduSessionReactivationResult<'_>: Vec<PduSessionId>,
    |ie| Some(ie.failed_sessions()),
    |_, sessions| PduSessionReactivationResult::from_failed_sessions(&sessions)
);
decoded_ie!(
    SessionAmbr<'_>: RatesForm,
    |ie| ie.parsed().map(RatesForm::from),
    |_, rates| SessionAmbr::from_kbps(rates.into()),
    // The two rates are all that a session AMBR with units of the table
    // means: the unit that counts each of them says no more.
    meant: |ie| ie.is_well_formed()
);

/// The addresses of a PDU address, by the PDU session type that has them.
#[derive(Clone, PartialEq)]
struct PduAddressForm {
    ipv4: Option<Ipv4Addr>,
    ipv6_interface_id: Option<[u8; 8]>,
    smf_ipv6_link_local_address: Option<Ipv6Addr>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct PduAddressForm { ipv4, ipv6_interface_id, smf_ipv6_link_local_address });

decoded_ie!(
    PduAddress<'_>: PduAddressForm,
    |ie| ie.receiver_syntax_is_valid().then(|| PduAddressForm {
        ipv4: ie.ipv4(),
        ipv6_interface_id: ie.ipv6_interface_id(),
        smf_ipv6_link_local_address: ie.smf_ipv6_link_local_address(),
    }),
    |_, address| {
        let ipv4 = address.ipv4.map(|ipv4| ipv4.octets());
        let smf = address.smf_ipv6_link_local_address.map(|smf| smf.octets());
        Ok(match (ipv4, address.ipv6_interface_id, smf) {
            (Some(ipv4), None, None) => PduAddress::from_ipv4(ipv4),
            (None, Some(id), None) => PduAddress::from_ipv6_iid(id),
            (Some(ipv4), Some(id), None) => PduAddress::from_ipv4v6(id, ipv4),
            (Some(ipv4), None, Some(smf)) => {
                PduAddress::from_ipv4_with_smf_ipv6_link_local_address(ipv4, smf)
            }
            (None, Some(id), Some(smf)) => {
                PduAddress::from_ipv6_iid_with_smf_ipv6_link_local_address(id, smf)
            }
            (Some(ipv4), Some(id), Some(smf)) => {
                PduAddress::from_ipv4v6_with_smf_ipv6_link_local_address(id, ipv4, smf)
            }
            (None, None, _) => {
                let rule = "at least one of `ipv4` and `ipv6-interface-id`";
                return Err(ValueError::combination("ipv4", rule));
            }
        })
    }
);

/// The maximum data rates of user plane integrity protection.
#[derive(Clone, PartialEq)]
struct MaximumDataRates {
    ul: MaxDataRate,
    dl: MaxDataRate,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct MaximumDataRates { ul, dl });

decoded_ie!(
    IntegrityProtectionMaximumDataRate: MaximumDataRates,
    |ie| Some(MaximumDataRates {
        ul: MaxDataRate::named(ie.ul_raw())?,
        dl: MaxDataRate::named(ie.dl_raw())?,
    }),
    |_, rates| Ok(IntegrityProtectionMaximumDataRate::default().with_ul(rates.ul).with_dl(rates.dl))
);
decoded_ie!(
    QosRules<'_>: Vec<QosRule>,
    |ie| ie.validate_strict().is_ok().then(|| ie.rules()),
    |_, rules| QosRules::from_rules(&rules)
);
decoded_ie!(
    QosFlowDescriptions<'_>: Vec<QosFlowDescription>,
    |ie| ie.parsed(),
    |_, descriptions| QosFlowDescriptions::from_descriptions(&descriptions)
);

// Capabilities: every flag by its name, and the algorithms by number.
fields_ie!(S1UeNetworkCapability<'_> {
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
} flags);
fields_ie!(S1UeSecurityCapability<'_> {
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
    "gea": |ie| supported(&[ie.gea_byte().unwrap_or(0)]), |ie, algorithms: Vec<u16>| {
        (1..8).try_for_each(|algorithm| {
            ie.set_gea(algorithm, algorithms.contains(&algorithm.into())).map(|_| ())
        })
    };
} flags);

// Lists and containers that their constructors build from the entries that
// are parsed. What an author writes is built and read back: a value that
// the IE does not then have is refused.
decoded_ie!(
    NsagInformation<'_>: Vec<NsagInfoEntry>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| NsagInformation::from_entries(&entries)
);
decoded_ie!(
    NssrgInformation<'_>: Vec<NssrgInfoEntry>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| NssrgInformation::from_entries(&entries)
);
decoded_ie!(
    LadnInformation<'_>: Vec<LadnInfoEntry>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| LadnInformation::from_entries(&entries)
);
decoded_ie!(
    CagInformationList<'_>: Vec<CagInformationEntry>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| CagInformationList::from_entries(&entries)
);
decoded_ie!(
    ExtendedCagInformationList<'_>: Vec<CagInformationEntry>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| ExtendedCagInformationList::from_entries(&entries)
);
decoded_ie!(
    ServiceAreaList<'_>: Vec<ServiceAreaListEntry>,
    |ie| ie.receiver_syntax_is_valid().then(|| ie.entries()),
    |_, entries| ServiceAreaList::from_entries(&entries)
);
decoded_ie!(
    ExtendedRejectedNssai<'_>: Vec<ExtendedRejectedNssaiPartialList>,
    |ie| ie.is_well_formed().then(|| ie.partial_lists()),
    |_, lists| ExtendedRejectedNssai::from_partial_lists(&lists)
);
decoded_ie!(
    OperatorDefinedAccessCategoryDefinitions<'_>: Vec<OperatorAccessCategoryDefinition>,
    |ie| ie.parsed(),
    |_, definitions| OperatorDefinedAccessCategoryDefinitions::from_definitions(&definitions)
);
decoded_ie!(
    PduSessionReactivationResultErrorCause<'_>: Vec<(PduSessionId, GmmCauseValue)>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| PduSessionReactivationResultErrorCause::from_entries(&entries)
);
decoded_ie!(
    MappedEpsBearerContexts<'_>: Vec<MappedEpsBearerContext>,
    |ie| ie.parsed(),
    |_, contexts| MappedEpsBearerContexts::from_contexts(&contexts)
);
decoded_ie!(
    ReceivedMbsContainer<'_>: Vec<ReceivedMbsSession>,
    |ie| ie.parsed(),
    |_, sessions| ReceivedMbsContainer::from_sessions(&sessions)
);
decoded_ie!(
    RequestedMbsContainer<'_>: Vec<RequestedMbsSession>,
    |ie| ie.parsed(),
    |_, sessions| RequestedMbsContainer::from_sessions(&sessions)
);
decoded_ie!(
    SorTransparentContainer<'_>: SorTransparentContainerContents,
    |ie| ie.parsed(),
    |_, contents| match contents {
        SorTransparentContainerContents::Acknowledgement {
            mssi,
            mssnpnsi,
            msssnpnsils,
            sor_mac_iue,
        } => Ok(SorTransparentContainer::from_ack(
            mssi,
            mssnpnsi,
            msssnpnsils,
            sor_mac_iue,
        )),
        SorTransparentContainerContents::Information {
            list_indication,
            list_type,
            acknowledgement_requested,
            additional_parameters,
            sor_mac_iausf,
            counter_sor,
            body,
        } => SorTransparentContainer::from_information(
            list_indication,
            list_type,
            acknowledgement_requested,
            additional_parameters,
            sor_mac_iausf,
            counter_sor,
            &body,
        ),
    }
);
decoded_ie!(
    UeParametersUpdateTransparentContainer<'_>: UeParametersUpdateTransparentContainerContents,
    |ie| ie.parsed(),
    |_, contents| UeParametersUpdateTransparentContainer::from_parsed(&contents)
);
decoded_ie!(
    CiotSmallDataContainer<'_>: CiotSmallDataContainerContents,
    |ie| ie.parsed(),
    |_, contents| CiotSmallDataContainer::from_parsed(&contents)
);
decoded_ie!(
    N3Qai<'_>: Vec<N3QaiEntry>,
    |ie| ie.parsed(),
    |_, entries| N3Qai::from_entries(&entries)
);
decoded_ie!(
    ProtocolDescription<'_>: Vec<ProtocolDescriptionEntry>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| ProtocolDescription::from_entries(&entries)
);
decoded_ie!(
    Type6IeContainer<'_>: Vec<Type6IeContainerEntry>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| Type6IeContainer::from_entries(&entries)
);
decoded_ie!(
    SNssaiLocationValidityInformation<'_>: Vec<SNssaiLocationValidityEntry>,
    |ie| ie.is_well_formed().then(|| ie.entries()),
    |_, entries| SNssaiLocationValidityInformation::from_entries(&entries)
);
decoded_ie!(
    RelayKeyRequestParameters<'_>: RelayKeyRequestParametersValue,
    |ie| ie.parsed(),
    |_, parameters| RelayKeyRequestParameters::from_parsed(&parameters)
);
decoded_ie!(
    RelayKeyResponseParameters<'_>: RelayKeyResponseParametersValue,
    |ie| ie.parsed(),
    |_, parameters| RelayKeyResponseParameters::from_parsed(&parameters)
);
decoded_ie!(
    ServiceLevelAaContainer<'_>: Vec<ServiceLevelAaParameter>,
    |ie| ie.parameters().ok(),
    |_, parameters| ServiceLevelAaContainer::from_parameters(&parameters)
);
decoded_ie!(
    N3iwfIdentifier<'_>: N3iwfAddress,
    |ie| ie.address(),
    |_, address| Ok(N3iwfIdentifier::from(address))
);
// Lists that had octets alone and that their constructors build.
listed_ie!(
    PeipsAssistanceInformation<'_>: PeipsAssistanceInformationEntry,
    entries,
    Self::from_entries
);
listed_ie!(SnpnList<'_>: SnpnListEntry, entries, |entries| {
    Ok(Self::from_entries(entries))
});
listed_ie!(AlternativeNssai<'_>: AlternativeNssaiEntry, entries, |entries| {
    Self::from_entries(entries)
});
listed_ie!(OnDemandNssai<'_>: OnDemandNssaiEntry, entries, |entries| {
    Self::from_entries(entries)
});
listed_ie!(PartialNssai<'_>: PartialNssaiEntry, entries, |entries| {
    Self::from_entries(entries)
});
listed_ie!(ExtendedLadnInformation<'_>: ExtendedLadnInformationEntry, entries, Self::from_entries);
listed_ie!(Non3GppDelayBudget<'_>: Non3GppDelayBudgetEntry, entries, Self::from_entries);
decoded_ie!(
    RemoteUeContextList<'_>: Vec<RemoteUeContext>,
    |ie| {
        // The contexts are the value when they encode back to its octets.
        let contexts = ie.parsed()?;
        let encoded = RemoteUeContextList::from_contexts(&contexts).ok()?;
        (encoded.value == ie.value).then_some(contexts)
    },
    |_, contexts| RemoteUeContextList::from_contexts(&contexts)
);
listed_ie!(
    SNssaiTimeValidityInformation<'_>: SNssaiTimeValidityEntry,
    entries,
    Self::from_entries
);
listed_ie!(UrspRuleEnforcementReports<'_>: UrspRuleEnforcementReport, reports, Self::from_reports);
listed_ie!(CipheringKeyData<'_>: CipheringDataSet, data_sets, Self::from_data_sets);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::message_tree::tests::{exercise, replace_parts, sweep};

    /// The cleartext IEs of the four initial NAS messages are members of
    /// their messages, and no other type has any (TS 24.501 §4.4.6).
    #[test]
    fn the_cleartext_ies_are_members_of_their_initial_messages() {
        use GmmMessageType as K;
        let initial = [
            K::RegistrationRequest,
            K::DeregistrationRequestUeOriginating,
            K::ServiceRequest,
            K::ControlPlaneServiceRequest,
        ];
        for value in 0..=u8::MAX {
            let kind = K::from(value);
            let Some(cleartext) = kind.cleartext_ies() else {
                assert!(!initial.contains(&kind), "{kind:?}");
                continue;
            };
            assert!(initial.contains(&kind), "{kind:?}");
            let names = kind.names();
            for name in cleartext {
                assert!(names.iter().any(|member| member == name), "{kind:?} {name}");
            }
            assert!(!cleartext.contains(&"nas-message-container"), "{kind:?}");
        }
        assert_eq!(
            K::ServiceRequest.cleartext_ies(),
            Some(&["ngksi", "service-type", "5g-s-tmsi"][..])
        );
    }

    #[test]
    fn values_encode_back_and_take_nothing_unchecked() {
        // Every octet has a value that encodes back, or none; the parts of
        // the values of a few are replaced too.
        for value in 0..=255_u8 {
            replace_parts([1, 0x16, 0x79, 0xff].contains(&value));
            sweep(IpHeaderCompressionConfiguration::new(vec![value; 3]));
            sweep(IpHeaderCompressionConfiguration::new(vec![
                value & 0x7f,
                0,
                value,
                value & 7,
                value,
            ]));
            sweep(PagingRestriction::new(vec![value & 0x0f]));
            sweep(PagingRestriction::new(vec![3, value & 0xfe, value]));
            sweep(TnanInformation::new(vec![value & 3, 1, value, 1, 0x41]));
            sweep(LpWuspsAssistanceInformation::new(vec![value]));
            sweep(UeDsTtResidenceTime::new(vec![value; 8]));
            sweep(GmmCause::new(value));
            sweep(GsmCause::new(value));
            sweep(IdentityType::new(value));
            sweep(PduSessionType::new(value));
            sweep(SscMode::new(value));
            sweep(RequestType::new(value));
            sweep(AccessType::new(value));
            sweep(PayloadContainerType::new(value));
            sweep(NssaiInclusionMode::new(value));
            sweep(ProseRelayTransactionIdentity::new(value));
            sweep(RegistrationType::new(value));
            sweep(DeRegistrationType::new(value));
            sweep(ControlPlaneServiceType::new(value));
            sweep(SecurityAlgorithms::new(value));
            sweep(EpsNasSecurityAlgorithms::new(value));
            sweep(KeySetIdentifier::new(value));
            sweep(GprsTimer::new(value));
            sweep(GprsTimer2::new(vec![value]));
            sweep(GprsTimer3::new(vec![value]));
            sweep(UpdateType::new(vec![value]));
            sweep(RegistrationResult::new(vec![value]));
            sweep(GmmCapability::new(vec![value]));
            sweep(GmmCapability::new(vec![value; 13]));
            sweep(GsmCapability::new(vec![value]));
            sweep(GsmCapability::new(vec![value; 3]));
            sweep(NetworkFeatureSupport::new(vec![value]));
            sweep(NetworkFeatureSupport::new(vec![value; 4]));
            sweep(S1UeNetworkCapability::new(vec![value; 2]));
            sweep(S1UeNetworkCapability::new(vec![value; 9]));
            sweep(S1UeSecurityCapability::new(vec![value; 5]));
            sweep(UeSecurityCapability::new(vec![value; 2]));
            sweep(UeSecurityCapability::new(vec![value; 4]));
            sweep(PduSessionStatus::new(vec![value; 2]));
            sweep(UplinkDataStatus::new(vec![value; 2]));
            sweep(AllowedPduSessionStatus::new(vec![value; 2]));
            sweep(PduSessionReactivationResult::new(vec![value; 2]));
            sweep(EpsBearerContextStatus::new(vec![value & 0xfe, value]));
            sweep(UeStatus::new(vec![value]));
            sweep(ReAttemptIndicator::new(vec![value]));
            sweep(ExtendedDrxParameters::new(vec![value]));
            sweep(TimeZoneAndTime::new(vec![value & 0x11; 7]));
            sweep(Additional5gSecurityInformation::new(vec![value]));
            sweep(AdditionalConfigurationIndication::new(value & 0x0f));
            sweep(AdditionalInformationRequested::new(vec![value]));
            sweep(AllowedSscMode::new(value & 0x0f));
            sweep(AlwaysOnPduSessionIndication::new(value & 0x0f));
            sweep(AlwaysOnPduSessionRequested::new(value & 0x0f));
            sweep(Aun3Indication::new(vec![value]));
            sweep(ConfigurationUpdateIndication::new(value & 0x0f));
            sweep(ControlPlaneOnlyIndication::new(value & 0x0f));
            sweep(ExtendedGmmCause::new(vec![value]));
            sweep(GsmCongestionReAttemptIndicator::new(vec![value]));
            sweep(GsmNetworkFeatureSupport::new(vec![value]));
            sweep(FeatureAuthorizationIndication::new(vec![value]));
            sweep(LpWusStatus::new(value & 0x0f));
            sweep(MicoIndication::new(value & 0x0f));
            sweep(N5gcIndication::new(value & 0x0f));
            sweep(NetworkSlicingIndication::new(value & 0x0f));
            sweep(Non3GppAccessPathSwitchingIndication::new(vec![value]));
            sweep(Non3GppPathSwitchingInformation::new(vec![value]));
            sweep(PayloadContainerInformation::new(value & 0x0f));
            sweep(PriorityIndicator::new(value & 0x0f));
            sweep(RanTimingSynchronization::new(vec![value]));
            sweep(SmsIndication::new(value & 0x0f));
            sweep(UeUsageSetting::new(vec![value]));
            sweep(Truncated5gSTmsiConfiguration::new(vec![value]));
            sweep(RegistrationWaitRange::new(vec![value, value]));
            sweep(Aun3DeviceSecurityKey::new(vec![value & 1, 2, 0xaa, 0xbb]));
            sweep(PduSessionIdentity2::new(value));
            sweep(PduSessionPairId::new(vec![value]));
            sweep(MaximumNumberOfSupportedPacketFilters::new(vec![
                value,
                value & 0xe0,
            ]));
            sweep(N1ModeToS1ModeNasTransparentContainer::new(value));
            sweep(IntraN1ModeNasTransparentContainer::new(vec![
                1, 2, 3, 4, value, value, value,
            ]));
            sweep(S1ModeToN1ModeNasTransparentContainer::new(vec![
                1, 2, 3, 4, value, value, 0, 0,
            ]));
            sweep(TimeDuration::new(vec![value, value]));
            sweep(EcnMarkingForL4sIndication::new(vec![value & 0x3f]));
            sweep(WusAssistanceInformation::new(vec![value]));
            sweep(EthernetHeaderCompressionConfiguration::new(vec![value]));
            sweep(ImeisvRequest::new(value & 0x0f));
            sweep(DrxParameters::new(vec![value]));
            sweep(Rsn::new(vec![value]));
            sweep(IntegrityProtectionMaximumDataRate::new(
                u16::from(value) * 0x0101,
            ));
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
        for identity in [
            octets(&[&[0x01], &plmn, &[0, 0, 0, 0, 0, 0, 0, 0, 0x10]]),
            octets(&[&[0x01], &plmn, &[0xf0, 0xff, 1, 2], &[0xaa; 41]]),
            octets(&[&[0xf2], &plmn, &[1, 0, 0x42, 0x11, 0x22, 0x33, 0x44]]),
            vec![0xf4, 0, 0x42, 0x11, 0x22, 0x33, 0x44],
            vec![0x4b, 0x09, 0x51, 0x24, 0x30, 0x32, 0x57, 0x81],
            vec![0x45, 0x09, 0x51, 0x24, 0x30, 0x32, 0x57, 0x81, 0xf1],
            vec![0x0e, 1, 2, 3, 4, 5, 6],
            vec![0x07, 1, 2, 3, 4, 5, 6, 7, 8],
            vec![0x00],
        ] {
            exercise(MobileIdentity::new(identity));
        }
        let nai = "type1.rid678.schid0.useriduser17@example.com";
        exercise(MobileIdentity::from_suci_nai(nai).unwrap());
        exercise(DsTtEthernetPortMacAddress::new(vec![1, 2, 3, 4, 5, 6]));
        exercise(TrackingAreaIdentity::new(octets(&[&plmn, &[0, 0, 1]])));
        for list in [
            octets(&[&[0x01], &plmn, &[0, 0, 1, 0, 0, 2]]),
            octets(&[&[0x21], &plmn, &[0, 0, 1]]),
            octets(&[&[0x41], &plmn, &[0, 0, 1], &plmn, &[0, 0, 2]]),
        ] {
            exercise(TrackingAreaIdentityList::new(list));
        }
        exercise(PlmnList::new(octets(&[&plmn, &[0x02, 0x18, 0x39]])));
        exercise(ListOfPlmnsToBeUsedInDisasterCondition::new(plmn.to_vec()));
        exercise(PlmnIdentity::new(plmn));
        exercise(SNssai::new(vec![1, 1, 2, 3]));
        exercise(Nssai::new(vec![4, 1, 1, 2, 3, 1, 2]));
        exercise(MappedNssai::new(vec![1, 1, 4, 1, 1, 2, 3]));
        exercise(RejectedNssai::new(vec![0x10, 1, 0x41, 2, 1, 2, 3]));
        exercise(LadnIndication::new(b"\x09\x08internet\x04\x03ims".to_vec()));
        exercise(Dnn::new(b"\x08internet".to_vec()));
        exercise(Nid::from_nid_value("000007ed9d5a").unwrap());
        exercise(SmPduDnRequestContainer::from_str("user@example.com"));
        exercise(SessionAmbr::new(vec![6, 0, 100, 6, 0, 50]));
        exercise(PduAddress::new(vec![1, 10, 0, 0, 1]));
        exercise(PduAddress::new(vec![2, 1, 2, 3, 4, 5, 6, 7, 8]));
        exercise(PduAddress::new(vec![
            3, 1, 2, 3, 4, 5, 6, 7, 8, 10, 0, 0, 1,
        ]));
        exercise(PduAddress::new(octets(&[&[9, 10, 0, 0, 1], &[0xfe; 16]])));
        // One QoS rule: create, default, precedence 255, QFI 1, match-all filter.
        exercise(QosRules::new(vec![1, 0, 6, 0x31, 0x31, 1, 1, 255, 1]));
        // One QoS flow description: create QFI 1 with a 5QI of 9.
        exercise(QosFlowDescriptions::new(vec![1, 0x20, 0x41, 1, 1, 9]));
        exercise(NetworkName::from_name("Open5GS").with_add_ci(true));
        exercise(TimeZone::new(0x40));
        exercise(EmergencyNumberList::new(vec![3, 0x1f, 0x11, 0xf2]));
        exercise(ServingPlmnRateControl::new(vec![0, 10]));
        exercise(SupportedCodecList::new(vec![4, 2, 0x60, 0]));
        // A container of a 5GMM STATUS with cause #22, and lists.
        exercise(MessageContainer::new(vec![0x7e, 0x00, 0x64, 0x16]));
        exercise(ServiceAreaList::new(octets(&[&[0x00], &plmn, &[0, 0, 1]])));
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
