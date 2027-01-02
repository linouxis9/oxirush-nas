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

//! The NAS security contexts of 5GS (TS 33.501 §6.4, TS 24.501 §4.4).

use crate::common::{Core, Direction, Keys, NextCount, System};
use crate::nas_5gs::AccessTypeValue;
use crate::nas_5gs::MessageContainer;
use crate::nas_5gs::SecurityHeaderType;
use crate::nas_5gs::{
    ControlPlaneServiceRequest, DeregistrationRequestUeOriginating, GmmMessage, Message,
    OwnedGmmMessage, OwnedMessage, RegistrationRequest, ServiceRequest,
    validate_security_protected_inner_message,
};
use crate::nas_5gs::{
    EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM, EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM, Error, Result,
};
use crate::nas_5gs::{
    IntraN1ModeNasTransparentContainer, KeySetIdentifier, N1ModeToS1ModeNasTransparentContainer,
    OwnedIntraN1ModeNasTransparentContainer, OwnedS1ModeToN1ModeNasTransparentContainer,
    S1ModeToN1ModeNasTransparentContainer, SecurityAlgorithms,
};
use crate::prelude::*;
use core::fmt;
use oxirush_security::NasCount;
use oxirush_security::nas_5gs::{
    KAmf, KNasEnc, KNasInt, NasConnection, derive_kamf_prime_handover, derive_knas_enc,
    derive_knas_int, derive_mapped_kamf_handover, derive_mapped_kamf_idle,
};
use oxirush_security::nas_eps::{KAsme, Nh};
use oxirush_utils::fields::Octets;
use oxirush_utils::identity::Algorithm;

/// A message that a security context verified.
///
/// `Debug` prints the length of the plain octets, because they can contain a
/// password.
#[non_exhaustive]
#[derive(Clone, PartialEq)]
pub struct Verified<M, P = Vec<u8>> {
    /// The message, decoded. [`SecurityContext::unprotect_raw`] returns its
    /// plain octets here.
    ///
    /// For an initial message whose other IEs were ciphered, this is the
    /// complete message. See [`SecurityContext::unprotect`].
    pub message: M,
    /// The security header type of the message.
    pub security_header_type: SecurityHeaderType,
    /// The NAS COUNT of the message. Use the COUNT of a SERVICE REQUEST, a
    /// SECURITY MODE COMPLETE or another message that starts access security to
    /// derive K_gNB or K_N3IWF.
    pub count: NasCount,
    /// The message as it was sent, if `message` is the complete form of an
    /// initial message. `None` for every other message.
    pub sent: Option<M>,
    /// The plain octets of `message`. It is `()` after
    /// [`SecurityContext::unprotect_raw`], which returns them as `message`.
    pub plain: P,
}

crate::common::display::debug_verified!(sent);

/// The error for an authentic message whose plain octets are `plain`.
fn refused(error: Error, plain: &[u8]) -> Error {
    Error::AuthenticMessageRefused {
        error: Box::new(error),
        plain: plain.into(),
    }
}

/// [`refused`] for an error of the checks that the sender shares: a received
/// message does not decode.
fn refused_received(error: Error, plain: &[u8]) -> Error {
    match error {
        Error::EncodingError(message) => refused(Error::DecodingError(message), plain),
        other => refused(other, plain),
    }
}

/// Decodes `plain`, and checks that `sht` and `direction` allow the message.
fn received<'i, 'm>(
    plain: &'i [u8],
    sht: SecurityHeaderType,
    direction: Direction,
    decode: impl FnOnce(&'i [u8]) -> Result<Message<'m>>,
) -> Result<Message<'m>> {
    let message = decode(plain).map_err(|error| refused(error, plain))?;
    validate_security_protected_inner_message(&message, sht)
        .and_then(|()| validate_message_direction(&message, direction))
        .map_err(|error| refused_received(error, plain))?;
    Ok(message)
}

/// How a UE with a security context sends an initial message (TS 24.501
/// §4.4.6).
enum InitialForm {
    /// As it is: it has cleartext IEs only.
    Cleartext,
    /// With its cleartext IEs only, and the complete message ciphered in a NAS
    /// message container.
    Contained(OwnedGmmMessage),
    /// As it is, with the value of its CIoT small data container ciphered.
    SmallData,
}

/// The octets of a CONTROL PLANE SERVICE REQUEST before its optional IEs. Its
/// NAS message container has the IEs after them (TS 24.501 §4.4.6 and
/// §9.11.3.33).
const CPSR_CLEARTEXT: usize = 4;

/// The octets of a protected message before the plain one: the extended
/// protocol discriminator, the security header type, the code and the
/// sequence number.
const PROTECTED_HEADER: usize = 7;

/// How the initial message `message` is sent. Every IE that is no cleartext IE
/// of its message is ciphered.
fn initial_form(message: &GmmMessage) -> Result<InitialForm> {
    let contained = |with_container: bool, cleartext: GmmMessage| match with_container {
        true => Err(Error::EncodingError(
            "expected an initial NAS message without a NAS message container: the security \
             context adds it"
                .into(),
        )),
        false if cleartext == *message => Ok(InitialForm::Cleartext),
        false => Ok(InitialForm::Contained(cleartext.into_owned())),
    };
    match message {
        GmmMessage::RegistrationRequest(request) => {
            let mut cleartext = RegistrationRequest::new(
                request.fgs_registration_type,
                request.ngksi,
                request.fgs_mobile_identity.clone(),
            );
            cleartext.ue_security_capability = request.ue_security_capability.clone();
            cleartext.additional_guti = request.additional_guti.clone();
            cleartext.ue_status = request.ue_status.clone();
            cleartext.eps_nas_message_container = request.eps_nas_message_container.clone();
            cleartext.nid = request.nid.clone();
            cleartext.ue_determined_plmn_with_disaster_condition =
                request.ue_determined_plmn_with_disaster_condition.clone();
            contained(request.nas_message_container.is_some(), cleartext.into())
        }
        GmmMessage::DeregistrationRequestUeOriginating(request) => {
            let cleartext = DeregistrationRequestUeOriginating::new(
                request.de_registration_type,
                request.ngksi,
                request.fgs_mobile_identity.clone(),
            );
            contained(request.nas_message_container.is_some(), cleartext.into())
        }
        GmmMessage::ServiceRequest(request) => {
            let cleartext = ServiceRequest::new(
                request.ngksi,
                request.service_type,
                request.fg_s_tmsi.clone(),
            );
            contained(request.nas_message_container.is_some(), cleartext.into())
        }
        GmmMessage::ControlPlaneServiceRequest(request) => {
            let cleartext =
                ControlPlaneServiceRequest::new(request.control_plane_service_type, request.ngksi);
            let mut small_data = cleartext.clone();
            small_data.ciot_small_data_container = request.ciot_small_data_container.clone();
            match request.ciot_small_data_container.is_some() && small_data == **request {
                true => Ok(InitialForm::SmallData),
                false => contained(request.nas_message_container.is_some(), cleartext.into()),
            }
        }
        other => Err(Error::EncodingError(format!(
            "expected a REGISTRATION REQUEST, a DEREGISTRATION REQUEST of the UE, a SERVICE \
             REQUEST or a CONTROL PLANE SERVICE REQUEST as the initial NAS message, found {:?}",
            other.message_type()
        ))),
    }
}

/// Give the initial NAS message `message` its NAS message container.
fn contain<'a>(message: &mut GmmMessage<'a>, container: MessageContainer<'a>) {
    let place = match message {
        GmmMessage::RegistrationRequest(request) => &mut request.nas_message_container,
        GmmMessage::DeregistrationRequestUeOriginating(request) => {
            &mut request.nas_message_container
        }
        GmmMessage::ServiceRequest(request) => &mut request.nas_message_container,
        GmmMessage::ControlPlaneServiceRequest(request) => &mut request.nas_message_container,
        _ => return,
    };
    *place = Some(container);
}

/// Checks that `message` is plain, and that `sht` and `direction` allow it.
fn check_protected(message: &Message, sht: SecurityHeaderType, direction: Direction) -> Result<()> {
    if sht == SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected {
        return Err(Error::SecurityRefused(format!(
            "expected the security header type of a protected message, found {sht:?}"
        )));
    }
    validate_security_protected_inner_message(message, sht)?;
    validate_message_direction(message, direction)
}

/// Whether the type of `message` is defined in `direction` (TS 24.501 §8.2).
fn validate_message_direction(message: &Message, direction: Direction) -> Result<()> {
    match message {
        Message::Gmm(_, inner) if !inner.message_type().is_defined_in(direction) => {
            Err(Error::EncodingError(format!(
                "expected a message of the direction {direction:?}, found {:?}",
                inner.message_type()
            )))
        }
        _ => Ok(()),
    }
}

impl TryFrom<AccessTypeValue> for NasConnection {
    type Error = AccessTypeValue;

    /// The NAS connection of an access type. An access type without a name in
    /// the table has none.
    fn try_from(value: AccessTypeValue) -> core::result::Result<Self, AccessTypeValue> {
        match value {
            AccessTypeValue::ThreeGppAccess => Ok(Self::ThreeGpp),
            AccessTypeValue::Non3GppAccess => Ok(Self::Non3Gpp),
            other => Err(other),
        }
    }
}

/// The NAS security of one UE in 5G: its keys, its algorithms and its NAS
/// COUNTs.
///
/// The UE and the network each have one. [`Self::protect`] sends a message, and
/// [`Self::unprotect`] verifies and deciphers one. Each access, 3GPP and
/// non-3GPP, has its own COUNTs.
///
/// | Create it with | When |
/// |----------------|------|
/// | [`Self::from_fresh_kamf`] | After an authentication |
/// | [`Self::restore_from_kamf`] | After a restart, from the COUNTs that you saved |
/// | [`Self::reselect_algorithms`] | To change the algorithms and keep the KAMF |
/// | [`Self::verify_n1_to_n1_container`] | In the UE, after a handover that changes the KAMF or the algorithms |
/// | [`Self::from_mapped_kamf_idle`], [`Self::from_mapped_kamf_handover`] | When the UE moves from 4G |
///
/// Never start again at COUNT zero with the same KAMF: two messages with the
/// same key and COUNT break the ciphering.
///
/// The context is not `Clone`. Its keys are wiped when it is dropped, and
/// `Debug` does not print them.
///
/// ```
/// use oxirush_nas::identity::Algorithm;
/// use oxirush_nas::nas_5gs::*;
/// use oxirush_nas::{Direction, NasCount};
///
/// // The AMF and the UE, with the KAMF of their authentication
/// let kamf = KAmf::new(&[0x11; 32]);
/// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
/// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
/// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
///
/// // Each message takes the next NAS COUNT of its direction
/// let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
/// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
/// let access = NasConnection::ThreeGpp;
/// let octets = amf.protect(&status, header, Direction::Downlink, access)?;
/// let received = ue.unprotect(&octets, Direction::Downlink, access)?;
/// assert_eq!((received.message, received.count.get()), (status, 0));
/// let next = ue.nas_count(Direction::Downlink, access);
/// assert_eq!(next, Some(NasCount::new(1)?));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[cfg_attr(test, derive(Clone))]
pub struct SecurityContext {
    /// The keys, the algorithms and the COUNTs of each access.
    core: Core<FiveGs>,
}

/// The system of the 5GS contexts: KNASint and KNASenc of TS 33.501, the
/// codes of TS 24.501 §9.11.3.34, and the two NAS connections.
pub(crate) enum FiveGs {}

impl System for FiveGs {
    type IntegrityKey = KNasInt;
    type CipheringKey = KNasEnc;
    type Connection = NasConnection;
    type Counts = [[NextCount; 2]; 2];
    type Accepted = [[u64; 2]; 2];
    const NAMES: (&'static str, &'static str) = ("NIA", "NEA");

    fn place(connection: NasConnection) -> usize {
        // The NAS connection identifiers are 1 and 2.
        usize::from(u8::from(connection)).saturating_sub(1).min(1)
    }

    fn bearer(connection: NasConnection) -> oxirush_security::Bearer {
        connection.into()
    }
}

impl fmt::Debug for SecurityContext {
    /// The algorithms and the next NAS COUNTs, without the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = |direction, connection| self.nas_count(direction, connection);
        f.debug_struct("SecurityContext")
            .field("integrity_algorithm", &self.core.integrity)
            .field("ciphering_algorithm", &self.core.ciphering)
            .field(
                "uplink_count",
                &count(Direction::Uplink, NasConnection::ThreeGpp),
            )
            .field(
                "downlink_count",
                &count(Direction::Downlink, NasConnection::ThreeGpp),
            )
            .field(
                "uplink_count_non_3gpp",
                &count(Direction::Uplink, NasConnection::Non3Gpp),
            )
            .field(
                "downlink_count_non_3gpp",
                &count(Direction::Downlink, NasConnection::Non3Gpp),
            )
            .finish_non_exhaustive()
    }
}

impl SecurityContext {
    /// Creates a context from the NAS keys, with every COUNT at zero.
    ///
    /// Call it once for a pair of keys. See [`Self::reselect_algorithms`] for
    /// an existing KAMF.
    ///
    /// # Errors
    ///
    /// [`Error::SecurityRefused`] if `integrity` is `Null` and `ciphering` is
    /// not.
    pub fn from_fresh_keys(
        knas_int: &KNasInt,
        knas_enc: &KNasEnc,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<Self> {
        let keys = |_, _| Keys {
            integrity: knas_int.clone(),
            ciphering: knas_enc.clone(),
        };
        let core = Core::derived(integrity, ciphering, keys)?;
        Ok(Self { core })
    }

    /// Creates a context from a new KAMF, with every COUNT at zero.
    ///
    /// Call it once for a KAMF. After that, use [`Self::reselect_algorithms`]
    /// or [`Self::restore_from_kamf`].
    ///
    /// # Errors
    ///
    /// [`Error::SecurityRefused`] if `integrity` is `Null` and `ciphering` is
    /// not.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Direction, NasCount};
    ///
    /// // After the authentication: each direction starts at NAS COUNT 0
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let count = amf.nas_count(Direction::Downlink, NasConnection::ThreeGpp);
    /// assert_eq!(count, Some(NasCount::ZERO));
    ///
    /// // The null integrity algorithm goes with the null cipher alone
    /// let refused = SecurityContext::from_fresh_kamf(&kamf, Algorithm::Null, nea);
    /// assert!(refused.is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_fresh_kamf(
        kamf: &KAmf,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<Self> {
        let core = Core::derived(integrity, ciphering, |integrity, ciphering| Keys {
            integrity: derive_knas_int(kamf, integrity),
            ciphering: derive_knas_enc(kamf, ciphering),
        })?;
        Ok(Self { core })
    }

    /// Returns the integrity algorithm.
    pub fn integrity_algorithm(&self) -> Algorithm {
        self.core.integrity
    }

    /// Returns the ciphering algorithm.
    pub fn ciphering_algorithm(&self) -> Algorithm {
        self.core.ciphering
    }

    /// Returns both algorithms, as the IE of a SECURITY MODE COMMAND.
    pub fn selected_algorithms(&self) -> SecurityAlgorithms {
        SecurityAlgorithms::from_algorithms(self.core.ciphering, self.core.integrity)
    }

    /// Returns the next NAS COUNT of a direction and access.
    ///
    /// It is the next COUNT to send, or the lowest COUNT to accept. It is
    /// `None` when every COUNT was used. The context then protects and accepts
    /// no more messages in this direction.
    pub fn nas_count(&self, direction: Direction, connection: NasConnection) -> Option<NasCount> {
        self.core.count(direction, connection).get()
    }

    /// Sets the next NAS COUNT of a direction and access. `None` says that
    /// every COUNT was used.
    ///
    /// Never reuse a COUNT under the same keys. After a restart, use
    /// [`Self::restore_from_kamf`] with all saved COUNTs.
    ///
    /// The keys and the other COUNTs do not change. Messages with a lower COUNT
    /// are replays from now on.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Direction, NasCount};
    ///
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, Algorithm::Aes, Algorithm::Aes)?;
    /// let (uplink, access) = (Direction::Uplink, NasConnection::ThreeGpp);
    /// ue.set_nas_count(uplink, access, Some(NasCount::new(7)?));
    /// assert_eq!(ue.nas_count(uplink, access), NasCount::new(7).ok());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn set_nas_count(
        &mut self,
        direction: Direction,
        connection: NasConnection,
        count: Option<NasCount>,
    ) {
        *self.core.count_mut(direction, connection) = NextCount::of(count);
    }

    /// Returns the size of the replay window. See [`Self::set_replay_window`].
    pub fn replay_window(&self) -> u8 {
        self.core.window()
    }

    /// Accepts messages that arrive out of order.
    ///
    /// By default, a message must have a higher COUNT than the messages before
    /// it. With a window of `size`, the context also accepts a COUNT that is up
    /// to `size` lower than the highest one, but each COUNT only once.
    ///
    /// A size of 0, the default, turns the window off. Messages from before it
    /// was turned on stay replays. A change of the size does not make a COUNT
    /// valid again.
    ///
    /// With NIA0 there is no replay protection, and the window has no effect.
    ///
    /// # Errors
    ///
    /// [`Error::SecurityRefused`] if `size` is more than
    /// [`MAX_REPLAY_WINDOW`](crate::MAX_REPLAY_WINDOW).
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Direction, NasCount};
    ///
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// ue.set_replay_window(32)?;
    ///
    /// // Two messages, of COUNT 0 and 1, which come in the other order
    /// let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let access = NasConnection::ThreeGpp;
    /// let first = amf.protect(&status, header, Direction::Downlink, access)?;
    /// let second = amf.protect(&status, header, Direction::Downlink, access)?;
    /// assert_eq!(ue.unprotect(&second, Direction::Downlink, access)?.count.get(), 1);
    /// assert_eq!(ue.unprotect(&first, Direction::Downlink, access)?.count.get(), 0);
    ///
    /// // Each once, and the next COUNT is the one after the highest
    /// assert!(ue.unprotect(&first, Direction::Downlink, access).is_err());
    /// let next = ue.nas_count(Direction::Downlink, access);
    /// assert_eq!(next, Some(NasCount::new(2)?));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn set_replay_window(&mut self, size: u8) -> Result<()> {
        self.core.set_window(size)
    }

    /// Creates a context from a KAMF that was used before, and its next COUNTs.
    ///
    /// Each access takes its uplink COUNT, then its downlink COUNT, as
    /// [`Self::nas_count`] returned them. `None` is a direction whose COUNTs
    /// were all used.
    ///
    /// TS 24.501 §4.4.3.1 stores the highest COUNT that was received. If your
    /// COUNTs come from another program, add one to those of the receiving
    /// direction.
    ///
    /// Give the algorithms in use when you saved the COUNTs. If the context ever
    /// used NIA0, its COUNTs may have wrapped: use NIA0 here, or get a new KAMF
    /// from an authentication.
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_fresh_kamf`].
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Direction, NasCount};
    ///
    /// // The next uplink and downlink COUNTs of 3GPP access, as `nas_count` gave
    /// // them before a restart
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let three_gpp = (Some(NasCount::new(2)?), Some(NasCount::new(3)?));
    /// let amf = SecurityContext::restore_from_kamf(&kamf, nia, nea, three_gpp, (None, None));
    /// let next = amf?.nas_count(Direction::Downlink, NasConnection::ThreeGpp);
    /// assert_eq!(next, Some(NasCount::new(3)?));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn restore_from_kamf(
        kamf: &KAmf,
        integrity: Algorithm,
        ciphering: Algorithm,
        three_gpp_counts: (Option<NasCount>, Option<NasCount>),
        non_3gpp_counts: (Option<NasCount>, Option<NasCount>),
    ) -> Result<Self> {
        let mut context = Self::from_fresh_kamf(kamf, integrity, ciphering)?;
        for (connection, (uplink, downlink)) in [
            (NasConnection::ThreeGpp, three_gpp_counts),
            (NasConnection::Non3Gpp, non_3gpp_counts),
        ] {
            *context.core.count_mut(Direction::Uplink, connection) = NextCount::of(uplink);
            *context.core.count_mut(Direction::Downlink, connection) = NextCount::of(downlink);
        }
        context.core.mark_restored();
        Ok(context)
    }

    /// Derives the NAS keys of other algorithms from the same KAMF. The COUNTs
    /// do not change.
    ///
    /// # Errors
    ///
    /// - [`Error::SecurityRefused`] if `integrity` is `Null` and `ciphering` is
    ///   not.
    /// - [`Error::NasCountExhausted`] when leaving NIA0 after a COUNT
    ///   wrapped or the context was restored with NIA0. Authenticate again
    ///   before selecting a non-null integrity algorithm.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::Direction;
    ///
    /// // Both ends protect with 128-NIA2 and 128-NEA2
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia2, nea2) = (Algorithm::Aes, Algorithm::Aes);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia2, nea2)?;
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia2, nea2)?;
    /// let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let access = NasConnection::ThreeGpp;
    /// let first = amf.protect(&status, header, Direction::Downlink, access)?;
    /// ue.unprotect(&first, Direction::Downlink, access)?;
    ///
    /// // A SECURITY MODE COMMAND selects 128-NIA1 and 128-NEA3: each end takes
    /// // the keys of the new algorithms, and its NAS COUNTs go on
    /// let (nia1, nea3) = (Algorithm::Snow3g, Algorithm::Zuc);
    /// amf.reselect_algorithms(&kamf, nia1, nea3)?;
    /// ue.reselect_algorithms(&kamf, nia1, nea3)?;
    /// let second = amf.protect(&status, header, Direction::Downlink, access)?;
    /// let received = ue.unprotect(&second, Direction::Downlink, access)?;
    /// assert_eq!((received.message, received.count.get()), (status, 1));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn reselect_algorithms(
        &mut self,
        kamf: &KAmf,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<()> {
        // A key that is replaced is wiped as it is dropped.
        let derive = |integrity, ciphering| Keys {
            integrity: derive_knas_int(kamf, integrity),
            ciphering: derive_knas_enc(kamf, ciphering),
        };
        self.core.reselect(integrity, ciphering, derive)
    }

    /// Derives the 5G context of a UE that moves from 4G in idle mode.
    ///
    /// `tau_ul_nas_count` is the 4G uplink COUNT of the TRACKING AREA UPDATE
    /// REQUEST that the REGISTRATION REQUEST of the UE contains. Every COUNT of
    /// the new context starts at zero.
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_fresh_kamf`].
    pub fn from_mapped_kamf_idle(
        kasme: &KAsme,
        tau_ul_nas_count: NasCount,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<Self> {
        oxirush_security::wiped(|| {
            let kamf = derive_mapped_kamf_idle(kasme, tau_ul_nas_count);
            Self::from_fresh_kamf(&kamf, integrity, ciphering)
        })
    }

    /// Derives the 5G context of a UE that is handed over from 4G. `nh` is the
    /// NH of the handover. Every COUNT of the new context starts at zero.
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_fresh_kamf`].
    pub fn from_mapped_kamf_handover(
        kasme: &KAsme,
        nh: &Nh,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<Self> {
        oxirush_security::wiped(|| {
            let kamf = derive_mapped_kamf_handover(kasme, nh);
            Self::from_fresh_kamf(&kamf, integrity, ciphering)
        })
    }

    /// Encodes a message, ciphers it if `sht` is a type that ciphers, and adds
    /// the security header with the MAC.
    ///
    /// The COUNT of the direction advances by one.
    ///
    /// # Errors
    ///
    /// The COUNT does not advance after an error. Such errors are:
    ///
    /// - [`Error::EncodingError`]: the message does not encode, or the header
    ///   type or the direction does not allow it.
    /// - [`Error::SecurityRefused`]: the header type is that of a plain
    ///   message.
    /// - [`Error::NasCountExhausted`]: every COUNT of the direction was used.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::Direction;
    ///
    /// // The two ends of a link, with the same KAMF and the same algorithms
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    ///
    /// // A REGISTRATION ACCEPT, integrity protected and ciphered
    /// let result = RegistrationResult::from(RegistrationResultValue::ThreeGppAccess);
    /// let accept = Message::new_5gmm(RegistrationAccept::new(result));
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let access = NasConnection::ThreeGpp;
    /// let sent = amf.protect(&accept, header, Direction::Downlink, access)?;
    /// assert_eq!(sent[..2], [0x7e, 0x02]);
    /// assert_eq!(ue.unprotect(&sent, Direction::Downlink, access)?.message, accept);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn protect(
        &mut self,
        inner: &Message,
        sht: SecurityHeaderType,
        direction: Direction,
        connection: NasConnection,
    ) -> Result<Vec<u8>> {
        let mut out =
            Vec::with_capacity(PROTECTED_HEADER + crate::common::Encode::encoded_capacity(inner));
        self.protect_into(inner, sht, direction, connection, &mut out)?;
        Ok(out)
    }

    /// [`Self::protect`], at the end of `out`.
    ///
    /// Reuse `out` to save an allocation for each message. After an error,
    /// `out` is as it was before.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::Direction;
    ///
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    ///
    /// // One buffer for the downlink messages of a UE
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let access = NasConnection::ThreeGpp;
    /// let mut buffer = Vec::with_capacity(1500);
    /// for cause in [GmmCauseValue::Congestion, GmmCauseValue::PlmnNotAllowed] {
    ///     buffer.clear();
    ///     let status = Message::new_5gmm(GmmStatus::new(GmmCause::from(cause)));
    ///     amf.protect_into(&status, header, Direction::Downlink, access, &mut buffer)?;
    ///     assert_eq!(ue.unprotect(&buffer, Direction::Downlink, access)?.message, status);
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn protect_into(
        &mut self,
        inner: &Message,
        sht: SecurityHeaderType,
        direction: Direction,
        connection: NasConnection,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        check_protected(inner, sht, direction)?;
        let write = |out: &mut Vec<u8>| crate::Encode::encode_into(inner, out);
        self.protect_envelope(out, write, sht, direction, connection)
    }

    /// Protects an initial message of a UE that already has a security context
    /// (TS 24.501 §4.4.6).
    ///
    /// `message` is a complete, plain REGISTRATION REQUEST, DEREGISTRATION
    /// REQUEST, SERVICE REQUEST or CONTROL PLANE SERVICE REQUEST, without a NAS
    /// message container. The network must be able to read such a message
    /// before it knows the UE. So the UE sends a few cleartext IEs, and the
    /// complete message ciphered in a NAS message container.
    ///
    /// | Message | Is sent |
    /// |---------|---------|
    /// | Has cleartext IEs only | As it is |
    /// | CONTROL PLANE SERVICE REQUEST with only a CIoT small data container | With the value of the container ciphered |
    /// | CONTROL PLANE SERVICE REQUEST with other IEs | With these IEs in the container |
    /// | Any other | With the complete message in the container |
    ///
    /// [`Self::unprotect`] returns the complete message. To send every IE in
    /// clear, use [`Self::protect`] with
    /// [`SecurityHeaderType::IntegrityProtected`].
    ///
    /// # Errors
    ///
    /// The same as [`Self::protect`].
    ///
    /// ```rust
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::Direction;
    /// use oxirush_nas::identity::{Guami, Guti5g, Plmn};
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    ///
    /// // A mobility registration update with a requested NSSAI
    /// let guami = Guami::new(Plmn::new("208", "93")?, 1, 1, 0)?;
    /// let guti = Guti5g::new(guami, 0xc000_0001);
    /// let kind = RegistrationTypeValue::MobilityRegistrationUpdating;
    /// let nssai = Nssai::from_snssais(&[SNssai::from_sst_sd(1, None)])?;
    /// let request = RegistrationRequest::new(kind, KeySetIdentifierValue::Native(0), guti)
    ///     .with_requested_nssai(nssai);
    /// let request = Message::new_5gmm(request);
    /// let access = NasConnection::ThreeGpp;
    /// let sent = ue.protect_initial(&request, access)?;
    ///
    /// // On the way, the NSSAI is in no IE that is read without the key
    /// let on_the_way = Message::decode(&sent)?;
    /// let cleartext = on_the_way.innermost().body::<RegistrationRequest>()?;
    /// assert!(cleartext.requested_nssai.is_none() && cleartext.nas_message_container.is_some());
    ///
    /// // The AMF acts on the complete message
    /// let verified = amf.unprotect(&sent, Direction::Uplink, access)?;
    /// assert_eq!(verified.message, request);
    /// assert!(verified.sent.is_some());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn protect_initial(
        &mut self,
        message: &Message,
        connection: NasConnection,
    ) -> Result<Vec<u8>> {
        let Message::Gmm(header, complete) = message else {
            return Err(Error::EncodingError(
                "expected a plain 5GMM message as the initial NAS message".into(),
            ));
        };
        // The value is ciphered with the NAS COUNT that the message is then
        // sent with (TS 24.501 §4.4.3.4): the next one of the uplink.
        let count = self.core.count(Direction::Uplink, connection).to_send()?;
        let cipher = |octets: &mut [u8]| {
            (self.core).cipher(count, connection, Direction::Uplink, octets);
        };
        let sent = match initial_form(complete)? {
            InitialForm::Cleartext => complete.clone(),
            InitialForm::Contained(mut cleartext) => {
                let mut value = message.encode()?;
                // The container of a CONTROL PLANE SERVICE REQUEST has its
                // non-cleartext IEs alone, and that of the other three the
                // complete message
                if matches!(complete, GmmMessage::ControlPlaneServiceRequest(_)) {
                    value.drain(..CPSR_CLEARTEXT);
                }
                cipher(&mut value);
                contain(&mut cleartext, MessageContainer::new(value));
                cleartext
            }
            InitialForm::SmallData => {
                let mut sent = complete.clone();
                if let GmmMessage::ControlPlaneServiceRequest(request) = &mut sent
                    && let Some(container) = &mut request.ciot_small_data_container
                {
                    cipher(&mut container.value);
                }
                sent
            }
        };
        let sent = Message::Gmm(*header, sent);
        let integrity_protected = SecurityHeaderType::IntegrityProtected;
        self.protect(&sent, integrity_protected, Direction::Uplink, connection)
    }

    /// The complete initial message that `received` carries ciphered, and its
    /// octets. `None` if it carries none.
    fn initial(
        &self,
        received: &Message,
        plain: &[u8],
        sht: SecurityHeaderType,
        count: NasCount,
        connection: NasConnection,
    ) -> Result<Option<(Vec<u8>, OwnedMessage)>> {
        // The four messages that carry one are of a UE, and `received` was
        // checked against its direction.
        let (Message::Gmm(header, message), SecurityHeaderType::IntegrityProtected) =
            (received, sht)
        else {
            return Ok(None);
        };
        let decipher = |octets: &mut [u8]| {
            (self.core).cipher(count, connection, Direction::Uplink, octets);
        };
        let container = match message {
            GmmMessage::RegistrationRequest(request) => &request.nas_message_container,
            GmmMessage::DeregistrationRequestUeOriginating(request) => {
                &request.nas_message_container
            }
            GmmMessage::ServiceRequest(request) => &request.nas_message_container,
            // The AMF deciphers the CIoT small data container if the
            // message has one, and the NAS message container otherwise
            // (TS 24.501 §5.6.1.4.2).
            GmmMessage::ControlPlaneServiceRequest(request)
                if request.ciot_small_data_container.is_some() =>
            {
                let mut complete = request.as_ref().clone().into_owned();
                if let Some(container) = &mut complete.ciot_small_data_container {
                    decipher(&mut container.value);
                }
                let complete = Message::Gmm(
                    *header,
                    GmmMessage::ControlPlaneServiceRequest(Box::new(complete)),
                );
                let octets = complete.encode().map_err(|error| refused(error, plain))?;
                return Ok(Some((octets, complete)));
            }
            GmmMessage::ControlPlaneServiceRequest(request) => &request.nas_message_container,
            _ => return Ok(None),
        };
        let Some(container) = container else {
            return Ok(None);
        };
        let mut octets = container.value.to_vec();
        decipher(&mut octets);
        // The container of a CONTROL PLANE SERVICE REQUEST has its
        // non-cleartext IEs (§9.11.3.33), which the complete message has after
        // its cleartext IEs; one that begins with the discriminator of 5GMM
        // has the complete message, as that of the other three has
        if matches!(message, GmmMessage::ControlPlaneServiceRequest(_))
            && octets.first() != Some(&EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM)
        {
            let cleartext = plain.get(..CPSR_CLEARTEXT).unwrap_or(plain);
            octets = [cleartext, &octets].concat();
        }
        let complete = Message::decode_owned(&octets).map_err(|error| refused(error, &octets))?;
        // The container has the entire message that it is in.
        match &complete {
            Message::Gmm(_, inner) if inner.message_type() == message.message_type() => {
                Ok(Some((octets, complete)))
            }
            _ => Err(refused(
                Error::DecodingError(format!(
                    "expected a {:?} in its NAS message container, found another message",
                    message.message_type()
                )),
                &octets,
            )),
        }
    }

    /// Protects any octets, also those that are no valid message. It is for
    /// tests.
    ///
    /// The octets are not checked. A header type that announces a new context
    /// changes nothing in this context. The COUNT advances by one.
    ///
    /// # Errors
    ///
    /// - [`Error::SecurityRefused`]: `sht` is not one of the types 1 to 4.
    /// - [`Error::NasCountExhausted`]: every COUNT of the direction was used.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Direction, Error};
    ///
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    ///
    /// // A negative test: a 5GMM STATUS without its cause, which `protect`
    /// // would refuse, under a MAC that is right
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let cut = vec![0x7e, 0x00, 0x64];
    /// let access = NasConnection::ThreeGpp;
    /// let octets = amf.protect_opaque_payload(cut, header, Direction::Downlink, access)?;
    ///
    /// // The MAC is right, and the UE refuses the message. The error has the
    /// // plain octets, so that the UE can answer
    /// let refused = ue.unprotect(&octets, Direction::Downlink, access).unwrap_err();
    /// assert!(matches!(
    ///     refused,
    ///     Error::AuthenticMessageRefused { plain, .. } if plain[..] == [0x7e, 0x00, 0x64]
    /// ));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn protect_opaque_payload(
        &mut self,
        inner_bytes: Vec<u8>,
        sht: SecurityHeaderType,
        direction: Direction,
        connection: NasConnection,
    ) -> Result<Vec<u8>> {
        if !matches!(
            sht,
            SecurityHeaderType::IntegrityProtected
                | SecurityHeaderType::IntegrityProtectedAndCiphered
                | SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext
                | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
        ) {
            return Err(Error::SecurityRefused(format!(
                "expected the security header type of a protected message, found {sht:?}"
            )));
        }
        let mut out = Vec::with_capacity(PROTECTED_HEADER + inner_bytes.len());
        let write = |out: &mut Vec<u8>| {
            out.extend_from_slice(&inner_bytes);
            Ok(())
        };
        self.protect_envelope(&mut out, write, sht, direction, connection)?;
        Ok(out)
    }

    /// The message under its security header, ciphered if the header type says
    /// so.
    fn protect_envelope(
        &mut self,
        out: &mut Vec<u8>,
        write: impl FnOnce(&mut Vec<u8>) -> Result<()>,
        sht: SecurityHeaderType,
        direction: Direction,
        connection: NasConnection,
    ) -> Result<()> {
        let ciphers = matches!(
            sht,
            SecurityHeaderType::IntegrityProtectedAndCiphered
                | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
        );
        let header = [EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM, sht as u8];
        let cipher = |core: &Core<FiveGs>, count, payload: &mut [u8]| {
            if ciphers {
                core.cipher(count, connection, direction, payload);
            }
            Ok(())
        };
        (self.core).seal(out, &header, write, direction, connection, cipher)
    }

    /// Verifies the MAC of a received message, deciphers it and decodes it.
    ///
    /// The COUNT of the direction advances if the MAC is right, even if the
    /// message is then refused.
    ///
    /// A UE that already has a security context sends its first message with
    /// few IEs in clear, and the complete message ciphered in a container
    /// ([`Self::protect_initial`]). `unprotect` returns the complete message,
    /// and the message as it came in [`Verified::sent`].
    ///
    /// With NIA0, no MAC is checked and no message is a replay.
    ///
    /// The first example shows how a UE verifies a SECURITY MODE COMMAND.
    ///
    /// # Errors
    ///
    /// - [`Error::IntegrityCheckFailed`]: the MAC is wrong, or the message is a
    ///   replay. [`Message::decode`] still reads a message that is not
    ///   ciphered. TS 24.501 §4.4.4.3 lists the messages that a receiver
    ///   processes in that case.
    /// - [`Error::AuthenticMessageRefused`]: the MAC is right, but the message
    ///   does not decode or is not allowed. [`Message::answer_to_refused`]
    ///   returns the answer.
    /// - [`Error::NasCountExhausted`]: every COUNT of the direction was used, or
    ///   the sequence number needs a COUNT above the last one. The MAC was not
    ///   checked, so a forged message can also cause this error.
    /// - [`Error::DecodingError`], [`Error::UnknownProtocolDiscriminator`] and
    ///   [`Error::ReservedSecurityHeaderType`]: this is no protected 5GMM
    ///   message.
    ///
    /// If the container of an initial message has another message than the one
    /// around it, the message is refused too. The AMF then asks for it again in
    /// the SECURITY MODE COMMAND (§5.4.2.2).
    ///
    /// # Examples
    ///
    /// The SECURITY MODE COMMAND contains the algorithms that the context of
    /// the UE needs. It is not ciphered, so the UE reads them first:
    ///
    /// ```
    /// use oxirush_nas::Direction;
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // The AMF selects the algorithms and sends the command
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let ngksi = KeySetIdentifierValue::Native(0);
    /// let capability = UeSecurityCapability::new(vec![0xe0, 0x60]);
    /// let command = SecurityModeCommand::new(amf.selected_algorithms(), ngksi, capability.clone());
    /// let command = Message::new_5gmm(command);
    /// let header = SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext;
    /// let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
    /// let received = amf.protect(&command, header, downlink, access)?;
    ///
    /// // The UE reads the algorithms in the command, which it cannot trust yet
    /// let unverified = Message::decode(&received)?;
    /// let read = unverified.innermost().body::<SecurityModeCommand>()?;
    /// let algorithms = &read.selected_nas_security_algorithms;
    /// // A reserved algorithm is an error
    /// let (nia, nea) = (algorithms.integrity()?, algorithms.ciphering()?);
    ///
    /// // It creates its context with them, and verifies the command
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let verified = ue.unprotect(&received, downlink, access)?;
    /// assert_eq!(verified.message, command);
    ///
    /// // The command repeats the capability that the UE sent: another one is an attack
    /// assert_eq!(read.replayed_ue_security_capabilities, capability);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// If the KAMF was used before, the UE creates the context with
    /// [`Self::restore_from_kamf`] and its COUNTs. After NIA0, it needs a new KAMF.
    ///
    /// A replay and a forged message are refused:
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Direction, NasCount};
    ///
    /// // The two ends of a link, with the same KAMF and the same algorithms
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    ///
    /// // A 5GMM STATUS, then the same octets again: a replay
    /// let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let access = NasConnection::ThreeGpp;
    /// let sent = ue.protect(&status, header, Direction::Uplink, access)?;
    /// let verified = amf.unprotect(&sent, Direction::Uplink, access)?;
    /// assert_eq!(verified.message, status);
    /// assert_eq!(verified.count, NasCount::ZERO);
    /// assert!(amf.unprotect(&sent, Direction::Uplink, access).is_err());
    ///
    /// // A changed octet fails the MAC
    /// let mut forged = ue.protect(&status, header, Direction::Uplink, access)?;
    /// forged[7] ^= 1;
    /// assert!(amf.unprotect(&forged, Direction::Uplink, access).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn unprotect(
        &mut self,
        data: &[u8],
        direction: Direction,
        connection: NasConnection,
    ) -> Result<Verified<OwnedMessage>> {
        let (sht, count) = self.verify(data, direction, connection)?;
        let mut plain = data[PROTECTED_HEADER..].to_vec();
        self.decipher(&mut plain, sht, count, direction, connection);
        let message = received(&plain, sht, direction, Message::decode_owned)?;
        let (message, sent, plain) = match self.initial(&message, &plain, sht, count, connection)? {
            Some((octets, complete)) => (complete, Some(message), octets),
            None => (message, None, plain),
        };
        Ok(Verified {
            message,
            security_header_type: sht,
            count,
            sent,
            plain,
        })
    }

    /// [`Self::unprotect`] in the buffer of the received message.
    ///
    /// `data` is deciphered in place, and the message borrows from it. The
    /// complete form of an initial message is a copy. After an error, `data`
    /// may be deciphered.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::Direction;
    ///
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let access = NasConnection::ThreeGpp;
    /// let mut buffer = ue.protect(&status, header, Direction::Uplink, access)?;
    ///
    /// let verified = amf.unprotect_in_place(&mut buffer, Direction::Uplink, access)?;
    /// assert_eq!(verified.message, status);
    /// assert_eq!(verified.plain, [0x7e, 0x00, 0x64, 0x16]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn unprotect_in_place<'a>(
        &mut self,
        data: &'a mut [u8],
        direction: Direction,
        connection: NasConnection,
    ) -> Result<Verified<Message<'a>, Octets<'a>>> {
        let (sht, count) = self.verify(data, direction, connection)?;
        let plain = &mut data[PROTECTED_HEADER..];
        self.decipher(plain, sht, count, direction, connection);
        let plain = &*plain;
        let message = received(plain, sht, direction, Message::decode)?;
        let (message, sent, plain) = match self.initial(&message, plain, sht, count, connection)? {
            Some((octets, complete)) => (complete, Some(message), octets.into()),
            None => (message, None, plain.into()),
        };
        Ok(Verified {
            message,
            security_header_type: sht,
            count,
            sent,
            plain,
        })
    }

    /// [`Self::unprotect`] that returns the plain octets of the message.
    ///
    /// The checks and the errors are the same.
    pub fn unprotect_raw(
        &mut self,
        data: &[u8],
        direction: Direction,
        connection: NasConnection,
    ) -> Result<Verified<Vec<u8>, ()>> {
        let (sht, count) = self.verify(data, direction, connection)?;
        let mut plain = data[PROTECTED_HEADER..].to_vec();
        self.decipher(&mut plain, sht, count, direction, connection);
        let message = received(&plain, sht, direction, Message::decode)?;
        let (message, sent) = match self.initial(&message, &plain, sht, count, connection)? {
            Some((octets, _)) => (octets, Some(plain)),
            None => (plain, None),
        };
        Ok(Verified {
            plain: (),
            message,
            security_header_type: sht,
            count,
            sent,
        })
    }

    /// Checks the MAC of `data` and uses its COUNT. Returns the security header
    /// type and the COUNT.
    fn verify(
        &mut self,
        data: &[u8],
        direction: Direction,
        connection: NasConnection,
    ) -> Result<(SecurityHeaderType, NasCount)> {
        match data.first() {
            None | Some(&EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM) => {}
            Some(&EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM) => {
                return Err(Error::DecodingError(
                    "expected a protected message, found a plain 5GSM message".into(),
                ));
            }
            Some(&other) => return Err(Error::UnknownProtocolDiscriminator(other)),
        }
        let short = || crate::common::short_header(PROTECTED_HEADER, data.len());

        // Bits 8-5 of octet 2 are a spare half octet (Figure 9.1.1-2). The type comes
        // before the length: some plain messages are shorter than the header.
        let sht = SecurityHeaderType::try_from(data.get(1).ok_or_else(short)? & 0x0f)?;

        if sht == SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected {
            return Err(Error::DecodingError(
                "expected a protected message, found a plain one".into(),
            ));
        }

        if data.len() < PROTECTED_HEADER {
            return Err(short());
        }
        if data.len() == PROTECTED_HEADER {
            return Err(Error::DecodingError(
                "expected a message after the security header, found none".into(),
            ));
        }

        // TS 24.501 §4.4.3.3 commits the received NAS COUNT after successful
        // integrity verification. Inner syntax, header-pairing, and direction
        // checks must not make an authenticated COUNT reusable.
        let count = self.core.open(data, 2, direction, connection)?;

        Ok((sht, count))
    }

    /// Deciphers `plain` if the security header type `sht` says that it is
    /// ciphered.
    fn decipher(
        &self,
        plain: &mut [u8],
        sht: SecurityHeaderType,
        count: NasCount,
        direction: Direction,
        connection: NasConnection,
    ) {
        if matches!(
            sht,
            SecurityHeaderType::IntegrityProtectedAndCiphered
                | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
        ) {
            self.core.cipher(count, connection, direction, plain);
        }
    }

    /// Protects a plain ATTACH REQUEST or TRACKING AREA UPDATE REQUEST of 4G
    /// with this context, for a UE that moves from 5G to 4G (TS 33.501 §8.5.2).
    ///
    /// Returns the protected message and its COUNT, the input of the 4G keys.
    /// The uplink COUNT of 3GPP access advances by one.
    ///
    /// # Errors
    ///
    /// - [`Error::EncodingError`]: `eps_plain` is not one of these two messages.
    /// - [`Error::NasCountExhausted`]: every uplink COUNT was used.
    pub fn protect_eps_message(&mut self, eps_plain: &[u8]) -> Result<(Vec<u8>, NasCount)> {
        check_eps_mobility_request(eps_plain)?;
        let (uplink, three_gpp) = (Direction::Uplink, NasConnection::ThreeGpp);
        let count = self.core.count(uplink, three_gpp).to_send()?;
        // The EPS security header: SHT 0001 and the EMM discriminator, then
        // the code and the sequence number
        let mut out = Vec::with_capacity(6 + eps_plain.len());
        let write = |out: &mut Vec<u8>| {
            out.extend_from_slice(eps_plain);
            Ok(())
        };
        let plain = |_: &_, _, _: &mut [u8]| Ok(());
        (self.core).seal(&mut out, &[0x17], write, uplink, three_gpp, plain)?;
        Ok((out, count))
    }

    /// Verifies a message of [`Self::protect_eps_message`], in the AMF.
    ///
    /// Returns the plain message and its COUNT, the input of the 4G keys. The
    /// uplink COUNT of 3GPP access advances.
    ///
    /// # Errors
    ///
    /// The same as [`Self::unprotect`], and [`Error::MessageTooShort`] for fewer
    /// than 6 octets.
    pub fn unprotect_eps_message(&mut self, pdu: &[u8]) -> Result<(Vec<u8>, NasCount)> {
        let [first, _, _, _, _, _, plain @ ..] = pdu else {
            return Err(Error::MessageTooShort);
        };
        if *first != 0x17 {
            return Err(Error::DecodingError(
                "expected an EPS message with the security header type \"integrity protected\""
                    .into(),
            ));
        }
        let (uplink, three_gpp) = (Direction::Uplink, NasConnection::ThreeGpp);
        let count = self.core.open(pdu, 1, uplink, three_gpp)?;
        check_eps_mobility_request(plain).map_err(|error| refused_received(error, plain))?;
        Ok((plain.to_vec(), count))
    }
}

/// The NAS transparent containers of a handover: within 5G, and between 5G and
/// 4G. The UE receives them in the handover command. Each uses a downlink COUNT
/// of 3GPP access.
impl SecurityContext {
    /// Creates the container of a handover within 5G, in the target AMF. This
    /// context is the one that the UE takes with the handover.
    ///
    /// - With a new KAMF, this context is the one of KAMF', from
    ///   [`Self::from_fresh_kamf`]. `derived_at` is the COUNT that KAMF' was
    ///   derived with.
    /// - With the same KAMF and other algorithms, this context is the one of
    ///   [`Self::reselect_algorithms`], and `derived_at` is `None`.
    ///
    /// `ngksi` is the ngKSI that the UE has: the handover does not change it. The
    /// downlink COUNT of this context advances by one.
    ///
    /// # Errors
    ///
    /// [`Error::NasCountExhausted`] if every downlink COUNT was used.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Direction, NasCount};
    /// use oxirush_security::nas_5gs::derive_kamf_prime_handover;
    ///
    /// // The context of the source AMF and of the UE, whose next downlink COUNT is 4
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let count = NasCount::new(4)?;
    /// let counts = (Some(NasCount::ZERO), Some(count));
    /// let ue = SecurityContext::restore_from_kamf(&kamf, nia, nea, counts, counts)?;
    ///
    /// // The target AMF has a new KAMF
    /// let new_kamf = derive_kamf_prime_handover(&kamf, count);
    /// let mut amf = SecurityContext::from_fresh_kamf(&new_kamf, nia, nea)?;
    /// let ngksi = KeySetIdentifierValue::Native(1).into();
    /// let container = amf.n1_to_n1_container(Some(count), ngksi)?;
    ///
    /// // The UE derives the same, and keeps its old context after an error
    /// let (ue, ue_kamf) = ue.verify_n1_to_n1_container(&kamf, &container)?;
    /// assert_eq!(ue_kamf.as_octets(), new_kamf.as_octets());
    /// let next = |context: &SecurityContext| {
    ///     context.nas_count(Direction::Downlink, NasConnection::ThreeGpp)
    /// };
    /// assert_eq!((next(&amf), next(&ue)), (NasCount::new(1).ok(), NasCount::new(1).ok()));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn n1_to_n1_container(
        &mut self,
        derived_at: Option<NasCount>,
        ngksi: KeySetIdentifier,
    ) -> Result<OwnedIntraN1ModeNasTransparentContainer> {
        let (downlink, three_gpp) = (Direction::Downlink, NasConnection::ThreeGpp);
        let count = self.core.count(downlink, three_gpp).to_send()?;
        let mut container = IntraN1ModeNasTransparentContainer::from_fields(
            0,
            self.selected_algorithms(),
            derived_at.is_some(),
            ngksi,
            derived_at.unwrap_or(count).sequence_number(),
        );
        let code = self.container_code(&container.value[4..]);
        container.set_message_authentication_code(code);
        self.core.advance(downlink, three_gpp, count);
        Ok(container)
    }

    /// Verifies the container of a handover within 5G, in the UE.
    ///
    /// `kamf` is the KAMF of this context. Returns the context to go on with and
    /// its KAMF. If the container says that the AMF has a new KAMF, they are the
    /// context of KAMF', with the uplink COUNTs at zero. Else they are this
    /// context with the algorithms of the container, and its KAMF.
    ///
    /// This context does not change. Keep it after an error. Compare the ngKSI of
    /// the container with yours before.
    ///
    /// A UE must not use the same container twice. If the KAMF is the same, a
    /// repeated container looks like one that is 256 COUNTs later, because it has
    /// only 8 bits of the COUNT. The MAC does not show the difference.
    ///
    /// # Errors
    ///
    /// - [`Error::BufferTooShort`]: the container has fewer than 7 octets.
    /// - [`Error::SecurityRefused`]: the container selects NIA0, and this context
    ///   has another integrity algorithm.
    /// - [`Error::DecodingError`]: the container selects a reserved algorithm.
    /// - [`Error::IntegrityCheckFailed`]: the MAC is wrong. With a new KAMF, so
    ///   is the MAC of a container that came before.
    /// - [`Error::NasCountExhausted`]: every downlink COUNT was used.
    pub fn verify_n1_to_n1_container(
        &self,
        kamf: &KAmf,
        container: &IntraN1ModeNasTransparentContainer,
    ) -> Result<(Self, KAmf)> {
        let (downlink, three_gpp) = (Direction::Downlink, NasConnection::ThreeGpp);
        let [a, b, c, d, algorithms, _, number, ..] = container.value[..] else {
            return Err(Error::BufferTooShort);
        };
        let selected = SecurityAlgorithms::new(algorithms);
        let (integrity, ciphering) = (selected.integrity()?, selected.ciphering()?);
        if integrity == Algorithm::Null && self.core.integrity != Algorithm::Null {
            return Err(Error::SecurityRefused(format!(
                "invalid algorithms: expected an integrity algorithm other than NIA0, as the \
                 context has NIA{}",
                u8::from(self.core.integrity)
            )));
        }
        let wraps = self.core.wraps();
        let count = (self.core.count(downlink, three_gpp)).received(number, 8, wraps)?;
        let (mut context, kamf, count) = oxirush_security::wiped(|| {
            if container.k_amf_change_flag() == Some(true) {
                let kamf = derive_kamf_prime_handover(kamf, count);
                let mut context = Self::from_fresh_kamf(&kamf, integrity, ciphering)?;
                context.set_replay_window(self.replay_window())?;
                Ok((context, kamf, NasCount::ZERO))
            } else {
                let core = self.core.clone();
                let mut context = Self { core };
                context.reselect_algorithms(kamf, integrity, ciphering)?;
                Ok::<_, Error>((context, kamf.clone(), count))
            }
        })?;
        let code = context.container_code(&container.value[4..]);
        context.core.check(&[a, b, c, d], &code.to_be_bytes())?;
        context.core.advance(downlink, three_gpp, count);
        Ok((context, kamf))
    }

    /// Creates the container of a handover from 5G to 4G, in the AMF.
    ///
    /// Also returns the COUNT to derive KASME' with, with
    /// `derive_mapped_kasme_handover` of oxirush-security. The downlink COUNT
    /// advances by one.
    ///
    /// # Errors
    ///
    /// [`Error::NasCountExhausted`] if every downlink COUNT was used.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Direction, NasCount};
    ///
    /// let kamf = KAmf::new(&[0x11; 32]);
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    /// let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea)?;
    ///
    /// // The AMF derives KASME' with the COUNT of the container, and the UE
    /// // finds the same COUNT from its sequence number
    /// let (container, count) = amf.n1_to_s1_container()?;
    /// assert_eq!((container.sequence_number(), count), (0, NasCount::ZERO));
    /// assert_eq!(ue.verify_n1_to_s1_container(&container), Ok(count));
    /// let next = amf.nas_count(Direction::Downlink, NasConnection::ThreeGpp);
    /// assert_eq!(next, Some(NasCount::new(1)?));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn n1_to_s1_container(
        &mut self,
    ) -> Result<(N1ModeToS1ModeNasTransparentContainer, NasCount)> {
        let (downlink, three_gpp) = (Direction::Downlink, NasConnection::ThreeGpp);
        let count = self.core.count(downlink, three_gpp).to_send()?;
        self.core.advance(downlink, three_gpp, count);
        let number = count.sequence_number();
        let container = N1ModeToS1ModeNasTransparentContainer::from_sequence_number(number);
        Ok((container, count))
    }

    /// Reads the container of a handover from 5G to 4G, in the UE.
    ///
    /// Returns the downlink COUNT to derive KASME' with. The next downlink
    /// COUNT is the one after it. The container has no MAC.
    ///
    /// # Errors
    ///
    /// [`Error::NasCountExhausted`] if the COUNT is above the last one.
    pub fn verify_n1_to_s1_container(
        &mut self,
        container: &N1ModeToS1ModeNasTransparentContainer,
    ) -> Result<NasCount> {
        let (downlink, three_gpp) = (Direction::Downlink, NasConnection::ThreeGpp);
        let number = container.sequence_number();
        let wraps = self.core.wraps();
        let count = (self.core.count(downlink, three_gpp)).received(number, 8, wraps)?;
        self.core.advance(downlink, three_gpp, count);
        Ok(count)
    }

    /// Creates the container of a handover from 4G to 5G, in the AMF. This
    /// context is the one that the AMF derived for the handover.
    ///
    /// `ncc` is the NCC of the NH that the context was derived from. `ngksi` is
    /// the mapped ngKSI of the context. The downlink COUNT of 3GPP access
    /// advances by one.
    ///
    /// # Errors
    ///
    /// - [`Error::EncodingError`]: `ncc` is above 7.
    /// - [`Error::NasCountExhausted`]: every downlink COUNT was used.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::nas_eps::{KAsme, Nh};
    ///
    /// // The KASME and the NH that the MME gives, from which the AMF and the
    /// // UE derive the same mapped context
    /// let (kasme, nh) = (KAsme::new(&[0x11; 32]), Nh::new(&[0x22; 32]));
    /// let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut amf = SecurityContext::from_mapped_kamf_handover(&kasme, &nh, nia, nea)?;
    /// let ngksi = KeySetIdentifierValue::Mapped(1).into();
    /// let container = amf.s1_to_n1_container(2, ngksi)?;
    ///
    /// // The UE derives its context with the algorithms of the container
    /// let algorithms = container.security_algorithms().ok_or("the container is cut short")?;
    /// let (nia, nea) = (algorithms.integrity()?, algorithms.ciphering()?);
    /// let mut ue = SecurityContext::from_mapped_kamf_handover(&kasme, &nh, nia, nea)?;
    /// ue.verify_s1_to_n1_container(&container)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn s1_to_n1_container(
        &mut self,
        ncc: u8,
        ngksi: KeySetIdentifier,
    ) -> Result<OwnedS1ModeToN1ModeNasTransparentContainer> {
        let (downlink, three_gpp) = (Direction::Downlink, NasConnection::ThreeGpp);
        let count = self.core.count(downlink, three_gpp).to_send()?;
        let algorithms = self.selected_algorithms();
        let mut container =
            S1ModeToN1ModeNasTransparentContainer::from_fields(0, algorithms, ncc, ngksi)?;
        let code = self.container_code(&container.value[4..]);
        container.set_message_authentication_code(code);
        self.core.advance(downlink, three_gpp, count);
        Ok(container)
    }

    /// Verifies the container of a handover from 4G to 5G, in the UE.
    ///
    /// This context is the one that the UE derived with the NCC and the
    /// algorithms of the container. The downlink COUNT of 3GPP access advances
    /// by one.
    ///
    /// # Errors
    ///
    /// The context does not change after an error.
    ///
    /// - [`Error::BufferTooShort`]: the container has fewer than 8 octets.
    /// - [`Error::SecurityRefused`]: the algorithms are not those of the
    ///   context.
    /// - [`Error::IntegrityCheckFailed`]: the MAC is wrong.
    /// - [`Error::NasCountExhausted`]: every downlink COUNT was used.
    pub fn verify_s1_to_n1_container(
        &mut self,
        container: &S1ModeToN1ModeNasTransparentContainer,
    ) -> Result<()> {
        let (downlink, three_gpp) = (Direction::Downlink, NasConnection::ThreeGpp);
        let [a, b, c, d, algorithms, _, _, _, ..] = container.value[..] else {
            return Err(Error::BufferTooShort);
        };
        let selected = SecurityAlgorithms::new(algorithms);
        let codes = (selected.ciphering_raw(), selected.integrity_raw());
        let (nea, nia) = (self.core.ciphering, self.core.integrity);
        if codes != (u8::from(nea), u8::from(nia)) {
            return Err(Error::SecurityRefused(format!(
                "invalid algorithms: expected NEA{} and NIA{} of the context, found NEA{} and \
                 NIA{}",
                u8::from(nea),
                u8::from(nia),
                codes.0,
                codes.1
            )));
        }
        let count = self.core.count(downlink, three_gpp).to_send()?;
        let code = self.container_code(&container.value[4..]);
        self.core.check(&[a, b, c, d], &code.to_be_bytes())?;
        self.core.advance(downlink, three_gpp, count);
        Ok(())
    }

    /// The MAC of a NAS transparent container, from octet 7 on (TS 33.501
    /// §6.9.2.3.3).
    fn container_code(&self, octets: &[u8]) -> u32 {
        (self.core).mac(
            u32::MAX,
            NasConnection::ThreeGpp,
            Direction::Downlink,
            octets,
        )
    }
}

/// Checks that `eps_plain` is a plain ATTACH REQUEST or TRACKING AREA UPDATE
/// REQUEST.
fn check_eps_mobility_request(eps_plain: &[u8]) -> Result<()> {
    if matches!(eps_plain, [0x07, 0x41 | 0x48, ..]) {
        Ok(())
    } else {
        Err(Error::EncodingError(
            "expected a plain ATTACH REQUEST or TRACKING AREA UPDATE REQUEST for the 5G NAS \
             security context"
                .into(),
        ))
    }
}

#[cfg(test)]
impl SecurityContext {
    /// The next COUNT of a direction of an access, as the context keeps it.
    fn count_ref(&self, direction: Direction, connection: NasConnection) -> NextCount {
        self.core.count(direction, connection)
    }

    /// The next COUNT of a direction of an access, to set it.
    fn count_mut(&mut self, direction: Direction, connection: NasConnection) -> &mut NextCount {
        self.core.count_mut(direction, connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxirush_security::nas_5gs::{nas_cipher, nas_mac};
    use oxirush_utils::identity::Algorithm;
    use oxirush_utils::identity::{PduSessionId, Pti};

    /// A NAS COUNT of a message.
    fn count(count: u32) -> NasCount {
        NasCount::new(count).unwrap()
    }

    /// `protect_into` appends what `protect` returns. A message that does not
    /// encode leaves the buffer as it was and takes no COUNT.
    #[test]
    fn protect_into_appends_the_message_or_leaves_the_buffer_and_the_count() {
        let mut context = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x11; 16]),
            &KNasEnc::new(&[0x22; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        let cause = crate::nas_5gs::GmmCause::from(crate::nas_5gs::GmmCauseValue::Congestion);
        let message = Message::new_5gmm(crate::nas_5gs::GmmStatus::new(cause));
        let expected = (context.clone()).protect(&message, sht, downlink, access);
        let mut buffer = vec![1, 2, 3];
        (context.protect_into(&message, sht, downlink, access, &mut buffer)).unwrap();
        assert_eq!(buffer[..3], [1, 2, 3]);
        assert_eq!(buffer[3..], expected.unwrap());
        assert_eq!(context.nas_count(downlink, access), Some(count(1)));

        // A header whose message type is not that of the message
        let Message::Gmm(mut header, inner) = message else {
            unreachable!()
        };
        header.message_type = crate::nas_5gs::GmmMessageType::RegistrationAccept;
        let mismatched = Message::Gmm(header, inner);
        let mut buffer = vec![1, 2, 3];
        let refused = context.protect_into(&mismatched, sht, downlink, access, &mut buffer);
        assert!(
            matches!(refused, Err(Error::EncodingError(_))),
            "{refused:?}"
        );
        assert_eq!(buffer, [1, 2, 3]);
        assert_eq!(context.nas_count(downlink, access), Some(count(1)));
    }

    #[test]
    fn a_context_is_shown_without_its_keys_and_gives_the_count_it_verified_with() {
        let mut sender = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x11; 16]),
            &KNasEnc::new(&[0x22; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        *sender.count_mut(Direction::Uplink, NasConnection::Non3Gpp) = (0x0000_02fe).into();
        let mut receiver = sender.clone();
        let shown = format!("{receiver:?}");
        assert_eq!(
            shown,
            "SecurityContext { integrity_algorithm: Aes, ciphering_algorithm: Aes, \
             uplink_count: Some(NasCount(0)), downlink_count: Some(NasCount(0)), \
             uplink_count_non_3gpp: Some(NasCount(766)), \
             downlink_count_non_3gpp: Some(NasCount(0)), .. }"
        );
        // Neither a key nor one of its octets
        assert!(!shown.contains("11") && !shown.contains("22") && !shown.contains("17"));
        // What a UE costs: the place of the keys, the algorithms, four
        // COUNTs and the place of a replay window, and the two keys in the
        // heap
        #[cfg(target_pointer_width = "64")]
        assert_eq!(core::mem::size_of::<SecurityContext>(), 40);
        assert_eq!(core::mem::size_of::<Keys<KNasInt, KNasEnc>>(), 32);

        // The COUNT of each message that is verified, across a wrap of the
        // sequence number, on the access that it came over
        let message = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        let (uplink, access) = (Direction::Uplink, NasConnection::Non3Gpp);
        for expected in [0x02fe, 0x02ff, 0x0300] {
            let wire = sender.protect(&message, sht, uplink, access).unwrap();
            let verified = receiver.unprotect(&wire, uplink, access).unwrap();
            assert_eq!(verified.count, count(expected));
            assert_eq!(verified.security_header_type, sht);
            assert_eq!(verified.message, message);
            let raw = (sender.clone()).protect(&message, sht, uplink, access);
            let raw = (receiver.clone()).unprotect_raw(&raw.unwrap(), uplink, access);
            assert_eq!(raw.unwrap().count, count(expected + 1));
        }
    }

    #[test]
    fn opaque_payload_preserves_malformed_bytes_and_authenticates_all_regular_headers() {
        let inner = vec![0x7e, 0x00, 0xff, 0x20, 0x02, 0xbb, 0xaa, 0x20, 0x01, 0xcc];
        for access in [NasConnection::ThreeGpp, NasConnection::Non3Gpp] {
            for direction in [Direction::Uplink, Direction::Downlink] {
                for sht in [
                    SecurityHeaderType::IntegrityProtected,
                    SecurityHeaderType::IntegrityProtectedAndCiphered,
                    SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext,
                    SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext,
                ] {
                    let mut sender = SecurityContext::from_fresh_keys(
                        &KNasInt::new(&[0x29; 16]),
                        &KNasEnc::new(&[0x37; 16]),
                        Algorithm::Aes,
                        Algorithm::Aes,
                    )
                    .unwrap();
                    *sender.count_mut(direction, access) = (0x1234).into();
                    let refused = Message::decode(&inner).map_or(true, |message| {
                        sender.protect(&message, sht, direction, access).is_err()
                    });
                    assert!(refused);
                    assert_eq!(sender.count_ref(direction, access), 0x1234);
                    let mut receiver = sender.clone();
                    let mut tampered_receiver = receiver.clone();
                    let wire = sender
                        .protect_opaque_payload(inner.clone(), sht, direction, access)
                        .unwrap();
                    let mut payload = inner.clone();
                    if matches!(sht as u8, 2 | 4) {
                        nas_cipher(
                            &KNasEnc::new(&[0x37; 16]),
                            count(0x1234),
                            access,
                            direction,
                            &mut payload,
                            Algorithm::Aes,
                        );
                    }
                    assert_eq!(&wire[..2], &[0x7e, sht as u8]);
                    assert_eq!(wire[6], 0x34);
                    assert_eq!(&wire[7..], payload);
                    let mac = nas_mac(
                        &KNasInt::new(&[0x29; 16]),
                        count(0x1234),
                        access,
                        direction,
                        &wire[6..],
                        Algorithm::Aes,
                    );
                    assert_eq!(&wire[2..6], mac.to_be_bytes());
                    if matches!(sht as u8, 2 | 4) {
                        nas_cipher(
                            &KNasEnc::new(&[0x37; 16]),
                            count(0x1234),
                            access,
                            direction,
                            &mut payload,
                            Algorithm::Aes,
                        );
                    }
                    assert_eq!(payload, inner);
                    assert_eq!(sender.count_ref(direction, access), 0x1235);
                    assert_eq!(sender.core.keys.integrity, [0x29; 16]);
                    assert_eq!(sender.core.keys.ciphering, [0x37; 16]);
                    for other_direction in [Direction::Uplink, Direction::Downlink] {
                        for other_access in [NasConnection::ThreeGpp, NasConnection::Non3Gpp] {
                            if (other_direction, other_access) != (direction, access) {
                                assert_eq!(sender.count_ref(other_direction, other_access), 0);
                            }
                        }
                    }
                    let mut tampered = wire.clone();
                    tampered[2] ^= 1;
                    assert!(matches!(
                        tampered_receiver.unprotect_raw(&tampered, direction, access),
                        Err(Error::IntegrityCheckFailed)
                    ));
                    assert_eq!(tampered_receiver.count_ref(direction, access), 0x1234);
                    // The code is right and the message is refused for what
                    // it is, with its COUNT used.
                    assert_eq!(
                        receiver.unprotect_raw(&wire, direction, access),
                        Err(Error::AuthenticMessageRefused {
                            error: Box::new(Error::UnknownMessageType(0xff)),
                            plain: inner.clone().into(),
                        })
                    );
                    assert_eq!(receiver.count_ref(direction, access), 0x1235);
                }
            }
        }
    }

    #[test]
    fn opaque_payload_matches_checked_protection_without_relaxing_checked_headers_or_direction() {
        let inner = vec![0x7e, 0x00, 0x43]; // REGISTRATION COMPLETE.
        let mut sender = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x29; 16]),
            &KNasEnc::new(&[0x37; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut receiver = sender.clone();
        for sht in [
            SecurityHeaderType::IntegrityProtected,
            SecurityHeaderType::IntegrityProtectedAndCiphered,
        ] {
            let message = Message::decode(&inner).unwrap();
            let checked = (sender.clone())
                .protect(&message, sht, Direction::Uplink, NasConnection::ThreeGpp)
                .unwrap();
            let opaque = sender
                .protect_opaque_payload(
                    inner.clone(),
                    sht,
                    Direction::Uplink,
                    NasConnection::ThreeGpp,
                )
                .unwrap();
            assert_eq!(opaque, checked);
            let raw = receiver
                .unprotect_raw(&opaque, Direction::Uplink, NasConnection::ThreeGpp)
                .unwrap();
            assert_eq!(
                (raw.message, raw.security_header_type),
                (inner.clone(), sht)
            );
        }
        for (sht, direction) in [
            (SecurityHeaderType::IntegrityProtected, Direction::Downlink),
            (
                SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext,
                Direction::Uplink,
            ),
        ] {
            let message = Message::decode(&inner).unwrap();
            assert!((sender.protect(&message, sht, direction, NasConnection::ThreeGpp)).is_err());
        }
        assert_eq!(
            (
                sender.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
                sender.count_ref(Direction::Downlink, NasConnection::ThreeGpp)
            ),
            ((2).into(), (0).into())
        );
    }

    #[test]
    fn opaque_payload_rejects_envelope_errors_without_consuming_count() {
        let mut sender = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x29; 16]),
            &KNasEnc::new(&[0x37; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        assert!(
            sender
                .protect_opaque_payload(
                    vec![0xff],
                    SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected,
                    Direction::Uplink,
                    NasConnection::ThreeGpp
                )
                .is_err()
        );
        assert_eq!(
            sender.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            0
        );
        // NIA0 with a cipher makes no context.
        let context = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x29; 16]),
            &KNasEnc::new(&[0x37; 16]),
            Algorithm::Null,
            Algorithm::Aes,
        );
        assert!(context.is_err());
        for access in [NasConnection::ThreeGpp, NasConnection::Non3Gpp] {
            for direction in [Direction::Uplink, Direction::Downlink] {
                *sender.count_mut(direction, access) = (0x00ff_ffff).into();
                let wire = sender
                    .protect_opaque_payload(Vec::new(), sht, direction, access)
                    .unwrap();
                assert_eq!(wire.len(), 7);
                assert_eq!(wire[6], 0xff);
                let mac = nas_mac(
                    &KNasInt::new(&[0x29; 16]),
                    NasCount::MAX,
                    access,
                    direction,
                    &wire[6..],
                    Algorithm::Aes,
                );
                assert_eq!(&wire[2..6], mac.to_be_bytes());
                assert_eq!(sender.count_ref(direction, access), 0x0100_0000);
                // After the last COUNT the context protects and verifies
                // nothing more in the direction, and says so by a variant.
                assert_eq!(
                    sender.protect_opaque_payload(vec![0xff], sht, direction, access),
                    Err(Error::NasCountExhausted)
                );
                let received = [&wire[..], &[0x7e]].concat();
                assert_eq!(
                    sender.unprotect_raw(&received, direction, access),
                    Err(Error::NasCountExhausted)
                );
                assert_eq!(sender.count_ref(direction, access), 0x0100_0000);
                assert_eq!(sender.nas_count(direction, access), None);
            }
        }
    }

    #[test]
    fn eps_mobility_request_is_protected_with_the_5g_context() {
        let mut ue = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x21; 16]),
            &KNasEnc::new(&[0x22; 16]),
            Algorithm::Aes,
            Algorithm::Null,
        )
        .unwrap();
        *ue.count_mut(Direction::Uplink, NasConnection::ThreeGpp) = (0x0102).into();
        let mut amf = ue.clone();
        // A TAU REQUEST: update type, KSI, and old GUTI are enough here.
        let tau = [
            0x07, 0x48, 0x00, 0x0b, 0xf6, 0x02, 0xf8, 0x39, 0x80, 0x01, 0x01, 0, 0, 0, 1,
        ];
        let (pdu, used) = ue.protect_eps_message(&tau).unwrap();
        assert_eq!(used, count(0x0102));
        assert_eq!((pdu[0], pdu[5]), (0x17, 0x02));
        let expected = nas_mac(
            &KNasInt::new(&[0x21; 16]),
            count(0x0102),
            NasConnection::ThreeGpp,
            Direction::Uplink,
            &pdu[5..],
            Algorithm::Aes,
        );
        assert_eq!(u32::from_be_bytes(pdu[1..5].try_into().unwrap()), expected);
        assert_eq!(
            ue.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            0x0103
        );
        assert_eq!(
            amf.unprotect_eps_message(&pdu).unwrap(),
            (tau.to_vec(), count(0x0102))
        );
        assert_eq!(
            amf.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            0x0103
        );
        // Replay and tampering are rejected without changing the COUNT.
        assert!(amf.unprotect_eps_message(&pdu).is_err());
        let (mut tampered, _) = ue.protect_eps_message(&tau).unwrap();
        tampered[10] ^= 1;
        assert_eq!(
            amf.unprotect_eps_message(&tampered),
            Err(Error::IntegrityCheckFailed)
        );
        assert_eq!(
            amf.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            0x0103
        );
        assert!(ue.protect_eps_message(&[0x07, 0x43, 0x00, 0x00]).is_err());

        let mut invalid_sender = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x21; 16]),
            &KNasEnc::new(&[0x22; 16]),
            Algorithm::Aes,
            Algorithm::Null,
        )
        .unwrap();
        let mut invalid_receiver = invalid_sender.clone();
        let invalid_plain = [0x07, 0x43, 0x00, 0x00];
        let mut invalid_pdu = vec![0x17];
        let mac_input = [&[0][..], &invalid_plain].concat();
        let mac = nas_mac(
            &KNasInt::new(&[0x21; 16]),
            NasCount::ZERO,
            NasConnection::ThreeGpp,
            Direction::Uplink,
            &mac_input,
            Algorithm::Aes,
        );
        invalid_pdu.extend_from_slice(&mac.to_be_bytes());
        invalid_pdu.extend_from_slice(&mac_input);
        assert!(
            invalid_receiver
                .unprotect_eps_message(&invalid_pdu)
                .is_err()
        );
        assert_eq!(
            invalid_receiver.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            1
        );

        let (valid_pdu, _) = invalid_sender.protect_eps_message(&tau).unwrap();
        assert!(invalid_receiver.unprotect_eps_message(&valid_pdu).is_err());
        assert_eq!(
            invalid_receiver.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            1
        );
    }

    #[test]
    fn security_mode_requires_its_header_and_direction() {
        let command = Message::new_5gmm(crate::nas_5gs::SecurityModeCommand::new(
            crate::nas_5gs::SecurityAlgorithms::from_algorithms(Algorithm::Null, Algorithm::Null),
            crate::nas_5gs::KeySetIdentifier::new(0),
            crate::nas_5gs::UeSecurityCapability::new(vec![0, 0]),
        ));
        let complete = Message::new_5gmm(crate::nas_5gs::SecurityModeComplete::new());
        let mut tx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0; 16]),
            &KNasEnc::new(&[0; 16]),
            Algorithm::Null,
            Algorithm::Null,
        )
        .unwrap();
        for (message, required_sht, wrong_sht, direction, wrong_direction) in [
            (
                &command,
                SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                Direction::Downlink,
                Direction::Uplink,
            ),
            (
                &complete,
                SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
                Direction::Downlink,
            ),
        ] {
            assert!(
                tx.protect(message, wrong_sht, direction, NasConnection::ThreeGpp)
                    .is_err()
            );
            assert!(
                tx.protect(
                    message,
                    required_sht,
                    wrong_direction,
                    NasConnection::ThreeGpp
                )
                .is_err()
            );
            let wire = tx
                .protect(message, required_sht, direction, NasConnection::ThreeGpp)
                .unwrap();
            let mut rx = SecurityContext::from_fresh_keys(
                &KNasInt::new(&[0; 16]),
                &KNasEnc::new(&[0; 16]),
                Algorithm::Null,
                Algorithm::Null,
            )
            .unwrap();
            assert!(
                rx.unprotect(&wire, wrong_direction, NasConnection::ThreeGpp)
                    .is_err()
            );
            assert!(
                rx.unprotect(&wire, direction, NasConnection::ThreeGpp)
                    .is_ok()
            );
        }
    }

    #[test]
    fn nia0_takes_a_message_again_with_a_higher_count() {
        // TS 24.501 §4.4.3.2, TS 33.501 §6.4.3.2 and annex D.1: no replay
        // protection and no MAC with NIA0. A message received again is taken
        // with a COUNT higher than the stored one (§4.4.3.1), which wraps
        // (§4.4.3.5). With NIA2 the same message is refused.
        let status = Message::new_5gmm(crate::nas_5gs::GmmStatus::new(
            crate::nas_5gs::GmmCause::new(0x6f),
        ));
        let context = |nia, nea| {
            SecurityContext::from_fresh_keys(
                &KNasInt::new(&[0x61; 16]),
                &KNasEnc::new(&[0x62; 16]),
                nia,
                nea,
            )
            .unwrap()
        };
        let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
        let sht = SecurityHeaderType::IntegrityProtected;
        let mut amf = context(Algorithm::Null, Algorithm::Null);
        let mut ue = context(Algorithm::Null, Algorithm::Null);
        *amf.count_mut(downlink, access) = (0x00ff_ffff).into();
        *ue.count_mut(downlink, access) = (0x00ff_ffff).into();
        let wire = amf
            .protect(&status, sht, downlink, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(amf.count_ref(downlink, access), 0);
        assert_eq!(
            ue.unprotect(&wire, downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(0x00ff_ffff)
        );
        assert_eq!(
            ue.unprotect(&wire, downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(0xff)
        );
        assert_eq!(
            ue.unprotect(&wire, downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(0x01ff)
        );
        assert_eq!(ue.count_ref(downlink, access), 0x0200);

        let mut amf = context(Algorithm::Aes, Algorithm::Null);
        let mut ue = context(Algorithm::Aes, Algorithm::Null);
        let wire = amf
            .protect(&status, sht, downlink, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(
            ue.unprotect(&wire, downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(0)
        );
        assert!(matches!(
            ue.unprotect(&wire, downlink, NasConnection::ThreeGpp),
            Err(Error::IntegrityCheckFailed)
        ));
        assert_eq!(ue.count_ref(downlink, access), 1);
    }

    #[test]
    fn a_security_mode_command_is_verified_by_the_context_that_it_takes_into_use() {
        // Every SECURITY MODE COMMAND has the header "integrity protected
        // with new 5G NAS security context" (TS 24.501 §5.4.2.2). One for
        // the context in use, or for new algorithms under its KAMF, has its
        // COUNTs, and the UE keeps the downlink COUNT that verified it
        // (§5.4.2.3); one after an authentication has a new KAMF and a
        // downlink COUNT of 0.
        use crate::nas_5gs::SecurityModeCommand;
        use crate::nas_5gs::{KeySetIdentifier, SecurityAlgorithms, UeSecurityCapability};
        let command = |nia, nea| {
            Message::new_5gmm(SecurityModeCommand::new(
                SecurityAlgorithms::from_algorithms(nea, nia),
                KeySetIdentifier::new(0),
                UeSecurityCapability::new(vec![0xf0, 0xf0]),
            ))
        };
        let status = Message::new_5gmm(crate::nas_5gs::GmmStatus::new(
            crate::nas_5gs::GmmCause::new(0x6f),
        ));
        let new_context = SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext;
        let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
        let (nia, nea) = (Algorithm::Aes, Algorithm::Aes);
        let kamf = KAmf::new(&[0x51; 32]);
        let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
        let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
        for _ in 0..3 {
            let sent = amf
                .protect(
                    &status,
                    SecurityHeaderType::IntegrityProtectedAndCiphered,
                    downlink,
                    NasConnection::ThreeGpp,
                )
                .unwrap();
            ue.unprotect(&sent, downlink, NasConnection::ThreeGpp)
                .unwrap();
        }

        // The context in use
        let sent = amf
            .protect(
                &command(nia, nea),
                new_context,
                downlink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        let verified = ue
            .unprotect(&sent, downlink, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(
            (verified.count, verified.security_header_type),
            (count(3), new_context)
        );

        // New algorithms: the context in use refuses the command and keeps
        // its COUNT, one with the new algorithms and its COUNTs verifies it
        let (nia, nea) = (Algorithm::Snow3g, Algorithm::Snow3g);
        amf.reselect_algorithms(&kamf, nia, nea).unwrap();
        let sent = amf
            .protect(
                &command(nia, nea),
                new_context,
                downlink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        assert!(matches!(
            ue.unprotect(&sent, downlink, NasConnection::ThreeGpp),
            Err(Error::IntegrityCheckFailed)
        ));
        assert_eq!(ue.count_ref(downlink, access), 4);
        let counts = |connection| {
            (
                ue.nas_count(Direction::Uplink, connection),
                ue.nas_count(downlink, connection),
            )
        };
        let mut reselected = SecurityContext::restore_from_kamf(
            &kamf,
            nia,
            nea,
            counts(NasConnection::ThreeGpp),
            counts(NasConnection::Non3Gpp),
        )
        .unwrap();
        assert_eq!(
            reselected
                .unprotect(&sent, downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(4)
        );

        // After an authentication
        let kamf = KAmf::new(&[0x52; 32]);
        let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
        let sent = amf
            .protect(
                &command(nia, nea),
                new_context,
                downlink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        assert!(
            reselected
                .unprotect(&sent, downlink, NasConnection::ThreeGpp)
                .is_err()
        );
        let mut fresh = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
        assert_eq!(
            fresh
                .unprotect(&sent, downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(0)
        );
    }

    #[test]
    fn mapped_eps_context_starts_5gs_counts_at_zero() {
        let kasme = KAsme::new(&core::array::from_fn(|i| i as u8));
        let nh = Nh::new(&core::array::from_fn(|i| (i + 32) as u8));
        let mut idle = SecurityContext::from_mapped_kamf_idle(
            &kasme,
            count(0x1234),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        // A COUNT above 24 bits is no NAS COUNT.
        assert!(NasCount::new(0x0100_0000).is_err());
        let handover =
            SecurityContext::from_mapped_kamf_handover(&kasme, &nh, Algorithm::Aes, Algorithm::Aes)
                .unwrap();
        assert_eq!(
            (
                idle.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
                idle.count_ref(Direction::Downlink, NasConnection::ThreeGpp)
            ),
            ((0).into(), (0).into())
        );
        assert_eq!(
            (
                handover.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
                handover.count_ref(Direction::Downlink, NasConnection::ThreeGpp)
            ),
            ((0).into(), (0).into())
        );
        assert_ne!(idle.core.keys.integrity, handover.core.keys.integrity);
        // Independent AES-CTR and AES-CMAC check for the mapped key at COUNT 0.
        let complete = Message::decode(&[0x7e, 0x00, 0x43]).unwrap();
        let wire = idle
            .protect(
                &complete,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        assert_eq!(
            wire,
            [0x7e, 0x02, 0xbd, 0x0f, 0xdc, 0xe7, 0x00, 0x96, 0xef, 0xc5]
        );
        assert_eq!(
            idle.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            1
        );
    }

    #[test]
    fn test_protect_unprotect_roundtrip_integrity_only() {
        let key_int = [0x01u8; 16];
        let key_enc = [0x02u8; 16];

        let mut tx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut rx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();

        // Build a simple RegistrationComplete message
        let inner = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());

        // Protect (UL) with integrity only
        let protected = tx
            .protect(
                &inner,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();

        assert!(protected.len() > 7);
        assert_eq!(protected[0], 0x7E); // EPD
        assert_eq!(protected[1], 0x01); // SHT = IntegrityProtected

        // Unprotect (UL)
        let Verified {
            message: _decoded,
            security_header_type: sht,
            ..
        } = rx
            .unprotect(&protected, Direction::Uplink, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(sht, SecurityHeaderType::IntegrityProtected);

        // Verify counts advanced
        assert_eq!(tx.count_ref(Direction::Uplink, NasConnection::ThreeGpp), 1);
        assert_eq!(rx.count_ref(Direction::Uplink, NasConnection::ThreeGpp), 1);
    }

    #[test]
    fn test_protect_unprotect_roundtrip_ciphered() {
        let key_int = [0xABu8; 16];
        let key_enc = [0xCDu8; 16];

        let mut tx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut rx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();

        let inner = Message::new_5gmm(crate::nas_5gs::AuthenticationResult::new(
            crate::nas_5gs::KeySetIdentifier::new(0),
            crate::nas_5gs::EapMessage::new(vec![0x03, 0x01, 0x00, 0x04]),
        ));

        let protected = tx
            .protect(
                &inner,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                Direction::Downlink,
                NasConnection::ThreeGpp,
            )
            .unwrap();

        assert_eq!(protected[1], 0x02); // SHT = IntegrityProtectedAndCiphered

        let Verified {
            message: _decoded,
            security_header_type: sht,
            ..
        } = rx
            .unprotect(&protected, Direction::Downlink, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(sht, SecurityHeaderType::IntegrityProtectedAndCiphered);
        assert_eq!(
            tx.count_ref(Direction::Downlink, NasConnection::ThreeGpp),
            1
        );
        assert_eq!(
            rx.count_ref(Direction::Downlink, NasConnection::ThreeGpp),
            1
        );
    }

    /// A verified message carries the octets that it was read from,
    /// deciphered, which `unprotect_raw` gives: the receiver has both from
    /// one NAS COUNT.
    #[test]
    fn a_verified_message_carries_its_plain_octets() {
        let kamf = KAmf::new(&[0x11; 32]);
        let (nia, nea) = (Algorithm::Aes, Algorithm::Aes);
        let context = || SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
        let accept = Message::new_5gmm(crate::nas_5gs::ServiceAccept::new());
        let plain = accept.encode().unwrap();
        let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
        let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
        let wire = context()
            .protect(&accept, header, downlink, access)
            .unwrap();
        assert_ne!(&wire[7..], &plain[..]);

        let mut ue = context();
        let verified = ue.unprotect(&wire, downlink, access).unwrap();
        assert_eq!(verified.message, accept);
        assert_eq!(verified.plain, plain);
        // One COUNT was taken for both
        assert_eq!(ue.count_ref(downlink, access), 1);
        let raw = context().unprotect_raw(&wire, downlink, access).unwrap();
        assert_eq!(raw.message, plain);
    }

    #[test]
    fn fixed_direction_5gmm_messages_are_rejected_in_the_other_direction() {
        // TS 24.501 Chapter 8 gives each 5GMM message except 5GMM STATUS one
        // sending side; protection and verification both enforce it.
        let uplink = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());
        let status = Message::new_5gmm(crate::nas_5gs::GmmStatus::new(
            crate::nas_5gs::GmmCause::new(0x6f),
        ));
        let context = || {
            SecurityContext::from_fresh_keys(
                &KNasInt::new(&[0x21; 16]),
                &KNasEnc::new(&[0x43; 16]),
                Algorithm::Aes,
                Algorithm::Aes,
            )
            .unwrap()
        };
        let sht = SecurityHeaderType::IntegrityProtected;
        let mut tx = context();
        assert!(
            tx.protect(&uplink, sht, Direction::Downlink, NasConnection::ThreeGpp)
                .is_err()
        );
        assert_eq!(
            tx.count_ref(Direction::Downlink, NasConnection::ThreeGpp),
            0
        );
        let wire = tx
            .protect(&uplink, sht, Direction::Uplink, NasConnection::ThreeGpp)
            .unwrap();
        let mut rx = context();
        assert!(
            rx.unprotect(&wire, Direction::Uplink, NasConnection::ThreeGpp)
                .is_ok()
        );
        for direction in [Direction::Uplink, Direction::Downlink] {
            let wire = context()
                .protect(&status, sht, direction, NasConnection::ThreeGpp)
                .unwrap();
            assert!(
                context()
                    .unprotect(&wire, direction, NasConnection::ThreeGpp)
                    .is_ok()
            );
        }
    }

    #[test]
    fn test_security_mode_command_with_new_context_is_not_ciphered() {
        let key_int = [0x21u8; 16];
        let key_enc = [0x43u8; 16];

        let mut tx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut rx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();

        let smc = crate::nas_5gs::SecurityModeCommand::new(
            crate::nas_5gs::SecurityAlgorithms::from_algorithms(Algorithm::Aes, Algorithm::Aes),
            crate::nas_5gs::KeySetIdentifier::new(0),
            crate::nas_5gs::UeSecurityCapability::new(vec![0xE0, 0xE0]),
        )
        .with_abba(crate::nas_5gs::Abba::new(vec![0x00, 0x00]));
        let inner = Message::new_5gmm(smc);
        let plain = inner.encode().unwrap();

        let protected = tx
            .protect(
                &inner,
                SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext,
                Direction::Downlink,
                NasConnection::ThreeGpp,
            )
            .unwrap();

        assert_eq!(protected[1], 0x03);
        assert_eq!(&protected[7..], plain.as_slice());

        let Verified {
            message: decoded,
            security_header_type: sht,
            ..
        } = rx
            .unprotect(&protected, Direction::Downlink, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(
            sht,
            SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext
        );
        assert!(matches!(
            decoded,
            Message::Gmm(_, crate::nas_5gs::GmmMessage::SecurityModeCommand(_))
        ));
    }

    #[test]
    fn test_mac_failure_rejects() {
        let key_int = [0x01u8; 16];
        let key_enc = [0x02u8; 16];

        let mut tx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut rx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0xFFu8; 16]),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap(); // Different key!

        let inner = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());

        let protected = tx
            .protect(
                &inner,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();

        let result = rx.unprotect(&protected, Direction::Uplink, NasConnection::ThreeGpp);
        assert!(result.is_err());
        let error = result.unwrap_err().to_string();
        assert!(error.contains("message authentication code does not match"));
        assert!(!error.contains("expected"), "{error}");
        // COUNT should NOT advance on failure
        assert_eq!(rx.count_ref(Direction::Uplink, NasConnection::ThreeGpp), 0);
    }

    #[test]
    fn test_unprotect_estimates_count_from_sequence_number() {
        let key_int = [0x11u8; 16];
        let key_enc = [0x22u8; 16];

        let mut tx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut rx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();

        let inner = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());

        let _first = tx
            .protect(
                &inner,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        let second = tx
            .protect(
                &inner,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();

        // Fresh receiver starts with COUNT 0 but should still accept SN=1 by
        // estimating the correct NAS COUNT from the received sequence number.
        let Verified {
            security_header_type: sht,
            ..
        } = rx
            .unprotect(&second, Direction::Uplink, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(sht, SecurityHeaderType::IntegrityProtected);
        assert_eq!(second[6], 0x01);
        assert_eq!(rx.count_ref(Direction::Uplink, NasConnection::ThreeGpp), 2);
    }

    #[test]
    fn nia0_requires_nea0() {
        let message = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());
        let keys = ([0; 16], [0; 16]);
        let context = |nea| {
            SecurityContext::from_fresh_keys(
                &KNasInt::new(&keys.0),
                &KNasEnc::new(&keys.1),
                Algorithm::Null,
                nea,
            )
        };
        assert!(context(Algorithm::Aes).is_err());
        assert!(context(Algorithm::Null).is_ok());
        let kamf = KAmf::new(&[0x24; 32]);
        let derived = |nea| SecurityContext::from_fresh_kamf(&kamf, Algorithm::Null, nea);
        assert!(derived(Algorithm::Snow3g).is_err());
        let mut null = derived(Algorithm::Null).unwrap();
        assert!(
            null.reselect_algorithms(&kamf, Algorithm::Null, Algorithm::Zuc)
                .is_err()
        );
        // A context that refuses its new algorithms keeps those it had.
        assert_eq!(null.ciphering_algorithm(), Algorithm::Null);
        let wire = null
            .protect(
                &message,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        assert_eq!(&wire[2..6], [0; 4]);
    }

    #[test]
    fn spare_half_octet_of_the_security_header_is_ignored() {
        // Octet 2 is "spare half octet | security header
        // type" (TS 24.501 Figure 9.1.1-2); the spare bits are outside the MAC.
        let context = || {
            SecurityContext::from_fresh_keys(
                &KNasInt::new(&[0x31; 16]),
                &KNasEnc::new(&[0x32; 16]),
                Algorithm::Aes,
                Algorithm::Aes,
            )
            .unwrap()
        };
        let message = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());
        let mut wire = context()
            .protect(
                &message,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        wire[1] |= 0x10;
        assert!(crate::nas_5gs::is_security_protected(&wire));
        let Verified {
            message: decoded,
            security_header_type: sht,
            ..
        } = context()
            .unprotect(&wire, Direction::Uplink, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(decoded, message);
        assert_eq!(sht, SecurityHeaderType::IntegrityProtectedAndCiphered);
    }

    #[test]
    fn fresh_count_after_gap_is_accepted_and_replay_is_not() {
        // TS 24.501 §4.4.3.1: a lower sequence number means the overflow
        // counter advanced, independent of the current overflow value.
        let message = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());
        for (receiver_next, sender_count) in [(0x05, 0x90), (0x0105, 0x0190), (0x01f0, 0x0202)] {
            let context = || {
                SecurityContext::from_fresh_keys(
                    &KNasInt::new(&[0x31; 16]),
                    &KNasEnc::new(&[0x32; 16]),
                    Algorithm::Aes,
                    Algorithm::Aes,
                )
                .unwrap()
            };
            let mut sender = context();
            let mut receiver = context();
            *sender.count_mut(Direction::Uplink, NasConnection::ThreeGpp) = (sender_count).into();
            *receiver.count_mut(Direction::Uplink, NasConnection::ThreeGpp) =
                (receiver_next).into();
            let wire = sender
                .protect(
                    &message,
                    SecurityHeaderType::IntegrityProtectedAndCiphered,
                    Direction::Uplink,
                    NasConnection::ThreeGpp,
                )
                .unwrap();
            assert_eq!(
                receiver
                    .unprotect(&wire, Direction::Uplink, NasConnection::ThreeGpp)
                    .unwrap()
                    .message,
                message
            );
            assert_eq!(
                receiver.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
                sender_count + 1
            );
            assert!(
                receiver
                    .unprotect(&wire, Direction::Uplink, NasConnection::ThreeGpp)
                    .is_err()
            );
            assert_eq!(
                receiver.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
                sender_count + 1
            );
        }
    }

    /// Two contexts of the same keys, as an AMF and a UE have them.
    fn two_ends() -> (SecurityContext, SecurityContext) {
        let context = || {
            SecurityContext::from_fresh_keys(
                &KNasInt::new(&[0x41; 16]),
                &KNasEnc::new(&[0x42; 16]),
                Algorithm::Aes,
                Algorithm::Aes,
            )
            .unwrap()
        };
        (context(), context())
    }

    /// `n` downlink messages that `amf` protects one after the other.
    fn sent(amf: &mut SecurityContext, n: usize) -> Vec<Vec<u8>> {
        // A 5GMM STATUS, which goes both ways
        let message = Message::decode(&[0x7e, 0x00, 0x64, 0x16]).unwrap();
        let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
        (0..n)
            .map(|_| {
                amf.protect(
                    &message,
                    header,
                    Direction::Downlink,
                    NasConnection::ThreeGpp,
                )
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn a_replay_window_takes_a_lower_count_once_and_keeps_the_highest() {
        // TS 24.501 §4.4.3.1: a receiver that can guarantee that a message
        // was not accepted before may estimate its COUNT below the stored one.
        // An INITIAL CONTEXT SETUP REQUEST can carry a message built first, at
        // n, beside the one of the request, at n + 1, which the UE takes first.
        let (mut amf, mut ue) = two_ends();
        ue.set_replay_window(32).unwrap();
        assert_eq!(ue.replay_window(), 32);
        let wire = sent(&mut amf, 3);
        let downlink = |ue: &mut SecurityContext, wire: &[u8]| {
            ue.unprotect(wire, Direction::Downlink, NasConnection::ThreeGpp)
                .map(|verified| verified.count)
        };
        assert_eq!(downlink(&mut ue, &wire[0]), Ok(count(0)));
        assert_eq!(downlink(&mut ue, &wire[2]), Ok(count(2)));
        let next =
            |ue: &SecurityContext| ue.nas_count(Direction::Downlink, NasConnection::ThreeGpp);
        assert_eq!(next(&ue), Some(count(3)));
        // The message of COUNT 1, which came after that of 2: verified with
        // its own COUNT, and the highest stays
        assert_eq!(downlink(&mut ue, &wire[1]), Ok(count(1)));
        assert_eq!(next(&ue), Some(count(3)));
        // A replay of each is refused, the next COUNT unchanged (§4.4.3.2)
        for replayed in &wire {
            assert_eq!(
                downlink(&mut ue, replayed),
                Err(Error::IntegrityCheckFailed)
            );
            assert_eq!(next(&ue), Some(count(3)));
        }
        // What follows is taken as before
        let later = sent(&mut amf, 1);
        assert_eq!(downlink(&mut ue, &later[0]), Ok(count(3)));
        assert_eq!(next(&ue), Some(count(4)));
    }

    #[test]
    fn a_replay_window_refuses_a_count_below_it() {
        let (mut amf, mut ue) = two_ends();
        ue.set_replay_window(32).unwrap();
        let wire = sent(&mut amf, 40);
        // The 40th first: the COUNTs 7 to 38 are the 32 below it
        assert_eq!(
            ue.unprotect(&wire[39], Direction::Downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(39)
        );
        for below in [0, 6] {
            let refused = ue.unprotect(&wire[below], Direction::Downlink, NasConnection::ThreeGpp);
            assert_eq!(refused.map(|v| v.count), Err(Error::IntegrityCheckFailed));
        }
        for inside in [7, 38] {
            let verified =
                ue.unprotect(&wire[inside], Direction::Downlink, NasConnection::ThreeGpp);
            assert_eq!(verified.map(|v| v.count), Ok(count(inside as u32)));
        }
        assert_eq!(
            ue.nas_count(Direction::Downlink, NasConnection::ThreeGpp),
            Some(count(40))
        );
    }

    #[test]
    fn without_a_replay_window_a_lower_count_is_refused_as_before() {
        let (mut amf, mut ue) = two_ends();
        assert_eq!(ue.replay_window(), 0);
        let wire = sent(&mut amf, 2);
        assert_eq!(
            ue.unprotect(&wire[1], Direction::Downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(1)
        );
        let refused = ue.unprotect(&wire[0], Direction::Downlink, NasConnection::ThreeGpp);
        assert_eq!(refused.map(|v| v.count), Err(Error::IntegrityCheckFailed));
        assert_eq!(
            ue.nas_count(Direction::Downlink, NasConnection::ThreeGpp),
            Some(count(2))
        );
        // A window set and taken off again changes nothing either
        let (mut amf, mut ue) = two_ends();
        ue.set_replay_window(32).unwrap();
        ue.set_replay_window(0).unwrap();
        let wire = sent(&mut amf, 2);
        ue.unprotect(&wire[1], Direction::Downlink, NasConnection::ThreeGpp)
            .unwrap();
        assert!(
            ue.unprotect(&wire[0], Direction::Downlink, NasConnection::ThreeGpp)
                .is_err()
        );
    }

    #[test]
    fn a_replay_window_takes_the_counts_below_a_restored_one_as_accepted() {
        // The COUNTs below one that is set, restored or reached before the
        // window was set are not known to be unused: a message of one of them
        // is refused.
        let kamf = KAmf::new(&[0x43; 32]);
        let (nia, nea) = (Algorithm::Aes, Algorithm::Aes);
        let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
        let wire = sent(&mut amf, 3);
        let restored = (Some(count(0)), Some(count(2)));
        let mut ue =
            SecurityContext::restore_from_kamf(&kamf, nia, nea, restored, (None, None)).unwrap();
        ue.set_replay_window(32).unwrap();
        assert!(
            ue.unprotect(&wire[1], Direction::Downlink, NasConnection::ThreeGpp)
                .is_err()
        );
        assert_eq!(
            ue.unprotect(&wire[2], Direction::Downlink, NasConnection::ThreeGpp)
                .unwrap()
                .count,
            count(2)
        );
        let mut later = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
        later
            .unprotect(&wire[1], Direction::Downlink, NasConnection::ThreeGpp)
            .unwrap();
        later.set_replay_window(32).unwrap();
        assert!(
            later
                .unprotect(&wire[0], Direction::Downlink, NasConnection::ThreeGpp)
                .is_err()
        );
        *later.count_mut(Direction::Downlink, NasConnection::ThreeGpp) = (0x02).into();
        assert!(
            later
                .unprotect(&wire[1], Direction::Downlink, NasConnection::ThreeGpp)
                .is_err()
        );
    }

    #[test]
    fn a_replay_window_that_is_resized_keeps_what_it_saw() {
        // The COUNTs that the window held keep whether they were accepted; the
        // ones that it did not hold are taken as accepted.
        let (mut amf, mut ue) = two_ends();
        ue.set_replay_window(4).unwrap();
        let wire = sent(&mut amf, 10);
        let downlink = |ue: &mut SecurityContext, at: usize| {
            ue.unprotect(&wire[at], Direction::Downlink, NasConnection::ThreeGpp)
                .map(|verified| verified.count)
        };
        assert_eq!(downlink(&mut ue, 0), Ok(count(0)));
        assert_eq!(downlink(&mut ue, 9), Ok(count(9)));
        // 5 to 8 are the four below 9, not accepted; 1 to 4 are past the window
        ue.set_replay_window(8).unwrap();
        assert_eq!(ue.replay_window(), 8);
        assert_eq!(downlink(&mut ue, 7), Ok(count(7)));
        assert_eq!(downlink(&mut ue, 7), Err(Error::IntegrityCheckFailed));
        assert_eq!(downlink(&mut ue, 2), Err(Error::IntegrityCheckFailed));
        // A window made smaller holds fewer of them
        ue.set_replay_window(3).unwrap();
        assert_eq!(downlink(&mut ue, 5), Err(Error::IntegrityCheckFailed));
        assert_eq!(downlink(&mut ue, 6), Ok(count(6)));
        ue.set_replay_window(8).unwrap();
        assert_eq!(downlink(&mut ue, 5), Err(Error::IntegrityCheckFailed));
        assert_eq!(downlink(&mut ue, 8), Ok(count(8)));
    }

    /// The contexts of an AMF and of a UE from one KAMF, with the algorithms
    /// that `algorithm` gives for integrity and for ciphering.
    fn both_with(kamf: &KAmf, algorithm: Algorithm) -> [SecurityContext; 2] {
        [(); 2].map(|()| SecurityContext::from_fresh_kamf(kamf, algorithm, algorithm).unwrap())
    }

    #[test]
    fn a_replay_window_takes_the_counts_of_the_null_algorithm_as_accepted() {
        // The null integrity algorithm between two uses of the keys of NIA2:
        // the messages that these keys verified stay replays
        let kamf = KAmf::new(&[0x11; 32]);
        let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
        let [mut amf, mut ue] = both_with(&kamf, Algorithm::Aes);
        ue.set_replay_window(64).unwrap();
        let first = sent(&mut amf, 5);
        for at in [0, 4] {
            ue.unprotect(&first[at], downlink, access).unwrap();
        }
        for end in [&mut amf, &mut ue] {
            end.reselect_algorithms(&kamf, Algorithm::Null, Algorithm::Null)
                .unwrap();
        }
        for message in sent(&mut amf, 3) {
            ue.unprotect(&message, downlink, access).unwrap();
        }
        for end in [&mut amf, &mut ue] {
            end.reselect_algorithms(&kamf, Algorithm::Aes, Algorithm::Aes)
                .unwrap();
        }
        for (at, message) in first.iter().enumerate() {
            let received = ue.unprotect(message, downlink, access);
            assert_eq!(
                received.map(|verified| verified.count),
                Err(Error::IntegrityCheckFailed),
                "{at}"
            );
        }
        let next = &sent(&mut amf, 1)[0];
        let received = ue.unprotect(next, downlink, access);
        assert_eq!(received.map(|verified| verified.count), Ok(count(8)));
    }

    #[test]
    fn keys_do_not_come_back_after_a_count_that_went_on_from_zero() {
        // The COUNT of the null integrity algorithm goes on from zero (TS
        // 24.501 §4.4.3.5): with the keys of NIA2 again, COUNT 0 would be used
        // twice under one key
        let kamf = KAmf::new(&[0x11; 32]);
        let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
        let [mut amf, mut ue] = both_with(&kamf, Algorithm::Aes);
        let first = &sent(&mut amf, 1)[0];
        ue.unprotect(first, downlink, access).unwrap();
        for end in [&mut amf, &mut ue] {
            end.reselect_algorithms(&kamf, Algorithm::Null, Algorithm::Null)
                .unwrap();
            end.set_nas_count(downlink, access, Some(NasCount::MAX));
        }
        ue.unprotect(&sent(&mut amf, 1)[0], downlink, access)
            .unwrap();
        for end in [&mut amf, &mut ue] {
            assert_eq!(end.nas_count(downlink, access), Some(count(0)));
            assert_eq!(
                end.reselect_algorithms(&kamf, Algorithm::Aes, Algorithm::Aes),
                Err(Error::NasCountExhausted)
            );
        }
        // The context goes on with the null algorithms
        ue.unprotect(&sent(&mut amf, 1)[0], downlink, access)
            .unwrap();
    }

    #[test]
    fn no_count_is_accepted_twice_when_the_replay_window_changes() {
        // Messages in any order, some never delivered, with a window whose
        // size changes between them
        let mut state = 0x2f6e_2b1d_u64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below as u64) as usize
        };
        for _ in 0..20 {
            let (mut amf, mut ue) = two_ends();
            let wire = sent(&mut amf, 200);
            let mut accepted = vec![false; wire.len()];
            let (mut latest, mut late) = (0_usize, 0);
            for _ in 0..600 {
                if random(5) == 0 {
                    let size = [0, 1, 3, 8, 32, 63, 64][random(7)];
                    ue.set_replay_window(size).unwrap();
                }
                let at = (latest + 6).saturating_sub(random(80)).min(wire.len() - 1);
                let received =
                    ue.unprotect(&wire[at], Direction::Downlink, NasConnection::ThreeGpp);
                if let Ok(verified) = received {
                    assert_eq!(verified.count, count(at as u32));
                    assert!(!accepted[at], "COUNT {at} was accepted twice");
                    accepted[at] = true;
                    late += usize::from(at < latest);
                    latest = latest.max(at);
                }
            }
            assert!(late > 0, "no message was accepted after a later one");
        }
    }

    /// A sequence number that needs a COUNT above the last one is refused before
    /// the MAC is checked, whatever the MAC is.
    #[test]
    fn a_sequence_number_beyond_the_last_count_is_exhausted_before_the_mac() {
        let (mut amf, mut ue) = two_ends();
        let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
        // The next COUNT is the last but one: its sequence number is 0xfe
        let next = NasCount::new(NasCount::MAX.get() - 1).ok();
        amf.set_nas_count(downlink, access, next);
        ue.set_nas_count(downlink, access, next);
        let mut wire = sent(&mut amf, 1).remove(0);
        assert_eq!(wire[6], 0xfe);

        // A forged sequence number of a lower COUNT, with a MAC that is wrong
        let right = wire[6];
        wire[6] = 0xfd;
        assert_eq!(
            ue.unprotect(&wire, downlink, access),
            Err(Error::NasCountExhausted)
        );

        // The context did not change: the message itself is accepted
        wire[6] = right;
        assert_eq!(ue.nas_count(downlink, access), next);
        assert_eq!(
            ue.unprotect(&wire, downlink, access).unwrap().count,
            next.unwrap()
        );
    }

    #[test]
    fn a_replay_window_has_at_most_64_counts() {
        let (_, mut ue) = two_ends();
        assert_eq!(crate::MAX_REPLAY_WINDOW, 64);
        assert!(ue.set_replay_window(64).is_ok());
        assert!(matches!(
            ue.set_replay_window(65),
            Err(Error::SecurityRefused(_))
        ));
        assert_eq!(ue.replay_window(), 64);
    }

    #[test]
    fn test_non_3gpp_access_counts_are_separate() {
        let key_int = [0x31u8; 16];
        let key_enc = [0x41u8; 16];

        let mut tx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut rx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key_int),
            &KNasEnc::new(&key_enc),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();

        let inner = Message::new_5gmm(crate::nas_5gs::AuthenticationResult::new(
            crate::nas_5gs::KeySetIdentifier::new(0),
            crate::nas_5gs::EapMessage::new(vec![0x03, 0x01, 0x00, 0x04]),
        ));

        let protected = tx
            .protect(
                &inner,
                SecurityHeaderType::IntegrityProtected,
                Direction::Downlink,
                NasConnection::Non3Gpp,
            )
            .unwrap();

        assert_eq!(
            tx.count_ref(Direction::Downlink, NasConnection::ThreeGpp),
            0
        );
        assert_eq!(tx.count_ref(Direction::Downlink, NasConnection::Non3Gpp), 1);

        let Verified { .. } = rx
            .unprotect(&protected, Direction::Downlink, NasConnection::Non3Gpp)
            .unwrap();

        assert_eq!(
            rx.count_ref(Direction::Downlink, NasConnection::ThreeGpp),
            0
        );
        assert_eq!(rx.count_ref(Direction::Downlink, NasConnection::Non3Gpp), 1);
    }

    #[test]
    fn test_protect_rejects_plain_5gsm_inner_message() {
        let mut ctx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x51u8; 16]),
            &KNasEnc::new(&[0x61u8; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();

        let inner = Message::new_5gsm(
            crate::nas_5gs::PduSessionEstablishmentRequest::new(
                crate::nas_5gs::IntegrityProtectionMaximumDataRate::default(),
            ),
            PduSessionId(1),
            Pti(1),
        );

        assert!(
            ctx.protect(
                &inner,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .is_err()
        );
    }

    #[test]
    fn persisted_5gs_context_and_algorithm_reselection_preserve_all_counts() {
        let kamf = KAmf::new(&[0x24; 32]);
        let mut context = SecurityContext::restore_from_kamf(
            &kamf,
            Algorithm::Aes,
            Algorithm::Aes,
            (Some(count(0x0012_3456)), Some(count(0x0000_abcd))),
            (Some(count(0x0000_1234)), None),
        )
        .unwrap();
        let old_keys = (
            context.core.keys.integrity.clone(),
            context.core.keys.ciphering.clone(),
        );
        assert_eq!(
            context.nas_count(Direction::Uplink, NasConnection::ThreeGpp),
            Some(count(0x0012_3456))
        );
        assert_eq!(
            context.nas_count(Direction::Downlink, NasConnection::ThreeGpp),
            Some(count(0x0000_abcd))
        );
        assert_eq!(
            context.nas_count(Direction::Uplink, NasConnection::Non3Gpp),
            Some(count(0x0000_1234))
        );
        assert_eq!(
            context.nas_count(Direction::Downlink, NasConnection::Non3Gpp),
            None
        );

        context
            .reselect_algorithms(&kamf, Algorithm::Snow3g, Algorithm::Snow3g)
            .unwrap();
        assert_eq!(context.integrity_algorithm(), Algorithm::Snow3g);
        assert_eq!(context.ciphering_algorithm(), Algorithm::Snow3g);
        assert_eq!(
            context.nas_count(Direction::Uplink, NasConnection::ThreeGpp),
            Some(count(0x0012_3456))
        );
        assert_eq!(
            context.nas_count(Direction::Downlink, NasConnection::ThreeGpp),
            Some(count(0x0000_abcd))
        );
        assert_eq!(
            context.nas_count(Direction::Uplink, NasConnection::Non3Gpp),
            Some(count(0x0000_1234))
        );
        assert_eq!(
            context.nas_count(Direction::Downlink, NasConnection::Non3Gpp),
            None
        );
        assert_ne!(
            (&context.core.keys.integrity, &context.core.keys.ciphering),
            (&old_keys.0, &old_keys.1)
        );

        // A direction whose COUNTs are all used protects nothing more.
        let reject = Message::decode(&[0x7e, 0x00, 0x44, 0x03]).unwrap();
        let sht = SecurityHeaderType::IntegrityProtected;
        assert_eq!(
            context.protect(&reject, sht, Direction::Downlink, NasConnection::Non3Gpp),
            Err(Error::NasCountExhausted)
        );
        assert!(
            context
                .protect(&reject, sht, Direction::Downlink, NasConnection::ThreeGpp)
                .is_ok()
        );
    }

    #[test]
    fn test_protect_rejects_invalid_new_context_sht_for_non_security_mode_command() {
        let mut ctx = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x71u8; 16]),
            &KNasEnc::new(&[0x81u8; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();

        let inner = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());

        assert!(
            ctx.protect(
                &inner,
                SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .is_err()
        );
    }

    #[test]
    fn protected_5gs_commits_authenticated_count_before_inner_validation() {
        let key = [0x29; 16];
        let mut sender = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key),
            &KNasEnc::new(&key),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut receiver = sender.clone();
        let inner = Message::new_5gmm(crate::nas_5gs::RegistrationComplete::new());
        let wire = sender
            .protect(
                &inner,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        let mut bad_epd = wire.clone();
        bad_epd[0] = 0;
        assert!(
            receiver
                .unprotect(&bad_epd, Direction::Uplink, NasConnection::ThreeGpp)
                .is_err()
        );
        assert_eq!(
            receiver.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            0
        );
        let mut bad_inner = wire.clone();
        bad_inner[9] = 0xff;
        let mac = nas_mac(
            &KNasInt::new(&key),
            NasCount::ZERO,
            NasConnection::ThreeGpp,
            Direction::Uplink,
            &bad_inner[6..],
            Algorithm::Aes,
        );
        bad_inner[2..6].copy_from_slice(&mac.to_be_bytes());
        assert!(
            receiver
                .unprotect(&bad_inner, Direction::Uplink, NasConnection::ThreeGpp)
                .is_err()
        );
        assert_eq!(
            receiver.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            1
        );
        assert!(
            receiver
                .unprotect(&wire, Direction::Uplink, NasConnection::ThreeGpp)
                .is_err()
        );
        assert_eq!(
            receiver.count_ref(Direction::Uplink, NasConnection::ThreeGpp),
            1
        );
    }

    #[test]
    fn the_connection_of_an_access_type_converts() {
        assert_eq!(
            NasConnection::try_from(AccessTypeValue::ThreeGppAccess).unwrap(),
            NasConnection::ThreeGpp
        );
        assert_eq!(
            NasConnection::try_from(AccessTypeValue::Non3GppAccess).unwrap(),
            NasConnection::Non3Gpp
        );
    }

    #[test]
    fn a_message_of_its_security_header_alone_is_too_short_and_uses_no_count() {
        // Seven octets: the security header, the code and the sequence number,
        // with no message under them. It is too short, with the code that it
        // has: no COUNT is used.
        let mut receiver = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x29; 16]),
            &KNasEnc::new(&[0x37; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        let mut wire = vec![0x7e, 0x01, 0, 0, 0, 0, 0x00];
        let mac = nas_mac(
            &KNasInt::new(&[0x29; 16]),
            count(0),
            NasConnection::ThreeGpp,
            Direction::Downlink,
            &wire[6..],
            Algorithm::Aes,
        );
        wire[2..6].copy_from_slice(&mac.to_be_bytes());
        // A header of seven octets is read, and one of fewer is not
        let mut other = wire.clone();
        other[0] = 0x2e;
        let error = receiver
            .unprotect(&other, Direction::Downlink, NasConnection::ThreeGpp)
            .unwrap_err();
        assert!(matches!(error, Error::DecodingError(_)), "{error:?}");
        for short in [&wire[..], &wire[..6], &wire[..1], &[][..]] {
            let error = receiver
                .unprotect(short, Direction::Downlink, NasConnection::ThreeGpp)
                .unwrap_err();
            let expected = match short.len() {
                7 => {
                    "cannot decode: expected a message after the security header, found none".into()
                }
                found => format!(
                    "cannot decode: expected at least 7 octets of a security header, found {found}"
                ),
            };
            assert_eq!(error.to_string(), expected);
        }
        // A plain 5GMM STATUS of 4 octets is plain, not short
        let error = receiver
            .unprotect(
                &[0x7e, 0, 0x64, 3],
                Direction::Downlink,
                NasConnection::ThreeGpp,
            )
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "cannot decode: expected a protected message, found a plain one"
        );
        // A message of 4G names its decoder, whatever its length
        let error = receiver
            .unprotect(&[0x27, 0x01], Direction::Downlink, NasConnection::ThreeGpp)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown protocol discriminator 0x27, which starts an EMM message: decode it with \
             `nas_eps`"
        );
        assert_eq!(
            receiver.count_ref(Direction::Downlink, NasConnection::ThreeGpp),
            0
        );
    }
}
