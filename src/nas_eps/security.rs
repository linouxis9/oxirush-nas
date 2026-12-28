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

//! The NAS security contexts of EPS (TS 33.401 §8, TS 24.301 §4.4).

use crate::common::{Core, Direction, Error, Keys, NextCount, Result, System};
use crate::nas_eps::{
    EPS_EMM_PROTOCOL_DISCRIMINATOR, EPS_ESM_PROTOCOL_DISCRIMINATOR, OwnedMessage,
    SecurityHeaderType,
};
use crate::prelude::*;
use core::convert::TryFrom;
use core::fmt;
use oxirush_utils::fields::{Borrowing, Copying, MakeOctets, Octets};
use oxirush_utils::identity::Algorithm;

use crate::nas_eps::{
    EmmMessage, EmmTransport, Message, SecurityAlgorithms, ServiceRequest,
    received_emm_data_container_is_valid, valid_emm_data_container,
};
use oxirush_security::NasCount;
use oxirush_security::nas_5gs::{KAmf, derive_mapped_kasme_handover, derive_mapped_kasme_idle};
use oxirush_security::nas_eps as eps;
use oxirush_security::nas_eps::{KAsme, KNasEnc, KNasInt, ReEstablishmentNasMac};

/// A message that a security context verified.
///
/// `Debug` prints the length of the plain octets, because they can contain a
/// password.
#[non_exhaustive]
#[derive(Clone, PartialEq)]
pub struct Verified<M, P = Vec<u8>> {
    /// The message, decoded. [`SecurityContext::unprotect_raw`] returns its
    /// plain octets here.
    pub message: M,
    /// The security header type of the message.
    pub security_header_type: SecurityHeaderType,
    /// The NAS COUNT of the message. Use the COUNT of a message that starts
    /// access security to derive K_eNB (TS 33.401 Annex A.3).
    pub count: NasCount,
    /// The plain octets of `message`, or the data container of an EMM
    /// TRANSPORT. It is `()` after [`SecurityContext::unprotect_raw`], which
    /// returns them as `message`.
    pub plain: P,
}

crate::common::display::debug_verified!();

/// The octets of a protected message before the plain one: the header, the MAC
/// and the sequence number.
const PROTECTED_HEADER: usize = 6;

/// The error for an authentic message whose plain octets are `plain`.
fn refused(error: Error, plain: &[u8]) -> Error {
    Error::AuthenticMessageRefused {
        error: Box::new(error),
        plain: plain.into(),
    }
}

/// Decodes `plain`, and checks that `sht` and `direction` allow the message.
/// `header` is the message of an EMM TRANSPORT.
fn received<'i, 'm, M: MakeOctets<'i, 'm>>(
    header: &[u8; PROTECTED_HEADER],
    plain: &'i [u8],
    sht: SecurityHeaderType,
    direction: Direction,
) -> Result<Message<'m>> {
    let refuse = |reason: &str| refused(Error::DecodingError(reason.into()), plain);
    if sht == SecurityHeaderType::SecurityHeaderForTheEmmTransportMessage {
        let &[_, a, b, c, d, sequence_number] = header;
        let transport = EmmTransport::new(u32::from_be_bytes([a, b, c, d]), sequence_number);
        return match plain {
            [] => Ok(Message::EmmTransport(transport)),
            _ if received_emm_data_container_is_valid(plain, direction == Direction::Downlink) => {
                let transport = transport.set_data_container(M::octets(plain));
                Ok(Message::EmmTransport(transport))
            }
            _ => Err(refuse(
                "expected the EMM TRANSPORT data container of its direction",
            )),
        };
    }
    let options = crate::DecodeOptions::STRICT.with_direction(direction);
    let message = Message::decode_by_with::<M>(plain, &mut crate::common::Reading::with(options))
        .map_err(|error| refused(error, plain))?;
    validate_sht_message(sht, &message, direction)
        .map_err(|_| refuse("expected the security header type of this message"))?;
    Ok(message)
}

/// Ciphers the value of the only container of a CONTROL PLANE SERVICE REQUEST.
fn cipher_control_plane_container(
    payload: &mut [u8],
    key: &KNasEnc,
    count: NasCount,
    direction: Direction,
    algorithm: Algorithm,
) -> Result<()> {
    let mut message = Message::decode(payload)?;
    let Message::Emm(_, EmmMessage::ControlPlaneServiceRequest(request)) = &mut message else {
        return Err(Error::DecodingError(
            "expected a CONTROL PLANE SERVICE REQUEST for partial ciphering".into(),
        ));
    };
    match (
        &mut request.esm_message_container,
        &mut request.nas_message_container,
    ) {
        (Some(container), None) => eps::nas_cipher(
            key,
            count,
            direction.into(),
            &mut container.value,
            algorithm,
        ),
        (None, Some(container)) => eps::nas_cipher(
            key,
            count,
            direction.into(),
            &mut container.value,
            algorithm,
        ),
        _ => {
            return Err(Error::DecodingError(
                "expected one message container for partial ciphering".into(),
            ));
        }
    }
    // Ciphering keeps the length of the value, and the message encodes to
    // the octets it was decoded from but for the value
    payload.copy_from_slice(&message.encode()?);
    Ok(())
}

fn validate_sht_message(
    sht: SecurityHeaderType,
    message: &Message,
    direction: Direction,
) -> Result<()> {
    if !matches!(message, Message::Emm(..) | Message::Esm(..)) {
        return Err(Error::EncodingError(
            "expected a plain EMM or ESM message inside a protected one".into(),
        ));
    }
    // TS 24.301 §8.2 and §8.3 give each message type its direction. The two DETACH REQUEST
    // messages have one type.
    let defined = match message {
        Message::Emm(_, EmmMessage::DetachRequestUeOriginating(_)) => {
            direction == Direction::Uplink
        }
        Message::Emm(_, EmmMessage::DetachRequestUeTerminated(_)) => {
            direction == Direction::Downlink
        }
        Message::Emm(_, inner) => inner.message_type().is_defined_in(direction),
        Message::Esm(_, inner) => inner.message_type().is_defined_in(direction),
        _ => true,
    };
    if !defined {
        return Err(Error::EncodingError(format!(
            "expected a message of the direction {direction:?}, found one of the other direction"
        )));
    }
    if let Message::Emm(_, inner) = message {
        match inner {
            EmmMessage::SecurityModeCommand(_)
                if sht != SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext
                    || direction != Direction::Downlink =>
            {
                return Err(Error::EncodingError(
                    "expected the header type \"integrity protected with new EPS security \
                     context\" for a SECURITY MODE COMMAND, which the network sends"
                        .into(),
                ));
            }
            EmmMessage::SecurityModeComplete(_)
                if sht != SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext
                    || direction != Direction::Uplink =>
            {
                return Err(Error::EncodingError(
                    "expected the header type \"integrity protected and ciphered with new EPS \
                     security context\" for a SECURITY MODE COMPLETE, which the UE sends"
                        .into(),
                ));
            }
            _ => {}
        }
    }
    if let Message::Emm(_, EmmMessage::ControlPlaneServiceRequest(request)) = message
        && sht
            != if request.esm_message_container.is_some() || request.nas_message_container.is_some()
            {
                SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage
            } else {
                SecurityHeaderType::IntegrityProtected
            }
    {
        return Err(Error::EncodingError(
            "expected the header type \"integrity protected and partially ciphered\" for a \
             CONTROL PLANE SERVICE REQUEST with a container, and \"integrity protected\" for one \
             without"
                .into(),
        ));
    }
    let valid = match sht {
        SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext => {
            matches!(message, Message::Emm(_, EmmMessage::SecurityModeCommand(_)))
        }
        SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext => {
            matches!(
                message,
                Message::Emm(_, EmmMessage::SecurityModeComplete(_))
            )
        }
        SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage => matches!(
            message,
            Message::Emm(_, EmmMessage::ControlPlaneServiceRequest(_))
        ),
        SecurityHeaderType::IntegrityProtectedAndCiphered => !matches!(
            message,
            Message::Emm(
                _,
                EmmMessage::AttachRequest(_) | EmmMessage::TrackingAreaUpdateRequest(_)
            )
        ),
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::EncodingError(
            "expected the security header type of this message".into(),
        ))
    }
}

/// The NAS security of one UE in 4G: its keys, its algorithms and its NAS
/// COUNTs.
///
/// The UE and the network each have one. [`Self::protect`] sends a message, and
/// [`Self::unprotect`] verifies and deciphers one.
///
/// | Create it with | When |
/// |----------------|------|
/// | [`Self::from_fresh_kasme`] | After an authentication |
/// | [`Self::restore_from_kasme`] | After a restart, from the COUNTs that you saved |
/// | [`Self::reselect_algorithms`] | To change the algorithms and keep the KASME |
/// | [`Self::from_mapped_kasme_idle`], [`Self::from_mapped_kasme_handover`] | When the UE moves from 5G |
///
/// Never start again at COUNT zero with the same KASME: two messages with the
/// same key and COUNT break the ciphering.
///
/// The context is not `Clone`. Its keys are wiped when it is dropped, and
/// `Debug` does not print them. It does not store the key set identifier.
///
/// ```rust
/// use oxirush_nas::identity::Algorithm;
/// use oxirush_nas::nas_eps::{KAsme, Message, SecurityContext, SecurityHeaderType};
/// use oxirush_nas::{Direction, NasCount};
///
/// // The MME and the UE have the same KASME and the same algorithms
/// let kasme = KAsme::new(&[0x11; 32]);
/// let (eia, eea) = (Algorithm::Aes, Algorithm::Snow3g);
/// let mut mme = SecurityContext::from_fresh_kasme(&kasme, eia, eea).unwrap();
/// let mut ue = SecurityContext::from_fresh_kasme(&kasme, eia, eea).unwrap();
///
/// // The MME sends an ATTACH REJECT, cause #3
/// let reject = Message::decode(&[0x07, 0x44, 0x03]).unwrap();
/// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
/// let octets = mme.protect(&reject, header, Direction::Downlink).unwrap();
///
/// // The UE receives it
/// let received = ue.unprotect(&octets, Direction::Downlink).unwrap();
/// assert_eq!(received.message, reject);
/// assert_eq!(received.count, NasCount::ZERO);
/// ```
#[cfg_attr(test, derive(Clone))]
pub struct SecurityContext {
    /// The keys, the algorithms and the COUNTs.
    core: Core<Eps>,
}

/// The system of the EPS contexts: KNASint and KNASenc of TS 33.401, the
/// codes of TS 24.301 §9.9.3.23, and one NAS connection, whose bearer is
/// zero (TS 33.401 §8.1.1 and §8.2).
pub(crate) enum Eps {}

impl System for Eps {
    type IntegrityKey = KNasInt;
    type CipheringKey = KNasEnc;
    type Connection = ();
    type Counts = [[NextCount; 2]; 1];
    type Accepted = [[u64; 2]; 1];
    const NAMES: (&'static str, &'static str) = ("EIA", "EEA");

    fn place((): ()) -> usize {
        0
    }

    fn bearer((): ()) -> oxirush_security::Bearer {
        oxirush_security::Bearer::ZERO
    }
}

/// Checks that `inner` is plain, and that `sht` and `direction` allow it.
fn check_protected(inner: &Message, sht: SecurityHeaderType, direction: Direction) -> Result<()> {
    if !matches!(inner, Message::Emm(..) | Message::Esm(..)) {
        return Err(Error::EncodingError(
            "expected a plain EMM or ESM message inside a protected one".into(),
        ));
    }
    if !matches!(
        sht,
        SecurityHeaderType::IntegrityProtected
            | SecurityHeaderType::IntegrityProtectedAndCiphered
            | SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext
            | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext
            | SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage
    ) {
        return Err(Error::SecurityRefused(format!(
            "expected the security header type of a protected message, found {sht:?}"
        )));
    }
    validate_sht_message(sht, inner, direction)
}

impl fmt::Debug for SecurityContext {
    /// The algorithms and the next NAS COUNTs, without the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityContext")
            .field("integrity_algorithm", &self.core.integrity)
            .field("ciphering_algorithm", &self.core.ciphering)
            .field("uplink_count", &self.nas_count(Direction::Uplink))
            .field("downlink_count", &self.nas_count(Direction::Downlink))
            .finish_non_exhaustive()
    }
}

impl SecurityContext {
    /// Creates a context from the NAS keys, with both COUNTs at zero.
    ///
    /// Call it once for a pair of keys. See [`Self::reselect_algorithms`] for
    /// an existing KASME.
    ///
    /// The integrity algorithm comes first. In
    /// [`SecurityAlgorithms::from_algorithms`], the ciphering algorithm does.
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

    /// Creates a context from a new KASME, with both COUNTs at zero.
    ///
    /// Call it once for a KASME. After that, use [`Self::reselect_algorithms`]
    /// or [`Self::restore_from_kasme`].
    ///
    /// The integrity algorithm comes first. In
    /// [`SecurityAlgorithms::from_algorithms`], the ciphering algorithm does.
    ///
    /// # Errors
    ///
    /// [`Error::SecurityRefused`] if `integrity` is `Null` and `ciphering` is
    /// not.
    pub fn from_fresh_kasme(
        kasme: &KAsme,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<Self> {
        let core = Core::derived(integrity, ciphering, |integrity, ciphering| Keys {
            integrity: eps::derive_knas_int(kasme, integrity),
            ciphering: eps::derive_knas_enc(kasme, ciphering),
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

    /// Returns the next NAS COUNT of a direction.
    ///
    /// It is the next COUNT to send, or the lowest COUNT to accept. It is
    /// `None` when every COUNT was used. The context then protects and accepts
    /// no more messages in this direction.
    pub fn nas_count(&self, direction: Direction) -> Option<NasCount> {
        self.core.count(direction, ()).get()
    }

    /// Sets the next NAS COUNT of a direction. `None` says that every COUNT was
    /// used.
    ///
    /// Never reuse a COUNT under the same keys. After a restart, use
    /// [`Self::restore_from_kasme`] with all saved COUNTs.
    ///
    /// The keys and the other COUNT do not change. Messages with a lower COUNT
    /// are replays from now on.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_eps::*;
    /// use oxirush_nas::{Direction, NasCount};
    ///
    /// let kasme = KAsme::new(&[0x11; 32]);
    /// let mut ue = SecurityContext::from_fresh_kasme(&kasme, Algorithm::Aes, Algorithm::Aes).unwrap();
    /// ue.set_nas_count(Direction::Uplink, Some(NasCount::new(7).unwrap()));
    /// assert_eq!(ue.nas_count(Direction::Uplink), NasCount::new(7).ok());
    /// ```
    pub fn set_nas_count(&mut self, direction: Direction, count: Option<NasCount>) {
        *self.core.count_mut(direction, ()) = NextCount::of(count);
    }

    /// Returns the size of the replay window. See [`Self::set_replay_window`].
    pub fn replay_window(&self) -> u8 {
        self.core.window()
    }

    /// Accepts messages that arrive out of order.
    ///
    /// It works as
    /// [`nas_5gs::SecurityContext::set_replay_window`](crate::nas_5gs::SecurityContext::set_replay_window).
    /// The window has no effect on a SERVICE REQUEST.
    ///
    /// # Errors
    ///
    /// [`Error::SecurityRefused`] if `size` is more than
    /// [`MAX_REPLAY_WINDOW`](crate::MAX_REPLAY_WINDOW).
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_eps::*;
    /// use oxirush_nas::Direction;
    ///
    /// let (int, enc) = (KNasInt::new(&[0x11; 16]), KNasEnc::new(&[0x22; 16]));
    /// let (eia, eea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut mme = SecurityContext::from_fresh_keys(&int, &enc, eia, eea).unwrap();
    /// let mut ue = SecurityContext::from_fresh_keys(&int, &enc, eia, eea).unwrap();
    /// ue.set_replay_window(32).unwrap();
    ///
    /// // Two EMM STATUS, of COUNT 0 and 1, which come in the other order, each once
    /// let status = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let first = mme.protect(&status, header, Direction::Downlink).unwrap();
    /// let second = mme.protect(&status, header, Direction::Downlink).unwrap();
    /// assert_eq!(ue.unprotect(&second, Direction::Downlink).unwrap().count.get(), 1);
    /// assert_eq!(ue.unprotect(&first, Direction::Downlink).unwrap().count.get(), 0);
    /// assert!(ue.unprotect(&first, Direction::Downlink).is_err());
    /// ```
    pub fn set_replay_window(&mut self, size: u8) -> Result<()> {
        self.core.set_window(size)
    }

    /// Creates a context from a KASME that was used before, and its next
    /// COUNTs.
    ///
    /// `uplink` and `downlink` are the COUNTs that [`Self::nas_count`]
    /// returned. `None` is a direction whose COUNTs were all used.
    ///
    /// TS 24.301 §4.4.3.1 stores the highest COUNT that was received. If your
    /// COUNTs come from another program, add one to that of the receiving
    /// direction.
    ///
    /// Restore the algorithms in use when you saved the COUNTs. With EIA0,
    /// saved COUNTs cannot show whether a counter wrapped. The restored
    /// context permits only EIA0 until the UE authenticates again.
    ///
    /// The integrity algorithm comes first. In
    /// [`SecurityAlgorithms::from_algorithms`], the ciphering algorithm does.
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_fresh_kasme`].
    pub fn restore_from_kasme(
        kasme: &KAsme,
        integrity: Algorithm,
        ciphering: Algorithm,
        counts: (Option<NasCount>, Option<NasCount>),
    ) -> Result<Self> {
        let mut context = Self::from_fresh_kasme(kasme, integrity, ciphering)?;
        context.set_counts(counts.0, counts.1);
        context.core.mark_restored();
        Ok(context)
    }

    /// Sets the next COUNTs of both directions.
    fn set_counts(&mut self, uplink: Option<NasCount>, downlink: Option<NasCount>) {
        *self.core.count_mut(Direction::Uplink, ()) = NextCount::of(uplink);
        *self.core.count_mut(Direction::Downlink, ()) = NextCount::of(downlink);
    }

    /// Derives the NAS keys of other algorithms from the same KASME. The COUNTs
    /// do not change.
    ///
    /// The integrity algorithm comes first. In
    /// [`SecurityAlgorithms::from_algorithms`], the ciphering algorithm does.
    ///
    /// # Errors
    ///
    /// - [`Error::SecurityRefused`] if `integrity` is `Null` and `ciphering` is
    ///   not.
    /// - [`Error::NasCountExhausted`] when leaving EIA0 after a COUNT
    ///   wrapped or the context was restored with EIA0. Authenticate again
    ///   before selecting a non-null integrity algorithm.
    pub fn reselect_algorithms(
        &mut self,
        kasme: &KAsme,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<()> {
        // A key that is replaced is wiped as it is dropped.
        let derive = |integrity, ciphering| Keys {
            integrity: eps::derive_knas_int(kasme, integrity),
            ciphering: eps::derive_knas_enc(kasme, ciphering),
        };
        self.core.reselect(integrity, ciphering, derive)
    }

    /// Derives the 4G context of a UE that moves from 5G in idle mode.
    ///
    /// `ul_nas_count_used` is the 5G uplink COUNT of the TRACKING AREA UPDATE
    /// REQUEST or ATTACH REQUEST. The next uplink COUNT is the one after it.
    /// `dl_nas_count` is the next downlink COUNT.
    ///
    /// # Errors
    ///
    /// [`Error::NasCountExhausted`] if there is no COUNT after
    /// `ul_nas_count_used`. [`Error::SecurityRefused`] as for
    /// [`Self::from_fresh_kasme`].
    pub fn from_mapped_kasme_idle(
        kamf: &KAmf,
        ul_nas_count_used: NasCount,
        dl_nas_count: NasCount,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<Self> {
        // The mapped context goes on from the COUNT after the one that was
        // used, and there is none after the last.
        let ul_count = ul_nas_count_used
            .next()
            .map_err(|_| Error::NasCountExhausted)?;
        let mut context = oxirush_security::wiped(|| {
            let kasme = derive_mapped_kasme_idle(kamf, ul_nas_count_used);
            Self::from_fresh_kasme(&kasme, integrity, ciphering)
        })?;
        context.set_counts(Some(ul_count), Some(dl_nas_count));
        Ok(context)
    }

    /// Derives the 4G context of a UE that is handed over from 5G.
    ///
    /// `dl_nas_count_used` is the 5G downlink COUNT of the handover. The next
    /// downlink COUNT is the one after it. `ul_nas_count` is the next uplink
    /// COUNT.
    ///
    /// # Errors
    ///
    /// [`Error::NasCountExhausted`] if there is no COUNT after
    /// `dl_nas_count_used`. [`Error::SecurityRefused`] as for
    /// [`Self::from_fresh_kasme`].
    pub fn from_mapped_kasme_handover(
        kamf: &KAmf,
        ul_nas_count: NasCount,
        dl_nas_count_used: NasCount,
        integrity: Algorithm,
        ciphering: Algorithm,
    ) -> Result<Self> {
        let dl_count = dl_nas_count_used
            .next()
            .map_err(|_| Error::NasCountExhausted)?;
        let mut context = oxirush_security::wiped(|| {
            let kasme = derive_mapped_kasme_handover(kamf, dl_nas_count_used);
            Self::from_fresh_kasme(&kasme, integrity, ciphering)
        })?;
        context.set_counts(Some(ul_nas_count), Some(dl_count));
        Ok(context)
    }

    /// Creates a SERVICE REQUEST. This message is the only one with a MAC of 16
    /// bits. The uplink COUNT advances by one.
    ///
    /// # Errors
    ///
    /// - [`Error::EncodingError`]: `ksi` is 7 or more.
    /// - [`Error::NasCountExhausted`]: every uplink COUNT was used.
    pub fn protect_service_request(&mut self, ksi: u8) -> Result<ServiceRequest> {
        if ksi >= 7 {
            return Err(Error::EncodingError(
                "expected a key set identifier from 0 to 6 for a SERVICE REQUEST".into(),
            ));
        }
        let count = self.core.count(Direction::Uplink, ()).to_send()?;
        let ksi_and_sequence_number = (ksi << 5) | (count.sequence_number() & 0x1f);
        let mac = eps::service_request_short_mac(
            &self.core.keys.integrity,
            count,
            // The security header type 12 of a SERVICE REQUEST, as `new` writes it
            (12 << 4) | EPS_EMM_PROTOCOL_DISCRIMINATOR,
            ksi_and_sequence_number,
            self.core.integrity,
        )
        .map_err(|error| Error::EncodingError(error.to_string()))?;
        self.core.advance(Direction::Uplink, (), count);
        Ok(ServiceRequest::new(ksi_and_sequence_number, mac))
    }

    /// Verifies a SERVICE REQUEST, and returns its COUNT to derive K_eNB with.
    /// The uplink COUNT advances.
    ///
    /// # Errors
    ///
    /// - [`Error::IntegrityCheckFailed`]: the MAC is wrong, or the message is a
    ///   replay.
    /// - [`Error::DecodingError`]: the key set identifier is 7, or the header
    ///   is not that of a SERVICE REQUEST.
    /// - [`Error::NasCountExhausted`]: every uplink COUNT was used.
    pub fn unprotect_service_request(&mut self, request: &ServiceRequest) -> Result<NasCount> {
        if !(12..=15).contains(&request.security_header_type) {
            return Err(Error::DecodingError(
                "expected the security header type of a SERVICE REQUEST".into(),
            ));
        }
        if request.ksi_and_sequence_number >> 5 == 7 {
            return Err(Error::DecodingError(
                "expected a key set identifier from 0 to 6 in the SERVICE REQUEST, found 7".into(),
            ));
        }
        let sequence_number = request.ksi_and_sequence_number & 0x1f;
        let lowest = self.core.count(Direction::Uplink, ());
        let count = lowest.received(sequence_number, 5, self.core.wraps())?;
        let mac = eps::service_request_short_mac(
            &self.core.keys.integrity,
            count,
            (request.security_header_type << 4) | EPS_EMM_PROTOCOL_DISCRIMINATOR,
            request.ksi_and_sequence_number,
            self.core.integrity,
        )
        .map_err(|error| Error::DecodingError(error.to_string()))?;
        let received = request.message_authentication_code.to_be_bytes();
        self.core.check(&received, &mac.to_be_bytes())?;
        self.core.advance(Direction::Uplink, (), count);
        Ok(count)
    }

    /// Computes the NAS MACs of an RRC connection re-establishment, in the UE
    /// (TS 33.401 §7.4.4).
    ///
    /// Returns the uplink MAC to send and the downlink MAC to expect.
    /// `target_cell_id` is the E-UTRAN cell identifier, of 28 bits. The uplink
    /// COUNT advances by one.
    ///
    /// # Errors
    ///
    /// - [`Error::EncodingError`]: `target_cell_id` has more than 28 bits.
    /// - [`Error::NasCountExhausted`]: every uplink COUNT was used.
    pub fn protect_re_establishment(
        &mut self,
        target_cell_id: u32,
    ) -> Result<ReEstablishmentNasMac> {
        let count = self.core.count(Direction::Uplink, ()).to_send()?;
        let mac = eps::re_establishment_nas_mac(
            &self.core.keys.integrity,
            count,
            target_cell_id,
            self.core.integrity,
        )
        .map_err(|_| {
            Error::EncodingError("expected an E-UTRAN cell identifier of 28 bits".into())
        })?;
        self.core.advance(Direction::Uplink, (), count);
        Ok(mac)
    }

    /// Verifies the uplink NAS MAC of an RRC connection re-establishment, in
    /// the MME, and returns the downlink MAC to send back.
    ///
    /// `count_lsb` is the low 5 bits of the COUNT, from the RRC message. The
    /// uplink COUNT advances.
    ///
    /// # Errors
    ///
    /// The context does not change after an error.
    ///
    /// - [`Error::IntegrityCheckFailed`]: the MAC is wrong.
    /// - [`Error::DecodingError`]: `count_lsb` has more than 5 bits, or
    ///   `target_cell_id` more than 28.
    /// - [`Error::NasCountExhausted`]: every uplink COUNT was used.
    pub fn verify_re_establishment(
        &mut self,
        count_lsb: u8,
        ul_nas_mac: u16,
        target_cell_id: u32,
    ) -> Result<u16> {
        if count_lsb > 0x1f {
            return Err(Error::DecodingError(
                "expected a NAS COUNT field of 5 bits for the re-establishment".into(),
            ));
        }
        let lowest = self.core.count(Direction::Uplink, ());
        let count = lowest.received(count_lsb, 5, self.core.wraps())?;
        let mac = eps::re_establishment_nas_mac(
            &self.core.keys.integrity,
            count,
            target_cell_id,
            self.core.integrity,
        )
        .map_err(|_| {
            Error::DecodingError("expected an E-UTRAN cell identifier of 28 bits".into())
        })?;
        let (received, expected) = (ul_nas_mac.to_be_bytes(), mac.ul_nas_mac.to_be_bytes());
        self.core.check(&received, &expected)?;
        self.core.advance(Direction::Uplink, (), count);
        Ok(mac.dl_nas_mac)
    }

    /// Encodes a message, ciphers it if the security header type says so, and
    /// adds the security header with the MAC.
    ///
    /// The COUNT of the direction advances by one.
    ///
    /// # Errors
    ///
    /// The COUNT does not advance after an error. Such errors are:
    ///
    /// - [`Error::EncodingError`]: the message does not encode, or the header
    ///   type or the direction does not allow it.
    /// - [`Error::SecurityRefused`]: the header type does not protect a message.
    /// - [`Error::NasCountExhausted`]: every COUNT of the direction was used.
    pub fn protect(
        &mut self,
        inner: &Message,
        sht: SecurityHeaderType,
        direction: Direction,
    ) -> Result<Vec<u8>> {
        let mut out =
            Vec::with_capacity(PROTECTED_HEADER + crate::common::Encode::encoded_capacity(inner));
        self.protect_into(inner, sht, direction, &mut out)?;
        Ok(out)
    }

    /// [`Self::protect`], at the end of `out`.
    ///
    /// Reuse `out` to save an allocation for each message. After an error,
    /// `out` is as it was before.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_eps::*;
    /// use oxirush_nas::Direction;
    ///
    /// let (int, enc) = (KNasInt::new(&[0x11; 16]), KNasEnc::new(&[0x22; 16]));
    /// let (eia, eea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut mme = SecurityContext::from_fresh_keys(&int, &enc, eia, eea).unwrap();
    /// let mut ue = SecurityContext::from_fresh_keys(&int, &enc, eia, eea).unwrap();
    ///
    /// // One buffer for the downlink messages of a UE
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let mut buffer = Vec::with_capacity(1500);
    /// for cause in [3, 6] {
    ///     buffer.clear();
    ///     let status = Message::new_emm(EmmStatus::new(EmmCause::new(cause)));
    ///     mme.protect_into(&status, header, Direction::Downlink, &mut buffer).unwrap();
    ///     assert_eq!(ue.unprotect(&buffer, Direction::Downlink).unwrap().message, status);
    /// }
    /// ```
    pub fn protect_into(
        &mut self,
        inner: &Message,
        sht: SecurityHeaderType,
        direction: Direction,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        check_protected(inner, sht, direction)?;
        let write = |out: &mut Vec<u8>| crate::Encode::encode_into(inner, out);
        self.protect_envelope(out, write, sht, direction)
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
    pub fn protect_opaque_payload(
        &mut self,
        inner_bytes: Vec<u8>,
        sht: SecurityHeaderType,
        direction: Direction,
    ) -> Result<Vec<u8>> {
        if !matches!(
            sht,
            SecurityHeaderType::IntegrityProtected
                | SecurityHeaderType::IntegrityProtectedAndCiphered
                | SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext
                | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext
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
        self.protect_envelope(&mut out, write, sht, direction)?;
        Ok(out)
    }

    /// The message under its security header, ciphered if the header type says
    /// so (TS 24.301 §4.4.5).
    fn protect_envelope(
        &mut self,
        out: &mut Vec<u8>,
        write: impl FnOnce(&mut Vec<u8>) -> Result<()>,
        sht: SecurityHeaderType,
        direction: Direction,
    ) -> Result<()> {
        let header = [((sht as u8) << 4) | EPS_EMM_PROTOCOL_DISCRIMINATOR];
        let cipher = |core: &Core<Eps>, count, payload: &mut [u8]| match sht {
            SecurityHeaderType::IntegrityProtectedAndCiphered
            | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext => {
                core.cipher(count, (), direction, payload);
                Ok(())
            }
            SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage => {
                let (key, algorithm) = (&core.keys.ciphering, core.ciphering);
                cipher_control_plane_container(payload, key, count, direction, algorithm)
            }
            _ => Ok(()),
        };
        self.core.seal(out, &header, write, direction, (), cipher)
    }

    /// Creates an EMM TRANSPORT with a data container, which is ciphered. The
    /// COUNT of the direction advances by one.
    ///
    /// # Errors
    ///
    /// - [`Error::EncodingError`]: the direction does not allow this container.
    /// - [`Error::NasCountExhausted`]: every COUNT of the direction was used.
    pub fn protect_emm_transport(
        &mut self,
        data_container: Option<&[u8]>,
        direction: Direction,
    ) -> Result<Vec<u8>> {
        if data_container
            .is_some_and(|data| !valid_emm_data_container(data, direction == Direction::Downlink))
        {
            return Err(Error::EncodingError(
                "expected the EMM TRANSPORT data container of its direction".into(),
            ));
        }
        // The complete data container is ciphered as one unit
        let payload = data_container.unwrap_or_default();
        let mut out = Vec::with_capacity(PROTECTED_HEADER + payload.len());
        let write = |out: &mut Vec<u8>| {
            out.extend_from_slice(payload);
            Ok(())
        };
        let cipher = |core: &Core<Eps>, count, payload: &mut [u8]| {
            core.cipher(count, (), direction, payload);
            Ok(())
        };
        // The security header type 1011 of an EMM TRANSPORT
        self.core
            .seal(&mut out, &[0xb7], write, direction, (), cipher)?;
        Ok(out)
    }

    /// Verifies the MAC of a received message, deciphers it and decodes it.
    ///
    /// The COUNT of the direction advances if the MAC is right, even if the
    /// message is then refused.
    ///
    /// With EIA0, no MAC is checked and no message is a replay. For a SERVICE
    /// REQUEST, use [`Self::unprotect_service_request`].
    ///
    /// A UE reads the algorithms in a SECURITY MODE COMMAND before it can
    /// verify the command. The example of
    /// [`nas_5gs::SecurityContext::unprotect`](crate::nas_5gs::SecurityContext::unprotect)
    /// shows how.
    ///
    /// # Errors
    ///
    /// - [`Error::IntegrityCheckFailed`]: the MAC is wrong, or the message is a
    ///   replay. [`Message::decode`] still reads a message that is not
    ///   ciphered. TS 24.301 §4.4.4.3 lists the messages that a receiver
    ///   processes in that case.
    /// - [`Error::AuthenticMessageRefused`]: the MAC is right, but the message
    ///   does not decode or is not allowed. [`Message::answer_to_refused`]
    ///   returns the answer.
    /// - [`Error::NasCountExhausted`]: every COUNT of the direction was used, or
    ///   the sequence number needs a COUNT above the last one. The MAC was not
    ///   checked, so a forged message can also cause this error.
    /// - [`Error::DecodingError`], [`Error::UnknownProtocolDiscriminator`] and
    ///   [`Error::ReservedSecurityHeaderType`]: this is no protected message.
    pub fn unprotect(
        &mut self,
        data: &[u8],
        direction: Direction,
    ) -> Result<Verified<OwnedMessage>> {
        let (header, sht, count) = self.verify(data, direction)?;
        let mut plain = data[PROTECTED_HEADER..].to_vec();
        self.decipher(&mut plain, sht, count, direction)?;
        Ok(Verified {
            message: received::<Copying>(&header, &plain, sht, direction)?,
            security_header_type: sht,
            count,
            plain,
        })
    }

    /// [`Self::unprotect`] in the buffer of the received message.
    ///
    /// `data` is deciphered in place, and the message borrows from it. After an
    /// error, `data` may be deciphered.
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_eps::*;
    /// use oxirush_nas::Direction;
    ///
    /// let kasme = KAsme::new(&[0x11; 32]);
    /// let (eia, eea) = (Algorithm::Aes, Algorithm::Snow3g);
    /// let mut mme = SecurityContext::from_fresh_kasme(&kasme, eia, eea).unwrap();
    /// let mut ue = SecurityContext::from_fresh_kasme(&kasme, eia, eea).unwrap();
    /// let status = Message::decode(&[0x07, 0x60, 0x16]).unwrap();
    /// let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    /// let mut buffer = ue.protect(&status, header, Direction::Uplink).unwrap();
    ///
    /// let verified = mme.unprotect_in_place(&mut buffer, Direction::Uplink).unwrap();
    /// assert_eq!(verified.message, status);
    /// assert_eq!(verified.plain, [0x07, 0x60, 0x16]);
    /// ```
    pub fn unprotect_in_place<'a>(
        &mut self,
        data: &'a mut [u8],
        direction: Direction,
    ) -> Result<Verified<Message<'a>, Octets<'a>>> {
        let (header, sht, count) = self.verify(data, direction)?;
        let plain = &mut data[PROTECTED_HEADER..];
        self.decipher(plain, sht, count, direction)?;
        let plain = &*plain;
        Ok(Verified {
            message: received::<Borrowing>(&header, plain, sht, direction)?,
            security_header_type: sht,
            count,
            plain: plain.into(),
        })
    }

    /// [`Self::unprotect`] that returns the plain octets of the message, or the
    /// data container of an EMM TRANSPORT.
    ///
    /// The checks and the errors are the same.
    pub fn unprotect_raw(
        &mut self,
        data: &[u8],
        direction: Direction,
    ) -> Result<Verified<Vec<u8>, ()>> {
        let (header, sht, count) = self.verify(data, direction)?;
        let mut plain = data[PROTECTED_HEADER..].to_vec();
        self.decipher(&mut plain, sht, count, direction)?;
        received::<Borrowing>(&header, &plain, sht, direction)?;
        Ok(Verified {
            message: plain,
            security_header_type: sht,
            count,
            plain: (),
        })
    }

    /// Checks the MAC of `data` and uses its COUNT. Returns the security
    /// header, its type and the COUNT.
    fn verify(
        &mut self,
        data: &[u8],
        direction: Direction,
    ) -> Result<([u8; PROTECTED_HEADER], SecurityHeaderType, NasCount)> {
        let short = || crate::common::short_header(PROTECTED_HEADER, data.len());
        let first = *data.first().ok_or_else(short)?;
        match first & 0x0f {
            EPS_EMM_PROTOCOL_DISCRIMINATOR => {}
            EPS_ESM_PROTOCOL_DISCRIMINATOR => {
                return Err(Error::DecodingError(
                    "expected a protected message, found a plain ESM message".into(),
                ));
            }
            _ => return Err(Error::UnknownProtocolDiscriminator(first)),
        }
        // Before the length: a SERVICE REQUEST and some plain messages are shorter
        let sht = SecurityHeaderType::try_from(first >> 4)?;
        if !matches!(
            sht,
            SecurityHeaderType::IntegrityProtected
                | SecurityHeaderType::IntegrityProtectedAndCiphered
                | SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext
                | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext
                | SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage
                | SecurityHeaderType::SecurityHeaderForTheEmmTransportMessage
        ) {
            return Err(Error::DecodingError(match sht {
                SecurityHeaderType::PlainNasMessageNotSecurityProtected => {
                    "expected a protected message, found a plain one".into()
                }
                _ => "expected a protected message, found a SERVICE REQUEST (use \
                      `unprotect_service_request`)"
                    .into(),
            }));
        }
        let header = *data.first_chunk().ok_or_else(short)?;
        // TS 24.301 §4.4.3.3 commits the received NAS COUNT after successful
        // integrity verification. Inner syntax and header-pairing checks must
        // not make an authenticated COUNT reusable.
        let count = self.core.open(data, 1, direction, ())?;
        Ok((header, sht, count))
    }

    /// Deciphers what the security header type `sht` says is ciphered in
    /// `plain`.
    fn decipher(
        &self,
        plain: &mut [u8],
        sht: SecurityHeaderType,
        count: NasCount,
        direction: Direction,
    ) -> Result<()> {
        match sht {
            SecurityHeaderType::IntegrityProtectedAndCiphered
            | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext
            | SecurityHeaderType::SecurityHeaderForTheEmmTransportMessage => {
                self.core.cipher(count, (), direction, plain);
                Ok(())
            }
            SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage => {
                let (key, algorithm) = (&self.core.keys.ciphering, self.core.ciphering);
                cipher_control_plane_container(plain, key, count, direction, algorithm)
                    .map_err(|error| refused(error, plain))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
impl SecurityContext {
    /// The next COUNT of a direction, as the context keeps it.
    fn count_ref(&self, direction: Direction) -> NextCount {
        self.core.count(direction, ())
    }

    /// The next COUNT of a direction, to set it.
    fn count_mut(&mut self, direction: Direction) -> &mut NextCount {
        self.core.count_mut(direction, ())
    }
}

#[cfg(all(test, feature = "security"))]
mod tests {
    use super::*;
    use oxirush_utils::identity::Algorithm;

    /// A NAS COUNT of a message.
    fn count(count: u32) -> NasCount {
        NasCount::new(count).unwrap()
    }
    use crate::common::Validate;
    use crate::nas_eps::{
        ControlPlaneServiceRequest, EmmMessage, EmmStatus, PdnConnectivityRequest,
        SecurityModeCommand, SecurityModeComplete,
    };
    use crate::nas_eps::{
        ControlPlaneServiceType, EmmCause, EsmMessageContainer, KeySetIdentifier, MessageContainer,
        PdnType, RequestType, SecurityAlgorithms, UeSecurityCapability,
    };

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
        let downlink = Direction::Downlink;
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        let expected = (context.clone()).protect(&message, sht, downlink);
        let mut buffer = vec![1, 2, 3];
        (context.protect_into(&message, sht, downlink, &mut buffer)).unwrap();
        assert_eq!(buffer[..3], [1, 2, 3]);
        assert_eq!(buffer[3..], expected.unwrap());
        assert_eq!(context.nas_count(downlink), Some(count(1)));

        // A header whose message type is not that of the message
        let Message::Emm(mut header, inner) = message else {
            unreachable!()
        };
        header.message_type = crate::nas_eps::EmmMessageType::AttachAccept;
        let mismatched = Message::Emm(header, inner);
        let mut buffer = vec![1, 2, 3];
        let refused = context.protect_into(&mismatched, sht, downlink, &mut buffer);
        assert!(
            matches!(refused, Err(Error::EncodingError(_))),
            "{refused:?}"
        );
        assert_eq!(buffer, [1, 2, 3]);
        assert_eq!(context.nas_count(downlink), Some(count(1)));
    }

    #[test]
    fn security_mode_requires_its_header_and_direction() {
        let command = Message::new_emm(SecurityModeCommand::new(
            SecurityAlgorithms::new(0),
            KeySetIdentifier::new(0),
            UeSecurityCapability::new(vec![0; 2]),
        ));
        let complete = Message::new_emm(SecurityModeComplete::new());
        let cases = [
            (
                &command,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                Direction::Downlink,
            ),
            (
                &command,
                SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext,
                Direction::Uplink,
            ),
            (
                &complete,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
            ),
            (
                &complete,
                SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext,
                Direction::Downlink,
            ),
        ];
        for (message, sht, direction) in cases {
            let mut context = context();
            assert!(context.protect(message, sht, direction).is_err());
            assert_eq!(
                (
                    context.count_ref(Direction::Uplink),
                    context.count_ref(Direction::Downlink)
                ),
                ((0).into(), (0).into())
            );
        }
        assert!(
            context()
                .protect(
                    &command,
                    SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext,
                    Direction::Downlink,
                )
                .is_ok()
        );
        assert!(
            context()
                .protect(
                    &complete,
                    SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext,
                    Direction::Uplink,
                )
                .is_ok()
        );
    }

    #[test]
    fn mapped_5gs_context_copies_counts_and_uses_mapped_key() {
        let kamf = KAmf::new(&core::array::from_fn(|i| i as u8));
        let kasme = derive_mapped_kasme_idle(&kamf, count(0x1234));
        let expected =
            SecurityContext::from_fresh_kasme(&kasme, Algorithm::Aes, Algorithm::Aes).unwrap();
        let context = SecurityContext::from_mapped_kasme_idle(
            &kamf,
            count(0x1234),
            count(0x5678),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        assert_eq!(context.core.keys.integrity, expected.core.keys.integrity);
        assert_eq!(context.core.keys.ciphering, expected.core.keys.ciphering);
        assert_eq!(
            (
                context.count_ref(Direction::Uplink),
                context.count_ref(Direction::Downlink)
            ),
            ((0x1235).into(), (0x5678).into())
        );
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        let wire = context
            .clone()
            .protect(
                &message,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                Direction::Uplink,
            )
            .unwrap();
        assert_eq!(wire, [0x27, 0x3b, 0xa8, 0xe0, 0xf4, 0x35, 0xbb, 0x27, 0x2e]);

        let handover = SecurityContext::from_mapped_kasme_handover(
            &kamf,
            count(0x1234),
            count(0x5678),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        assert_ne!(handover.core.keys.integrity, context.core.keys.integrity);
        assert_eq!(
            (
                handover.count_ref(Direction::Uplink),
                handover.count_ref(Direction::Downlink)
            ),
            ((0x1234).into(), (0x5679).into())
        );
        let wire = handover
            .clone()
            .protect(
                &message,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                Direction::Downlink,
            )
            .unwrap();
        assert_eq!(wire, [0x27, 0x77, 0x6a, 0x52, 0xea, 0x79, 0x31, 0x21, 0x28]);
        assert!(
            SecurityContext::from_mapped_kasme_idle(
                &kamf,
                NasCount::MAX,
                NasCount::ZERO,
                Algorithm::Aes,
                Algorithm::Aes,
            )
            .is_err()
        );
        assert!(
            SecurityContext::from_mapped_kasme_handover(
                &kamf,
                NasCount::ZERO,
                NasCount::MAX,
                Algorithm::Aes,
                Algorithm::Aes,
            )
            .is_err()
        );
    }

    fn context() -> SecurityContext {
        SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x11; 16]),
            &KNasEnc::new(&[0x22; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap()
    }

    #[test]
    fn a_context_is_shown_without_its_keys_and_gives_the_count_it_verified_with() {
        let mut sender = context();
        *sender.count_mut(Direction::Uplink) = (0x0000_02fe).into();
        let mut receiver = sender.clone();
        let shown = format!("{receiver:?}");
        assert_eq!(
            shown,
            "SecurityContext { integrity_algorithm: Aes, ciphering_algorithm: Aes, \
             uplink_count: Some(NasCount(766)), downlink_count: Some(NasCount(0)), .. }"
        );
        // Neither a key nor one of its octets
        assert!(!shown.contains("11") && !shown.contains("22") && !shown.contains("17"));
        // What a UE costs: the place of the keys, the algorithms, two COUNTs
        // and the place of a replay window, and the two keys in the heap
        #[cfg(target_pointer_width = "64")]
        assert_eq!(core::mem::size_of::<SecurityContext>(), 32);
        assert_eq!(core::mem::size_of::<Keys<KNasInt, KNasEnc>>(), 32);

        // The COUNT of each message that is verified, across a wrap of the
        // sequence number
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        for expected in [0x02fe, 0x02ff, 0x0300] {
            let wire = sender.protect(&message, sht, Direction::Uplink).unwrap();
            let verified = receiver.unprotect(&wire, Direction::Uplink).unwrap();
            assert_eq!(verified.count, count(expected));
            assert_eq!(verified.security_header_type, sht);
            assert_eq!(verified.message, message);
        }
        // A short SERVICE REQUEST carries five bits of it
        let request = sender.protect_service_request(1).unwrap();
        assert_eq!(
            receiver.unprotect_service_request(&request),
            Ok(count(0x0301))
        );
    }

    #[test]
    fn opaque_payload_preserves_malformed_bytes_and_authenticates_all_regular_headers() {
        let inner = vec![0x07, 0xff, 0x20, 0x02, 0xbb, 0xaa, 0x20, 0x01, 0xcc];
        for direction in [Direction::Uplink, Direction::Downlink] {
            for sht in [
                SecurityHeaderType::IntegrityProtected,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext,
                SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext,
            ] {
                let mut sender = context();
                match direction {
                    Direction::Uplink => *sender.count_mut(Direction::Uplink) = (0x1234).into(),
                    Direction::Downlink => *sender.count_mut(Direction::Downlink) = (0x1234).into(),
                }
                let refused = Message::decode(&inner).map_or(true, |message| {
                    sender.protect(&message, sht, direction).is_err()
                });
                assert!(refused);
                assert_eq!(sender.count_ref(direction), 0x1234);
                let mut receiver = sender.clone();
                let mut tampered_receiver = receiver.clone();
                let wire = sender
                    .protect_opaque_payload(inner.clone(), sht, direction)
                    .unwrap();
                let mut payload = inner.clone();
                if matches!(sht as u8, 2 | 4) {
                    eps::nas_cipher(
                        &KNasEnc::new(&[0x22; 16]),
                        count(0x1234),
                        direction.into(),
                        &mut payload,
                        Algorithm::Aes,
                    );
                }
                assert_eq!(wire[0], ((sht as u8) << 4) | 7);
                assert_eq!(wire[5], 0x34);
                assert_eq!(&wire[6..], payload);
                let mac = eps::nas_mac(
                    &KNasInt::new(&[0x11; 16]),
                    count(0x1234),
                    direction.into(),
                    &wire[5..],
                    Algorithm::Aes,
                );
                assert_eq!(&wire[1..5], mac.to_be_bytes());
                if matches!(sht as u8, 2 | 4) {
                    eps::nas_cipher(
                        &KNasEnc::new(&[0x22; 16]),
                        count(0x1234),
                        direction.into(),
                        &mut payload,
                        Algorithm::Aes,
                    );
                }
                assert_eq!(payload, inner);
                assert_eq!(sender.count_ref(direction), 0x1235);
                assert_eq!(
                    sender.count_ref(if direction == Direction::Uplink {
                        Direction::Downlink
                    } else {
                        Direction::Uplink
                    }),
                    0
                );
                assert_eq!(sender.core.keys.integrity, [0x11; 16]);
                assert_eq!(sender.core.keys.ciphering, [0x22; 16]);
                let mut tampered = wire.clone();
                tampered[1] ^= 1;
                assert!(matches!(
                    tampered_receiver.unprotect_raw(&tampered, direction),
                    Err(Error::IntegrityCheckFailed)
                ));
                assert_eq!(tampered_receiver.count_ref(direction), 0x1234);
                // The code is right and the message is refused for what it
                // is, with its COUNT used.
                assert_eq!(
                    receiver.unprotect_raw(&wire, direction),
                    Err(Error::AuthenticMessageRefused {
                        error: Box::new(Error::UnknownMessageType(0xff)),
                        plain: inner.clone().into(),
                    })
                );
                assert_eq!(receiver.count_ref(direction), 0x1235);
            }
        }
    }

    #[test]
    fn opaque_payload_matches_checked_protection_without_relaxing_checked_headers_or_direction() {
        let inner = vec![0x07, 0x60, 0x03]; // EMM STATUS.
        let mut sender = context();
        let mut receiver = context();
        for sht in [
            SecurityHeaderType::IntegrityProtected,
            SecurityHeaderType::IntegrityProtectedAndCiphered,
        ] {
            let message = Message::decode(&inner).unwrap();
            let checked = (sender.clone())
                .protect(&message, sht, Direction::Uplink)
                .unwrap();
            let opaque = sender
                .protect_opaque_payload(inner.clone(), sht, Direction::Uplink)
                .unwrap();
            assert_eq!(opaque, checked);
            let raw = receiver.unprotect_raw(&opaque, Direction::Uplink).unwrap();
            assert_eq!(
                (raw.message, raw.security_header_type),
                (inner.clone(), sht)
            );
        }
        let new_context = SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext;
        let message = Message::decode(&inner).unwrap();
        assert!(
            sender
                .protect(&message, new_context, Direction::Uplink)
                .is_err()
        );
        // An uplink SECURITY MODE REJECT
        let reject = Message::decode(&[0x07, 0x5f, 0x03]).unwrap();
        let integrity = SecurityHeaderType::IntegrityProtected;
        assert!(
            sender
                .protect(&reject, integrity, Direction::Downlink)
                .is_err()
        );
        assert_eq!(
            (
                sender.count_ref(Direction::Uplink),
                sender.count_ref(Direction::Downlink)
            ),
            ((2).into(), (0).into())
        );
    }

    #[test]
    fn opaque_payload_rejects_envelope_errors_without_consuming_count() {
        let mut sender = context();
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        for unsupported in [
            SecurityHeaderType::PlainNasMessageNotSecurityProtected,
            SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage,
            SecurityHeaderType::SecurityHeaderForTheEmmTransportMessage,
            SecurityHeaderType::SecurityHeaderForTheServiceRequestMessage,
        ] {
            assert!(
                sender
                    .protect_opaque_payload(vec![0xff], unsupported, Direction::Uplink)
                    .is_err()
            );
            assert_eq!(sender.count_ref(Direction::Uplink), 0);
        }
        // EIA0 with a cipher makes no context.
        let (integrity, ciphering) = (Algorithm::Null, Algorithm::Aes);
        let context = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0x11; 16]),
            &KNasEnc::new(&[0x22; 16]),
            integrity,
            ciphering,
        );
        assert!(context.is_err());
        let kasme = KAsme::new(&[0x42; 32]);
        assert!(SecurityContext::from_fresh_kasme(&kasme, integrity, ciphering).is_err());
        for direction in [Direction::Uplink, Direction::Downlink] {
            match direction {
                Direction::Uplink => *sender.count_mut(Direction::Uplink) = (0x00ff_ffff).into(),
                Direction::Downlink => {
                    *sender.count_mut(Direction::Downlink) = (0x00ff_ffff).into()
                }
            }
            let wire = sender
                .protect_opaque_payload(Vec::new(), sht, direction)
                .unwrap();
            assert_eq!(wire.len(), 6);
            assert_eq!(wire[5], 0xff);
            let mac = eps::nas_mac(
                &KNasInt::new(&[0x11; 16]),
                NasCount::MAX,
                direction.into(),
                &wire[5..],
                Algorithm::Aes,
            );
            assert_eq!(&wire[1..5], mac.to_be_bytes());
            assert_eq!(sender.count_ref(direction), 0x0100_0000);
            // After the last COUNT the context protects and verifies nothing
            // more in the direction, and says so by a variant.
            assert_eq!(
                sender.protect_opaque_payload(vec![0xff], sht, direction),
                Err(Error::NasCountExhausted)
            );
            assert_eq!(
                sender.unprotect_raw(&wire, direction),
                Err(Error::NasCountExhausted)
            );
            assert_eq!(sender.count_ref(direction), 0x0100_0000);
        }
    }

    #[test]
    fn eps_ciphered_message_uses_zero_bearer_and_rejects_tampering() {
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        let mut sender = context();
        let mut receiver = context();
        let wire = sender
            .protect(
                &message,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                Direction::Uplink,
            )
            .unwrap();
        // Independently checked with AES-CTR and AES-CMAC using OpenSSL.
        assert_eq!(wire, [0x27, 0x2d, 0x20, 0x99, 0x94, 0x00, 0x32, 0xc6, 0x12]);
        let expected_mac = eps::nas_mac(
            &KNasInt::new(&[0x11; 16]),
            NasCount::ZERO,
            Direction::Uplink.into(),
            &wire[5..],
            Algorithm::Aes,
        );
        assert_eq!(&wire[1..5], expected_mac.to_be_bytes());
        let mut tampered = wire.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(receiver.unprotect(&tampered, Direction::Uplink).is_err());
        assert_eq!(receiver.count_ref(Direction::Uplink), 0);
        let Verified {
            message: decoded,
            security_header_type: sht,
            ..
        } = receiver.unprotect(&wire, Direction::Uplink).unwrap();
        assert_eq!(sht, SecurityHeaderType::IntegrityProtectedAndCiphered);
        assert_eq!(decoded, message);
        assert_eq!(receiver.count_ref(Direction::Uplink), 1);
        assert!(receiver.unprotect(&wire, Direction::Uplink).is_err());
    }

    /// A verified message carries the octets that it was read from,
    /// deciphered, which `unprotect_raw` gives: the receiver has both from
    /// one NAS COUNT. The octets of an EMM TRANSPORT are its data container.
    #[test]
    fn protected_attach_accept_keeps_the_inner_message() {
        let plain =
            hex::decode("07420121060002f839000100155201c101090908696e7465726e657405010a000001")
                .unwrap();
        let accept = Message::decode(&plain).unwrap();
        assert!(matches!(
            accept,
            Message::Emm(_, EmmMessage::AttachAccept(_))
        ));
        assert!(accept.validate().is_empty());
        let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
        let wire = context()
            .protect(&accept, header, Direction::Downlink)
            .unwrap();
        let verified = context().unprotect(&wire, Direction::Downlink).unwrap();
        assert_eq!(verified.plain, plain);
        assert_eq!(verified.message, accept);
        assert_eq!(
            hex::encode(wire),
            "27c90952d500deb5e3760a28f0eb1367191ed6608ca313644c686023d0b4d64b645aa108a8134e4a"
        );
    }

    #[test]
    fn a_verified_message_carries_its_plain_octets() {
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        let plain = message.encode().unwrap();
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        let wire = context()
            .protect(&message, sht, Direction::Downlink)
            .unwrap();
        assert_ne!(&wire[6..], &plain[..]);
        let mut receiver = context();
        let verified = receiver.unprotect(&wire, Direction::Downlink).unwrap();
        assert_eq!((&verified.message, &verified.plain), (&message, &plain));
        assert_eq!(receiver.count_ref(Direction::Downlink), 1);
        let raw = context().unprotect_raw(&wire, Direction::Downlink).unwrap();
        assert_eq!(raw.message, plain);

        let transport = context()
            .protect_emm_transport(Some(&[0x01, 0xab]), Direction::Uplink)
            .unwrap();
        let verified = context().unprotect(&transport, Direction::Uplink).unwrap();
        assert_eq!(verified.plain, [0x01, 0xab]);
    }

    #[test]
    fn network_detach_that_also_parses_as_the_ue_form_is_protected() {
        // Detach type 1 with a forbidden TAI list: the body is also a valid
        // UE-originated DETACH REQUEST, so only the direction tells them apart.
        let plain = hex::decode(
            "0745011d200d5ab2594f09d78af9848bc8c934aef5f813475d1d03fdd4592d4febacfde0ed",
        )
        .unwrap();
        let message = Message::decode_with(
            &plain,
            crate::DecodeOptions::STRICT.with_direction(Direction::Downlink),
        )
        .unwrap();
        assert!(matches!(
            message,
            Message::Emm(_, EmmMessage::DetachRequestUeTerminated(_))
        ));
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        let wire = context()
            .protect(&message, sht, Direction::Downlink)
            .unwrap();
        let Verified {
            message: decoded, ..
        } = context().unprotect(&wire, Direction::Downlink).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn independent_eps_count_boundary_vectors_and_replay() {
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        for (count, expected) in [
            (
                0x0000_00ff,
                [0x27, 0xc2, 0x01, 0x2c, 0xe8, 0xff, 0x18, 0x4f, 0x79],
            ),
            (
                0x0000_0100,
                [0x27, 0x7e, 0x23, 0x56, 0x05, 0x00, 0x29, 0x9d, 0xc1],
            ),
            (
                0x00ff_fffe,
                [0x27, 0x21, 0x9b, 0x4b, 0xad, 0xfe, 0xe8, 0x30, 0xa2],
            ),
            (
                0x00ff_ffff,
                [0x27, 0x39, 0x47, 0xa1, 0x5d, 0xff, 0xe1, 0x29, 0x1c],
            ),
        ] {
            let mut sender = context();
            let mut receiver = context();
            *sender.count_mut(Direction::Downlink) = (count).into();
            *receiver.count_mut(Direction::Downlink) = (count).into();
            let wire = sender
                .protect(
                    &message,
                    SecurityHeaderType::IntegrityProtectedAndCiphered,
                    Direction::Downlink,
                )
                .unwrap();
            assert_eq!(wire, expected, "COUNT {count:#08x}");
            assert_eq!(sender.count_ref(Direction::Downlink), count + 1);
            assert_eq!(
                receiver
                    .unprotect(&wire, Direction::Downlink)
                    .unwrap()
                    .message,
                message
            );
            assert_eq!(receiver.count_ref(Direction::Downlink), count + 1);
            assert!(receiver.unprotect(&wire, Direction::Downlink).is_err());
            if count == 0x00ff_ffff {
                assert!(
                    sender
                        .protect(
                            &message,
                            SecurityHeaderType::IntegrityProtectedAndCiphered,
                            Direction::Downlink,
                        )
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn eia0_requires_eea0() {
        let context = |eea| {
            SecurityContext::from_fresh_keys(
                &KNasInt::new(&[0; 16]),
                &KNasEnc::new(&[0; 16]),
                Algorithm::Null,
                eea,
            )
        };
        assert!(context(Algorithm::Aes).is_err());
        let kasme = KAsme::new(&[0x42; 32]);
        let mut null = context(Algorithm::Null).unwrap();
        assert!(
            null.reselect_algorithms(&kasme, Algorithm::Null, Algorithm::Snow3g)
                .is_err()
        );
        // A context that refuses its new algorithms keeps those it had.
        assert_eq!(null.ciphering_algorithm(), Algorithm::Null);
        assert_eq!(null.count_ref(Direction::Uplink), 0);
    }

    #[test]
    fn fresh_count_after_gap_is_accepted_and_replay_is_not() {
        // TS 24.301 §4.4.3.1: a lower sequence number means the overflow
        // counter advanced, independent of the current overflow value.
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        for (receiver_next, sender_count) in [(0x05, 0x90), (0x0105, 0x0190), (0x01f0, 0x0202)] {
            let mut sender = context();
            let mut receiver = context();
            *sender.count_mut(Direction::Uplink) = (sender_count).into();
            *receiver.count_mut(Direction::Uplink) = (receiver_next).into();
            let wire = sender
                .protect(
                    &message,
                    SecurityHeaderType::IntegrityProtectedAndCiphered,
                    Direction::Uplink,
                )
                .unwrap();
            assert_eq!(
                receiver
                    .unprotect(&wire, Direction::Uplink)
                    .unwrap()
                    .message,
                message
            );
            assert_eq!(receiver.count_ref(Direction::Uplink), sender_count + 1);
            assert!(receiver.unprotect(&wire, Direction::Uplink).is_err());
            assert_eq!(receiver.count_ref(Direction::Uplink), sender_count + 1);
        }

        // Five-bit SERVICE REQUEST sequence numbers after a gap of 17.
        let mut sender = context();
        let mut receiver = context();
        *sender.count_mut(Direction::Uplink) = (49).into();
        *receiver.count_mut(Direction::Uplink) = (32).into();
        let request = sender.protect_service_request(1).unwrap();
        receiver.unprotect_service_request(&request).unwrap();
        assert_eq!(receiver.count_ref(Direction::Uplink), 50);
        assert!(receiver.unprotect_service_request(&request).is_err());
    }

    #[test]
    fn a_replay_window_takes_a_lower_count_once_in_eps_too() {
        // TS 24.301 §4.4.3.1 as TS 24.501 has it: the message of COUNT 1
        // after that of 2, once; one below the window is refused; without a
        // window the lower COUNT is refused as before.
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
        for window in [0, 32] {
            let mut mme = context();
            let mut ue = context();
            ue.set_replay_window(window).unwrap();
            assert_eq!(ue.replay_window(), window);
            let wire: Vec<_> = (0..40)
                .map(|_| mme.protect(&message, header, Direction::Downlink).unwrap())
                .collect();
            let mut downlink = |at: usize| {
                ue.unprotect(&wire[at], Direction::Downlink)
                    .map(|verified| verified.count)
            };
            assert_eq!(downlink(2), Ok(count(2)));
            assert_eq!(downlink(1).is_ok(), window > 0);
            assert!(downlink(1).is_err());
            assert_eq!(downlink(39), Ok(count(39)));
            assert!(downlink(6).is_err());
            assert_eq!(downlink(7).is_ok(), window > 0);
            assert_eq!(ue.count_ref(Direction::Downlink), 40);
        }
        assert!(context().set_replay_window(65).is_err());
    }

    #[test]
    fn eps_integrity_only_esm_message_round_trips() {
        let message = Message::new_esm(
            PdnConnectivityRequest::new(RequestType::new(1), PdnType::new(3)),
            0,
            1,
        );
        let mut sender = context();
        let mut receiver = context();
        assert!(
            sender
                .protect(
                    &message,
                    SecurityHeaderType::IntegrityProtected,
                    Direction::Downlink,
                )
                .is_err()
        );
        assert_eq!(sender.count_ref(Direction::Downlink), 0);
        let wire = sender
            .protect(
                &message,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
            )
            .unwrap();
        assert_eq!(wire[0], 0x17);
        let Verified {
            message: decoded, ..
        } = receiver.unprotect(&wire, Direction::Uplink).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn eps_keys_derive_from_fresh_kasme() {
        let kasme = KAsme::new(&[0x42; 32]);
        let context =
            SecurityContext::from_fresh_kasme(&kasme, Algorithm::Aes, Algorithm::Snow3g).unwrap();
        // TS 33.401 Annex A.7: FC 0x15, the algorithm type distinguisher (1
        // for NAS ciphering, 2 for NAS integrity) and the algorithm identity;
        // the key is the 128 least significant bits.
        use oxirush_security::kdf::derive_algorithm_key;
        let derived =
            |kind: u8, identity: u8| *derive_algorithm_key(kasme.as_octets(), 0x15, kind, identity);
        assert_eq!(context.core.keys.integrity, derived(2, 2));
        assert_eq!(context.core.keys.ciphering, derived(1, 1));
    }

    #[test]
    fn persisted_eps_context_and_algorithm_reselection_preserve_counts() {
        let kasme = KAsme::new(&[0x42; 32]);
        let mut context = SecurityContext::restore_from_kasme(
            &kasme,
            Algorithm::Aes,
            Algorithm::Aes,
            (Some(count(0x0012_3456)), Some(count(0x0000_abcd))),
        )
        .unwrap();
        let old_keys = (
            context.core.keys.integrity.clone(),
            context.core.keys.ciphering.clone(),
        );
        assert_eq!(
            context.nas_count(Direction::Uplink),
            Some(count(0x0012_3456))
        );
        assert_eq!(
            context.nas_count(Direction::Downlink),
            Some(count(0x0000_abcd))
        );

        context
            .reselect_algorithms(&kasme, Algorithm::Snow3g, Algorithm::Snow3g)
            .unwrap();
        assert_eq!(context.integrity_algorithm(), Algorithm::Snow3g);
        assert_eq!(context.ciphering_algorithm(), Algorithm::Snow3g);
        assert_eq!(
            context.nas_count(Direction::Uplink),
            Some(count(0x0012_3456))
        );
        assert_eq!(
            context.nas_count(Direction::Downlink),
            Some(count(0x0000_abcd))
        );
        assert_ne!(
            (&context.core.keys.integrity, &context.core.keys.ciphering),
            (&old_keys.0, &old_keys.1)
        );

        // A direction whose COUNTs are all used is restored as such.
        let exhausted = SecurityContext::restore_from_kasme(
            &kasme,
            Algorithm::Aes,
            Algorithm::Aes,
            (None, Some(NasCount::ZERO)),
        )
        .unwrap();
        assert_eq!(exhausted.nas_count(Direction::Uplink), None);
        assert_eq!(
            exhausted.nas_count(Direction::Downlink),
            Some(NasCount::ZERO)
        );
    }

    #[test]
    fn eps_service_request_short_mac_and_replay() {
        let mut sender = context();
        let mut receiver = context();
        *sender.count_mut(Direction::Uplink) = (31).into();
        *receiver.count_mut(Direction::Uplink) = (31).into();
        let request = sender.protect_service_request(3).unwrap();
        assert_eq!(request.ksi_and_sequence_number, 0x7f);
        assert_eq!(
            request.message_authentication_code,
            eps::service_request_short_mac(
                &KNasInt::new(&[0x11; 16]),
                count(31),
                0xc7,
                0x7f,
                Algorithm::Aes
            )
            .unwrap()
        );
        let wire = Message::ServiceRequest(request.clone()).encode().unwrap();
        assert_eq!(wire.len(), 4);
        let decoded = Message::decode(&wire).unwrap();
        assert_eq!(decoded, Message::ServiceRequest(request.clone()));
        let mut tampered = request.clone();
        tampered.message_authentication_code ^= 1;
        assert!(receiver.unprotect_service_request(&tampered).is_err());
        assert_eq!(receiver.count_ref(Direction::Uplink), 31);
        receiver.unprotect_service_request(&request).unwrap();
        assert_eq!(receiver.count_ref(Direction::Uplink), 32);
        assert!(receiver.unprotect_service_request(&request).is_err());
        let next = sender.protect_service_request(3).unwrap();
        receiver.unprotect_service_request(&next).unwrap();
        assert_eq!(receiver.count_ref(Direction::Uplink), 33);
    }

    #[test]
    fn re_establishment_mac_atomically_consumes_ul_count() {
        let mut context = context();
        *context.count_mut(Direction::Uplink) = (7).into();
        let expected = eps::re_establishment_nas_mac(
            &context.core.keys.integrity,
            count(7),
            0x0123_4567,
            Algorithm::Aes,
        )
        .unwrap();
        assert_eq!(
            context.protect_re_establishment(0x0123_4567).unwrap(),
            expected
        );
        assert_eq!(context.count_ref(Direction::Uplink), 8);
        assert!(context.protect_re_establishment(0x1000_0000).is_err());
        assert_eq!(context.count_ref(Direction::Uplink), 8);

        *context.count_mut(Direction::Uplink) = (0x00ff_ffff).into();
        assert!(context.protect_re_establishment(0x0123_4567).is_ok());
        assert_eq!(context.count_ref(Direction::Uplink), 0x0100_0000);
        assert_eq!(
            context.protect_re_establishment(0x0123_4567),
            Err(Error::NasCountExhausted)
        );
        assert_eq!(context.count_ref(Direction::Uplink), 0x0100_0000);
        assert_eq!(
            context.protect_service_request(1).map(|_| ()),
            Err(Error::NasCountExhausted)
        );
    }

    #[test]
    fn re_establishment_verification_estimates_count_and_commits_atomically() {
        let mut receiver = context();
        *receiver.count_mut(Direction::Uplink) = (7).into();
        let ReEstablishmentNasMac {
            ul_nas_mac,
            dl_nas_mac,
        } = eps::re_establishment_nas_mac(
            &receiver.core.keys.integrity,
            count(7),
            0x0123_4567,
            Algorithm::Aes,
        )
        .unwrap();

        assert!(
            receiver
                .verify_re_establishment(7, ul_nas_mac ^ 1, 0x0123_4567)
                .is_err()
        );
        assert_eq!(receiver.count_ref(Direction::Uplink), 7);
        assert_eq!(
            receiver
                .verify_re_establishment(7, ul_nas_mac, 0x0123_4567)
                .unwrap(),
            dl_nas_mac
        );
        assert_eq!(receiver.count_ref(Direction::Uplink), 8);
        assert!(
            receiver
                .verify_re_establishment(7, ul_nas_mac, 0x0123_4567)
                .is_err()
        );
        assert_eq!(receiver.count_ref(Direction::Uplink), 8);

        let mut after_gap = context();
        *after_gap.count_mut(Direction::Uplink) = (8).into();
        let ReEstablishmentNasMac {
            ul_nas_mac,
            dl_nas_mac,
        } = eps::re_establishment_nas_mac(
            &after_gap.core.keys.integrity,
            count(39),
            0x0123_4567,
            Algorithm::Aes,
        )
        .unwrap();
        assert_eq!(
            after_gap
                .verify_re_establishment(7, ul_nas_mac, 0x0123_4567)
                .unwrap(),
            dl_nas_mac
        );
        assert_eq!(after_gap.count_ref(Direction::Uplink), 40);
        assert!(
            after_gap
                .verify_re_establishment(0x20, 0, 0x0123_4567)
                .is_err()
        );
        assert_eq!(after_gap.count_ref(Direction::Uplink), 40);
    }

    #[test]
    fn a_re_establishment_count_has_five_bits() {
        // The five bits 11111 are a COUNT, and a sixth bit is refused before
        // the code is looked at
        let mut receiver = context();
        *receiver.count_mut(Direction::Uplink) = (31).into();
        let ReEstablishmentNasMac {
            ul_nas_mac,
            dl_nas_mac,
        } = eps::re_establishment_nas_mac(
            &receiver.core.keys.integrity,
            count(31),
            0x0123_4567,
            Algorithm::Aes,
        )
        .unwrap();
        let error = receiver
            .verify_re_establishment(0x20, ul_nas_mac, 0x0123_4567)
            .unwrap_err();
        assert!(matches!(error, Error::DecodingError(_)), "{error:?}");
        assert_eq!(
            receiver.verify_re_establishment(0x1f, ul_nas_mac, 0x0123_4567),
            Ok(dl_nas_mac)
        );
        assert_eq!(receiver.count_ref(Direction::Uplink), 32);
    }

    #[test]
    fn a_service_request_of_the_ksi_7_is_refused_with_its_code() {
        // KSI 7, "no key is available", has no context to verify with, even
        // under the code that the context computes
        let mut receiver = context();
        let ksi_and_sequence_number = 7 << 5;
        let mac = eps::service_request_short_mac(
            &receiver.core.keys.integrity,
            count(0),
            0xc7,
            ksi_and_sequence_number,
            Algorithm::Aes,
        )
        .unwrap();
        let request = ServiceRequest::new(ksi_and_sequence_number, mac);
        let error = receiver.unprotect_service_request(&request).unwrap_err();
        assert!(matches!(error, Error::DecodingError(_)), "{error:?}");
        assert_eq!(receiver.count_ref(Direction::Uplink), 0);
        // The KSI 6 is one
        let ksi_and_sequence_number = 6 << 5;
        let mac = eps::service_request_short_mac(
            &receiver.core.keys.integrity,
            count(0),
            0xc7,
            ksi_and_sequence_number,
            Algorithm::Aes,
        )
        .unwrap();
        let request = ServiceRequest::new(ksi_and_sequence_number, mac);
        assert_eq!(receiver.unprotect_service_request(&request), Ok(count(0)));
    }

    #[test]
    fn eps_partial_ciphering_preserves_clear_header_and_recovers_container() {
        for use_esm in [true, false] {
            let mut request = ControlPlaneServiceRequest::new(
                ControlPlaneServiceType::new(0),
                KeySetIdentifier::new(0),
            );
            if use_esm {
                request.esm_message_container =
                    Some(EsmMessageContainer::new(vec![0x02, 0x01, 0xd0, 0x11]));
            } else {
                request.nas_message_container = Some(MessageContainer::new(vec![0x11, 0x22, 0x33]));
            }
            let message = Message::new_emm(request);
            let plain = message.encode().unwrap();
            let mut sender = context();
            let mut receiver = context();
            assert!(
                sender
                    .protect(
                        &message,
                        SecurityHeaderType::IntegrityProtected,
                        Direction::Uplink
                    )
                    .is_err()
            );
            assert!(
                sender
                    .protect(
                        &message,
                        SecurityHeaderType::IntegrityProtectedAndCiphered,
                        Direction::Uplink
                    )
                    .is_err()
            );
            assert_eq!(sender.count_ref(Direction::Uplink), 0);
            let mac = eps::nas_mac(
                &sender.core.keys.integrity,
                NasCount::ZERO,
                Direction::Uplink.into(),
                &[&[0], plain.as_slice()].concat(),
                Algorithm::Aes,
            );
            let mut wrong_sht = vec![0x17];
            wrong_sht.extend_from_slice(&mac.to_be_bytes());
            wrong_sht.push(0);
            wrong_sht.extend_from_slice(&plain);
            assert!(receiver.unprotect(&wrong_sht, Direction::Uplink).is_err());
            assert_eq!(receiver.count_ref(Direction::Uplink), 1);
            let mut receiver = context();
            let wire = sender
                .protect(
                    &message,
                    SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage,
                    Direction::Uplink,
                )
                .unwrap();
            assert_eq!(wire[0], 0x57);
            assert_eq!(&wire[6..9], &plain[..3]);
            assert_ne!(&wire[9..], &plain[3..]);
            let Verified {
                message: decoded,
                security_header_type: sht,
                ..
            } = receiver.unprotect(&wire, Direction::Uplink).unwrap();
            assert_eq!(
                sht,
                SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage
            );
            assert_eq!(decoded.encode().unwrap(), plain);
            let mut tampered = wire;
            tampered[7] ^= 1;
            assert!(context().unprotect(&tampered, Direction::Uplink).is_err());
        }
    }

    #[test]
    fn control_plane_service_request_without_container_uses_integrity_only() {
        let message = Message::new_emm(ControlPlaneServiceRequest::new(
            ControlPlaneServiceType::new(0),
            KeySetIdentifier::new(0),
        ));
        assert!(
            context()
                .protect(
                    &message,
                    SecurityHeaderType::IntegrityProtected,
                    Direction::Downlink,
                )
                .is_err()
        );
        let plain = message.encode().unwrap();
        let mut wrong_direction_wire = vec![0x17];
        let mac = eps::nas_mac(
            &KNasInt::new(&[0x11; 16]),
            NasCount::ZERO,
            Direction::Downlink.into(),
            &[&[0], plain.as_slice()].concat(),
            Algorithm::Aes,
        );
        wrong_direction_wire.extend_from_slice(&mac.to_be_bytes());
        wrong_direction_wire.push(0);
        wrong_direction_wire.extend_from_slice(&plain);
        let mut wrong_direction_receiver = context();
        assert!(
            wrong_direction_receiver
                .unprotect_raw(&wrong_direction_wire, Direction::Downlink)
                .is_err()
        );
        assert_eq!(wrong_direction_receiver.count_ref(Direction::Downlink), 1);
        let mut sender = context();
        for sht in [
            SecurityHeaderType::IntegrityProtectedAndCiphered,
            SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage,
        ] {
            assert!(sender.protect(&message, sht, Direction::Uplink).is_err());
            assert_eq!(sender.count_ref(Direction::Uplink), 0);
        }
        let wire = sender
            .protect(
                &message,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
            )
            .unwrap();
        assert_eq!(&wire[6..], message.encode().unwrap());
        let mut receiver = context();
        assert_eq!(
            receiver
                .unprotect(&wire, Direction::Uplink)
                .unwrap()
                .message,
            message
        );
    }

    #[test]
    fn emm_transport_ciphers_complete_container_and_accepts_absence() {
        let mut sender = context();
        let mut receiver = context();
        let mut raw_receiver = context();
        let wire = sender
            .protect_emm_transport(Some(&[0x01, 0xab]), Direction::Uplink)
            .unwrap();
        assert_eq!(wire[0], 0xb7);
        assert_eq!(
            raw_receiver
                .unprotect_raw(&wire, Direction::Uplink)
                .unwrap()
                .message,
            [0x01, 0xab]
        );
        let opaque = Message::decode(&wire).unwrap();
        assert_eq!(opaque.encode().unwrap(), wire);
        let Verified {
            message: decoded,
            security_header_type: sht,
            ..
        } = receiver.unprotect(&wire, Direction::Uplink).unwrap();
        assert_eq!(
            sht,
            SecurityHeaderType::SecurityHeaderForTheEmmTransportMessage
        );
        let Message::EmmTransport(transport) = decoded else {
            panic!("expected EMM TRANSPORT")
        };
        assert_eq!(transport.data_container.as_deref(), Some(&[0x01, 0xab][..]));
        assert!(Message::EmmTransport(transport).encode().is_err());
        let empty_wire = sender
            .protect_emm_transport(None, Direction::Uplink)
            .unwrap();
        let Verified { message: empty, .. } =
            receiver.unprotect(&empty_wire, Direction::Uplink).unwrap();
        let Message::EmmTransport(empty) = empty else {
            panic!("expected EMM TRANSPORT")
        };
        assert!(empty.data_container.is_none());
        assert!(
            sender
                .protect_emm_transport(Some(&[]), Direction::Uplink)
                .is_err()
        );
        assert!(
            sender
                .protect_emm_transport(Some(&[0x79, 0xaa]), Direction::Uplink)
                .is_err()
        );
    }

    #[test]
    fn received_emm_transport_ignores_spare_bits() {
        // An SMS container with a spare bit set and a
        // downlink control-plane container with DDX bits (spare in that
        // direction), 01 or 11, are accepted once the MAC verifies (TS 24.007
        // §11.1.4).
        let wire_of = |container: &[u8], direction: Direction| {
            let mut payload = container.to_vec();
            eps::nas_cipher(
                &KNasEnc::new(&[0x22; 16]),
                NasCount::ZERO,
                direction.into(),
                &mut payload,
                Algorithm::Aes,
            );
            let mut mac_input = vec![0];
            mac_input.extend_from_slice(&payload);
            let mac = eps::nas_mac(
                &KNasInt::new(&[0x11; 16]),
                NasCount::ZERO,
                direction.into(),
                &mac_input,
                Algorithm::Aes,
            );
            let mut wire = vec![0xb7];
            wire.extend_from_slice(&mac.to_be_bytes());
            wire.extend_from_slice(&mac_input);
            wire
        };
        // Uplink, the DDX 11 is reserved: the container is refused once the
        // MAC verifies
        let wire = wire_of(&[0x19, 0xaa], Direction::Uplink);
        let error = context()
            .unprotect_raw(&wire, Direction::Uplink)
            .unwrap_err();
        assert!(
            matches!(error, Error::AuthenticMessageRefused { .. }),
            "{error:?}"
        );
        for container in [[0x21, 0xaa], [0x09, 0xaa], [0x19, 0xaa]] {
            let wire = wire_of(&container, Direction::Downlink);
            let Verified { message: plain, .. } =
                context().unprotect_raw(&wire, Direction::Downlink).unwrap();
            assert_eq!(plain, container);
            // A sender still has to clear them.
            assert!(
                context()
                    .protect_emm_transport(Some(&container), Direction::Downlink)
                    .is_err()
            );
        }
    }

    #[test]
    fn eia0_skips_mac_and_replay_and_wraps_count() {
        let mut sender = SecurityContext::from_fresh_keys(
            &KNasInt::new(&[0; 16]),
            &KNasEnc::new(&[0; 16]),
            Algorithm::Null,
            Algorithm::Null,
        )
        .unwrap();
        let mut receiver = sender.clone();
        *sender.count_mut(Direction::Uplink) = (0x00ff_ffff).into();
        *receiver.count_mut(Direction::Uplink) = (0x00ff_ffff).into();
        let message = Message::new_emm(EmmStatus::new(EmmCause::new(3)));
        let mut wire = sender
            .protect(
                &message,
                SecurityHeaderType::IntegrityProtected,
                Direction::Uplink,
            )
            .unwrap();
        assert_eq!(sender.count_ref(Direction::Uplink), 0);
        wire[1..5].copy_from_slice(&[1, 2, 3, 4]);
        receiver.unprotect(&wire, Direction::Uplink).unwrap();
        assert_eq!(receiver.count_ref(Direction::Uplink), 0);
        receiver.unprotect(&wire, Direction::Uplink).unwrap();
        assert_eq!(receiver.count_ref(Direction::Uplink), 256);
    }

    #[test]
    fn valid_mac_over_invalid_inner_message_advances_count() {
        let key = [0x11; 16];
        let inner = [0xc7, 0, 0, 0];
        let mut mac_input = vec![0];
        mac_input.extend_from_slice(&inner);
        let mac = eps::nas_mac(
            &KNasInt::new(&key),
            NasCount::ZERO,
            Direction::Uplink.into(),
            &mac_input,
            Algorithm::Aes,
        );
        let mut wire = vec![0x17];
        wire.extend_from_slice(&mac.to_be_bytes());
        wire.extend_from_slice(&mac_input);

        let mut raw_receiver = SecurityContext::from_fresh_keys(
            &KNasInt::new(&key),
            &KNasEnc::new(&[0x22; 16]),
            Algorithm::Aes,
            Algorithm::Aes,
        )
        .unwrap();
        assert!(
            raw_receiver
                .unprotect_raw(&wire, Direction::Uplink)
                .is_err()
        );
        assert_eq!(raw_receiver.count_ref(Direction::Uplink), 1);

        let mut receiver = raw_receiver.clone();
        assert!(receiver.unprotect(&wire, Direction::Uplink).is_err());
        assert_eq!(receiver.count_ref(Direction::Uplink), 1);
    }

    #[test]
    fn service_request_without_security_context_ksi_is_rejected() {
        let mut receiver = context();
        // The other functions name the one that reads it, though it has 4 octets
        let error = receiver.unprotect(&[0xc7, 0, 0, 0], Direction::Uplink);
        assert_eq!(
            error.unwrap_err().to_string(),
            "cannot decode: expected a protected message, found a SERVICE REQUEST (use \
             `unprotect_service_request`)"
        );
        // An ATTACH REJECT of 3 octets is plain, not short
        let error = receiver.unprotect(&[0x07, 0x44, 3], Direction::Downlink);
        assert_eq!(
            error.unwrap_err().to_string(),
            "cannot decode: expected a protected message, found a plain one"
        );
        let request = ServiceRequest::new(0xe0, 0);
        assert!(receiver.unprotect_service_request(&request).is_err());
        assert_eq!(receiver.count_ref(Direction::Uplink), 0);
        assert!(!Message::ServiceRequest(request).validate().is_empty());
    }

    #[test]
    fn service_request_uses_actual_received_first_octet() {
        let mut sender = context();
        let mut receiver = context();
        let mut request = sender.protect_service_request(1).unwrap();
        request.security_header_type = 13;
        request.message_authentication_code = eps::service_request_short_mac(
            &KNasInt::new(&[0x11; 16]),
            NasCount::ZERO,
            0xd7,
            request.ksi_and_sequence_number,
            Algorithm::Aes,
        )
        .unwrap();
        receiver.unprotect_service_request(&request).unwrap();
        request.security_header_type = 0;
        assert!(receiver.unprotect_service_request(&request).is_err());
    }
}
