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

//! The security header type of a 5GS message (TS 24.501 table 9.3.1), and
//! the direction and the answers of each message type. The message types are
//! those of the tables of the messages.

use crate::common::Direction;
use crate::nas_5gs::*;
use core::convert::TryFrom;

/// NAS Security Header Type per TS 24.501 &sect;9.3.1.
///
/// Indicates the level of security protection applied to the NAS message.
/// Used in the security header to select the protect/unprotect mode.
///
/// ```
/// use oxirush_nas::nas_5gs::SecurityHeaderType;
///
/// // The second octet of a 5GMM message: 2 is integrity protected and ciphered
/// let header = SecurityHeaderType::try_from(0x02).unwrap();
/// assert_eq!(header, SecurityHeaderType::IntegrityProtectedAndCiphered);
/// assert_eq!(header as u8, 2);
/// assert!(SecurityHeaderType::try_from(0x05).is_err());
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SecurityHeaderType {
    /// No security protection.
    PlainFiveGsNasMessageNotSecurityProtected = 0x00,
    /// Integrity protected only (MAC, no ciphering).
    IntegrityProtected = 0x01,
    /// Integrity protected and ciphered.
    IntegrityProtectedAndCiphered = 0x02,
    /// Integrity protected with new NAS security context (used for SecurityModeCommand).
    IntegrityProtectedWithNewFiveGNasSecurityContext = 0x03,
    /// Integrity protected and ciphered with new NAS security context.
    IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext = 0x04,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum SecurityHeaderType {
        PlainFiveGsNasMessageNotSecurityProtected,
        IntegrityProtected,
        IntegrityProtectedAndCiphered,
        IntegrityProtectedWithNewFiveGNasSecurityContext,
        IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SecurityHeaderType);

impl TryFrom<u8> for SecurityHeaderType {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x00 => Ok(SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected),
            0x01 => Ok(SecurityHeaderType::IntegrityProtected),
            0x02 => Ok(SecurityHeaderType::IntegrityProtectedAndCiphered),
            0x03 => Ok(SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext),
            0x04 => {
                Ok(SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext)
            }
            _ => Err(Error::ReservedSecurityHeaderType(value)),
        }
    }
}

impl GmmMessageType {
    /// The message types that a message of this type answers: those that its
    /// procedure makes it the reply to, as a response, an accept, a reject, a
    /// complete or a failure (TS 24.501 clause 5). Each is of the other
    /// direction. A message that starts a procedure answers none, and so does
    /// 5GMM STATUS, which reports an error in a message of any type (§5.4.6.1).
    ///
    /// | Message type | Answers | TS 24.501 |
    /// | --- | --- | --- |
    /// | `RegistrationAccept` | `RegistrationRequest` | §5.5.1.2.4, §5.5.1.3.4 |
    /// | `RegistrationReject` | `RegistrationRequest` | §5.5.1.2.5, §5.5.1.3.5 |
    /// | `RegistrationComplete` | `RegistrationAccept` | §5.5.1.2.4, §5.5.1.3.4 |
    /// | `DeregistrationAcceptUeOriginating` | `DeregistrationRequestUeOriginating` | §5.5.2.2.2 |
    /// | `DeregistrationAcceptUeTerminated` | `DeregistrationRequestUeTerminated` | §5.5.2.3.2 |
    /// | `ServiceAccept` | `ServiceRequest`, `ControlPlaneServiceRequest` | §5.6.1.4.1, §5.6.1.4.2 |
    /// | `ServiceReject` | `ServiceRequest`, `ControlPlaneServiceRequest` | §5.6.1.5 |
    /// | `ConfigurationUpdateComplete` | `ConfigurationUpdateCommand` | §5.4.4.3 |
    /// | `AuthenticationResponse` | `AuthenticationRequest` | §5.4.1.2.4.3, §5.4.1.3.3 |
    /// | `AuthenticationFailure` | `AuthenticationRequest` | §5.4.1.2.4.5, §5.4.1.3.6 |
    /// | `AuthenticationReject` | `AuthenticationResponse`, `AuthenticationFailure` | §5.4.1.3.5, §5.4.1.3.7 |
    /// | `IdentityResponse` | `IdentityRequest` | §5.4.3.3 |
    /// | `SecurityModeComplete` | `SecurityModeCommand` | §5.4.2.3 |
    /// | `SecurityModeReject` | `SecurityModeCommand` | §5.4.2.5 |
    /// | `NotificationResponse` | `Notification` | §5.6.3.2 |
    /// | `NetworkSliceSpecificAuthenticationComplete` | `NetworkSliceSpecificAuthenticationCommand` | §5.4.7.2.2 |
    /// | `RelayAuthenticationRequest` | `RelayKeyRequest`, `RelayAuthenticationResponse` | §5.5.4.4 |
    /// | `RelayAuthenticationResponse` | `RelayAuthenticationRequest` | §5.5.4.4 |
    /// | `RelayKeyAccept` | `RelayKeyRequest` | §5.5.4.4 |
    /// | `RelayKeyReject` | `RelayKeyRequest`, `RelayAuthenticationResponse` | §5.5.4.5 |
    ///
    /// AUTHENTICATION RESULT and NETWORK SLICE-SPECIFIC AUTHENTICATION RESULT
    /// start a procedure of their own, the transport of an EAP result
    /// (§5.4.1.2.5, §5.4.7.3), and answer none. An AUTHENTICATION REJECT that
    /// carries an EAP-failure starts that procedure too.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::GmmMessageType;
    ///
    /// let complete = GmmMessageType::RegistrationComplete;
    /// assert_eq!(complete.answers(), [GmmMessageType::RegistrationAccept]);
    /// let accept = GmmMessageType::RegistrationAccept;
    /// assert_eq!(accept.answers(), [GmmMessageType::RegistrationRequest]);
    /// assert!(GmmMessageType::RegistrationRequest.answers().is_empty());
    /// ```
    pub const fn answers(self) -> &'static [Self] {
        match self {
            Self::RegistrationAccept | Self::RegistrationReject => &[Self::RegistrationRequest],
            Self::RegistrationComplete => &[Self::RegistrationAccept],
            Self::DeregistrationAcceptUeOriginating => &[Self::DeregistrationRequestUeOriginating],
            Self::DeregistrationAcceptUeTerminated => &[Self::DeregistrationRequestUeTerminated],
            Self::ServiceAccept | Self::ServiceReject => {
                &[Self::ServiceRequest, Self::ControlPlaneServiceRequest]
            }
            Self::ConfigurationUpdateComplete => &[Self::ConfigurationUpdateCommand],
            Self::AuthenticationResponse | Self::AuthenticationFailure => {
                &[Self::AuthenticationRequest]
            }
            Self::AuthenticationReject => {
                &[Self::AuthenticationResponse, Self::AuthenticationFailure]
            }
            Self::IdentityResponse => &[Self::IdentityRequest],
            Self::SecurityModeComplete | Self::SecurityModeReject => &[Self::SecurityModeCommand],
            Self::NotificationResponse => &[Self::Notification],
            Self::NetworkSliceSpecificAuthenticationComplete => {
                &[Self::NetworkSliceSpecificAuthenticationCommand]
            }
            Self::RelayAuthenticationRequest => {
                &[Self::RelayKeyRequest, Self::RelayAuthenticationResponse]
            }
            Self::RelayAuthenticationResponse => &[Self::RelayAuthenticationRequest],
            Self::RelayKeyAccept => &[Self::RelayKeyRequest],
            Self::RelayKeyReject => &[Self::RelayKeyRequest, Self::RelayAuthenticationResponse],
            Self::RegistrationRequest
            | Self::DeregistrationRequestUeOriginating
            | Self::DeregistrationRequestUeTerminated
            | Self::ServiceRequest
            | Self::ControlPlaneServiceRequest
            | Self::NetworkSliceSpecificAuthenticationCommand
            | Self::NetworkSliceSpecificAuthenticationResult
            | Self::ConfigurationUpdateCommand
            | Self::AuthenticationRequest
            | Self::AuthenticationResult
            | Self::IdentityRequest
            | Self::SecurityModeCommand
            | Self::FiveGmmStatus
            | Self::Notification
            | Self::UlNasTransport
            | Self::DlNasTransport
            | Self::RelayKeyRequest
            | Self::Unknown(_) => &[],
        }
    }

    /// Whether the message type is defined in this direction (TS 24.501
    /// §8.2).
    ///
    /// A receiver treats a type of the other direction as an unknown type
    /// (§7.4). An unknown type is defined in no direction.
    ///
    /// ```
    /// use oxirush_nas::Direction::{Downlink, Uplink};
    /// use oxirush_nas::nas_5gs::GmmMessageType;
    ///
    /// assert!(GmmMessageType::RegistrationRequest.is_defined_in(Uplink));
    /// assert!(!GmmMessageType::RegistrationRequest.is_defined_in(Downlink));
    /// assert!(GmmMessageType::FiveGmmStatus.is_defined_in(Downlink));
    /// ```
    pub const fn is_defined_in(self, direction: Direction) -> bool {
        match self {
            Self::FiveGmmStatus => true,
            Self::RegistrationRequest
            | Self::RegistrationComplete
            | Self::DeregistrationRequestUeOriginating
            | Self::DeregistrationAcceptUeTerminated
            | Self::ServiceRequest
            | Self::ControlPlaneServiceRequest
            | Self::NetworkSliceSpecificAuthenticationComplete
            | Self::ConfigurationUpdateComplete
            | Self::AuthenticationResponse
            | Self::AuthenticationFailure
            | Self::IdentityResponse
            | Self::SecurityModeComplete
            | Self::SecurityModeReject
            | Self::NotificationResponse
            | Self::UlNasTransport
            | Self::RelayKeyRequest
            | Self::RelayAuthenticationResponse => matches!(direction, Direction::Uplink),
            Self::RegistrationAccept
            | Self::RegistrationReject
            | Self::DeregistrationAcceptUeOriginating
            | Self::DeregistrationRequestUeTerminated
            | Self::ServiceAccept
            | Self::ServiceReject
            | Self::NetworkSliceSpecificAuthenticationCommand
            | Self::NetworkSliceSpecificAuthenticationResult
            | Self::ConfigurationUpdateCommand
            | Self::AuthenticationRequest
            | Self::AuthenticationReject
            | Self::AuthenticationResult
            | Self::IdentityRequest
            | Self::SecurityModeCommand
            | Self::Notification
            | Self::DlNasTransport
            | Self::RelayKeyAccept
            | Self::RelayKeyReject
            | Self::RelayAuthenticationRequest => matches!(direction, Direction::Downlink),
            Self::Unknown(_) => false,
        }
    }
}

impl GsmMessageType {
    /// The message types that a message of this type answers: those that its
    /// procedure makes it the reply to, as a response, an accept, a reject or
    /// a complete (TS 24.501 clause 6). Each is of the other direction. A
    /// command of the network answers the request of the UE that it accepts,
    /// and is answered in turn. A message that starts a procedure answers
    /// none, and so does 5GSM STATUS, which reports an error in a message of
    /// any type (§6.5.1).
    ///
    /// | Message type | Answers | TS 24.501 |
    /// | --- | --- | --- |
    /// | `PduSessionEstablishmentAccept` | `PduSessionEstablishmentRequest` | §6.4.1.3 |
    /// | `PduSessionEstablishmentReject` | `PduSessionEstablishmentRequest` | §6.4.1.4.1 |
    /// | `PduSessionAuthenticationComplete` | `PduSessionAuthenticationCommand` | §6.3.1.2.2 |
    /// | `PduSessionModificationCommand` | `PduSessionModificationRequest` | §6.4.2.3 |
    /// | `PduSessionModificationReject` | `PduSessionModificationRequest` | §6.4.2.4.1 |
    /// | `PduSessionModificationComplete` | `PduSessionModificationCommand` | §6.3.2.3 |
    /// | `PduSessionModificationCommandReject` | `PduSessionModificationCommand` | §6.3.2.4 |
    /// | `PduSessionReleaseCommand` | `PduSessionReleaseRequest` | §6.4.3.3 |
    /// | `PduSessionReleaseReject` | `PduSessionReleaseRequest` | §6.4.3.4 |
    /// | `PduSessionReleaseComplete` | `PduSessionReleaseCommand` | §6.3.3.3 |
    /// | `ServiceLevelAuthenticationComplete` | `ServiceLevelAuthenticationCommand` | §6.3.1A.3 |
    /// | `RemoteUeReportResponse` | `RemoteUeReport` | §6.6.2.3 |
    ///
    /// PDU SESSION AUTHENTICATION RESULT starts a procedure of its own, the
    /// transport of an EAP result (§6.3.1.3), and answers none.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::GsmMessageType;
    ///
    /// // The command accepts the request of the UE, and the complete answers it
    /// let command = GsmMessageType::PduSessionModificationCommand;
    /// assert_eq!(command.answers(), [GsmMessageType::PduSessionModificationRequest]);
    /// let complete = GsmMessageType::PduSessionModificationComplete;
    /// assert_eq!(complete.answers(), [command]);
    /// assert!(GsmMessageType::FiveGsmStatus.answers().is_empty());
    /// ```
    pub const fn answers(self) -> &'static [Self] {
        match self {
            Self::PduSessionEstablishmentAccept | Self::PduSessionEstablishmentReject => {
                &[Self::PduSessionEstablishmentRequest]
            }
            Self::PduSessionAuthenticationComplete => &[Self::PduSessionAuthenticationCommand],
            Self::PduSessionModificationCommand | Self::PduSessionModificationReject => {
                &[Self::PduSessionModificationRequest]
            }
            Self::PduSessionModificationComplete | Self::PduSessionModificationCommandReject => {
                &[Self::PduSessionModificationCommand]
            }
            Self::PduSessionReleaseCommand | Self::PduSessionReleaseReject => {
                &[Self::PduSessionReleaseRequest]
            }
            Self::PduSessionReleaseComplete => &[Self::PduSessionReleaseCommand],
            Self::ServiceLevelAuthenticationComplete => &[Self::ServiceLevelAuthenticationCommand],
            Self::RemoteUeReportResponse => &[Self::RemoteUeReport],
            Self::PduSessionEstablishmentRequest
            | Self::PduSessionAuthenticationCommand
            | Self::PduSessionAuthenticationResult
            | Self::PduSessionModificationRequest
            | Self::PduSessionReleaseRequest
            | Self::FiveGsmStatus
            | Self::ServiceLevelAuthenticationCommand
            | Self::RemoteUeReport
            | Self::Unknown(_) => &[],
        }
    }

    /// Whether the message type is defined in this direction (TS 24.501
    /// §8.3).
    ///
    /// A receiver treats a type of the other direction as an unknown type
    /// (§7.4). An unknown type is defined in no direction.
    ///
    /// ```
    /// use oxirush_nas::Direction::{Downlink, Uplink};
    /// use oxirush_nas::nas_5gs::GsmMessageType;
    ///
    /// assert!(GsmMessageType::PduSessionReleaseRequest.is_defined_in(Uplink));
    /// assert!(!GsmMessageType::PduSessionReleaseRequest.is_defined_in(Downlink));
    /// assert!(GsmMessageType::FiveGsmStatus.is_defined_in(Downlink));
    /// ```
    pub const fn is_defined_in(self, direction: Direction) -> bool {
        match self {
            Self::FiveGsmStatus => true,
            Self::PduSessionEstablishmentRequest
            | Self::PduSessionAuthenticationComplete
            | Self::PduSessionModificationRequest
            | Self::PduSessionModificationComplete
            | Self::PduSessionModificationCommandReject
            | Self::PduSessionReleaseRequest
            | Self::PduSessionReleaseComplete
            | Self::ServiceLevelAuthenticationComplete
            | Self::RemoteUeReport => matches!(direction, Direction::Uplink),
            Self::PduSessionEstablishmentAccept
            | Self::PduSessionEstablishmentReject
            | Self::PduSessionAuthenticationCommand
            | Self::PduSessionAuthenticationResult
            | Self::PduSessionModificationReject
            | Self::PduSessionModificationCommand
            | Self::PduSessionReleaseReject
            | Self::PduSessionReleaseCommand
            | Self::ServiceLevelAuthenticationCommand
            | Self::RemoteUeReportResponse => matches!(direction, Direction::Downlink),
            Self::Unknown(_) => false,
        }
    }
}
