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

//! The security header type of an EPS message (TS 24.301 table 9.3.1), and
//! the direction and the answers of each message type. The message types are
//! those of the tables of the messages.

use crate::common::{Direction, Error, Result};
use crate::nas_eps::{EmmMessageType, EsmMessageType};
use core::convert::TryFrom;

/// EPS Mobility Management protocol discriminator.
pub const EPS_EMM_PROTOCOL_DISCRIMINATOR: u8 = 0x07;
/// EPS Session Management protocol discriminator.
pub const EPS_ESM_PROTOCOL_DISCRIMINATOR: u8 = 0x02;

/// EPS NAS security header type from TS 24.301 table 9.3.1.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SecurityHeaderType {
    /// Plain EMM NAS message.
    PlainNasMessageNotSecurityProtected = 0,
    /// Integrity protected.
    IntegrityProtected = 1,
    /// Integrity protected and ciphered.
    IntegrityProtectedAndCiphered = 2,
    /// Integrity protected SECURITY MODE COMMAND with a new context.
    IntegrityProtectedWithNewEpsSecurityContext = 3,
    /// Ciphered SECURITY MODE COMPLETE with a new context.
    IntegrityProtectedAndCipheredWithNewEpsSecurityContext = 4,
    /// Partially ciphered CONTROL PLANE SERVICE REQUEST.
    IntegrityProtectedAndPartiallyCipheredNasMessage = 5,
    /// EMM TRANSPORT special security header.
    SecurityHeaderForTheEmmTransportMessage = 11,
    /// Short SERVICE REQUEST; received values 12 through 15 map here.
    SecurityHeaderForTheServiceRequestMessage = 12,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum SecurityHeaderType {
        PlainNasMessageNotSecurityProtected,
        IntegrityProtected,
        IntegrityProtectedAndCiphered,
        IntegrityProtectedWithNewEpsSecurityContext,
        IntegrityProtectedAndCipheredWithNewEpsSecurityContext,
        IntegrityProtectedAndPartiallyCipheredNasMessage,
        SecurityHeaderForTheEmmTransportMessage,
        SecurityHeaderForTheServiceRequestMessage,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SecurityHeaderType);

impl TryFrom<u8> for SecurityHeaderType {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        Ok(match value {
            0 => Self::PlainNasMessageNotSecurityProtected,
            1 => Self::IntegrityProtected,
            2 => Self::IntegrityProtectedAndCiphered,
            3 => Self::IntegrityProtectedWithNewEpsSecurityContext,
            4 => Self::IntegrityProtectedAndCipheredWithNewEpsSecurityContext,
            5 => Self::IntegrityProtectedAndPartiallyCipheredNasMessage,
            11 => Self::SecurityHeaderForTheEmmTransportMessage,
            12..=15 => Self::SecurityHeaderForTheServiceRequestMessage,
            other => return Err(Error::ReservedSecurityHeaderType(other)),
        })
    }
}

impl EmmMessageType {
    /// The message types that a message of this type answers: those that its
    /// procedure makes it the reply to, as a response, an accept, a reject, a
    /// complete or a failure (TS 24.301 clause 5). Each is of the other
    /// direction; a DETACH REQUEST and its DETACH ACCEPT have one type for
    /// both. A message that starts a procedure answers none, and so does EMM
    /// STATUS, which reports an error in a message of any type (§5.7).
    ///
    /// | Message type | Answers | TS 24.301 |
    /// | --- | --- | --- |
    /// | `AttachAccept` | `AttachRequest` | §5.5.1.2.4, §5.5.1.3.4 |
    /// | `AttachReject` | `AttachRequest` | §5.5.1.2.5, §5.5.1.3.5 |
    /// | `AttachComplete` | `AttachAccept` | §5.5.1.2.4 |
    /// | `DetachAccept` | `DetachRequest` | §5.5.2.2.2, §5.5.2.3.2 |
    /// | `TrackingAreaUpdateAccept` | `TrackingAreaUpdateRequest` | §5.5.3.2.4, §5.5.3.3.4 |
    /// | `TrackingAreaUpdateReject` | `TrackingAreaUpdateRequest` | §5.5.3.2.5, §5.5.3.3.5 |
    /// | `TrackingAreaUpdateComplete` | `TrackingAreaUpdateAccept` | §5.5.3.2.4 |
    /// | `ServiceAccept` | `ExtendedServiceRequest`, `ControlPlaneServiceRequest` | §5.6.1.4.1, §5.6.1.4.2 |
    /// | `ServiceReject` | `ExtendedServiceRequest`, `ControlPlaneServiceRequest` | §5.6.1.5 |
    /// | `GutiReallocationComplete` | `GutiReallocationCommand` | §5.4.1.3 |
    /// | `AuthenticationResponse` | `AuthenticationRequest` | §5.4.2.3 |
    /// | `AuthenticationFailure` | `AuthenticationRequest` | §5.4.2.6 |
    /// | `AuthenticationReject` | `AuthenticationResponse`, `AuthenticationFailure` | §5.4.2.5, §5.4.2.7 |
    /// | `IdentityResponse` | `IdentityRequest` | §5.4.4.3 |
    /// | `SecurityModeComplete` | `SecurityModeCommand` | §5.4.3.3 |
    /// | `SecurityModeReject` | `SecurityModeCommand` | §5.4.3.5 |
    ///
    /// SERVICE ACCEPT and SERVICE REJECT answer a SERVICE REQUEST too
    /// (§5.6.1.4.1, §5.6.1.5), which has no message type:
    /// [`Self::answers_service_request`] says so of them.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::EmmMessageType;
    ///
    /// let complete = EmmMessageType::AttachComplete;
    /// assert_eq!(complete.answers(), [EmmMessageType::AttachAccept]);
    /// let accept = EmmMessageType::DetachAccept;
    /// assert_eq!(accept.answers(), [EmmMessageType::DetachRequest]);
    /// assert!(EmmMessageType::EmmStatus.answers().is_empty());
    /// ```
    pub const fn answers(self) -> &'static [Self] {
        match self {
            Self::AttachAccept | Self::AttachReject => &[Self::AttachRequest],
            Self::AttachComplete => &[Self::AttachAccept],
            Self::DetachAccept => &[Self::DetachRequest],
            Self::TrackingAreaUpdateAccept | Self::TrackingAreaUpdateReject => {
                &[Self::TrackingAreaUpdateRequest]
            }
            Self::TrackingAreaUpdateComplete => &[Self::TrackingAreaUpdateAccept],
            Self::ServiceAccept | Self::ServiceReject => &[
                Self::ExtendedServiceRequest,
                Self::ControlPlaneServiceRequest,
            ],
            Self::GutiReallocationComplete => &[Self::GutiReallocationCommand],
            Self::AuthenticationResponse | Self::AuthenticationFailure => {
                &[Self::AuthenticationRequest]
            }
            Self::AuthenticationReject => {
                &[Self::AuthenticationResponse, Self::AuthenticationFailure]
            }
            Self::IdentityResponse => &[Self::IdentityRequest],
            Self::SecurityModeComplete | Self::SecurityModeReject => &[Self::SecurityModeCommand],
            Self::AttachRequest
            | Self::DetachRequest
            | Self::TrackingAreaUpdateRequest
            | Self::ExtendedServiceRequest
            | Self::ControlPlaneServiceRequest
            | Self::GutiReallocationCommand
            | Self::AuthenticationRequest
            | Self::IdentityRequest
            | Self::SecurityModeCommand
            | Self::EmmStatus
            | Self::EmmInformation
            | Self::DownlinkNasTransport
            | Self::UplinkNasTransport
            | Self::CsServiceNotification
            | Self::DownlinkGenericNasTransport
            | Self::UplinkGenericNasTransport
            | Self::Unknown(_) => &[],
        }
    }

    /// Whether a message of this type answers a SERVICE REQUEST, which has
    /// no message type for [`Self::answers`] to give: its security header
    /// type names it, and it decodes as
    /// [`Message::ServiceRequest`](crate::nas_eps::Message::ServiceRequest).
    /// SERVICE ACCEPT and SERVICE REJECT answer it (§5.6.1.4.1, §5.6.1.5),
    /// as they answer an EXTENDED SERVICE REQUEST; a SERVICE REQUEST starts
    /// its procedure, and answers none.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::EmmMessageType;
    ///
    /// assert!(EmmMessageType::ServiceReject.answers_service_request());
    /// assert!(!EmmMessageType::AttachAccept.answers_service_request());
    /// ```
    pub const fn answers_service_request(self) -> bool {
        matches!(self, Self::ServiceAccept | Self::ServiceReject)
    }

    /// Whether the message type is defined in this direction (TS 24.301
    /// §8.2).
    ///
    /// A receiver treats a type of the other direction as an unknown type
    /// (§7.4). An unknown type is defined in no direction.
    ///
    /// ```
    /// use oxirush_nas::Direction::{Downlink, Uplink};
    /// use oxirush_nas::nas_eps::EmmMessageType;
    ///
    /// assert!(EmmMessageType::AttachRequest.is_defined_in(Uplink));
    /// assert!(!EmmMessageType::AttachRequest.is_defined_in(Downlink));
    /// assert!(EmmMessageType::DetachRequest.is_defined_in(Downlink));
    /// ```
    pub const fn is_defined_in(self, direction: Direction) -> bool {
        match self {
            Self::DetachRequest | Self::DetachAccept | Self::EmmStatus => true,
            Self::AttachRequest
            | Self::AttachComplete
            | Self::TrackingAreaUpdateRequest
            | Self::TrackingAreaUpdateComplete
            | Self::ExtendedServiceRequest
            | Self::ControlPlaneServiceRequest
            | Self::GutiReallocationComplete
            | Self::AuthenticationResponse
            | Self::AuthenticationFailure
            | Self::IdentityResponse
            | Self::SecurityModeComplete
            | Self::SecurityModeReject
            | Self::UplinkNasTransport
            | Self::UplinkGenericNasTransport => matches!(direction, Direction::Uplink),
            Self::AttachAccept
            | Self::AttachReject
            | Self::TrackingAreaUpdateAccept
            | Self::TrackingAreaUpdateReject
            | Self::ServiceAccept
            | Self::ServiceReject
            | Self::GutiReallocationCommand
            | Self::AuthenticationRequest
            | Self::AuthenticationReject
            | Self::IdentityRequest
            | Self::SecurityModeCommand
            | Self::EmmInformation
            | Self::DownlinkNasTransport
            | Self::CsServiceNotification
            | Self::DownlinkGenericNasTransport => matches!(direction, Direction::Downlink),
            Self::Unknown(_) => false,
        }
    }
}

impl EsmMessageType {
    /// The message types that a message of this type answers: those that its
    /// procedure makes it the reply to, as a response, an accept or a reject
    /// (TS 24.301 clause 6). Each is of the other direction. A request of the
    /// network answers the request of the UE that it accepts, and is answered
    /// in turn. A message that starts a procedure answers none, and so do ESM
    /// STATUS, which reports an error in a message of any type (§6.7), and ESM
    /// DUMMY MESSAGE, which an attach carries in place of a PDN connectivity
    /// that the UE does not request.
    ///
    /// | Message type | Answers | TS 24.301 |
    /// | --- | --- | --- |
    /// | `ActivateDefaultEpsBearerContextRequest` | `PdnConnectivityRequest` | §6.5.1.3 |
    /// | `ActivateDefaultEpsBearerContextAccept` | `ActivateDefaultEpsBearerContextRequest` | §6.4.1.3 |
    /// | `ActivateDefaultEpsBearerContextReject` | `ActivateDefaultEpsBearerContextRequest` | §6.4.1.4 |
    /// | `ActivateDedicatedEpsBearerContextRequest` | `BearerResourceAllocationRequest`, `BearerResourceModificationRequest` | §6.5.3.3, §6.5.4.3 |
    /// | `ActivateDedicatedEpsBearerContextAccept` | `ActivateDedicatedEpsBearerContextRequest` | §6.4.2.3 |
    /// | `ActivateDedicatedEpsBearerContextReject` | `ActivateDedicatedEpsBearerContextRequest` | §6.4.2.4 |
    /// | `ModifyEpsBearerContextRequest` | `BearerResourceAllocationRequest`, `BearerResourceModificationRequest` | §6.5.3.3, §6.5.4.3 |
    /// | `ModifyEpsBearerContextAccept` | `ModifyEpsBearerContextRequest` | §6.4.3.3 |
    /// | `ModifyEpsBearerContextReject` | `ModifyEpsBearerContextRequest` | §6.4.3.4 |
    /// | `DeactivateEpsBearerContextRequest` | `PdnDisconnectRequest`, `BearerResourceModificationRequest` | §6.5.2.3, §6.5.4.3 |
    /// | `DeactivateEpsBearerContextAccept` | `DeactivateEpsBearerContextRequest` | §6.4.4.3 |
    /// | `PdnConnectivityReject` | `PdnConnectivityRequest` | §6.5.1.4.1 |
    /// | `PdnDisconnectReject` | `PdnDisconnectRequest` | §6.5.2.4 |
    /// | `BearerResourceAllocationReject` | `BearerResourceAllocationRequest` | §6.5.3.4.1 |
    /// | `BearerResourceModificationReject` | `BearerResourceModificationRequest` | §6.5.4.4.1 |
    /// | `EsmInformationResponse` | `EsmInformationRequest` | §6.6.1.2.3 |
    /// | `RemoteUeReportResponse` | `RemoteUeReport` | §6.6.3.3 |
    ///
    /// ESM INFORMATION REQUEST starts a procedure of its own (§6.6.1.2.2), and
    /// answers none, although it has the PTI of the PDN CONNECTIVITY REQUEST
    /// that asked for it.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::EsmMessageType;
    ///
    /// // The request of the network accepts the request of the UE
    /// let activate = EsmMessageType::ActivateDefaultEpsBearerContextRequest;
    /// assert_eq!(activate.answers(), [EsmMessageType::PdnConnectivityRequest]);
    /// let accept = EsmMessageType::ActivateDefaultEpsBearerContextAccept;
    /// assert_eq!(accept.answers(), [activate]);
    /// assert!(EsmMessageType::EsmInformationRequest.answers().is_empty());
    /// ```
    pub const fn answers(self) -> &'static [Self] {
        match self {
            Self::ActivateDefaultEpsBearerContextRequest => &[Self::PdnConnectivityRequest],
            Self::ActivateDefaultEpsBearerContextAccept
            | Self::ActivateDefaultEpsBearerContextReject => {
                &[Self::ActivateDefaultEpsBearerContextRequest]
            }
            Self::ActivateDedicatedEpsBearerContextRequest
            | Self::ModifyEpsBearerContextRequest => &[
                Self::BearerResourceAllocationRequest,
                Self::BearerResourceModificationRequest,
            ],
            Self::ActivateDedicatedEpsBearerContextAccept
            | Self::ActivateDedicatedEpsBearerContextReject => {
                &[Self::ActivateDedicatedEpsBearerContextRequest]
            }
            Self::ModifyEpsBearerContextAccept | Self::ModifyEpsBearerContextReject => {
                &[Self::ModifyEpsBearerContextRequest]
            }
            Self::DeactivateEpsBearerContextRequest => &[
                Self::PdnDisconnectRequest,
                Self::BearerResourceModificationRequest,
            ],
            Self::DeactivateEpsBearerContextAccept => &[Self::DeactivateEpsBearerContextRequest],
            Self::PdnConnectivityReject => &[Self::PdnConnectivityRequest],
            Self::PdnDisconnectReject => &[Self::PdnDisconnectRequest],
            Self::BearerResourceAllocationReject => &[Self::BearerResourceAllocationRequest],
            Self::BearerResourceModificationReject => &[Self::BearerResourceModificationRequest],
            Self::EsmInformationResponse => &[Self::EsmInformationRequest],
            Self::RemoteUeReportResponse => &[Self::RemoteUeReport],
            Self::PdnConnectivityRequest
            | Self::PdnDisconnectRequest
            | Self::BearerResourceAllocationRequest
            | Self::BearerResourceModificationRequest
            | Self::EsmInformationRequest
            | Self::Notification
            | Self::EsmDummyMessage
            | Self::EsmStatus
            | Self::RemoteUeReport
            | Self::EsmDataTransport
            | Self::Unknown(_) => &[],
        }
    }

    /// Whether the message type is defined in this direction (TS 24.301
    /// §8.3).
    ///
    /// A receiver treats a type of the other direction as an unknown type
    /// (§7.4). An unknown type is defined in no direction.
    ///
    /// ```
    /// use oxirush_nas::Direction::{Downlink, Uplink};
    /// use oxirush_nas::nas_eps::EsmMessageType;
    ///
    /// assert!(EsmMessageType::PdnConnectivityRequest.is_defined_in(Uplink));
    /// assert!(!EsmMessageType::PdnConnectivityRequest.is_defined_in(Downlink));
    /// assert!(EsmMessageType::EsmStatus.is_defined_in(Downlink));
    /// ```
    pub const fn is_defined_in(self, direction: Direction) -> bool {
        match self {
            Self::EsmStatus | Self::EsmDummyMessage | Self::EsmDataTransport => true,
            Self::ActivateDefaultEpsBearerContextAccept
            | Self::ActivateDefaultEpsBearerContextReject
            | Self::ActivateDedicatedEpsBearerContextAccept
            | Self::ActivateDedicatedEpsBearerContextReject
            | Self::ModifyEpsBearerContextAccept
            | Self::ModifyEpsBearerContextReject
            | Self::DeactivateEpsBearerContextAccept
            | Self::PdnConnectivityRequest
            | Self::PdnDisconnectRequest
            | Self::BearerResourceAllocationRequest
            | Self::BearerResourceModificationRequest
            | Self::EsmInformationResponse
            | Self::RemoteUeReport => matches!(direction, Direction::Uplink),
            Self::ActivateDefaultEpsBearerContextRequest
            | Self::ActivateDedicatedEpsBearerContextRequest
            | Self::ModifyEpsBearerContextRequest
            | Self::DeactivateEpsBearerContextRequest
            | Self::PdnConnectivityReject
            | Self::PdnDisconnectReject
            | Self::BearerResourceAllocationReject
            | Self::BearerResourceModificationReject
            | Self::EsmInformationRequest
            | Self::Notification
            | Self::RemoteUeReportResponse => matches!(direction, Direction::Downlink),
            Self::Unknown(_) => false,
        }
    }
}

// BEGIN TS24301 MESSAGE_TYPES
// TS 24.301 V19.8.0 chapter 8/9 table definitions.

// END TS24301 MESSAGE_TYPES
