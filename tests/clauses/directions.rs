//! The direction of each message type of the codec, as its message definition
//! in clause 8 of TS 24.501 or TS 24.301 gives it.

use oxirush_nas::nas_5gs::{GmmMessageType as Gmm, GsmMessageType as Gsm};
use oxirush_nas::nas_eps::{EmmMessageType as Emm, EsmMessageType as Esm};

/// The message types of a protocol by their direction: every message type of
/// the codec is in exactly one of the three lists.
pub struct Directions<T: 'static> {
    /// Sent by the UE.
    pub uplink: &'static [T],
    /// Sent by the network.
    pub downlink: &'static [T],
    /// Sent by either.
    pub both: &'static [T],
}

/// The message types of 5GMM, TS 24.501 clause 8.2.
pub const GMM: Directions<Gmm> = Directions {
    uplink: &[
        Gmm::AuthenticationResponse,
        Gmm::AuthenticationFailure,
        Gmm::RegistrationRequest,
        Gmm::RegistrationComplete,
        Gmm::UlNasTransport,
        Gmm::DeregistrationRequestUeOriginating,
        Gmm::DeregistrationAcceptUeTerminated,
        Gmm::ServiceRequest,
        Gmm::ConfigurationUpdateComplete,
        Gmm::IdentityResponse,
        Gmm::NotificationResponse,
        Gmm::SecurityModeComplete,
        Gmm::SecurityModeReject,
        Gmm::ControlPlaneServiceRequest,
        Gmm::NetworkSliceSpecificAuthenticationComplete,
        Gmm::RelayKeyRequest,
        Gmm::RelayAuthenticationResponse,
    ],
    downlink: &[
        Gmm::AuthenticationRequest,
        Gmm::AuthenticationResult,
        Gmm::AuthenticationReject,
        Gmm::RegistrationAccept,
        Gmm::RegistrationReject,
        Gmm::DlNasTransport,
        Gmm::DeregistrationAcceptUeOriginating,
        Gmm::DeregistrationRequestUeTerminated,
        Gmm::ServiceAccept,
        Gmm::ServiceReject,
        Gmm::ConfigurationUpdateCommand,
        Gmm::IdentityRequest,
        Gmm::Notification,
        Gmm::SecurityModeCommand,
        Gmm::NetworkSliceSpecificAuthenticationCommand,
        Gmm::NetworkSliceSpecificAuthenticationResult,
        Gmm::RelayKeyAccept,
        Gmm::RelayKeyReject,
        Gmm::RelayAuthenticationRequest,
    ],
    both: &[Gmm::FiveGmmStatus],
};

/// The message types of 5GSM, TS 24.501 clause 8.3.
pub const GSM: Directions<Gsm> = Directions {
    uplink: &[
        Gsm::PduSessionEstablishmentRequest,
        Gsm::PduSessionAuthenticationComplete,
        Gsm::PduSessionModificationRequest,
        Gsm::PduSessionModificationComplete,
        Gsm::PduSessionModificationCommandReject,
        Gsm::PduSessionReleaseRequest,
        Gsm::PduSessionReleaseComplete,
        Gsm::ServiceLevelAuthenticationComplete,
        Gsm::RemoteUeReport,
    ],
    downlink: &[
        Gsm::PduSessionEstablishmentAccept,
        Gsm::PduSessionEstablishmentReject,
        Gsm::PduSessionAuthenticationCommand,
        Gsm::PduSessionAuthenticationResult,
        Gsm::PduSessionModificationReject,
        Gsm::PduSessionModificationCommand,
        Gsm::PduSessionReleaseReject,
        Gsm::PduSessionReleaseCommand,
        Gsm::ServiceLevelAuthenticationCommand,
        Gsm::RemoteUeReportResponse,
    ],
    both: &[Gsm::FiveGsmStatus],
};

/// The message types of EMM, TS 24.301 clause 8.2.
pub const EMM: Directions<Emm> = Directions {
    uplink: &[
        Emm::AttachComplete,
        Emm::AttachRequest,
        Emm::AuthenticationFailure,
        Emm::AuthenticationResponse,
        Emm::ExtendedServiceRequest,
        Emm::GutiReallocationComplete,
        Emm::IdentityResponse,
        Emm::SecurityModeComplete,
        Emm::SecurityModeReject,
        Emm::TrackingAreaUpdateComplete,
        Emm::TrackingAreaUpdateRequest,
        Emm::UplinkNasTransport,
        Emm::UplinkGenericNasTransport,
        Emm::ControlPlaneServiceRequest,
    ],
    downlink: &[
        Emm::AttachAccept,
        Emm::AttachReject,
        Emm::AuthenticationReject,
        Emm::AuthenticationRequest,
        Emm::CsServiceNotification,
        Emm::DownlinkNasTransport,
        Emm::EmmInformation,
        Emm::GutiReallocationCommand,
        Emm::IdentityRequest,
        Emm::SecurityModeCommand,
        Emm::ServiceReject,
        Emm::TrackingAreaUpdateAccept,
        Emm::TrackingAreaUpdateReject,
        Emm::DownlinkGenericNasTransport,
        Emm::ServiceAccept,
    ],
    // A DETACH REQUEST and a DETACH ACCEPT of either direction share their type
    both: &[Emm::DetachAccept, Emm::DetachRequest, Emm::EmmStatus],
};

/// The message types of ESM, TS 24.301 clause 8.3.
pub const ESM: Directions<Esm> = Directions {
    uplink: &[
        Esm::ActivateDedicatedEpsBearerContextAccept,
        Esm::ActivateDedicatedEpsBearerContextReject,
        Esm::ActivateDefaultEpsBearerContextAccept,
        Esm::ActivateDefaultEpsBearerContextReject,
        Esm::BearerResourceAllocationRequest,
        Esm::BearerResourceModificationRequest,
        Esm::DeactivateEpsBearerContextAccept,
        Esm::EsmInformationResponse,
        Esm::ModifyEpsBearerContextAccept,
        Esm::ModifyEpsBearerContextReject,
        Esm::PdnConnectivityRequest,
        Esm::PdnDisconnectRequest,
        Esm::RemoteUeReport,
    ],
    downlink: &[
        Esm::ActivateDedicatedEpsBearerContextRequest,
        Esm::ActivateDefaultEpsBearerContextRequest,
        Esm::BearerResourceAllocationReject,
        Esm::BearerResourceModificationReject,
        Esm::DeactivateEpsBearerContextRequest,
        Esm::EsmInformationRequest,
        Esm::ModifyEpsBearerContextRequest,
        Esm::Notification,
        Esm::PdnConnectivityReject,
        Esm::PdnDisconnectReject,
        Esm::RemoteUeReportResponse,
    ],
    both: &[Esm::EsmDummyMessage, Esm::EsmStatus, Esm::EsmDataTransport],
};
