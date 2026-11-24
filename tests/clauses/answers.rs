//! The message types that each message type answers, as the clauses of its
//! procedure make it the reply (TS 24.501 clauses 5 and 6, TS 24.301 clauses 5
//! and 6), and the direction of each message type, as its message definition
//! in clause 8 gives it.

use crate::directions::{self, Directions};
use core::fmt::Debug;
use oxirush_nas::nas_5gs::{GmmMessageType as Gmm, GsmMessageType as Gsm};
use oxirush_nas::nas_eps::{EmmMessageType as Emm, EsmMessageType as Esm};

/// The message types of a table of answers, with what each must hold.
///
/// - Each row of `answers` is what its message type answers, with the
///   clause that says so.
/// - Every other code, those that the codec has no type of included, answers
///   none.
/// - Every message type of the codec is in exactly one of the lists of
///   `directions`, and no type answers itself or a type of its own direction.
struct Answers<T: 'static> {
    answers: &'static [(T, &'static [T], &'static str)],
    directions: &'static Directions<T>,
}

impl<T: Copy + Eq + Debug + From<u8> + 'static> Answers<T> {
    fn check(&self, answers: fn(T) -> &'static [T], unknown: fn(T) -> bool) {
        for (kind, expected, clause) in self.answers {
            assert_eq!(answers(*kind), *expected, "{kind:?} ({clause})");
        }
        for kind in (0..=u8::MAX).map(T::from) {
            if !self.answers.iter().any(|(listed, ..)| *listed == kind) {
                assert!(answers(kind).is_empty(), "{kind:?} answers none");
            }
            if unknown(kind) {
                continue;
            }
            let directions = self.directions;
            let lists = [directions.uplink, directions.downlink, directions.both];
            let count = lists.iter().filter(|list| list.contains(&kind)).count();
            assert_eq!(count, 1, "{kind:?} has one direction, or both");
            for answered in answers(kind) {
                assert_ne!(*answered, kind, "{kind:?} answers itself");
                for one in [directions.uplink, directions.downlink] {
                    assert!(
                        !(one.contains(&kind) && one.contains(answered)),
                        "{kind:?} answers {answered:?}, of its own direction"
                    );
                }
            }
        }
    }
}

#[test]
fn each_5gmm_message_type_answers_what_its_clause_says() {
    Answers {
        answers: &[
            (
                Gmm::RegistrationAccept,
                &[Gmm::RegistrationRequest],
                "§5.5.1.2.4, §5.5.1.3.4",
            ),
            (
                Gmm::RegistrationReject,
                &[Gmm::RegistrationRequest],
                "§5.5.1.2.5, §5.5.1.3.5",
            ),
            (
                Gmm::RegistrationComplete,
                &[Gmm::RegistrationAccept],
                "§5.5.1.2.4, §5.5.1.3.4",
            ),
            (
                Gmm::DeregistrationAcceptUeOriginating,
                &[Gmm::DeregistrationRequestUeOriginating],
                "§5.5.2.2.2",
            ),
            (
                Gmm::DeregistrationAcceptUeTerminated,
                &[Gmm::DeregistrationRequestUeTerminated],
                "§5.5.2.3.2",
            ),
            (
                Gmm::ServiceAccept,
                &[Gmm::ServiceRequest, Gmm::ControlPlaneServiceRequest],
                "§5.6.1.4.1, §5.6.1.4.2",
            ),
            (
                Gmm::ServiceReject,
                &[Gmm::ServiceRequest, Gmm::ControlPlaneServiceRequest],
                "§5.6.1.5",
            ),
            (
                Gmm::ConfigurationUpdateComplete,
                &[Gmm::ConfigurationUpdateCommand],
                "§5.4.4.3",
            ),
            (
                Gmm::AuthenticationResponse,
                &[Gmm::AuthenticationRequest],
                "§5.4.1.2.4.3, §5.4.1.3.3",
            ),
            (
                Gmm::AuthenticationFailure,
                &[Gmm::AuthenticationRequest],
                "§5.4.1.2.4.5, §5.4.1.3.6",
            ),
            (
                Gmm::AuthenticationReject,
                &[Gmm::AuthenticationResponse, Gmm::AuthenticationFailure],
                "§5.4.1.3.5, §5.4.1.3.7",
            ),
            (Gmm::IdentityResponse, &[Gmm::IdentityRequest], "§5.4.3.3"),
            (
                Gmm::SecurityModeComplete,
                &[Gmm::SecurityModeCommand],
                "§5.4.2.3",
            ),
            (
                Gmm::SecurityModeReject,
                &[Gmm::SecurityModeCommand],
                "§5.4.2.5",
            ),
            (Gmm::NotificationResponse, &[Gmm::Notification], "§5.6.3.2"),
            (
                Gmm::NetworkSliceSpecificAuthenticationComplete,
                &[Gmm::NetworkSliceSpecificAuthenticationCommand],
                "§5.4.7.2.2",
            ),
            (
                Gmm::RelayAuthenticationRequest,
                &[Gmm::RelayKeyRequest, Gmm::RelayAuthenticationResponse],
                "§5.5.4.4",
            ),
            (
                Gmm::RelayAuthenticationResponse,
                &[Gmm::RelayAuthenticationRequest],
                "§5.5.4.4",
            ),
            (Gmm::RelayKeyAccept, &[Gmm::RelayKeyRequest], "§5.5.4.4"),
            (
                Gmm::RelayKeyReject,
                &[Gmm::RelayKeyRequest, Gmm::RelayAuthenticationResponse],
                "§5.5.4.5",
            ),
        ],
        directions: &directions::GMM,
    }
    .check(Gmm::answers, |kind| matches!(kind, Gmm::Unknown(_)));
}

#[test]
fn each_5gsm_message_type_answers_what_its_clause_says() {
    Answers {
        answers: &[
            (
                Gsm::PduSessionEstablishmentAccept,
                &[Gsm::PduSessionEstablishmentRequest],
                "§6.4.1.3",
            ),
            (
                Gsm::PduSessionEstablishmentReject,
                &[Gsm::PduSessionEstablishmentRequest],
                "§6.4.1.4.1",
            ),
            (
                Gsm::PduSessionAuthenticationComplete,
                &[Gsm::PduSessionAuthenticationCommand],
                "§6.3.1.2.2",
            ),
            (
                Gsm::PduSessionModificationCommand,
                &[Gsm::PduSessionModificationRequest],
                "§6.4.2.3",
            ),
            (
                Gsm::PduSessionModificationReject,
                &[Gsm::PduSessionModificationRequest],
                "§6.4.2.4.1",
            ),
            (
                Gsm::PduSessionModificationComplete,
                &[Gsm::PduSessionModificationCommand],
                "§6.3.2.3",
            ),
            (
                Gsm::PduSessionModificationCommandReject,
                &[Gsm::PduSessionModificationCommand],
                "§6.3.2.4",
            ),
            (
                Gsm::PduSessionReleaseCommand,
                &[Gsm::PduSessionReleaseRequest],
                "§6.4.3.3",
            ),
            (
                Gsm::PduSessionReleaseReject,
                &[Gsm::PduSessionReleaseRequest],
                "§6.4.3.4",
            ),
            (
                Gsm::PduSessionReleaseComplete,
                &[Gsm::PduSessionReleaseCommand],
                "§6.3.3.3",
            ),
            (
                Gsm::ServiceLevelAuthenticationComplete,
                &[Gsm::ServiceLevelAuthenticationCommand],
                "§6.3.1A.3",
            ),
            (
                Gsm::RemoteUeReportResponse,
                &[Gsm::RemoteUeReport],
                "§6.6.2.3",
            ),
        ],
        directions: &directions::GSM,
    }
    .check(Gsm::answers, |kind| matches!(kind, Gsm::Unknown(_)));
}

#[test]
fn each_emm_message_type_answers_what_its_clause_says() {
    Answers {
        answers: &[
            (
                Emm::AttachAccept,
                &[Emm::AttachRequest],
                "§5.5.1.2.4, §5.5.1.3.4",
            ),
            (
                Emm::AttachReject,
                &[Emm::AttachRequest],
                "§5.5.1.2.5, §5.5.1.3.5",
            ),
            (Emm::AttachComplete, &[Emm::AttachAccept], "§5.5.1.2.4"),
            (
                Emm::DetachAccept,
                &[Emm::DetachRequest],
                "§5.5.2.2.2, §5.5.2.3.2",
            ),
            (
                Emm::TrackingAreaUpdateAccept,
                &[Emm::TrackingAreaUpdateRequest],
                "§5.5.3.2.4, §5.5.3.3.4",
            ),
            (
                Emm::TrackingAreaUpdateReject,
                &[Emm::TrackingAreaUpdateRequest],
                "§5.5.3.2.5, §5.5.3.3.5",
            ),
            (
                Emm::TrackingAreaUpdateComplete,
                &[Emm::TrackingAreaUpdateAccept],
                "§5.5.3.2.4",
            ),
            (
                Emm::ServiceAccept,
                &[Emm::ExtendedServiceRequest, Emm::ControlPlaneServiceRequest],
                "§5.6.1.4.1, §5.6.1.4.2",
            ),
            (
                Emm::ServiceReject,
                &[Emm::ExtendedServiceRequest, Emm::ControlPlaneServiceRequest],
                "§5.6.1.5",
            ),
            (
                Emm::GutiReallocationComplete,
                &[Emm::GutiReallocationCommand],
                "§5.4.1.3",
            ),
            (
                Emm::AuthenticationResponse,
                &[Emm::AuthenticationRequest],
                "§5.4.2.3",
            ),
            (
                Emm::AuthenticationFailure,
                &[Emm::AuthenticationRequest],
                "§5.4.2.6",
            ),
            (
                Emm::AuthenticationReject,
                &[Emm::AuthenticationResponse, Emm::AuthenticationFailure],
                "§5.4.2.5, §5.4.2.7",
            ),
            (Emm::IdentityResponse, &[Emm::IdentityRequest], "§5.4.4.3"),
            (
                Emm::SecurityModeComplete,
                &[Emm::SecurityModeCommand],
                "§5.4.3.3",
            ),
            (
                Emm::SecurityModeReject,
                &[Emm::SecurityModeCommand],
                "§5.4.3.5",
            ),
        ],
        directions: &directions::EMM,
    }
    .check(Emm::answers, |kind| matches!(kind, Emm::Unknown(_)));
}

/// SERVICE ACCEPT and SERVICE REJECT answer the SERVICE REQUEST, which has no
/// message type (TS 24.301 §5.6.1.4.1, §5.6.1.5), as they answer an EXTENDED
/// SERVICE REQUEST; every other code answers none, and the two are sent by the
/// network, as the SERVICE REQUEST is sent by the UE.
#[test]
fn an_emm_service_accept_or_reject_answers_a_service_request() {
    for kind in (0..=u8::MAX).map(Emm::from) {
        let answers = matches!(kind, Emm::ServiceAccept | Emm::ServiceReject);
        assert_eq!(kind.answers_service_request(), answers, "{kind:?}");
        if answers {
            assert!(directions::EMM.downlink.contains(&kind), "{kind:?}");
            assert!(
                kind.answers().contains(&Emm::ExtendedServiceRequest),
                "{kind:?}"
            );
        }
    }
}

#[test]
fn each_esm_message_type_answers_what_its_clause_says() {
    Answers {
        answers: &[
            (
                Esm::ActivateDefaultEpsBearerContextRequest,
                &[Esm::PdnConnectivityRequest],
                "§6.5.1.3",
            ),
            (
                Esm::ActivateDefaultEpsBearerContextAccept,
                &[Esm::ActivateDefaultEpsBearerContextRequest],
                "§6.4.1.3",
            ),
            (
                Esm::ActivateDefaultEpsBearerContextReject,
                &[Esm::ActivateDefaultEpsBearerContextRequest],
                "§6.4.1.4",
            ),
            (
                Esm::ActivateDedicatedEpsBearerContextRequest,
                &[
                    Esm::BearerResourceAllocationRequest,
                    Esm::BearerResourceModificationRequest,
                ],
                "§6.5.3.3, §6.5.4.3",
            ),
            (
                Esm::ActivateDedicatedEpsBearerContextAccept,
                &[Esm::ActivateDedicatedEpsBearerContextRequest],
                "§6.4.2.3",
            ),
            (
                Esm::ActivateDedicatedEpsBearerContextReject,
                &[Esm::ActivateDedicatedEpsBearerContextRequest],
                "§6.4.2.4",
            ),
            (
                Esm::ModifyEpsBearerContextRequest,
                &[
                    Esm::BearerResourceAllocationRequest,
                    Esm::BearerResourceModificationRequest,
                ],
                "§6.5.3.3, §6.5.4.3",
            ),
            (
                Esm::ModifyEpsBearerContextAccept,
                &[Esm::ModifyEpsBearerContextRequest],
                "§6.4.3.3",
            ),
            (
                Esm::ModifyEpsBearerContextReject,
                &[Esm::ModifyEpsBearerContextRequest],
                "§6.4.3.4",
            ),
            (
                Esm::DeactivateEpsBearerContextRequest,
                &[
                    Esm::PdnDisconnectRequest,
                    Esm::BearerResourceModificationRequest,
                ],
                "§6.5.2.3, §6.5.4.3",
            ),
            (
                Esm::DeactivateEpsBearerContextAccept,
                &[Esm::DeactivateEpsBearerContextRequest],
                "§6.4.4.3",
            ),
            (
                Esm::PdnConnectivityReject,
                &[Esm::PdnConnectivityRequest],
                "§6.5.1.4.1",
            ),
            (
                Esm::PdnDisconnectReject,
                &[Esm::PdnDisconnectRequest],
                "§6.5.2.4",
            ),
            (
                Esm::BearerResourceAllocationReject,
                &[Esm::BearerResourceAllocationRequest],
                "§6.5.3.4.1",
            ),
            (
                Esm::BearerResourceModificationReject,
                &[Esm::BearerResourceModificationRequest],
                "§6.5.4.4.1",
            ),
            (
                Esm::EsmInformationResponse,
                &[Esm::EsmInformationRequest],
                "§6.6.1.2.3",
            ),
            (
                Esm::RemoteUeReportResponse,
                &[Esm::RemoteUeReport],
                "§6.6.3.3",
            ),
        ],
        directions: &directions::ESM,
    }
    .check(Esm::answers, |kind| matches!(kind, Esm::Unknown(_)));
}
