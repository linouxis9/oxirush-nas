//! The IEs that a coded value builds: the value is in the octet of the IE, and
//! `check()` reports a number that does not fit in its bits.

use oxirush_nas::{ValidationError, nas_5gs, nas_eps};

/// The octets of the message `name` of a file of fixtures.
fn fixture(fixtures: &str, name: &str) -> Vec<u8> {
    let mut lines = fixtures.lines().filter_map(|line| line.split_once('\t'));
    let (_, octets) = lines.find(|(message, _)| *message == name).unwrap();
    hex::decode(octets).unwrap()
}

/// Whether a finding names `field`: by itself, or by its place in a message
/// that cannot be encoded.
fn names(findings: &[ValidationError], field: &str) -> bool {
    let place = format!("/nas/{}", field.replace('_', "-"));
    let mut findings = findings.iter();
    findings.any(|finding| finding.field == field || finding.message.ends_with(&place))
}

/// For each row, sets the IE of the message from each number of the value, and
/// compares its octet, or looks for the finding of the field.
macro_rules! each_number {
    ($system:ident, $fixtures:literal {
        $($message:ident.$field:ident: $value:ident, $bits:literal $(, $optional:ident)?;)*
    }) => {$({
        let name = stringify!($message);
        let octets = fixture(include_str!($fixtures), name);
        let mut message = $system::Message::decode(&octets).unwrap();
        for number in 0..=u8::MAX {
            let ie = $system::$value::from(number);
            let body = message.body_mut::<$system::$message>().unwrap();
            each_number!(@set body.$field, ie $(, $optional)?);
            let value = each_number!(@value body.$field $(, $optional)?);
            let fits = u32::from(number) < 1 << $bits;
            if fits {
                assert_eq!(value, [number], "{name} {}", stringify!($field));
            } else {
                let findings = message.check();
                assert!(names(&findings, stringify!($field)), "{name} {number}: {findings:?}");
            }
        }
    })*};
    (@set $body:ident.$field:ident, $ie:ident) => { $body.$field = $ie.into() };
    (@set $body:ident.$field:ident, $ie:ident, optional) => { $body.$field = Some($ie.into()) };
    (@value $body:ident.$field:ident) => { octets_of($body.$field.value.clone()) };
    (@value $body:ident.$field:ident, optional) => {
        octets_of($body.$field.as_ref().unwrap().value.clone())
    };
}

/// The octets of the value of an IE of one octet.
fn octets_of(value: impl IntoOctets) -> Vec<u8> {
    value.into_octets()
}

trait IntoOctets {
    fn into_octets(self) -> Vec<u8>;
}

impl IntoOctets for u8 {
    fn into_octets(self) -> Vec<u8> {
        vec![self]
    }
}

impl IntoOctets for oxirush_nas::Octets<'_> {
    fn into_octets(self) -> Vec<u8> {
        self.to_vec()
    }
}

#[test]
fn a_5gs_ie_has_the_number_of_its_value_or_a_finding() {
    each_number!(nas_5gs, "fixtures/nas-5gs.tsv" {
        RegistrationRequest.fgs_registration_type: RegistrationTypeValue, 3;
        RegistrationReject.fgmm_cause: GmmCauseValue, 8;
        PduSessionEstablishmentAccept.fgsm_cause: GsmCauseValue, 8, optional;
        RegistrationRequest.payload_container_type: PayloadContainerKind, 4, optional;
        PduSessionEstablishmentRequest.pdu_session_type: PduSessionTypeValue, 3, optional;
        Notification.access_type: AccessTypeValue, 2;
        RegistrationAccept.fgs_registration_result: RegistrationResultValue, 3;
        ServiceRequest.service_type: ServiceTypeValue, 4;
        ControlPlaneServiceRequest.control_plane_service_type: ControlPlaneServiceTypeValue, 3;
        UlNasTransport.ma_pdu_session_information: MaPduSessionInfoValue, 4, optional;
        RegistrationAccept.nssai_inclusion_mode: NssaiInclusionModeValue, 2, optional;
        UlNasTransport.request_type: RequestTypeValue, 3, optional;
        PduSessionEstablishmentRequest.ssc_mode: SscModeValue, 3, optional;
        RegistrationRequest.requested_drx_parameters: DrxValue, 4, optional;
        PduSessionEstablishmentRequest.rsn: RsnValue, 8, optional;
        PduSessionEstablishmentRequest.ethernet_header_compression_configuration: EthHdrCompCidLen, 2, optional;
        RegistrationRequest.requested_nb_n1_mode_drx_parameters: NbN1DrxValue, 4, optional;
        UlNasTransport.release_assistance_indication: DownlinkDataExpected, 2, optional;
        RegistrationRequest.ue_request_type: UeRequestTypeValue, 4, optional;
        RegistrationAccept.ue_radio_capability_id_deletion_indication: RadioCapabilityIdDeletionRequest, 3, optional;
        SecurityModeCommand.imeisv_request: ImeisvRequestValue, 3, optional;
        ConfigurationUpdateCommand.network_daylight_saving_time: DaylightSavingAdjustment, 2, optional;
    });
}

#[test]
fn an_eps_ie_has_the_number_of_its_value_or_a_finding() {
    each_number!(nas_eps, "fixtures/nas-eps.tsv" {
        AttachAccept.emm_cause: EmmCauseValue, 8, optional;
        ActivateDedicatedEpsBearerContextReject.esm_cause: EsmCauseValue, 8;
        AttachRequest.eps_attach_type: AttachType, 3;
        ExtendedServiceRequest.service_type: ServiceTypeValue, 4;
        ControlPlaneServiceRequest.control_plane_service_type: ControlPlaneServiceTypeValue, 3;
        PdnConnectivityRequest.pdn_type: PdnTypeValue, 3;
        AttachAccept.eps_attach_result: AttachResult, 3;
        TrackingAreaUpdateRequest.eps_update_type: UpdateType, 3;
        TrackingAreaUpdateAccept.eps_update_result: UpdateResult, 3;
        DetachRequestUeOriginating.detach_type: UeDetachKind, 3;
        DetachRequestUeTerminated.detach_type: NetworkDetachKind, 3;
        PdnConnectivityRequest.request_type: RequestTypeValue, 3;
        AttachAccept.additional_update_result: AdditionalUpdateResultValue, 2, optional;
        ActivateDedicatedEpsBearerContextRequest.radio_priority: RadioPriorityLevel, 3, optional;
        AttachAccept.negotiated_drx_parameter_in_nb_s1_mode: NbS1DrxValue, 4, optional;
        Notification.notification_indicator: NotificationIndicatorValue, 8;
        DownlinkGenericNasTransport.generic_message_container_type: GenericMessageContainerTypeValue, 8;
        CsServiceNotification.paging_identity: PagingIdentityValue, 1;
        AttachAccept.sms_services_status: SmsServicesStatusValue, 3, optional;
        ActivateDedicatedEpsBearerContextRequest.negotiated_llc_sapi: LlcSapi, 4, optional;
        EsmDataTransport.release_assistance_indication: DownlinkDataExpected, 2, optional;
        ExtendedServiceRequest.ue_request_type: UeRequestTypeValue, 4, optional;
        AttachAccept.ue_radio_capability_id_deletion_indication: RadioCapabilityIdDeletionRequest, 3, optional;
        SecurityModeCommand.imeisv_request: ImeisvRequestValue, 3, optional;
        EmmInformation.network_daylight_saving_time: DaylightSavingAdjustment, 2, optional;
    });
}

#[test]
fn a_key_set_identifier_that_does_not_fit_has_a_finding() {
    use nas_5gs::KeySetIdentifierValue::{Mapped, Native};
    macro_rules! each_message {
        ($system:ident, $fixtures:literal {
            $($message:ident.$field:ident $(, $optional:ident)?;)*
        }) => {$(
            let octets = fixture(include_str!($fixtures), stringify!($message));
            let mut message = $system::Message::decode(&octets).unwrap();
            for number in 7..=u8::MAX {
                for value in [Native(number), Mapped(number)] {
                    let body = message.body_mut::<$system::$message>().unwrap();
                    each_message!(@set body.$field, value $(, $optional)?);
                    let mut findings = message.check();
                    findings.retain(|finding| finding.field == stringify!($field));
                    let name = stringify!($message);
                    assert_eq!(findings.len(), 1, "{name} {value:?}: {findings:?}");
                }
            }
        )*};
        (@set $body:ident.$field:ident, $value:ident) => { $body.$field = $value.into() };
        (@set $body:ident.$field:ident, $value:ident, optional) => {
            $body.$field = Some($value.into())
        };
    }
    each_message!(nas_5gs, "fixtures/nas-5gs.tsv" {
        RegistrationRequest.ngksi;
        RegistrationRequest.non_current_native_nas_key_set_identifier, optional;
        ServiceRequest.ngksi;
        ControlPlaneServiceRequest.ngksi;
        AuthenticationRequest.ngksi;
        AuthenticationResult.ngksi;
        SecurityModeCommand.ngksi;
    });
    each_message!(nas_eps, "fixtures/nas-eps.tsv" {
        AttachRequest.nas_key_set_identifier;
        AuthenticationRequest.nas_key_set_identifier_asme;
        SecurityModeCommand.nas_key_set_identifier;
        TrackingAreaUpdateRequest.nas_key_set_identifier;
        TrackingAreaUpdateRequest.non_current_native_nas_key_set_identifier, optional;
    });
}
