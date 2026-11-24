//! The timers of mobility and session management, each row written out from
//! its table (TS 24.501 and TS 24.301, tables 10.2.1, 10.2.2, 10.3.1 and
//! 10.3.2), and the timers that the transmission of a message type starts, by
//! the column "cause of start" of those tables.

use crate::directions::{self, Directions};
use core::fmt::Debug;
use oxirush_nas::nas_5gs::{self, GmmMessageType as Gmm, GsmMessageType as Gsm};
use oxirush_nas::nas_5gs::{Timer, TimerSide};
use oxirush_nas::nas_eps::{self, EmmMessageType as Emm, EsmMessageType as Esm, ServiceRequest};

/// A row as its table writes it: the name, the value in seconds, whether the
/// value is a default, and the value of each case that it names.
type Row = (
    &'static str,
    Option<u32>,
    bool,
    &'static [(&'static str, u32)],
);

/// A table of timers: its name, its side and its rows, in its order.
type Table = (&'static str, TimerSide, &'static [Row]);

const MIN: u32 = 60;
const HOUR: u32 = 60 * MIN;
const WB_N1: &str = "WB-N1/CE mode";
const SATELLITE: &str = "access via a satellite NG-RAN cell";
const WB_S1: &str = "WB-S1/CE mode";

const TS_24501: &[Table] = &[
    (
        "TS 24.501 table 10.2.1",
        TimerSide::Ue,
        &[
            ("T3502", Some(12 * MIN), true, &[]),
            ("T3510", Some(15), false, &[(WB_N1, 85), (SATELLITE, 27)]),
            ("T3511", Some(10), false, &[]),
            ("T3512", Some(54 * MIN), true, &[]),
            ("T3516", Some(30), false, &[(WB_N1, 48), (SATELLITE, 35)]),
            (
                "T3517",
                Some(15),
                false,
                &[
                    ("case h) in clause 5.6.1.1", 5),
                    (WB_N1, 61),
                    (SATELLITE, 27),
                ],
            ),
            ("T3519", Some(60), false, &[(WB_N1, 90), (SATELLITE, 65)]),
            ("T3520", Some(15), false, &[(WB_N1, 33), (SATELLITE, 20)]),
            ("T3521", Some(15), false, &[(WB_N1, 45), (SATELLITE, 27)]),
            ("T3525", Some(60), true, &[(WB_N1, 120), (SATELLITE, 72)]),
            // Its name and its value span its three rows
            (
                "T3540",
                Some(10),
                false,
                &[
                    ("WB-N1/CE mode, case f) in clause 5.3.1.3", 34),
                    (
                        "access via a satellite NG-RAN cell, case f) in clause 5.3.1.3",
                        22,
                    ),
                ],
            ),
            ("Non-3GPP de-registration timer", Some(54 * MIN), true, &[]),
            ("T3526", None, false, &[]),
            ("T3527", Some(15), false, &[]),
        ],
    ),
    (
        "TS 24.501 table 10.2.2",
        TimerSide::Network,
        &[
            ("T3513", None, false, &[]),
            ("T3522", Some(6), false, &[(WB_N1, 24), (SATELLITE, 11)]),
            ("T3550", Some(6), false, &[(WB_N1, 18), (SATELLITE, 11)]),
            ("T3555", Some(6), false, &[(WB_N1, 24), (SATELLITE, 11)]),
            ("T3560", Some(6), false, &[(WB_N1, 24), (SATELLITE, 11)]),
            ("T3565", Some(6), false, &[(WB_N1, 24), (SATELLITE, 11)]),
            ("T3570", Some(6), false, &[(WB_N1, 24), (SATELLITE, 11)]),
            ("T3575", Some(15), false, &[(WB_N1, 60), (SATELLITE, 27)]),
            ("Active timer", None, false, &[]),
            ("Implicit de-registration timer", None, false, &[]),
            ("Mobile reachable timer", None, false, &[]),
            ("Non-3GPP implicit de-registration timer", None, false, &[]),
            ("Strictly periodic monitoring timer", None, false, &[]),
            (
                "Implementation specific timer for onboarding services",
                None,
                false,
                &[],
            ),
        ],
    ),
    (
        "TS 24.501 table 10.3.1",
        TimerSide::Ue,
        &[
            ("T3580", Some(16), false, &[(WB_N1, 24), (SATELLITE, 21)]),
            ("T3581", Some(16), false, &[(WB_N1, 24), (SATELLITE, 21)]),
            ("T3582", Some(16), false, &[(WB_N1, 24), (SATELLITE, 21)]),
            ("T3583", Some(MIN), true, &[]),
            ("T3584", None, false, &[]),
            ("T3585", None, false, &[]),
            ("Back-off timer", None, false, &[]),
            ("T3586", Some(8), false, &[(WB_N1, 16), (SATELLITE, 13)]),
            ("T3587", None, false, &[]),
        ],
    ),
    (
        "TS 24.501 table 10.3.2",
        TimerSide::Network,
        &[
            ("T3590", Some(15), false, &[(WB_N1, 23), (SATELLITE, 21)]),
            ("T3591", Some(16), false, &[(WB_N1, 24), (SATELLITE, 22)]),
            ("T3592", Some(16), false, &[(WB_N1, 24), (SATELLITE, 22)]),
            ("T3593", Some(60), true, &[]),
            ("T3594", Some(15), false, &[(WB_N1, 23), (SATELLITE, 21)]),
        ],
    ),
];

const TS_24301: &[Table] = &[
    (
        "TS 24.301 table 10.2.1",
        TimerSide::Ue,
        &[
            ("T3402", Some(12 * MIN), true, &[]),
            ("T3410", Some(15), false, &[(WB_S1, 85)]),
            ("T3411", Some(10), false, &[]),
            ("T3412", Some(54 * MIN), true, &[]),
            ("T3416", Some(30), false, &[(WB_S1, 48)]),
            ("T3417", Some(5), false, &[(WB_S1, 51)]),
            ("T3417ext", Some(10), false, &[]),
            ("T3417ext-mt", Some(4), false, &[]),
            ("T3418", Some(20), false, &[(WB_S1, 38)]),
            ("T3420", Some(15), false, &[(WB_S1, 33)]),
            ("T3421", Some(15), false, &[(WB_S1, 45)]),
            ("T3423", None, false, &[]),
            ("T3430", Some(15), false, &[(WB_S1, 77)]),
            // Its name and its value span its two rows
            (
                "T3440",
                Some(10),
                false,
                &[("WB-S1/CE mode, case k) in clause 5.3.1.2.1", 34)],
            ),
            ("T3442", None, false, &[]),
            // NOTE 11 and NOTE 12: 12 hours, unless the UE keeps the time
            // left on T3242 or T3243
            ("T3444", Some(12 * HOUR), false, &[]),
            ("T3445", Some(12 * HOUR), false, &[]),
            ("T3447", None, false, &[]),
            ("T3448", None, false, &[]),
            ("T3449", Some(5), false, &[(WB_S1, 51)]),
            ("T3451", None, false, &[]),
            ("T3452", None, false, &[]),
        ],
    ),
    (
        "TS 24.301 table 10.2.2",
        TimerSide::Network,
        &[
            ("T3413", None, false, &[]),
            ("T3415", None, false, &[]),
            ("T3422", Some(6), false, &[(WB_S1, 24)]),
            ("T3447", None, false, &[]),
            ("T3450", Some(6), false, &[(WB_S1, 18)]),
            ("T3460", Some(6), false, &[(WB_S1, 24)]),
            ("T3470", Some(6), false, &[(WB_S1, 24)]),
            ("Mobile reachable timer", None, false, &[]),
            ("Implicit detach timer", None, false, &[]),
            ("active timer", None, false, &[]),
        ],
    ),
    (
        "TS 24.301 table 10.3.1",
        TimerSide::Ue,
        &[
            ("T3480", Some(8), false, &[(WB_S1, 16)]),
            ("T3481", Some(8), false, &[(WB_S1, 16)]),
            ("T3482", Some(8), false, &[(WB_S1, 16)]),
            ("T3492", Some(6), false, &[(WB_S1, 14)]),
            ("T3493", Some(4), false, &[(WB_S1, 12)]),
            ("Back-off timer", None, false, &[]),
        ],
    ),
    (
        "TS 24.301 table 10.3.2",
        TimerSide::Network,
        &[
            ("T3485", Some(8), false, &[(WB_S1, 16)]),
            ("T3486", Some(8), false, &[(WB_S1, 16)]),
            ("T3489", Some(4), false, &[(WB_S1, 12)]),
            ("T3495", Some(8), false, &[(WB_S1, 16)]),
        ],
    ),
];

/// `timers` has each row of `tables`, in their order, once.
fn check_rows(tables: &[Table], timers: &[Timer]) {
    let rows: Vec<_> = tables
        .iter()
        .flat_map(|(table, side, rows)| rows.iter().map(move |row| (*table, *side, row)))
        .collect();
    assert_eq!(timers.len(), rows.len());
    for ((table, side, (name, seconds, default, cases)), timer) in rows.iter().zip(timers) {
        let cases = cases.to_vec();
        let given: Vec<_> = timer
            .cases
            .iter()
            .map(|case| (case.when, case.seconds))
            .collect();
        assert_eq!(
            (
                timer.table,
                timer.name,
                timer.side,
                timer.seconds,
                timer.default,
                given
            ),
            (*table, *name, *side, *seconds, *default, cases),
            "{name} of {table}",
        );
    }
    for (i, timer) in timers.iter().enumerate() {
        let again = timers[..i]
            .iter()
            .any(|other| (other.table, other.name) == (timer.table, timer.name));
        assert!(!again, "{} is twice in {}", timer.name, timer.table);
    }
}

#[test]
fn the_timers_of_5gs_are_the_rows_of_their_tables() {
    check_rows(TS_24501, nas_5gs::TIMERS);
}

#[test]
fn the_timers_of_eps_are_the_rows_of_their_tables() {
    check_rows(TS_24301, nas_eps::TIMERS);
}

/// The timers that the sending of a message type starts, with the words of
/// the column "cause of start".
type Starts<T> = &'static [(T, TimerSide, &'static [&'static str], &'static str)];

/// `timers` gives what `starts` has, and none for every other message type
/// and side. Each timer that it gives is a row of `system` of the side of the
/// sender, and a type that one side alone sends starts no timer of the other.
fn check_starts<T: Copy + Eq + Debug + From<u8> + 'static>(
    starts: Starts<T>,
    timers: fn(T, TimerSide) -> &'static [Timer],
    system: &[Timer],
    directions: &Directions<T>,
) {
    for (kind, side, names, cause) in starts {
        let given: Vec<_> = timers(*kind, *side)
            .iter()
            .map(|timer| timer.name)
            .collect();
        assert_eq!(given, *names, "{kind:?} sent by {side:?} ({cause})");
    }
    for kind in (0..=u8::MAX).map(T::from) {
        for side in [TimerSide::Ue, TimerSide::Network] {
            let listed = starts.iter().any(|(k, s, ..)| (*k, *s) == (kind, side));
            if !listed {
                assert!(timers(kind, side).is_empty(), "{kind:?} sent by {side:?}");
            }
            for timer in timers(kind, side) {
                assert!(system.contains(timer), "{} of {kind:?}", timer.name);
                assert_eq!(timer.side, side, "{} of {kind:?}", timer.name);
            }
        }
        if directions.uplink.contains(&kind) {
            assert!(timers(kind, TimerSide::Network).is_empty(), "{kind:?}");
        }
        if directions.downlink.contains(&kind) {
            assert!(timers(kind, TimerSide::Ue).is_empty(), "{kind:?}");
        }
    }
}

#[test]
fn each_5gmm_message_type_starts_the_timers_of_its_table() {
    const STARTS: Starts<Gmm> = &[
        (
            Gmm::RegistrationRequest,
            TimerSide::Ue,
            &["T3510", "T3519"],
            "Transmission of REGISTRATION REQUEST message; T3519 with freshly generated SUCI",
        ),
        (
            Gmm::ServiceRequest,
            TimerSide::Ue,
            &["T3517"],
            "Transmission of SERVICE REQUEST message",
        ),
        (
            Gmm::ControlPlaneServiceRequest,
            TimerSide::Ue,
            &["T3517"],
            "Transmission of CONTROL PLANE SERVICE REQUEST message",
        ),
        (
            Gmm::IdentityResponse,
            TimerSide::Ue,
            &["T3519"],
            "Transmission of IDENTITY RESPONSE message with freshly generated SUCI",
        ),
        (
            Gmm::DeregistrationRequestUeOriginating,
            TimerSide::Ue,
            &["T3519", "T3521"],
            "T3519 with freshly generated SUCI; T3521 when not due to a \"switch off\"",
        ),
        (
            Gmm::AuthenticationFailure,
            TimerSide::Ue,
            &["T3520"],
            "Transmission of AUTHENTICATION FAILURE message with any of the 5GMM cause #20, #21, #26 or #71",
        ),
        (
            Gmm::AuthenticationResponse,
            TimerSide::Ue,
            &["T3520"],
            "Transmission of AUTHENTICATION RESPONSE message with an EAP-response message after detection of an error",
        ),
        (
            Gmm::RelayKeyRequest,
            TimerSide::Ue,
            &["T3527"],
            "Transmission of RELAY KEY REQUEST message",
        ),
        (
            Gmm::RelayAuthenticationResponse,
            TimerSide::Ue,
            &["T3527"],
            "Transmission of RELAY AUTHENTICATION RESPONSE message",
        ),
        (
            Gmm::DeregistrationRequestUeTerminated,
            TimerSide::Network,
            &["T3522"],
            "Transmission of DEREGISTRATION REQUEST message",
        ),
        (
            Gmm::RegistrationAccept,
            TimerSide::Network,
            &["T3550"],
            "Transmission of REGISTRATION ACCEPT message as specified in clause 5.5.1.2.4 and 5.5.1.3.4",
        ),
        (
            Gmm::ConfigurationUpdateCommand,
            TimerSide::Network,
            &["T3555"],
            "Transmission of CONFIGURATION UPDATE COMMAND message with \"acknowledgement requested\"",
        ),
        (
            Gmm::AuthenticationRequest,
            TimerSide::Network,
            &["T3560"],
            "Transmission of AUTHENTICATION REQUEST message",
        ),
        (
            Gmm::SecurityModeCommand,
            TimerSide::Network,
            &["T3560"],
            "Transmission of SECURITY MODE COMMAND message",
        ),
        (
            Gmm::Notification,
            TimerSide::Network,
            &["T3565"],
            "Transmission of NOTIFICATION message",
        ),
        (
            Gmm::IdentityRequest,
            TimerSide::Network,
            &["T3570"],
            "Transmission of IDENTITY REQUEST message",
        ),
        (
            Gmm::NetworkSliceSpecificAuthenticationCommand,
            TimerSide::Network,
            &["T3575"],
            "Transmission of NETWORK SLICE-SPECIFIC AUTHENTICATION COMMAND message",
        ),
    ];
    check_starts(STARTS, Gmm::timers, nas_5gs::TIMERS, &directions::GMM);
}

#[test]
fn each_5gsm_message_type_starts_the_timers_of_its_table() {
    const STARTS: Starts<Gsm> = &[
        (
            Gsm::PduSessionEstablishmentRequest,
            TimerSide::Ue,
            &["T3580"],
            "Transmission of PDU SESSION ESTABLISHMENT REQUEST message",
        ),
        (
            Gsm::PduSessionModificationRequest,
            TimerSide::Ue,
            &["T3581"],
            "Transmission of PDU SESSION MODIFICATION REQUEST message",
        ),
        (
            Gsm::PduSessionReleaseRequest,
            TimerSide::Ue,
            &["T3582"],
            "Transmission of PDU SESSION RELEASE REQUEST message",
        ),
        (
            Gsm::RemoteUeReport,
            TimerSide::Ue,
            &["T3586"],
            "REMOTE UE REPORT message sent",
        ),
        (
            Gsm::PduSessionAuthenticationCommand,
            TimerSide::Network,
            &["T3590"],
            "Transmission of PDU SESSION AUTHENTICATION COMMAND message",
        ),
        (
            Gsm::PduSessionModificationCommand,
            TimerSide::Network,
            &["T3591"],
            "Transmission of PDU SESSION MODIFICATION COMMAND message",
        ),
        (
            Gsm::PduSessionReleaseCommand,
            TimerSide::Network,
            &["T3592"],
            "Transmission of PDU SESSION RELEASE COMMAND message",
        ),
        (
            Gsm::ServiceLevelAuthenticationCommand,
            TimerSide::Network,
            &["T3594"],
            "Transmission of SERVICE-LEVEL AUTHENTICATION COMMAND message",
        ),
    ];
    check_starts(STARTS, Gsm::timers, nas_5gs::TIMERS, &directions::GSM);
}

#[test]
fn each_emm_message_type_starts_the_timers_of_its_table() {
    const STARTS: Starts<Emm> = &[
        (
            Emm::AttachRequest,
            TimerSide::Ue,
            &["T3410"],
            "ATTACH REQUEST sent",
        ),
        (
            Emm::ExtendedServiceRequest,
            TimerSide::Ue,
            &["T3417", "T3417ext", "T3417ext-mt"],
            "EXTENDED SERVICE REQUEST sent in the cases of clause 5.6.1.1 that each row names",
        ),
        (
            Emm::ControlPlaneServiceRequest,
            TimerSide::Ue,
            &["T3417"],
            "CONTROL PLANE SERVICE REQUEST sent as specified in clause 5.6.1.2.2",
        ),
        (
            Emm::AuthenticationFailure,
            TimerSide::Ue,
            &["T3418", "T3420"],
            "AUTHENTICATION FAILURE (EMM cause = #20 or #26) sent; (cause = #21) sent",
        ),
        (
            Emm::DetachRequest,
            TimerSide::Ue,
            &["T3421"],
            "DETACH REQUEST sent with the Detach type IE not indicating \"switch off\"",
        ),
        (
            Emm::TrackingAreaUpdateRequest,
            TimerSide::Ue,
            &["T3430"],
            "TRACKING AREA UPDATE REQUEST sent",
        ),
        (
            Emm::DetachRequest,
            TimerSide::Network,
            &["T3422"],
            "DETACH REQUEST sent",
        ),
        (
            Emm::AttachAccept,
            TimerSide::Network,
            &["T3450"],
            "ATTACH ACCEPT sent",
        ),
        (
            Emm::TrackingAreaUpdateAccept,
            TimerSide::Network,
            &["T3450"],
            "TRACKING AREA UPDATE ACCEPT sent with GUTI; with TMSI",
        ),
        (
            Emm::GutiReallocationCommand,
            TimerSide::Network,
            &["T3450"],
            "GUTI REALLOCATION COMMAND sent",
        ),
        (
            Emm::AuthenticationRequest,
            TimerSide::Network,
            &["T3460"],
            "AUTHENTICATION REQUEST sent",
        ),
        (
            Emm::SecurityModeCommand,
            TimerSide::Network,
            &["T3460"],
            "SECURITY MODE COMMAND sent",
        ),
        (
            Emm::IdentityRequest,
            TimerSide::Network,
            &["T3470"],
            "IDENTITY REQUEST sent",
        ),
    ];
    check_starts(STARTS, Emm::timers, nas_eps::TIMERS, &directions::EMM);
}

#[test]
fn each_esm_message_type_starts_the_timers_of_its_table() {
    const STARTS: Starts<Esm> = &[
        (
            Esm::BearerResourceAllocationRequest,
            TimerSide::Ue,
            &["T3480"],
            "BEARER RESOURCE ALLOCATION REQUEST sent",
        ),
        (
            Esm::BearerResourceModificationRequest,
            TimerSide::Ue,
            &["T3481"],
            "BEARER RESOURCE MODIFICATION REQUEST sent",
        ),
        (
            Esm::PdnConnectivityRequest,
            TimerSide::Ue,
            &["T3482"],
            "An additional PDN connection is requested by the UE which is not combined in attach procedure",
        ),
        (
            Esm::PdnDisconnectRequest,
            TimerSide::Ue,
            &["T3492"],
            "PDN DISCONNECT REQUEST sent",
        ),
        (
            Esm::RemoteUeReport,
            TimerSide::Ue,
            &["T3493"],
            "REMOTE UE REPORT sent",
        ),
        (
            Esm::ActivateDefaultEpsBearerContextRequest,
            TimerSide::Network,
            &["T3485"],
            "ACTIVATE DEFAULT EPS BEARER CONTEXT REQUEST sent",
        ),
        (
            Esm::ActivateDedicatedEpsBearerContextRequest,
            TimerSide::Network,
            &["T3485"],
            "ACTIVATE DEDICATED EPS BEARER CONTEXT REQUEST sent",
        ),
        (
            Esm::ModifyEpsBearerContextRequest,
            TimerSide::Network,
            &["T3486"],
            "MODIFY EPS BEARER CONTEXT REQUEST sent",
        ),
        (
            Esm::EsmInformationRequest,
            TimerSide::Network,
            &["T3489"],
            "ESM INFORMATION REQUEST sent",
        ),
        (
            Esm::DeactivateEpsBearerContextRequest,
            TimerSide::Network,
            &["T3495"],
            "DEACTIVATE EPS BEARER CONTEXT REQUEST sent",
        ),
    ];
    check_starts(STARTS, Esm::timers, nas_eps::TIMERS, &directions::ESM);
}

/// A SERVICE REQUEST of EPS has no message type, and its struct gives the
/// timers that its sending starts: "SERVICE REQUEST sent" starts T3417 (TS
/// 24.301 table 10.2.1), and no row of the network names it.
#[test]
fn an_eps_service_request_starts_t3417() {
    let ue: Vec<_> = (ServiceRequest::timers(TimerSide::Ue).iter())
        .map(|timer| timer.name)
        .collect();
    assert_eq!(ue, ["T3417"]);
    for timer in ServiceRequest::timers(TimerSide::Ue) {
        assert!(nas_eps::TIMERS.contains(timer), "{}", timer.name);
        assert_eq!(timer.side, TimerSide::Ue);
    }
    assert!(ServiceRequest::timers(TimerSide::Network).is_empty());
}

/// The waits of a UE of the specification for the answer to a request: the
/// first of the timers that its sending starts to expire, outside their
/// cases.
#[test]
fn the_first_timer_of_a_request_of_the_ue_to_expire() {
    fn first(timers: &[Timer]) -> Option<u32> {
        timers.iter().filter_map(|timer| timer.seconds).min()
    }
    let ue = TimerSide::Ue;
    assert_eq!(first(Gmm::RegistrationRequest.timers(ue)), Some(15));
    assert_eq!(first(Gmm::ServiceRequest.timers(ue)), Some(15));
    assert_eq!(
        first(Gmm::DeregistrationRequestUeOriginating.timers(ue)),
        Some(15)
    );
    assert_eq!(
        first(Gsm::PduSessionEstablishmentRequest.timers(ue)),
        Some(16)
    );
    assert_eq!(
        first(Gsm::PduSessionModificationRequest.timers(ue)),
        Some(16)
    );
    assert_eq!(first(Gsm::PduSessionReleaseRequest.timers(ue)), Some(16));
    assert_eq!(first(Emm::AttachRequest.timers(ue)), Some(15));
    assert_eq!(first(Emm::TrackingAreaUpdateRequest.timers(ue)), Some(15));
    assert_eq!(first(Emm::DetachRequest.timers(ue)), Some(15));
    assert_eq!(first(Emm::ExtendedServiceRequest.timers(ue)), Some(4));
    assert_eq!(first(ServiceRequest::timers(ue)), Some(5));
    assert_eq!(first(Esm::PdnConnectivityRequest.timers(ue)), Some(8));
    assert_eq!(
        first(Esm::BearerResourceAllocationRequest.timers(ue)),
        Some(8)
    );
    assert_eq!(
        first(Esm::BearerResourceModificationRequest.timers(ue)),
        Some(8)
    );
    assert_eq!(first(Esm::PdnDisconnectRequest.timers(ue)), Some(6));
}
