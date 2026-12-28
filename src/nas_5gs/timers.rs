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

//! The timers of 5GS mobility and session management (TS 24.501 tables
//! 10.2.1, 10.2.2, 10.3.1 and 10.3.2), and those that a message type starts
//! when it is sent.

use crate::common::timers::{NONE, Value, case, default, row, seconds};
use crate::nas_5gs::{GmmMessageType, GsmMessageType};

pub use crate::common::timers::{Timer, TimerCase, TimerSide};

const WB_N1: &str = "WB-N1/CE mode";
const SATELLITE: &str = "access via a satellite NG-RAN cell";

/// A row of TS 24.501 table 10.2.1, the timers of 5GMM of the UE.
const fn mm_ue(name: &'static str, value: Value, cases: &'static [TimerCase]) -> Timer {
    row("TS 24.501 table 10.2.1", TimerSide::Ue, name, value, cases)
}

/// A row of TS 24.501 table 10.2.2, the timers of 5GMM of the AMF.
const fn mm_network(name: &'static str, value: Value, cases: &'static [TimerCase]) -> Timer {
    row(
        "TS 24.501 table 10.2.2",
        TimerSide::Network,
        name,
        value,
        cases,
    )
}

/// A row of TS 24.501 table 10.3.1, the timers of 5GSM of the UE.
const fn sm_ue(name: &'static str, value: Value, cases: &'static [TimerCase]) -> Timer {
    row("TS 24.501 table 10.3.1", TimerSide::Ue, name, value, cases)
}

/// A row of TS 24.501 table 10.3.2, the timers of 5GSM of the SMF.
const fn sm_network(name: &'static str, value: Value, cases: &'static [TimerCase]) -> Timer {
    row(
        "TS 24.501 table 10.3.2",
        TimerSide::Network,
        name,
        value,
        cases,
    )
}

// Table 10.2.1. T3540 has three rows, of three states, which share its name
// and its value.
const T3502: Timer = mm_ue("T3502", default(12 * 60), &[]);
const T3510: Timer = mm_ue(
    "T3510",
    seconds(15),
    &[case(WB_N1, 85), case(SATELLITE, 27)],
);
const T3511: Timer = mm_ue("T3511", seconds(10), &[]);
const T3512: Timer = mm_ue("T3512", default(54 * 60), &[]);
const T3516: Timer = mm_ue(
    "T3516",
    seconds(30),
    &[case(WB_N1, 48), case(SATELLITE, 35)],
);
const T3517: Timer = mm_ue(
    "T3517",
    seconds(15),
    &[
        case("case h) in clause 5.6.1.1", 5),
        case(WB_N1, 61),
        case(SATELLITE, 27),
    ],
);
const T3519: Timer = mm_ue(
    "T3519",
    seconds(60),
    &[case(WB_N1, 90), case(SATELLITE, 65)],
);
const T3520: Timer = mm_ue(
    "T3520",
    seconds(15),
    &[case(WB_N1, 33), case(SATELLITE, 20)],
);
const T3521: Timer = mm_ue(
    "T3521",
    seconds(15),
    &[case(WB_N1, 45), case(SATELLITE, 27)],
);
const T3525: Timer = mm_ue(
    "T3525",
    default(60),
    &[case(WB_N1, 120), case(SATELLITE, 72)],
);
const T3540: Timer = mm_ue(
    "T3540",
    seconds(10),
    &[
        case("WB-N1/CE mode, case f) in clause 5.3.1.3", 34),
        case(
            "access via a satellite NG-RAN cell, case f) in clause 5.3.1.3",
            22,
        ),
    ],
);
const NON_3GPP_DEREGISTRATION: Timer =
    mm_ue("Non-3GPP de-registration timer", default(54 * 60), &[]);
const T3526: Timer = mm_ue("T3526", NONE, &[]);
const T3527: Timer = mm_ue("T3527", seconds(15), &[]);

// Table 10.2.2.
const T3513: Timer = mm_network("T3513", NONE, &[]);
const T3522: Timer = mm_network("T3522", seconds(6), &[case(WB_N1, 24), case(SATELLITE, 11)]);
const T3550: Timer = mm_network("T3550", seconds(6), &[case(WB_N1, 18), case(SATELLITE, 11)]);
const T3555: Timer = mm_network("T3555", seconds(6), &[case(WB_N1, 24), case(SATELLITE, 11)]);
const T3560: Timer = mm_network("T3560", seconds(6), &[case(WB_N1, 24), case(SATELLITE, 11)]);
const T3565: Timer = mm_network("T3565", seconds(6), &[case(WB_N1, 24), case(SATELLITE, 11)]);
const T3570: Timer = mm_network("T3570", seconds(6), &[case(WB_N1, 24), case(SATELLITE, 11)]);
const T3575: Timer = mm_network(
    "T3575",
    seconds(15),
    &[case(WB_N1, 60), case(SATELLITE, 27)],
);
const ACTIVE: Timer = mm_network("Active timer", NONE, &[]);
const IMPLICIT_DEREGISTRATION: Timer = mm_network("Implicit de-registration timer", NONE, &[]);
const MOBILE_REACHABLE: Timer = mm_network("Mobile reachable timer", NONE, &[]);
const NON_3GPP_IMPLICIT_DEREGISTRATION: Timer =
    mm_network("Non-3GPP implicit de-registration timer", NONE, &[]);
const STRICTLY_PERIODIC_MONITORING: Timer =
    mm_network("Strictly periodic monitoring timer", NONE, &[]);
const ONBOARDING_SERVICES: Timer = mm_network(
    "Implementation specific timer for onboarding services",
    NONE,
    &[],
);

// Table 10.3.1.
const T3580: Timer = sm_ue(
    "T3580",
    seconds(16),
    &[case(WB_N1, 24), case(SATELLITE, 21)],
);
const T3581: Timer = sm_ue(
    "T3581",
    seconds(16),
    &[case(WB_N1, 24), case(SATELLITE, 21)],
);
const T3582: Timer = sm_ue(
    "T3582",
    seconds(16),
    &[case(WB_N1, 24), case(SATELLITE, 21)],
);
const T3583: Timer = sm_ue("T3583", default(60), &[]);
const T3584: Timer = sm_ue("T3584", NONE, &[]);
const T3585: Timer = sm_ue("T3585", NONE, &[]);
const BACK_OFF: Timer = sm_ue("Back-off timer", NONE, &[]);
const T3586: Timer = sm_ue("T3586", seconds(8), &[case(WB_N1, 16), case(SATELLITE, 13)]);
const T3587: Timer = sm_ue("T3587", NONE, &[]);

// Table 10.3.2.
const T3590: Timer = sm_network(
    "T3590",
    seconds(15),
    &[case(WB_N1, 23), case(SATELLITE, 21)],
);
const T3591: Timer = sm_network(
    "T3591",
    seconds(16),
    &[case(WB_N1, 24), case(SATELLITE, 22)],
);
const T3592: Timer = sm_network(
    "T3592",
    seconds(16),
    &[case(WB_N1, 24), case(SATELLITE, 22)],
);
const T3593: Timer = sm_network("T3593", default(60), &[]);
const T3594: Timer = sm_network(
    "T3594",
    seconds(15),
    &[case(WB_N1, 23), case(SATELLITE, 21)],
);

/// The timers of 5GMM and 5GSM, in the order of tables 10.2.1, 10.2.2, 10.3.1 and
/// 10.3.2 of TS 24.501. T3540 has three rows there, and one here.
///
/// Timers that other specifications define, such as T3346 and T3396, are not in
/// the list. [`GmmMessageType::timers`] and [`GsmMessageType::timers`] return
/// the timers that a message starts.
///
/// ```
/// use oxirush_nas::nas_5gs::{TIMERS, TimerSide};
///
/// // The shortest timer of the AMF
/// let amf = TIMERS.iter().filter(|timer| timer.side == TimerSide::Network);
/// let first = amf.min_by_key(|timer| timer.seconds.unwrap_or(u32::MAX));
/// assert_eq!(first.map(|timer| (timer.name, timer.seconds)), Some(("T3522", Some(6))));
///
/// // The mobile reachable timer has no value of its own: 4 minutes more
/// // than T3512, which the network chooses
/// let reachable = TIMERS.iter().find(|timer| timer.name == "Mobile reachable timer");
/// assert_eq!(reachable.map(|timer| timer.seconds), Some(None));
/// ```
pub const TIMERS: &[Timer] = &[
    T3502,
    T3510,
    T3511,
    T3512,
    T3516,
    T3517,
    T3519,
    T3520,
    T3521,
    T3525,
    T3540,
    NON_3GPP_DEREGISTRATION,
    T3526,
    T3527,
    T3513,
    T3522,
    T3550,
    T3555,
    T3560,
    T3565,
    T3570,
    T3575,
    ACTIVE,
    IMPLICIT_DEREGISTRATION,
    MOBILE_REACHABLE,
    NON_3GPP_IMPLICIT_DEREGISTRATION,
    STRICTLY_PERIODIC_MONITORING,
    ONBOARDING_SERVICES,
    T3580,
    T3581,
    T3582,
    T3583,
    T3584,
    T3585,
    BACK_OFF,
    T3586,
    T3587,
    T3590,
    T3591,
    T3592,
    T3593,
    T3594,
];

impl GmmMessageType {
    /// Returns the timers that `sender` starts when it sends a message of this
    /// type (tables 10.2.1 and 10.2.2).
    ///
    /// | Message type | Sender | Timers | Condition |
    /// | --- | --- | --- | --- |
    /// | `RegistrationRequest` | UE | T3510, T3519 | T3519 with a new SUCI |
    /// | `ServiceRequest`, `ControlPlaneServiceRequest` | UE | T3517 | |
    /// | `IdentityResponse` | UE | T3519 | with a new SUCI |
    /// | `DeregistrationRequestUeOriginating` | UE | T3519, T3521 | T3519 with a new SUCI, T3521 if the UE is not switched off |
    /// | `AuthenticationFailure` | UE | T3520 | with cause #20, #21, #26 or #71 |
    /// | `AuthenticationResponse` | UE | T3520 | with an EAP response after an error (§5.4.1.2.2.4) |
    /// | `RelayKeyRequest`, `RelayAuthenticationResponse` | UE | T3527 | |
    /// | `DeregistrationRequestUeTerminated` | AMF | T3522 | |
    /// | `RegistrationAccept` | AMF | T3550 | as §5.5.1.2.4 and §5.5.1.3.4 specify |
    /// | `ConfigurationUpdateCommand` | AMF | T3555 | if it asks for an acknowledgement |
    /// | `AuthenticationRequest`, `SecurityModeCommand` | AMF | T3560 | |
    /// | `Notification` | AMF | T3565 | |
    /// | `IdentityRequest` | AMF | T3570 | |
    /// | `NetworkSliceSpecificAuthenticationCommand` | AMF | T3575 | |
    ///
    /// The result contains a timer even if it has a condition. The other
    /// timers, such as T3513 and T3540, are only in
    /// [`TIMERS`](crate::nas_5gs::TIMERS), because no transmission starts them.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::{GmmMessageType, TimerSide};
    ///
    /// let request = GmmMessageType::RegistrationRequest.timers(TimerSide::Ue);
    /// let names: Vec<_> = request.iter().map(|timer| timer.name).collect();
    /// assert_eq!(names, ["T3510", "T3519"]);
    /// // The first to expire, after which a UE sends the request again
    /// let first = request.iter().filter_map(|timer| timer.seconds).min();
    /// assert_eq!(first, Some(15));
    ///
    /// // The AMF does not send it
    /// assert!(GmmMessageType::RegistrationRequest.timers(TimerSide::Network).is_empty());
    /// ```
    pub const fn timers(self, sender: TimerSide) -> &'static [Timer] {
        match (sender, self) {
            (TimerSide::Ue, Self::RegistrationRequest) => &[T3510, T3519],
            (TimerSide::Ue, Self::ServiceRequest | Self::ControlPlaneServiceRequest) => &[T3517],
            (TimerSide::Ue, Self::IdentityResponse) => &[T3519],
            (TimerSide::Ue, Self::DeregistrationRequestUeOriginating) => &[T3519, T3521],
            (TimerSide::Ue, Self::AuthenticationFailure | Self::AuthenticationResponse) => &[T3520],
            (TimerSide::Ue, Self::RelayKeyRequest | Self::RelayAuthenticationResponse) => &[T3527],
            (TimerSide::Network, Self::DeregistrationRequestUeTerminated) => &[T3522],
            (TimerSide::Network, Self::RegistrationAccept) => &[T3550],
            (TimerSide::Network, Self::ConfigurationUpdateCommand) => &[T3555],
            (TimerSide::Network, Self::AuthenticationRequest | Self::SecurityModeCommand) => {
                &[T3560]
            }
            (TimerSide::Network, Self::Notification) => &[T3565],
            (TimerSide::Network, Self::IdentityRequest) => &[T3570],
            (TimerSide::Network, Self::NetworkSliceSpecificAuthenticationCommand) => &[T3575],
            _ => &[],
        }
    }
}

impl GsmMessageType {
    /// Returns the timers that `sender` starts when it sends a message of this
    /// type (tables 10.3.1 and 10.3.2).
    ///
    /// | Message type | Sender | Timers |
    /// | --- | --- | --- |
    /// | `PduSessionEstablishmentRequest` | UE | T3580 |
    /// | `PduSessionModificationRequest` | UE | T3581 |
    /// | `PduSessionReleaseRequest` | UE | T3582 |
    /// | `RemoteUeReport` | UE | T3586 |
    /// | `PduSessionAuthenticationCommand` | SMF | T3590 |
    /// | `PduSessionModificationCommand` | SMF | T3591 |
    /// | `PduSessionReleaseCommand` | SMF | T3592 |
    /// | `ServiceLevelAuthenticationCommand` | SMF | T3594 |
    ///
    /// The timers that start when a message is received, such as T3583 and
    /// T3593, are only in [`TIMERS`](crate::nas_5gs::TIMERS).
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::{GsmMessageType, TimerSide};
    ///
    /// let request = GsmMessageType::PduSessionEstablishmentRequest;
    /// let timers = request.timers(TimerSide::Ue);
    /// assert_eq!((timers[0].name, timers[0].seconds), ("T3580", Some(16)));
    /// assert!(request.timers(TimerSide::Network).is_empty());
    /// ```
    pub const fn timers(self, sender: TimerSide) -> &'static [Timer] {
        match (sender, self) {
            (TimerSide::Ue, Self::PduSessionEstablishmentRequest) => &[T3580],
            (TimerSide::Ue, Self::PduSessionModificationRequest) => &[T3581],
            (TimerSide::Ue, Self::PduSessionReleaseRequest) => &[T3582],
            (TimerSide::Ue, Self::RemoteUeReport) => &[T3586],
            (TimerSide::Network, Self::PduSessionAuthenticationCommand) => &[T3590],
            (TimerSide::Network, Self::PduSessionModificationCommand) => &[T3591],
            (TimerSide::Network, Self::PduSessionReleaseCommand) => &[T3592],
            (TimerSide::Network, Self::ServiceLevelAuthenticationCommand) => &[T3594],
            _ => &[],
        }
    }
}
