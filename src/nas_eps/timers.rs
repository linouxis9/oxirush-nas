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

//! The timers of EPS mobility and session management (TS 24.301 tables
//! 10.2.1, 10.2.2, 10.3.1 and 10.3.2), and those that a message type starts
//! when it is sent.

use crate::common::timers::{NONE, Value, case, default, row, seconds};
use crate::nas_eps::{EmmMessageType, EsmMessageType, ServiceRequest};

pub use crate::common::timers::{Timer, TimerCase, TimerSide};

const WB_S1: &str = "WB-S1/CE mode";

/// A row of TS 24.301 table 10.2.1, the timers of EMM of the UE.
const fn mm_ue(name: &'static str, value: Value, cases: &'static [TimerCase]) -> Timer {
    row("TS 24.301 table 10.2.1", TimerSide::Ue, name, value, cases)
}

/// A row of TS 24.301 table 10.2.2, the timers of EMM of the network.
const fn mm_network(name: &'static str, value: Value, cases: &'static [TimerCase]) -> Timer {
    row(
        "TS 24.301 table 10.2.2",
        TimerSide::Network,
        name,
        value,
        cases,
    )
}

/// A row of TS 24.301 table 10.3.1, the timers of ESM of the UE.
const fn sm_ue(name: &'static str, value: Value, cases: &'static [TimerCase]) -> Timer {
    row("TS 24.301 table 10.3.1", TimerSide::Ue, name, value, cases)
}

/// A row of TS 24.301 table 10.3.2, the timers of ESM of the network.
const fn sm_network(name: &'static str, value: Value, cases: &'static [TimerCase]) -> Timer {
    row(
        "TS 24.301 table 10.3.2",
        TimerSide::Network,
        name,
        value,
        cases,
    )
}

// Table 10.2.1. T3440 has two rows, of two causes of start, which share its
// name and its value.
const T3402: Timer = mm_ue("T3402", default(12 * 60), &[]);
const T3410: Timer = mm_ue("T3410", seconds(15), &[case(WB_S1, 85)]);
const T3411: Timer = mm_ue("T3411", seconds(10), &[]);
const T3412: Timer = mm_ue("T3412", default(54 * 60), &[]);
const T3416: Timer = mm_ue("T3416", seconds(30), &[case(WB_S1, 48)]);
const T3417: Timer = mm_ue("T3417", seconds(5), &[case(WB_S1, 51)]);
const T3417_EXT: Timer = mm_ue("T3417ext", seconds(10), &[]);
const T3417_EXT_MT: Timer = mm_ue("T3417ext-mt", seconds(4), &[]);
const T3418: Timer = mm_ue("T3418", seconds(20), &[case(WB_S1, 38)]);
const T3420: Timer = mm_ue("T3420", seconds(15), &[case(WB_S1, 33)]);
const T3421: Timer = mm_ue("T3421", seconds(15), &[case(WB_S1, 45)]);
const T3423: Timer = mm_ue("T3423", NONE, &[]);
const T3430: Timer = mm_ue("T3430", seconds(15), &[case(WB_S1, 77)]);
const T3440: Timer = mm_ue(
    "T3440",
    seconds(10),
    &[case("WB-S1/CE mode, case k) in clause 5.3.1.2.1", 34)],
);
const T3442: Timer = mm_ue("T3442", NONE, &[]);
const T3444: Timer = mm_ue("T3444", seconds(12 * 3600), &[]);
const T3445: Timer = mm_ue("T3445", seconds(12 * 3600), &[]);
const T3447_UE: Timer = mm_ue("T3447", NONE, &[]);
const T3448: Timer = mm_ue("T3448", NONE, &[]);
const T3449: Timer = mm_ue("T3449", seconds(5), &[case(WB_S1, 51)]);
const T3451: Timer = mm_ue("T3451", NONE, &[]);
const T3452: Timer = mm_ue("T3452", NONE, &[]);

// Table 10.2.2.
const T3413: Timer = mm_network("T3413", NONE, &[]);
const T3415: Timer = mm_network("T3415", NONE, &[]);
const T3422: Timer = mm_network("T3422", seconds(6), &[case(WB_S1, 24)]);
const T3447_NETWORK: Timer = mm_network("T3447", NONE, &[]);
const T3450: Timer = mm_network("T3450", seconds(6), &[case(WB_S1, 18)]);
const T3460: Timer = mm_network("T3460", seconds(6), &[case(WB_S1, 24)]);
const T3470: Timer = mm_network("T3470", seconds(6), &[case(WB_S1, 24)]);
const MOBILE_REACHABLE: Timer = mm_network("Mobile reachable timer", NONE, &[]);
const IMPLICIT_DETACH: Timer = mm_network("Implicit detach timer", NONE, &[]);
const ACTIVE: Timer = mm_network("active timer", NONE, &[]);

// Table 10.3.1.
const T3480: Timer = sm_ue("T3480", seconds(8), &[case(WB_S1, 16)]);
const T3481: Timer = sm_ue("T3481", seconds(8), &[case(WB_S1, 16)]);
const T3482: Timer = sm_ue("T3482", seconds(8), &[case(WB_S1, 16)]);
const T3492: Timer = sm_ue("T3492", seconds(6), &[case(WB_S1, 14)]);
const T3493: Timer = sm_ue("T3493", seconds(4), &[case(WB_S1, 12)]);
const BACK_OFF: Timer = sm_ue("Back-off timer", NONE, &[]);

// Table 10.3.2.
const T3485: Timer = sm_network("T3485", seconds(8), &[case(WB_S1, 16)]);
const T3486: Timer = sm_network("T3486", seconds(8), &[case(WB_S1, 16)]);
const T3489: Timer = sm_network("T3489", seconds(4), &[case(WB_S1, 12)]);
const T3495: Timer = sm_network("T3495", seconds(8), &[case(WB_S1, 16)]);

/// The timers of EPS mobility and session management: every row of TS
/// 24.301 tables 10.2.1 (EMM, the UE), 10.2.2 (EMM, the network), 10.3.1
/// (ESM, the UE) and 10.3.2 (ESM, the network), in their order. T3447 is in
/// the tables of both sides. The timers of TS 24.008 and TS 23.122 that the
/// notes of clause 10 name, as T3346 and T3396, are not in it.
///
/// A timer has one row where its table writes it over several rows with one
/// name and one value: T3440, of two causes of start. The table says when
/// each starts and stops, and what its expiry does;
/// [`EmmMessageType::timers`] and [`EsmMessageType::timers`] give those that
/// a message starts when it is sent.
///
/// ```
/// use oxirush_nas::nas_eps::{TIMERS, TimerSide};
///
/// let t3412 = TIMERS.iter().find(|timer| timer.name == "T3412").unwrap();
/// assert_eq!((t3412.side, t3412.seconds, t3412.default), (TimerSide::Ue, Some(3240), true));
/// assert_eq!(t3412.table, "TS 24.301 table 10.2.1");
///
/// // T3447 runs in the UE and in the MME, with the value of the network
/// let t3447: Vec<_> = TIMERS.iter().filter(|timer| timer.name == "T3447").collect();
/// assert_eq!(t3447.len(), 2);
/// assert!(t3447.iter().all(|timer| timer.seconds.is_none()));
/// ```
pub const TIMERS: &[Timer] = &[
    T3402,
    T3410,
    T3411,
    T3412,
    T3416,
    T3417,
    T3417_EXT,
    T3417_EXT_MT,
    T3418,
    T3420,
    T3421,
    T3423,
    T3430,
    T3440,
    T3442,
    T3444,
    T3445,
    T3447_UE,
    T3448,
    T3449,
    T3451,
    T3452,
    T3413,
    T3415,
    T3422,
    T3447_NETWORK,
    T3450,
    T3460,
    T3470,
    MOBILE_REACHABLE,
    IMPLICIT_DETACH,
    ACTIVE,
    T3480,
    T3481,
    T3482,
    T3492,
    T3493,
    BACK_OFF,
    T3485,
    T3486,
    T3489,
    T3495,
];

impl EmmMessageType {
    /// The timers of `sender` that the transmission of a message of this type
    /// starts, as the column "cause of start" of TS 24.301 tables 10.2.1 and
    /// 10.2.2 has them, in the order of the table. A message type that its
    /// sender does not send, and one that starts no timer, give none. A DETACH
    /// REQUEST has one type for both directions, and a timer of each.
    ///
    /// | Message type | Sender | Timers | Where the table starts them |
    /// | --- | --- | --- | --- |
    /// | `AttachRequest` | UE | T3410 | |
    /// | `ExtendedServiceRequest` | UE | T3417, T3417ext, T3417ext-mt | by the case of §5.6.1.1: T3417ext in case d, T3417ext-mt in case e when the UE accepts the CS fallback, T3417 in the others that the table names |
    /// | `ControlPlaneServiceRequest` | UE | T3417 | |
    /// | `AuthenticationFailure` | UE | T3418, T3420 | T3418 with the EMM cause #20 or #26, T3420 with #21 |
    /// | `DetachRequest` | UE | T3421 | when it is not for a switch off |
    /// | `TrackingAreaUpdateRequest` | UE | T3430 | |
    /// | `DetachRequest` | network | T3422 | |
    /// | `AttachAccept`, `GutiReallocationCommand` | network | T3450 | |
    /// | `TrackingAreaUpdateAccept` | network | T3450 | with a GUTI or a TMSI |
    /// | `AuthenticationRequest`, `SecurityModeCommand` | network | T3460 | |
    /// | `IdentityRequest` | network | T3470 | |
    ///
    /// The message type does not say what the last column asks: every timer
    /// of a row is given, and the caller who knows the message chooses. A
    /// SERVICE REQUEST starts T3417 too, and has no message type:
    /// [`ServiceRequest::timers`] gives its timers. A timer that starts at something else than a transmission (T3416, at
    /// a challenge that the UE keeps; T3440, at a message received; the
    /// paging timer T3413) is in [`TIMERS`](crate::nas_eps::TIMERS) and in no
    /// result of this.
    ///
    /// ```
    /// use oxirush_nas::nas_eps::{EmmMessageType, TimerSide};
    ///
    /// let request = EmmMessageType::ExtendedServiceRequest.timers(TimerSide::Ue);
    /// let names: Vec<_> = request.iter().map(|timer| timer.name).collect();
    /// assert_eq!(names, ["T3417", "T3417ext", "T3417ext-mt"]);
    /// let first = request.iter().filter_map(|timer| timer.seconds).min();
    /// assert_eq!(first, Some(4));
    ///
    /// let detach = EmmMessageType::DetachRequest;
    /// assert_eq!(detach.timers(TimerSide::Ue)[0].name, "T3421");
    /// assert_eq!(detach.timers(TimerSide::Network)[0].name, "T3422");
    /// ```
    pub const fn timers(self, sender: TimerSide) -> &'static [Timer] {
        match (sender, self) {
            (TimerSide::Ue, Self::AttachRequest) => &[T3410],
            (TimerSide::Ue, Self::ExtendedServiceRequest) => &[T3417, T3417_EXT, T3417_EXT_MT],
            (TimerSide::Ue, Self::ControlPlaneServiceRequest) => &[T3417],
            (TimerSide::Ue, Self::AuthenticationFailure) => &[T3418, T3420],
            (TimerSide::Ue, Self::DetachRequest) => &[T3421],
            (TimerSide::Ue, Self::TrackingAreaUpdateRequest) => &[T3430],
            (TimerSide::Network, Self::DetachRequest) => &[T3422],
            (
                TimerSide::Network,
                Self::AttachAccept | Self::TrackingAreaUpdateAccept | Self::GutiReallocationCommand,
            ) => &[T3450],
            (TimerSide::Network, Self::AuthenticationRequest | Self::SecurityModeCommand) => {
                &[T3460]
            }
            (TimerSide::Network, Self::IdentityRequest) => &[T3470],
            _ => &[],
        }
    }
}

impl ServiceRequest {
    /// The timers of `sender` that the transmission of a SERVICE REQUEST
    /// starts, as the column "cause of start" of TS 24.301 tables 10.2.1 and
    /// 10.2.2 has them: T3417 of the UE, in the cases of §5.6.1.1 that the
    /// table names; none of the network, which does not send it. The message
    /// has no message type, which [`EmmMessageType::timers`] is of: its
    /// security header type names it, and it decodes as
    /// [`Message::ServiceRequest`](crate::nas_eps::Message::ServiceRequest).
    ///
    /// ```
    /// use oxirush_nas::nas_eps::{ServiceRequest, TimerSide};
    ///
    /// let [t3417] = ServiceRequest::timers(TimerSide::Ue) else { panic!() };
    /// assert_eq!((t3417.name, t3417.seconds), ("T3417", Some(5)));
    /// assert!(ServiceRequest::timers(TimerSide::Network).is_empty());
    /// ```
    pub const fn timers(sender: TimerSide) -> &'static [Timer] {
        match sender {
            TimerSide::Ue => &[T3417],
            TimerSide::Network => &[],
        }
    }
}

impl EsmMessageType {
    /// The timers of `sender` that the transmission of a message of this type
    /// starts, as the column "cause of start" of TS 24.301 tables 10.3.1 and
    /// 10.3.2 has them. A message type that its sender does not send, and one
    /// that starts no timer, give none.
    ///
    /// | Message type | Sender | Timers |
    /// | --- | --- | --- |
    /// | `BearerResourceAllocationRequest` | UE | T3480 |
    /// | `BearerResourceModificationRequest` | UE | T3481 |
    /// | `PdnConnectivityRequest` | UE | T3482 |
    /// | `PdnDisconnectRequest` | UE | T3492 |
    /// | `RemoteUeReport` | UE | T3493 |
    /// | `ActivateDefaultEpsBearerContextRequest`, `ActivateDedicatedEpsBearerContextRequest` | network | T3485 |
    /// | `ModifyEpsBearerContextRequest` | network | T3486 |
    /// | `EsmInformationRequest` | network | T3489 |
    /// | `DeactivateEpsBearerContextRequest` | network | T3495 |
    ///
    /// T3482 starts when "an additional PDN connection is requested by the UE
    /// which is not combined in attach procedure": the PDN CONNECTIVITY
    /// REQUEST that an ATTACH REQUEST carries starts none (§6.5.1.2).
    ///
    /// ```
    /// use oxirush_nas::nas_eps::{EsmMessageType, TimerSide};
    ///
    /// let request = EsmMessageType::PdnConnectivityRequest;
    /// let [t3482] = request.timers(TimerSide::Ue) else { panic!() };
    /// assert_eq!((t3482.name, t3482.seconds), ("T3482", Some(8)));
    /// assert!(request.timers(TimerSide::Network).is_empty());
    /// ```
    pub const fn timers(self, sender: TimerSide) -> &'static [Timer] {
        match (sender, self) {
            (TimerSide::Ue, Self::BearerResourceAllocationRequest) => &[T3480],
            (TimerSide::Ue, Self::BearerResourceModificationRequest) => &[T3481],
            (TimerSide::Ue, Self::PdnConnectivityRequest) => &[T3482],
            (TimerSide::Ue, Self::PdnDisconnectRequest) => &[T3492],
            (TimerSide::Ue, Self::RemoteUeReport) => &[T3493],
            (
                TimerSide::Network,
                Self::ActivateDefaultEpsBearerContextRequest
                | Self::ActivateDedicatedEpsBearerContextRequest,
            ) => &[T3485],
            (TimerSide::Network, Self::ModifyEpsBearerContextRequest) => &[T3486],
            (TimerSide::Network, Self::EsmInformationRequest) => &[T3489],
            (TimerSide::Network, Self::DeactivateEpsBearerContextRequest) => &[T3495],
            _ => &[],
        }
    }
}
