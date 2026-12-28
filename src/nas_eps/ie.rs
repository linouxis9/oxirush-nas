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

//! The typed contents of the EPS IEs.
//!
//! The IE types are in `types.rs`, each with its octets in the public field
//! `value`. This module adds methods to read these octets and constructors to
//! write them.
//!
//! ```text
//! Layer 3 — This module: typed enums and IE accessors
//! Layer 2 — messages.rs: NAS message structs with IEI dispatch
//! Layer 1 — types.rs: raw TLV/TV/V/LV wire codec
//! ```

pub(crate) use crate::common::Plmn;
use crate::common::field_table::field_row;
use crate::common::{
    Octets, algorithm_octet, coded, counted, has_algorithm, identity_bit, identity_bits, sized,
    within,
};
use crate::nas_eps::*;
use crate::prelude::*;
use core::net::Ipv4Addr;
use oxirush_utils::identity::{Algorithm, EpsBearerId, Rates};

// BEGIN TS24301 IE
// TS 24.301 V19.8.0 chapter 8/9 table definitions.

oxirush_utils::named_values! {
    /// The causes of the EMM messages (TS 24.301 Table 9.9.3.9.1).
    pub enum EmmCauseValue "TS 24.301 Table 9.9.3.9.1" bits 8 others as 0x6F {
        0x02 ImsiUnknownInHss "IMSI unknown in HSS" tree "imsi-unknown-in-hss",
        0x03 IllegalUe "Illegal UE" tree "illegal-ue",
        0x05 ImeiNotAccepted "IMEI not accepted" tree "imei-not-accepted",
        0x06 IllegalMe "Illegal ME" tree "illegal-me",
        0x07 EpsServicesNotAllowed "EPS services not allowed" tree "eps-services-not-allowed",
        0x08 EpsServicesAndNonEpsServicesNotAllowed "EPS services and non-EPS services not allowed" tree "eps-services-and-non-eps-services-not-allowed",
        0x09 UeIdentityCannotBeDerivedByTheNetwork "UE identity cannot be derived by the network" tree "ue-identity-cannot-be-derived-by-the-network",
        0x0A ImplicitlyDetached "Implicitly detached" tree "implicitly-detached",
        0x0B PlmnNotAllowed "PLMN not allowed" tree "plmn-not-allowed",
        0x0C TrackingAreaNotAllowed "Tracking Area not allowed" tree "tracking-area-not-allowed",
        0x0D RoamingNotAllowedInThisTrackingArea "Roaming not allowed in this tracking area" tree "roaming-not-allowed-in-this-tracking-area",
        0x0E EpsServicesNotAllowedInThisPlmn "EPS services not allowed in this PLMN" tree "eps-services-not-allowed-in-this-plmn",
        0x0F NoSuitableCellsInTrackingArea "No Suitable Cells In tracking area" tree "no-suitable-cells-in-tracking-area",
        0x10 MscTemporarilyNotReachable "MSC temporarily not reachable" tree "msc-temporarily-not-reachable",
        0x11 NetworkFailure "Network failure" tree "network-failure",
        0x12 CsDomainNotAvailable "CS domain not available" tree "cs-domain-not-available",
        0x13 EsmFailure "ESM failure" tree "esm-failure",
        0x14 MacFailure "MAC failure" tree "mac-failure",
        0x15 SynchFailure "Synch failure" tree "synch-failure",
        0x16 Congestion "Congestion" tree "congestion",
        0x17 UeSecurityCapabilitiesMismatch "UE security capabilities mismatch" tree "ue-security-capabilities-mismatch",
        0x18 SecurityModeRejectedUnspecified "Security mode rejected, unspecified" tree "security-mode-rejected-unspecified",
        0x19 NotAuthorizedForThisCsg "Not authorized for this CSG" tree "not-authorized-for-this-csg",
        0x1A NonEpsAuthenticationUnacceptable "Non-EPS authentication unacceptable" tree "non-eps-authentication-unacceptable",
        0x1F RedirectionToFiveGcnRequired "Redirection to 5GCN required" tree "redirection-to-5gcn-required",
        0x23 RequestedServiceOptionNotAuthorizedInThisPlmn "Requested service option not authorized in this PLMN" tree "requested-service-option-not-authorized-in-this-plmn",
        0x24 IabNodeOperationNotAuthorized "IAB-node operation not authorized" tree "iab-node-operation-not-authorized",
        0x27 CsServiceTemporarilyNotAvailable "CS service temporarily not available" tree "cs-service-temporarily-not-available",
        0x28 NoEpsBearerContextActivated "No EPS bearer context activated" tree "no-eps-bearer-context-activated",
        0x2A SevereNetworkFailure "Severe network failure" tree "severe-network-failure",
        0x4E PlmnNotAllowedToOperateAtThePresentUeLocation "PLMN not allowed to operate at the present UE location" tree "plmn-not-allowed-to-operate-at-the-present-ue-location",
        0x50 DisasterRoamingForTheDeterminedPlmnWithDisasterConditionNotAllowed "Disaster roaming for the determined PLMN with disaster condition not allowed" tree "disaster-roaming-for-the-determined-plmn-with-disaster-condition-not-allowed",
        0x53 ProcedureCannotBeCompletedDueToUnavailableFeederLinkWhileMmeIsOperatingInSAndFMode "Procedure cannot be completed due to unavailable feeder link while MME is operating in S&F mode" tree "procedure-cannot-be-completed-due-to-unavailable-feeder-link-while-mme-is-operating-in-s-and-f-mode",
        0x5F SemanticallyIncorrectMessage "Semantically incorrect message" tree "semantically-incorrect-message",
        0x60 InvalidMandatoryInformation "Invalid mandatory information" tree "invalid-mandatory-information",
        0x61 MessageTypeNonExistentOrNotImplemented "Message type non-existent or not implemented" tree "message-type-non-existent-or-not-implemented",
        0x62 MessageTypeNotCompatibleWithTheProtocolState "Message type not compatible with the protocol state" tree "message-type-not-compatible-with-the-protocol-state",
        0x63 InformationElementNonExistentOrNotImplemented "Information element non-existent or not implemented" tree "information-element-non-existent-or-not-implemented",
        0x64 ConditionalIeError "Conditional IE error" tree "conditional-ie-error",
        0x65 MessageNotCompatibleWithTheProtocolState "Message not compatible with the protocol state" tree "message-not-compatible-with-the-protocol-state",
        0x6F ProtocolErrorUnspecified "Protocol error, unspecified" tree "protocol-error-unspecified",
    }
}
crate::common::enums::values_readable!(EmmCauseValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EmmCause (value) "9.9.3.9" octets 1 {
        cause "Cause value": 0 1 8 as EmmCauseValue,
    }
}
crate::common::field_table::table_ie!(EmmCause, octet, 1..=1, receives 1, code);

impl EmmCause {
    /// Returns the cause that a receiver reads: an unknown code is read as the
    /// table says.
    pub fn cause_received(&self) -> EmmCauseValue {
        EmmCauseValue::from_value(self.value).effective()
    }
    /// Returns the name of the cause, with its code in hexadecimal if the code
    /// has no name.
    pub fn description(&self) -> String {
        match self.cause().name() {
            Some(name) => name.to_string(),
            None => format!("Unknown EMM cause 0x{:02x}", self.value),
        }
    }
}

crate::common::from_value!(EmmCauseValue => EmmCause);

oxirush_utils::named_values! {
    /// The causes of the ESM messages (TS 24.301 Table 9.9.4.4.1).
    pub enum EsmCauseValue "TS 24.301 Table 9.9.4.4.1" bits 8 {
        0x08 OperatorDeterminedBarring "Operator Determined Barring" tree "operator-determined-barring",
        0x1A InsufficientResources "Insufficient resources" tree "insufficient-resources",
        0x1B MissingOrUnknownApn "Missing or unknown APN" tree "missing-or-unknown-apn",
        0x1C UnknownPdnType "Unknown PDN type" tree "unknown-pdn-type",
        0x1D UserAuthenticationOrAuthorizationFailed "User authentication or authorization failed" tree "user-authentication-or-authorization-failed",
        0x1E RequestRejectedByServingGwOrPdnGw "Request rejected by Serving GW or PDN GW" tree "request-rejected-by-serving-gw-or-pdn-gw",
        0x1F RequestRejectedUnspecified "Request rejected, unspecified" tree "request-rejected-unspecified",
        0x20 ServiceOptionNotSupported "Service option not supported" tree "service-option-not-supported",
        0x21 RequestedServiceOptionNotSubscribed "Requested service option not subscribed" tree "requested-service-option-not-subscribed",
        0x22 ServiceOptionTemporarilyOutOfOrder "Service option temporarily out of order" tree "service-option-temporarily-out-of-order",
        0x23 PtiAlreadyInUse "PTI already in use" tree "pti-already-in-use",
        0x24 RegularDeactivation "Regular deactivation" tree "regular-deactivation",
        0x25 EpsQosNotAccepted "EPS QoS not accepted" tree "eps-qos-not-accepted",
        0x26 NetworkFailure "Network failure" tree "network-failure",
        0x27 ReactivationRequested "Reactivation requested" tree "reactivation-requested",
        0x29 SemanticErrorInTheTftOperation "Semantic error in the TFT operation" tree "semantic-error-in-the-tft-operation",
        0x2A SyntacticalErrorInTheTftOperation "Syntactical error in the TFT operation" tree "syntactical-error-in-the-tft-operation",
        0x2B InvalidEpsBearerIdentity "Invalid EPS bearer identity" tree "invalid-eps-bearer-identity",
        0x2C SemanticErrorsInPacketFilters "Semantic errors in packet filter(s)" tree "semantic-errors-in-packet-filters",
        0x2D SyntacticalErrorsInPacketFilters "Syntactical errors in packet filter(s)" tree "syntactical-errors-in-packet-filters",
        0x2F PtiMismatch "PTI mismatch" tree "pti-mismatch",
        0x31 LastPdnDisconnectionNotAllowed "Last PDN disconnection not allowed" tree "last-pdn-disconnection-not-allowed",
        0x32 PdnTypeIpv4OnlyAllowed "PDN type IPv4 only allowed" tree "pdn-type-ipv4-only-allowed",
        0x33 PdnTypeIpv6OnlyAllowed "PDN type IPv6 only allowed" tree "pdn-type-ipv6-only-allowed",
        0x34 SingleAddressBearersOnlyAllowed "Single address bearers only allowed" tree "single-address-bearers-only-allowed",
        0x35 EsmInformationNotReceived "ESM information not received" tree "esm-information-not-received",
        0x36 PdnConnectionDoesNotExist "PDN connection does not exist" tree "pdn-connection-does-not-exist",
        0x37 MultiplePdnConnectionsForAGivenApnNotAllowed "Multiple PDN connections for a given APN not allowed" tree "multiple-pdn-connections-for-a-given-apn-not-allowed",
        0x38 CollisionWithNetworkInitiatedRequest "Collision with network initiated request" tree "collision-with-network-initiated-request",
        0x39 PdnTypeIpv4v6OnlyAllowed "PDN type IPv4v6 only allowed" tree "pdn-type-ipv4v6-only-allowed",
        0x3A PdnTypeNonIpOnlyAllowed "PDN type non IP only allowed" tree "pdn-type-non-ip-only-allowed",
        0x3B UnsupportedQciValue "Unsupported QCI value" tree "unsupported-qci-value",
        0x3C BearerHandlingNotSupported "Bearer handling not supported" tree "bearer-handling-not-supported",
        0x3D PdnTypeEthernetOnlyAllowed "PDN type Ethernet only allowed" tree "pdn-type-ethernet-only-allowed",
        0x41 MaximumNumberOfEpsBearersReached "Maximum number of EPS bearers reached" tree "maximum-number-of-eps-bearers-reached",
        0x42 RequestedApnNotSupportedInCurrentRatAndPlmnCombination "Requested APN not supported in current RAT and PLMN combination" tree "requested-apn-not-supported-in-current-rat-and-plmn-combination",
        0x51 InvalidPtiValue "Invalid PTI value" tree "invalid-pti-value",
        0x5F SemanticallyIncorrectMessage "Semantically incorrect message" tree "semantically-incorrect-message",
        0x60 InvalidMandatoryInformation "Invalid mandatory information" tree "invalid-mandatory-information",
        0x61 MessageTypeNonExistentOrNotImplemented "Message type non-existent or not implemented" tree "message-type-non-existent-or-not-implemented",
        0x62 MessageTypeNotCompatibleWithTheProtocolState "Message type not compatible with the protocol state" tree "message-type-not-compatible-with-the-protocol-state",
        0x63 InformationElementNonExistentOrNotImplemented "Information element non-existent or not implemented" tree "information-element-non-existent-or-not-implemented",
        0x64 ConditionalIeError "Conditional IE error" tree "conditional-ie-error",
        0x65 MessageNotCompatibleWithTheProtocolState "Message not compatible with the protocol state" tree "message-not-compatible-with-the-protocol-state",
        0x6F ProtocolErrorUnspecified "Protocol error, unspecified" tree "protocol-error-unspecified",
        0x70 ApnRestrictionValueIncompatibleWithActiveEpsBearerContext "APN restriction value incompatible with active EPS bearer context" tree "apn-restriction-value-incompatible-with-active-eps-bearer-context",
        0x71 MultipleAccessesToAPdnConnectionNotAllowed "Multiple accesses to a PDN connection not allowed" tree "multiple-accesses-to-a-pdn-connection-not-allowed",
    }
}
crate::common::enums::values_readable!(EsmCauseValue);

impl EsmCauseValue {
    /// Returns the cause that a UE reads: an unknown code is
    /// `ServiceOptionTemporarilyOutOfOrder`.
    pub fn from_u8_for_ue(value: u8) -> Self {
        Self::named(value).unwrap_or(Self::ServiceOptionTemporarilyOutOfOrder)
    }
    /// Returns the cause that the network reads: an unknown code is
    /// `ProtocolErrorUnspecified`.
    pub fn from_u8_for_network(value: u8) -> Self {
        Self::named(value).unwrap_or(Self::ProtocolErrorUnspecified)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EsmCause (value) "9.9.4.4" octets 1 {
        cause "Cause value": 0 1 8 as EsmCauseValue,
    }
}
crate::common::field_table::table_ie!(EsmCause, octet, 1..=1, receives 1, code);

impl EsmCause {
    /// Returns the cause that a UE reads: see
    /// [`EsmCauseValue::from_u8_for_ue`].
    pub fn cause_for_ue(&self) -> EsmCauseValue {
        EsmCauseValue::from_u8_for_ue(self.value)
    }
    /// Returns the cause that the network reads: see
    /// [`EsmCauseValue::from_u8_for_network`].
    pub fn cause_for_network(&self) -> EsmCauseValue {
        EsmCauseValue::from_u8_for_network(self.value)
    }
    /// Returns the name of the cause, with its code in hexadecimal if the code
    /// has no name.
    pub fn description(&self) -> String {
        match self.cause().name() {
            Some(name) => name.to_string(),
            None => format!("Unknown ESM cause 0x{:02x}", self.value),
        }
    }
}

crate::common::from_value!(EsmCauseValue => EsmCause);

// END TS24301 IE

impl EsmMessageContainer<'_> {
    /// Decodes the plain ESM message in the container.
    pub fn decode_as_esm_message(&self) -> crate::common::Result<crate::nas_eps::Message<'_>> {
        use crate::nas_eps::Message;
        let message = Message::decode(&self.value)?;
        if matches!(message, Message::Esm(..)) {
            Ok(message)
        } else {
            Err(crate::common::Error::DecodingError(
                "expected an ESM message in the container".into(),
            ))
        }
    }

    /// Creates the IE from a plain ESM message.
    pub fn from_esm_message(message: &crate::nas_eps::Message) -> crate::common::Result<Self> {
        use crate::nas_eps::Message;
        if !matches!(message, Message::Esm(..)) {
            return Err(crate::common::Error::EncodingError(
                "expected a plain ESM message for the container".into(),
            ));
        }
        Ok(Self::new(message.encode()?))
    }
}

oxirush_utils::named_values! {
    /// Paging restriction type (TS 24.301 Table 9.9.3.66.1).
    pub enum PagingRestrictionType "TS 24.301 Table 9.9.3.66.1" bits 8 {
        1 AllRestricted "all restricted" tree "all-restricted",
        2 AllRestrictedExceptVoice "all restricted except voice" tree "all-restricted-except-voice",
        3 AllRestrictedExceptSpecifiedPdnConnections "all restricted except specified PDN connections" tree "all-restricted-except-specified-pdn-connections",
        4 AllRestrictedExceptVoiceAndSpecifiedPdnConnections "all restricted except voice and specified PDN connections" tree "all-restricted-except-voice-and-specified-pdn-connections",
    }
}
crate::common::enums::values_readable!(PagingRestrictionType);

crate::common::ts24301::paging_restriction_ie!(
    PagingRestriction,
    PagingRestrictionType {
        AllRestrictedExceptSpecifiedPdnConnections,
        AllRestrictedExceptVoiceAndSpecifiedPdnConnections
    },
    unrestricted_ebis,
    "unrestricted-ebis",
    EpsBearerId "eps-bearer-identity"
);

pub use crate::common::ts24301::PagingRestrictionDecision;
crate::common::ts24301::additional_request_result_ie!(EpsAdditionalRequestResult);

oxirush_utils::named_values! {
    /// The DRX cycle T in S1 mode (TS 24.008 Table 10.5.139).
    pub enum S1DrxValue "TS 24.008 Table 10.5.139" bits 8 others as 0 {
        0 NotSpecified "not specified" tree "not-specified",
        6 T32 "T = 32" tree "t32",
        7 T64 "T = 64" tree "t64",
        8 T128 "T = 128" tree "t128",
        9 T256 "T = 256" tree "t256",
    }
}
crate::common::enums::values_readable!(S1DrxValue);

/// SPLIT PG CYCLE values for codes 65 to 98 (TS 24.008 Table 10.5.139).
const SPLIT_PG_CYCLES: [u16; 34] = [
    71, 72, 74, 75, 77, 79, 80, 83, 86, 88, 90, 92, 96, 101, 103, 107, 112, 116, 118, 128, 141,
    144, 150, 160, 171, 176, 192, 214, 224, 235, 256, 288, 320, 352,
];

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl DrxParameter<'_> (value) "10.5.5.6" octets 2 {
        split_pg_cycle_code "SPLIT PG CYCLE CODE": 0 1 8,
        s1_drx_value "CN Specific DRX cycle length coefficient and DRX value for S1 mode": 1 5 4 as S1DrxValue,
        split_on_ccch "SPLIT on CCCH": 1 4 1,
        non_drx_timer "non-DRX timer": 1 1 3,
    }
}
crate::common::field_table::table_ie!(DrxParameter, octets, 2..=2, receives 2);

impl DrxParameter<'_> {
    /// Returns the SPLIT PG CYCLE: code 0 is 704 (no DRX), and reserved codes
    /// are read as 1.
    pub fn split_pg_cycle(&self) -> Option<u16> {
        self.value.first()?;
        Some(match self.split_pg_cycle_code() {
            0 => 704,
            code @ 1..=64 => u16::from(code),
            code @ 65..=98 => SPLIT_PG_CYCLES[usize::from(code - 65)],
            _ => 1,
        })
    }

    /// Creates the IE from its fields.
    pub fn from_fields(
        split_pg_cycle_code: u8,
        s1_drx_value: S1DrxValue,
        split_on_ccch: bool,
        non_drx_timer: u8,
    ) -> core::result::Result<Self, ValueError> {
        within("non-drx-timer", non_drx_timer, 0, 7)?;
        let s1_drx_value = coded("s1-drx-value", s1_drx_value, 4)?;
        Ok(Self::new([
            split_pg_cycle_code,
            s1_drx_value << 4 | u8::from(split_on_ccch) << 3 | non_drx_timer,
        ]))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "two octets: a split PG cycle code of at most \
                                                  98, and an S1 mode DRX value of 0 or 6 to 9 \
                                                  (TS 24.008 §10.5.5.6)";
    /// Checks the paging cycle and S1-mode DRX value (TS 24.008 §10.5.5.6).
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [cycle, value]
            if *cycle <= 98 && matches!(value >> 4, 0 | 6 | 7 | 8 | 9))
    }
}

oxirush_utils::named_values! {
    /// Voice domain preference for E-UTRAN (TS 24.008 Table 10.5.166A).
    pub enum VoiceDomainPreference "TS 24.008 Table 10.5.166A" bits 8 {
        0 CsVoiceOnly "CS voice only" tree "cs-voice-only",
        1 ImsPsVoiceOnly "IMS PS voice only" tree "ims-ps-voice-only",
        2 CsVoicePreferred "CS voice preferred" tree "cs-voice-preferred",
        3 ImsPsVoicePreferred "IMS PS voice preferred" tree "ims-ps-voice-preferred",
    }
}
crate::common::enums::values_readable!(VoiceDomainPreference);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl VoiceDomainPreferenceAndUeUsageSetting<'_> (value) "10.5.5.28" octets 1 {
        voice_domain_preference "Voice domain preference for E-UTRAN": 0 1 2 as VoiceDomainPreference,
        data_centric "UE's usage setting": 0 3 1,
    }
}
crate::common::field_table::table_ie!(VoiceDomainPreferenceAndUeUsageSetting, octets, 1..=1, receives 1);

impl VoiceDomainPreferenceAndUeUsageSetting<'_> {
    /// Creates the IE from its fields.
    pub fn from_fields(
        preference: VoiceDomainPreference,
        data_centric: bool,
    ) -> core::result::Result<Self, ValueError> {
        let preference = coded("voice-domain-preference", preference, 2)?;
        Ok(Self::new([u8::from(data_centric) << 2 | preference]))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "one octet with bits 8 to 4 clear (TS 24.008 §10.5.5.28)";
    /// Checks the spare bits of the voice preference octet (TS 24.008
    /// §10.5.5.28).
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [value] if value & 0xf8 == 0)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl N1UeNetworkCapability<'_> (value) "9.9.3.57" octets 1 {
        pnb_ciot "5GS-PNB-CIoT": 0 5 2 as PreferredCiotBehavior,
        cp_ciot "5G-CP CIoT": 0 1 1,
        n3_data "N3 data": 0 2 1,
        hc_cp_ciot "5G-HC-CP CIoT": 0 3 1,
        up_ciot "5G-UP CIoT": 0 4 1,
        ehc_cp_ciot "5G-EHC-CP CIoT": 0 7 1,
    }
}
crate::common::field_table::table_ie!(N1UeNetworkCapability, octets, 1..=1, receives 0, trailing);

impl Default for N1UeNetworkCapability<'_> {
    /// One octet: the UE has none of the capabilities.
    fn default() -> Self {
        Self::new([0])
    }
}

impl N1UeNetworkCapability<'_> {
    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "1 to 13 octets with octet 3 bit 8 clear and later octets spare";
    /// Returns whether a sender may send this value: 1 to 13 octets with zero
    /// spare bits.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.split_first(), Some((first, rest))
            if first & 0x80 == 0 && rest.len() <= 12 && rest.iter().all(|&octet| octet == 0))
    }
}

impl NetworkResourceIdentifierContainer<'_> {
    /// Returns the NRI container: bits 23 to 14 of the TMSI (TS 24.008
    /// §10.5.5.31).
    pub fn nri(&self) -> Option<u16> {
        match self.value.as_slice() {
            [high, low, ..] => Some(u16::from(*high) << 2 | u16::from(low >> 6)),
            _ => None,
        }
    }

    /// Creates the IE from a 10-bit NRI container value.
    pub fn from_nri(nri: u16) -> core::result::Result<Self, ValueError> {
        within("nri-container-value", nri, 0, 0x03ff)?;
        Ok(Self::new([(nri >> 2) as u8, ((nri & 0x03) << 6) as u8]))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "two octets with the six spare bits after the NRI clear (TS 24.008 §10.5.5.31)";
    /// Checks the six spare bits after the NRI (TS 24.008 §10.5.5.31).
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [_, low] if low & 0x3f == 0)
    }
}

pub use crate::common::ts24008::MsRevisionLevel;

oxirush_utils::named_values! {
    /// NBIFOM parameter identifiers (TS 24.161 Table 6.1.1-1).
    pub enum NbifomParameterId "TS 24.161 Table 6.1.1-1" bits 8 {
        0x01 Mode "mode" tree "mode",
        0x02 DefaultAccess "default access" tree "default-access",
        0x03 Status "status" tree "status",
        0x04 RoutingRules "routing rules" tree "routing-rules",
        0x05 IpFlowMapping "IP flow mapping" tree "ip-flow-mapping",
        0x06 RanRulesHandling "RAN rules handling" tree "ran-rules-handling",
        0x07 AccessStratumStatus "access stratum status" tree "access-stratum-status",
        0x08 AccessUsabilityIndication "access usability indication" tree "access-usability-indication",
    }
}
crate::common::enums::values_readable!(NbifomParameterId);

/// The direction of an NBIFOM parameter container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NbifomDirection {
    /// From the UE to the network.
    UeToNetwork,
    /// From the network to the UE.
    NetworkToUe,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum NbifomDirection {
        UeToNetwork,
        NetworkToUe,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(NbifomDirection);

/// A parameter of NBIFOM (TS 24.161 §6.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NbifomParameter {
    /// The identifier of the parameter.
    pub identifier: u8,
    /// The octets of the contents.
    pub contents: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct NbifomParameter { identifier, contents });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(NbifomParameter);

oxirush_utils::named_values! {
    /// The status of NBIFOM (TS 24.161 Table 6.1.3-1).
    pub enum NbifomStatus "TS 24.161 Table 6.1.3-1" bits 8 others as 0x6f {
        0x00 Accepted "accepted" tree "accepted",
        0x1a InsufficientResources "insufficient resources" tree "insufficient-resources",
        0x22 ServiceOptionTemporarilyOutOfOrder "service option temporarily out of order" tree "service-option-temporarily-out-of-order",
        0x25 RequestedServiceOptionNotSubscribed "requested service option not subscribed" tree "requested-service-option-not-subscribed",
        0x3f RequestRejectedUnspecified "request rejected unspecified" tree "request-rejected-unspecified",
        0x39 IncorrectIndicationInRoutingRuleOperation "incorrect indication in routing rule operation" tree "incorrect-indication-in-routing-rule-operation",
        0x3a UnknownInformationInIpFlowFilters "unknown information in IP flow filters" tree "unknown-information-in-ip-flow-filters",
        0x6f ProtocolErrorUnspecified "protocol error unspecified" tree "protocol-error-unspecified",
        0x82 UnknownRoutingAccessInformation "unknown routing access information" tree "unknown-routing-access-information",
    }
}
crate::common::enums::values_readable!(NbifomStatus);

fn nbifom_routing_rule_is_well_formed(rule: &[u8]) -> bool {
    if rule.len() < 7 {
        return false;
    }
    let access_and_operation = rule[1];
    if !matches!(access_and_operation & 0xC0, 0x40 | 0x80)
        || access_and_operation & 0x38 != 0
        || !matches!(access_and_operation & 0x07, 1..=3)
        || rule[4] & 0xC0 != 0
        || rule[5] != 0
        || rule[6] != 0
    {
        return false;
    }
    let first = rule[3];
    let second = rule[4];
    if first & 0x03 != 0 && first & 0x0C != 0
        || second & 0x02 != 0 && second & 0x01 == 0
        || second & 0x08 != 0 && second & 0x04 == 0
    {
        return false;
    }
    let first_sizes = [1usize, 4, 1, 1, 16, 16, 4, 4];
    let second_sizes = [4usize, 4, 4, 4, 1, 4];
    let mut length = 7usize;
    for (index, size) in first_sizes.into_iter().enumerate() {
        if first & (0x80 >> index) != 0 {
            length += size;
        }
    }
    let mut n_offset = None;
    for (index, size) in second_sizes.into_iter().enumerate() {
        if second & (1 << index) != 0 {
            if index == 5 {
                n_offset = Some(length);
            }
            length += size;
        }
    }
    rule.len() == length
        && n_offset.is_none_or(|offset| rule.get(offset).is_some_and(|octet| octet & 0xF0 == 0))
}

fn nbifom_routing_rules_are_well_formed(mut contents: &[u8]) -> bool {
    if contents.is_empty() {
        return false;
    }
    while let Some((&length, rest)) = contents.split_first() {
        let Some(rule) = rest.get(..usize::from(length)) else {
            return false;
        };
        if !nbifom_routing_rule_is_well_formed(rule) {
            return false;
        }
        contents = &rest[rule.len()..];
    }
    true
}

fn nbifom_parameter_is_well_formed(
    parameter: &NbifomParameter,
    direction: NbifomDirection,
) -> bool {
    let contents = parameter.contents.as_slice();
    let allowed = match direction {
        NbifomDirection::UeToNetwork => matches!(parameter.identifier, 1 | 2 | 3 | 4 | 5 | 7 | 8),
        NbifomDirection::NetworkToUe => matches!(parameter.identifier, 1 | 2 | 3 | 4 | 6),
    };
    allowed
        && match parameter.identifier {
            1 | 2 | 6 => matches!(contents, [1 | 2]),
            3 => matches!(contents, [value] if NbifomStatus::named(*value).is_some()),
            4 | 5 => nbifom_routing_rules_are_well_formed(contents),
            7 => matches!(contents, [1..=3]),
            8 => matches!(contents, [value] if value & 0xF0 == 0
                && value & 0x03 != 0x03
                && value & 0x0C != 0x0C),
            _ => false,
        }
}

impl NbifomContainer<'_> {
    /// Returns the parameters.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn parameters(&self) -> crate::common::Result<Vec<NbifomParameter>> {
        crate::common::whole(
            self.parsed(),
            "NBIFOM container",
            "complete parameters",
            &self.value,
        )
    }

    pub(crate) fn parsed(&self) -> Option<Vec<NbifomParameter>> {
        let mut parameters = Vec::new();
        let mut remaining = self.value.as_slice();
        while let Some((&identifier, rest)) = remaining.split_first() {
            let (&length, rest) = rest.split_first()?;
            let contents = rest.get(..usize::from(length))?;
            parameters.push(NbifomParameter {
                identifier,
                contents: contents.to_vec(),
            });
            remaining = &rest[contents.len()..];
        }
        Some(parameters)
    }

    /// Returns the contents of the first unit with `identifier`. Units are
    /// unordered and unsupported identifiers are ignored (TS 24.161 §6.1.1).
    pub fn parameter(&self, identifier: NbifomParameterId) -> Option<Vec<u8>> {
        self.parsed()?
            .into_iter()
            .find(|parameter| parameter.identifier == u8::from(identifier))
            .map(|parameter| parameter.contents)
    }

    /// Returns the NBIFOM status of the first status unit, with the receive
    /// fallback.
    pub fn status(&self) -> Option<NbifomStatus> {
        let contents = self.parameter(NbifomParameterId::Status)?;
        contents
            .first()
            .map(|&status| NbifomStatus::from_value(status).effective())
    }

    /// Creates the IE from its parameters. The value of a parameter has at most
    /// 255 octets.
    pub fn from_parameters(
        parameters: &[NbifomParameter],
    ) -> core::result::Result<Self, ValueError> {
        let mut value = Vec::new();
        for (entry, parameter) in parameters.iter().enumerate() {
            let octets = parameter.contents.len();
            sized("contents", "octets", octets, 0, 255).map_err(|error| error.at(entry))?;
            value.push(parameter.identifier);
            value.push(octets as u8);
            value.extend_from_slice(&parameter.contents);
        }
        sized("nbifom-container", "octets", value.len(), 0, 255)?;
        Ok(Self::new(value))
    }

    /// Returns whether a sender may send this value: checks a particular NBIFOM
    /// message direction.
    pub fn is_well_formed_for(&self, direction: NbifomDirection) -> bool {
        self.parsed().is_some_and(|parameters| {
            !parameters.is_empty()
                && parameters
                    .iter()
                    .all(|parameter| nbifom_parameter_is_well_formed(parameter, direction))
        })
    }

    /// Returns whether a sender may send this value in one of the two
    /// directions. The check of a message uses [`Self::is_well_formed_for`].
    pub fn is_well_formed(&self) -> bool {
        self.parsed().is_some_and(|parameters| {
            !parameters.is_empty()
                && parameters.iter().all(|parameter| {
                    nbifom_parameter_is_well_formed(parameter, NbifomDirection::UeToNetwork)
                        || nbifom_parameter_is_well_formed(parameter, NbifomDirection::NetworkToUe)
                })
        })
    }
}

/// A ciphering data set of the ciphering key data IE (§9.9.3.56). `Debug`
/// prints only the length of the key.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct CipheringDataSet {
    /// The identifier of the set.
    pub set_id: u16,
    /// The ciphering key.
    pub ciphering_key: [u8; 16],
    /// The value c0 of the counter, 0 to 16 octets.
    pub c0: Vec<u8>,
    /// The E-UTRA positioning SIBs of the key, one bit each.
    pub pos_sib_types: [u8; 4],
    /// The start of the validity: year since 2000, month, day, hour and minute.
    pub validity_start_time: [u8; 5],
    /// How long the set is valid, in minutes.
    pub validity_duration: u16,
    /// The octets of a tracking area identity list. Empty means the whole PLMN.
    pub tai_list: Vec<u8>,
}

impl core::fmt::Debug for CipheringDataSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let key = crate::common::display::Hidden(self.ciphering_key.len());
        f.debug_struct("CipheringDataSet")
            .field("set_id", &self.set_id)
            .field("ciphering_key", &format_args!("{key}"))
            .field("c0", &self.c0)
            .field("pos_sib_types", &self.pos_sib_types)
            .field("validity_start_time", &self.validity_start_time)
            .field("validity_duration", &self.validity_duration)
            .field("tai_list", &self.tai_list)
            .finish()
    }
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct CipheringDataSet { set_id, ciphering_key, c0, pos_sib_types, validity_start_time, validity_duration, tai_list as tai_list_eps_octets });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(secret CipheringDataSet);

impl CipheringDataSet {
    /// Creates the value from its members.
    pub fn new(
        set_id: u16,
        ciphering_key: [u8; 16],
        c0: Vec<u8>,
        pos_sib_types: [u8; 4],
        validity_start_time: [u8; 5],
        validity_duration: u16,
        tai_list: Vec<u8>,
    ) -> Self {
        Self {
            set_id,
            ciphering_key,
            c0,
            pos_sib_types,
            validity_start_time,
            validity_duration,
            tai_list,
        }
    }
}

impl CipheringDataSet {
    /// Returns the tracking areas of the set, or `None` for the whole serving
    /// PLMN.
    pub fn tai_list_value(&self) -> Option<TrackingAreaIdentityList<'_>> {
        (!self.tai_list.is_empty()).then(|| TrackingAreaIdentityList::new(&self.tai_list))
    }
}

impl CipheringKeyData<'_> {
    /// Returns the first 16 data sets (table 9.9.3.56.1). It stops at a data
    /// set that is cut short, and ignores the spare bits.
    pub fn data_sets(&self) -> Vec<CipheringDataSet> {
        let mut rest = self.value.as_slice();
        let mut sets = Vec::new();
        while sets.len() < 16 && rest.len() >= 31 {
            let c0_length = usize::from(rest[18] & 0x1f);
            if c0_length > 16 {
                break;
            }
            let fixed = 19 + c0_length;
            let Some(&tai_length) = rest.get(fixed + 11) else {
                break;
            };
            let end = fixed + 12 + usize::from(tai_length);
            if rest.len() < end {
                break;
            }
            let (Ok(ciphering_key), Ok(pos_sib_types), Ok(validity_start_time)) = (
                rest[2..18].try_into(),
                rest[fixed..fixed + 4].try_into(),
                rest[fixed + 4..fixed + 9].try_into(),
            ) else {
                break;
            };
            sets.push(CipheringDataSet {
                set_id: u16::from_be_bytes([rest[0], rest[1]]),
                ciphering_key,
                c0: rest[19..fixed].to_vec(),
                pos_sib_types,
                validity_start_time,
                validity_duration: u16::from_be_bytes([rest[fixed + 9], rest[fixed + 10]]),
                tai_list: rest[fixed + 12..end].to_vec(),
            });
            rest = &rest[end..];
        }
        sets
    }

    /// Creates the IE from 1 to 16 data sets. A `c0` has at most 16 octets, and
    /// a TAI list at most 255.
    pub fn from_data_sets(sets: &[CipheringDataSet]) -> core::result::Result<Self, ValueError> {
        counted("ciphering-data-sets", sets.len(), 1, 16)?;
        let mut value = Vec::new();
        for (entry, set) in sets.iter().enumerate() {
            let entry = |error: ValueError| error.at(entry);
            sized("c0", "octets", set.c0.len(), 0, 16).map_err(entry)?;
            sized("tai-list", "octets", set.tai_list.len(), 0, 255).map_err(entry)?;
            value.extend_from_slice(&set.set_id.to_be_bytes());
            value.extend_from_slice(&set.ciphering_key);
            value.push(set.c0.len() as u8);
            value.extend_from_slice(&set.c0);
            value.extend_from_slice(&set.pos_sib_types);
            value.extend_from_slice(&set.validity_start_time);
            value.extend_from_slice(&set.validity_duration.to_be_bytes());
            value.push(set.tai_list.len() as u8);
            value.extend_from_slice(&set.tai_list);
        }
        sized("ciphering-key-data", "octets", value.len(), 0, 65535)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "1 to 16 complete ciphering data sets with the spare bits clear (TS 24.301 §9.9.3.56)";
    /// Returns whether a sender may send this value: complete data sets with
    /// zero spare bits (§9.9.3.56).
    pub fn is_well_formed(&self) -> bool {
        let mut remaining = self.value.as_slice();
        let mut count = 0;
        while !remaining.is_empty() {
            count += 1;
            if count > 16 || remaining.len() < 31 {
                return false;
            }
            let c0_length = remaining[18];
            if c0_length & 0xe0 != 0 || c0_length & 0x1f > 16 {
                return false;
            }
            let sib_start = 19 + usize::from(c0_length & 0x1f);
            let tai_length_at = sib_start + 4 + 5 + 2;
            let Some(&tai_length) = remaining.get(tai_length_at) else {
                return false;
            };
            if remaining[sib_start + 3] & 0x1f != 0 {
                return false;
            }
            let end = tai_length_at + 1 + usize::from(tai_length);
            if remaining.len() < end {
                return false;
            }
            if tai_length != 0
                && !TrackingAreaIdentityList::new(&remaining[tai_length_at + 1..end])
                    .is_well_formed()
            {
                return false;
            }
            remaining = &remaining[end..];
        }
        count > 0
    }
}

/// Handling of the S&F monitoring list (SFMLI, TS 24.301 Table 9.9.3.73.1).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SAndFMonitoringList {
    /// There is no list. A receiver also reads the unused value 11 so.
    NotPresent,
    /// No list, and the UE deletes any list received before.
    Delete,
    /// The identifiers of the satellites.
    Present(Vec<u8>),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum SAndFMonitoringList {
        NotPresent,
        Delete,
        Present(Vec<u8>),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SAndFMonitoringList);

impl SAndFSatelliteOperationParameters<'_> {
    /// Returns the S&F wait time duration in seconds, when indicated.
    pub fn wait_time(&self) -> Option<u16> {
        let flags = *self.value.first()?;
        if flags & 0x01 == 0 {
            return None;
        }
        let [high, low] = *self.value.get(1..)?.first_chunk::<2>()?;
        Some(u16::from_be_bytes([high, low]))
    }

    /// Returns the estimated S&F uplink delivery time duration in seconds, when
    /// indicated.
    pub fn uplink_delivery_time(&self) -> Option<u32> {
        let flags = *self.value.first()?;
        if flags & 0x02 == 0 {
            return None;
        }
        let offset = 1 + if flags & 0x01 != 0 { 2 } else { 0 };
        crate::common::ts24301::read_time_duration(self.value.get(offset..)?)
    }

    /// Returns the S&F monitoring list handling, or `None` if the list overruns
    /// the value.
    pub fn monitoring_list(&self) -> Option<SAndFMonitoringList> {
        let flags = *self.value.first()?;
        Some(match (flags >> 2) & 0x03 {
            1 => SAndFMonitoringList::Delete,
            2 => {
                let offset = 1
                    + if flags & 0x01 != 0 { 2 } else { 0 }
                    + if flags & 0x02 != 0 { 3 } else { 0 };
                let (&count, ids) = self.value.get(offset..)?.split_first()?;
                SAndFMonitoringList::Present(ids.get(..usize::from(count))?.to_vec())
            }
            _ => SAndFMonitoringList::NotPresent,
        })
    }

    /// Creates the IE from its fields. The uplink delivery time is at most
    /// 0xFFFFFF seconds, and the list has at most 255 satellites.
    pub fn from_fields(
        wait_time: Option<u16>,
        uplink_delivery_time: Option<u32>,
        monitoring_list: &SAndFMonitoringList,
    ) -> core::result::Result<Self, ValueError> {
        let list_mode = match monitoring_list {
            SAndFMonitoringList::NotPresent => 0,
            SAndFMonitoringList::Delete => 1,
            SAndFMonitoringList::Present(_) => 2,
        };
        let mut value = vec![
            u8::from(wait_time.is_some())
                | u8::from(uplink_delivery_time.is_some()) << 1
                | list_mode << 2,
        ];
        if let Some(wait_time) = wait_time {
            value.extend_from_slice(&wait_time.to_be_bytes());
        }
        if let Some(seconds) = uplink_delivery_time {
            within("uplink-delivery-time", seconds, 0, 0x00ff_ffff)?;
            value.extend_from_slice(&seconds.to_be_bytes()[1..]);
        }
        if let SAndFMonitoringList::Present(ids) = monitoring_list {
            counted("monitoring-list", ids.len(), 0, 255)?;
            value.push(ids.len() as u8);
            value.extend_from_slice(ids);
        }
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "a flags octet with bits 8 to 5 clear and a list mode that is not 3, then the duration, the time and the satellite list that the flags indicate, and nothing after them (TS 24.301 §9.9.3.73)";
    /// Returns whether a sender may send this value: the lengths of its flags,
    /// its times and its list (§9.9.3.73).
    pub fn is_well_formed(&self) -> bool {
        let Some(&flags) = self.value.first() else {
            return false;
        };
        let list_mode = (flags >> 2) & 3;
        if flags & 0xf0 != 0 || list_mode == 3 {
            return false;
        }
        let mut offset =
            1 + if flags & 1 != 0 { 2 } else { 0 } + if flags & 2 != 0 { 3 } else { 0 };
        if self.value.len() < offset {
            return false;
        }
        if list_mode == 2 {
            let Some(&count) = self.value.get(offset) else {
                return false;
            };
            offset += 1 + usize::from(count);
        }
        self.value.len() == offset
    }
}

pub use crate::common::ts24501::PortRange;

oxirush_utils::named_values! {
    /// The type of the identity of a remote UE (TS 24.301 Table 9.9.4.20.2).
    pub enum RemoteUeIdentityType "TS 24.301 Table 9.9.4.20.2" bits 8 {
        1 EncryptedImsi "encrypted IMSI" tree "encrypted-imsi",
        2 Imsi "IMSI" tree "imsi",
        3 Msisdn "MSISDN" tree "msisdn",
        4 Imei "IMEI" tree "imei",
        5 Imeisv "IMEISV" tree "imeisv",
    }
}
crate::common::enums::values_readable!(RemoteUeIdentityType);

/// An identity of the user of a remote UE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteUeUserIdentity {
    /// The octets of the identity. The first one has the type.
    pub octets: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct RemoteUeUserIdentity { octets });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RemoteUeUserIdentity);

impl RemoteUeUserIdentity {
    /// Returns the type of identity as a number (bits 3-1 of the first octet).
    pub fn identity_type_raw(&self) -> Option<u8> {
        self.octets.first().map(|octet| octet & 0x07)
    }

    /// Returns the type of the identity, or `None` if it is reserved.
    pub fn identity_type(&self) -> Option<RemoteUeIdentityType> {
        match self.identity_type_raw()? {
            1 => Some(RemoteUeIdentityType::EncryptedImsi),
            2 => Some(RemoteUeIdentityType::Imsi),
            3 => Some(RemoteUeIdentityType::Msisdn),
            4 => Some(RemoteUeIdentityType::Imei),
            5 => Some(RemoteUeIdentityType::Imeisv),
            _ => None,
        }
    }

    /// Returns the BCD digits of an IMSI, MSISDN, IMEI, or IMEISV.
    pub fn digits(&self) -> Option<String> {
        let kind = self.identity_type_raw()?;
        let max_digits = match self.identity_type()? {
            RemoteUeIdentityType::EncryptedImsi => return None,
            RemoteUeIdentityType::Imeisv => 16,
            _ => 15,
        };
        let (read, digits) = oxirush_utils::identity::digits::decode(&self.octets).ok()?;
        (read == kind && (2..=max_digits).contains(&digits.len())).then_some(digits)
    }

    /// Returns the 128-bit encrypted IMSI, from the 16 octets after the type
    /// octet.
    pub fn encrypted_imsi(&self) -> Option<[u8; 16]> {
        if self.identity_type()? != RemoteUeIdentityType::EncryptedImsi {
            return None;
        }
        self.octets.get(1..17)?.try_into().ok()
    }

    /// Returns whether a sender may send this identity.
    pub fn is_well_formed(&self) -> bool {
        match self.identity_type() {
            Some(RemoteUeIdentityType::EncryptedImsi) => {
                self.octets.len() == 17
                    && self.octets.first() == Some(&(u8::from(RemoteUeIdentityType::EncryptedImsi)))
            }
            Some(identity_type) => self.digits().is_some_and(|digits| {
                let type_specific = match identity_type {
                    RemoteUeIdentityType::Other(_) => false,
                    RemoteUeIdentityType::Imsi | RemoteUeIdentityType::Msisdn => true,
                    RemoteUeIdentityType::Imei => digits.len() == 15 && digits.ends_with('0'),
                    RemoteUeIdentityType::Imeisv => digits.len() == 16 && !digits.ends_with("99"),
                    // An encrypted IMSI has no digits.
                    RemoteUeIdentityType::EncryptedImsi => false,
                };
                type_specific && Self::from_digits(identity_type, &digits).as_ref() == Ok(self)
            }),
            None => false,
        }
    }

    /// Creates a BCD identity: the encrypted IMSI is none, and has its octets.
    pub fn from_digits(
        identity_type: RemoteUeIdentityType,
        digits: &str,
    ) -> core::result::Result<Self, ValueError> {
        let max_digits = match identity_type {
            RemoteUeIdentityType::EncryptedImsi => {
                let rule = "an identity of digits: the encrypted IMSI is octets";
                return Err(ValueError::combination("identity-type", rule));
            }
            RemoteUeIdentityType::Imei => {
                sized("digits", "digits", digits.len(), 15, 15)?;
                if !digits.ends_with('0') {
                    let rule = "the spare digit 0 at the end of an IMEI";
                    return Err(ValueError::combination("digits", rule));
                }
                15
            }
            RemoteUeIdentityType::Imeisv => {
                sized("digits", "digits", digits.len(), 16, 16)?;
                if digits.ends_with("99") {
                    let rule = "an IMEISV with a software version other than 99";
                    return Err(ValueError::combination("digits", rule));
                }
                16
            }
            _ => 15,
        };
        sized("digits", "digits", digits.len(), 2, max_digits)?;
        if let Some(other) = digits.chars().find(|digit| !digit.is_ascii_digit()) {
            return Err(ValueError::character("digits", other, "decimal digits"));
        }
        let kind = coded("identity-type", identity_type, 3)?;
        let octets = oxirush_utils::identity::digits::encode(kind, digits)?;
        Ok(Self { octets })
    }

    /// Creates an encrypted IMSI identity with bits 8 to 5 of the type octet
    /// clear.
    pub fn from_encrypted_imsi(encrypted_imsi: [u8; 16]) -> Self {
        let mut octets = vec![u8::from(RemoteUeIdentityType::EncryptedImsi)];
        octets.extend_from_slice(&encrypted_imsi);
        Self { octets }
    }
}

/// Address information of a remote UE context (TS 24.301 Table 9.9.4.20.2).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteUeAddress {
    /// No IP information.
    NoIpInfo,
    /// An IPv4 address behind a NAT.
    Ipv4 {
        /// The IPv4 address.
        address: [u8; 4],
        /// The port that the NAT gave.
        port: u16,
        /// The UDP ports.
        udp_port_range: Option<PortRange>,
        /// The TCP ports.
        tcp_port_range: Option<PortRange>,
    },
    /// An IPv6 prefix of 64 bits.
    Ipv6Prefix([u8; 8]),
    /// A type that this version of the crate does not know.
    Unknown {
        /// The code of the type.
        address_type: u8,
        /// The octets that follow.
        octets: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum RemoteUeAddress { NoIpInfo, Ipv4 { address, port, udp_port_range, tcp_port_range }, Ipv6Prefix([u8; 8]), Unknown { address_type, octets } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RemoteUeAddress);

/// A remote UE that a relay UE connects.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteUeContext {
    /// The identities of the user.
    pub user_identities: Vec<RemoteUeUserIdentity>,
    /// The addresses and ports that it uses.
    pub address: RemoteUeAddress,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct RemoteUeContext { user_identities, address });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RemoteUeContext);

impl RemoteUeContext {
    /// Creates the value from its members.
    pub fn new(user_identities: Vec<RemoteUeUserIdentity>, address: RemoteUeAddress) -> Self {
        Self {
            user_identities,
            address,
        }
    }
}

fn read_port_range(octets: &[u8]) -> Option<(PortRange, &[u8])> {
    let (range, rest) = octets.split_first_chunk::<4>()?;
    let low = u16::from_be_bytes([range[0], range[1]]);
    let high = u16::from_be_bytes([range[2], range[3]]);
    Some((PortRange { low, high }, rest))
}

impl RemoteUeContext {
    /// Decodes the octets after the length of the context. It ignores spare
    /// bits, and octets after the address.
    pub fn from_bytes(octets: &[u8]) -> Option<Self> {
        let (&count, mut rest) = octets.split_first()?;
        let mut user_identities = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (&length, after) = rest.split_first()?;
            if length == 0 {
                return None;
            }
            let identity = after.get(..usize::from(length))?;
            user_identities.push(RemoteUeUserIdentity {
                octets: identity.to_vec(),
            });
            rest = &after[identity.len()..];
        }
        let (&flags, rest) = rest.split_first()?;
        let address = match flags & 0x07 {
            0 => RemoteUeAddress::NoIpInfo,
            1 => {
                let (info, mut rest) = rest.split_first_chunk::<6>()?;
                let mut udp_port_range = None;
                let mut tcp_port_range = None;
                if flags & 0x10 != 0 {
                    let (range, after) = read_port_range(rest)?;
                    udp_port_range = Some(range);
                    rest = after;
                }
                if flags & 0x08 != 0 {
                    tcp_port_range = Some(read_port_range(rest)?.0);
                }
                RemoteUeAddress::Ipv4 {
                    address: [info[0], info[1], info[2], info[3]],
                    port: u16::from_be_bytes([info[4], info[5]]),
                    udp_port_range,
                    tcp_port_range,
                }
            }
            2 => RemoteUeAddress::Ipv6Prefix(*rest.first_chunk::<8>()?),
            address_type => RemoteUeAddress::Unknown {
                address_type,
                octets: rest.to_vec(),
            },
        };
        Some(Self {
            user_identities,
            address,
        })
    }

    /// Returns whether a sender may send this context.
    pub fn is_well_formed(&self) -> bool {
        self.user_identities
            .iter()
            .all(RemoteUeUserIdentity::is_well_formed)
            && match &self.address {
                RemoteUeAddress::Ipv4 {
                    port,
                    udp_port_range,
                    tcp_port_range,
                    ..
                } => [udp_port_range, tcp_port_range]
                    .into_iter()
                    .flatten()
                    .all(|range| range.low <= *port && *port <= range.high),
                RemoteUeAddress::Unknown { .. } => false,
                _ => true,
            }
    }

    /// Encodes the octets after the length of the context. A count and a length
    /// must fit in one octet, and an address type in three bits.
    pub fn to_bytes(&self) -> core::result::Result<Vec<u8>, ValueError> {
        counted("user-identities", self.user_identities.len(), 0, 255)?;
        let mut octets = vec![self.user_identities.len() as u8];
        for (entry, identity) in self.user_identities.iter().enumerate() {
            let length = identity.octets.len();
            sized("user-identity", "octets", length, 1, 255).map_err(|error| error.at(entry))?;
            octets.push(length as u8);
            octets.extend_from_slice(&identity.octets);
        }
        match &self.address {
            RemoteUeAddress::NoIpInfo => octets.push(0),
            RemoteUeAddress::Ipv4 {
                address,
                port,
                udp_port_range,
                tcp_port_range,
            } => {
                octets.push(
                    0x01 | u8::from(udp_port_range.is_some()) << 4
                        | u8::from(tcp_port_range.is_some()) << 3,
                );
                octets.extend_from_slice(address);
                octets.extend_from_slice(&port.to_be_bytes());
                for range in [udp_port_range, tcp_port_range].into_iter().flatten() {
                    octets.extend_from_slice(&range.low.to_be_bytes());
                    octets.extend_from_slice(&range.high.to_be_bytes());
                }
            }
            RemoteUeAddress::Ipv6Prefix(prefix) => {
                octets.push(0x02);
                octets.extend_from_slice(prefix);
            }
            RemoteUeAddress::Unknown {
                address_type,
                octets: rest,
            } => {
                octets.push(within("address-type", *address_type, 0, 7)?);
                octets.extend_from_slice(rest);
            }
        }
        Ok(octets)
    }
}

/// The remote UEs that a relay UE connects (TS 24.301 §9.9.4.20).
impl RemoteUeContextList<'_> {
    /// Returns the octets of each context.
    pub fn context_octets(&self) -> Option<Vec<&[u8]>> {
        let count = usize::from(*self.value.first()?);
        let mut remaining = &self.value[1..];
        let mut contexts = Vec::with_capacity(count);
        for _ in 0..count {
            let (&length, rest) = remaining.split_first()?;
            let context = rest.get(..usize::from(length))?;
            contexts.push(context);
            remaining = &rest[context.len()..];
        }
        Some(contexts)
    }

    /// Returns the remote UE contexts.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn contexts(&self) -> crate::common::Result<Vec<RemoteUeContext>> {
        crate::common::whole(
            self.parsed(),
            "remote UE context list",
            "complete contexts",
            &self.value,
        )
    }

    pub(crate) fn parsed(&self) -> Option<Vec<RemoteUeContext>> {
        self.context_octets()?
            .into_iter()
            .map(RemoteUeContext::from_bytes)
            .collect()
    }

    /// Creates the IE from at least one context. `is_well_formed()` must accept
    /// each of them.
    pub fn from_contexts(contexts: &[RemoteUeContext]) -> core::result::Result<Self, ValueError> {
        use crate::common::{ValueError, counted, sized};
        counted("remote-ue-contexts", contexts.len(), 1, 255)?;
        let mut value = vec![contexts.len() as u8];
        for (entry, context) in contexts.iter().enumerate() {
            let entry = |error: ValueError| error.at(entry);
            if !context.is_well_formed() {
                let rule = "identities and an address that a sender may code";
                return Err(entry(ValueError::combination("remote-ue-context", rule)));
            }
            let octets = context.to_bytes().map_err(entry)?;
            sized("remote-ue-context", "octets", octets.len(), 0, 255).map_err(entry)?;
            value.push(octets.len() as u8);
            value.extend_from_slice(&octets);
        }
        sized("remote-ue-context-list", "octets", value.len(), 0, 65535)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "at least one context, contexts that fill the \
                                                  value exactly, and values that encode to the \
                                                  same octets (TS 24.301 §9.9.4.20)";
    /// Returns whether a sender may send this value: at least one context, and
    /// nothing after the last (§9.9.4.20).
    pub fn is_well_formed(&self) -> bool {
        let (Some(octets), Some(contexts)) = (self.context_octets(), self.parsed()) else {
            return false;
        };
        let used: usize = octets.iter().map(|context| 1 + context.len()).sum();
        !octets.is_empty()
            && used + 1 == self.value.len()
            && octets.iter().zip(&contexts).all(|(octets, context)| {
                context.is_well_formed() && context.to_bytes().as_deref() == Ok(*octets)
            })
    }
}

oxirush_utils::named_values! {
    /// The type of the address of a PKMF (TS 24.301 Table 9.9.4.21.1).
    pub enum PkmfAddressType "TS 24.301 Table 9.9.4.21.1" bits 8 {
        1 Ipv4 "IPv4" tree "ipv4",
        2 Ipv6 "IPv6" tree "ipv6",
    }
}
crate::common::enums::values_readable!(PkmfAddressType);

impl PkmfAddress<'_> {
    /// Returns the address type as a number (octet 3, bits 3-1).
    pub fn address_type_raw(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x07)
    }

    /// Returns the type of the address, or `None` if it is reserved.
    pub fn address_type(&self) -> Option<PkmfAddressType> {
        match self.address_type_raw()? {
            1 => Some(PkmfAddressType::Ipv4),
            2 => Some(PkmfAddressType::Ipv6),
            _ => None,
        }
    }

    /// Returns the IPv4 or IPv6 address of the PKMF (§9.9.4.21).
    pub fn address(&self) -> Option<core::net::IpAddr> {
        let address = self.value.get(1..)?;
        match self.address_type()? {
            PkmfAddressType::Other(_) => None,
            PkmfAddressType::Ipv4 => Some(core::net::IpAddr::V4(core::net::Ipv4Addr::from(
                <[u8; 4]>::try_from(address.get(..4)?).ok()?,
            ))),
            PkmfAddressType::Ipv6 => Some(core::net::IpAddr::V6(core::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(address.get(..16)?).ok()?,
            ))),
        }
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "spare bits clear and exactly one address";
    /// Returns whether a sender may send this value: spare bits clear and
    /// exactly one address.
    pub fn is_well_formed(&self) -> bool {
        self.address()
            .is_some_and(|address| Self::from(address).value == self.value)
    }
}

impl From<core::net::IpAddr> for PkmfAddress<'_> {
    /// Creates the IE from the address of a PKMF.
    fn from(address: core::net::IpAddr) -> Self {
        let mut value = Vec::new();
        match address {
            core::net::IpAddr::V4(ipv4) => {
                value.push(1);
                value.extend_from_slice(&ipv4.octets());
            }
            core::net::IpAddr::V6(ipv6) => {
                value.push(2);
                value.extend_from_slice(&ipv6.octets());
            }
        }
        Self::new(value)
    }
}

// ── APN (TS 24.301 §9.9.4.1) ─────────────────────────────────────────────

crate::common::ts24008::access_point_name_ie!(AccessPointName, "access-point-name");
pub use crate::common::ts24008::EutraMode;
pub use crate::common::ts24008::{
    DaylightSavingAdjustment, EmergencyNumber, NetworkNameCodingScheme,
};
pub use crate::common::ts24301::ExtendedEmergencyNumber;
pub use crate::common::ts24301::{UePagingProbability, UeRequestTypeValue};
pub use crate::common::ts24501::RadioCapabilityIdDeletionRequest;

// ── NAS security algorithms (TS 24.301 §9.9.3.23) ─────────────────────────

pub(crate) use crate::common::ts24301::{CipheringAlgorithm, IntegrityAlgorithm};

crate::common::ts24301::nas_security_algorithms_ie!(SecurityAlgorithms, 0x07);

oxirush_utils::named_values! {
    /// The type of an attach (TS 24.301 Table 9.9.3.11.1).
    pub enum AttachType "TS 24.301 Table 9.9.3.11.1" bits 3 others as 1 {
        1 EpsAttach "EPS attach" tree "eps-attach",
        2 CombinedEpsImsiAttach "combined EPS IMSI attach" tree "combined-eps-imsi-attach",
        3 EpsRlosAttach "EPS RLOS attach" tree "eps-rlos-attach",
        6 EpsEmergencyAttach "EPS emergency attach" tree "eps-emergency-attach",
        7 DisasterRoamingAttach "disaster roaming attach" tree "disaster-roaming-attach",
    }
}
crate::common::enums::values_readable!(AttachType);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EpsAttachType (value) "" octets 1 {
        attach_type "ATTACH-TYPE": 0 1 3 as AttachType,
    }
}
crate::common::field_table::table_ie!(EpsAttachType, octet, 1..=1, receives 1, code);

crate::common::from_value!(AttachType => EpsAttachType, 3);

oxirush_utils::named_values! {
    /// The type of an EXTENDED SERVICE REQUEST (TS 24.301 Table 9.9.3.27.1).
    pub enum ServiceTypeValue "TS 24.301 Table 9.9.3.27.1" bits 4 read [3 ..= 3 as 0, 4 ..= 4 as 0, 9 ..= 11 as 8] {
        0 MobileOriginatingCsFallbackOr1xCsFallback "mobile originating CS fallback or 1xCS fallback" tree "mobile-originating-cs-fallback-or-1x-cs-fallback",
        1 MobileTerminatingCsFallbackOr1xCsFallback "mobile terminating CS fallback or 1xCS fallback" tree "mobile-terminating-cs-fallback-or-1x-cs-fallback",
        2 MobileOriginatingCsFallbackEmergencyCallOr1xCsFallbackEmergencyCall "mobile originating CS fallback emergency call or 1xCS fallback emergency call" tree "mobile-originating-cs-fallback-emergency-call-or-1x-cs-fallback-emergency-call",
        8 PacketServicesViaS1 "packet services via S1" tree "packet-services-via-s1",
    }
}
crate::common::enums::values_readable!(ServiceTypeValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ServiceType (value) "" octets 1 {
        service_type "SERVICE-TYPE": 0 1 4 as ServiceTypeValue,
    }
}
crate::common::field_table::table_ie!(ServiceType, octet, 1..=1, receives 1, code);

crate::common::from_value!(ServiceTypeValue => ServiceType, 4);

oxirush_utils::named_values! {
    /// The type of a CONTROL PLANE SERVICE REQUEST (Table 9.9.3.47.1).
    pub enum ControlPlaneServiceTypeValue "TS 24.301 Table 9.9.3.47.1" bits 3 others as 0 {
        0 MobileOriginatingRequest "mobile originating request" tree "mobile-originating-request",
        1 MobileTerminatingRequest "mobile terminating request" tree "mobile-terminating-request",
    }
}
crate::common::enums::values_readable!(ControlPlaneServiceTypeValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ControlPlaneServiceType (value) "9.9.3.47" octets 1 {
        service_type "Control plane service type value": 0 1 3 as ControlPlaneServiceTypeValue,
        active "Active flag": 0 4 1,
    }
}
crate::common::field_table::table_ie!(ControlPlaneServiceType, octet, 1..=1, receives 1);

crate::common::from_value!(ControlPlaneServiceTypeValue => ControlPlaneServiceType, 3);

oxirush_utils::named_values! {
    /// The type of a PDN connection (TS 24.301 Table 9.9.4.10.1).
    pub enum PdnTypeValue "TS 24.301 Table 9.9.4.10.1" bits 3 read [4 ..= 4 as 2] {
        1 Ipv4 "IPv4" tree "ipv4",
        2 Ipv6 "IPv6" tree "ipv6",
        3 Ipv4v6 "IPv4v6" tree "ipv4v6",
        5 NonIp "non-IP" tree "non-ip",
        6 Ethernet "ethernet" tree "ethernet",
    }
}
crate::common::enums::values_readable!(PdnTypeValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl PdnType (value) "" octets 1 {
        pdn_type "PDN-TYPE": 0 1 3 as PdnTypeValue,
    }
}
crate::common::field_table::table_ie!(PdnType, octet, 1..=1, receives 1, code);

crate::common::from_value!(PdnTypeValue => PdnType, 3);

// ── Attach and tracking area update values ─────────────────────────────────

oxirush_utils::named_values! {
    /// The result of an attach (TS 24.301 Table 9.9.3.10.1).
    pub enum AttachResult "TS 24.301 Table 9.9.3.10.1" bits 3 {
        1 EpsOnly "EPS only" tree "eps-only",
        2 CombinedEpsImsiAttach "combined EPS IMSI attach" tree "combined-eps-imsi-attach",
    }
}
crate::common::enums::values_readable!(AttachResult);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EpsAttachResult (value) "" octets 1 {
        attach_result "ATTACH-RESULT": 0 1 3 as AttachResult,
    }
}
crate::common::field_table::table_ie!(EpsAttachResult, octet, 1..=1, receives 1, code);

crate::common::from_value!(AttachResult => EpsAttachResult, 3);

oxirush_utils::named_values! {
    /// The type of a tracking area update (TS 24.301 Table 9.9.3.14.1).
    pub enum UpdateType "TS 24.301 Table 9.9.3.14.1" bits 3 read [4 ..= 4 as 0, 5 ..= 5 as 0] {
        0 TaUpdating "TA updating" tree "ta-updating",
        1 CombinedTaLaUpdating "combined TA/LA updating" tree "combined-ta-la-updating",
        2 CombinedTaLaUpdatingWithImsiAttach "combined TA/LA updating with IMSI attach" tree "combined-ta-la-updating-with-imsi-attach",
        3 PeriodicUpdating "periodic updating" tree "periodic-updating",
        6 DisasterRoamingUpdate "disaster roaming update" tree "disaster-roaming-update",
    }
}
crate::common::enums::values_readable!(UpdateType);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EpsUpdateType (value) "9.9.3.14" octets 1 {
        update_type "EPS update type value": 0 1 3 as UpdateType,
        active "Active flag": 0 4 1,
    }
}
crate::common::field_table::table_ie!(EpsUpdateType, octet, 1..=1, receives 1);

crate::common::from_value!(UpdateType => EpsUpdateType, 3);

oxirush_utils::named_values! {
    /// The result of a tracking area update (TS 24.301 Table 9.9.3.13.1).
    pub enum UpdateResult "TS 24.301 Table 9.9.3.13.1" bits 3 {
        0 TaUpdated "TA updated" tree "ta-updated",
        1 CombinedTaLaUpdated "combined TA/LA updated" tree "combined-ta-la-updated",
        4 TaUpdatedAndIsrActivated "TA updated and ISR activated" tree "ta-updated-and-isr-activated",
        5 CombinedTaLaUpdatedAndIsrActivated "combined TA/LA updated and ISR activated" tree "combined-ta-la-updated-and-isr-activated",
    }
}
crate::common::enums::values_readable!(UpdateResult);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EpsUpdateResult (value) "" octets 1 {
        update_result "UPDATE-RESULT": 0 1 3 as UpdateResult,
    }
}
crate::common::field_table::table_ie!(EpsUpdateResult, octet, 1..=1, receives 1, code);

crate::common::from_value!(UpdateResult => EpsUpdateResult, 3);

// ── Identity and security context ──────────────────────────────────────────

// The identities of an EPS mobile identity and of the mobile identity of
// TS 24.008 are those of oxirush-utils, which the OxiRush crates share, in
// `crate::identity`.
pub(crate) use oxirush_utils::identity::{
    GutiEps, IdentityType, Imei, Imeisv, Imsi, MobileIdentityTypeEps, TypeOf,
};

/// The IMSI of the identity digits `value` of the information element `E`,
/// in its first eight octets at most: a receiver reads the octets of the
/// identity, and not those after them. Its end mark is 1111: the odd/even
/// indication alone says how many digits an IMSI has.
fn receiver_imsi<E: TypeOf<Imsi>>(value: &[u8]) -> Option<Imsi> {
    if !crate::common::of_type(value, E::TYPE.into()) {
        return None;
    }
    crate::common::receiver_identity(value, 8, |octets| Imsi::from_nas_octets::<E>(octets).ok())
}

impl MobileIdentity<'_> {
    /// Creates the identity from an IMSI.
    pub fn from_imsi(imsi: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(Imsi::new(imsi)?.to_nas_octets::<IdentityType>()))
    }

    /// Creates the identity from an IMEI of 15 digits.
    pub fn from_imei(imei: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(Imei::new(imei)?.to_nas_octets::<IdentityType>()))
    }

    /// Creates an IMEI from its first 14 digits: the TAC and the serial number.
    ///
    /// The fifteenth digit is zero, not the Luhn check digit (TS 23.003
    /// §6.2.1).
    pub fn from_imei_tac_snr(tac_snr: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(
            Imei::with_spare_digit(tac_snr)?.to_nas_octets::<IdentityType>(),
        ))
    }

    /// Creates the identity from an IMEISV of 16 digits.
    pub fn from_imeisv(imeisv: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(
            Imeisv::new(imeisv)?.to_nas_octets::<IdentityType>(),
        ))
    }

    /// Creates the identity from a TMSI.
    pub fn from_tmsi(tmsi: u32) -> Self {
        let mut value = vec![0xf4];
        value.extend_from_slice(&tmsi.to_be_bytes());
        Self::new(value)
    }

    /// Creates the "No Identity" value an EMM IDENTITY RESPONSE uses: three
    /// zero octets (TS 24.008 Table 10.5.4).
    pub fn from_no_identity() -> Self {
        Self::new([0; 3])
    }

    /// Returns the type of identity as a number (bits 3-1 of the first octet).
    pub fn identity_type_raw(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x07)
    }

    /// Returns the IMSI.
    pub fn as_imsi(&self) -> Option<Imsi> {
        receiver_imsi::<IdentityType>(&self.value)
    }

    /// Returns the IMEI: 15 digits, of the first eight octets.
    pub fn as_imei(&self) -> Option<Imei> {
        (crate::common::of_type(&self.value, 2)).then_some(())?;
        Imei::from_nas_octets::<IdentityType>(self.value.get(..8)?).ok()
    }

    /// Returns the IMEISV: 16 digits in the first nine octets.
    ///
    /// It ignores the last half octet, which a sender sets to 1111.
    /// [`Self::is_well_formed`] checks it.
    pub fn as_imeisv(&self) -> Option<Imeisv> {
        (crate::common::of_type(&self.value, 3)).then_some(())?;
        let octets = self.value.get(..9)?;
        let (imeisv, _) = Imeisv::from_nas_octets_tolerant::<IdentityType>(octets).ok()?;
        Some(imeisv)
    }

    /// Returns the TMSI. It ignores the octets after it.
    pub fn as_tmsi(&self) -> Option<u32> {
        if self.value.first().copied()? & 0x07 != 0x04 {
            return None;
        }
        Some(u32::from_be_bytes(self.value.get(1..5)?.try_into().ok()?))
    }

    /// Returns whether the UE reported no available identity (type of identity
    /// 000).
    pub fn is_no_identity(&self) -> bool {
        self.identity_type_raw() == Some(0)
    }

    /// Returns whether a sender may send this value: an IMSI, an IMEI whose
    /// last digit is zero, an IMEISV, a TMSI or "no identity".
    pub fn is_well_formed(&self) -> bool {
        let of_type = |kind| crate::common::of_type(&self.value, kind);
        (of_type(1) && Imsi::from_nas_octets::<IdentityType>(&self.value).is_ok())
            || (of_type(2)
                && Imei::from_nas_octets::<IdentityType>(&self.value)
                    .is_ok_and(|imei| imei.as_str().ends_with('0')))
            || (of_type(3) && Imeisv::from_nas_octets::<IdentityType>(&self.value).is_ok())
            || matches!(self.value.as_slice(), [0xf4, _, _, _, _] | [0, 0, 0])
    }
}

impl From<GutiEps> for EpsMobileIdentity<'_> {
    /// Creates the identity from a GUTI.
    fn from(guti: GutiEps) -> Self {
        Self::new(guti.to_nas_octets())
    }
}

impl EpsMobileIdentity<'_> {
    /// Creates the identity from an IMSI.
    pub fn from_imsi(imsi: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(
            Imsi::new(imsi)?.to_nas_octets::<MobileIdentityTypeEps>(),
        ))
    }

    /// Creates the identity from an IMEI of 15 digits.
    pub fn from_imei(imei: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(
            Imei::new(imei)?.to_nas_octets::<MobileIdentityTypeEps>(),
        ))
    }

    /// Creates an IMEI from its first 14 digits: the TAC and the serial number.
    ///
    /// The fifteenth digit is zero, not the Luhn check digit (TS 23.003
    /// §6.2.1).
    pub fn from_imei_tac_snr(tac_snr: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(
            Imei::with_spare_digit(tac_snr)?.to_nas_octets::<MobileIdentityTypeEps>(),
        ))
    }

    /// Returns the IMSI.
    pub fn as_imsi(&self) -> Option<Imsi> {
        receiver_imsi::<MobileIdentityTypeEps>(&self.value)
    }

    /// Returns the IMEI: 15 digits, of the first eight octets.
    pub fn as_imei(&self) -> Option<Imei> {
        let kind = u8::from(MobileIdentityTypeEps::Imei);
        (crate::common::of_type(&self.value, kind)).then_some(())?;
        Imei::from_nas_octets::<MobileIdentityTypeEps>(self.value.get(..8)?).ok()
    }

    /// Returns the GUTI.
    ///
    /// Like a receiver, it ignores the spare and filler bits of the first
    /// octet, and the octets after the eleventh. [`Self::is_well_formed`]
    /// checks them.
    pub fn as_guti(&self) -> Option<GutiEps> {
        let mut octets: [u8; 11] = self.value.get(..11)?.try_into().ok()?;
        (octets[0] & 0x07 == 0x06).then_some(())?;
        octets[0] = 0xf6;
        GutiEps::from_nas_octets(&octets).ok()
    }

    /// Returns the PLMN identity of a GUTI.
    pub fn plmn(&self) -> Option<Plmn> {
        self.as_guti().map(|guti| guti.plmn())
    }

    /// Why a receiver does not read the identity as one of its type, in the
    /// words of oxirush-utils: "invalid guti: expected 11 octets, found 10".
    pub(crate) fn receiver_fault(&self) -> Option<String> {
        let value = &self.value[..];
        let first = *value.first()?;
        let first_of = |length: usize| value.get(..length).unwrap_or(value);
        let fault = match MobileIdentityTypeEps::of(first).ok()? {
            MobileIdentityTypeEps::Imsi => {
                Imsi::from_nas_octets_tolerant::<MobileIdentityTypeEps>(value)
                    .err()?
                    .to_string()
            }
            MobileIdentityTypeEps::Imei => {
                Imei::from_nas_octets::<MobileIdentityTypeEps>(first_of(8))
                    .err()?
                    .to_string()
            }
            MobileIdentityTypeEps::Guti => {
                let mut octets = first_of(11).to_vec();
                octets[0] = 0xf6;
                GutiEps::from_nas_octets(&octets).err()?.to_string()
            }
            _ => return None,
        };
        Some(fault)
    }

    /// Returns the type of the identity, or `None` if it is reserved.
    pub fn identity_type(&self) -> Option<MobileIdentityTypeEps> {
        MobileIdentityTypeEps::of(*self.value.first()?).ok()
    }

    /// Returns the type of identity as a number (bits 3-1 of the first octet).
    pub fn identity_type_raw(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x07)
    }

    /// Returns the odd/even indication (bit 4 of the first octet).
    pub fn is_odd_digits(&self) -> Option<bool> {
        self.value.first().map(|value| value & 0x08 != 0)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "an IMSI, an IMEI with a zero spare digit (TS 23.003 §6.2.1), or an eleven-octet GUTI whose first octet is 0xf6";
    /// Returns whether a sender may send this value: an IMSI, an IMEI whose
    /// last digit is zero, or a GUTI.
    pub fn is_well_formed(&self) -> bool {
        let (imsi, imei) = (
            u8::from(MobileIdentityTypeEps::Imsi),
            u8::from(MobileIdentityTypeEps::Imei),
        );
        let of_type = |kind| crate::common::of_type(&self.value, kind);
        (of_type(imsi) && Imsi::from_nas_octets::<MobileIdentityTypeEps>(&self.value).is_ok())
            || (of_type(imei)
                && Imei::from_nas_octets::<MobileIdentityTypeEps>(&self.value)
                    .is_ok_and(|imei| imei.as_str().ends_with('0')))
            || GutiEps::from_nas_octets(&self.value).is_ok()
    }
}

pub use crate::common::ts24301::KeySetIdentifierValue;
/// Key set identifier value that means no key is available (§9.9.3.21).
pub use crate::common::ts24301::NAS_KSI_NO_KEY_AVAILABLE;

crate::common::ts24301::key_set_identifier_ie!(KeySetIdentifier);

impl Default for KeySetIdentifier {
    /// No key is available, and the security context is native.
    fn default() -> Self {
        Self::new(NAS_KSI_NO_KEY_AVAILABLE)
    }
}

// ── Detach type ──────────────────────────────────────────────────────────────

oxirush_utils::named_values! {
    /// Why a UE detaches (TS 24.301 Table 9.9.3.7.1).
    pub enum UeDetachKind "TS 24.301 Table 9.9.3.7.1" bits 3 others as 3 {
        1 EpsDetach "EPS detach" tree "eps-detach",
        2 ImsiDetach "IMSI detach" tree "imsi-detach",
        3 CombinedEpsImsiDetach "combined EPS IMSI detach" tree "combined-eps-imsi-detach",
    }
}
crate::common::enums::values_readable!(UeDetachKind);

oxirush_utils::named_values! {
    /// Why the network detaches a UE (TS 24.301 Table 9.9.3.7.1).
    pub enum NetworkDetachKind "TS 24.301 Table 9.9.3.7.1" bits 3 others as 2 {
        1 ReattachRequired "reattach required" tree "reattach-required",
        2 ReattachNotRequired "reattach not required" tree "reattach-not-required",
        3 ImsiDetach "IMSI detach" tree "imsi-detach",
    }
}
crate::common::enums::values_readable!(NetworkDetachKind);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl UeDetachType (value) "9.9.3.7" octets 1 {
        ue_detach_kind "Type of detach": 0 1 3 as UeDetachKind,
        switch_off "Switch off": 0 4 1,
    }
}
crate::common::field_table::table_ie!(UeDetachType, octet, 1..=1, receives 1);

crate::common::from_value!(UeDetachKind => UeDetachType, 3);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl NetworkDetachType (value) "9.9.3.7" octets 1 {
        network_detach_kind "Type of detach": 0 1 3 as NetworkDetachKind,
    }
}
crate::common::field_table::table_ie!(NetworkDetachType, octet, 1..=1, receives 1);

crate::common::from_value!(NetworkDetachKind => NetworkDetachType, 3);

// The tracking area identity (TS 24.301 §9.9.3.32) is that of oxirush-utils: a
// PLMN and a TAC of 16 bits.
pub(crate) use oxirush_utils::identity::TaiEps;

/// The TAI of five octets.
fn tai_of(value: &[u8]) -> Option<TaiEps> {
    TaiEps::from_nas_octets(<[u8; 5]>::try_from(value).ok()?).ok()
}

impl From<TaiEps> for TrackingAreaIdentity<'_> {
    /// Creates the IE from a TAI.
    fn from(tai: TaiEps) -> Self {
        Self::new(tai.to_nas_octets())
    }
}

impl TrackingAreaIdentity<'_> {
    /// Returns the TAI, or `None` if the value is not a TAI.
    pub fn tai(&self) -> Option<TaiEps> {
        tai_of(&self.value)
    }
}

pub use crate::common::ts24301::TaiListType;
crate::common::ts24301::tai_list_ie!(TrackingAreaIdentityList, TaiEps, u16, 2);

/// What a PDN address contains (TS 24.301 Table 9.9.4.9.1).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdnAddressValue {
    /// An IPv4 address. It is 0.0.0.0 if the UE gets its address by DHCPv4.
    Ipv4([u8; 4]),
    /// The interface identifier of an IPv6 address.
    Ipv6InterfaceId([u8; 8]),
    /// The interface identifier of an IPv6 address, and an IPv4 address.
    Ipv4v6 {
        /// The interface identifier of the IPv6 address.
        ipv6_interface_id: [u8; 8],
        /// The IPv4 address.
        ipv4: [u8; 4],
    },
    /// No address: the PDN connection is non-IP.
    NonIp,
    /// No address: the PDN connection is Ethernet.
    Ethernet,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum PdnAddressValue { Ipv4([u8; 4]), Ipv6InterfaceId([u8; 8]), Ipv4v6 { ipv6_interface_id, ipv4 }, NonIp, Ethernet });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(PdnAddressValue);

impl PdnAddressValue {
    /// Reads a value as a receiver does: it ignores the spare bits, the spare
    /// octets of the address, and the octets after it (TS 24.007 §11.1.4 and
    /// §11.4.2).
    pub fn from_bytes(value: &[u8]) -> Option<Self> {
        let (&kind, data) = value.split_first()?;
        let octets = |length: usize| data.get(..length);
        match kind & 0x07 {
            1 => Some(Self::Ipv4(octets(4)?.try_into().ok()?)),
            2 => Some(Self::Ipv6InterfaceId(octets(8)?.try_into().ok()?)),
            3 => Some(Self::Ipv4v6 {
                ipv6_interface_id: octets(8)?.try_into().ok()?,
                ipv4: data.get(8..12)?.try_into().ok()?,
            }),
            5 => octets(4).map(|_| Self::NonIp),
            6 => octets(4).map(|_| Self::Ethernet),
            _ => None,
        }
    }

    /// Reads a value as a sender must encode it: the exact length, with zero
    /// spare bits and octets.
    pub fn from_bytes_strict(value: &[u8]) -> Option<Self> {
        let (&kind, data) = value.split_first()?;
        if kind & 0xf8 != 0 {
            return None;
        }
        match (kind, data) {
            (1, [a, b, c, d]) => Some(Self::Ipv4([*a, *b, *c, *d])),
            (2, [a, b, c, d, e, f, g, h]) => {
                Some(Self::Ipv6InterfaceId([*a, *b, *c, *d, *e, *f, *g, *h]))
            }
            (3, [a, b, c, d, e, f, g, h, i, j, k, l]) => Some(Self::Ipv4v6 {
                ipv6_interface_id: [*a, *b, *c, *d, *e, *f, *g, *h],
                ipv4: [*i, *j, *k, *l],
            }),
            (5, [0, 0, 0, 0]) => Some(Self::NonIp),
            (6, [0, 0, 0, 0]) => Some(Self::Ethernet),
            _ => None,
        }
    }

    /// Returns the octets of the value.
    pub fn to_bytes(self) -> Vec<u8> {
        match self {
            Self::Ipv4(addr) => [vec![1], addr.to_vec()].concat(),
            Self::Ipv6InterfaceId(id) => [vec![2], id.to_vec()].concat(),
            Self::Ipv4v6 {
                ipv6_interface_id,
                ipv4,
            } => [vec![3], ipv6_interface_id.to_vec(), ipv4.to_vec()].concat(),
            Self::NonIp => vec![5, 0, 0, 0, 0],
            Self::Ethernet => vec![6, 0, 0, 0, 0],
        }
    }
}

impl From<PdnAddressValue> for PdnAddress<'_> {
    /// Creates the IE from an address.
    fn from(address: PdnAddressValue) -> Self {
        Self::new(address.to_bytes())
    }
}

impl PdnAddress<'_> {
    /// Creates an IPv4 PDN address.
    pub fn from_ipv4(address: impl Into<Ipv4Addr>) -> Self {
        Self::from(PdnAddressValue::Ipv4(address.into().octets()))
    }

    /// Creates an IPv6 PDN address from an interface identifier.
    pub fn from_ipv6_iid(iid: [u8; 8]) -> Self {
        Self::from(PdnAddressValue::Ipv6InterfaceId(iid))
    }

    /// Creates an IPv4v6 PDN address from an interface identifier and an IPv4
    /// address.
    pub fn from_ipv4v6(iid: [u8; 8], ipv4: impl Into<Ipv4Addr>) -> Self {
        Self::from(PdnAddressValue::Ipv4v6 {
            ipv6_interface_id: iid,
            ipv4: ipv4.into().octets(),
        })
    }

    /// Returns the address as a receiver reads it: see
    /// [`PdnAddressValue::from_bytes`].
    pub fn pdn_address(&self) -> Option<PdnAddressValue> {
        PdnAddressValue::from_bytes(&self.value)
    }

    /// Returns the PDN type as a number (octet 3, bits 3-1).
    pub fn pdn_type_raw(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x07)
    }

    /// Returns the IPv4 address of an IPv4 or IPv4v6 PDN address.
    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        match self.pdn_address()? {
            PdnAddressValue::Ipv4(ipv4) | PdnAddressValue::Ipv4v6 { ipv4, .. } => Some(ipv4.into()),
            _ => None,
        }
    }

    /// Returns the IPv6 interface identifier of an IPv6 or IPv4v6 PDN address.
    pub fn ipv6_interface_id(&self) -> Option<[u8; 8]> {
        match self.pdn_address()? {
            PdnAddressValue::Ipv6InterfaceId(id)
            | PdnAddressValue::Ipv4v6 {
                ipv6_interface_id: id,
                ..
            } => Some(id),
            _ => None,
        }
    }

    /// Returns whether the IPv4 address is 0.0.0.0, meaning it is obtained by
    /// DHCPv4.
    pub fn uses_dhcpv4(&self) -> bool {
        self.ipv4() == Some(Ipv4Addr::UNSPECIFIED)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "an exactly sized value with spare bits and octets clear";
    /// Returns whether a sender may send this value: an exactly sized value
    /// with spare bits and octets clear.
    pub fn is_well_formed(&self) -> bool {
        PdnAddressValue::from_bytes_strict(&self.value).is_some()
    }
}

/// APN aggregate maximum bit rates (§9.9.4.2), in coded octets.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApnAmbr {
    /// The code of the downlink (octet 3).
    pub downlink: u8,
    /// The code of the uplink (octet 4).
    pub uplink: u8,
    /// The extended codes of the downlink and of the uplink (octets 5 and 6).
    pub extension: Option<[u8; 2]>,
    /// The second extended codes of the downlink and of the uplink (octets 7
    /// and 8).
    pub extension2: Option<[u8; 2]>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ApnAmbr { downlink, uplink, extension, extension2 });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ApnAmbr);

impl ApnAmbr {
    /// Creates the value from its members.
    pub fn new(
        downlink: u8,
        uplink: u8,
        extension: Option<[u8; 2]>,
        extension2: Option<[u8; 2]>,
    ) -> Self {
        Self {
            downlink,
            uplink,
            extension,
            extension2,
        }
    }
}

fn apn_ambr_kbps(base: u8, extended: Option<u8>, extended2: Option<u8>) -> Option<u64> {
    use crate::common::ts24301::{eps_bit_rate_kbps, eps_extended_bit_rate_kbps};
    let low = match extended.and_then(eps_extended_bit_rate_kbps) {
        Some(kbps) => kbps,
        None => eps_bit_rate_kbps(base)?,
    };
    // Extended-2 value 11111111 is interpreted as 00000000.
    Some(match extended2 {
        Some(high @ 1..=0xfe) => u64::from(high) * 256_000 + low,
        _ => low,
    })
}

/// Octets 3, 5, and 7 of one APN-AMBR direction. Above 8640 kbps octet 3
/// is 11111110, so an extended-2 rate adds 8640 kbps (octet 5 unused) or an
/// octet 5 rate to its multiple of 256 Mbps (Table 9.9.4.2.1).
fn apn_ambr_octets(kbps: u64) -> Option<(u8, u8, u8)> {
    use crate::common::ts24301::{eps_bit_rate_octets, eps_extended_bit_rate_octet};
    if let Some((base, extended)) = eps_bit_rate_octets(kbps) {
        return Some((base, extended, 0));
    }
    (1..=0xfe_u8).find_map(|high| {
        let low = kbps.checked_sub(u64::from(high) * 256_000)?;
        let extended = if low == 8_640 {
            0
        } else {
            eps_extended_bit_rate_octet(low)?
        };
        Some((0xfe, extended, high))
    })
}

impl ApnAmbr {
    /// Decodes the octets as a receiver does. It ignores octets after the
    /// defined ones, and returns `None` for a reserved zero rate without its
    /// extended octet.
    pub fn from_bytes(value: &[u8]) -> Option<Self> {
        let [downlink, uplink] = *value.get(..2)? else {
            return None;
        };
        let pair =
            |start: usize| -> Option<[u8; 2]> { value.get(start..start + 2)?.try_into().ok() };
        let extension = pair(2);
        let reserved =
            |base: u8, index: usize| base == 0 && extension.is_none_or(|octets| octets[index] == 0);
        if reserved(downlink, 0) || reserved(uplink, 1) {
            return None;
        }
        Some(Self {
            downlink,
            uplink,
            extension,
            extension2: extension.and(pair(4)),
        })
    }

    /// Reads a value as a sender must encode it: 2, 4 or 6 octets.
    pub fn from_bytes_strict(value: &[u8]) -> Option<Self> {
        matches!(value.len(), 2 | 4 | 6).then(|| Self::from_bytes(value))?
    }

    /// Returns the octets of the value.
    pub fn to_bytes(self) -> core::result::Result<Vec<u8>, ValueError> {
        within("downlink", self.downlink, 1, u8::MAX)?;
        within("uplink", self.uplink, 1, u8::MAX)?;
        if self.extension2.is_some() && self.extension.is_none() {
            return Err(ValueError::combination("extension2", "`extension` with it"));
        }
        let mut value = vec![self.downlink, self.uplink];
        if let Some(extension) = self.extension {
            value.extend_from_slice(&extension);
        }
        if let Some(extension2) = self.extension2 {
            value.extend_from_slice(&extension2);
        }
        Ok(value)
    }

    /// Returns the downlink APN-AMBR in kbps (Table 9.9.4.2.1).
    pub fn downlink_kbps(self) -> Option<u64> {
        apn_ambr_kbps(
            self.downlink,
            self.extension.map(|octets| octets[0]),
            self.extension2.map(|octets| octets[0]),
        )
    }

    /// Returns the uplink APN-AMBR in kbps (Table 9.9.4.2.1).
    pub fn uplink_kbps(self) -> Option<u64> {
        apn_ambr_kbps(
            self.uplink,
            self.extension.map(|octets| octets[1]),
            self.extension2.map(|octets| octets[1]),
        )
    }

    /// Returns the shortest exact encoding of rates up to 65280 Mbps.
    pub fn from_kbps(rates: Rates) -> core::result::Result<Self, ValueError> {
        let exact = "a rate that the IE codes exactly, up to 65280 Mbps";
        let octets =
            |member, kbps| apn_ambr_octets(kbps).ok_or(ValueError::value(member, kbps, exact));
        let (dl, dl_extended, dl_extended2) = octets("dl-kbps", rates.downlink)?;
        let (ul, ul_extended, ul_extended2) = octets("ul-kbps", rates.uplink)?;
        let extended2 = dl_extended2 != 0 || ul_extended2 != 0;
        let extended = extended2 || dl_extended != 0 || ul_extended != 0;
        Ok(Self {
            downlink: dl,
            uplink: ul,
            extension: extended.then_some([dl_extended, ul_extended]),
            extension2: extended2.then_some([dl_extended2, ul_extended2]),
        })
    }
}

impl ApnAggregateMaximumBitRate<'_> {
    /// Creates the IE from the codes of the rates.
    pub fn from_ambr(ambr: ApnAmbr) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(ambr.to_bytes()?))
    }

    /// Returns the codes of the rates.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn ambr(&self) -> crate::common::Result<ApnAmbr> {
        crate::common::whole(
            self.parsed_ambr(),
            "APN-AMBR",
            "a rate for each direction",
            &self.value,
        )
    }

    pub(crate) fn parsed_ambr(&self) -> Option<ApnAmbr> {
        ApnAmbr::from_bytes(&self.value)
    }

    /// Returns the rates.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn parse(&self) -> crate::common::Result<Rates> {
        crate::common::whole(
            self.parsed(),
            "APN-AMBR",
            "a rate for each direction",
            &self.value,
        )
    }

    pub(crate) fn parsed(&self) -> Option<Rates> {
        let ambr = self.parsed_ambr()?;
        Some(Rates {
            uplink: ambr.uplink_kbps()?,
            downlink: ambr.downlink_kbps()?,
        })
    }

    /// Returns the downlink rate in kbps.
    pub fn downlink_kbps(&self) -> Option<u64> {
        self.parsed_ambr()?.downlink_kbps()
    }

    /// Returns the uplink rate in kbps.
    pub fn uplink_kbps(&self) -> Option<u64> {
        self.parsed_ambr()?.uplink_kbps()
    }

    /// Returns the shortest exact encoding of rates up to 65280 Mbps.
    ///
    /// ```
    /// use oxirush_nas::identity::Rates;
    /// use oxirush_nas::nas_eps::ApnAggregateMaximumBitRate;
    ///
    /// // 100 Mbps up, 200 Mbps down
    /// let rates = Rates { uplink: 100_000, downlink: 200_000 };
    /// let ambr = ApnAggregateMaximumBitRate::from_kbps(rates)?;
    /// assert_eq!(ambr.parse(), Ok(rates));
    /// # Ok::<(), oxirush_nas::Error>(())
    /// ```
    pub fn from_kbps(rates: Rates) -> core::result::Result<Self, ValueError> {
        Self::from_ambr(ApnAmbr::from_kbps(rates)?)
    }

    /// Returns the rates together with those of the extended APN-AMBR IE. An
    /// extended rate counts only above 65,280 Mbps (§9.9.4.29).
    pub fn effective_kbps(
        &self,
        extended: Option<&ExtendedApnAggregateMaximumBitRate>,
    ) -> crate::common::Result<Rates> {
        let mut value = self.parse()?;
        if let Some(extended) = extended.and_then(ExtendedApnAggregateMaximumBitRate::parsed_ambr) {
            let limit = 65_280_000;
            if let Some(dl) = extended.downlink_kbps().filter(|&kbps| kbps > limit) {
                value.downlink = dl;
            }
            if let Some(ul) = extended.uplink_kbps().filter(|&kbps| kbps > limit) {
                value.uplink = ul;
            }
        }
        Ok(value)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "downlink and uplink rates that are not zero, with extensions within their ranges and only after a rate of 0xfe (TS 24.301 §9.9.4.2)";
    /// Returns whether a sender may send this value (§9.9.4.2): 2, 4 or 6
    /// octets with defined values. The octet of a rate is 11111110 if its
    /// extended octet is used.
    pub fn is_well_formed(&self) -> bool {
        let Some(ambr) = ApnAmbr::from_bytes_strict(&self.value) else {
            return false;
        };
        let [extension, extension2] =
            [ambr.extension, ambr.extension2].map(Option::unwrap_or_default);
        [ambr.downlink, ambr.uplink]
            .into_iter()
            .enumerate()
            .all(|(index, base)| {
                base != 0
                    && extension[index] <= 0xfa
                    && extension2[index] <= 0xfe
                    && (extension[index] == 0 && extension2[index] == 0 || base == 0xfe)
            })
    }
}

/// Extended APN aggregate maximum bit rate (§9.9.4.29).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedApnAmbr {
    /// The unit of the downlink (octet 3).
    pub dl_unit: u8,
    /// The number of units of the downlink (octets 4 and 5).
    pub dl_value: u16,
    /// The unit of the uplink (octet 6).
    pub ul_unit: u8,
    /// The number of units of the uplink (octets 7 and 8).
    pub ul_value: u16,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ExtendedApnAmbr { dl_unit, dl_value, ul_unit, ul_value });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ExtendedApnAmbr);

impl ExtendedApnAmbr {
    /// Decodes the first six octets. It ignores the others.
    pub fn from_bytes(value: &[u8]) -> Option<Self> {
        let value = value.get(..6)?;
        Some(Self {
            dl_unit: value[0],
            dl_value: u16::from_be_bytes([value[1], value[2]]),
            ul_unit: value[3],
            ul_value: u16::from_be_bytes([value[4], value[5]]),
        })
    }

    /// Returns the six octets of the value.
    pub fn to_bytes(self) -> [u8; 6] {
        let [dl_high, dl_low] = self.dl_value.to_be_bytes();
        let [ul_high, ul_low] = self.ul_value.to_be_bytes();
        [self.dl_unit, dl_high, dl_low, self.ul_unit, ul_high, ul_low]
    }

    /// Returns the downlink rate in kbps. The unused units 0 to 2 are 4 Mbps.
    pub fn downlink_kbps(self) -> Option<u64> {
        u64::from(self.dl_value).checked_mul(crate::common::ts24301::extended_apn_ambr_unit_kbps(
            self.dl_unit,
        ))
    }

    /// Returns the uplink rate in kbps. The unused units 0 to 2 are 4 Mbps.
    pub fn uplink_kbps(self) -> Option<u64> {
        u64::from(self.ul_value).checked_mul(crate::common::ts24301::extended_apn_ambr_unit_kbps(
            self.ul_unit,
        ))
    }

    /// Returns the smallest exact encoding using units 4 Mbps (3) to 256 Pbps
    /// (0x15).
    pub fn from_kbps(rates: Rates) -> core::result::Result<Self, ValueError> {
        use crate::common::ts24301::{eps_extended_unit_value, extended_apn_ambr_unit_kbps};
        let exact = "up to 65535 times a unit from 4 Mbps to 256 Pbps";
        let coded = |member, kbps| {
            eps_extended_unit_value(kbps, 3..=0x15, extended_apn_ambr_unit_kbps)
                .ok_or(ValueError::value(member, kbps, exact))
        };
        let (dl_unit, dl_value) = coded("dl-kbps", rates.downlink)?;
        let (ul_unit, ul_value) = coded("ul-kbps", rates.uplink)?;
        Ok(Self {
            dl_unit,
            dl_value,
            ul_unit,
            ul_value,
        })
    }
}

impl From<ExtendedApnAmbr> for ExtendedApnAggregateMaximumBitRate<'_> {
    /// Creates the IE from units and numbers of units.
    fn from(ambr: ExtendedApnAmbr) -> Self {
        Self::new(ambr.to_bytes())
    }
}

impl ExtendedApnAggregateMaximumBitRate<'_> {
    /// Returns the units and the numbers of units.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn ambr(&self) -> crate::common::Result<ExtendedApnAmbr> {
        crate::common::whole(
            self.parsed_ambr(),
            "extended APN-AMBR",
            "at least 6 octets",
            &self.value,
        )
    }

    pub(crate) fn parsed_ambr(&self) -> Option<ExtendedApnAmbr> {
        ExtendedApnAmbr::from_bytes(&self.value)
    }

    /// Returns the downlink rate in kbps.
    pub fn downlink_kbps(&self) -> Option<u64> {
        self.parsed_ambr()?.downlink_kbps()
    }

    /// Returns the uplink rate in kbps.
    pub fn uplink_kbps(&self) -> Option<u64> {
        self.parsed_ambr()?.uplink_kbps()
    }

    /// Returns the smallest exact encoding of both rates.
    pub fn from_kbps(rates: Rates) -> core::result::Result<Self, ValueError> {
        Ok(Self::from(ExtendedApnAmbr::from_kbps(rates)?))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "six octets using defined units (3 or above)";
    /// Returns whether a sender may send this value: six octets using defined
    /// units (3 or above).
    pub fn is_well_formed(&self) -> bool {
        matches!(self.parsed_ambr(), Some(ambr) if self.value.len() == 6 && ambr.dl_unit >= 3 && ambr.ul_unit >= 3)
    }
}

/// A bit rate of the EPS QoS (Table 9.9.4.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EpsBitRate {
    /// A rate in kbps.
    Kbps(u64),
    /// The code 0: from a UE, the subscribed rate. From the network, it is
    /// reserved.
    SubscribedOrReserved,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum EpsBitRate {
        Kbps(u64),
        SubscribedOrReserved,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(EpsBitRate);

/// The codes of an EPS QoS (§9.9.4.3): the QCI, and up to three groups of four
/// rates.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EpsQos {
    /// The QoS class identifier (QCI).
    pub qci: u8,
    /// The codes of the rates: UL-MBR, DL-MBR, UL-GBR and DL-GBR.
    pub bit_rates: Option<[u8; 4]>,
    /// The extended codes, in the same order.
    pub extension: Option<[u8; 4]>,
    /// The second extended codes, in the same order.
    pub extension2: Option<[u8; 4]>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct EpsQos { qci, bit_rates, extension, extension2 });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(EpsQos);

impl EpsQos {
    /// Creates the QoS of a bearer from its QCI, without rates.
    ///
    /// For a GBR bearer, add the bit rates. A rate that you do not set is 0 kbps.
    ///
    /// ```
    /// use oxirush_nas::identity::Rates;
    /// use oxirush_nas::nas_eps::{EpsQos, EpsQualityOfService};
    ///
    /// // A default bearer
    /// let internet = EpsQualityOfService::from_qos(EpsQos::new(9))?;
    /// assert_eq!(*internet.value, [9]);
    ///
    /// // A bearer for voice, with a guaranteed bit rate
    /// let maximum = Rates { uplink: 128, downlink: 128 };
    /// let guaranteed = Rates { uplink: 64, downlink: 64 };
    /// let voice = EpsQos::new(1)
    ///     .with_maximum_bitrates(maximum)?
    ///     .with_guaranteed_bitrates(guaranteed)?;
    /// assert_eq!(*EpsQualityOfService::from_qos(voice)?.value, [1, 0x48, 0x48, 0x40, 0x40]);
    /// # Ok::<(), oxirush_nas::ValueError>(())
    /// ```
    pub fn new(qci: u8) -> Self {
        Self {
            qci,
            bit_rates: None,
            extension: None,
            extension2: None,
        }
    }

    /// Returns whether a network may send this QCI: a standard or an
    /// operator-specific one (§9.9.4.3).
    pub fn qci_is_network_valid(&self) -> bool {
        matches!(self.qci, 1..=10 | 65..=67 | 69..=76 | 79..=80 | 82..=85 | 128..=254)
    }

    /// Returns whether the QCI is a standardized GBR QCI (TS 23.203 Table
    /// 6.1.7).
    pub fn is_gbr(&self) -> bool {
        matches!(self.qci, 1..=4 | 65..=67 | 71..=76 | 82..=85)
    }

    /// Parses as a receiver: groups beyond the third and a trailing partial
    /// group are ignored.
    pub fn from_bytes(value: &[u8]) -> Option<Self> {
        let (&qci, rest) = value.split_first()?;
        let group = |index: usize| -> Option<[u8; 4]> {
            rest.get(index * 4..index * 4 + 4)?.try_into().ok()
        };
        let bit_rates = group(0);
        let extension = bit_rates.and(group(1));
        Some(Self {
            qci,
            bit_rates,
            extension,
            extension2: extension.and(group(2)),
        })
    }

    /// Parses the octet lengths a sender may use: 1, 5, 9, or 13.
    pub fn from_bytes_strict(value: &[u8]) -> Option<Self> {
        matches!(value.len(), 1 | 5 | 9 | 13).then(|| Self::from_bytes(value))?
    }

    /// Returns the octets of the value.
    pub fn to_bytes(self) -> core::result::Result<Vec<u8>, ValueError> {
        if self.extension.is_some() && self.bit_rates.is_none() {
            return Err(ValueError::combination("extension", "`bit-rates` with it"));
        }
        if self.extension2.is_some() && self.extension.is_none() {
            return Err(ValueError::combination("extension2", "`extension` with it"));
        }
        let mut value = vec![self.qci];
        for group in [self.bit_rates, self.extension, self.extension2]
            .into_iter()
            .flatten()
        {
            value.extend_from_slice(&group);
        }
        Ok(value)
    }

    fn bit_rate(&self, index: usize) -> Option<EpsBitRate> {
        use crate::common::ts24301::{
            eps_bit_rate_kbps, eps_extended_bit_rate_kbps, eps_qos_extended2_bit_rate_kbps,
        };
        let base = self.bit_rates?[index];
        if let Some(kbps) = self
            .extension2
            .and_then(|group| eps_qos_extended2_bit_rate_kbps(group[index]))
        {
            return Some(EpsBitRate::Kbps(kbps));
        }
        if let Some(kbps) = self
            .extension
            .and_then(|group| eps_extended_bit_rate_kbps(group[index]))
        {
            return Some(EpsBitRate::Kbps(kbps));
        }
        Some(eps_bit_rate_kbps(base).map_or(EpsBitRate::SubscribedOrReserved, EpsBitRate::Kbps))
    }

    /// Returns the maximum bit rate for uplink, if the bit rate group is
    /// present.
    pub fn mbr_ul(&self) -> Option<EpsBitRate> {
        self.bit_rate(0)
    }

    /// Returns the maximum bit rate for downlink, if the bit rate group is
    /// present.
    pub fn mbr_dl(&self) -> Option<EpsBitRate> {
        self.bit_rate(1)
    }

    /// Returns the guaranteed bit rate for uplink, if the bit rate group is
    /// present.
    pub fn gbr_ul(&self) -> Option<EpsBitRate> {
        self.bit_rate(2)
    }

    /// Returns the guaranteed bit rate for downlink, if the bit rate group is
    /// present.
    pub fn gbr_dl(&self) -> Option<EpsBitRate> {
        self.bit_rate(3)
    }

    /// Sets the maximum bit rates of a GBR bearer.
    ///
    /// # Errors
    ///
    /// The IE cannot code a rate exactly. The highest is 10 Gbps.
    pub fn with_maximum_bitrates(self, rates: Rates) -> core::result::Result<Self, ValueError> {
        self.with_rates([0, 1], ["mbr-ul-kbps", "mbr-dl-kbps"], rates)
    }

    /// Sets the guaranteed bit rates of a GBR bearer.
    ///
    /// # Errors
    ///
    /// The IE cannot code a rate exactly. The highest is 10 Gbps.
    pub fn with_guaranteed_bitrates(self, rates: Rates) -> core::result::Result<Self, ValueError> {
        self.with_rates([2, 3], ["gbr-ul-kbps", "gbr-dl-kbps"], rates)
    }

    /// Sets the rates at `places`, in as few octets as all the rates need.
    fn with_rates(
        mut self,
        places: [usize; 2],
        members: [&'static str; 2],
        rates: Rates,
    ) -> core::result::Result<Self, ValueError> {
        use crate::common::ts24301::{eps_bit_rate_octets, eps_qos_extended2_bit_rate_octet};
        // A rate that is not set yet is 0 kbps
        let mut base = self.bit_rates.unwrap_or([0xff; 4]);
        let mut extended = self.extension.unwrap_or_default();
        let mut extended2 = self.extension2.unwrap_or_default();
        for ((at, member), kbps) in places
            .into_iter()
            .zip(members)
            .zip([rates.uplink, rates.downlink])
        {
            (base[at], extended[at], extended2[at]) = match eps_bit_rate_octets(kbps) {
                Some((low, high)) => (low, high, 0),
                None => {
                    let exact = "a rate that the IE codes exactly, up to 10 Gbps";
                    let second = eps_qos_extended2_bit_rate_octet(kbps)
                        .ok_or(ValueError::value(member, kbps, exact))?;
                    (0xfe, 0xfa, second)
                }
            };
        }
        self.bit_rates = Some(base);
        self.extension = (extended != [0; 4]).then_some(extended);
        self.extension2 = (extended2 != [0; 4]).then_some(extended2);
        Ok(self)
    }
}

impl EpsQualityOfService<'_> {
    /// Creates the IE from the codes of an EPS QoS.
    pub fn from_qos(qos: EpsQos) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(qos.to_bytes()?))
    }

    /// Returns the codes of the EPS QoS.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn qos(&self) -> crate::common::Result<EpsQos> {
        crate::common::whole(self.parsed(), "EPS QoS", "at least 1 octet", &self.value)
    }

    pub(crate) fn parsed(&self) -> Option<EpsQos> {
        EpsQos::from_bytes(&self.value)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "bit rates with extensions within their ranges, an extension only after a rate of 0xfe and an extension 2 only after an extension of 0xfa (TS 24.301 §9.9.4.3)";
    /// Returns whether a sender may send this value (§9.9.4.3): 1, 5, 9 or 13
    /// octets with defined values. The octet of a rate is 11111110 if its
    /// extended octet is used, and that is 11111010 if its second one is.
    pub fn is_well_formed(&self) -> bool {
        let Some(qos) = EpsQos::from_bytes_strict(&self.value) else {
            return false;
        };
        let [base, extension, extension2] =
            [qos.bit_rates, qos.extension, qos.extension2].map(Option::unwrap_or_default);
        (0..4).all(|index| {
            extension[index] <= 0xfa
                && extension2[index] <= 0xf6
                && (extension[index] == 0 || base[index] == 0xfe)
                && (extension2[index] == 0 || extension[index] == 0xfa)
        })
    }

    /// Returns whether both maximum bit rates are zero. A receiver treats this
    /// as an error of syntax (§9.9.4.3).
    pub fn has_zero_maximum_bit_rates(&self) -> bool {
        self.parsed().is_some_and(|qos| {
            qos.mbr_ul() == Some(EpsBitRate::Kbps(0)) && qos.mbr_dl() == Some(EpsBitRate::Kbps(0))
        })
    }
}

/// Quality of service of TS 24.008 §10.5.6.5, in the negotiated QoS and the new
/// QoS (§9.9.4.12).
impl QualityOfService<'_> {
    fn octet(&self, ie_octet: usize) -> Option<u8> {
        self.value.get(ie_octet - 3).copied()
    }

    /// Returns the delay class, or `None` for 0 and 7. A receiver reads 5 and 6
    /// as 4, best effort.
    pub fn delay_class(&self) -> Option<u8> {
        match (self.octet(3)? >> 3) & 0x07 {
            class @ 1..=4 => Some(class),
            5 | 6 => Some(4),
            _ => None,
        }
    }

    /// Returns the reliability class, or `None` for 0 and 7. A receiver reads 1
    /// as 2, and 6 as 3.
    pub fn reliability_class(&self) -> Option<u8> {
        match self.octet(3)? & 0x07 {
            1 => Some(2),
            class @ 2..=5 => Some(class),
            6 => Some(3),
            _ => None,
        }
    }

    /// Returns the peak throughput class, or `None` for 0 and 15. A receiver
    /// reads an undefined code as 1, up to 1000 octets per second.
    pub fn peak_throughput(&self) -> Option<u8> {
        match self.octet(4)? >> 4 {
            class @ 1..=9 => Some(class),
            10..=14 => Some(1),
            _ => None,
        }
    }

    /// Returns the precedence class, or `None` for 0 and 7. A receiver reads 4
    /// to 6 as 2, normal priority.
    pub fn precedence_class(&self) -> Option<u8> {
        match self.octet(4)? & 0x07 {
            class @ 1..=3 => Some(class),
            4..=6 => Some(2),
            _ => None,
        }
    }

    /// Returns the mean throughput class, or `None` for 0 and 30. A receiver
    /// reads an undefined code as 31, best effort.
    pub fn mean_throughput(&self) -> Option<u8> {
        match self.octet(5)? & 0x1f {
            class @ (1..=18 | 31) => Some(class),
            19..=29 => Some(31),
            _ => None,
        }
    }

    /// Returns the traffic class (octet 6, bits 8-6).
    pub fn traffic_class_raw(&self) -> Option<u8> {
        self.octet(6).map(|octet| octet >> 5)
    }

    /// Returns the delivery order (octet 6, bits 5-4).
    pub fn delivery_order_raw(&self) -> Option<u8> {
        self.octet(6).map(|octet| (octet >> 3) & 0x03)
    }

    /// Returns the delivery of erroneous SDUs (octet 6, bits 3-1).
    pub fn delivery_of_erroneous_sdu_raw(&self) -> Option<u8> {
        self.octet(6).map(|octet| octet & 0x07)
    }

    /// Returns the maximum SDU size code (octet 7).
    pub fn maximum_sdu_size_raw(&self) -> Option<u8> {
        self.octet(7)
    }

    /// Returns the residual BER (octet 10, bits 8-5).
    pub fn residual_ber_raw(&self) -> Option<u8> {
        self.octet(10).map(|octet| octet >> 4)
    }

    /// Returns the SDU error ratio (octet 10, bits 4-1).
    pub fn sdu_error_ratio_raw(&self) -> Option<u8> {
        self.octet(10).map(|octet| octet & 0x0f)
    }

    /// Returns the transfer delay code (octet 11, bits 8-3).
    pub fn transfer_delay_raw(&self) -> Option<u8> {
        self.octet(11).map(|octet| octet >> 2)
    }

    /// Returns the traffic handling priority (octet 11, bits 2-1).
    pub fn traffic_handling_priority_raw(&self) -> Option<u8> {
        self.octet(11).map(|octet| octet & 0x03)
    }

    /// Returns the signalling indication (octet 14, bit 5).
    pub fn signalling_indication(&self) -> Option<bool> {
        self.octet(14).map(|octet| octet & 0x10 != 0)
    }

    /// Returns the source statistics descriptor (octet 14, bits 4-1).
    pub fn source_statistics_descriptor_raw(&self) -> Option<u8> {
        self.octet(14).map(|octet| octet & 0x0f)
    }

    fn bit_rate_kbps(&self, base: usize, extended: usize, extended2: usize) -> Option<EpsBitRate> {
        use crate::common::ts24301::{
            eps_bit_rate_kbps, eps_extended_bit_rate_kbps, eps_qos_extended2_bit_rate_kbps,
        };
        let octet = self.octet(base)?;
        if let Some(kbps) = self
            .octet(extended2)
            .and_then(eps_qos_extended2_bit_rate_kbps)
        {
            return Some(EpsBitRate::Kbps(kbps));
        }
        if let Some(kbps) = self.octet(extended).and_then(eps_extended_bit_rate_kbps) {
            return Some(EpsBitRate::Kbps(kbps));
        }
        Some(eps_bit_rate_kbps(octet).map_or(EpsBitRate::SubscribedOrReserved, EpsBitRate::Kbps))
    }

    /// Returns the maximum bit rate for uplink (octets 8, 17, 21).
    pub fn mbr_ul(&self) -> Option<EpsBitRate> {
        self.bit_rate_kbps(8, 17, 21)
    }

    /// Returns the maximum bit rate for downlink (octets 9, 15, 19).
    pub fn mbr_dl(&self) -> Option<EpsBitRate> {
        self.bit_rate_kbps(9, 15, 19)
    }

    /// Returns the guaranteed bit rate for uplink (octets 12, 18, 22).
    pub fn gbr_ul(&self) -> Option<EpsBitRate> {
        self.bit_rate_kbps(12, 18, 22)
    }

    /// Returns the guaranteed bit rate for downlink (octets 13, 16, 20).
    pub fn gbr_dl(&self) -> Option<EpsBitRate> {
        self.bit_rate_kbps(13, 16, 20)
    }

    /// Returns whether a receiver accepts the length of this value (TS 24.008
    /// §10.5.6.5).
    pub fn receiver_syntax_is_valid(&self) -> bool {
        matches!(self.value.len(), 3 | 11 | 12 | 14 | 16 | 18 | 20)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "12 to 20 value octets in the specified pairs, with every network-assigned field using a defined code (TS 24.008 Table 10.5.156)";
    /// Returns whether a sender may send this value: 12 to 20 octets with
    /// defined codes. Extended octets come in pairs (TS 24.008 table 10.5.156).
    pub fn is_well_formed(&self) -> bool {
        if !matches!(self.value.len(), 12 | 14 | 16 | 18 | 20) {
            return false;
        }

        let value = &self.value;
        let mandatory_fields_are_defined = value[0] & 0xc0 == 0
            && matches!((value[0] >> 3) & 0x07, 1..=4)
            && matches!(value[0] & 0x07, 2..=5)
            && matches!(value[1] >> 4, 1..=9)
            && value[1] & 0x08 == 0
            && matches!(value[1] & 0x07, 1..=3)
            && value[2] & 0xe0 == 0
            && matches!(value[2] & 0x1f, 1..=18 | 31)
            && matches!(value[3] >> 5, 1..=4)
            && matches!((value[3] >> 3) & 0x03, 1..=2)
            && matches!(value[3] & 0x07, 1..=3)
            && matches!(value[4], 1..=0x99)
            && value[5] != 0
            && value[6] != 0
            && matches!(value[7] >> 4, 1..=9)
            && matches!(value[7] & 0x0f, 1..=7)
            && matches!(value[8] >> 2, 1..=62)
            && matches!(value[8] & 0x03, 1..=3)
            && value[9] != 0
            && value[10] != 0
            && value[11] & !0x10 == 0;
        if !mandatory_fields_are_defined {
            return false;
        }

        let extension_is_defined = |index: usize, base: usize| {
            value[index] <= 0xfa && (value[index] == 0 || value[base] == 0xfe)
        };
        let extension2_is_defined = |index: usize, extension: usize| {
            value[index] <= 0xf6 && (value[index] == 0 || value[extension] == 0xfa)
        };

        (value.len() < 14 || (extension_is_defined(12, 6) && extension_is_defined(13, 10)))
            && (value.len() < 16 || (extension_is_defined(14, 5) && extension_is_defined(15, 9)))
            && (value.len() < 18
                || (extension2_is_defined(16, 12) && extension2_is_defined(17, 13)))
            && (value.len() < 20
                || (extension2_is_defined(18, 14) && extension2_is_defined(19, 15)))
    }
}

/// The rates above 10 Gbps of an EPS QoS (§9.9.4.30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedEpsQos {
    /// The unit of the maximum bit rates (octet 3).
    pub mbr_unit: u8,
    /// The maximum bit rate of the uplink, in units (octets 4 and 5).
    pub mbr_ul: u16,
    /// The maximum bit rate of the downlink, in units (octets 6 and 7).
    pub mbr_dl: u16,
    /// The unit of the guaranteed bit rates (octet 8).
    pub gbr_unit: u8,
    /// The guaranteed bit rate of the uplink, in units (octets 9 and 10).
    pub gbr_ul: u16,
    /// The guaranteed bit rate of the downlink, in units (octets 11 and 12).
    pub gbr_dl: u16,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ExtendedEpsQos { mbr_unit, mbr_ul, mbr_dl, gbr_unit, gbr_ul, gbr_dl });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ExtendedEpsQos);

impl ExtendedEpsQos {
    /// Decodes the first ten octets. It ignores the others.
    pub fn from_bytes(value: &[u8]) -> Option<Self> {
        let value = value.get(..10)?;
        let word = |index: usize| u16::from_be_bytes([value[index], value[index + 1]]);
        Some(Self {
            mbr_unit: value[0],
            mbr_ul: word(1),
            mbr_dl: word(3),
            gbr_unit: value[5],
            gbr_ul: word(6),
            gbr_dl: word(8),
        })
    }

    /// Returns the ten octets of the value.
    pub fn to_bytes(self) -> [u8; 10] {
        let mut value = [0; 10];
        value[0] = self.mbr_unit;
        value[1..3].copy_from_slice(&self.mbr_ul.to_be_bytes());
        value[3..5].copy_from_slice(&self.mbr_dl.to_be_bytes());
        value[5] = self.gbr_unit;
        value[6..8].copy_from_slice(&self.gbr_ul.to_be_bytes());
        value[8..10].copy_from_slice(&self.gbr_dl.to_be_bytes());
        value
    }

    fn rate(unit: u8, value: u16) -> Option<u64> {
        // A receiver ignores rates of 10 Gbps or less, including the zero filler.
        u64::from(value)
            .checked_mul(crate::common::ts24301::extended_qos_unit_kbps(unit))
            .filter(|&kbps| kbps > 10_000_000)
    }

    /// Returns the maximum bit rate for uplink above 10 Gbps, in kbps.
    pub fn mbr_ul_kbps(self) -> Option<u64> {
        Self::rate(self.mbr_unit, self.mbr_ul)
    }

    /// Returns the maximum bit rate for downlink above 10 Gbps, in kbps.
    pub fn mbr_dl_kbps(self) -> Option<u64> {
        Self::rate(self.mbr_unit, self.mbr_dl)
    }

    /// Returns the guaranteed bit rate for uplink above 10 Gbps, in kbps.
    pub fn gbr_ul_kbps(self) -> Option<u64> {
        Self::rate(self.gbr_unit, self.gbr_ul)
    }

    /// Returns the guaranteed bit rate for downlink above 10 Gbps, in kbps.
    pub fn gbr_dl_kbps(self) -> Option<u64> {
        Self::rate(self.gbr_unit, self.gbr_dl)
    }

    /// Sets the maximum bit rates.
    ///
    /// A rate of 10 Gbps or less becomes zero, because the EPS QoS IE has it.
    ///
    /// # Errors
    ///
    /// No unit of the IE codes both rates exactly.
    pub fn with_maximum_bitrates(mut self, rates: Rates) -> core::result::Result<Self, ValueError> {
        (self.mbr_unit, self.mbr_ul, self.mbr_dl) = Self::units("mbr-ul-kbps", rates)?;
        Ok(self)
    }

    /// Sets the guaranteed bit rates.
    ///
    /// A rate of 10 Gbps or less becomes zero, because the EPS QoS IE has it.
    ///
    /// # Errors
    ///
    /// No unit of the IE codes both rates exactly.
    pub fn with_guaranteed_bitrates(
        mut self,
        rates: Rates,
    ) -> core::result::Result<Self, ValueError> {
        (self.gbr_unit, self.gbr_ul, self.gbr_dl) = Self::units("gbr-ul-kbps", rates)?;
        Ok(self)
    }

    /// The smallest unit that codes both rates, and the rates in it.
    fn units(
        member: &'static str,
        rates: Rates,
    ) -> core::result::Result<(u8, u16, u16), ValueError> {
        use crate::common::ts24301::extended_qos_unit_kbps;
        let keep = |kbps: u64| if kbps > 10_000_000 { kbps } else { 0 };
        let (uplink, downlink) = (keep(rates.uplink), keep(rates.downlink));
        let shared = "with the downlink rate, up to 65535 times one unit of the IE";
        (1..=0x15u8)
            .find_map(|unit| {
                let step = extended_qos_unit_kbps(unit);
                let fits =
                    |kbps: u64| kbps.is_multiple_of(step) && kbps / step <= u64::from(u16::MAX);
                (fits(uplink) && fits(downlink))
                    .then(|| (unit, (uplink / step) as u16, (downlink / step) as u16))
            })
            .ok_or(ValueError::value(member, rates.uplink, shared))
    }
}

impl Default for ExtendedEpsQos {
    /// Creates a QoS that has no rate above 10 Gbps.
    fn default() -> Self {
        Self {
            mbr_unit: 1,
            mbr_ul: 0,
            mbr_dl: 0,
            gbr_unit: 1,
            gbr_ul: 0,
            gbr_dl: 0,
        }
    }
}

impl From<ExtendedEpsQos> for ExtendedQualityOfService<'_> {
    /// Creates the IE from units and numbers of units.
    fn from(qos: ExtendedEpsQos) -> Self {
        Self::new(qos.to_bytes())
    }
}

impl ExtendedQualityOfService<'_> {
    /// Returns the units and the numbers of units.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn qos(&self) -> crate::common::Result<ExtendedEpsQos> {
        crate::common::whole(
            self.parsed(),
            "extended EPS QoS",
            "at least 10 octets",
            &self.value,
        )
    }

    pub(crate) fn parsed(&self) -> Option<ExtendedEpsQos> {
        ExtendedEpsQos::from_bytes(&self.value)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "ten octets using defined units (1 or above)";
    /// Returns whether a sender may send this value: ten octets using defined
    /// units (1 or above).
    pub fn is_well_formed(&self) -> bool {
        matches!(self.parsed(), Some(qos) if self.value.len() == 10 && qos.mbr_unit >= 1 && qos.gbr_unit >= 1)
    }
}

crate::common::ts24301::ue_network_capability_ie!(UeNetworkCapability);
crate::common::ts24301::ue_security_capability_ie!(UeSecurityCapability, UeNetworkCapability);

impl UeSecurityCapability<'_> {
    /// Adds the GPRS algorithms GEA1 to GEA7 from the MS network capability
    /// that the UE sent. A SECURITY MODE COMMAND replays them too (§5.4.3.2).
    pub fn set_gea_of(&mut self, capability: &MsNetworkCapability) {
        let first = if capability.gea1() { 0x40 } else { 0 };
        let gea = (2..=7)
            .filter(|&algo| capability.supports_gea(algo))
            .fold(first, |octet, algo| octet | (0x80 >> algo));
        if gea != 0 {
            let mut value = self.value.as_slice().to_vec();
            value.resize(4, 0);
            value.push(gea);
            self.value = value.into();
        }
    }
}

oxirush_utils::named_values! {
    /// What the receiver does with a traffic flow template (TS 24.008
    /// §10.5.6.12).
    pub enum TftOperation "TS 24.008 §10.5.6.12" bits 8 {
        0 Ignore "ignore" tree "ignore",
        1 Create "create" tree "create",
        2 Delete "delete" tree "delete",
        3 AddFilters "add filters" tree "add-filters",
        4 ReplaceFilters "replace filters" tree "replace-filters",
        5 DeleteFilters "delete filters" tree "delete-filters",
        6 NoOperation "no operation" tree "no-operation",
    }
}
crate::common::enums::values_readable!(TftOperation);

/// The kind of error in a TFT (§6.4.2.4 and §6.4.3.4).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TftError {
    /// The TFT operation, the filter count, or the list coding is invalid
    /// (ESM cause #42).
    SyntacticalTftOperation,
    /// A packet filter is not encoded correctly (ESM cause #45).
    SyntacticalPacketFilter,
    /// The parameters list has consecutive Authorization Tokens without a
    /// Flow Identifier between them (TS 24.008 Table 10.5.162, ESM cause
    /// #41).
    SemanticTftOperation,
}

impl core::fmt::Display for TftError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::SyntacticalTftOperation => {
                "invalid TFT: expected an operation and the packet filters that it takes"
            }
            Self::SyntacticalPacketFilter => "invalid TFT: expected complete packet filters",
            Self::SemanticTftOperation => {
                "invalid TFT: expected a flow identifier between two authorization tokens"
            }
        })
    }
}

impl core::error::Error for TftError {}

impl From<TftError> for crate::common::Error {
    fn from(error: TftError) -> Self {
        Self::DecodingError(error.to_string())
    }
}

impl TftError {
    /// Returns the ESM cause that the UE sends.
    pub fn esm_cause(self) -> EsmCauseValue {
        match self {
            Self::SyntacticalTftOperation => EsmCauseValue::SyntacticalErrorInTheTftOperation,
            Self::SyntacticalPacketFilter => EsmCauseValue::SyntacticalErrorsInPacketFilters,
            Self::SemanticTftOperation => EsmCauseValue::SemanticErrorInTheTftOperation,
        }
    }
}

oxirush_utils::named_values! {
    /// The direction of the packets that a filter matches (TS 24.008 Table
    /// 10.5.162).
    pub enum TftPacketFilterDirection "TS 24.008 Table 10.5.162" bits 2 {
        0 PreRel7 "before Release 7" tree "pre-rel7",
        1 Downlink "downlink" tree "downlink",
        2 Uplink "uplink" tree "uplink",
        3 Bidirectional "bidirectional" tree "bidirectional",
    }
}
crate::common::enums::values_readable!(TftPacketFilterDirection);

/// One condition of a packet filter (TS 24.008 Table 10.5.162). A packet
/// matches a filter if it matches all its components.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TftPacketFilterComponent {
    /// The IPv4 address of the other end.
    Ipv4RemoteAddress {
        /// The address.
        address: [u8; 4],
        /// The mask of the address.
        mask: [u8; 4],
    },
    /// The IPv4 address of the UE.
    Ipv4LocalAddress {
        /// The address.
        address: [u8; 4],
        /// The mask of the address.
        mask: [u8; 4],
    },
    /// The IPv6 address of the other end, with a mask.
    Ipv6RemoteAddress {
        /// The address.
        address: [u8; 16],
        /// The mask of the address.
        mask: [u8; 16],
    },
    /// The IPv6 prefix of the other end.
    Ipv6RemoteAddressPrefix {
        /// The address.
        address: [u8; 16],
        /// The length of the prefix in bits.
        prefix_length: u8,
    },
    /// The IPv6 prefix of the UE.
    Ipv6LocalAddressPrefix {
        /// The address.
        address: [u8; 16],
        /// The length of the prefix in bits.
        prefix_length: u8,
    },
    /// The protocol of IPv4, or the next header of IPv6.
    ProtocolIdentifierOrNextHeader(u8),
    /// The port of the UE.
    SingleLocalPort(u16),
    /// The ports of the UE.
    LocalPortRange {
        /// The first port.
        low: u16,
        /// The last port.
        high: u16,
    },
    /// The port of the other end.
    SingleRemotePort(u16),
    /// The ports of the other end.
    RemotePortRange {
        /// The first port.
        low: u16,
        /// The last port.
        high: u16,
    },
    /// The security parameter index of IPsec.
    SecurityParameterIndex(u32),
    /// The type of service of IPv4, or the traffic class of IPv6.
    TypeOfServiceOrTrafficClass {
        /// The value.
        value: u8,
        /// The mask of the value.
        mask: u8,
    },
    /// The flow label of IPv6, 20 bits.
    FlowLabel(u32),
    /// The destination MAC address.
    DestinationMacAddress([u8; 6]),
    /// The source MAC address.
    SourceMacAddress([u8; 6]),
    /// The VLAN identifier of the C-TAG, 0 to 4095.
    CTagVid(u16),
    /// The VLAN identifier of the S-TAG, 0 to 4095.
    STagVid(u16),
    /// The priority (PCP) and the drop eligible indicator (DEI) of the C-TAG.
    CTagPcpDei {
        /// The priority code point, 0 to 7.
        pcp: u8,
        /// The drop eligible indicator.
        dei: bool,
    },
    /// The priority (PCP) and the drop eligible indicator (DEI) of the S-TAG.
    STagPcpDei {
        /// The priority code point, 0 to 7.
        pcp: u8,
        /// The drop eligible indicator.
        dei: bool,
    },
    /// The Ethertype.
    Ethertype(u16),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum TftPacketFilterComponent { Ipv4RemoteAddress { address, mask }, Ipv4LocalAddress { address, mask }, Ipv6RemoteAddress { address, mask }, Ipv6RemoteAddressPrefix { address, prefix_length }, Ipv6LocalAddressPrefix { address, prefix_length }, ProtocolIdentifierOrNextHeader(u8), SingleLocalPort(u16), LocalPortRange { low, high }, SingleRemotePort(u16), RemotePortRange { low, high }, SecurityParameterIndex(u32), TypeOfServiceOrTrafficClass { value, mask }, FlowLabel(u32), DestinationMacAddress([u8; 6]), SourceMacAddress([u8; 6]), CTagVid(u16), STagVid(u16), CTagPcpDei { pcp, dei }, STagPcpDei { pcp, dei }, Ethertype(u16) });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(TftPacketFilterComponent);

/// Value length of a component type, or `None` for a reserved type.
fn tft_component_size(kind: u8) -> Option<usize> {
    Some(match kind {
        0x10 | 0x11 => 8,
        0x20 => 32,
        0x21 | 0x23 => 17,
        0x30 | 0x85 | 0x86 => 1,
        0x40 | 0x50 | 0x70 | 0x83 | 0x84 | 0x87 => 2,
        0x41 | 0x51 | 0x60 => 4,
        0x80 => 3,
        0x81 | 0x82 => 6,
        _ => return None,
    })
}

impl TftPacketFilterComponent {
    /// Decode one component value of type `kind`. Spare bits of the flow
    /// label, VID, and PCP/DEI components are ignored.
    fn decode(kind: u8, value: &[u8]) -> Option<Self> {
        let array = |range: core::ops::Range<usize>| value.get(range);
        let word = |index: usize| u16::from_be_bytes([value[index], value[index + 1]]);
        if value.len() != tft_component_size(kind)? {
            return None;
        }
        Some(match kind {
            0x10 => Self::Ipv4RemoteAddress {
                address: array(0..4)?.try_into().ok()?,
                mask: array(4..8)?.try_into().ok()?,
            },
            0x11 => Self::Ipv4LocalAddress {
                address: array(0..4)?.try_into().ok()?,
                mask: array(4..8)?.try_into().ok()?,
            },
            0x20 => Self::Ipv6RemoteAddress {
                address: array(0..16)?.try_into().ok()?,
                mask: array(16..32)?.try_into().ok()?,
            },
            0x21 => Self::Ipv6RemoteAddressPrefix {
                address: array(0..16)?.try_into().ok()?,
                prefix_length: value[16],
            },
            0x23 => Self::Ipv6LocalAddressPrefix {
                address: array(0..16)?.try_into().ok()?,
                prefix_length: value[16],
            },
            0x30 => Self::ProtocolIdentifierOrNextHeader(value[0]),
            0x40 => Self::SingleLocalPort(word(0)),
            0x41 => Self::LocalPortRange {
                low: word(0),
                high: word(2),
            },
            0x50 => Self::SingleRemotePort(word(0)),
            0x51 => Self::RemotePortRange {
                low: word(0),
                high: word(2),
            },
            0x60 => Self::SecurityParameterIndex(u32::from_be_bytes(array(0..4)?.try_into().ok()?)),
            0x70 => Self::TypeOfServiceOrTrafficClass {
                value: value[0],
                mask: value[1],
            },
            0x80 => Self::FlowLabel(u32::from_be_bytes([0, value[0] & 0x0f, value[1], value[2]])),
            0x81 => Self::DestinationMacAddress(array(0..6)?.try_into().ok()?),
            0x82 => Self::SourceMacAddress(array(0..6)?.try_into().ok()?),
            0x83 => Self::CTagVid(word(0) & 0x0fff),
            0x84 => Self::STagVid(word(0) & 0x0fff),
            0x85 => Self::CTagPcpDei {
                pcp: (value[0] >> 1) & 0x07,
                dei: value[0] & 1 != 0,
            },
            0x86 => Self::STagPcpDei {
                pcp: (value[0] >> 1) & 0x07,
                dei: value[0] & 1 != 0,
            },
            0x87 => Self::Ethertype(word(0)),
            _ => return None,
        })
    }

    /// Returns the type of the component.
    pub fn type_identifier(&self) -> u8 {
        match self {
            Self::Ipv4RemoteAddress { .. } => 0x10,
            Self::Ipv4LocalAddress { .. } => 0x11,
            Self::Ipv6RemoteAddress { .. } => 0x20,
            Self::Ipv6RemoteAddressPrefix { .. } => 0x21,
            Self::Ipv6LocalAddressPrefix { .. } => 0x23,
            Self::ProtocolIdentifierOrNextHeader(_) => 0x30,
            Self::SingleLocalPort(_) => 0x40,
            Self::LocalPortRange { .. } => 0x41,
            Self::SingleRemotePort(_) => 0x50,
            Self::RemotePortRange { .. } => 0x51,
            Self::SecurityParameterIndex(_) => 0x60,
            Self::TypeOfServiceOrTrafficClass { .. } => 0x70,
            Self::FlowLabel(_) => 0x80,
            Self::DestinationMacAddress(_) => 0x81,
            Self::SourceMacAddress(_) => 0x82,
            Self::CTagVid(_) => 0x83,
            Self::STagVid(_) => 0x84,
            Self::CTagPcpDei { .. } => 0x85,
            Self::STagPcpDei { .. } => 0x86,
            Self::Ethertype(_) => 0x87,
        }
    }

    /// Encodes the type and the value. A flow label has 20 bits, a VID 12 and a
    /// PCP 3.
    pub fn to_bytes(&self) -> core::result::Result<Vec<u8>, ValueError> {
        let mut octets = vec![self.type_identifier()];
        match *self {
            Self::Ipv4RemoteAddress { address, mask }
            | Self::Ipv4LocalAddress { address, mask } => {
                octets.extend_from_slice(&address);
                octets.extend_from_slice(&mask);
            }
            Self::Ipv6RemoteAddress { address, mask } => {
                octets.extend_from_slice(&address);
                octets.extend_from_slice(&mask);
            }
            Self::Ipv6RemoteAddressPrefix {
                address,
                prefix_length,
            }
            | Self::Ipv6LocalAddressPrefix {
                address,
                prefix_length,
            } => {
                octets.extend_from_slice(&address);
                octets.push(prefix_length);
            }
            Self::ProtocolIdentifierOrNextHeader(value) => octets.push(value),
            Self::SingleLocalPort(port) | Self::SingleRemotePort(port) | Self::Ethertype(port) => {
                octets.extend_from_slice(&port.to_be_bytes())
            }
            Self::LocalPortRange { low, high } | Self::RemotePortRange { low, high } => {
                octets.extend_from_slice(&low.to_be_bytes());
                octets.extend_from_slice(&high.to_be_bytes());
            }
            Self::SecurityParameterIndex(spi) => octets.extend_from_slice(&spi.to_be_bytes()),
            Self::TypeOfServiceOrTrafficClass { value, mask } => {
                octets.extend_from_slice(&[value, mask])
            }
            Self::FlowLabel(label) => {
                within("flow-label", label, 0, 0x000f_ffff)?;
                octets.extend_from_slice(&label.to_be_bytes()[1..]);
            }
            Self::DestinationMacAddress(mac) | Self::SourceMacAddress(mac) => {
                octets.extend_from_slice(&mac)
            }
            Self::CTagVid(vid) | Self::STagVid(vid) => {
                within("vid", vid, 0, 0x0fff)?;
                octets.extend_from_slice(&vid.to_be_bytes());
            }
            Self::CTagPcpDei { pcp, dei } | Self::STagPcpDei { pcp, dei } => {
                within("pcp", pcp, 0, 7)?;
                octets.push(pcp << 1 | u8::from(dei));
            }
        }
        Ok(octets)
    }
}

/// Check the packet filter contents rules of TS 24.008 Table 10.5.162:
/// at least one component, no reserved or repeated component type, the
/// exclusive pairs, and no IP component with a non-IP Ethertype.
fn valid_tft_filter_contents(contents: &[u8]) -> bool {
    let mut seen = [false; 256];
    let mut ether_type = None;
    let mut remaining = contents;
    while let Some((&kind, rest)) = remaining.split_first() {
        let Some(size) = tft_component_size(kind) else {
            return false;
        };
        if seen[usize::from(kind)] || rest.len() < size {
            return false;
        }
        if kind == 0x87 {
            ether_type = Some(u16::from_be_bytes([rest[0], rest[1]]));
        }
        seen[usize::from(kind)] = true;
        remaining = &rest[size..];
    }
    if seen[0x10] && (seen[0x20] || seen[0x21])
        || seen[0x20] && seen[0x21]
        || seen[0x11] && seen[0x23]
        || seen[0x40] && seen[0x41]
        || seen[0x50] && seen[0x51]
    {
        return false;
    }
    // The "IP packet filter components" listed in Table 10.5.162.
    const IP_COMPONENTS: [usize; 13] = [
        0x10, 0x11, 0x20, 0x21, 0x23, 0x30, 0x40, 0x41, 0x50, 0x51, 0x60, 0x70, 0x80,
    ];
    if ether_type.is_some_and(|value| !matches!(value, 0x0800 | 0x86dd))
        && IP_COMPONENTS.iter().any(|&kind| seen[kind])
    {
        return false;
    }
    !contents.is_empty()
}

/// Whether valid contents also keep their component spare bits clear.
fn canonical_tft_filter_contents(contents: &[u8]) -> bool {
    let filter = TftPacketFilter {
        identifier: 0,
        direction: 0,
        precedence: None,
        contents: contents.to_vec(),
    };
    filter.components().is_some_and(|components| {
        components
            .iter()
            .map(TftPacketFilterComponent::to_bytes)
            .collect::<core::result::Result<Vec<_>, _>>()
            .is_ok_and(|octets| octets.concat() == contents)
    })
}

/// A packet filter of a TFT. A filter to delete has only its identifier.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TftPacketFilter {
    /// The identifier of the packet filter, 0 to 15.
    pub identifier: u8,
    /// The code of the direction. [`Self::direction_value`] gives its name.
    pub direction: u8,
    /// The precedence. A filter to delete has none.
    pub precedence: Option<u8>,
    /// The octets of the components.
    pub contents: Vec<u8>,
}

/// The packet filter in a tree: its direction by name, and its components. If
/// the components would not encode to the same octets, the tree has the
/// contents in hexadecimal.
#[cfg(feature = "tree")]
impl crate::common::readable::Readable for TftPacketFilter {
    const TAKES: &'static oxirush_utils::tree::Takes = &oxirush_utils::tree::Takes::Members(
        None,
        &[
            (
                "identifier",
                <u8 as crate::common::readable::Readable>::TAKES,
            ),
            (
                "direction",
                &oxirush_utils::tree::Takes::OneOf(&[
                    <TftPacketFilterDirection as crate::common::readable::Readable>::TAKES,
                    <u8 as crate::common::readable::Readable>::TAKES,
                ]),
            ),
            (
                "precedence",
                <u8 as crate::common::readable::Readable>::TAKES,
            ),
            (
                "components",
                <Vec<TftPacketFilterComponent> as crate::common::readable::Readable>::TAKES,
            ),
            (
                "contents",
                crate::common::forms::hexadecimal::of(core::marker::PhantomData::<()>),
            ),
        ],
    );

    fn shown(&self, _: &'static str) -> oxirush_utils::tree::Value {
        let mut members = crate::common::readable::Members::new();
        members.put("identifier", &self.identifier);
        match self.direction {
            0..=3 => members.put("direction", &self.direction_value()),
            raw => members.put("direction", &raw),
        }
        members.put("precedence", &self.precedence);
        let components = (self.components()).filter(|components| {
            let written: core::result::Result<Vec<Vec<u8>>, _> = components
                .iter()
                .map(TftPacketFilterComponent::to_bytes)
                .collect();
            written.is_ok_and(|written| written.concat() == self.contents)
        });
        match components {
            _ if self.contents.is_empty() => {}
            Some(components) => members.put("components", &components),
            None => members.put_shown(
                "contents",
                crate::common::forms::hexadecimal::shown(&self.contents),
            ),
        }
        members.finish()
    }

    fn read(
        value: &oxirush_utils::tree::Value,
    ) -> core::result::Result<Self, crate::common::refusal::Refusal> {
        use crate::common::readable::{Readable, member, members};
        use crate::common::refusal::Refusal;
        const FIELDS: &[&str] = &[
            "identifier",
            "direction",
            "precedence",
            "components",
            "contents",
        ];
        let read = members(value, "TftPacketFilter", FIELDS)?;
        let direction = match read[1] {
            Some(written) if written.is_number() => <u8 as Readable>::read(written),
            Some(written) => <TftPacketFilterDirection as Readable>::read(written)
                .map(TftPacketFilterDirection::into),
            None => {
                return Err(crate::common::refusal::Refusal::missing("direction"));
            }
        }
        .map_err(|error| error.at("direction"))?;
        let contents = match (read[3], read[4]) {
            (Some(_), Some(_)) => {
                return Err("expected `components` or `contents`, found both".into());
            }
            (Some(written), None) => {
                let components: Vec<TftPacketFilterComponent> = member(read[3], "components")?;
                let mut contents = Vec::new();
                for (at, component) in components.iter().enumerate() {
                    let octets = component
                        .to_bytes()
                        .map_err(|error| Refusal::of(error.at(at), written).at("components"))?;
                    contents.extend(octets);
                }
                contents
            }
            (None, Some(_)) => member(read[4], "contents")?,
            (None, None) => Vec::new(),
        };
        Ok(Self {
            identifier: member(read[0], "identifier")?,
            direction,
            precedence: member(read[2], "precedence")?,
            contents,
        })
    }
}

#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(TftPacketFilter);

impl TftPacketFilter {
    /// Creates the value from its members.
    pub fn new(identifier: u8, direction: u8, precedence: Option<u8>, contents: Vec<u8>) -> Self {
        Self {
            identifier,
            direction,
            precedence,
            contents,
        }
    }
}

impl TftPacketFilter {
    /// Returns the direction of the packets.
    pub fn direction_value(&self) -> TftPacketFilterDirection {
        match self.direction & 0x03 {
            0 => TftPacketFilterDirection::PreRel7,
            1 => TftPacketFilterDirection::Downlink,
            2 => TftPacketFilterDirection::Uplink,
            _ => TftPacketFilterDirection::Bidirectional,
        }
    }

    /// Returns the components, or `None` if one is malformed.
    pub fn components(&self) -> Option<Vec<TftPacketFilterComponent>> {
        if !valid_tft_filter_contents(&self.contents) {
            return None;
        }
        let mut components = Vec::new();
        let mut remaining = self.contents.as_slice();
        while let Some((&kind, rest)) = remaining.split_first() {
            let size = tft_component_size(kind)?;
            components.push(TftPacketFilterComponent::decode(kind, rest.get(..size)?)?);
            remaining = &rest[size..];
        }
        Some(components)
    }

    /// Creates a packet filter from its components. The identifier is 0 to 15,
    /// and the filter can have only the components of table 10.5.162.
    pub fn from_components(
        identifier: u8,
        direction: TftPacketFilterDirection,
        precedence: u8,
        components: &[TftPacketFilterComponent],
    ) -> core::result::Result<Self, ValueError> {
        within("identifier", identifier, 0, 15)?;
        let mut contents = Vec::new();
        for (entry, component) in components.iter().enumerate() {
            contents.extend(component.to_bytes().map_err(|error| error.at(entry))?);
        }
        sized("components", "octets", contents.len(), 0, 255)?;
        if !valid_tft_filter_contents(&contents) {
            let rule = "components that a filter may have together (TS 24.008 Table 10.5.162)";
            return Err(ValueError::combination("components", rule));
        }
        Ok(Self {
            identifier,
            direction: u8::from(direction),
            precedence: Some(precedence),
            contents,
        })
    }
}

/// A parameter of a TFT, after the packet filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TftParameter {
    /// The identifier of the parameter.
    pub identifier: u8,
    /// The octets of the contents.
    pub contents: Vec<u8>,
}

/// The tree of a parameter has the name of its type, as in
/// `{"packet-filter-identifiers": [1]}`. A parameter of an unknown type, or with
/// contents that its type does not write, has `identifier` and `contents`.
#[cfg(feature = "tree")]
impl crate::common::readable::Readable for TftParameter {
    const TAKES: &'static oxirush_utils::tree::Takes = {
        use oxirush_utils::tree::Takes::{List, Members, Number, Octets, OneOf};
        &OneOf(&[
            &Members(None, &[("authorization-token", &Octets(None))]),
            &Members(
                None,
                &[(
                    "flow-identifier",
                    &Members(
                        None,
                        &[
                            ("media-component", &Number(0xffff)),
                            ("ip-flow", &Number(0xffff)),
                        ],
                    ),
                )],
            ),
            &Members(None, &[("packet-filter-identifiers", &List(&Number(15)))]),
            &Members(
                None,
                &[("identifier", &Number(255)), ("contents", &Octets(None))],
            ),
        ])
    };

    fn shown(&self, _: &'static str) -> oxirush_utils::tree::Value {
        use crate::common::forms::hexadecimal;
        use crate::common::readable::{Members, tagged};
        let mut members = Members::new();
        match self.value() {
            TftParameterValue::AuthorizationToken(token) => {
                return tagged("authorization-token", hexadecimal::shown(token));
            }
            TftParameterValue::FlowIdentifier {
                media_component,
                ip_flow,
            } => {
                members.put("media-component", &media_component);
                members.put("ip-flow", &ip_flow);
                return tagged("flow-identifier", members.finish());
            }
            // As a list of numbers. A tree has octets in hexadecimal
            TftParameterValue::PacketFilterIdentifiers(filters) if filters == self.contents => {
                let filters: Vec<oxirush_utils::tree::Value> =
                    filters.into_iter().map(Into::into).collect();
                return tagged("packet-filter-identifiers", filters.into());
            }
            _ => {}
        }
        members.put("identifier", &self.identifier);
        members.put_shown("contents", hexadecimal::shown(&self.contents));
        members.finish()
    }

    fn read(
        value: &oxirush_utils::tree::Value,
    ) -> core::result::Result<Self, crate::common::refusal::Refusal> {
        use crate::common::readable::{member, members};
        use crate::common::refusal::Refusal;
        const FIELDS: &[&str] = &[
            "authorization-token",
            "flow-identifier",
            "packet-filter-identifiers",
            "identifier",
            "contents",
        ];
        let flow_identifier = |flow| {
            const FIELDS: &[&str] = &["media-component", "ip-flow"];
            let read = members(flow, "flow-identifier", FIELDS)?;
            let media_component: u16 = member(read[0], FIELDS[0])?;
            let ip_flow: u16 = member(read[1], FIELDS[1])?;
            Ok([media_component.to_be_bytes(), ip_flow.to_be_bytes()].concat())
        };
        let read = members(value, "TftParameter", FIELDS)?;
        let (identifier, contents) = match read[..] {
            [Some(_), None, None, None, None] => (1, member(read[0], FIELDS[0])?),
            [None, Some(flow), None, None, None] => (
                2,
                flow_identifier(flow).map_err(|error: Refusal| error.at(FIELDS[1]))?,
            ),
            [None, None, Some(_), None, None] => {
                let filters: Vec<u8> = member(read[2], FIELDS[2])?;
                let refused = |error| Refusal::of(error, value);
                counted(FIELDS[2], filters.len(), 1, 255).map_err(refused)?;
                for (entry, filter) in filters.iter().enumerate() {
                    within(FIELDS[2], *filter, 0, 15).map_err(|error| refused(error.at(entry)))?;
                }
                (3, filters)
            }
            [None, None, None, Some(_), contents] => {
                (member(read[3], FIELDS[3])?, member(contents, FIELDS[4])?)
            }
            _ => {
                return Err(
                    "expected one of `authorization-token`, `flow-identifier` and \
                            `packet-filter-identifiers`, or `identifier` with `contents`"
                        .into(),
                );
            }
        };
        Ok(Self {
            identifier,
            contents,
        })
    }
}

#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(TftParameter);

/// What a TFT parameter contains (TS 24.008 Table 10.5.162).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TftParameterValue<'a> {
    /// An authorization token.
    AuthorizationToken(&'a [u8]),
    /// A flow identifier.
    FlowIdentifier {
        /// The number of the media component.
        media_component: u16,
        /// The number of the IP flow.
        ip_flow: u16,
    },
    /// The identifiers of packet filters.
    PacketFilterIdentifiers(Vec<u8>),
    /// A parameter that the receiver ignores.
    Unsupported,
}

impl TftParameter {
    /// Returns the value. A malformed or unknown parameter is `Unsupported`.
    pub fn value(&self) -> TftParameterValue<'_> {
        match (self.identifier, self.contents.as_slice()) {
            (1, token) => TftParameterValue::AuthorizationToken(token),
            (2, [a, b, c, d]) => TftParameterValue::FlowIdentifier {
                media_component: u16::from_be_bytes([*a, *b]),
                ip_flow: u16::from_be_bytes([*c, *d]),
            },
            (3, ids) if !ids.is_empty() => {
                TftParameterValue::PacketFilterIdentifiers(ids.iter().map(|id| id & 0x0f).collect())
            }
            _ => TftParameterValue::Unsupported,
        }
    }
}

/// A traffic flow template (TFT).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tft {
    /// What the receiver does with the TFT.
    pub operation: TftOperation,
    /// The packet filters.
    pub packet_filters: Vec<TftPacketFilter>,
    /// The parameters.
    pub parameters: Vec<TftParameter>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct Tft { operation, packet_filters, parameters });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(Tft);

impl Tft {
    /// Creates the value from its members.
    pub fn new(
        operation: TftOperation,
        packet_filters: Vec<TftPacketFilter>,
        parameters: Vec<TftParameter>,
    ) -> Self {
        Self {
            operation,
            packet_filters,
            parameters,
        }
    }
}

/// Sender rules for the parameters list: an authorization token is
/// followed by at least one flow identifier, a flow identifier has four
/// octets, and packet filter identifiers use only bits 4-1.
/// Error class of a TFT parameters list, if any (TS 24.008 Table 10.5.162).
fn tft_parameters_error(parameters: &[TftParameter]) -> Option<TftError> {
    let mut needs_flow_id = false;
    for parameter in parameters {
        match parameter.identifier {
            1 => {
                if needs_flow_id {
                    return Some(TftError::SemanticTftOperation);
                }
                needs_flow_id = true;
            }
            2 => {
                if parameter.contents.len() != 4 {
                    return Some(TftError::SyntacticalTftOperation);
                }
                needs_flow_id = false;
            }
            3 if parameter.contents.is_empty()
                || parameter.contents.iter().any(|value| value & 0xf0 != 0) =>
            {
                return Some(TftError::SyntacticalTftOperation);
            }
            _ => {}
        }
    }
    needs_flow_id.then_some(TftError::SyntacticalTftOperation)
}

impl Tft {
    /// Decodes a TFT as a receiver does, with the errors of §6.4.2.4 and
    /// §6.4.3.4.
    ///
    /// It keeps unknown parameters, and stops at the operation "Ignore this
    /// IE".
    pub fn parse(value: &[u8]) -> core::result::Result<Self, TftError> {
        Self::parse_mode(value, false)
    }

    /// Decodes a TFT, or returns `None` if it has an error. See
    /// [`Self::parse`].
    pub fn from_bytes(value: &[u8]) -> Option<Self> {
        Self::parse(value).ok()
    }

    /// Parses only a value that the sender rules would produce unchanged.
    pub fn from_bytes_strict(value: &[u8]) -> Option<Self> {
        Self::from_bytes(value).filter(|tft| tft.to_bytes().as_deref() == Ok(value))
    }

    fn parse_mode(
        value: &[u8],
        traffic_flow_aggregate: bool,
    ) -> core::result::Result<Self, TftError> {
        use TftError::{SyntacticalPacketFilter, SyntacticalTftOperation};
        let (&first, mut remaining) = value.split_first().ok_or(SyntacticalTftOperation)?;
        let operation = TftOperation::named(first >> 5).ok_or(SyntacticalTftOperation)?;
        let parameter_present = first & 0x10 != 0;
        let count = usize::from(first & 0x0f);
        match operation {
            TftOperation::Ignore if parameter_present || count != 0 => {
                return Err(SyntacticalTftOperation);
            }
            // TS 24.008 Table 10.5.162: the contents are ignored.
            TftOperation::Ignore => {
                return Ok(Self {
                    operation,
                    packet_filters: Vec::new(),
                    parameters: Vec::new(),
                });
            }
            TftOperation::Delete | TftOperation::NoOperation if count != 0 => {
                return Err(SyntacticalTftOperation);
            }
            TftOperation::Create
            | TftOperation::AddFilters
            | TftOperation::ReplaceFilters
            | TftOperation::DeleteFilters
                if count == 0 =>
            {
                return Err(SyntacticalTftOperation);
            }
            _ => {}
        }
        // Identical identifiers are an error only when filters are created
        // or replaced (§6.4.3.4 d) 1); the UE sends identifier 0 for every
        // new traffic flow aggregate filter.
        let check_duplicates = match operation {
            TftOperation::Create | TftOperation::AddFilters => !traffic_flow_aggregate,
            TftOperation::ReplaceFilters => true,
            _ => false,
        };
        let mut packet_filters = Vec::with_capacity(count);
        let mut seen_filters = [false; 16];
        for _ in 0..count {
            let (&header, rest) = remaining.split_first().ok_or(SyntacticalTftOperation)?;
            remaining = rest;
            let identifier = header & 0x0f;
            if check_duplicates
                && core::mem::replace(&mut seen_filters[usize::from(identifier)], true)
            {
                return Err(SyntacticalPacketFilter);
            }
            if operation == TftOperation::DeleteFilters {
                packet_filters.push(TftPacketFilter {
                    identifier,
                    direction: 0,
                    precedence: None,
                    contents: Vec::new(),
                });
                continue;
            }
            let (&[precedence, length], rest) = remaining
                .split_first_chunk::<2>()
                .ok_or(SyntacticalTftOperation)?;
            let contents = rest
                .get(..usize::from(length))
                .ok_or(SyntacticalTftOperation)?;
            if !valid_tft_filter_contents(contents) {
                return Err(SyntacticalPacketFilter);
            }
            packet_filters.push(TftPacketFilter {
                identifier,
                direction: (header >> 4) & 0x03,
                precedence: Some(precedence),
                contents: contents.to_vec(),
            });
            remaining = &rest[contents.len()..];
        }
        let mut parameters = Vec::new();
        if parameter_present {
            if remaining.is_empty() {
                return Err(SyntacticalTftOperation);
            }
            while let Some((&identifier, rest)) = remaining.split_first() {
                let (&length, rest) = rest.split_first().ok_or(SyntacticalTftOperation)?;
                let contents = rest
                    .get(..usize::from(length))
                    .ok_or(SyntacticalTftOperation)?;
                parameters.push(TftParameter {
                    identifier,
                    contents: contents.to_vec(),
                });
                remaining = &rest[contents.len()..];
            }
        } else if !remaining.is_empty() {
            return Err(SyntacticalTftOperation);
        }
        let known: Vec<_> = parameters
            .iter()
            .filter(|parameter| (1..=3).contains(&parameter.identifier))
            .map(|parameter| TftParameter {
                identifier: parameter.identifier,
                contents: match parameter.identifier {
                    3 => parameter.contents.iter().map(|id| id & 0x0f).collect(),
                    _ => parameter.contents.clone(),
                },
            })
            .collect();
        if let Some(error) = tft_parameters_error(&known) {
            return Err(error);
        }
        Ok(Self {
            operation,
            packet_filters,
            parameters,
        })
    }

    /// Encodes a TFT value under the sender rules: operation, filter count,
    /// unique identifiers, record lengths, and parameters list.
    pub fn to_bytes(&self) -> core::result::Result<Vec<u8>, ValueError> {
        self.to_bytes_mode(false)
    }

    fn to_bytes_mode(
        &self,
        traffic_flow_aggregate: bool,
    ) -> core::result::Result<Vec<u8>, ValueError> {
        let count = self.packet_filters.len();
        counted("packet-filters", count, 0, 15)?;
        let operation = coded("operation", self.operation, 3)?;
        let rule = match self.operation {
            TftOperation::Ignore | TftOperation::Delete
                if count != 0 || !self.parameters.is_empty() =>
            {
                Some(
                    "no packet filters and no parameters with an operation that ignores or \
                     deletes the TFT",
                )
            }
            TftOperation::NoOperation if count != 0 || self.parameters.is_empty() => {
                Some("parameters and no packet filters with \"no TFT operation\"")
            }
            TftOperation::Create
            | TftOperation::AddFilters
            | TftOperation::ReplaceFilters
            | TftOperation::DeleteFilters
                if count == 0 =>
            {
                Some(
                    "a packet filter with an operation that creates the TFT or changes its filters",
                )
            }
            _ => None,
        };
        if let Some(rule) = rule {
            return Err(ValueError::combination("operation", rule));
        }
        let mut value =
            vec![operation << 5 | if !self.parameters.is_empty() { 0x10 } else { 0 } | count as u8];
        let mut seen_filters = [false; 16];
        for (entry, filter) in self.packet_filters.iter().enumerate() {
            let entry = |error: ValueError| error.at(entry);
            within("identifier", filter.identifier, 0, 15).map_err(entry)?;
            let new_aggregate_filter = traffic_flow_aggregate
                && matches!(
                    self.operation,
                    TftOperation::Create | TftOperation::AddFilters
                );
            if new_aggregate_filter && filter.identifier != 0 {
                let new = "0 in a new filter of a traffic flow aggregate";
                return Err(entry(ValueError::value(
                    "identifier",
                    filter.identifier,
                    new,
                )));
            }
            if !new_aggregate_filter && seen_filters[filter.identifier as usize] {
                return Err(entry(ValueError::repeated("identifier", filter.identifier)));
            }
            seen_filters[filter.identifier as usize] = true;
            if self.operation == TftOperation::DeleteFilters {
                if filter.precedence.is_some()
                    || filter.direction != 0
                    || !filter.contents.is_empty()
                {
                    let rule = "an identifier alone in an operation that deletes filters";
                    return Err(entry(ValueError::combination("packet-filter", rule)));
                }
                value.push(filter.identifier);
            } else {
                within("direction", filter.direction, 0, 3).map_err(entry)?;
                if !canonical_tft_filter_contents(&filter.contents) {
                    let rule = "components that a filter may have (TS 24.008 Table 10.5.162)";
                    return Err(entry(ValueError::combination("contents", rule)));
                }
                let rule = "a precedence, except in an operation that deletes filters";
                let precedence = filter
                    .precedence
                    .ok_or(ValueError::combination("precedence", rule));
                let octets = filter.contents.len();
                sized("contents", "octets", octets, 0, 255).map_err(entry)?;
                value.push((filter.direction << 4) | filter.identifier);
                value.push(precedence.map_err(entry)?);
                value.push(octets as u8);
                value.extend_from_slice(&filter.contents);
            }
        }
        if tft_parameters_error(&self.parameters).is_some() {
            let rule = "parameters of TS 24.008 Table 10.5.162: an authorization token before \
                        its flow identifiers of four octets, and packet filter identifiers of \
                        four bits";
            return Err(ValueError::combination("parameters", rule));
        }
        for (entry, parameter) in self.parameters.iter().enumerate() {
            let octets = parameter.contents.len();
            sized("contents", "octets", octets, 0, 255).map_err(|error| error.at(entry))?;
            value.push(parameter.identifier);
            value.push(octets as u8);
            value.extend_from_slice(&parameter.contents);
        }
        Ok(value)
    }
}

impl TrafficFlowTemplate<'_> {
    /// Returns the TFT, or the kind of its error.
    pub fn tft(&self) -> core::result::Result<Tft, TftError> {
        Tft::parse(&self.value)
    }

    /// Creates the IE from a TFT.
    pub fn from_tft(tft: &Tft) -> core::result::Result<Self, ValueError> {
        let value = tft.to_bytes()?;
        crate::common::sized("traffic-flow-template", "octets", value.len(), 1, 255)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "a value that encodes to the same octets, and \
                                                  in a traffic flow aggregate another operation \
                                                  than \"ignore this IE\", which only a UE uses \
                                                  (TS 24.008 §10.5.6.12)";
    /// Returns whether a sender may send this value. The operation "Ignore this
    /// IE" is only for a traffic flow aggregate (TS 24.008 §10.5.6.12).
    pub fn is_well_formed(&self) -> bool {
        Tft::from_bytes_strict(&self.value).is_some_and(|tft| tft.operation != TftOperation::Ignore)
    }
}

impl TrafficFlowAggregateDescription<'_> {
    /// Returns the TFT as a receiver reads it, or the kind of its error. New
    /// filters can all have the identifier 0.
    pub fn tft(&self) -> core::result::Result<Tft, TftError> {
        Tft::parse_mode(&self.value, true)
    }

    /// Creates the IE from a TFT.
    pub fn from_tft(tft: &Tft) -> core::result::Result<Self, ValueError> {
        let value = tft.to_bytes_mode(true)?;
        sized("traffic-flow-aggregate", "octets", value.len(), 1, 255)?;
        Ok(Self::new(value))
    }

    /// Returns the value a UE sends when the IE serves no purpose: "Ignore this
    /// IE".
    pub fn ignore() -> Self {
        Self::new([0x00])
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "a value that encodes to the same octets, and the identifier 0 in new filters (§9.9.4.15)";
    /// Returns whether a sender may send this value. New filters have the
    /// identifier 0 (§9.9.4.15).
    pub fn is_well_formed(&self) -> bool {
        (self.tft().ok())
            .and_then(|tft| tft.to_bytes_mode(true).ok())
            .is_some_and(|value| value == self.value)
    }
}

pub use crate::common::ts24008::{GprsTimer3Unit, GprsTimerUnit};

pub use crate::common::ts24008::GprsTimerValue;
use crate::common::ts24008::gprs_timer_ie;

gprs_timer_ie!(T3412Value, true);

/// What a UE does with a T3412 extended value (TS 24.008 Table 10.5.163a, TS
/// 24.301 §5.3.5).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum T3412ExtendedTimer {
    /// The IE counts as absent. The UE uses the T3412 value.
    NotIncluded,
    /// T3412 is deactivated.
    Deactivated,
    /// T3412 runs for this number of seconds.
    Seconds(u64),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum T3412ExtendedTimer {
        NotIncluded,
        Deactivated,
        Seconds(u64),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(T3412ExtendedTimer);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl T3412ExtendedValue<'_> (value) "10.5.7.4a" octets 1 {
        unit "Unit": 0 6 3 as GprsTimer3Unit,
        timer_value "Timer value": 0 1 5,
    }
}
crate::common::field_table::table_ie!(T3412ExtendedValue, octets, 1..=1, receives 1);

impl T3412ExtendedValue<'_> {
    /// Returns the unit and the value. It ignores octets after the first.
    pub fn timer(&self) -> Option<(GprsTimer3Unit, u8)> {
        let octet = *self.value.first()?;
        Some((
            GprsTimer3Unit::from_value(octet >> 5).effective(),
            octet & 0x1f,
        ))
    }

    /// Returns the value for a UE. The unit 110 is 320 hours if the message is
    /// integrity protected, and 1 hour if it is not.
    pub fn value_for_ue(&self, integrity_protected: bool) -> Option<T3412ExtendedTimer> {
        let (unit, value) = self.timer()?;
        Some(match unit {
            GprsTimer3Unit::Deactivated => T3412ExtendedTimer::NotIncluded,
            _ if value == 0 => T3412ExtendedTimer::Deactivated,
            GprsTimer3Unit::ThreeHundredTwentyHours if !integrity_protected => {
                T3412ExtendedTimer::Seconds(3_600 * u64::from(value))
            }
            unit => T3412ExtendedTimer::Seconds(unit.seconds_multiplier() * u64::from(value)),
        })
    }

    /// Returns the value for the network. The unit 110 is 320 hours.
    pub fn value_for_network(&self) -> Option<T3412ExtendedTimer> {
        self.value_for_ue(true)
    }

    /// Returns the seconds for a UE, or `None` if the timer is deactivated,
    /// counts as absent or is missing.
    pub fn to_seconds_with_integrity(&self, integrity_protected: bool) -> Option<u64> {
        match self.value_for_ue(integrity_protected)? {
            T3412ExtendedTimer::Seconds(seconds) => Some(seconds),
            _ => None,
        }
    }

    /// Creates the IE from a unit and a timer value of 0 to 31.
    pub fn from_unit_value(
        unit: GprsTimer3Unit,
        value: u8,
    ) -> core::result::Result<Self, ValueError> {
        within("timer-value", value, 0, 31)?;
        let unit = coded("timer-unit", unit, 3)?;
        Ok(Self::new([unit << 5 | value]))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "exactly one value octet, not using the deactivated unit (TS 24.008 Table 10.5.163a, NOTE 2)";
    /// Returns whether a sender may send this value: exactly one value octet,
    /// not using the deactivated unit (TS 24.008 Table 10.5.163a, NOTE 2).
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 1 && self.unit() != GprsTimer3Unit::Deactivated
    }
}

impl IdentityType2 {
    /// Returns the requested identity (TS 24.008 §10.5.5.9), reading the values
    /// that table 10.5.142 does not define as IMSI.
    pub fn identity_type(&self) -> IdentityType {
        self.identity_type_strict().unwrap_or(IdentityType::Imsi)
    }

    /// Returns the requested identity, only for a value of table 10.5.142:
    /// IMSI, IMEI, IMEISV or TMSI.
    pub fn identity_type_strict(&self) -> Option<IdentityType> {
        match IdentityType::try_from(self.value & 7) {
            Ok(
                kind @ (IdentityType::Imsi
                | IdentityType::Imei
                | IdentityType::Imeisv
                | IdentityType::Tmsi),
            ) => Some(kind),
            _ => None,
        }
    }

    /// Returns the type of identity as a number, also an unknown one.
    pub fn identity_type_raw(&self) -> u8 {
        self.value & 7
    }
}

impl From<IdentityType> for IdentityType2 {
    /// Creates a request for an identity. A network asks for the IMSI, the
    /// IMEI, the IMEISV or the TMSI; `check()` reports another type.
    fn from(identity_type: IdentityType) -> Self {
        Self::new(identity_type as u8)
    }
}

pub use crate::common::ts24008::ImeisvRequestValue;

oxirush_utils::named_values! {
    /// Why the UE asks for a PDN connection (TS 24.008 §10.5.6.17).
    pub enum RequestTypeValue "TS 24.008 §10.5.6.17" bits 3 {
        1 InitialRequest "initial request" tree "initial",
        2 Handover "handover" tree "handover",
        3 Rlos "RLOS" tree "rlos",
        4 Emergency "emergency" tree "emergency",
        6 EmergencyHandover "emergency handover" tree "emergency-handover",
    }
}
crate::common::enums::values_readable!(RequestTypeValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl RequestType (value) "" octets 1 {
        request_type "REQUEST-TYPE": 0 1 3 as RequestTypeValue,
    }
}
crate::common::field_table::table_ie!(RequestType, octet, 1..=1, receives 1, code);

impl RequestType {
    /// Returns whether the request is for emergency bearer services.
    pub fn is_emergency(&self) -> bool {
        matches!(
            self.request_type(),
            RequestTypeValue::Emergency | RequestTypeValue::EmergencyHandover
        )
    }
}

crate::common::from_value!(RequestTypeValue => RequestType, 3);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EsmInformationTransferFlag (value) "9.9.4.5" octets 1 {
        is_required "EIT value": 0 1 1,
    }
}
crate::common::field_table::table_ie!(EsmInformationTransferFlag, octet, 1..=1, receives 1);

impl EsmInformationTransferFlag {
    /// Creates the IE from its flag.
    pub fn from_required(required: bool) -> Self {
        Self::new(u8::from(required))
    }
}

oxirush_utils::named_values! {
    /// Whether the network supports location services over CS (TS 24.301
    /// §9.9.3.12A).
    pub enum CsLcsSupport "TS 24.301 §9.9.3.12A" bits 2 {
        0 NoInformation "no information" tree "no-information",
        1 Supported "supported" tree "supported",
        2 NotSupported "not supported" tree "not-supported",
    }
}
crate::common::enums::values_readable!(CsLcsSupport);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EpsNetworkFeatureSupport<'_> (value) "9.9.3.12A" octets 3 {
        cs_lcs "CS-LCS": 0 4 2 as CsLcsSupport,
        ims_vops "IMS VoPS": 0 1 1,
        emc_bs "EMC BS": 0 2 1,
        epc_lcs "EPC-LCS": 0 3 1,
        esr_ps "ESR PS": 0 6 1,
        erw_opdn "ERw/oPDN": 0 7 1,
        cp_ciot "CP CIoT": 0 8 1,
        up_ciot "UP CIoT": 1 1 1,
        s1u_data "S1-U data": 1 2 1,
        hc_cp_ciot "HC-CP CIoT": 1 3 1,
        epco "ePCO": 1 4 1,
        restrict_ec "RestrictEC": 1 5 1,
        restrict_dcnr "RestrictDCNR": 1 6 1,
        iwk_n26 "IWKN26": 1 7 1,
        fifteen_bearers "15 bearers": 1 8 1,
        ncr "NCR": 2 1 1,
        piv "PIV": 2 2 1,
        rpr "RPR": 2 3 1,
        pr "PR": 2 4 1,
        ptcc "PTCC": 2 5 1,
        edc "EDC": 2 6 1,
        ohr_cp_ciot "OHR-CP CIoT": 2 7 1,
    }
}
crate::common::field_table::table_ie!(EpsNetworkFeatureSupport, octets, 1..=3, receives 0, trailing);

impl Default for EpsNetworkFeatureSupport<'_> {
    /// One octet: the network supports none of the features.
    fn default() -> Self {
        Self::new([0])
    }
}

impl EpsNetworkFeatureSupport<'_> {
    /// Returns whether S1-U data transfer is supported. A UE reads it as
    /// supported if the IE does not indicate control plane CIoT optimization.
    pub fn s1u_data_supported(&self) -> bool {
        !self.cp_ciot() || self.s1u_data()
    }

    /// Returns whether overhead reduction is supported. A UE ignores the bit if
    /// the IE does not indicate control plane CIoT optimization.
    pub fn ohr_cp_ciot_supported(&self) -> bool {
        self.cp_ciot() && self.ohr_cp_ciot()
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "1 to 3 octets, no reserved CS-LCS value, spare bit clear";
    /// Returns whether a sender may send this value: 1 to 3 octets with a
    /// defined CS-LCS value and zero spare bits.
    pub fn is_well_formed(&self) -> bool {
        (1..=3).contains(&self.value.len())
            && self.cs_lcs().name().is_some()
            && self.spare_bits_are_zero()
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ReAttemptIndicator<'_> (value) "10.5.6.5a" octets 1 {
        ratc_not_allowed "RATC-NOT-ALLOWED": 0 1 1,
        eplmnc_not_allowed "EPLMNC-NOT-ALLOWED": 0 2 1,
    }
}
crate::common::field_table::table_ie!(ReAttemptIndicator, octets, 1..=1, receives 0, trailing);

impl ReAttemptIndicator<'_> {
    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "one octet with the spare bits clear";
    /// Returns whether a sender may send this value: one octet with the spare
    /// bits clear.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [octet] if octet & 0xfc == 0)
    }
}

crate::common::no_flag!(
    /// The IE with no flag set. Each flag says what is not allowed.
    ReAttemptIndicator<'_>
);

pub use crate::common::ts24008::{Pco, PcoEntry, PcoId};

pub use crate::common::ts24301::DownlinkDataExpected;
pub use crate::common::ts24301::{IpHdrCompAdditionalSetupType, IpHdrCompProfiles};
crate::common::ts24301::header_compression_configuration_ie!(HeaderCompressionConfiguration);

impl HeaderCompressionConfigurationStatus<'_> {
    /// Returns whether the bearer uses its header compression configuration
    /// (§9.9.4.27), or `None` for an identity outside 1 to 15 or a missing
    /// octet.
    pub fn is_configuration_used(&self, ebi: EpsBearerId) -> Option<bool> {
        identity_bit(&self.value, ebi.0).map(|not_used| !not_used)
    }

    /// Returns the identities of the bearers that do not use their
    /// configuration.
    pub fn not_used_ebis(&self) -> Vec<EpsBearerId> {
        (1..=15)
            .map(EpsBearerId)
            .filter(|&ebi| self.is_configuration_used(ebi) == Some(false))
            .collect()
    }

    /// Creates the IE from the EBIs whose configuration is not used, each 1 to
    /// 15.
    pub fn from_not_used_ebis(ebis: &[EpsBearerId]) -> core::result::Result<Self, ValueError> {
        identity_bits("eps-bearer-identity", ebis.iter().map(|ebi| ebi.0)).map(Self::new)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "two octets with the spare EBI(0) bit clear";
    /// Returns whether a sender may send this value: two octets with the spare
    /// EBI(0) bit clear.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 2 && self.value[0] & 0x01 == 0
    }
}

oxirush_utils::named_values! {
    /// What the network adds to the result of a combined attach or update
    /// (§9.9.3.0A).
    pub enum AdditionalUpdateResultValue "TS 24.301 §9.9.3.0A" bits 2 {
        0 NoAdditionalInformation "no additional information" tree "no-additional-information",
        1 CsFallbackNotPreferred "CS fallback not preferred" tree "cs-fallback-not-preferred",
        2 SmsOnly "SMS only" tree "sms-only",
    }
}
crate::common::enums::values_readable!(AdditionalUpdateResultValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AdditionalUpdateResult (value) "" octets 1 {
        result "RESULT": 0 1 2 as AdditionalUpdateResultValue,
    }
}
crate::common::field_table::table_ie!(AdditionalUpdateResult, octet, 1..=1, receives 1, code);

crate::common::from_value!(AdditionalUpdateResultValue => AdditionalUpdateResult, 2);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl TmsiStatus (value) "" octets 1 {
        has_valid_tmsi "HAS-VALID-TMSI": 0 1 1,
    }
}
crate::common::field_table::table_ie!(TmsiStatus, octet, 1..=1, receives 1);

impl TmsiStatus {
    /// Creates the IE with spare bits clear.
    pub fn from_valid_tmsi(valid: bool) -> Self {
        Self::new(u8::from(valid))
    }
}

oxirush_utils::named_values! {
    /// The radio priority level (TS 24.008 §10.5.7.2).
    pub enum RadioPriorityLevel "TS 24.008 §10.5.7.2" bits 3 others as 4 {
        1 One "one" tree "one",
        2 Two "two" tree "two",
        3 Three "three" tree "three",
        4 Four "four" tree "four",
    }
}
crate::common::enums::values_readable!(RadioPriorityLevel);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl RadioPriority (value) "" octets 1 {
        priority_level "PRIORITY-LEVEL": 0 1 3 as RadioPriorityLevel,
    }
}
crate::common::field_table::table_ie!(RadioPriority, octet, 1..=1, receives 1, code);

crate::common::from_value!(RadioPriorityLevel => RadioPriority, 3);

oxirush_utils::named_values! {
    /// The type of a calling party number.
    pub enum CallingPartyTypeOfNumber "TS 24.008 Table 10.5.118" bits 3 {
        0 Unknown "unknown" tree "unknown",
        1 International "international" tree "international",
        2 National "national" tree "national",
        3 NetworkSpecific "network specific" tree "network-specific",
        4 DedicatedAccessShortCode "dedicated access short code" tree "dedicated-access-short-code",
    }
}
crate::common::enums::values_readable!(CallingPartyTypeOfNumber);

oxirush_utils::named_values! {
    /// The numbering plan of a calling party number.
    pub enum CallingPartyNumberingPlan "TS 24.008 Table 10.5.118" bits 4 {
        0 Unknown "unknown" tree "unknown",
        1 Isdn "ISDN" tree "isdn",
        3 Data "data" tree "data",
        4 Telex "telex" tree "telex",
        8 National "national" tree "national",
        9 Private "private" tree "private",
    }
}
crate::common::enums::values_readable!(CallingPartyNumberingPlan);

oxirush_utils::named_values! {
    /// Whether the called party may see the number.
    pub enum CallingPartyPresentation "TS 24.008 Table 10.5.120" bits 2 {
        0 Allowed "allowed" tree "allowed",
        1 Restricted "restricted" tree "restricted",
        2 Unavailable "unavailable" tree "unavailable",
    }
}
crate::common::enums::values_readable!(CallingPartyPresentation);

oxirush_utils::named_values! {
    /// Who checked the number.
    pub enum CallingPartyScreening "TS 24.008 Table 10.5.120" bits 8 {
        0 UserProvidedNotScreened "user provided not screened" tree "user-provided-not-screened",
        1 UserProvidedVerifiedPassed "user provided verified passed" tree "user-provided-verified-passed",
        2 UserProvidedVerifiedFailed "user provided verified failed" tree "user-provided-verified-failed",
        3 NetworkProvided "network provided" tree "network-provided",
    }
}
crate::common::enums::values_readable!(CallingPartyScreening);

/// The number of the calling party (TS 24.301 §9.9.3.38, TS 24.008 §10.5.4.9).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallingPartyNumber {
    /// The type of the number.
    pub type_of_number: u8,
    /// The numbering plan.
    pub numbering_plan: u8,
    /// The presentation and screening indicators (octet 3a). Without them, a
    /// receiver assumes "presentation allowed" and "user provided, not
    /// screened".
    pub presentation_screening: Option<(u8, u8)>,
    /// The digits: `0` to `9`, `*`, `#`, `a`, `b` and `c`.
    pub digits: String,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct CallingPartyNumber { type_of_number, numbering_plan, presentation_screening, digits });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(CallingPartyNumber);

impl CallingPartyNumber {
    /// Creates the value from its members.
    pub fn new(
        type_of_number: u8,
        numbering_plan: u8,
        presentation_screening: Option<(u8, u8)>,
        digits: String,
    ) -> Self {
        Self {
            type_of_number,
            numbering_plan,
            presentation_screening,
            digits,
        }
    }
}

impl CallingPartyNumber {
    /// Returns the type of the number.
    pub fn type_of_number_value(&self) -> Option<CallingPartyTypeOfNumber> {
        CallingPartyTypeOfNumber::named(self.type_of_number)
    }

    /// Returns the numbering plan.
    pub fn numbering_plan_value(&self) -> Option<CallingPartyNumberingPlan> {
        CallingPartyNumberingPlan::named(self.numbering_plan)
    }

    /// Returns whether the called party may see the number, and who checked it.
    pub fn presentation_screening_values(
        &self,
    ) -> Option<(CallingPartyPresentation, CallingPartyScreening)> {
        let (presentation, screening) = self.presentation_screening?;
        Some((
            CallingPartyPresentation::named(presentation)?,
            CallingPartyScreening::named(screening)?,
        ))
    }
}

impl Cli<'_> {
    /// Returns the calling party number. It ignores spare bits.
    pub fn number(&self) -> Option<CallingPartyNumber> {
        let (&first, rest) = self.value.split_first()?;
        let (presentation_screening, digits) = match rest.split_first() {
            Some((&octet, digits)) if first & 0x80 == 0 => {
                (Some(((octet >> 5) & 0x03, octet & 0x03)), digits)
            }
            _ => (None, rest),
        };
        Some(CallingPartyNumber {
            type_of_number: (first >> 4) & 0x07,
            numbering_plan: first & 0x0f,
            presentation_screening,
            digits: crate::common::ts24008::decode_number_digits(digits),
        })
    }

    /// Returns whether a receiver accepts this value: defined codes and valid
    /// digits. It ignores spare bits.
    pub fn receiver_syntax_is_valid(&self) -> bool {
        let Some((&first, rest)) = self.value.split_first() else {
            return false;
        };
        if CallingPartyTypeOfNumber::named((first >> 4) & 0x07).is_none()
            || CallingPartyNumberingPlan::named(first & 0x0f).is_none()
        {
            return false;
        }
        let digits = if first & 0x80 == 0 {
            let Some((&second, digits)) = rest.split_first() else {
                return false;
            };
            // Bits 5 to 3 of octet 3a are spare and ignored on receipt.
            if second & 0x80 == 0 || CallingPartyPresentation::named((second >> 5) & 0x03).is_none()
            {
                return false;
            }
            digits
        } else {
            rest
        };
        digits.is_empty() || crate::common::ts24008::number_digits_are_well_formed(digits)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "at most 12 octets of BCD digits as TS 24.008 §10.5.4.9 writes them, the spare bits clear";
    /// Returns whether a sender may send this value: zero spare bits, and
    /// digits that the type of the number allows.
    pub fn is_well_formed(&self) -> bool {
        if !self.receiver_syntax_is_valid()
            || self.value.len() > 12
            || self.value[0] & 0x80 == 0 && self.value[1] & 0x1c != 0
        {
            return false;
        }
        let Some(number) = self.number() else {
            return false;
        };
        !matches!(
            number.type_of_number_value(),
            Some(CallingPartyTypeOfNumber::International | CallingPartyTypeOfNumber::National)
        ) || number.digits.bytes().all(|digit| digit.is_ascii_digit())
    }

    /// Creates the IE from a number (TS 24.008 tables 10.5.118 and 10.5.120),
    /// 12 octets in total at most.
    pub fn from_number(number: &CallingPartyNumber) -> core::result::Result<Self, ValueError> {
        let defined = "a code of TS 24.008 Table 10.5.118";
        if number.type_of_number_value().is_none() {
            return Err(ValueError::value(
                "type-of-number",
                number.type_of_number,
                defined,
            ));
        }
        if number.numbering_plan_value().is_none() {
            return Err(ValueError::value(
                "numbering-plan",
                number.numbering_plan,
                defined,
            ));
        }
        if matches!(
            number.type_of_number_value(),
            Some(CallingPartyTypeOfNumber::International | CallingPartyTypeOfNumber::National)
        ) {
            let wrong = number.digits.chars().find(|digit| !digit.is_ascii_digit());
            if let Some(wrong) = wrong {
                let digits = "decimal digits in an international or national number";
                return Err(ValueError::character("digits", wrong, digits));
            }
        }
        let mut value = vec![number.type_of_number << 4 | number.numbering_plan];
        if let Some((presentation, screening)) = number.presentation_screening {
            let defined = "a code of TS 24.008 Table 10.5.120";
            if CallingPartyPresentation::named(presentation).is_none() {
                return Err(ValueError::value("presentation", presentation, defined));
            }
            if CallingPartyScreening::named(screening).is_none() {
                return Err(ValueError::value("screening", screening, defined));
            }
            value.push(0x80 | presentation << 5 | screening);
        } else {
            value[0] |= 0x80;
        }
        if !number.digits.is_empty() {
            value.extend(crate::common::ts24008::encode_number_digits(
                "digits",
                &number.digits,
            )?);
        }
        sized("cli", "octets", value.len(), 1, 12)?;
        Ok(Self::new(value))
    }
}

impl DcnId<'_> {
    /// Returns the DCN-ID (TS 24.008 §10.5.5.35).
    pub fn dcn_id(&self) -> Option<u16> {
        let [high, low] = *self.value.first_chunk::<2>()?;
        Some(u16::from_be_bytes([high, low]))
    }

    /// Creates the IE from a DCN-ID.
    pub fn from_dcn_id(dcn_id: u16) -> Self {
        Self::new(dcn_id.to_be_bytes())
    }
}

oxirush_utils::named_values! {
    /// The DRX cycle T of NB-S1 mode (table 9.9.3.63.1). T = 1024 is 0110 here,
    /// and 0111 in the 5G IE for NB-N1 mode.
    pub enum NbS1DrxValue "TS 24.301 Table 9.9.3.63.1" bits 4 others as 0 {
        0 NotSpecified "not specified" tree "not-specified",
        1 T32 "T = 32" tree "t32",
        2 T64 "T = 64" tree "t64",
        3 T128 "T = 128" tree "t128",
        4 T256 "T = 256" tree "t256",
        5 T512 "T = 512" tree "t512",
        6 T1024 "T = 1024" tree "t1024",
    }
}
crate::common::enums::values_readable!(NbS1DrxValue);

// NB-S1 DRX parameter (TS 24.301 §9.9.3.63).
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl NbS1DrxParameter<'_> (value) "" octets 1 {
        drx_value "DRX-VALUE": 0 1 4 as NbS1DrxValue,
    }
}
crate::common::field_table::table_ie!(NbS1DrxParameter, octets, 1..=1, receives 1, name);

impl NbS1DrxParameter<'_> {
    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "one octet with a defined value";
    /// Returns whether a sender may send this value: one octet with a defined
    /// value.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [octet] if *octet <= 6)
    }
}

crate::common::from_value!(NbS1DrxValue => NbS1DrxParameter<'_>, 4);

/// IMSI offset (TS 24.301 §9.9.3.64).
impl ImsiOffset<'_> {
    /// Returns the IMSI offset.
    pub fn imsi_offset(&self) -> Option<u16> {
        let [high, low] = *self.value.first_chunk::<2>()?;
        Some(u16::from_be_bytes([high, low]))
    }

    /// Creates the IE from an IMSI offset.
    pub fn from_imsi_offset(offset: u16) -> Self {
        Self::new(offset.to_be_bytes())
    }
}

oxirush_utils::named_values! {
    /// What the network tells the UE with a NOTIFICATION (TS 24.301 Table
    /// 9.9.4.7A.1).
    pub enum NotificationIndicatorValue "TS 24.301 Table 9.9.4.7A.1" bits 8 {
        1 SrvccHandoverCancelledImsSessionReestablishmentRequired "SRVCC handover cancelled, IMS session re-establishment required" tree "srvcc-handover-cancelled-ims-session-reestablishment-required",
    }
}
crate::common::enums::values_readable!(NotificationIndicatorValue);

impl NotificationIndicator<'_> {
    /// Returns the indicator, or `None` if the value is reserved.
    pub fn indicator(&self) -> Option<NotificationIndicatorValue> {
        match self.value.first()? {
            1 => Some(
                NotificationIndicatorValue::SrvccHandoverCancelledImsSessionReestablishmentRequired,
            ),
            _ => None,
        }
    }

    /// Returns the code of the indicator.
    pub fn indicator_raw(&self) -> Option<u8> {
        self.value.first().copied()
    }

    /// Returns whether the UE ignores the value: 0x02 to 0x7F are unused.
    pub fn is_ignorable(&self) -> bool {
        self.indicator_raw()
            .is_some_and(|value| (0x02..=0x7f).contains(&value))
    }
}

crate::common::from_value!(NotificationIndicatorValue => NotificationIndicator<'_>);

/// A packet flow identifier (PFI) (TS 24.008 Table 10.5.161).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketFlowId {
    /// Best effort.
    BestEffort,
    /// Signalling.
    Signalling,
    /// SMS.
    Sms,
    /// TOM8.
    Tom8,
    /// A value that the network gives, 8 to 127.
    Dynamic(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum PacketFlowId {
        BestEffort,
        Signalling,
        Sms,
        Tom8,
        Dynamic(u8),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(PacketFlowId);

impl PacketFlowId {
    /// Decodes bits 7 to 1, or returns `None` for the reserved values 4 to 7.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value & 0x7f {
            0 => Some(Self::BestEffort),
            1 => Some(Self::Signalling),
            2 => Some(Self::Sms),
            3 => Some(Self::Tom8),
            4..=7 => None,
            dynamic => Some(Self::Dynamic(dynamic)),
        }
    }

    /// Returns the code, or `None` for a dynamic value outside 8 to 127.
    pub fn as_u8(self) -> Option<u8> {
        match self {
            Self::BestEffort => Some(0),
            Self::Signalling => Some(1),
            Self::Sms => Some(2),
            Self::Tom8 => Some(3),
            Self::Dynamic(value) => (8..=127).contains(&value).then_some(value),
        }
    }
}

impl PacketFlowIdentifier<'_> {
    /// Returns the PFI, or `None` if it is reserved.
    pub fn pfi(&self) -> Option<PacketFlowId> {
        PacketFlowId::from_u8(*self.value.first()?)
    }

    /// Returns the PFI as a number (bits 7-1).
    pub fn pfi_raw(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x7f)
    }

    /// Creates the IE from a PFI. A dynamic value is 8 to 127.
    pub fn from_pfi(pfi: PacketFlowId) -> core::result::Result<Self, ValueError> {
        match (pfi, pfi.as_u8()) {
            (_, Some(octet)) => Ok(Self::new([octet])),
            (PacketFlowId::Dynamic(value), None) => {
                Err(ValueError::range("packet-flow-identifier", value, 8, 127))
            }
            (_, None) => Err(ValueError::range("packet-flow-identifier", 0, 0, 127)),
        }
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "one octet, spare bit clear, and not a reserved value";
    /// Returns whether a sender may send this value: one octet, spare bit
    /// clear, and not a reserved value.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [octet] if octet & 0x80 == 0) && self.pfi().is_some()
    }
}

impl TransactionIdentifier<'_> {
    /// Returns the TI flag (octet 3, bit 8). It is set in a message to the side
    /// that chose the TI (TS 24.007 §11.2.3.1.3).
    pub fn ti_flag(&self) -> Option<bool> {
        self.value.first().map(|octet| octet & 0x80 != 0)
    }

    /// Returns the TI value, or `None` if it is reserved. The value 7 and those
    /// above are in the extension octet.
    pub fn ti_value(&self) -> Option<u8> {
        match self.value.as_slice() {
            [_, extension, ..] => Some(extension & 0x7f).filter(|&tie| tie >= 7),
            [octet] => Some((octet >> 4) & 0x07).filter(|&tio| tio != 7),
            [] => None,
        }
    }

    /// Creates the IE from a TI flag and a value of 0 to 127.
    pub fn from_ti(flag: bool, value: u8) -> core::result::Result<Self, ValueError> {
        let flag = u8::from(flag) << 7;
        match value {
            0..=6 => Ok(Self::new([flag | value << 4])),
            7..=127 => Ok(Self::new([flag | 0x70, 0x80 | value])),
            _ => Err(ValueError::range("ti-value", value, 0, 127)),
        }
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "spare bits clear, and the extension octet used only for TI values of 7 or greater";
    /// Returns whether a sender may send this value: zero spare bits, and an
    /// extension octet only for a value of 7 or more.
    pub fn is_well_formed(&self) -> bool {
        match (self.ti_flag(), self.ti_value()) {
            (Some(flag), Some(value)) => {
                Self::from_ti(flag, value).is_ok_and(|ti| ti.value == self.value)
            }
            _ => false,
        }
    }
}

impl UeRadioCapabilityIdAvailability<'_> {
    /// Returns whether a UE radio capability ID is available. A receiver reads
    /// any value other than 1 as "not available" (table 9.9.3.58.1).
    pub fn is_available(&self) -> Option<bool> {
        self.value.first().map(|octet| octet & 0x07 == 1)
    }

    /// Creates the IE with the spare bits clear.
    pub fn from_available(available: bool) -> Self {
        Self::new([u8::from(available)])
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl UeRadioCapabilityIdRequest<'_> (value) "9.9.3.65" octets 1 {
        is_requested "URCIDR": 0 1 1,
    }
}
crate::common::field_table::table_ie!(UeRadioCapabilityIdRequest, octets, 1..=1, receives 1);

impl UeRadioCapabilityIdRequest<'_> {
    /// Creates the IE with the spare bits clear.
    pub fn from_requested(requested: bool) -> Self {
        Self::new([u8::from(requested)])
    }
}

/// A location area identification (LAI) (TS 24.008 §10.5.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lai {
    /// The PLMN.
    pub plmn: Plmn,
    /// The location area code.
    pub lac: u16,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct Lai { plmn as plmn, lac });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(Lai);

impl LocationAreaIdentification<'_> {
    /// Returns the LAI, or `None` if its PLMN is not valid. The network treats
    /// such a LAI as deleted.
    pub fn lai(&self) -> Option<Lai> {
        let value = self.value.get(..5)?;
        Some(Lai {
            plmn: crate::common::plmn_at(&value[..3])?,
            lac: u16::from_be_bytes([value[3], value[4]]),
        })
    }
}

impl From<Lai> for LocationAreaIdentification<'_> {
    /// Creates the IE from a LAI.
    fn from(lai: Lai) -> Self {
        let mut value = lai.plmn.to_nas_octets().to_vec();
        value.extend_from_slice(&lai.lac.to_be_bytes());
        Self::new(value)
    }
}

// ── Nonces, signatures, and hashes (TS 24.301 §9.9.3.25, §9.9.3.26, §9.9.3.50) ──

impl Nonce<'_> {
    /// Returns the 32-bit nonce, or `None` unless four octets are present.
    pub fn nonce(&self) -> Option<u32> {
        Some(u32::from_be_bytes(self.value.as_slice().try_into().ok()?))
    }

    /// Creates the IE from a 32-bit nonce.
    pub fn from_nonce(nonce: u32) -> Self {
        Self::new(nonce.to_be_bytes())
    }

    /// Sets the nonce.
    pub fn set_nonce(&mut self, nonce: u32) {
        self.value = nonce.to_be_bytes().to_vec().into();
    }
}

impl PTmsiSignature<'_> {
    /// Returns the 24-bit P-TMSI signature (TS 24.008 §10.5.5.8).
    pub fn p_tmsi_signature(&self) -> Option<u32> {
        match self.value.as_slice() {
            [high, middle, low] => Some(u32::from_be_bytes([0, *high, *middle, *low])),
            _ => None,
        }
    }

    /// Creates the IE from a signature of 24 bits.
    pub fn from_p_tmsi_signature(signature: u32) -> core::result::Result<Self, ValueError> {
        within("p-tmsi-signature", signature, 0, 0x00ff_ffff)?;
        Ok(Self::new(
            Octets::from(&signature.to_be_bytes()[1..]).into_owned(),
        ))
    }
}

impl HashMme<'_> {
    /// Returns the HashMME (§9.9.3.50), or `None` if there are fewer than 8
    /// octets.
    pub fn hash_mme(&self) -> Option<[u8; 8]> {
        self.value.get(..8)?.try_into().ok()
    }

    /// Creates the IE from a 64-bit HashMME.
    pub fn from_hash_mme(hash: [u8; 8]) -> Self {
        Self::new(hash)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "exactly eight octets";
    /// Returns whether a sender may send this value: exactly eight octets.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 8
    }
}

// ── UE additional security capability (TS 24.301 §9.9.3.53) ─────────────────

impl UeAdditionalSecurityCapability<'_> {
    /// Returns the 5G-EA0 to 5G-EA15 as a bitmap with 5G-EA0 in the most
    /// significant bit.
    pub fn ea_bits(&self) -> Option<u16> {
        Some(u16::from_be_bytes(self.value.get(..2)?.try_into().ok()?))
    }

    /// Returns the 5G-IA0 to 5G-IA15 as a bitmap with 5G-IA0 in the most
    /// significant bit.
    pub fn ia_bits(&self) -> Option<u16> {
        Some(u16::from_be_bytes(self.value.get(2..4)?.try_into().ok()?))
    }

    /// Returns whether the UE has the 5GS ciphering algorithm `algorithm`.
    pub fn supports_ea(&self, algorithm: Algorithm) -> bool {
        (self.value.first()).is_some_and(|&octet| has_algorithm(octet, algorithm))
    }

    /// Returns whether the UE has the 5GS integrity algorithm `algorithm`.
    pub fn supports_ia(&self, algorithm: Algorithm) -> bool {
        (self.value.get(2)).is_some_and(|&octet| has_algorithm(octet, algorithm))
    }

    /// Creates the IE from the 5GS algorithms that the UE has.
    pub fn from_algorithms(ciphering: &[Algorithm], integrity: &[Algorithm]) -> Self {
        Self::new([algorithm_octet(ciphering), 0, algorithm_octet(integrity), 0])
    }

    /// Sets whether the UE has the 5GS ciphering algorithm `algorithm`.
    pub fn set_ea(&mut self, algorithm: Algorithm, supported: bool) -> &mut Self {
        self.set_bit(u8::from(algorithm).into(), supported);
        self
    }

    /// Sets whether the UE has the 5GS integrity algorithm `algorithm`.
    pub fn set_ia(&mut self, algorithm: Algorithm, supported: bool) -> &mut Self {
        self.set_bit(16 + usize::from(u8::from(algorithm)), supported);
        self
    }

    /// Sets the bit `index` of the value, 0 in bit 8 of the first octet.
    pub(crate) fn set_bit(&mut self, index: usize, supported: bool) {
        if self.value.len() < 4 {
            self.value.resize(4, 0);
        }
        let mask = 0x80 >> (index % 8);
        if supported {
            self.value[index / 8] |= mask;
        } else {
            self.value[index / 8] &= !mask;
        }
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "exactly four octets";
    /// Returns whether a sender may send this value: exactly four octets.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 4
    }
}

// ── MS network capability (TS 24.008 §10.5.5.12) ────────────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl MsNetworkCapability<'_> (value) "10.5.5.12" octets 8 {
        gea1 "GEA1": 0 8 1,
        sm_dedicated "SM-DEDICATED": 0 7 1,
        sm_gprs "SM-GPRS": 0 6 1,
        ucs2 "UCS2": 0 5 1,
        solsa "SOLSA": 0 2 1,
        revision_level_indicator "REVISION-LEVEL-INDICATOR": 0 1 1,
        pfc "PFC": 1 8 1,
        lcs_va "LCS-VA": 1 1 1,
        ps_ho_utran "PS-HO-UTRAN": 2 8 1,
        ps_ho_eutran "PS-HO-EUTRAN": 2 7 1,
        emm_combined "EMM-COMBINED": 2 6 1,
        isr "ISR": 2 5 1,
        srvcc "SRVCC": 2 4 1,
        epc "EPC": 2 3 1,
        nf "NF": 2 2 1,
        geran_network_sharing "GERAN-NETWORK-SHARING": 2 1 1,
        up_integrity_protection "UP-INTEGRITY-PROTECTION": 3 8 1,
        epco "EPCO": 3 3 1,
        restrict_ec "RESTRICT-EC": 3 2 1,
        dcnr "DCNR": 3 1 1,
    }
}
crate::common::field_table::table_ie!(MsNetworkCapability, octets, 2..=8, receives 0, trailing);

impl MsNetworkCapability<'_> {
    /// Returns the SS screening indicator (octet 3, bits 4-3).
    pub fn ss_screening_indicator(&self) -> Option<u8> {
        self.value.first().map(|octet| (octet >> 2) & 0x03)
    }

    /// Returns whether GEA/`algo` (2 to 7) is available (octet 4, bits 7-2).
    pub fn supports_gea(&self, algo: u8) -> bool {
        (2..=7).contains(&algo)
            && self
                .value
                .get(1)
                .is_some_and(|octet| octet & (0x80 >> (algo - 1)) != 0)
    }

    /// Returns whether GIA/`algo` (4 to 7) is available (octet 6, bits 7-4).
    pub fn supports_gia(&self, algo: u8) -> bool {
        (4..=7).contains(&algo)
            && self
                .value
                .get(3)
                .is_some_and(|octet| octet & (0x80 >> (algo - 3)) != 0)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "2 to 8 octets with GEA/1 clear and trailing spare octets zero";
    /// Returns whether a sender may send this value: 2 to 8 octets where GEA/1
    /// and the spare octets are zero.
    pub fn is_well_formed(&self) -> bool {
        (2..=8).contains(&self.value.len())
            && !self.gea1()
            && self
                .value
                .get(4..)
                .is_none_or(|spare| spare.iter().all(|&octet| octet == 0))
    }
}

impl MobileStationClassmark3<'_> {
    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "at most 32 octets";
    /// Returns whether a sender may send this value: at most 32 octets. The
    /// CSN.1 content is not decoded.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() <= 32
    }
}

// ── Replayed NAS message container (TS 24.301 §9.9.3.51) ────────────────────

impl ReplayedNasMessageContainer<'_> {
    /// Decodes the replayed message: an ATTACH REQUEST or a TRACKING AREA
    /// UPDATE REQUEST without a security header.
    pub fn decode_as_emm_message(&self) -> crate::common::Result<crate::nas_eps::Message<'_>> {
        use crate::nas_eps::{EmmMessage, Message};
        let message = Message::decode(&self.value)?;
        if matches!(
            message,
            Message::Emm(
                _,
                EmmMessage::AttachRequest(_) | EmmMessage::TrackingAreaUpdateRequest(_)
            )
        ) {
            Ok(message)
        } else {
            Err(Error::DecodingError(
                "expected a plain ATTACH REQUEST or TRACKING AREA UPDATE REQUEST in the replayed \
                 NAS message container"
                    .into(),
            ))
        }
    }

    /// Creates the container from a plain ATTACH REQUEST or TRACKING AREA
    /// UPDATE REQUEST.
    pub fn from_emm_message(message: &crate::nas_eps::Message) -> crate::common::Result<Self> {
        use crate::nas_eps::{EmmMessage, Message};
        if !matches!(
            message,
            Message::Emm(
                _,
                EmmMessage::AttachRequest(_) | EmmMessage::TrackingAreaUpdateRequest(_)
            )
        ) {
            return Err(Error::EncodingError(
                "expected a plain ATTACH REQUEST or TRACKING AREA UPDATE REQUEST in the replayed \
                 NAS message container"
                    .into(),
            ));
        }
        Ok(Self::new(message.encode()?))
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AdditionalInformationRequested (value) "9.9.3.55" octets 1 {
        cipher_key_data_requested "CipherKey": 0 1 1,
    }
}
crate::common::field_table::table_ie!(AdditionalInformationRequested, octet, 1..=1, receives 1);

impl AdditionalInformationRequested {
    /// Creates the IE with spare bits clear.
    pub fn from_cipher_key_data_requested(requested: bool) -> Self {
        Self::new(u8::from(requested))
    }

    /// Returns whether a sender may send this value: bits 8 to 2 spare and
    /// clear.
    pub fn is_well_formed(&self) -> bool {
        self.value & 0xfe == 0
    }
}

pub use crate::common::ts24301::PreferredCiotBehavior;

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AdditionalUpdateType (value) "9.9.3.0B" octets 1 {
        sms_only "SMS-ONLY": 0 1 1,
        signalling_active "SIGNALLING-ACTIVE": 0 2 1,
        preferred_ciot_behavior "PREFERRED-CIOT-BEHAVIOR": 0 3 2 as PreferredCiotBehavior,
    }
}
crate::common::field_table::table_ie!(AdditionalUpdateType, octet, 1..=1, receives 1);

crate::common::no_flag!(
    /// The IE with each field zero. `with_sms_only(true)` sets a flag.
    AdditionalUpdateType
);

crate::common::ts24301::control_plane_only_indication_ie!(ControlPlaneOnlyIndication);

impl CsfbResponse {
    /// Returns whether the UE accepted CS fallback paging (§9.9.3.5). Reserved
    /// three-bit values return `None`.
    pub fn accepted(&self) -> Option<bool> {
        match self.value & 0x07 {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// Returns the response value as a number, also an unknown one.
    pub fn accepted_raw(&self) -> u8 {
        self.value & 0x07
    }

    /// Creates a response with spare bits clear.
    pub fn from_accepted(accepted: bool) -> Self {
        Self::new(u8::from(accepted))
    }
}

impl ConnectivityType {
    /// Returns whether the PDN connection is LIPA (TS 24.008 §10.5.6.19). Other
    /// received values indicate that no connection type was supplied.
    pub fn is_lipa(&self) -> bool {
        self.value & 0x0f == 1
    }

    /// Creates the LIPA or unspecified connection type.
    pub fn from_lipa(lipa: bool) -> Self {
        Self::new(u8::from(lipa))
    }

    /// Returns the connectivity type as a number (bits 4-1).
    pub fn connectivity_type_raw(&self) -> u8 {
        self.value & 0x0f
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl DeviceProperties (value) "10.5.7.8" octets 1 {
        low_priority "Low priority": 0 1 1,
    }
}
crate::common::field_table::table_ie!(DeviceProperties, octet, 1..=1, receives 1);

impl DeviceProperties {
    /// Creates the IE with spare bits clear.
    pub fn from_low_priority(low_priority: bool) -> Self {
        Self::new(u8::from(low_priority))
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl WlanOffloadAcceptability (value) "10.5.6.20" octets 1 {
        s1_offload_acceptable "E-UTRAN offload acceptability value": 0 1 1,
        iu_offload_acceptable "UTRAN offload acceptability value": 0 2 1,
    }
}
crate::common::field_table::table_ie!(WlanOffloadAcceptability, octet, 1..=1, receives 1);

crate::common::no_flag!(
    /// The IE with no flag set: no offload is acceptable.
    WlanOffloadAcceptability
);

impl LinkedEpsBearerIdentity {
    /// Returns the identity of the bearer (§9.9.4.6), or `None` for the reserved
    /// value 0.
    pub fn ebi(&self) -> Option<EpsBearerId> {
        Some(EpsBearerId(self.value & 0x0f)).filter(|&ebi| ebi != EpsBearerId(0))
    }
}

impl From<EpsBearerId> for LinkedEpsBearerIdentity {
    /// Creates the IE from the identity of a bearer. `check()` reports an
    /// identity outside 1 to 15.
    fn from(ebi: EpsBearerId) -> Self {
        Self::new(ebi.0)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ExtendedEmmCause (value) "9.9.3.26A" octets 1 {
        eutran_not_allowed "E-UTRAN allowed": 0 1 1,
        eps_optimization_not_supported "EPS optimization info": 0 2 1,
        nb_iot_not_allowed "NB-IoT allowed": 0 3 1,
        satellite_eutran_not_allowed "Satellite E-UTRAN allowed": 0 4 1,
    }
}
crate::common::field_table::table_ie!(ExtendedEmmCause, octet, 1..=1, receives 1);

crate::common::no_flag!(
    /// The IE with no flag set.
    ExtendedEmmCause
);

oxirush_utils::named_values! {
    /// What a generic message container carries (§9.9.3.42).
    pub enum GenericMessageContainerTypeValue "TS 24.301 §9.9.3.42" bits 8 {
        1 Lpp "LPP" tree "lpp",
        2 Lcs "LCS" tree "lcs",
    }
}
crate::common::enums::values_readable!(GenericMessageContainerTypeValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl GenericMessageContainerType (value) "" octets 1 {
        container_type "CONTAINER-TYPE": 0 1 8 as GenericMessageContainerTypeValue,
    }
}
crate::common::field_table::table_ie!(GenericMessageContainerType, octet, 1..=1, receives 1, code);

impl GenericMessageContainerType {
    /// Returns whether the value is reserved (0 or 128 to 255) rather than
    /// unused.
    pub fn is_reserved(&self) -> bool {
        self.value == 0 || self.value >= 128
    }
}

crate::common::from_value!(GenericMessageContainerTypeValue => GenericMessageContainerType);

impl LcsIndicator {
    /// Returns whether the message originated from a mobile-terminated location
    /// request (§9.9.3.40).
    pub fn is_mt_lr(&self) -> bool {
        self.value == 1
    }

    /// Creates the mobile-terminated location request indication.
    pub fn mt_lr() -> Self {
        Self::new(1)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl NetworkPolicy (value) "9.9.3.52" octets 1 {
        unsecured_redirection_forbidden "redir-policy": 0 1 1,
    }
}
crate::common::field_table::table_ie!(NetworkPolicy, octet, 1..=1, receives 1);

impl NetworkPolicy {
    /// Creates the IE with spare bits clear.
    pub fn from_unsecured_redirection_forbidden(forbidden: bool) -> Self {
        Self::new(u8::from(forbidden))
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl GutiType (value) "9.9.3.45" octets 1 {
        is_mapped "GUTI type": 0 1 1,
    }
}
crate::common::field_table::table_ie!(GutiType, octet, 1..=1, receives 1);

impl GutiType {
    /// Creates the IE with spare bits clear.
    pub fn from_mapped(mapped: bool) -> Self {
        Self::new(u8::from(mapped))
    }
}

oxirush_utils::named_values! {
    /// The identity that the network pages with for non-EPS services (Table
    /// 9.9.3.25A.1).
    pub enum PagingIdentityValue "TS 24.301 Table 9.9.3.25A.1" bits 8 {
        0 Imsi "IMSI" tree "imsi",
        1 Tmsi "TMSI" tree "tmsi",
    }
}
crate::common::enums::values_readable!(PagingIdentityValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl PagingIdentity (value) "" octets 1 {
        paging_identity "PAGING-IDENTITY": 0 1 1 as PagingIdentityValue,
    }
}
crate::common::field_table::table_ie!(PagingIdentity, octet, 1..=1, receives 1, name);

crate::common::from_value!(PagingIdentityValue => PagingIdentity, 1);

oxirush_utils::named_values! {
    /// The status of the SMS services (§9.9.3.4B).
    pub enum SmsServicesStatusValue "TS 24.301 §9.9.3.4B" bits 3 {
        0 Unavailable "unavailable" tree "unavailable",
        1 UnavailableInPlmn "unavailable in PLMN" tree "unavailable-in-plmn",
        2 NetworkFailure "network failure" tree "network-failure",
        3 Congestion "congestion" tree "congestion",
    }
}
crate::common::enums::values_readable!(SmsServicesStatusValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl SmsServicesStatus (value) "" octets 1 {
        status "STATUS": 0 1 3 as SmsServicesStatusValue,
    }
}
crate::common::field_table::table_ie!(SmsServicesStatus, octet, 1..=1, receives 1, code);

crate::common::from_value!(SmsServicesStatusValue => SmsServicesStatus, 3);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl UeInformationRequest (value) "9.9.3.71" octets 1 {
        requested "UCLIR": 0 1 1,
    }
}
crate::common::field_table::table_ie!(UeInformationRequest, octet, 1..=1, receives 1);

impl UeInformationRequest {
    /// Creates the IE with spare bits clear.
    pub fn from_requested(requested: bool) -> Self {
        Self::new(u8::from(requested))
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl UeRadioCapabilityInformationUpdateNeeded (value) "9.9.3.35" octets 1 {
        update_needed "URC upd": 0 1 1,
    }
}
crate::common::field_table::table_ie!(UeRadioCapabilityInformationUpdateNeeded, octet, 1..=1, receives 1);

impl UeRadioCapabilityInformationUpdateNeeded {
    /// Creates the IE with spare bits clear.
    pub fn from_update_needed(needed: bool) -> Self {
        Self::new(u8::from(needed))
    }
}

impl Default for CipheringKeySequenceNumber {
    /// No key available.
    fn default() -> Self {
        Self::from_no_key()
    }
}

impl CipheringKeySequenceNumber {
    /// Returns the key sequence number (bits 3 to 1, TS 24.008 §10.5.1.2). From
    /// a UE, 7 means that no key is available.
    pub fn key_sequence_number(&self) -> u8 {
        self.value & 0x07
    }

    /// Returns the key sequence number 0 to 6, or `None` when no key is
    /// available.
    pub fn key_sequence_number_strict(&self) -> Option<u8> {
        let value = self.key_sequence_number();
        (value != 7).then_some(value)
    }

    /// Returns whether no key is available (value 111).
    pub fn no_key_available(&self) -> bool {
        self.key_sequence_number() == 7
    }

    /// Creates a three-bit key sequence number with the spare bit clear.
    pub fn from_key_sequence_number(sequence: u8) -> core::result::Result<Self, ValueError> {
        within("key-sequence", sequence, 0, 7)?;
        Ok(Self::new(sequence))
    }

    /// Creates the "no key is available" value.
    pub fn from_no_key() -> Self {
        Self::new(7)
    }

    /// Sets the key sequence number, 0 to 7.
    pub fn set_key_sequence_number(
        &mut self,
        sequence: u8,
    ) -> core::result::Result<(), ValueError> {
        within("key-sequence", sequence, 0, 7)?;
        self.value = sequence;
        Ok(())
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl MsNetworkFeatureSupport (value) "10.5.1.15" octets 1 {
        extended_periodic_timers_supported "extended periodic timers": 0 1 1,
    }
}
crate::common::field_table::table_ie!(MsNetworkFeatureSupport, octet, 1..=1, receives 1);

impl MsNetworkFeatureSupport {
    /// Creates the IE with spare bits clear.
    pub fn from_extended_periodic_timers_supported(supported: bool) -> Self {
        Self::new(u8::from(supported))
    }
}

oxirush_utils::named_values! {
    /// An LLC service access point (SAPI) (TS 24.008 Table 10.5.165).
    pub enum LlcSapi "TS 24.008 Table 10.5.165" bits 4 {
        0 NotAssigned "not assigned" tree "not-assigned",
        3 Sapi3 "SAPI 3" tree "sapi3",
        5 Sapi5 "SAPI 5" tree "sapi5",
        9 Sapi9 "SAPI 9" tree "sapi9",
        11 Sapi11 "SAPI 11" tree "sapi11",
    }
}
crate::common::enums::values_readable!(LlcSapi);

impl LlcServiceAccessPointIdentifier {
    /// Returns the SAPI (TS 24.008 §10.5.6.9).
    pub fn sapi(&self) -> Option<u8> {
        self.llc_sapi().map(u8::from)
    }

    /// Returns the SAPI, or `None` if it is reserved.
    pub fn llc_sapi(&self) -> Option<LlcSapi> {
        LlcSapi::named(self.value & 0x0f)
    }

    /// Returns the SAPI as a number.
    pub fn sapi_raw(&self) -> u8 {
        self.value & 0x0f
    }

    /// Creates the IE from a SAPI, or from zero for none.
    pub fn from_sapi(sapi: u8) -> core::result::Result<Self, ValueError> {
        LlcSapi::named(sapi & 0x0f)
            .filter(|_| sapi <= 0x0f)
            .map(|sapi| Self::new(sapi.into()))
            .ok_or(ValueError::value(
                "llc-sapi",
                sapi,
                "an assigned SAPI, or 0 for none",
            ))
    }
}

crate::common::from_value!(LlcSapi => LlcServiceAccessPointIdentifier, 4);

impl SsCode {
    /// Returns the supplementary service code (TS 24.301 §9.9.3.39).
    pub fn code(&self) -> u8 {
        self.value
    }

    /// Creates the IE from the code of a service (TS 29.002).
    pub fn from_code(code: u8) -> Self {
        Self::new(code)
    }
}

// Raw value access for IEs whose counterpart in the other protocol has it.

/// The `Display` of the IEs that have one of their own. The `Display` of a
/// message shows them.
///
/// A cause has its number and its name, `#22 (Congestion)`. A timer has its
/// unit. RAND, AUTN and AUTS are whole, because they are sent in clear. A key
/// is only its length. An identity is whole, as the service based interfaces
/// write it.
mod shown {
    use crate::common::{display, has_algorithm};
    use crate::nas_eps::*;
    use crate::prelude::*;
    use core::fmt;

    // ============================================================================
    // IEs
    // ============================================================================

    /// An EMM cause by its number and its name: `#22 (Congestion)`.
    impl fmt::Display for EmmCause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::cause(f, self.value, self.cause().name())
        }
    }

    /// An ESM cause by its number and its name: `#26 (Insufficient resources)`.
    impl fmt::Display for EsmCause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::cause(f, self.value, self.cause().name())
        }
    }

    /// A NAS key set identifier: `0`, `mapped 3` or `no key`.
    impl fmt::Display for KeySetIdentifier {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.key_set_identifier().fmt(f)
        }
    }

    /// The selected algorithms: `EEA2 EIA2`.
    impl fmt::Display for SecurityAlgorithms {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let (ciphering, integrity) = (self.ciphering_raw(), self.integrity_raw());
            let ciphering = Coded(CipheringAlgorithm::named(ciphering), ciphering);
            let integrity = Coded(IntegrityAlgorithm::named(integrity), integrity);
            write!(f, "{ciphering} {integrity}")
        }
    }

    /// The EPS algorithms of a UE network capability: `EEA0 EEA2 / EIA2`.
    impl fmt::Display for UeNetworkCapability<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let eea = |number| has_algorithm(self.eea_byte(), number);
            let eia = |number| number < 7 && has_algorithm(self.eia_byte(), number);
            display::algorithms(f, ("EEA", "EIA"), eea, eia)
        }
    }

    /// The EPS algorithms of a UE security capability: `EEA0 EEA2 / EIA2`.
    impl fmt::Display for UeSecurityCapability<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let eea = |number| has_algorithm(self.eea_byte(), number);
            let eia = |number| number < 7 && has_algorithm(self.eia_byte(), number);
            display::algorithms(f, ("EEA", "EIA"), eea, eia)
        }
    }

    /// Formats the identity as the service based interfaces write it:
    /// `4g-guti-...`, `imsi-...` or `imei-...`.
    ///
    /// It prints the octets of an identity that does not decode.
    impl fmt::Display for EpsMobileIdentity<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if let Some(guti) = self.as_guti() {
                guti.fmt(f)
            } else if let Some(imsi) = self.as_imsi() {
                write!(f, "imsi-{imsi}")
            } else if let Some(imei) = self.as_imei() {
                write!(f, "imei-{imei}")
            } else {
                let kind = match self.identity_type() {
                    Some(MobileIdentityTypeEps::Guti) => "GUTI",
                    Some(MobileIdentityTypeEps::Imsi) => "IMSI",
                    Some(MobileIdentityTypeEps::Imei) => "IMEI",
                    _ => "identity",
                };
                display::unread_identity(f, kind, &self.value)
            }
        }
    }

    /// Formats the identity: `imsi-...`, `imei-...`, `imeisv-...`,
    /// `tmsi-c0000001` or `no identity`.
    ///
    /// It prints the octets of an identity of another type, such as a TMGI.
    impl fmt::Display for MobileIdentity<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if let Some(imsi) = self.as_imsi() {
                write!(f, "imsi-{imsi}")
            } else if let Some(imei) = self.as_imei() {
                write!(f, "imei-{imei}")
            } else if let Some(imeisv) = self.as_imeisv() {
                write!(f, "imeisv-{imeisv}")
            } else if let Some(tmsi) = self.as_tmsi() {
                write!(f, "tmsi-{tmsi:08x}")
            } else if self.is_no_identity() {
                f.write_str("no identity")
            } else {
                let kind = match self.identity_type_raw() {
                    Some(1) => "IMSI",
                    Some(2) => "IMEI",
                    Some(3) => "IMEISV",
                    Some(4) => "TMSI",
                    Some(5) => "TMGI",
                    _ => "identity",
                };
                display::unread_identity(f, kind, &self.value)
            }
        }
    }

    /// A list of tracking areas: `[208-93-0001, 208-93-0002]`.
    impl fmt::Display for TrackingAreaIdentityList<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let tais: Vec<TaiEps> = (self.entries().iter())
                .flat_map(TaiListEntry::tracking_area_identities)
                .collect();
            match tais.is_empty() {
                true => display::Octets(&self.value).fmt(f),
                false => display::List(&tais).fmt(f),
            }
        }
    }

    /// A tracking area identity: `208-93-0001`.
    impl fmt::Display for TrackingAreaIdentity<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.tai() {
                Some(tai) => tai.fmt(f),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// A T3412 value: `9 min`, `deactivated`.
    impl fmt::Display for T3412Value {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.value().fmt(f)
        }
    }

    /// Formats the timer as `54 min`, `deactivated` or `not included`.
    impl fmt::Display for T3412ExtendedValue<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.value_for_ue(true) {
                Some(T3412ExtendedTimer::Seconds(seconds)) => display::Duration(seconds).fmt(f),
                Some(T3412ExtendedTimer::Deactivated) => f.write_str("deactivated"),
                Some(T3412ExtendedTimer::NotIncluded) => f.write_str("not included"),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// An access point name: `internet`.
    impl fmt::Display for AccessPointName<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.as_string() {
                Some(name) => f.write_str(&name),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// A PDN address: `IPv4 10.0.0.1`, `non-IP`, `Ethernet`.
    impl fmt::Display for PdnAddress<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.pdn_address() {
                Some(PdnAddressValue::Ipv4(ipv4)) => display::address(f, Some(ipv4.into()), None),
                Some(PdnAddressValue::Ipv6InterfaceId(identifier)) => {
                    display::address(f, None, Some(identifier))
                }
                Some(PdnAddressValue::Ipv4v6 {
                    ipv6_interface_id,
                    ipv4,
                }) => display::address(f, Some(ipv4.into()), Some(ipv6_interface_id)),
                Some(PdnAddressValue::NonIp) => f.write_str("non-IP"),
                Some(PdnAddressValue::Ethernet) => f.write_str("Ethernet"),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// An APN-AMBR: `DL 100 Mbps UL 50 Mbps`.
    impl fmt::Display for ApnAggregateMaximumBitRate<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::rates(f, self.downlink_kbps(), self.uplink_kbps(), &self.value)
        }
    }

    /// An EPS QoS by its QCI: `QCI 9`.
    impl fmt::Display for EpsQualityOfService<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.parsed() {
                Some(qos) => write!(f, "QCI {}", qos.qci),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// A traffic flow template: its operation and its packet filters,
    /// `Create, 2 filters`.
    impl fmt::Display for TrafficFlowTemplate<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.tft() {
                Ok(tft) => tft_shown(f, &tft),
                Err(_) => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// A traffic flow aggregate: its operation and its packet filters.
    impl fmt::Display for TrafficFlowAggregateDescription<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.tft() {
                Ok(tft) => tft_shown(f, &tft),
                Err(_) => display::Octets(&self.value).fmt(f),
            }
        }
    }

    fn tft_shown(f: &mut fmt::Formatter<'_>, tft: &Tft) -> fmt::Result {
        match tft.packet_filters.len() {
            0 => write!(f, "{:?}", tft.operation),
            1 => write!(f, "{:?} 1 filter", tft.operation),
            filters => write!(f, "{:?} {filters} filters", tft.operation),
        }
    }

    /// A linked EPS bearer identity: `5`.
    impl fmt::Display for LinkedEpsBearerIdentity {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.ebi() {
                Some(ebi) => ebi.fmt(f),
                None => f.write_str("0x00"),
            }
        }
    }

    /// A coded value by its name, or its code when it has none.
    struct Coded<T>(Option<T>, u8);

    impl<T: fmt::Debug> fmt::Display for Coded<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match &self.0 {
                Some(value) => write!(f, "{value:?}"),
                None => write!(f, "{:#04x}", self.1),
            }
        }
    }

    /// What an ESM message container carries: the ESM message, or its length.
    impl fmt::Display for EsmMessageContainer<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.decode_as_esm_message() {
                Ok(message) => message.fmt(f),
                Err(_) => display::Hidden(self.value.len()).fmt(f),
            }
        }
    }

    /// Formats the message in the container. If it does not decode, prints the
    /// length.
    impl fmt::Display for ReplayedNasMessageContainer<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.decode_as_emm_message() {
                Ok(message) => message.fmt(f),
                Err(_) => display::Hidden(self.value.len()).fmt(f),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Direction;
    use oxirush_utils::identity::Algorithm;

    #[test]
    fn remaining_scalar_eps_ie_wire_values() {
        let tai = TaiEps::new(Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(), 0x1234);
        let last_tai = TrackingAreaIdentity::from(tai);
        assert_eq!(last_tai.value, [0x02, 0xf8, 0x39, 0x12, 0x34]);
        assert_eq!(last_tai.tai(), Some(tai));

        let update = UeRadioCapabilityInformationUpdateNeeded::from_update_needed(true);
        assert_eq!(update.value, 0x01);
        assert!(update.update_needed());

        let ss = SsCode::from_code(0x2b);
        assert_eq!(ss.code(), 0x2b);

        let lcs = LcsIndicator::mt_lr();
        assert_eq!(lcs.value, 0x01);
        assert!(lcs.is_mt_lr());

        let old_guti = GutiType::from_mapped(true);
        assert_eq!(old_guti.value, 0x01);
        assert!(old_guti.is_mapped());

        let coarse = UeInformationRequest::from_requested(true);
        assert_eq!(coarse.value, 0x01);
        assert!(coarse.requested());
    }

    #[test]
    fn ciphering_key_data_sets_round_trip_and_keep_first_sixteen() {
        let set = CipheringDataSet {
            set_id: 0x0102,
            ciphering_key: [0x11; 16],
            c0: vec![0xaa, 0xbb],
            pos_sib_types: [0xfe, 0x00, 0x00, 0x80],
            validity_start_time: [0x62, 0x90, 0x62, 0x21, 0x00],
            validity_duration: 1440,
            tai_list: vec![0x00, 0x02, 0xf8, 0x39, 0x00, 0x01],
        };
        let ie = CipheringKeyData::from_data_sets(core::slice::from_ref(&set)).unwrap();
        assert!(ie.is_well_formed());
        assert_eq!(ie.data_sets(), core::slice::from_ref(&set));
        assert_eq!(ie.data_sets()[0].tai_list_value().unwrap().tais().len(), 1);

        // Spare bits of the c0 length octet are ignored on receipt.
        let mut spare = ie.value.clone();
        spare[18] |= 0x80;
        assert_eq!(
            CipheringKeyData::new(spare.clone()).data_sets(),
            core::slice::from_ref(&set)
        );
        assert!(!CipheringKeyData::new(spare).is_well_formed());

        // Seventeen sets: the receiver keeps the first sixteen.
        let seventeen: Vec<u8> = core::iter::repeat_n(ie.value.to_vec(), 17)
            .flatten()
            .collect();
        let received = CipheringKeyData::new(seventeen);
        assert_eq!(received.data_sets().len(), 16);
        assert!(!received.is_well_formed());
        assert!(CipheringKeyData::from_data_sets(&[]).is_err());
    }

    #[test]
    fn gprs_timers_distinguish_zero_deactivated_and_undefined_units() {
        // T3402 zero means "act as on expiry"; T3412 zero is deactivated (§5.3.5).
        assert_eq!(GprsTimer::new(0x20).value(), GprsTimerValue::Seconds(0));
        assert_eq!(T3412Value::new(0x20).value(), GprsTimerValue::Deactivated);
        assert_eq!(T3412Value::new(0xe5).value(), GprsTimerValue::Deactivated);
        // Units 011-110 of GPRS timer are read as minutes.
        assert_eq!(GprsTimer::new(0x62).to_seconds(), Some(120));
        assert_eq!(GprsTimer::new(0x62).unit_raw(), 3);
        assert_eq!(GprsTimer::from_seconds(12 * 60).unwrap().value, 0x2c);
        assert_eq!(GprsTimer::from_seconds(62).unwrap().value, 0x1f);
        assert!(GprsTimer::from_seconds(63).is_err());
        assert_eq!(GprsTimer::deactivated().value, 0xe0);

        // GPRS timer 2 and 3: extra value octets are ignored on receipt.
        assert_eq!(GprsTimer2::new(vec![0x21, 0x99]).to_seconds(), Some(60));
        assert!(!GprsTimer2::new(vec![0x21, 0x99]).is_well_formed());
        assert_eq!(
            GprsTimer2::new(vec![0x00]).value(),
            Some(GprsTimerValue::Seconds(0))
        );
        assert_eq!(GprsTimer3::new(vec![0x21, 0]).to_seconds(), Some(3_600));
        // T3396 deactivated and the undefined 320-hour unit are distinct.
        assert_eq!(
            GprsTimer3::new(vec![0xe0]).value(),
            Some(GprsTimerValue::Deactivated)
        );
        assert_eq!(GprsTimer3::new(vec![0xc1]).value(), None);
        assert!(!GprsTimer3::new(vec![0xc1]).is_well_formed());
        assert_eq!(GprsTimer3::from_seconds(90).unwrap().value, [0x83]);
        assert_eq!(
            GprsTimer3::from_unit_value(GprsTimer3Unit::Deactivated, 9)
                .unwrap()
                .value,
            [0xe9]
        );

        // T3412 extended value: unit 111 means "not included", value 0 deactivates,
        // and unit 110 depends on integrity protection for the UE.
        let extended = |octet| T3412ExtendedValue::new(vec![octet]);
        assert_eq!(
            extended(0xe3).value_for_ue(true),
            Some(T3412ExtendedTimer::NotIncluded)
        );
        assert_eq!(
            extended(0x40).value_for_ue(true),
            Some(T3412ExtendedTimer::Deactivated)
        );
        assert_eq!(
            extended(0xc2).value_for_ue(false),
            Some(T3412ExtendedTimer::Seconds(7_200))
        );
        assert_eq!(
            extended(0xc2).value_for_network(),
            Some(T3412ExtendedTimer::Seconds(2_304_000))
        );
        assert_eq!(
            extended(0xc2).to_seconds_with_integrity(true),
            Some(2_304_000)
        );
    }

    #[test]
    fn apn_ambr_and_eps_qos_decode_bit_rate_tables() {
        // Table 9.9.4.2.1 boundaries.
        let ambr = |value: Vec<u8>| ApnAggregateMaximumBitRate::new(value).parse().unwrap();
        assert_eq!(
            ambr(vec![0x3f, 0x40]),
            Rates {
                uplink: 64,
                downlink: 63
            }
        );
        assert_eq!(
            ambr(vec![0x7f, 0xfe]),
            Rates {
                uplink: 8_640,
                downlink: 568
            }
        );
        assert_eq!(ambr(vec![0xff, 0xfe, 0x00, 0x4a]).uplink, 16_000);
        assert_eq!(ambr(vec![0xfe, 0xfe, 0xfa, 0xff]).uplink, 256_000);
        // Extended-2: 1 * 256 Mbps + 8640 kbps is the 264.64 Mbps lower bound;
        // 11111111 is read as 00000000.
        assert_eq!(ambr(vec![0xfe, 0xfe, 0, 0, 0x01, 0xff]).downlink, 264_640);
        assert_eq!(ambr(vec![0xfe, 0xfe, 0, 0, 0x01, 0xff]).uplink, 8_640);
        // Receivers ignore octets after the three pairs.
        assert_eq!(ambr(vec![0x01, 0x01, 0, 0, 0, 0, 9]).downlink, 1);
        assert!(ApnAggregateMaximumBitRate::new(vec![0, 1]).parse().is_err());
        let built = ApnAggregateMaximumBitRate::from_kbps(Rates {
            uplink: 8_640,
            downlink: 300_000,
        })
        .unwrap();
        assert_eq!(built.value, [0xfe, 0xfe, 0x66, 0x00, 0x01, 0x00]);
        assert_eq!(
            built.parse(),
            Ok(Rates {
                uplink: 8_640,
                downlink: 300_000
            })
        );
        assert!(
            ApnAggregateMaximumBitRate::from_kbps(Rates {
                uplink: 0,
                downlink: 65_280_001
            })
            .is_err()
        );

        // Table 9.9.4.3.1: a 10 Gbps rate needs octets 12-15.
        let qos = EpsQos::new(1)
            .with_maximum_bitrates(Rates {
                uplink: 10_000_000,
                downlink: 1_024,
            })
            .unwrap()
            .with_guaranteed_bitrates(Rates {
                uplink: 0,
                downlink: 520_000,
            })
            .unwrap();
        assert_eq!(qos.to_bytes().unwrap().len(), 13);
        assert_eq!(qos.mbr_ul(), Some(EpsBitRate::Kbps(10_000_000)));
        assert_eq!(qos.mbr_dl(), Some(EpsBitRate::Kbps(1_024)));
        assert!(
            EpsQos::new(1)
                .with_maximum_bitrates(Rates {
                    uplink: 1_000,
                    downlink: 0
                })
                .is_err()
        );
        assert_eq!(qos.gbr_ul(), Some(EpsBitRate::Kbps(0)));
        assert_eq!(qos.gbr_dl(), Some(EpsBitRate::Kbps(520_000)));
        assert!(qos.is_gbr());
        assert!(
            EpsQos::new(1)
                .with_maximum_bitrates(Rates {
                    uplink: 10_100_000,
                    downlink: 0
                })
                .is_err()
        );
        let subscribed = EpsQos::from_bytes(&[5, 0, 0, 0, 0]).unwrap();
        assert_eq!(subscribed.mbr_ul(), Some(EpsBitRate::SubscribedOrReserved));
        // The UE maps undefined extended-2 codes onto 10 Gbps.
        let undefined =
            EpsQos::from_bytes(&[1, 0xfe, 0xfe, 0xfe, 0xfe, 0xfa, 0, 0, 0, 0xf7, 0, 0, 0]).unwrap();
        assert_eq!(undefined.mbr_ul(), Some(EpsBitRate::Kbps(10_000_000)));
        assert!(EpsQualityOfService::from_qos(qos).unwrap().is_well_formed());
        assert!(!EpsQualityOfService::new(vec![1, 0, 0]).is_well_formed());
    }

    #[test]
    fn apn_ambr_and_eps_qos_follow_the_sender_rules() {
        // Above 8640 kbps octet 3 is 11111110, so an
        // extended-2 rate adds 8640 kbps or an octet 5 rate (§9.9.4.2).
        let built = |dl, ul| {
            ApnAggregateMaximumBitRate::from_kbps(Rates {
                uplink: ul,
                downlink: dl,
            })
            .map(|ie| ie.value.to_vec())
        };
        assert_eq!(
            built(512_000, 65_024_000),
            Ok(vec![0xfe, 0xfe, 0xfa, 0xfa, 0x01, 0xfd])
        );
        assert_eq!(
            built(65_280_000, 65_280_000),
            Ok(vec![0xfe, 0xfe, 0xfa, 0xfa, 0xfe, 0xfe])
        );
        assert_eq!(
            built(264_640, 1),
            Ok(vec![0xfe, 0x01, 0x00, 0x00, 0x01, 0x00])
        );
        assert!(built(260_000, 1).is_err());
        for value in [
            &[0xfe, 0xfe, 0xfa, 0xfa, 0xfe, 0xfe][..],
            &[0xfe, 0x01, 0x10, 0x00],
        ] {
            assert!(ApnAggregateMaximumBitRate::new(value).is_well_formed());
        }
        for value in [
            &[0x01, 0x01, 0x10, 0x10][..],
            &[0xff, 0xff, 0x00, 0x00, 0x02, 0x02],
            &[0xfe, 0xfe, 0xfb, 0x00],
            &[0xfe, 0xfe, 0xfa, 0xfa, 0xff, 0x00],
        ] {
            assert!(
                !ApnAggregateMaximumBitRate::new(value).is_well_formed(),
                "{value:02x?}"
            );
        }
        // An extended octet overrides a reserved base octet.
        assert_eq!(
            ApnAggregateMaximumBitRate::new(vec![0x00, 0x01, 0x10, 0x00]).parse(),
            Ok(Rates {
                uplink: 1,
                downlink: 10_200
            })
        );
        assert!(!ApnAggregateMaximumBitRate::new(vec![0x00, 0x01, 0x10, 0x00]).is_well_formed());

        // §9.9.4.3: octet 8 needs octet 4 = 11111110, octet 12 needs octet 8
        // = 11111010.
        assert!(
            !EpsQualityOfService::new(vec![1, 1, 1, 1, 1, 0x10, 0x10, 0x10, 0x10]).is_well_formed()
        );
        assert!(
            !EpsQualityOfService::new(vec![1, 0xfe, 0xfe, 0xfe, 0xfe, 0x10, 0, 0, 0, 1, 0, 0, 0])
                .is_well_formed()
        );
        assert!(
            EpsQualityOfService::new(vec![1, 0xfe, 0xfe, 0xfe, 0xfe, 0xfa, 0, 0, 0, 1, 0, 0, 0])
                .is_well_formed()
        );
        // 0 kbps for both maximum bit rates.
        assert!(
            EpsQualityOfService::new(vec![1, 0xff, 0xff, 0x01, 0x01]).has_zero_maximum_bit_rates()
        );
        assert!(
            !EpsQualityOfService::new(vec![1, 0xff, 0x01, 0x01, 0x01]).has_zero_maximum_bit_rates()
        );
        assert!(!EpsQualityOfService::new(vec![9]).has_zero_maximum_bit_rates());
        let request = crate::nas_eps::Message::decode(&[
            0x02, 0x05, 0xd4, 0x05, 0x01, 0x00, 0x05, 0x01, 0xff, 0xff, 0x01, 0x01,
        ])
        .unwrap();
        assert!(
            request
                .check()
                .iter()
                .any(|error| error.field == "required_traffic_flow_qos")
        );
    }

    #[test]
    fn extended_rates_ignore_values_the_base_ies_carry() {
        let extended = ExtendedEpsQos::default()
            .with_maximum_bitrates(Rates {
                uplink: 20_000_000,
                downlink: 5_000_000,
            })
            .unwrap()
            .with_guaranteed_bitrates(Rates {
                uplink: 0,
                downlink: 0,
            })
            .unwrap();
        assert_eq!(
            (extended.mbr_unit, extended.mbr_ul, extended.mbr_dl),
            (2, 20_000, 0)
        );
        assert_eq!(extended.mbr_ul_kbps(), Some(20_000_000));
        assert_eq!(extended.mbr_dl_kbps(), None);
        let ie = ExtendedQualityOfService::from(extended);
        assert!(ie.is_well_formed());
        assert_eq!(ie.qos(), Ok(extended));

        let ambr = ExtendedApnAggregateMaximumBitRate::from_kbps(Rates {
            uplink: 4_000,
            downlink: 100_000_000,
        })
        .unwrap();
        assert_eq!(ambr.value, [3, 0x61, 0xa8, 3, 0x00, 0x01]);
        assert_eq!(ambr.downlink_kbps(), Some(100_000_000));
        // The unused units 0-2 are read as 4 Mbps.
        assert_eq!(
            ExtendedApnAggregateMaximumBitRate::new(vec![0, 0, 1, 3, 0, 1]).downlink_kbps(),
            Some(4_000)
        );
        assert!(!ExtendedApnAggregateMaximumBitRate::new(vec![0, 0, 1, 3, 0, 1]).is_well_formed());
        let base = ApnAggregateMaximumBitRate::from_kbps(Rates {
            uplink: 8_640,
            downlink: 8_640,
        })
        .unwrap();
        let effective = base.effective_kbps(Some(&ambr)).unwrap();
        assert_eq!(
            effective,
            Rates {
                uplink: 8_640,
                downlink: 100_000_000
            }
        );
    }

    #[test]
    fn bearer_ies_ignore_spare_bits_and_extra_octets_on_receipt() {
        // PDN address: spare bits 8-4, spare non-IP octets, and a trailing
        // octet are ignored; the strict form rejects each of them.
        let received = PdnAddress::new(vec![0xf9, 10, 0, 0, 1, 0xff]);
        assert_eq!(
            received.pdn_address(),
            Some(PdnAddressValue::Ipv4([10, 0, 0, 1]))
        );
        assert!(!received.is_well_formed());
        let dual = PdnAddress::from(PdnAddressValue::Ipv4v6 {
            ipv6_interface_id: [1; 8],
            ipv4: [0; 4],
        });
        assert!(dual.is_well_formed() && dual.uses_dhcpv4());
        assert_eq!(dual.ipv6_interface_id(), Some([1; 8]));
        assert_eq!(
            PdnAddressValue::from_bytes(&[0x05, 1, 2, 3, 4]),
            Some(PdnAddressValue::NonIp)
        );
        assert_eq!(
            PdnAddressValue::from_bytes_strict(&[0x05, 1, 2, 3, 4]),
            None
        );
        assert_eq!(
            PdnAddressValue::from_bytes(&[0x03, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
            None
        );

        // PDN type 4 is read as IPv6 by the network only in the tolerant form.
        let mut pdn_type = PdnType::new(0x0c);
        assert_eq!(pdn_type.pdn_type().effective(), PdnTypeValue::Ipv6);
        assert_eq!(
            (pdn_type.pdn_type().name(), pdn_type.pdn_type_raw()),
            (None, 4)
        );
        // A setter keeps the spare bit 4
        pdn_type.set_pdn_type(PdnTypeValue::Ipv4v6).unwrap();
        assert_eq!(pdn_type.value, 0x0b);

        let mut request = RequestType::new(0x0e);
        // A setter keeps the spare bit 4
        request
            .set_request_type(RequestTypeValue::Emergency)
            .unwrap();
        assert!(request.is_emergency() && request.value == 0x0c);
        assert_eq!(RequestType::new(0x0d).request_type_raw(), 5);
        assert_eq!(RequestType::new(5).request_type().name(), None);

        assert_eq!(LinkedEpsBearerIdentity::new(0).ebi(), None);
        let bearer = EpsBearerId(5);
        assert_eq!(LinkedEpsBearerIdentity::from(bearer).ebi(), Some(bearer));

        assert_eq!(
            LlcServiceAccessPointIdentifier::new(0x93).llc_sapi(),
            Some(LlcSapi::Sapi3)
        );
        assert_eq!(LlcServiceAccessPointIdentifier::new(0x04).sapi(), None);
        assert!(LlcServiceAccessPointIdentifier::from_sapi(0x13).is_err());

        let radio = RadioPriority::new(0x0f);
        assert_eq!(radio.priority_level().effective(), RadioPriorityLevel::Four);
        assert_eq!(RadioPriorityLevel::named(radio.value & 0x07), None);
        let mut radio = radio;
        // A setter keeps the spare bit 4
        radio.set_priority_level(RadioPriorityLevel::One).unwrap();
        assert_eq!(radio.value, 0x09);

        assert!(ConnectivityType::new(0x01).is_lipa());
        assert!(!ConnectivityType::new(0x02).is_lipa());

        let mut wlan = WlanOffloadAcceptability::new(0x0c);
        wlan.set_iu_offload_acceptable(true);
        assert!(wlan.iu_offload_acceptable() && !wlan.s1_offload_acceptable());

        let mut reattempt = ReAttemptIndicator::new(vec![]);
        reattempt.set_eplmnc_not_allowed(true);
        assert_eq!(
            (reattempt.value.len(), reattempt.value.as_slice()),
            (1, [0x02].as_slice())
        );
        assert!(reattempt.is_well_formed());
        let received = ReAttemptIndicator::new(vec![0xfd, 0xff]);
        assert!(received.ratc_not_allowed() && !received.eplmnc_not_allowed());
        assert!(!received.is_well_formed());
    }

    #[test]
    fn identifier_ies_follow_24007_and_24008_codings() {
        // TS 24.007 §11.2.3.1.3: TIO 0-6 in one octet, TIE 7-127 in the
        // extension, and the TIO is ignored when the extension is present.
        let short = TransactionIdentifier::from_ti(true, 3).unwrap();
        assert_eq!(short.value, [0xb0]);
        assert_eq!((short.ti_flag(), short.ti_value()), (Some(true), Some(3)));
        let long = TransactionIdentifier::from_ti(false, 100).unwrap();
        assert_eq!(long.value, [0x70, 0xe4]);
        assert!(long.is_well_formed());
        assert_eq!(
            TransactionIdentifier::new(vec![0x20, 0x88]).ti_value(),
            Some(8)
        );
        assert_eq!(
            TransactionIdentifier::new(vec![0x70, 0x86]).ti_value(),
            None
        );
        assert_eq!(TransactionIdentifier::new(vec![0x70]).ti_value(), None);
        assert!(!TransactionIdentifier::new(vec![0x31]).is_well_formed());
        assert!(!TransactionIdentifier::new(vec![0x10, 0x88]).is_well_formed());

        let pfi = PacketFlowIdentifier::from_pfi(PacketFlowId::Dynamic(8)).unwrap();
        assert!(pfi.is_well_formed());
        assert_eq!(
            PacketFlowIdentifier::new(vec![0x82]).pfi(),
            Some(PacketFlowId::Sms)
        );
        assert_eq!(PacketFlowIdentifier::new(vec![0x05]).pfi(), None);
        assert!(PacketFlowIdentifier::from_pfi(PacketFlowId::Dynamic(4)).is_err());

        let notification = NotificationIndicator::new(vec![0x02]);
        assert!(notification.indicator().is_none() && notification.is_ignorable());
        assert!(!NotificationIndicator::new(vec![0x80]).is_ignorable());

        let pkmf = PkmfAddress::new(vec![0xf9, 192, 0, 2, 1, 0]);
        assert_eq!(pkmf.address(), Some("192.0.2.1".parse().unwrap()));
        assert_eq!(pkmf.address_type(), Some(PkmfAddressType::Ipv4));
        assert!(!pkmf.is_well_formed());
        assert!(PkmfAddress::new(vec![2, 0, 0]).address().is_none());

        let apn = AccessPointName::new(vec![3, b'a', b'_', b'b', 1, b'c']);
        assert_eq!(apn.as_string(), None);
        assert_eq!(apn.labels(), Some(vec![b"a_b".as_slice(), b"c"]));
        assert!(!apn.is_well_formed());
        assert!(AccessPointName::new(vec![4, b'a']).labels().is_none());
    }

    #[test]
    fn emm_value_ies_apply_receive_fallbacks() {
        // Unused attach type 0 is read as EPS attach by the network.
        let attach = EpsAttachType::new(0x08);
        assert_eq!(attach.attach_type().effective(), AttachType::EpsAttach);
        assert_eq!(
            (attach.attach_type().name(), attach.attach_type_raw()),
            (None, 0)
        );
        let mut attach = attach;
        attach
            .set_attach_type(AttachType::EpsEmergencyAttach)
            .unwrap();
        assert_eq!(attach.value, 0x0e);

        let mut update = EpsUpdateType::new(0x0c);
        assert_eq!(update.update_type().effective(), UpdateType::TaUpdating);
        assert_eq!(update.update_type().name(), None);
        update
            .set_update_type(UpdateType::PeriodicUpdating)
            .unwrap()
            .set_active(false);
        assert_eq!(update.value, 3);
        assert_eq!(EpsUpdateType::new(7).update_type().effective().name(), None);

        let service = ServiceType::new(0x0a);
        assert_eq!(
            service.service_type().effective(),
            ServiceTypeValue::PacketServicesViaS1
        );
        assert_eq!(
            (service.service_type().name(), service.service_type_raw()),
            (None, 10)
        );
        assert_eq!(
            ServiceType::new(0x05).service_type().effective().name(),
            None
        );

        assert_eq!(
            EpsUpdateResult::new(0x0c).update_result().effective(),
            UpdateResult::TaUpdatedAndIsrActivated
        );
        assert_eq!(
            EpsAttachResult::new(3).attach_result().effective().name(),
            None
        );

        // Table 9.9.3.7.1: fallbacks differ by direction, and bit 4 is
        // spare from the network.
        let detach = UeDetachType::new(0x0d);
        assert_eq!(
            detach.ue_detach_kind().effective(),
            UeDetachKind::CombinedEpsImsiDetach
        );
        assert!(detach.switch_off());
        assert_eq!(UeDetachKind::named(detach.value & 0x07), None);
        assert_eq!(
            NetworkDetachType::new(0x0d)
                .network_detach_kind()
                .effective(),
            NetworkDetachKind::ReattachNotRequired
        );
        let network = NetworkDetachType::from(NetworkDetachKind::ImsiDetach);
        assert_eq!(network.value, 3);
    }

    #[test]
    fn mobile_identities_check_type_bits_on_receipt() {
        // TS 24.008 Table 10.5.4: an EMM IDENTITY RESPONSE sends "No
        // Identity" as three zero octets.
        let none = MobileIdentity::from_no_identity();
        assert!(none.is_no_identity() && none.is_well_formed());
        assert!(MobileIdentity::new(vec![0]).is_no_identity());

        let tmsi = MobileIdentity::new(vec![0xf4, 1, 2, 3, 4, 0xff]);
        assert_eq!(tmsi.as_tmsi(), Some(0x0102_0304));
        // A receiver reads the type of identity only: bits 8 to 5 are coded
        // "1111" but a TMSI without them is still a TMSI, as in 5GS.
        let unfilled = MobileIdentity::new(vec![0x04, 1, 2, 3, 4]);
        assert_eq!(unfilled.as_tmsi(), Some(0x0102_0304));
        assert!(!unfilled.is_well_formed());
        assert_eq!(MobileIdentity::new(vec![0xf1, 1, 2, 3, 4]).as_tmsi(), None);
        assert!(!tmsi.is_well_formed());
        assert!(MobileIdentity::from_tmsi(7).is_well_formed());

        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let guti = GutiEps::new(plmn, 0x8001, 1, 0xc000_0001);
        let mut received = guti.to_nas_octets().to_vec();
        received.push(0);
        let identity = EpsMobileIdentity::new(received);
        assert_eq!(identity.as_guti(), Some(guti));
        assert_eq!(identity.plmn(), Some(guti.plmn()));
        assert!(!identity.is_well_formed());

        let mut unfilled = guti.to_nas_octets().to_vec();
        unfilled[0] = 0x06;
        let identity = EpsMobileIdentity::new(unfilled);
        assert_eq!(identity.as_guti(), Some(guti));
        assert_eq!(identity.plmn(), Some(guti.plmn()));
        assert!(!identity.is_well_formed());
        let mut imsi = guti.to_nas_octets().to_vec();
        imsi[0] = 0xf1;
        assert_eq!(EpsMobileIdentity::new(imsi).as_guti(), None);
        assert!(EpsMobileIdentity::from(guti).is_well_formed());
        assert_eq!(identity.identity_type_raw(), Some(6));
    }

    #[test]
    fn location_and_calling_party_ies_decode() {
        let lai = Lai {
            plmn: Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
            lac: 0x1234,
        };
        let ie = LocationAreaIdentification::from(lai);
        assert_eq!(ie.value, [0x02, 0xf8, 0x39, 0x12, 0x34]);
        assert_eq!(ie.lai(), Some(lai));

        // International number +33 1 23 with octet 3a (restricted, network provided).
        let number = CallingPartyNumber {
            type_of_number: 1,
            numbering_plan: 1,
            presentation_screening: Some((1, 3)),
            digits: "33123".into(),
        };
        let cli = Cli::from_number(&number).unwrap();
        assert_eq!(cli.value, [0x11, 0xa3, 0x33, 0x21, 0xf3]);
        assert_eq!(cli.number(), Some(number));
        assert_eq!(
            Cli::new(vec![0x91, 0x21])
                .number()
                .unwrap()
                .presentation_screening,
            None
        );
        // Bits 5 to 3 of octet 3a are spare (Wireshark: "Spare bit(s)"): the
        // CLI of a received CS SERVICE NOTIFICATION keeps them.
        let message =
            crate::nas_eps::Message::decode_owned(&hex::decode("076401600401bc214365").unwrap())
                .unwrap();
        let crate::nas_eps::Message::Emm(
            _,
            crate::nas_eps::EmmMessage::CsServiceNotification(notification),
        ) = message
        else {
            panic!("expected CS SERVICE NOTIFICATION");
        };
        let cli = notification.cli.unwrap();
        assert_eq!(cli.number().unwrap().digits, "1234");
        assert!(!cli.is_well_formed());

        let nri = NetworkResourceIdentifierContainer::from_nri(0x3ff).unwrap();
        assert_eq!(
            (nri.value.as_slice(), nri.nri()),
            ([0xff, 0xc0].as_slice(), Some(0x3ff))
        );
        assert_eq!(
            NetworkResourceIdentifierContainer::new(vec![0x01, 0x7f]).nri(),
            Some(0x05)
        );
        assert_eq!(
            SmsServicesStatus::new(0x0d).status().effective().name(),
            None
        );
        assert_eq!(SmsServicesStatus::new(0x0d).status_raw(), 5);
    }

    #[test]
    fn paging_and_drx_ies_apply_receive_rules() {
        // DRX parameter: SPLIT PG CYCLE CODE 70 is 79; reserved 99 reads as 1;
        // S1 DRX 1010 reads as "not specified".
        let drx = DrxParameter::new(vec![70, 0xab]);
        assert_eq!(drx.split_pg_cycle(), Some(79));
        assert_eq!(DrxParameter::new(vec![99, 0]).split_pg_cycle(), Some(1));
        assert_eq!(DrxParameter::new(vec![0, 0]).split_pg_cycle(), Some(704));
        assert_eq!(drx.s1_drx_value().effective(), S1DrxValue::NotSpecified);
        assert_eq!((drx.split_on_ccch(), drx.non_drx_timer()), (true, 3));
        let built = DrxParameter::from_fields(10, S1DrxValue::T128, false, 0).unwrap();
        assert_eq!(built.value, [10, 0x80]);
        assert!(built.is_well_formed() && !drx.is_well_formed());

        let nb = NbS1DrxParameter::new(vec![0xf7]);
        assert_eq!(nb.drx_value().effective(), NbS1DrxValue::NotSpecified);
        assert_eq!(nb.drx_value_raw(), 7);
        assert!(!nb.is_well_formed());
        assert!(NbS1DrxParameter::from(NbS1DrxValue::T1024).is_well_formed());
        assert_eq!(
            ImsiOffset::from_imsi_offset(0x1234).imsi_offset(),
            Some(0x1234)
        );
        assert_eq!(DcnId::from_dcn_id(7).dcn_id(), Some(7));

        let restriction = PagingRestriction::from_restriction(
            PagingRestrictionType::AllRestrictedExceptSpecifiedPdnConnections,
            &[EpsBearerId(5), EpsBearerId(9)],
        )
        .unwrap();
        assert_eq!(restriction.value, [3, 0x20, 0x02]);
        assert_eq!(
            restriction.unrestricted_ebis(),
            Some(vec![EpsBearerId(5), EpsBearerId(9)])
        );
        assert!(restriction.is_well_formed());
        assert!(
            PagingRestriction::from_restriction(
                PagingRestrictionType::AllRestricted,
                &[EpsBearerId(5)]
            )
            .is_err()
        );
        assert_eq!(
            EpsAdditionalRequestResult::new(vec![0xfe]).paging_restriction_decision(),
            Some(PagingRestrictionDecision::PagingRestrictionIsRejected)
        );

        let availability = UeRadioCapabilityIdAvailability::new(vec![0x05]);
        assert_eq!(availability.is_available(), Some(false));
        assert!(UeRadioCapabilityIdRequest::from_requested(true).is_requested());

        let voice = VoiceDomainPreferenceAndUeUsageSetting::from_fields(
            VoiceDomainPreference::ImsPsVoicePreferred,
            true,
        )
        .unwrap();
        assert_eq!(voice.value, [0x07]);
        assert_eq!(
            voice.voice_domain_preference().effective(),
            VoiceDomainPreference::ImsPsVoicePreferred
        );

        let list = SAndFMonitoringList::Present(vec![3, 4]);
        let parameters =
            SAndFSatelliteOperationParameters::from_fields(Some(600), Some(70_000), &list).unwrap();
        assert!(parameters.is_well_formed());
        assert_eq!(parameters.wait_time(), Some(600));
        assert_eq!(parameters.uplink_delivery_time(), Some(70_000));
        assert_eq!(parameters.monitoring_list(), Some(list));
        // SFMLI 11 is unused and read as "not present".
        assert_eq!(
            SAndFSatelliteOperationParameters::new(vec![0x0c]).monitoring_list(),
            Some(SAndFMonitoringList::NotPresent)
        );
    }

    #[test]
    fn cause_values_apply_receive_rules() {
        // Table 9.9.3.9.1: unlisted EMM causes are treated as #111.
        let emm = EmmCause::new(0x04);
        assert_eq!(emm.cause().name(), None);
        assert_eq!(
            emm.cause_received(),
            EmmCauseValue::ProtocolErrorUnspecified
        );
        assert_eq!(emm.description(), "Unknown EMM cause 0x04");
        assert_eq!(EmmCauseValue::named(0x04), None);
        let mut emm = EmmCause::new(0);
        emm.set_cause(EmmCauseValue::IllegalUe).unwrap();
        assert_eq!((emm.value, emm.description()), (3, "Illegal UE".into()));

        // Table 9.9.4.4.1: the UE uses #34 and the network #111, including
        // for the unused value 0x2E (NOTE 2).
        let esm = EsmCause::new(0x2e);
        assert_eq!(
            esm.cause_for_ue(),
            EsmCauseValue::ServiceOptionTemporarilyOutOfOrder
        );
        assert_eq!(
            esm.cause_for_network(),
            EsmCauseValue::ProtocolErrorUnspecified
        );
        assert_eq!(
            EsmCause::new(0x1a).cause_for_ue(),
            EsmCauseValue::InsufficientResources
        );
    }

    #[test]
    fn negotiated_qos_applies_24008_receive_rules() {
        // Delay 6, reliability 1; peak 12, precedence 5; mean 20; interactive;
        // MBR UL 64 kbps; MBR DL 8640 kbps with extended-2 0x01; GBR UL 0 kbps;
        // GBR DL 0 kbps with extended 0x4b.
        let mut value = vec![
            0x31, 0xc5, 0x14, 0x63, 0x96, 0x40, 0xfe, 0x74, 0x4b, 0xff, 0xfe, 0x13,
        ];
        value.extend([0x4b, 0x4b, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
        let qos = QualityOfService::new(value);
        // Receivers apply the documented fallback rules, but a network sender
        // must not emit these reserved and unused assignments.
        assert!(!qos.is_well_formed());
        assert_eq!(
            (qos.delay_class(), qos.reliability_class()),
            (Some(4), Some(2))
        );
        assert_eq!(
            (qos.peak_throughput(), qos.precedence_class()),
            (Some(1), Some(2))
        );
        assert_eq!(qos.mean_throughput(), Some(31));
        assert_eq!(qos.traffic_class_raw(), Some(3));
        assert_eq!(qos.transfer_delay_raw(), Some(0x12));
        assert_eq!(qos.signalling_indication(), Some(true));
        assert_eq!(qos.source_statistics_descriptor_raw(), Some(3));
        assert_eq!(qos.mbr_ul(), Some(EpsBitRate::Kbps(64)));
        assert_eq!(qos.mbr_dl(), Some(EpsBitRate::Kbps(260_000)));
        assert_eq!(qos.gbr_ul(), Some(EpsBitRate::Kbps(0)));
        assert_eq!(qos.gbr_dl(), Some(EpsBitRate::Kbps(17_000)));

        // Reserved codes, spare bits, and an odd extension length.
        let reserved = QualityOfService::new(vec![0xff, 0xff, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            (reserved.delay_class(), reserved.reliability_class()),
            (None, None)
        );
        assert_eq!(
            (reserved.peak_throughput(), reserved.precedence_class()),
            (None, None)
        );
        assert_eq!(reserved.mean_throughput(), None);
        assert_eq!(reserved.mbr_ul(), Some(EpsBitRate::SubscribedOrReserved));
        assert!(!reserved.is_well_formed());
        assert_eq!(QualityOfService::new(vec![0x23]).mbr_ul(), None);

        // TS 24.008 table 10.5.156 network-assigned values, including all
        // three bitrate tiers.  Each non-zero extension requires the sentinel
        // in the preceding tier.
        let valid = QualityOfService::new(vec![
            0x0b, 0x11, 0x01, 0x29, 0x96, 0xfe, 0xfe, 0x11, 0x05, 0xfe, 0xfe, 0x10, 0xfa, 0xfa,
            0xfa, 0xfa, 0x01, 0x01, 0x01, 0x01,
        ]);
        assert!(valid.is_well_formed());

        let all_zero = QualityOfService::new(vec![0; 12]);
        assert!(!all_zero.is_well_formed());
        let mut invalid_extension = valid.clone();
        invalid_extension.value[12] = 0xfb;
        assert!(!invalid_extension.is_well_formed());
        let mut missing_base_sentinel = valid;
        missing_base_sentinel.value[6] = 0xfd;
        assert!(!missing_base_sentinel.is_well_formed());
    }

    #[test]
    fn key_set_identifiers_expose_ksi_tsc_and_no_key() {
        let ksi = KeySetIdentifier::default();
        assert!(ksi.no_key_available());
        let mut mapped = ksi;
        mapped.set_ksi(3).unwrap();
        mapped.set_tsc(true);
        assert_eq!((mapped.ksi(), mapped.tsc(), mapped.value), (3, true, 0x0b));
        assert_eq!(
            mapped.key_set_identifier(),
            KeySetIdentifierValue::Mapped(3)
        );
        let non_current = KeySetIdentifier::new(0x0a);
        assert!(non_current.tsc());

        let cksn = CipheringKeySequenceNumber::default();
        assert!(cksn.no_key_available());
        assert_eq!(cksn.key_sequence_number_strict(), None);
        let mut cksn = cksn;
        cksn.set_key_sequence_number(4).unwrap();
        assert_eq!(cksn.key_sequence_number_strict(), Some(4));
        assert!(CipheringKeySequenceNumber::from_key_sequence_number(8).is_err());
    }

    #[test]
    fn selected_algorithms_ignore_spare_bits_on_receipt() {
        // TS 24.007 §11.1.4: spare bits 8 and 4 are accepted as 0 or 1.
        let received = SecurityAlgorithms::new(0xaa);
        assert_eq!(received.ciphering(), Ok(Algorithm::Aes));
        assert_eq!(received.integrity(), Ok(Algorithm::Aes));
        assert!(!received.is_well_formed());
        let mut built = SecurityAlgorithms::from_algorithms(Algorithm::Null, Algorithm::Aes);
        built.set_ciphering(Algorithm::Zuc);
        assert_eq!(built.value, 0x32);
        assert!(built.is_well_formed());
    }

    #[test]
    fn n1_and_ms_network_capabilities_decode_their_bits() {
        let mut n1 = N1UeNetworkCapability::default();
        n1.set_cp_ciot(true);
        n1.set_pnb_ciot(PreferredCiotBehavior::UserPlane).unwrap();
        assert_eq!(n1.value, [0x21]);
        assert!(!n1.n3_data(), "N3 data transfer supported");
        assert_eq!(n1.pnb_ciot(), PreferredCiotBehavior::UserPlane);
        // Longer TLV 3-15 values are valid; only octet 3 is defined.
        assert!(N1UeNetworkCapability::new(vec![0x7f, 0x00]).is_well_formed());
        assert!(!N1UeNetworkCapability::new(vec![0x80]).is_well_formed());
        assert!(N1UeNetworkCapability::new(vec![0x02]).n3_data());

        // UCS2, SS 01, R99 / GEA2-GEA3 / EMM combined, ISR, EPC.
        let ms = MsNetworkCapability::new(vec![0x15, 0x60, 0x34, 0x00]);
        assert!(ms.ucs2() && ms.revision_level_indicator() && !ms.gea1());
        assert_eq!(ms.ss_screening_indicator(), Some(1));
        assert!(ms.supports_gea(2) && ms.supports_gea(3) && !ms.supports_gea(4));
        assert!(ms.emm_combined() && ms.isr() && ms.epc() && !ms.srvcc());
        assert!(ms.is_well_formed());
        assert!(!MsNetworkCapability::new(vec![0x80, 0x00]).is_well_formed());
        let mut dcnr = MsNetworkCapability::new(vec![0x10, 0x00]);
        dcnr.set_dcnr(true);
        assert_eq!(
            (dcnr.value.as_slice(), dcnr.value.len()),
            (&[0x10, 0, 0, 0x01][..], 4)
        );
    }

    #[test]
    fn additional_security_capability_nonces_and_hashes() {
        use Algorithm::{Aes, Null, Snow3g, Zuc};
        let mut additional =
            UeAdditionalSecurityCapability::from_algorithms(&[Null, Snow3g, Aes], &[Snow3g, Aes]);
        assert!(additional.supports_ea(Algorithm::Aes) && !additional.supports_ea(Algorithm::Zuc));
        assert!(
            additional.supports_ia(Algorithm::Snow3g) && !additional.supports_ia(Algorithm::Null)
        );
        additional.set_ea(Zuc, true).set_ia(Aes, false);
        assert_eq!(additional.value, [0xf0, 0x00, 0x40, 0x00]);
        assert!(additional.is_well_formed());

        assert_eq!(Nonce::from_nonce(0x0102_0304).value, [1, 2, 3, 4]);
        assert_eq!(Nonce::new(vec![1, 2, 3, 4]).nonce(), Some(0x0102_0304));
        assert_eq!(Nonce::new(vec![1, 2, 3]).nonce(), None);
        let signature = PTmsiSignature::from_p_tmsi_signature(0x00ab_cdef).unwrap();
        assert_eq!(signature.p_tmsi_signature(), Some(0x00ab_cdef));
        assert!(PTmsiSignature::from_p_tmsi_signature(0x0100_0000).is_err());

        // HashMME of capture packet 37.
        let hash = HashMme::from_hash_mme([0xb1, 0xe1, 0x11, 0x5a, 0x6c, 0x47, 0xa7, 0x50]);
        assert_eq!(hash.hash_mme().unwrap()[0], 0xb1);
        assert!(hash.is_well_formed());
    }

    #[test]
    fn replayed_nas_message_container_carries_plain_attach_or_tau_request() {
        let attach = crate::nas_eps::Message::decode_owned(
            &hex::decode("07410108991007000020160605e0e000000000250243d011d1271d8080211001000010810600000000830600000000000a00000d00001000c0d0c1").unwrap(),
        )
        .unwrap();
        let container = ReplayedNasMessageContainer::from_emm_message(&attach).unwrap();
        assert_eq!(container.decode_as_emm_message().unwrap(), attach);
        let protected = ReplayedNasMessageContainer::new(
            hex::decode("17830224400307410108991007000020160605e0e000000000250243d011d1271d8080211001000010810600000000830600000000000a00000d00001000c0d0c1").unwrap(),
        );
        assert!(protected.decode_as_emm_message().is_err());
    }

    #[test]
    fn small_flag_ies_have_setters_and_generic_container_type_ranges() {
        let mut properties = DeviceProperties::new(0);
        properties.set_low_priority(true);
        assert_eq!(properties.value, 1);
        assert!(NetworkPolicy::new(0x0f).unsecured_redirection_forbidden());
        let mut features = MsNetworkFeatureSupport::new(0);
        features.set_extended_periodic_timers_supported(true);
        assert!(features.extended_periodic_timers_supported());
        let requested = AdditionalInformationRequested::from_cipher_key_data_requested(true);
        assert!(requested.cipher_key_data_requested() && requested.is_well_formed());
        let container = GenericMessageContainerType::new(0x80);
        assert!(container.is_reserved() && container.container_type().name().is_none());
        let mut lcs = container;
        lcs.set_container_type(GenericMessageContainerTypeValue::Lcs)
            .unwrap();
        assert_eq!((lcs.value, lcs.is_reserved()), (2, false));
    }

    #[test]
    fn release_assistance_and_ue_status_match_5gs_helpers() {
        let release = ReleaseAssistanceIndication::from(DownlinkDataExpected::SingleDlThenNone);
        assert_eq!(
            release.ddx().effective(),
            DownlinkDataExpected::SingleDlThenNone
        );
        assert_eq!(release.ddx_raw(), 2);
        assert_eq!(
            ReleaseAssistanceIndication::new(3).ddx().effective().name(),
            None
        );

        let status = UeStatus::default().with_n1_mode_reg(true);
        assert!(status.n1_mode_reg());
        assert!(!status.s1_mode_reg());
        assert_eq!(status.value, [0x02]);
    }

    #[test]
    fn additional_result_tmsi_priority_and_musim_request_helpers() {
        let result = AdditionalUpdateResult::from(AdditionalUpdateResultValue::SmsOnly);
        assert_eq!(
            result.result().effective(),
            AdditionalUpdateResultValue::SmsOnly
        );
        assert_eq!(
            AdditionalUpdateResult::new(3).result().effective().name(),
            None
        );

        let tmsi = TmsiStatus::from_valid_tmsi(true);
        assert!(tmsi.has_valid_tmsi());
        assert_eq!(tmsi.value, 1);

        let priority = RadioPriority::from(RadioPriorityLevel::Two);
        assert_eq!(priority.priority_level(), RadioPriorityLevel::Two);
        assert_eq!(
            RadioPriority::new(0).priority_level().effective(),
            RadioPriorityLevel::Four
        );

        let request = UeRequestType::from(UeRequestTypeValue::RejectionOfPaging);
        assert_eq!(
            request.request_type().effective(),
            UeRequestTypeValue::RejectionOfPaging
        );
        assert_eq!(request.request_type_raw(), 2);
        assert_eq!(
            UeRequestType::new(vec![3])
                .request_type()
                .effective()
                .name(),
            None
        );
    }

    #[test]
    fn update_type_and_authentication_rand_helpers() {
        let mut update = AdditionalUpdateType::default()
            .with_sms_only(true)
            .with_signalling_active(true);
        (update.set_preferred_ciot_behavior(PreferredCiotBehavior::ControlPlane)).unwrap();
        assert_eq!(update.value, 0x07);
        assert!(update.sms_only());
        assert!(update.signalling_active());
        assert_eq!(
            update.preferred_ciot_behavior().effective(),
            PreferredCiotBehavior::ControlPlane
        );
        assert_eq!(
            AdditionalUpdateType::new(0x0c)
                .preferred_ciot_behavior()
                .effective()
                .name(),
            None
        );

        let rand = [0xa5; 16];
        assert_eq!(
            AuthenticationParameterRand::from_rand(rand).rand(),
            Some(&rand)
        );
        assert_eq!(AuthenticationParameterRand::new(vec![0; 15]).rand(), None);
        assert!(ControlPlaneOnlyIndication::control_plane_only().cpoi());
        assert_eq!(CsfbResponse::from_accepted(true).accepted(), Some(true));
        assert_eq!(CsfbResponse::new(3).accepted(), None);
        assert_eq!(CsfbResponse::new(3).accepted_raw(), 3);
    }

    #[test]
    fn scalar_ie_accessors_preserve_reserved_wire_values() {
        use crate::common::{Decode, Encode};

        let cause = ExtendedEmmCause::default()
            .with_eutran_not_allowed(true)
            .with_nb_iot_not_allowed(true);
        assert_eq!(cause.value, 0x05);
        assert!(cause.eutran_not_allowed());
        assert!(!cause.eps_optimization_not_supported());
        assert!(cause.nb_iot_not_allowed());
        assert!(!cause.satellite_eutran_not_allowed());

        // A half octet in an octet of its own keeps the other half.
        let status = SmsServicesStatus::decode(&[0xe5]).unwrap();
        assert_eq!(status.status().effective().name(), None);
        assert_eq!(status.encode().unwrap(), [0xe5]);
        assert_eq!(
            SmsServicesStatus::from(SmsServicesStatusValue::Congestion).value,
            3
        );

        assert_eq!(
            GenericMessageContainerType::new(0x80)
                .container_type()
                .effective()
                .name(),
            None
        );
        assert_eq!(
            GenericMessageContainerType::from(GenericMessageContainerTypeValue::Lpp).value,
            1
        );
        assert_eq!(
            UeRadioCapabilityIdDeletionIndication::new(7)
                .deletion_request()
                .effective(),
            RadioCapabilityIdDeletionRequest::NotRequested
        );
        assert_eq!(
            UeRadioCapabilityIdDeletionIndication::new(7).deletion_request_raw(),
            7
        );
        assert_eq!(RadioCapabilityIdDeletionRequest::named(7), None);
        // A non-current native identifier is checked by its message.
        assert_eq!(
            KeySetIdentifier::from(KeySetIdentifierValue::Mapped(1)).value,
            0x09
        );
        assert_eq!(
            KeySetIdentifier::from(KeySetIdentifierValue::NoKey).value,
            7
        );
        assert_eq!(
            LlcServiceAccessPointIdentifier::from_sapi(3)
                .unwrap()
                .sapi(),
            Some(3)
        );
        assert!(LlcServiceAccessPointIdentifier::from_sapi(4).is_err());
        assert_eq!(
            TimeZone::from_quarter_hours(-14).unwrap().quarter_hours(),
            -14
        );
        assert!(TimeZone::from_quarter_hours(80).is_err());
        assert!(TimeZone::from_quarter_hours(-128).is_err());
    }

    #[test]
    fn requested_identity_security_and_feature_bits() {
        assert_eq!(
            IdentityType2::from(IdentityType::Imeisv).identity_type(),
            IdentityType::Imeisv
        );
        // No identity and a TMGI are not asked for
        for unasked in [IdentityType::NoIdentity, IdentityType::Tmgi] {
            let request = IdentityRequest::new(unasked);
            assert_eq!(request.check().len(), 1);
        }
        assert_eq!(IdentityType2::new(0xf7).identity_type_raw(), 7);
        // TS 24.008 Table 10.5.142: other values are interpreted as IMSI.
        assert_eq!(IdentityType2::new(7).identity_type(), IdentityType::Imsi);
        assert_eq!(IdentityType2::new(5).identity_type_strict(), None);
        assert_eq!(IdentityType2::new(7).identity_type_strict(), None);
        assert!(ImeisvRequest::from_requested(true).is_requested());
        assert!(!ImeisvRequest::new(2).is_requested());
        assert_eq!(
            RequestType::from(RequestTypeValue::EmergencyHandover)
                .request_type()
                .effective(),
            RequestTypeValue::EmergencyHandover
        );
        assert_eq!(RequestType::new(5).request_type().name(), None);
        assert!(EsmInformationTransferFlag::from_required(true).is_required());

        let feature = EpsNetworkFeatureSupport::new(vec![0x83, 0x09, 0x01]);
        assert!(feature.ims_vops() && feature.emc_bs() && feature.cp_ciot());
        assert!(feature.up_ciot() && feature.epco() && feature.ncr());
        assert!(!EpsNetworkFeatureSupport::new(vec![0]).epco());
        // CS-LCS, S1-U data and OHR-CP CIoT receiver rules (Table 9.9.3.12A.1).
        let lcs = EpsNetworkFeatureSupport::new(vec![0x10, 0x00, 0x40]);
        assert_eq!(lcs.cs_lcs(), CsLcsSupport::NotSupported);
        assert!(lcs.s1u_data_supported() && !lcs.ohr_cp_ciot_supported());
        assert!(lcs.is_well_formed());
        let reserved = EpsNetworkFeatureSupport::new(vec![0x18, 0x00, 0x80]);
        assert_eq!((reserved.cs_lcs().name(), reserved.cs_lcs_raw()), (None, 3));
        assert!(!reserved.is_well_formed());
        let mut built = EpsNetworkFeatureSupport::default();
        built.set_cs_lcs(CsLcsSupport::Supported).unwrap();
        built.set_iwk_n26(true);
        built.set_ptcc(true);
        assert_eq!(built.value, [0x08, 0x40, 0x10]);
        assert_eq!(built.value.len(), 3);

        let mut replayed = UeSecurityCapability::new(vec![0, 0]);
        replayed
            .set_eea(Algorithm::Aes, true)
            .set_eia(Algorithm::Snow3g, true);
        assert!(replayed.supports_eea(Algorithm::Aes));
        assert!(replayed.supports_eia(Algorithm::Snow3g));
    }

    #[test]
    fn extended_drx_retry_and_eps_rate_helpers() {
        let mut drx = ExtendedDrxParameters::new(vec![]);
        drx.set_paging_time_window(0xa).unwrap();
        drx.set_edrx_value(3).unwrap();
        assert_eq!(drx.value, [0xa3]);
        assert_eq!(drx.value.len(), 1);
        assert_eq!((drx.paging_time_window(), drx.edrx_value()), (10, 3));

        let retry = ReAttemptIndicator::default().with_eplmnc_not_allowed(true);
        assert_eq!(retry.value, [0x02]);
        assert!(retry.eplmnc_not_allowed());
        assert!(!retry.ratc_not_allowed());

        assert!(ServingPlmnRateControl::from_rate(9).is_err());
        let limited = ServingPlmnRateControl::from_rate(10).unwrap();
        assert_eq!(limited.value, [0, 10]);
        assert_eq!(limited.rate(), Some(10));
        assert!(!limited.is_unrestricted());
        let unlimited = ServingPlmnRateControl::from_rate(u16::MAX).unwrap();
        assert!(unlimited.is_unrestricted());
        assert_eq!(ServingPlmnRateControl::new(vec![0, 9]).rate(), None);
    }

    #[test]
    fn paging_and_unavailability_flags_match_payload_lengths() {
        assert!(PagingRestriction::new(vec![1]).is_well_formed());
        assert!(PagingRestriction::new(vec![3, 0x02, 0xff]).is_well_formed());
        assert!(!PagingRestriction::new(vec![3]).is_well_formed());
        assert!(!PagingRestriction::new(vec![3, 0x01, 0xff]).is_well_formed());
        assert!(EpsAdditionalRequestResult::new(vec![2]).is_well_formed());
        assert!(!EpsAdditionalRequestResult::new(vec![3]).is_well_formed());

        for flags in [0, 0x08, 0x10, 0x18] {
            let mut value = vec![flags];
            value.resize(
                1 + 3 * ((flags & 0x08 != 0) as usize + (flags & 0x10 != 0) as usize),
                0,
            );
            assert!(UnavailabilityInformation::new(value.clone()).is_well_formed());
            value.push(0);
            assert!(!UnavailabilityInformation::new(value).is_well_formed());
        }
        for flags in [0, 0x02, 0x04, 0x06] {
            let mut value = vec![flags];
            value.resize(
                1 + 3 * ((flags & 0x02 != 0) as usize + (flags & 0x04 != 0) as usize),
                0,
            );
            assert!(UnavailabilityConfiguration::new(value.clone()).is_well_formed());
            value.pop();
            assert!(!UnavailabilityConfiguration::new(value).is_well_formed());
        }
    }

    #[test]
    fn delegated_codec_drx_and_daylight_fields_follow_24_008() {
        let codecs = SupportedCodecList::new(vec![0, 1, 0xff, 4, 2, 0x12, 0x34]);
        assert_eq!(
            codecs.codec_bitmaps(),
            Ok(vec![(0, vec![0xff]), (4, vec![0x12, 0x34])])
        );
        assert!(
            SupportedCodecList::new(vec![0, 2, 0xff])
                .codec_bitmaps()
                .is_err()
        );
        assert!(DrxParameter::new(vec![98, 0x90]).is_well_formed());
        assert!(!DrxParameter::new(vec![99, 0x90]).is_well_formed());
        assert!(!DrxParameter::new(vec![98, 0x50]).is_well_formed());
        assert!(DaylightSavingTime::new(vec![2]).is_well_formed());
        assert!(!DaylightSavingTime::new(vec![0xff]).is_well_formed());
    }

    #[test]
    fn emergency_and_spare_bit_fields_follow_delegated_rules() {
        assert!(EmergencyNumberList::new(vec![2, 0, 0x11]).is_well_formed());
        assert!(!EmergencyNumberList::new(vec![5, 0, 0x11]).is_well_formed());
        assert!(ExtendedEmergencyNumberList::new(vec![0, 1, 0x11, 0]).is_well_formed());
        assert!(!ExtendedEmergencyNumberList::new(vec![0, 5, 0x11, 0]).is_well_formed());
        assert!(VoiceDomainPreferenceAndUeUsageSetting::new(vec![7]).is_well_formed());
        assert!(!VoiceDomainPreferenceAndUeUsageSetting::new(vec![0xf8]).is_well_formed());
        assert!(N1UeNetworkCapability::new(vec![0x7f]).is_well_formed());
        assert!(!N1UeNetworkCapability::new(vec![0x80]).is_well_formed());
        assert!(NetworkResourceIdentifierContainer::new(vec![0x12, 0xc0]).is_well_formed());
        assert!(!NetworkResourceIdentifierContainer::new(vec![0x12, 1]).is_well_formed());
        assert!(NetworkName::new(vec![0x80]).is_well_formed());
        assert!(!NetworkName::new(vec![0xa0]).is_well_formed());
    }

    #[test]
    fn service_type_helpers_keep_receiver_fallbacks_separate_from_builders() {
        assert_eq!(
            ServiceTypeValue::from_value(3).effective(),
            ServiceTypeValue::MobileOriginatingCsFallbackOr1xCsFallback
        );
        assert_eq!(
            ServiceTypeValue::from_value(9).effective(),
            ServiceTypeValue::PacketServicesViaS1
        );
        assert_eq!(ServiceTypeValue::from_value(7).effective().name(), None);
        assert_eq!(
            ServiceType::from(ServiceTypeValue::PacketServicesViaS1).value,
            8
        );

        let cp =
            ControlPlaneServiceType::from(ControlPlaneServiceTypeValue::MobileTerminatingRequest)
                .with_active(true);
        assert_eq!(cp.value, 9);
        assert_eq!(
            cp.service_type(),
            ControlPlaneServiceTypeValue::MobileTerminatingRequest
        );
        assert!(cp.active());
        assert_eq!(
            ControlPlaneServiceTypeValue::from_value(7).effective(),
            ControlPlaneServiceTypeValue::MobileOriginatingRequest
        );
        assert_eq!(ControlPlaneServiceTypeValue::named(7), None);
        assert_eq!(
            ControlPlaneServiceType::new(0x0f).service_type().name(),
            None
        );
    }

    #[test]
    fn typed_network_and_relay_ie_accessors_preserve_valid_payloads() {
        let plmn = crate::common::plmn_at(&[0x02, 0xf8, 0x39]).unwrap();
        let list = PlmnList::from_plmns(&[plmn]).unwrap();
        assert_eq!(list.plmns(), [plmn]);
        let disaster_list = ListOfPlmnsToBeUsedInDisasterCondition::from_plmns(&[plmn]).unwrap();
        assert_eq!(disaster_list.plmns(), [plmn]);
        // Receivers ignore a truncated entry and skip an undecodable one;
        // the sender check rejects both.
        let truncated = ListOfPlmnsToBeUsedInDisasterCondition::new(vec![0x02, 0xf8, 0x39, 0x02]);
        assert_eq!(truncated.plmns(), [plmn]);
        assert!(!truncated.is_well_formed());
        let undecodable = PlmnList::new(vec![0xff, 0xff, 0xff, 0x02, 0xf8, 0x39]);
        assert_eq!(undecodable.plmns(), [plmn]);
        assert!(!undecodable.is_well_formed());
        assert!(PlmnList::from_plmns(&[plmn; 16]).is_err());
        // A PLMN identity whose digits are not decimal cannot be made.
        assert!(Plmn::from_digits([10, 0, 8], &[9, 3]).is_err());
        let sixteen = PlmnList::new([0x02, 0xf8, 0x39].repeat(16));
        assert_eq!(sixteen.plmns().len(), 15);
        assert!(ListOfPlmnsToBeUsedInDisasterCondition::new(vec![]).is_well_formed());
        assert!(MobileStationClassmark2::new(vec![0, 0, 0]).is_well_formed());
        assert!(!MobileStationClassmark2::new(vec![0x80, 0, 0]).is_well_formed());
        assert!(NbifomContainer::new(vec![1, 1, 1]).is_well_formed());
        assert!(!NbifomContainer::new(vec![]).is_well_formed());
        let nbifom = NbifomContainer::from_parameters(&[
            NbifomParameter {
                identifier: 0x09,
                contents: vec![0xff],
            },
            NbifomParameter {
                identifier: u8::from(NbifomParameterId::Status),
                contents: vec![0x07],
            },
        ])
        .unwrap();
        // An unassigned status is read as "protocol error, unspecified".
        assert_eq!(
            nbifom.status(),
            Some(NbifomStatus::ProtocolErrorUnspecified)
        );
        assert_eq!(nbifom.parameter(NbifomParameterId::Mode), None);
        assert!(!NbifomContainer::new(vec![1]).is_well_formed());
        assert!(!NbifomContainer::new(vec![1, 10]).is_well_formed());
        assert!(!NbifomContainer::new(vec![2, 1, 0]).is_well_formed());
        let default_access = NbifomContainer::new(vec![2, 1, 1]);
        assert!(default_access.is_well_formed_for(NbifomDirection::UeToNetwork));
        assert!(default_access.is_well_formed_for(NbifomDirection::NetworkToUe));
        let ip_flow_mapping = NbifomContainer::new(vec![5, 8, 7, 1, 0x41, 0, 0, 0, 0, 0]);
        assert!(ip_flow_mapping.is_well_formed_for(NbifomDirection::UeToNetwork));
        assert!(!ip_flow_mapping.is_well_formed_for(NbifomDirection::NetworkToUe));
        let wrong_h_length =
            NbifomContainer::new(vec![4, 12, 11, 1, 0x41, 0, 0x80, 0, 0, 0, 0, 0, 0, 0]);
        assert!(!wrong_h_length.is_well_formed_for(NbifomDirection::UeToNetwork));
        let mixed_ipv4_ipv6 = NbifomContainer::new(
            [vec![4, 28, 27, 1, 0x41, 0, 0x05, 0, 0, 0], vec![0; 20]].concat(),
        );
        assert!(!mixed_ipv4_ipv6.is_well_formed_for(NbifomDirection::UeToNetwork));
        let mut ciphering_set = vec![0; 32];
        ciphering_set[18] = 1;
        assert!(CipheringKeyData::new(ciphering_set.clone()).is_well_formed());
        ciphering_set[18] = 31;
        assert!(!CipheringKeyData::new(ciphering_set.clone()).is_well_formed());
        ciphering_set[18] = 1;
        ciphering_set[23] = 1;
        assert!(!CipheringKeyData::new(ciphering_set).is_well_formed());
        assert!(!PlmnList::new(vec![0x02, 0xf8, 0x39, 0]).is_well_formed());

        assert!(SAndFSatelliteOperationParameters::new(vec![0x01, 0, 1]).is_well_formed());
        assert!(SAndFSatelliteOperationParameters::new(vec![0x08, 2, 7, 8]).is_well_formed());
        assert!(!SAndFSatelliteOperationParameters::new(vec![0x01]).is_well_formed());

        let contexts = RemoteUeContextList::new(vec![1, 2, 0, 0]);
        assert_eq!(contexts.context_octets(), Some(vec![&[0, 0][..]]));
        let context = &contexts.contexts().unwrap()[0];
        assert_eq!(context.address, RemoteUeAddress::NoIpInfo);
        assert!(contexts.is_well_formed());
        let empty_identity = RemoteUeContextList::new(vec![1, 3, 1, 0, 0]);
        assert!(empty_identity.contexts().is_err());
        assert!(!empty_identity.is_well_formed());
        // §9.9.4.20 sets the minimum IE length to 5 octets: one context.
        assert_eq!(RemoteUeContextList::new(vec![0]).contexts(), Ok(vec![]));
        assert!(!RemoteUeContextList::new(vec![0]).is_well_formed());
        assert!(RemoteUeContextList::from_contexts(&[]).is_err());
        let reserved_identity = RemoteUeContextList::new(vec![1, 4, 1, 1, 0, 0]);
        assert!(reserved_identity.contexts().is_ok());
        assert!(!reserved_identity.is_well_formed());
        let reserved_address = RemoteUeContextList::new(vec![1, 2, 0, 3]);
        assert!(reserved_address.contexts().is_ok());
        assert!(!reserved_address.is_well_formed());
        let mut short_encrypted_imsi = vec![0x01];
        short_encrypted_imsi.extend([0; 15]);
        assert!(
            !RemoteUeUserIdentity {
                octets: short_encrypted_imsi
            }
            .is_well_formed()
        );
        assert!(RemoteUeContextList::new(vec![1, 0]).contexts().is_err());

        // IMSI 208930000000001 and an IPv4 address with a UDP port range.
        let context = RemoteUeContext {
            user_identities: vec![
                RemoteUeUserIdentity::from_digits(RemoteUeIdentityType::Imsi, "208930000000001")
                    .unwrap(),
                RemoteUeUserIdentity::from_encrypted_imsi([0xab; 16]),
            ],
            address: RemoteUeAddress::Ipv4 {
                address: [10, 0, 0, 2],
                port: 1500,
                udp_port_range: Some(PortRange {
                    low: 1000,
                    high: 2000,
                }),
                tcp_port_range: None,
            },
        };
        let list = RemoteUeContextList::from_contexts(core::slice::from_ref(&context)).unwrap();
        assert!(list.is_well_formed());
        let decoded = &list.contexts().unwrap()[0];
        assert_eq!(decoded, &context);
        assert_eq!(
            decoded.user_identities[0].digits().as_deref(),
            Some("208930000000001")
        );
        assert_eq!(
            decoded.user_identities[1].encrypted_imsi(),
            Some([0xab; 16])
        );
        assert_eq!(decoded.user_identities[1].digits(), None);
        // Spare bits of octet j are ignored, and port-range indicators set
        // for an IPv6 prefix are not followed.
        let ipv6 = RemoteUeContext::from_bytes(&[0, 0xfa, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(
            ipv6.address,
            RemoteUeAddress::Ipv6Prefix([1, 2, 3, 4, 5, 6, 7, 8])
        );

        let address = core::net::IpAddr::V4(core::net::Ipv4Addr::new(192, 0, 2, 1));
        let ie = PkmfAddress::from(address);
        assert_eq!(ie.address(), Some(address));
    }

    #[test]
    fn mobile_identities_and_guti_follow_eps_wire_layout() {
        let imsi = EpsMobileIdentity::from_imsi("208930000000001").unwrap();
        assert_eq!(hex::encode(&imsi.value), "2980390000000010");
        assert_eq!(
            imsi.as_imsi()
                .map(|identity| identity.to_string())
                .as_deref(),
            Some("208930000000001")
        );
        let even = EpsMobileIdentity::from_imsi("208930").unwrap();
        assert_eq!(
            even.as_imsi()
                .map(|identity| identity.to_string())
                .as_deref(),
            Some("208930")
        );
        assert!(EpsMobileIdentity::from_imsi("1").is_err());
        assert!(EpsMobileIdentity::from_imei("12").is_err());
        assert!(EpsMobileIdentity::new(vec![0x29, 0x0a]).as_imsi().is_none());
        let imei = EpsMobileIdentity::from_imei("123456789012345");
        assert_eq!(
            imei.unwrap()
                .as_imei()
                .map(|identity| identity.to_string())
                .as_deref(),
            Some("123456789012345")
        );
        let guti = GutiEps::new(
            Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
            0x1234,
            0x56,
            0x789a_bcde,
        );
        assert_eq!(hex::encode(guti.to_nas_octets()), "f602f839123456789abcde");
        assert_eq!(EpsMobileIdentity::from(guti).as_guti(), Some(guti));
    }

    #[test]
    fn tai_lists_parse_all_three_partial_list_types() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let a = TaiEps::new(plmn, 0x1234);
        let b = TaiEps::new(plmn, 0x1235);
        assert_eq!(tai_of(&a.to_nas_octets()), Some(a));
        let different = TrackingAreaIdentityList::from_tais(&[a, b]).unwrap();
        assert_eq!(
            different.value,
            [
                0x41, 0x02, 0xf8, 0x39, 0x12, 0x34, 0x02, 0xf8, 0x39, 0x12, 0x35
            ]
        );
        assert_eq!(different.tais(), [a, b]);
        let one =
            TrackingAreaIdentityList::new(vec![0x01, 0x02, 0xf8, 0x39, 0x12, 0x34, 0x12, 0x35]);
        assert_eq!(
            one.entries(),
            [TaiListEntry::OnePlmnNonConsecutive {
                plmn,
                tacs: vec![0x1234, 0x1235]
            }]
        );
        assert_eq!(one.tais(), [a, b]);
        let range = TrackingAreaIdentityList::new(vec![0x21, 0x02, 0xf8, 0x39, 0x12, 0x34]);
        assert_eq!(
            range.entries(),
            [TaiListEntry::OnePlmnConsecutive {
                plmn,
                first_tac: 0x1234,
                count: 2
            }]
        );
        assert_eq!(range.tais(), [a, b]);
        assert!(range.is_well_formed());
        for refused in [
            [0x61, 0x02, 0xf8, 0x39, 0x12, 0x34],
            [0x81, 0x02, 0xf8, 0x39, 0x12, 0x34],
        ] {
            assert!(!TrackingAreaIdentityList::new(refused).receiver_syntax_is_valid());
        }
    }

    #[test]
    fn pdn_qos_ambr_bearer_and_capability_accessors() {
        let pdn = PdnAddressValue::Ipv4v6 {
            ipv6_interface_id: [1; 8],
            ipv4: [192, 0, 2, 1],
        };
        assert_eq!(PdnAddress::from(pdn).pdn_address(), Some(pdn));
        assert!(PdnAddressValue::from_bytes(&[3, 0, 0, 0, 0]).is_none());
        let ambr = ApnAmbr {
            downlink: 1,
            uplink: 2,
            extension: Some([3, 4]),
            extension2: Some([5, 6]),
        };
        assert_eq!(
            ApnAggregateMaximumBitRate::from_ambr(ambr).unwrap().ambr(),
            Ok(ambr)
        );
        assert!(ApnAmbr::from_bytes_strict(&[1, 2, 3]).is_none());
        assert_eq!(ApnAmbr::from_bytes(&[1, 2, 3]).unwrap().extension, None);
        let qos = EpsQos {
            qci: 9,
            bit_rates: Some([1, 2, 3, 4]),
            extension: None,
            extension2: None,
        };
        assert_eq!(EpsQualityOfService::from_qos(qos).unwrap().qos(), Ok(qos));
        assert!(qos.qci_is_network_valid());
        assert!(!EpsQos { qci: 11, ..qos }.qci_is_network_valid());
        assert!(EpsQos { qci: 65, ..qos }.qci_is_network_valid());
        assert!(EpsQos::from_bytes_strict(&[9, 1, 2]).is_none());
        assert_eq!(EpsQos::from_bytes(&[9, 1, 2]).unwrap().bit_rates, None);
        let mut status = EpsBearerContextStatus::from_bearers(&[
            EpsBearerId(1),
            EpsBearerId(5),
            EpsBearerId(15),
        ])
        .unwrap();
        assert_eq!(status.value, [0x22, 0x80]);
        assert_eq!(status.active_bearers(), [1, 5, 15].map(EpsBearerId));
        status.set_active(EpsBearerId(1), false).unwrap();
        assert!(status.is_well_formed() && !status.is_active(EpsBearerId(1)));
        assert!(EpsBearerContextStatus::from_bearers(&[EpsBearerId(0)]).is_err());
        // TS 24.007 §11.1.4 and §11.4.2: the spare EBI(0) bit and extra
        // octets are ignored on receipt.
        let received = EpsBearerContextStatus::new(vec![0x21, 0x00, 0xff]);
        assert_eq!(received.active_bearers(), [EpsBearerId(5)]);
        assert!(!received.is_well_formed());
        let mut short = EpsBearerContextStatus::new(vec![]);
        short.set_active(EpsBearerId(9), true).unwrap();
        assert_eq!(
            (short.value.len(), short.value.as_slice()),
            (2, [0x00, 0x02].as_slice())
        );
        let hc = HeaderCompressionConfigurationStatus::from_not_used_ebis(&[
            EpsBearerId(6),
            EpsBearerId(8),
        ])
        .unwrap();
        assert_eq!(hc.value, [0x40, 0x01]);
        assert_eq!(hc.is_configuration_used(EpsBearerId(5)), Some(true));
        assert_eq!(hc.not_used_ebis(), [6, 8].map(EpsBearerId));
        assert_eq!(hc.is_configuration_used(EpsBearerId(0)), None);
        let mut capability = UeNetworkCapability::new(vec![0, 0]);
        capability
            .set_eea(Algorithm::Aes, true)
            .set_eia(Algorithm::Aes, true);
        assert_eq!(capability.value, [0x20, 0x20]);
        assert!(capability.supports_eea(Algorithm::Aes));
        assert!(!capability.supports_eia(Algorithm::Snow3g));
    }

    #[test]
    fn typed_eps_ie_accessors_follow_spec_fallbacks() {
        assert_eq!(
            EpsAttachType::new(0).attach_type().effective(),
            AttachType::EpsAttach
        );
        assert_eq!(PdnType::new(4).pdn_type().effective(), PdnTypeValue::Ipv6);
        assert_eq!(PdnType::from(PdnTypeValue::Ethernet).value, 6);
    }

    #[test]
    fn apn_labels_match_the_5gs_dnn_wire_form() {
        let apn = AccessPointName::from_string("internet.example").unwrap();
        let dnn = crate::nas_5gs::Dnn::new(apn.value.clone());
        assert_eq!(apn.as_string().as_deref(), Some("internet.example"));
        assert_eq!(dnn.as_string(), apn.as_string());
        assert_eq!(
            AccessPointName::from_string("internet.example")
                .unwrap()
                .value,
            apn.value
        );
        assert!(AccessPointName::from_string("invalid..apn").is_err());
    }

    /// A SECURITY MODE COMMAND repeats the algorithms that the UE sent
    /// (TS 24.301 §5.4.3.2).
    #[test]
    fn replayed_capabilities_are_made_from_what_the_ue_sent() {
        // EEA0-2, EIA0-2, UEA0-1 and UIA1, with UCS2 beside UIA.
        let sent = UeNetworkCapability::new(vec![0xe0, 0xe0, 0xc0, 0xc0]);
        let replayed = UeSecurityCapability::from_ue_network_capability(&sent);
        assert_eq!(replayed.value, [0xe0, 0xe0, 0xc0, 0x40]);
        assert!(replayed.matches_ue_network_capability(&sent));
        assert!(replayed.is_well_formed());
        // Without UMTS algorithms, the EPS octets alone.
        let eps = UeNetworkCapability::new(vec![0xf0, 0x70]);
        assert_eq!(
            UeSecurityCapability::from_ue_network_capability(&eps).value,
            [0xf0, 0x70]
        );
        // GEA2 and GEA3 of an MS network capability.
        let ms = MsNetworkCapability::new(vec![0x00, 0x60]);
        let mut gprs = UeSecurityCapability::from_ue_network_capability(&eps);
        gprs.set_gea_of(&ms);
        assert_eq!(gprs.value, [0xf0, 0x70, 0x00, 0x00, 0x30]);
        assert!(gprs.supports_gea(2) && gprs.supports_gea(3) && gprs.is_well_formed());
    }

    #[test]
    fn eps_cause_tables_preserve_unknown_values() {
        assert_eq!(EmmCause::new(3).cause(), EmmCauseValue::IllegalUe);
        assert_eq!(
            EsmCause::new(0x1B).cause(),
            EsmCauseValue::MissingOrUnknownApn
        );
        // A value that the table does not list is kept by the IE.
        let unknown = EmmCause::new(0xFE);
        assert_eq!((unknown.cause().name(), unknown.value), (None, 0xFE));
        assert_eq!(unknown.encode().unwrap(), [0xFE]);
    }

    #[test]
    fn eps_bit_fields_follow_chapter_9_tables() {
        assert_eq!(
            EpsUpdateType::new(4).update_type().effective(),
            UpdateType::TaUpdating
        );
        let mut update = EpsUpdateType::new(0);
        update.set_active(true);
        assert!(update.active());
        assert_eq!(
            EpsUpdateResult::new(5).update_result().effective(),
            UpdateResult::CombinedTaLaUpdatedAndIsrActivated
        );
        assert_eq!(
            EpsMobileIdentity::new(vec![0xF6]).identity_type(),
            Some(MobileIdentityTypeEps::Guti)
        );
        assert_eq!(
            KeySetIdentifier::new(0x0A).key_set_identifier(),
            KeySetIdentifierValue::Mapped(2)
        );
        assert_eq!(
            KeySetIdentifier::from(KeySetIdentifierValue::Native(7)).value,
            0x17
        );
        assert!(
            UeDetachType::from(UeDetachKind::EpsDetach)
                .with_switch_off(true)
                .switch_off()
        );
    }

    #[test]
    fn pco_lengths_depend_on_message_direction() {
        let pco = Pco {
            configuration_protocol: 0,
            entries: vec![
                PcoEntry {
                    identifier: PcoId::LongQosRules,
                    contents: vec![0xaa, 0xbb],
                },
                PcoEntry {
                    identifier: PcoId::Other(0x0041),
                    contents: vec![0xcc],
                },
            ],
        };
        let downlink = pco.to_bytes(Direction::Downlink).unwrap();
        assert_eq!(
            downlink,
            [0x80, 0, 0x23, 0, 2, 0xaa, 0xbb, 0, 0x41, 0, 1, 0xcc]
        );
        assert_eq!(
            Pco::from_bytes(&downlink, Direction::Downlink),
            Some(pco.clone())
        );
        assert_eq!(
            ExtendedProtocolConfigurationOptions::from_pco(&pco, Direction::Downlink)
                .unwrap()
                .pco(Direction::Downlink),
            Ok(pco)
        );
        assert!(Pco::from_bytes(&downlink, Direction::Uplink).is_none());
        assert!(
            ProtocolConfigurationOptions::from_pco(
                &Pco {
                    configuration_protocol: 0,
                    entries: vec![PcoEntry {
                        identifier: PcoId::Other(0x0041),
                        contents: vec![0; 250]
                    }]
                },
                Direction::Uplink
            )
            .is_err()
        );
    }

    #[test]
    fn received_pco_selector_fallback_cannot_be_built_for_sending() {
        let pco = Pco::from_bytes(&[0x81], Direction::Uplink).unwrap();
        assert_eq!(pco.configuration_protocol, 1);
        assert!(pco.to_bytes(Direction::Uplink).is_err());
        assert!(ProtocolConfigurationOptions::from_pco(&pco, Direction::Uplink).is_err());
    }

    #[test]
    fn pco_ignores_invalid_units_without_losing_valid_units() {
        // TS 24.008 §10.5.6.3: uplink address requests are empty, IPv4
        // Link MTU is exactly two octets in downlink, and NBIFOM mode is 0/1.
        let uplink = [
            0x80, 0x00, 0x0c, 0x01, 0xff, // invalid P-CSCF IPv4 request
            0x00, 0x0d, 0x00, // valid DNS IPv4 request
            0x00, 0x14, 0x01, 0x02, // invalid NBIFOM mode
        ];
        let parsed = Pco::from_bytes(&uplink, Direction::Uplink).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].identifier, PcoId::PCscfIpv4);
        assert_eq!(parsed.entries[1].identifier, PcoId::DnsServerIpv4);

        let downlink = [
            0x80, 0x00, 0x10, 0x01, 0x05, // invalid IPv4 Link MTU
            0x00, 0x0c, 0x04, 192, 0, 2, 1, // valid P-CSCF IPv4 address
        ];
        let parsed = Pco::from_bytes(&downlink, Direction::Downlink).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].identifier, PcoId::PCscfIpv4);

        let invalid_sender = Pco {
            configuration_protocol: 0,
            entries: vec![PcoEntry {
                identifier: PcoId::Ipv4LinkMtu,
                contents: vec![0x05],
            }],
        };
        assert!(invalid_sender.to_bytes(Direction::Downlink).is_err());
    }

    #[test]
    fn eps_timers_distinguish_zero_from_deactivated_and_t3412_integrity() {
        assert_eq!(
            T3412Value::from_unit_value(GprsTimerUnit::OneMinute, 0)
                .unwrap()
                .to_seconds(),
            None
        );
        assert_eq!(
            GprsTimer::from_unit_value(GprsTimerUnit::OneMinute, 0)
                .unwrap()
                .to_seconds(),
            Some(0)
        );
        assert_eq!(
            T3412Value::from_unit_value(GprsTimerUnit::Deactivated, 1)
                .unwrap()
                .to_seconds(),
            None
        );
        let extended =
            T3412ExtendedValue::from_unit_value(GprsTimer3Unit::ThreeHundredTwentyHours, 1)
                .unwrap();
        assert_eq!(extended.to_seconds_with_integrity(false), Some(3_600));
        assert_eq!(extended.to_seconds_with_integrity(true), Some(1_152_000));
        assert_eq!(
            GprsTimer3::from_unit_value(GprsTimer3Unit::ThreeHundredTwentyHours, 1)
                .unwrap()
                .to_seconds(),
            None
        );
        assert_eq!(
            T3412ExtendedValue::from_unit_value(GprsTimer3Unit::OneMinute, 0)
                .unwrap()
                .to_seconds_with_integrity(true),
            None
        );
    }

    #[test]
    fn tai_list_ignores_spare_bits_and_reads_large_counts_as_sixteen() {
        // Table 9.9.3.33.1: bit 8 of octet 1 is spare.
        let spare = TrackingAreaIdentityList::new(vec![0x80, 0x02, 0xf8, 0x39, 0x12, 0x34]);
        assert_eq!(spare.tais().len(), 1);
        assert!(!spare.is_well_formed());
        // Count 11111 is unused and read as 16 by the UE.
        let mut value = vec![0x1f, 0x02, 0xf8, 0x39];
        value.extend((0..16u16).flat_map(u16::to_be_bytes));
        let list = TrackingAreaIdentityList::new(value);
        assert_eq!(list.tais().len(), 16);
        assert!(!list.is_well_formed());
        let trailing = TrackingAreaIdentityList::new(vec![0x00, 0x02, 0xf8, 0x39, 0, 1, 0xff]);
        assert!(!trailing.is_well_formed());
    }

    #[test]
    fn tai_list_receiver_keeps_first_sixteen_entries() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let tai = TaiEps::new(plmn, 1);
        let mut value = TrackingAreaIdentityList::from_tais(&[tai; 16])
            .unwrap()
            .value
            .to_vec();
        value.extend_from_slice(&[0x40]);
        value.extend_from_slice(&tai.to_nas_octets());
        assert_eq!(TrackingAreaIdentityList::new(value).tais().len(), 16);
    }

    #[test]
    fn tft_receiver_rules_and_error_classes() {
        // Spare bits 8-7 of the filter header, bits 8-5 of a deleted
        // filter identifier, and the flow label spare nibble are ignored.
        let received = [0x21, 0xf2, 7, 4, 0x80, 0xf1, 0x23, 0x45];
        let tft = Tft::parse(&received).unwrap();
        let filter = &tft.packet_filters[0];
        assert_eq!(
            (filter.identifier, filter.direction_value()),
            (2, TftPacketFilterDirection::Bidirectional)
        );
        assert_eq!(
            filter.components(),
            Some(vec![TftPacketFilterComponent::FlowLabel(0x12345)])
        );
        assert!(!TrafficFlowTemplate::new(received).is_well_formed());
        assert_eq!(
            Tft::parse(&[0xa2, 0xf1, 0x01])
                .unwrap()
                .packet_filters
                .len(),
            2
        );
        // "Delete existing TFT" with a parameters list is accepted on receipt.
        let delete = Tft::parse(&[0x50, 0x02, 0x04, 0, 1, 0, 2]).unwrap();
        assert_eq!(
            delete.parameters[0].value(),
            TftParameterValue::FlowIdentifier {
                media_component: 1,
                ip_flow: 2
            }
        );
        assert!(delete.to_bytes().is_err());

        // §6.4.3.4: operation and count errors are #42, filter errors #45.
        assert_eq!(Tft::parse(&[0xe0]), Err(TftError::SyntacticalTftOperation));
        assert_eq!(
            Tft::parse(&[0x40, 0x01]),
            Err(TftError::SyntacticalTftOperation)
        );
        assert_eq!(
            Tft::parse(&[0x22, 0x21, 1, 2, 0x30, 6]),
            Err(TftError::SyntacticalTftOperation)
        );
        let reserved = Tft::parse(&[0x21, 0x21, 1, 2, 0x31, 6]).unwrap_err();
        assert_eq!(
            reserved.esm_cause(),
            EsmCauseValue::SyntacticalErrorsInPacketFilters
        );
        // A non-IP Ethertype with an IP component, and IPv4 with IPv6 remote.
        let ether = [0x21, 0x21, 1, 5, 0x87, 0x88, 0xa8, 0x30, 6];
        assert_eq!(Tft::parse(&ether), Err(TftError::SyntacticalPacketFilter));
        let mut both = vec![0x21, 0x21, 1, 26, 0x10];
        both.extend([0; 8]);
        both.extend([0x21]);
        both.extend([0; 17]);
        assert_eq!(Tft::parse(&both), Err(TftError::SyntacticalPacketFilter));
        // Consecutive Authorization Tokens are a semantical
        // TFT error (TS 24.008 Table 10.5.162), ESM cause #41.
        let tokens = [
            0x31, 0x31, 0x00, 0x09, 0x10, 0x0a, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0x01, 0x01, 0xaa,
            0x01, 0x01, 0xbb, 0x02, 0x04, 0x00, 0x01, 0x00, 0x02,
        ];
        let error = Tft::parse(&tokens).unwrap_err();
        assert_eq!(error, TftError::SemanticTftOperation);
        assert_eq!(
            error.esm_cause(),
            EsmCauseValue::SemanticErrorInTheTftOperation
        );
        // A token without a following Flow Identifier stays syntactical.
        assert_eq!(
            Tft::parse(&tokens[..16]),
            Err(TftError::SyntacticalTftOperation)
        );

        // A received traffic flow aggregate may use assigned identifiers;
        // only the UE sender rule requires identifier 0 for new filters.
        let aggregate = TrafficFlowAggregateDescription::new(vec![0x21, 0x25, 1, 2, 0x30, 17]);
        assert!(aggregate.tft().is_ok() && !aggregate.is_well_formed());
        assert!(TrafficFlowAggregateDescription::ignore().is_well_formed());
        // The network's TFT never uses "Ignore this IE".
        assert!(TrafficFlowTemplate::new(vec![0x00]).tft().is_ok());
        assert!(!TrafficFlowTemplate::new(vec![0x00]).is_well_formed());

        let filter = TftPacketFilter::from_components(
            1,
            TftPacketFilterDirection::Uplink,
            3,
            &[
                TftPacketFilterComponent::Ipv4RemoteAddress {
                    address: [192, 0, 2, 0],
                    mask: [255, 255, 255, 0],
                },
                TftPacketFilterComponent::RemotePortRange {
                    low: 5060,
                    high: 5061,
                },
                TftPacketFilterComponent::CTagPcpDei { pcp: 5, dei: true },
            ],
        )
        .unwrap();
        assert_eq!(
            &filter.contents[9..],
            [0x51, 0x13, 0xc4, 0x13, 0xc5, 0x85, 0x0b]
        );
        let tft = Tft {
            operation: TftOperation::Create,
            packet_filters: vec![filter],
            parameters: vec![],
        };
        assert!(
            TrafficFlowTemplate::from_tft(&tft)
                .unwrap()
                .is_well_formed()
        );
        assert!(
            TftPacketFilterComponent::FlowLabel(0x10_0000)
                .to_bytes()
                .is_err()
        );
    }

    #[test]
    fn tft_packet_filters_and_parameters_round_trip() {
        let tft = Tft {
            operation: TftOperation::Create,
            packet_filters: vec![TftPacketFilter {
                identifier: 2,
                direction: 3,
                precedence: Some(10),
                contents: vec![0x30, 0x11],
            }],
            parameters: vec![TftParameter {
                identifier: 2,
                contents: vec![0, 0, 0, 1],
            }],
        };
        let wire = tft.to_bytes().unwrap();
        assert_eq!(wire, [0x31, 0x32, 10, 2, 0x30, 0x11, 2, 4, 0, 0, 0, 1]);
        assert_eq!(Tft::from_bytes(&wire), Some(tft.clone()));
        assert_eq!(TrafficFlowTemplate::from_tft(&tft).unwrap().tft(), Ok(tft));
        // "No TFT operation" without parameters is a sender error only.
        assert!(Tft::from_bytes(&[0xc0]).is_some());
        assert!(Tft::from_bytes_strict(&[0xc0]).is_none());
        assert!(Tft::from_bytes(&[0x20]).is_none());
        assert!(Tft::from_bytes(&[0xd0]).is_none());
        assert!(Tft::from_bytes(&[0x31, 0x32, 10, 2, 0x10]).is_none());
        assert!(Tft::from_bytes(&[0x21, 0x10, 1, 1, 0x10]).is_none());
        assert!(Tft::from_bytes(&[0x22, 0x32, 1, 2, 0x30, 0x11, 0x32, 2, 2, 0x30, 0x11]).is_none());
        assert!(Tft::from_bytes(&[0x31, 0x32, 1, 2, 0x30, 0x11, 2, 1, 0]).is_none());
        // Packet filter identifier parameters use bits 4-1 only.
        let spare = [0x31, 0x32, 1, 2, 0x30, 0x11, 3, 1, 0xf1];
        assert!(Tft::from_bytes(&spare).is_some() && Tft::from_bytes_strict(&spare).is_none());
        let aggregate = [0x22, 0x30, 1, 2, 0x30, 0x11, 0x30, 2, 2, 0x30, 0x11];
        assert!(Tft::from_bytes(&aggregate).is_none());
        let aggregate_ie = TrafficFlowAggregateDescription::new(aggregate);
        let parsed = aggregate_ie.tft().unwrap();
        assert_eq!(
            TrafficFlowAggregateDescription::from_tft(&parsed)
                .unwrap()
                .value,
            aggregate
        );
        // TS 24.008 Table 10.5.162: the contents after "Ignore this IE" are ignored.
        assert_eq!(
            Tft::from_bytes(&[0x00, 0xff]).unwrap().operation,
            TftOperation::Ignore
        );
        assert!(Tft::from_bytes(&[0x10, 0xff]).is_none());
        let ignore = Tft::from_bytes(&[0x00]).unwrap();
        assert_eq!(ignore.operation, TftOperation::Ignore);
        assert_eq!(ignore.to_bytes(), Ok(vec![0x00]));
        assert!(Tft::from_bytes(&[0x10]).is_none());
        assert_eq!(
            TrafficFlowAggregateDescription::from_tft(&ignore)
                .unwrap()
                .value,
            [0x00]
        );
    }

    #[test]
    fn identity_response_mobile_identity_uses_classic_type_codes() {
        let imsi = MobileIdentity::from_imsi("208930000000001").unwrap();
        assert_eq!(
            imsi.as_imsi()
                .map(|identity| identity.to_string())
                .as_deref(),
            Some("208930000000001")
        );
        let imei = MobileIdentity::from_imei("490154203237518").unwrap();
        assert_eq!(imei.value[0] & 7, 2);
        assert_eq!(
            imei.as_imei()
                .map(|identity| identity.to_string())
                .as_deref(),
            Some("490154203237518")
        );
        assert_eq!(
            MobileIdentity::from_imei_tac_snr("49015420323751")
                .unwrap()
                .as_imei()
                .map(|imei| imei.to_string())
                .as_deref(),
            Some("490154203237510")
        );
        assert_eq!(
            EpsMobileIdentity::from_imei_tac_snr("49015420323751")
                .unwrap()
                .as_imei()
                .map(|imei| imei.to_string())
                .as_deref(),
            Some("490154203237510")
        );
        let imeisv = MobileIdentity::from_imeisv("4901542032375183").unwrap();
        assert_eq!(imeisv.value.len(), 9);
        assert_eq!(
            imeisv
                .as_imeisv()
                .map(|identity| identity.to_string())
                .as_deref(),
            Some("4901542032375183")
        );
        let tmsi = MobileIdentity::from_tmsi(0x1234_5678);
        assert_eq!(tmsi.value, [0xf4, 0x12, 0x34, 0x56, 0x78]);
        assert_eq!(tmsi.as_tmsi(), Some(0x1234_5678));
        assert!(MobileIdentity::new(vec![0]).is_no_identity());
    }
}
