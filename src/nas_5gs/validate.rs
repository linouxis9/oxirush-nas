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

//! The rules of [`Validate`] for the 5G messages: the rules of each IE type,
//! and those of single messages.
//!
//! ```rust
//! use oxirush_nas::Validate;
//! use oxirush_nas::nas_5gs::Message;
//!
//! let bytes = hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000").unwrap();
//! let msg = Message::decode(&bytes).unwrap();
//! let errors = msg.validate();
//! assert!(errors.is_empty(), "Validation errors: {:?}", errors);
//! ```

use crate::nas_5gs::*;
use crate::prelude::*;

use crate::common::{ReceiverSyntaxCheck, joined, with_optional_ie_checks};
pub(crate) use crate::common::{Severity, Validate, ValidationError};

// The rules of the IE types that `validate()` checks: the value lengths of
// their clauses, the values that a sender sets, and a receiver's grammar.
crate::common::ie_rules! {
    Abba<'_>: lengths(2, usize::MAX), display;
    AccessType: sender;
    Additional5gSecurityInformation<'_>: lengths(1, 1);
    AdditionalConfigurationIndication;
    AdditionalInformation<'_>: lengths(1, usize::MAX);
    AdditionalInformationRequested<'_>: lengths(1, 1), sender;
    AdditionalRequestResult<'_>: lengths(1, 1), sender;
    AllowedPduSessionStatus<'_>: lengths(2, 32), display;
    AllowedSscMode;
    AlternativeNssai<'_>: lengths(0, 144);
    AlwaysOnPduSessionIndication;
    AlwaysOnPduSessionRequested;
    AtsssContainer<'_>: lengths(0, 65535);
    Aun3DeviceSecurityKey<'_>: lengths(34, usize::MAX), display;
    Aun3Indication<'_>: lengths(1, 1);
    CagInformationList<'_>: lengths(0, usize::MAX), sender, receiver;
    CiotSmallDataContainer<'_>: lengths(2, 255);
    CipheringKeyData<'_>: lengths(31, 2672), sender, receiver, display;
    ConfigurationUpdateIndication;
    ControlPlaneOnlyIndication: sender;
    ControlPlaneServiceType;
    DeRegistrationType;
    Dnn<'_>: lengths(1, 100), sender_apn, receiver, display;
    DrxParameters<'_>: lengths(1, 1);
    DsTtEthernetPortMacAddress<'_>: lengths(6, 6);
    EapMessage<'_>: lengths(4, 1500), display;
    EcnMarkingForL4sIndication<'_>: lengths(0, 255);
    EpsNasMessageContainer<'_>: lengths(1, usize::MAX), display;
    EpsNasSecurityAlgorithms: sender, display;
    EthernetHeaderCompressionConfiguration<'_>: lengths(1, 1);
    ExtendedCagInformationList<'_>: lengths(0, usize::MAX), sender, receiver;
    ExtendedGmmCause<'_>: lengths(1, 1);
    ExtendedLadnInformation<'_>: lengths(0, 1784);
    ExtendedRejectedNssai<'_>: lengths(3, 88), sender, receiver;
    FeatureAuthorizationIndication<'_>: lengths(1, 255);
    GmmCapability<'_>: lengths(1, 13), sender_table;
    GmmCause: display;
    GsmCapability<'_>: lengths(1, 13);
    GsmCause: display;
    GsmCongestionReAttemptIndicator<'_>: lengths(1, 1);
    GsmNetworkFeatureSupport<'_>: lengths(1, 13);
    IdentityType;
    IntegrityProtectionMaximumDataRate: sender;
    IpHeaderCompressionConfiguration<'_>: lengths(3, 255), sender;
    KeySetIdentifier: display;
    LadnIndication<'_>: lengths(0, 808), sender, receiver;
    LadnInformation<'_>: lengths(0, 1712), sender, receiver;
    LpWuspsAssistanceInformation<'_>: lengths(0, 1);
    LpWusStatus;
    MaPduSessionInformation;
    MappedEpsBearerContexts<'_>: lengths(4, 65535), sender, receiver;
    MappedNssai<'_>: lengths(1, 40), sender, receiver;
    MaximumNumberOfSupportedPacketFilters<'_>: sender, receiver;
    MessageContainer<'_>: lengths(1, usize::MAX), display, hidden_when_carried;
    MicoIndication;
    MobileIdentity<'_>: lengths(1, usize::MAX), sender, receiver, display;
    N3iwfIdentifier<'_>: lengths(5, usize::MAX);
    N3Qai<'_>: lengths(6, usize::MAX), sender, receiver;
    N5gcIndication;
    NbN1ModeDrxParameters<'_>: lengths(1, 1);
    NetworkFeatureSupport<'_>: lengths(1, 4), sender;
    NetworkSlicingIndication;
    Nid<'_>: lengths(6, 6);
    Non3GppAccessPathSwitchingIndication<'_>: lengths(1, 1);
    Non3GppDelayBudget<'_>: lengths(3, usize::MAX);
    Non3GppDeviceInformation<'_>: lengths(4, usize::MAX);
    Non3GppPathSwitchingInformation<'_>: lengths(1, 1);
    NsagInformation<'_>: lengths(6, 3140), sender, receiver;
    Nssai<'_>: lengths(2, 144), sender, receiver, display;
    NssaiInclusionMode;
    NssrgInformation<'_>: lengths(4, 4096), sender, receiver;
    OnDemandNssai<'_>: lengths(3, 208);
    OperatorDefinedAccessCategoryDefinitions<'_>: lengths(0, 8320), sender, receiver;
    PagingRestriction<'_>: lengths(1, 33), sender;
    PartialNssai<'_>: lengths(0, 805);
    PayloadContainer<'_>: lengths(1, 65535), display;
    PayloadContainerInformation;
    PayloadContainerType: sender;
    PduAddress<'_>: lengths(5, 29), sender, receiver, display;
    PduSessionIdentity2: sender, display;
    PduSessionPairId<'_>: lengths(1, 1);
    PduSessionReactivationResult<'_>: lengths(2, 32), display;
    PduSessionReactivationResultErrorCause<'_>: lengths(2, 512), sender, receiver;
    PduSessionStatus<'_>: lengths(2, 32), display;
    PduSessionType: sender;
    PeipsAssistanceInformation<'_>: lengths(1, 1);
    PortManagementInformationContainer<'_>: lengths(1, 65535);
    PriorityIndicator;
    ProseRelayTransactionIdentity;
    ProtocolDescription<'_>: lengths(3, usize::MAX), sender;
    QosFlowDescriptions<'_>: lengths(3, 65535), sender;
    QosRules<'_>: lengths(4, 65535), sender;
    RanTimingSynchronization<'_>: lengths(1, 1);
    ReAttemptIndicator<'_>: lengths(1, 1), sender;
    ReceivedMbsContainer<'_>: lengths(6, 65535), sender, receiver, display;
    RegistrationResult<'_>: lengths(1, 1), sender;
    RegistrationType: sender_table;
    RejectedNssai<'_>: lengths(2, 40), sender, receiver, display;
    RelayKeyRequestParameters<'_>: lengths(20, 65535);
    RelayKeyResponseParameters<'_>: lengths(49, 65535), display;
    RemoteUeContextList<'_>: lengths(13, 65535);
    RequestedMbsContainer<'_>: lengths(5, 65535), sender, receiver;
    RequestType: sender;
    Rsn<'_>: lengths(1, 1);
    S1UeNetworkCapability<'_>: lengths(2, 13), sender;
    S1UeSecurityCapability<'_>: lengths(2, 5), sender;
    SecurityAlgorithms: sender, display;
    ServiceAreaList<'_>: lengths(4, 112), sender, receiver;
    ServiceLevelAaContainer<'_>: lengths(1, 65535), display;
    ServiceType;
    SessionAmbr<'_>: lengths(6, 6), sender, display;
    SmPduDnRequestContainer<'_>: lengths(1, 253);
    SmsIndication;
    SnpnList<'_>: lengths(9, 135);
    SNssai<'_>: lengths(1, 8), sender, receiver, display;
    SNssaiLocationValidityInformation<'_>: lengths(14, 38608), sender;
    SNssaiTimeValidityInformation<'_>: lengths(21, 255);
    SorTransparentContainer<'_>: lengths(17, usize::MAX), sender, receiver;
    SscMode: sender;
    T3512Value<'_>: lengths(1, 1), sender, display;
    TnanInformation<'_>: lengths(1, usize::MAX);
    TrackingAreaIdentity<'_>: display;
    TrackingAreaIdentityList<'_>: lengths(7, 112), sender, receiver, display;
    Truncated5gSTmsiConfiguration<'_>: lengths(1, 1), sender;
    Type6IeContainer<'_>: lengths(3, 65535), sender;
    UeDsTtResidenceTime<'_>: lengths(8, 8), sender;
    UeSecurityCapability<'_>: lengths(2, 8), display;
    UeUsageSetting<'_>: lengths(1, 1);
    UpdateType<'_>: lengths(1, 1);
    UplinkDataStatus<'_>: lengths(2, 32), sender, display;
    UrspRuleEnforcementReports<'_>: lengths(2, usize::MAX);
}

impl ReceiverSyntaxCheck for Dnn<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

impl ReceiverSyntaxCheck for MobileIdentity<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }

    fn receiver_syntax_fault(&self) -> Option<String> {
        self.receiver_fault()
    }
}

impl ReceiverSyntaxCheck for TrackingAreaIdentityList<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

impl ReceiverSyntaxCheck for SNssai<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.parse().is_some()
    }
}

impl ReceiverSyntaxCheck for Nssai<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }

    fn receiver_syntax_ok_for_field(&self, field: &str) -> bool {
        self.receiver_syntax_is_valid_for_field(field)
    }
}

impl ReceiverSyntaxCheck for MappedNssai<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.try_parse_all().is_some()
    }
}

impl ReceiverSyntaxCheck for ExtendedRejectedNssai<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

impl ReceiverSyntaxCheck for RejectedNssai<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

impl ReceiverSyntaxCheck for PduSessionReactivationResultErrorCause<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

impl ReceiverSyntaxCheck for PduAddress<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

impl ReceiverSyntaxCheck for MappedEpsBearerContexts<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

impl ReceiverSyntaxCheck for OperatorDefinedAccessCategoryDefinitions<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.try_definitions().is_some()
    }
}

// The spare bits of octet 3 are ignored on receipt (TS 24.501 §9.11.4.9).
impl ReceiverSyntaxCheck for MaximumNumberOfSupportedPacketFilters<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.value.len() == 2 && (17..=1024).contains(&self.max_filters())
    }
}

impl ReceiverSyntaxCheck for LadnIndication<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.value.is_empty() || !self.dnn_values().is_empty()
    }
}

impl ReceiverSyntaxCheck for LadnInformation<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.value.is_empty() || !self.entries().is_empty()
    }
}

impl ReceiverSyntaxCheck for NsagInformation<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        !self.entries().is_empty()
    }
}

impl ReceiverSyntaxCheck for NssrgInformation<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        !self.entries().is_empty()
    }
}

impl ReceiverSyntaxCheck for CipheringKeyData<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        !self.data_sets().is_empty()
    }
}

impl ReceiverSyntaxCheck for CagInformationList<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.value.is_empty() || !self.entries().is_empty()
    }
}

impl ReceiverSyntaxCheck for ExtendedCagInformationList<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.value.is_empty() || !self.entries().is_empty()
    }
}

impl ReceiverSyntaxCheck for ReceivedMbsContainer<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.try_sessions().is_some()
    }
}

impl ReceiverSyntaxCheck for RequestedMbsContainer<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.try_sessions().is_some()
    }
}

impl ReceiverSyntaxCheck for N3Qai<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.try_entries().is_some()
    }
}

impl ReceiverSyntaxCheck for ServiceAreaList<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

impl ReceiverSyntaxCheck for SorTransparentContainer<'_> {
    fn receiver_syntax_ok(&self) -> bool {
        self.receiver_syntax_is_valid()
    }
}

// ============================================================================
// Top-level dispatch
// ============================================================================

impl Validate for Message<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errors = match self {
            Message::Gmm(hdr, msg) => {
                let mut errs = Vec::new();
                if hdr.extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM {
                    errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "extended_protocol_discriminator",
                        message: format!(
                            "expected 0x7e for a 5GMM message, found 0x{:02x}",
                            hdr.extended_protocol_discriminator
                        ),
                    });
                }
                if hdr.security_header_type
                    != crate::nas_5gs::SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected
                {
                    errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "security_header_type",
                        message: format!(
                            "expected the type of a plain message, found {:?}",
                            hdr.security_header_type
                        ),
                    });
                }
                push_header_spare(&mut errs, hdr.spare_half_octet);
                joined(errs, msg.validate())
            }
            Message::Gsm(hdr, msg) => {
                let mut errs = Vec::new();
                if hdr.extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM {
                    errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "extended_protocol_discriminator",
                        message: format!(
                            "expected 0x2e for a 5GSM message, found 0x{:02x}",
                            hdr.extended_protocol_discriminator
                        ),
                    });
                }
                if hdr.pdu_session_identity == 0 || hdr.pdu_session_identity > 15 {
                    errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "pdu_session_identity",
                        message: format!("expected 1 to 15, found {}", hdr.pdu_session_identity),
                    });
                }
                let pti = hdr.procedure_transaction_identity;
                let range = msg.message_type().pti_range();
                if !range.contains(&pti) {
                    let expected = match (*range.start(), *range.end()) {
                        (0, 0) => "0",
                        (1, _) => "1 to 254",
                        _ => "0 to 254",
                    };
                    errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "procedure_transaction_identity",
                        message: format!("expected {expected}, found {pti}"),
                    });
                }
                joined(errs, msg.validate())
            }
            Message::SecurityProtected(hdr, inner) => {
                let mut errs = Vec::new();
                if hdr.extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM {
                    errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "extended_protocol_discriminator",
                        message: format!(
                            "expected 0x7e for a protected message, found 0x{:02x}",
                            hdr.extended_protocol_discriminator
                        ),
                    });
                }
                if hdr.security_header_type
                    == crate::nas_5gs::SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected
                {
                    errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "security_header_type",
                        message: "expected the type of a protected message, found that of a \
                                  plain one"
                            .into(),
                    });
                }
                push_header_spare(&mut errs, hdr.spare_half_octet);
                match inner.as_ref() {
                    Message::Opaque(data) => {
                        if data.is_empty()
                            || !matches!(
                                hdr.security_header_type,
                                crate::nas_5gs::SecurityHeaderType::IntegrityProtectedAndCiphered
                                    | crate::nas_5gs::SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
                            )
                        {
                            errs.push(ValidationError {
                                severity: Severity::Error,
                                field: "plain_fgs_nas_message",
                                message: "expected a ciphered security header type and at least \
                                          1 octet of ciphertext".into(),
                            });
                        }
                    }
                    Message::SecurityProtected(_, _) => errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "plain_fgs_nas_message",
                        message:
                            "expected a plain 5GMM message inside a protected one, found another \
                             protected message"
                                .into(),
                    }),
                    Message::Gsm(_, _) => errs.push(ValidationError {
                        severity: Severity::Error,
                        field: "plain_fgs_nas_message",
                        message:
                            "expected a plain 5GMM message inside a protected one, found a 5GSM \
                             message: put it in a 5GMM message"
                                .into(),
                    }),
                    Message::Gmm(inner_hdr, inner_msg) => {
                        if matches!(
                            hdr.security_header_type,
                            crate::nas_5gs::SecurityHeaderType::IntegrityProtectedAndCiphered
                                | crate::nas_5gs::SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
                        ) {
                            errs.push(ValidationError {
                                severity: Severity::Error,
                                field: "plain_fgs_nas_message",
                                message: "expected ciphertext under a ciphered security header \
                                          type, found a message in clear".into(),
                            });
                        }
                        if inner_hdr.extended_protocol_discriminator
                            != EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM
                        {
                            errs.push(ValidationError {
                                severity: Severity::Error,
                                field: "plain_fgs_nas_message.extended_protocol_discriminator",
                                message: format!(
                                    "expected 0x7e for a 5GMM message, found 0x{:02x}",
                                    inner_hdr.extended_protocol_discriminator
                                ),
                            });
                        }
                        if inner_hdr.security_header_type
                            != crate::nas_5gs::SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected
                        {
                            errs.push(ValidationError {
                                severity: Severity::Error,
                                field: "plain_fgs_nas_message.security_header_type",
                                message: format!(
                                    "expected the type of a plain message, found {:?}",
                                    inner_hdr.security_header_type
                                ),
                            });
                        }
                        if matches!(inner_msg, GmmMessage::SecurityModeCommand(_))
                            && hdr.security_header_type
                                != crate::nas_5gs::SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext
                        {
                            errs.push(ValidationError {
                                severity: Severity::Error,
                                field: "security_header_type",
                                message:
                                    "expected \"integrity protected with new 5G NAS security \
                                     context\" for a SECURITY MODE COMMAND (TS 24.501 Table \
                                     9.3.1)"
                                        .into(),
                            });
                        }
                        if matches!(inner_msg, GmmMessage::SecurityModeComplete(_))
                            && hdr.security_header_type
                                != crate::nas_5gs::SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
                        {
                            errs.push(ValidationError {
                                severity: Severity::Error,
                                field: "security_header_type",
                                message:
                                    "expected \"integrity protected and ciphered with new 5G NAS \
                                     security context\" for a SECURITY MODE COMPLETE (TS 24.501 \
                                     Table 9.3.1)"
                                        .into(),
                            });
                        }
                        match hdr.security_header_type {
                            crate::nas_5gs::SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext
                                if !matches!(inner_msg, GmmMessage::SecurityModeCommand(_)) =>
                            {
                                errs.push(ValidationError {
                                    severity: Severity::Error,
                                    field: "security_header_type",
                                    message:
                                        "\"integrity protected with new 5G NAS security \
                                         context\" is only for a SECURITY MODE COMMAND (TS \
                                         24.501 Table 9.3.1)"
                                            .into(),
                                });
                            }
                            crate::nas_5gs::SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
                                if !matches!(inner_msg, GmmMessage::SecurityModeComplete(_)) =>
                            {
                                errs.push(ValidationError {
                                    severity: Severity::Error,
                                    field: "security_header_type",
                                    message:
                                        "\"integrity protected and ciphered with new 5G NAS \
                                         security context\" is only for a SECURITY MODE COMPLETE \
                                         (TS 24.501 Table 9.3.1)"
                                            .into(),
                                });
                            }
                            _ => {}
                        }
                    }
                }
                joined(errs, inner.validate())
            }
            Message::Opaque(_) => Vec::new(),
        };
        if !matches!(self, Self::Opaque(_))
            && !(errors.is_empty() && self.plain_encodes())
            && let Err(error) = self.encode()
        {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "message",
                message: error.to_string(),
            });
        }
        errors
    }
}

impl Validate for GmmMessage<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let body = self.body();
        let unknown = body.unknown_ies();
        with_optional_ie_checks(
            body.validate(),
            unknown,
            body.ie_order_findings(),
            UNKNOWN_TLVE_START,
        )
    }
}

impl Validate for GsmMessage<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let body = self.body();
        let unknown = body.unknown_ies();
        with_optional_ie_checks(
            body.validate(),
            unknown,
            body.ie_order_findings(),
            UNKNOWN_TLVE_START,
        )
    }
}

macro_rules! impl_validate_empty {
    ($($name:ty),+ $(,)?) => {
        $(
            impl Validate for $name {
                fn validate(&self) -> Vec<ValidationError> {
                    self.sender_check_findings()
                }
            }
        )+
    };
}

macro_rules! impl_validate_mandatory_eap {
    ($($name:ty : $($code:ident)|+ $(=> $epco:ident)?),+ $(,)?) => {
        $(
            impl Validate for $name {
                fn validate(&self) -> Vec<ValidationError> {
                    let mut errors = self.sender_check_findings();
                    push_eap(&mut errors, Some(&self.eap_message), &[$(EapCode::$code),+]);
                    $(push_optional_epco(&mut errors, self.$epco.as_ref());)?
                    errors
                }
            }
        )+
    };
}

macro_rules! impl_validate_optional_eap {
    ($($name:ty : $($code:ident)|+ $(=> $epco:ident)?),+ $(,)?) => {
        $(
            impl Validate for $name {
                fn validate(&self) -> Vec<ValidationError> {
                    let mut errors = self.sender_check_findings();
                    push_eap(&mut errors, self.eap_message.as_ref(), &[$(EapCode::$code),+]);
                    $(push_optional_epco(&mut errors, self.$epco.as_ref());)?
                    errors
                }
            }
        )+
    };
}

macro_rules! impl_validate_snssai_eap {
    ($($name:ty : $($code:ident)|+),+ $(,)?) => {
        $(
            impl Validate for $name {
                fn validate(&self) -> Vec<ValidationError> {
                    let mut errors = self.sender_check_findings();
                    if self.s_nssai.value.len() > 4 || self.s_nssai.parse().is_none() {
                        errors.push(ValidationError {
                            severity: Severity::Error,
                            field: "s_nssai",
                            message: "expected 1, 2 or 4 octets: an SST, with an SD or a mapped \
                                      SST".into(),
                        });
                    }
                    push_eap(&mut errors, Some(&self.eap_message), &[$(EapCode::$code),+]);
                    errors
                }
            }
        )+
    };
}

macro_rules! impl_validate_optional_epco {
    ($($name:ty),+ $(,)?) => {
        $(
            impl Validate for $name {
                fn validate(&self) -> Vec<ValidationError> {
                    let mut errors = self.sender_check_findings();
                    push_optional_epco(&mut errors, self.extended_protocol_configuration_options.as_ref());
                    errors
                }
            }
        )+
    };
}

fn push_ie_strict_result(
    errs: &mut Vec<ValidationError>,
    field: &'static str,
    result: crate::nas_5gs::Result<()>,
) {
    if let Err(err) = result {
        errs.push(ValidationError {
            severity: Severity::Error,
            field,
            message: err.to_string(),
        });
    }
}

// The packet syntax is common to all carriers. The procedure determines
// the permitted codes (TS 24.501 §§5.4.1.2, 5.4.7, 5.5.4 and 6.3.1).
fn push_eap(errors: &mut Vec<ValidationError>, eap: Option<&EapMessage>, allowed: &[EapCode]) {
    let Some(eap) = eap else { return };
    if let Err(error) = eap.validate_strict() {
        push_ie_strict_result(errors, "eap_message", Err(error));
    } else if !eap.eap_code().is_some_and(|code| allowed.contains(&code)) {
        let expected = match allowed {
            [code] => code.to_string(),
            _ => "success or failure".into(),
        };
        errors.push(ValidationError {
            severity: Severity::Error,
            field: "eap_message",
            message: format!("expected EAP {expected}, found code {}", eap.value[0]),
        });
    }
}

/// The spare half octet beside the security header type of a header is
/// zero in a message that is sent (TS 24.501 §9.5).
fn push_header_spare(errors: &mut Vec<ValidationError>, spare_half_octet: u8) {
    if spare_half_octet != 0 {
        errors.push(ValidationError {
            severity: Severity::Error,
            field: "spare_half_octet",
            message: format!("expected 0, found 0x{spare_half_octet:x}"),
        });
    }
}

fn push_payload_container_type(
    errors: &mut Vec<ValidationError>,
    container_type: Option<&PayloadContainerType>,
) {
    if let Some(container_type) = container_type {
        let message = if container_type.value & 0xF0 != 0 {
            Some("expected bits 8 to 5 clear")
        } else if container_type.kind().name().is_none() {
            Some("reserved payload container type")
        } else {
            None
        };
        if let Some(message) = message {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "payload_container_type",
                message: message.into(),
            });
        }
    }
}

fn push_sor_direction(
    errors: &mut Vec<ValidationError>,
    container: &SorTransparentContainer,
    direction: SorTransparentContainerDirection,
) {
    if !container.is_well_formed_for(direction) {
        errors.push(ValidationError {
            severity: Severity::Error,
            field: "sor_transparent_container",
            message: "expected a container of the direction of the message".into(),
        });
    }
}

fn push_payload_checks(
    errors: &mut Vec<ValidationError>,
    container_type: &PayloadContainerType,
    payload: &PayloadContainer,
    direction: SorTransparentContainerDirection,
) {
    match container_type.kind() {
        PayloadContainerKind::SorTransparentContainer => {
            let container = SorTransparentContainer::new(payload.value.clone());
            push_sor_direction(errors, &container, direction);
        }
        PayloadContainerKind::MultiplePayloads => {
            match payload.decode_as_multiple_payload_container() {
                Ok(multiple) => {
                    let mut fields = crate::common::Bounded::new();
                    for (at, entry) in multiple.entries.into_iter().enumerate() {
                        for ie in entry.optional_ies {
                            if let MultiplePayloadOptionalIe::Dnn(dnn) = ie
                                && let Err(reason) = oxirush_utils::fields::check_apn(&dnn.value)
                            {
                                fields.error("payload_container", || {
                                    format!("entry {at}, DNN: {reason}")
                                });
                            }
                        }
                        if entry.payload_container_type.kind()
                            == PayloadContainerKind::SorTransparentContainer
                        {
                            let container = SorTransparentContainer::new(entry.contents);
                            push_sor_direction(errors, &container, direction);
                        }
                    }
                    errors.extend(fields.into_findings());
                }
                Err(err) => errors.push(ValidationError {
                    severity: Severity::Error,
                    field: "payload_container",
                    message: err.to_string(),
                }),
            }
        }
        _ => {}
    }
}

fn push_optional_epco(
    errors: &mut Vec<ValidationError>,
    epco: Option<&ExtendedProtocolConfigurationOptions>,
) {
    if let Some(epco) = epco {
        if epco.value.is_empty() {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "extended_protocol_configuration_options",
                message: "expected at least 1 octet, found none".into(),
            });
        } else if epco.value[0] & 0xf8 != 0x80 {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "extended_protocol_configuration_options",
                message: "expected the extension bit set and spare bits of zero in the first \
                          octet"
                    .into(),
            });
        }
    }
}

// ============================================================================
// Individual messages
// ============================================================================

impl Validate for RegistrationRequest<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();

        // Registration type must be 1-7
        let reg_type = self.fgs_registration_type.value & 0x07;
        if RegistrationTypeValue::from_value(reg_type).name().is_none() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "fgs_registration_type",
                message: format!("unknown registration type {reg_type}"),
            });
        }

        // Mobile identity must not be empty
        if self.fgs_mobile_identity.value.is_empty() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "fgs_mobile_identity",
                message: "expected an identity, found no octets".into(),
            });
        } else {
            let id_type = self.fgs_mobile_identity.value[0] & 0x07;
            // RegistrationRequest only allows SUCI (1), GUTI (2), or 5G-S-TMSI (4) for initial
            if id_type != 0x01 && id_type != 0x02 {
                errs.push(ValidationError {
                    severity: Severity::Warning,
                    field: "fgs_mobile_identity",
                    message: format!(
                        "expected a SUCI (1) or a 5G-GUTI (2) in a REGISTRATION REQUEST, found \
                         the identity type {id_type}"
                    ),
                });
            }
        }

        // The non-current native ngKSI is that of a native context, 0 to 6
        // (§8.2.6.2).
        if let Some(ksi) = &self.non_current_native_nas_key_set_identifier
            && ksi.value > 6
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "non_current_native_nas_key_set_identifier",
                message: format!(
                    "expected a native ngKSI from 0 to 6, found 0x{:x}",
                    ksi.value
                ),
            });
        }

        if let Some(capability) = &self.fgmm_capability {
            push_ie_strict_result(&mut errs, "fgmm_capability", capability.validate_strict());
        }
        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }

        push_payload_container_type(&mut errs, self.payload_container_type.as_ref());
        match (&self.payload_container_type, &self.payload_container) {
            (None, None) => {}
            (Some(container_type), Some(_))
                if container_type.kind() == PayloadContainerKind::UePolicy => {}
            (Some(_), Some(_)) => errs.push(ValidationError {
                severity: Severity::Error,
                field: "payload_container_type",
                message: "expected a UE policy container in a REGISTRATION REQUEST".into(),
            }),
            (None, Some(_)) => errs.push(ValidationError {
                severity: Severity::Error,
                field: "payload_container_type",
                message: "required with a payload container".into(),
            }),
            (Some(_), None) => errs.push(ValidationError {
                severity: Severity::Error,
                field: "payload_container",
                message: "required with a payload container type".into(),
            }),
        }

        errs
    }
}

impl Validate for RegistrationAccept<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_eap(&mut errs, self.eap_message.as_ref(), &[EapCode::Failure]);

        // Registration result must not be empty
        if self.fgs_registration_result.value.is_empty() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "fgs_registration_result",
                message: "expected 1 octet, found none".into(),
            });
        }

        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }
        if let Some(status) = &self.lp_wus_status {
            push_ie_strict_result(&mut errs, "lp_wus_status", status.validate_strict());
        }
        if let Some(container) = &self.sor_transparent_container {
            push_sor_direction(
                &mut errs,
                container,
                SorTransparentContainerDirection::NetworkToUe,
            );
        }

        errs
    }
}

impl Validate for RegistrationReject<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_eap(&mut errs, self.eap_message.as_ref(), &[EapCode::Failure]);
        if GmmCause::new(self.fgmm_cause.value)
            .cause()
            .name()
            .is_none()
        {
            errs.push(ValidationError {
                severity: Severity::Warning,
                field: "fgmm_cause",
                message: format!("unknown 5GMM cause 0x{:02x}", self.fgmm_cause.value),
            });
        }
        if let Some(cause) = &self.extended_5gmm_cause {
            push_ie_strict_result(&mut errs, "extended_5gmm_cause", cause.validate_strict());
        }
        errs
    }
}

impl Validate for ConfigurationUpdateCommand<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }
        if let Some(status) = &self.lp_wus_status {
            push_ie_strict_result(&mut errs, "lp_wus_status", status.validate_strict());
        }
        errs
    }
}

impl Validate for AuthenticationRequest<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_eap(&mut errs, self.eap_message.as_ref(), &[EapCode::Request]);

        let has_rand = self.authentication_parameter_rand.is_some();
        let has_autn = self.authentication_parameter_autn.is_some();
        if has_rand != has_autn {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "authentication_parameter_rand",
                message: "expected both RAND and AUTN for 5G AKA, or neither".into(),
            });
        }
        if (has_rand && has_autn) == self.eap_message.is_some() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "eap_message",
                message: "expected one challenge, either of 5G AKA or of EAP".into(),
            });
        }

        errs
    }
}

impl Validate for AuthenticationFailure<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();

        // If cause is SynchFailure (0x15), AUTS must be present
        if self.fgmm_cause.value == 0x15 && self.authentication_failure_parameter.is_none() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "authentication_failure_parameter",
                message: "required with the cause 0x15, synch failure".into(),
            });
        }

        errs
    }
}

impl Validate for SecurityModeCommand<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_eap(&mut errs, self.eap_message.as_ref(), &[EapCode::Success]);

        let sa = &self.selected_nas_security_algorithms;
        if CipheringAlgorithm::named(sa.ciphering_raw()).is_none() {
            errs.push(ValidationError {
                severity: Severity::Warning,
                field: "selected_nas_security_algorithms",
                message: format!("unknown ciphering algorithm 0x{:x}", (sa.value >> 4) & 0x0F),
            });
        }
        if IntegrityAlgorithm::named(sa.integrity_raw()).is_none() {
            errs.push(ValidationError {
                severity: Severity::Warning,
                field: "selected_nas_security_algorithms",
                message: format!("unknown integrity algorithm 0x{:x}", sa.value & 0x0F),
            });
        }
        // NIA0 is generally not allowed per TS 33.501 §5.5.1.2,
        // except for emergency registration and unauthenticated emergency services
        if sa.integrity() == Ok(oxirush_utils::identity::Algorithm::Null) {
            errs.push(ValidationError {
                severity: Severity::Warning,
                field: "selected_nas_security_algorithms",
                message: "the null integrity algorithm NIA0 is only for emergency services (TS \
                          33.501 §5.5.1.2)"
                    .into(),
            });
        }

        errs
    }
}

impl Validate for SecurityModeComplete<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errors = self.sender_check_findings();
        // NAS message container should be present for initial registration
        // (contains the initial RegistrationRequest), but it's technically optional
        if self
            .imeisv
            .as_ref()
            .is_some_and(|identity| identity.as_imeisv().is_none())
        {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "imeisv",
                message: "expected an IMEISV of 9 octets".into(),
            });
        }
        if self
            .non_imeisv_pei
            .as_ref()
            .and_then(|identity| identity.as_imei())
            .is_some_and(|imei| !imei.as_str().ends_with('0'))
        {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "non_imeisv_pei",
                message: "expected the spare digit 0 at the end of an IMEI".into(),
            });
        }
        errors
    }
}

impl Validate for IdentityRequest<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        if self.identity_type.value & 0xF8 != 0 {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "identity_type",
                message: "expected spare bits of zero".into(),
            });
        }
        let id_type = self.identity_type.value & 0x07;
        if id_type == 0 || id_type > 7 {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "identity_type",
                message: format!("unknown identity type {id_type}"),
            });
        }
        errs
    }
}

impl Validate for IdentityResponse<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        if self.mobile_identity.value.is_empty() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "mobile_identity",
                message: "expected an identity, found no octets".into(),
            });
        }
        if self
            .mobile_identity
            .as_imei()
            .is_some_and(|imei| !imei.as_str().ends_with('0'))
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "mobile_identity",
                message: "expected the spare digit 0 at the end of an IMEI".into(),
            });
        }
        errs
    }
}

impl Validate for ServiceRequest<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        if ServiceTypeValue::named(self.service_type.service_type_raw() & 0x0F).is_none() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "service_type",
                message: format!(
                    "reserved service type 0x{:x}",
                    self.service_type.service_type_raw()
                ),
            });
        }
        if self.fg_s_tmsi.value.is_empty() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "fg_s_tmsi",
                message: "expected a 5G-S-TMSI, found no octets".into(),
            });
        }
        errs
    }
}

impl UlNasTransport<'_> {
    /// Whether the message lacks the PDU session ID, its conditional IE,
    /// that its payload container type
    /// makes due (TS 24.501 §8.2.10.2).
    pub(crate) fn has_conditional_ie_error(&self) -> bool {
        matches!(
            self.payload_container_type.kind(),
            PayloadContainerKind::N1SmInformation | PayloadContainerKind::CIoT
        ) && self.pdu_session_id.is_none()
    }
}

impl Validate for UlNasTransport<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();

        push_payload_container_type(&mut errs, Some(&self.payload_container_type));

        let kind = self.payload_container_type.kind();
        push_payload_checks(
            &mut errs,
            &self.payload_container_type,
            &self.payload_container,
            SorTransparentContainerDirection::UeToNetwork,
        );
        if let Some(request_type) = &self.request_type
            && !request_type.is_well_formed()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "request_type",
                message: "expected a request type that a sender uses and a spare bit of 0".into(),
            });
        }
        if self.has_conditional_ie_error() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "pdu_session_id",
                message: "required with N1 SM information or a CIoT user data container".into(),
            });
        }

        if matches!(
            kind,
            PayloadContainerKind::LtePp | PayloadContainerKind::SlppMessageContainer
        ) && self.additional_information.is_none()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "additional_information",
                message: "required with an LPP or SLPP container".into(),
            });
        }

        if self.payload_container.value.is_empty() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "payload_container",
                message: "expected at least 1 octet, found none".into(),
            });
        }

        errs
    }
}

impl DlNasTransport<'_> {
    /// A routing failure returns the uplink message and its original ID
    /// (TS 24.501 §§7.3.2 c), 5.4.5.3.2 and 5.4.5.3.3 g) 6)). Read the
    /// header directly because a reserved ID precludes normal 5GSM decoding.
    fn returns_invalid_session_id(&self) -> bool {
        let (Some(id), Some(cause)) = (&self.pdu_session_id, &self.fgmm_cause) else {
            return false;
        };
        if id.is_well_formed()
            || !self.payload_container_type.is_n1_sm()
            || cause.cause() != GmmCauseValue::PayloadWasNotForwarded
        {
            return false;
        }
        matches!(
            self.payload_container.value.as_slice(),
            [EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM, session, _, kind, ..]
                if *session == id.value && GsmMessageType::from(*kind).is_defined_in(crate::Direction::Uplink)
        )
    }

    /// A required PDU session ID must be present and syntactically valid
    /// (TS 24.501 §§7.7.2, 8.2.11.2 and 9.11.3.41).
    pub(crate) fn has_conditional_ie_error(&self) -> bool {
        matches!(
            self.payload_container_type.kind(),
            PayloadContainerKind::N1SmInformation | PayloadContainerKind::CIoT
        ) && missing_or_reserved(self.pdu_session_id.as_ref())
            && !self.returns_invalid_session_id()
    }
}

// TS 24.007 Table 11.2.3.1b.1 and §11.4.2. Zero is unassigned. Only
// values above 15 are reserved and therefore syntactically incorrect.
fn missing_or_reserved(id: Option<&PduSessionIdentity2>) -> bool {
    id.is_none_or(|id| id.value > 15)
}

impl Validate for DlNasTransport<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        if !errs.is_empty() && self.returns_invalid_session_id() {
            // The field's normal range is 1 to 15. Only this return may
            // repeat the unassigned or reserved value that caused it.
            errs.retain(|finding| finding.field != "pdu_session_id");
        }

        push_payload_container_type(&mut errs, Some(&self.payload_container_type));

        let kind = self.payload_container_type.kind();
        push_payload_checks(
            &mut errs,
            &self.payload_container_type,
            &self.payload_container,
            SorTransparentContainerDirection::NetworkToUe,
        );
        if self.pdu_session_id.is_none() && self.has_conditional_ie_error() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "pdu_session_id",
                message: "required with N1 SM information or a CIoT user data container".into(),
            });
        }

        if matches!(
            kind,
            PayloadContainerKind::LtePp
                | PayloadContainerKind::LocationServices
                | PayloadContainerKind::UppCmiContainer
                | PayloadContainerKind::SlppMessageContainer
        ) && self.additional_information.is_none()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "additional_information",
                message: "required with an LPP, SLPP, location services or UPP-CMI container"
                    .into(),
            });
        }

        if self.payload_container.value.is_empty() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "payload_container",
                message: "expected at least 1 octet, found none".into(),
            });
        }

        errs
    }
}

impl ControlPlaneServiceRequest<'_> {
    /// A CIoT container requires a syntactically valid PDU session ID
    /// (TS 24.501 §§7.7.2 and 8.2.30.5).
    pub(crate) fn has_conditional_ie_error(&self) -> bool {
        matches!(
            self.payload_container_type.as_ref().map(|kind| kind.kind()),
            Some(PayloadContainerKind::CIoT)
        ) && missing_or_reserved(self.pdu_session_id.as_ref())
    }
}

impl Validate for ControlPlaneServiceRequest<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_payload_container_type(&mut errs, self.payload_container_type.as_ref());

        if self.ciot_small_data_container.is_some()
            && !self.ciot_small_data_container_is_exclusive()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "ciot_small_data_container",
                message: "expected no other optional IE with a CIoT small data container".into(),
            });
        }

        if let Some(container) = &self.ciot_small_data_container {
            push_ie_strict_result(
                &mut errs,
                "ciot_small_data_container",
                container.validate_strict(),
            );
        }

        if self.payload_container.is_some() && self.payload_container_type.is_none() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "payload_container_type",
                message: "required with a payload container".into(),
            });
        }
        if self.payload_container_type.is_some() && self.payload_container.is_none() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "payload_container",
                message: "required with a payload container type".into(),
            });
        }

        if self.pdu_session_id.is_none() && self.has_conditional_ie_error() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "pdu_session_id",
                message: "required with a CIoT user data container".into(),
            });
        }

        errs
    }
}

impl Validate for PduSessionEstablishmentRequest<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_optional_epco(
            &mut errs,
            self.extended_protocol_configuration_options.as_ref(),
        );
        if !self.integrity_protection_maximum_data_rate.is_well_formed() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "integrity_protection_maximum_data_rate",
                message: "expected 64 kbps, NULL or the full data rate, for uplink and for \
                          downlink"
                    .into(),
            });
        }
        if let Some(session_type) = &self.pdu_session_type
            && !session_type.is_well_formed()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "pdu_session_type",
                message: "expected a type that a sender uses and a spare bit of 0".into(),
            });
        }
        if let Some(ssc_mode) = &self.ssc_mode
            && !ssc_mode.is_well_formed()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "ssc_mode",
                message: "expected a mode that a sender uses and a spare bit of 0".into(),
            });
        }
        if let Some(address) = &self.suggested_interface_identifier {
            if !address.is_well_formed() {
                errs.push(ValidationError {
                    severity: Severity::Error,
                    field: "suggested_interface_identifier",
                    message: "expected the address of its PDU session type".into(),
                });
            } else if address.smf_ipv6_ll_indicator() {
                errs.push(ValidationError {
                    severity: Severity::Error,
                    field: "suggested_interface_identifier",
                    message: "expected no SMF address indication (SI6LLA) from the UE".into(),
                });
            }
        }
        if let Some(packet_filters) = &self.maximum_number_of_supported_packet_filters {
            push_ie_strict_result(
                &mut errs,
                "maximum_number_of_supported_packet_filters",
                packet_filters.validate_strict(),
            );
        }
        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }
        errs
    }
}

impl Validate for PduSessionEstablishmentAccept<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        if !self.selected_pdu_session_type.is_well_formed() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "selected_pdu_session_type",
                message: "expected a type that a sender uses and a spare bit of 0".into(),
            });
        }
        let selected_ssc_mode = self.selected_ssc_mode.value;
        if selected_ssc_mode & 0x08 != 0 || SscModeValue::named(selected_ssc_mode & 0x07).is_none()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "selected_ssc_mode",
                message: "expected a mode that a sender uses and a spare bit of 0".into(),
            });
        }
        push_optional_epco(
            &mut errs,
            self.extended_protocol_configuration_options.as_ref(),
        );
        push_eap(&mut errs, self.eap_message.as_ref(), &[EapCode::Success]);

        if let Some(address) = &self.pdu_address
            && !address.is_well_formed()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "pdu_address",
                message: "expected the address of its PDU session type".into(),
            });
        }

        // QoS rules must not be empty
        if self.authorized_qos_rules.value.is_empty() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "authorized_qos_rules",
                message: "expected at least one QoS rule, found none".into(),
            });
        }
        push_ie_strict_result(
            &mut errs,
            "authorized_qos_rules",
            self.authorized_qos_rules.validate_strict(),
        );

        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }

        errs
    }
}

impl Validate for PduSessionEstablishmentReject<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_optional_epco(
            &mut errs,
            self.extended_protocol_configuration_options.as_ref(),
        );
        push_eap(&mut errs, self.eap_message.as_ref(), &[EapCode::Failure]);
        if self.fgsm_cause.cause().name().is_none() {
            errs.push(ValidationError {
                severity: Severity::Warning,
                field: "fgsm_cause",
                message: format!("unknown 5GSM cause 0x{:02x}", self.fgsm_cause.value),
            });
        }
        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }
        errs
    }
}

impl Validate for PduSessionModificationRequest<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_optional_epco(
            &mut errs,
            self.extended_protocol_configuration_options.as_ref(),
        );
        if let Some(packet_filters) = &self.maximum_number_of_supported_packet_filters {
            push_ie_strict_result(
                &mut errs,
                "maximum_number_of_supported_packet_filters",
                packet_filters.validate_strict(),
            );
        }
        if let Some(rules) = &self.requested_qos_rules {
            push_ie_strict_result(&mut errs, "requested_qos_rules", rules.validate_strict());
        }
        if let Some(descriptions) = &self.requested_qos_flow_descriptions
            && descriptions.contains_eps_bearer_identity()
        {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "requested_qos_flow_descriptions",
                message: "expected no EPS bearer identity in a message from the UE".into(),
            });
        }
        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }
        if let Some(device_information) = &self.non_3gpp_device_information {
            push_ie_strict_result(
                &mut errs,
                "non_3gpp_device_information",
                device_information.validate_strict(),
            );
        }
        errs
    }
}

impl Validate for PduSessionModificationCommand<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_optional_epco(
            &mut errs,
            self.extended_protocol_configuration_options.as_ref(),
        );
        if let Some(rules) = &self.authorized_qos_rules {
            push_ie_strict_result(&mut errs, "authorized_qos_rules", rules.validate_strict());
        }
        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }
        errs
    }
}

impl Validate for PduSessionReleaseCommand<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        push_optional_epco(
            &mut errs,
            self.extended_protocol_configuration_options.as_ref(),
        );
        push_eap(&mut errs, self.eap_message.as_ref(), &[EapCode::Failure]);
        if let Some(container) = &self.service_level_aa_container {
            push_ie_strict_result(
                &mut errs,
                "service_level_aa_container",
                container.validate_strict(),
            );
        }
        errs
    }
}

impl Validate for ServiceLevelAuthenticationCommand<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        if self.service_level_aa_container.value.len() < 3 {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "service_level_aa_container",
                message: "expected at least 3 octets".into(),
            });
        }
        push_ie_strict_result(
            &mut errs,
            "service_level_aa_container",
            self.service_level_aa_container.validate_strict(),
        );
        errs
    }
}

impl Validate for ServiceLevelAuthenticationComplete<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();
        if self.service_level_aa_container.value.len() < 3 {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "service_level_aa_container",
                message: "expected at least 3 octets".into(),
            });
        }
        push_ie_strict_result(
            &mut errs,
            "service_level_aa_container",
            self.service_level_aa_container.validate_strict(),
        );
        errs
    }
}

impl Validate for RelayKeyRequest<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errors = self.sender_check_findings();
        if self.relay_key_request_parameters.parse().is_none() {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "relay_key_request_parameters",
                message: "expected at least 20 octets".into(),
            });
        }
        errors
    }
}

impl Validate for RelayKeyAccept<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errors = self.sender_check_findings();
        if self.relay_key_response_parameters.parse().is_none() {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "relay_key_response_parameters",
                message: "expected at least 49 octets".into(),
            });
        }
        push_eap(&mut errors, self.eap_message.as_ref(), &[EapCode::Success]);
        errors
    }
}

impl Validate for NotificationResponse<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errors = self.sender_check_findings();
        if let Some(status) = &self.pdu_session_status
            && !(2..=32).contains(&status.value.len())
        {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "pdu_session_status",
                message: "expected 2 to 32 octets".into(),
            });
        }
        errors
    }
}

impl Validate for RemoteUeReport<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errors = self.sender_check_findings();
        for (field, list) in [
            (
                "remote_ue_context_connected",
                self.remote_ue_context_connected.as_ref(),
            ),
            (
                "remote_ue_context_disconnected",
                self.remote_ue_context_disconnected.as_ref(),
            ),
        ] {
            if list.is_some_and(|list| list.value.len() < 13) {
                errors.push(ValidationError {
                    severity: Severity::Error,
                    field,
                    message: "expected at least 13 octets".into(),
                });
            }
        }
        errors
    }
}

impl Validate for PduSessionModificationComplete<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errors = self.sender_check_findings();
        if self.fgsm_cause.is_some() {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "fgsm_cause",
                message: "IEI 0x59 is of Release 15.3: a receiver reads it, and a sender leaves \
                          it out"
                    .into(),
            });
        }
        push_optional_epco(
            &mut errors,
            self.extended_protocol_configuration_options.as_ref(),
        );
        if self
            .port_management_information_container
            .as_ref()
            .is_some_and(|ie| ie.value.is_empty())
        {
            errors.push(ValidationError {
                severity: Severity::Error,
                field: "port_management_information_container",
                message: "expected at least 1 octet, found none".into(),
            });
        }
        errors
    }
}

impl Validate for DeregistrationRequestUeOriginating<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();

        if self.de_registration_type.access_type().name().is_none() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "de_registration_type",
                message: format!(
                    "unknown access type {}",
                    self.de_registration_type.access_type_raw()
                ),
            });
        }

        if self.fgs_mobile_identity.value.is_empty() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "fgs_mobile_identity",
                message: "expected an identity, found no octets".into(),
            });
        }

        errs
    }
}

impl Validate for DeregistrationRequestUeTerminated<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();

        if self.de_registration_type.access_type().name().is_none() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "de_registration_type",
                message: format!(
                    "unknown access type {}",
                    self.de_registration_type.access_type_raw()
                ),
            });
        }

        errs
    }
}

impl Validate for Notification<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errs = self.sender_check_findings();

        if !self.access_type.is_well_formed() {
            errs.push(ValidationError {
                severity: Severity::Error,
                field: "access_type",
                message: format!("unknown access type {}", self.access_type.access_type_raw()),
            });
        }

        errs
    }
}

impl Validate for RegistrationComplete<'_> {
    fn validate(&self) -> Vec<ValidationError> {
        let mut errors = self.sender_check_findings();
        if let Some(container) = &self.sor_transparent_container {
            push_sor_direction(
                &mut errors,
                container,
                SorTransparentContainerDirection::UeToNetwork,
            );
        }
        errors
    }
}

impl_validate_empty!(
    DeregistrationAcceptUeOriginating<'_>,
    DeregistrationAcceptUeTerminated<'_>,
    ConfigurationUpdateComplete<'_>,
    SecurityModeReject<'_>,
    GmmStatus<'_>,
    GsmStatus<'_>,
    RemoteUeReportResponse<'_>,
);

impl_validate_mandatory_eap!(
    AuthenticationResult<'_>: Success | Failure,
    RelayAuthenticationRequest<'_>: Request,
    RelayAuthenticationResponse<'_>: Response,
    PduSessionAuthenticationCommand<'_>: Request => extended_protocol_configuration_options,
    PduSessionAuthenticationComplete<'_>: Response => extended_protocol_configuration_options,
);

impl_validate_optional_eap!(
    ServiceReject<'_>: Failure,
    ServiceAccept<'_>: Failure,
    AuthenticationResponse<'_>: Response,
    AuthenticationReject<'_>: Failure,
    RelayKeyReject<'_>: Failure,
    PduSessionAuthenticationResult<'_>: Success => extended_protocol_configuration_options,
);

impl_validate_snssai_eap!(
    NetworkSliceSpecificAuthenticationCommand<'_>: Request,
    NetworkSliceSpecificAuthenticationComplete<'_>: Response,
    NetworkSliceSpecificAuthenticationResult<'_>: Success | Failure,
);

impl_validate_optional_epco!(
    PduSessionModificationReject<'_>,
    PduSessionModificationCommandReject<'_>,
    PduSessionReleaseRequest<'_>,
    PduSessionReleaseReject<'_>,
    PduSessionReleaseComplete<'_>,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_ie_sender_checks_run_in_5gs_messages() {
        // A network name without its extension bit, as in
        // EPS EMM INFORMATION.
        let command = Message::decode(&[0x7e, 0x00, 0x54, 0x43, 0x02, 0x10, 0x41]).unwrap();
        assert!(command.validate().iter().any(|error| {
            error.field == "full_name_for_network" && error.severity == Severity::Error
        }));
        // A two-octet UE status with spare bits set.
        let mut request =
            hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000").unwrap();
        assert!(Message::decode(&request).unwrap().validate().is_empty());
        request.extend([0x2b, 0x02, 0xff, 0xff]);
        let request = Message::decode(&request).unwrap();
        assert!(
            request
                .validate()
                .iter()
                .any(|error| error.field == "ue_status" && error.severity == Severity::Error)
        );
    }

    #[test]
    fn sor_wire_values_preserve_receiver_fallback_and_enforce_message_direction() {
        // A syntactically short information form is a malformed optional IE:
        // it is absent from the typed message but retained for byte-exact relay.
        let mut malformed = hex::decode("7e00420101730011").unwrap();
        malformed.extend([0u8; 17]);
        let decoded = Message::decode(&malformed).unwrap();
        assert_eq!(decoded.encode().unwrap(), malformed);
        let Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) = decoded else {
            panic!("REGISTRATION ACCEPT expected");
        };
        assert!(accept.sor_transparent_container.is_none());
        assert_eq!(accept.unknown_ies.len(), 1);

        // ACK is structurally valid but UE-to-network only, so its use in a
        // network Registration Accept is retained and rejected for sending.
        let mut wrong_ack = hex::decode("7e00420101730011").unwrap();
        wrong_ack.push(0x01);
        wrong_ack.extend([0u8; 16]);
        let decoded = Message::decode(&wrong_ack).unwrap();
        assert_eq!(decoded.encode().unwrap(), wrong_ack);
        assert!(
            decoded
                .validate()
                .iter()
                .any(|error| { error.field == "sor_transparent_container" })
        );

        // Conversely, an LT=0 information form belongs to network-to-UE and
        // is invalid in a UE Registration Complete.
        let mut wrong_information = hex::decode("7e0043730013").unwrap();
        wrong_information.extend([0u8; 19]);
        let decoded = Message::decode(&wrong_information).unwrap();
        assert_eq!(decoded.encode().unwrap(), wrong_information);
        assert!(
            decoded
                .validate()
                .iter()
                .any(|error| { error.field == "sor_transparent_container" })
        );
    }

    #[test]
    fn repeated_and_out_of_sequence_ies_are_reported() {
        // REGISTRATION REJECT with T3346 (5F) twice, then T3502 (16) before
        // T3346, which Table 8.2.9.1 lists first.
        let repeated =
            Message::decode(&[0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x21, 0x5f, 0x01, 0x22]).unwrap();
        assert!(
            repeated
                .validate()
                .iter()
                .any(|error| { error.field == "unknown_ies" && error.severity == Severity::Error })
        );
        let wire = [0x7e, 0x00, 0x44, 0x16, 0x16, 0x01, 0x21, 0x5f, 0x01, 0x21];
        let reordered = Message::decode(&wire).unwrap();
        assert_eq!(reordered.encode().unwrap(), wire);
        assert!(
            reordered
                .validate()
                .iter()
                .any(|error| { error.field == "unknown_ies" && error.severity == Severity::Error })
        );
    }

    #[test]
    fn identity_request_preserves_wire_spares_and_reports_them() {
        let wire = [0x7e, 0x00, 0x5b, 0xf1];
        let message = Message::decode(&wire).unwrap();
        assert_eq!(message.encode().unwrap(), wire);
        assert!(message.validate().iter().any(|error| {
            error.field == "identity_type" && error.message.contains("spare bits of zero")
        }));
    }

    #[test]
    fn ul_nas_transport_preserves_wire_spares_and_reports_them() {
        let wire = [0x7e, 0x00, 0x67, 0xf2, 0x00, 0x01, 0x00];
        let message = Message::decode(&wire).unwrap();
        assert_eq!(message.encode().unwrap(), wire);
        assert!(message.validate().iter().any(|error| {
            error.field == "payload_container_type" && error.message.contains("bits 8 to 5 clear")
        }));
    }

    #[test]
    fn malformed_dnn_and_pdu_address_are_absent_on_receive() {
        let dnn_wire = [
            0x7e, 0x00, 0x67, 0x02, 0x00, 0x01, 0x01, 0x25, 0x02, 0x05, 0x61,
        ];
        let decoded = Message::decode(&dnn_wire).unwrap();
        assert_eq!(decoded.encode().unwrap(), dnn_wire);
        let Message::Gmm(_, GmmMessage::UlNasTransport(transport)) = decoded else {
            panic!("UL NAS TRANSPORT expected");
        };
        assert!(transport.dnn.is_none());
        assert_eq!(transport.unknown_ies.len(), 1);

        let wire =
            hex::decode("2e0101c211000901000631310101ff010603f42403f42429050200000000").unwrap();
        let decoded = Message::decode(&wire).unwrap();
        assert_eq!(decoded.encode().unwrap(), wire);
        let Message::Gsm(_, GsmMessage::PduSessionEstablishmentAccept(accept)) = decoded else {
            panic!("PDU SESSION ESTABLISHMENT ACCEPT expected");
        };
        assert!(accept.pdu_address.is_none());
        assert_eq!(accept.unknown_ies.len(), 1);
    }

    #[test]
    fn malformed_tai_list_is_absent_on_receive() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let one = TrackingAreaIdentityList::from_plmn_tacs(&plmn, &[1]);
        let mut malformed = one.unwrap().value;
        malformed[0] = 0x01;
        let message = Message::new_5gmm(
            RegistrationAccept::new(RegistrationResult::new(vec![1]))
                .with_tai_list(TrackingAreaIdentityList::new(malformed)),
        );
        let wire = message.encode().unwrap();
        let decoded = Message::decode(&wire).unwrap();
        assert_eq!(decoded.encode().unwrap(), wire);
        let Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) = decoded else {
            panic!("REGISTRATION ACCEPT expected");
        };
        assert!(accept.tai_list.is_none());
        assert_eq!(accept.unknown_ies.len(), 1);
    }

    #[test]
    fn malformed_service_area_list_is_absent_on_receive() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let mut malformed =
            ServiceAreaList::from_plmn_tacs(ServiceAreaListAllowedType::Allowed, &plmn, &[1])
                .unwrap();
        malformed.value[0] = 0x01;
        let message = Message::new_5gmm(
            RegistrationAccept::new(RegistrationResult::new(vec![1]))
                .with_service_area_list(malformed),
        );
        let wire = message.encode().unwrap();
        let decoded = Message::decode(&wire).unwrap();
        assert_eq!(decoded.encode().unwrap(), wire);
        let Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) = decoded else {
            panic!("REGISTRATION ACCEPT expected");
        };
        assert!(accept.service_area_list.is_none());
        assert_eq!(accept.unknown_ies.len(), 1);
    }

    #[test]
    fn mandatory_eap_requires_a_complete_packet() {
        let empty = PduSessionAuthenticationCommand::new(EapMessage::new(vec![]));
        assert!(
            empty
                .validate()
                .iter()
                .any(|error| error.field == "eap_message")
        );
        let valid = PduSessionAuthenticationCommand::new(EapMessage::new(vec![
            0x01, 0x01, 0x00, 0x05, 0x01,
        ]));
        assert!(valid.validate().is_empty());
        let mismatched =
            PduSessionAuthenticationCommand::new(EapMessage::new(vec![0x03, 0x01, 0x00, 0x05]));
        assert!(
            mismatched
                .validate()
                .iter()
                .any(|error| error.field == "eap_message")
        );
    }

    #[test]
    fn optional_eap_is_checked_when_present() {
        let empty =
            ServiceReject::new(GmmCause::new(0x16)).with_eap_message(EapMessage::new(vec![]));
        assert!(
            empty
                .validate()
                .iter()
                .any(|error| error.field == "eap_message")
        );
        let absent = ServiceReject::new(GmmCause::new(0x16));
        assert!(absent.validate().is_empty());
    }

    #[test]
    fn relay_parameter_and_slice_auth_mandatory_lengths() {
        let request = RelayKeyRequest::new(
            ProseRelayTransactionIdentity::new(1),
            RelayKeyRequestParameters::new(vec![]),
        );
        assert!(
            request
                .validate()
                .iter()
                .any(|error| error.field == "relay_key_request_parameters")
        );
        let accept = RelayKeyAccept::new(
            ProseRelayTransactionIdentity::new(1),
            RelayKeyResponseParameters::new(vec![0; 48]),
        );
        assert!(
            accept
                .validate()
                .iter()
                .any(|error| error.field == "relay_key_response_parameters")
        );
        let slice = NetworkSliceSpecificAuthenticationCommand::new(
            SNssai::new(vec![]),
            EapMessage::new(vec![1, 1, 0, 5, 1]),
        );
        assert!(
            slice
                .validate()
                .iter()
                .any(|error| error.field == "s_nssai")
        );
    }

    #[test]
    fn notification_response_checks_pdu_session_status_length() {
        let invalid =
            NotificationResponse::new().with_pdu_session_status(PduSessionStatus::new(vec![]));
        assert!(
            invalid
                .validate()
                .iter()
                .any(|error| error.field == "pdu_session_status")
        );
        let valid = NotificationResponse::new()
            .with_pdu_session_status(PduSessionStatus::from_sessions(&[1]).unwrap());
        assert!(valid.validate().is_empty());
    }

    #[test]
    fn remote_ue_report_checks_context_list_length() {
        let report = RemoteUeReport::new()
            .with_remote_ue_context_connected(RemoteUeContextList::new(vec![]));
        assert!(
            report
                .validate()
                .iter()
                .any(|error| { error.field == "remote_ue_context_connected" })
        );
    }

    #[test]
    fn optional_epco_requires_a_value() {
        let request =
            PduSessionEstablishmentRequest::new(IntegrityProtectionMaximumDataRate::new(1))
                .with_extended_protocol_configuration_options(
                    ExtendedProtocolConfigurationOptions::new(vec![]),
                );
        assert!(
            request
                .validate()
                .iter()
                .any(|error| { error.field == "extended_protocol_configuration_options" })
        );
        let malformed = PduSessionReleaseReject::new(GsmCause::new(0x1a))
            .with_extended_protocol_configuration_options(
                ExtendedProtocolConfigurationOptions::new(vec![0x00]),
            );
        assert!(
            malformed
                .validate()
                .iter()
                .any(|error| { error.field == "extended_protocol_configuration_options" })
        );
        let authentication =
            PduSessionAuthenticationCommand::new(EapMessage::new(vec![1, 1, 0, 5, 1]))
                .with_extended_protocol_configuration_options(
                    ExtendedProtocolConfigurationOptions::new(vec![]),
                );
        assert!(
            authentication
                .validate()
                .iter()
                .any(|error| { error.field == "extended_protocol_configuration_options" })
        );
        let reject = PduSessionReleaseReject::new(GsmCause::new(0x1a))
            .with_extended_protocol_configuration_options(
                ExtendedProtocolConfigurationOptions::new(vec![]),
            );
        assert!(
            reject
                .validate()
                .iter()
                .any(|error| { error.field == "extended_protocol_configuration_options" })
        );
        let complete = PduSessionModificationComplete::new()
            .with_port_management_information_container(PortManagementInformationContainer::new(
                vec![],
            ));
        assert!(
            complete
                .validate()
                .iter()
                .any(|error| { error.field == "port_management_information_container" })
        );
    }

    #[test]
    fn security_mode_complete_requires_imeisv_identity() {
        let valid = SecurityModeComplete::new()
            .with_imeisv(MobileIdentity::from_imeisv("1234567890123456").unwrap());
        assert!(valid.validate().is_empty());
        let invalid = SecurityModeComplete::new().with_imeisv(MobileIdentity::new(vec![]));
        assert!(
            invalid
                .validate()
                .iter()
                .any(|error| error.field == "imeisv")
        );
    }

    #[test]
    fn transmitted_imei_requires_zero_spare_digit() {
        let conforming =
            IdentityResponse::new(MobileIdentity::from_imei_tac_snr("49015420323751").unwrap());
        assert!(conforming.validate().is_empty());
        let interoperable =
            IdentityResponse::new(MobileIdentity::from_imei("490154203237518").unwrap());
        assert!(
            interoperable
                .validate()
                .iter()
                .any(|error| error.field == "mobile_identity")
        );
    }

    #[test]
    fn a_spare_half_octet_of_a_header_that_is_not_zero_is_reported() {
        let spare = |findings: Vec<ValidationError>| {
            (findings.iter())
                .filter(|finding| finding.field == "spare_half_octet")
                .count()
        };

        // A plain message, then one whose header and whose inner header
        // both have spare bits set
        for (wire, reported) in [
            (&[0x7e, 0x00, 0x43][..], 0),
            (&[0x7e, 0xf0, 0x43][..], 1),
            (&[0x7e, 0x01, 0, 0, 0, 0, 0, 0x7e, 0x00, 0x43][..], 0),
            (&[0x7e, 0xa1, 0, 0, 0, 0, 0, 0x7e, 0xf0, 0x43][..], 2),
        ] {
            let message = Message::decode(wire).unwrap();
            assert_eq!(spare(message.validate()), reported, "{wire:02x?}");
        }
    }

    #[test]
    fn top_level_validation_reports_message_type_mismatch() {
        let mut message = Message::new_5gmm(RegistrationComplete::new());
        if let Message::Gmm(header, _) = &mut message {
            header.message_type = crate::nas_5gs::GmmMessageType::RegistrationRequest;
        }
        assert!(
            message
                .validate()
                .iter()
                .any(|error| error.field == "message")
        );
    }

    #[test]
    fn test_valid_registration_request() {
        let msg = RegistrationRequest::new(
            RegistrationType::new(0x09), // FOR=1, initial
            KeySetIdentifier::new(7),
            // A SUCI of the null scheme
            MobileIdentity::new(vec![
                0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            ]),
        );
        let errs = msg.validate();
        assert!(errs.is_empty(), "Unexpected errors: {errs:?}");
    }

    /// A T3512 value may have the 320-hour unit (TS 24.008 Table 10.5.163a
    /// NOTE 1), which the other GPRS timers 3 of TS 24.501 may not.
    #[test]
    fn a_t3512_value_may_count_in_320_hours() {
        // REGISTRATION ACCEPT, 3GPP access, T3512 of twice 320 hours.
        let wire = [0x7e, 0x00, 0x42, 0x01, 0x01, 0x5e, 0x01, 0xc2];
        let message = Message::decode(&wire).unwrap();
        let fields: Vec<_> = message.validate().iter().map(|error| error.field).collect();
        assert!(!fields.contains(&"t3512_value"), "{fields:?}");
    }

    /// The non-current native ngKSI of a REGISTRATION REQUEST is that of a
    /// native context, 0 to 6 (§8.2.6.2), as in EPS (TS 24.301 §8.2.29.2).
    #[test]
    fn non_current_native_ngksi_is_native() {
        let request = |ksi: u8| {
            RegistrationRequest::new(
                RegistrationType::new(0x02),
                KeySetIdentifier::new(0x09),
                MobileIdentity::new(vec![0xf2, 0x02, 0xf8, 0x39, 1, 0, 0x41, 1, 2, 3, 4]),
            )
            .with_non_current_native_nas_key_set_identifier(KeySetIdentifier::new(ksi))
        };
        let fields = |ksi: u8| -> Vec<&'static str> {
            request(ksi)
                .validate()
                .iter()
                .map(|error| error.field)
                .collect()
        };
        assert!(!fields(6).contains(&"non_current_native_nas_key_set_identifier"));
        for ksi in [7, 0x08, 0x0e] {
            assert!(
                fields(ksi).contains(&"non_current_native_nas_key_set_identifier"),
                "{ksi}"
            );
        }
    }

    #[test]
    fn test_invalid_registration_type() {
        let msg = RegistrationRequest::new(
            RegistrationType::new(0x00), // Invalid: type=0
            KeySetIdentifier::new(0),
            MobileIdentity::new(vec![0x01, 0x02]),
        );
        let errs = msg.validate();
        assert!(
            errs.iter()
                .any(|e| e.field == "fgs_registration_type" && e.severity == Severity::Error)
        );
    }

    #[test]
    fn test_invalid_abba_length() {
        let msg = AuthenticationRequest::new(
            KeySetIdentifier::new(0),
            Abba::new(vec![0x00]), // Only 1 byte, need 2
        );
        let errs = msg.validate();
        assert!(
            errs.iter()
                .any(|e| e.field == "abba" && e.severity == Severity::Error)
        );
    }

    #[test]
    fn authentication_request_requires_exactly_one_complete_mechanism() {
        let base =
            || AuthenticationRequest::new(KeySetIdentifier::new(0), Abba::new(vec![0x00, 0x00]));
        assert!(base().validate().iter().any(|e| e.field == "eap_message"));
        assert!(
            base()
                .with_authentication_parameter_rand(AuthenticationParameterRand::new(vec![0; 16]))
                .validate()
                .iter()
                .any(|e| e.field == "authentication_parameter_rand")
        );

        let aka = base()
            .with_authentication_parameter_rand(AuthenticationParameterRand::new(vec![0; 16]))
            .with_authentication_parameter_autn(AuthenticationParameterAutn::new(vec![0; 16]));
        assert!(aka.validate().is_empty());

        let eap = base().with_eap_message(EapMessage::new(vec![1, 1, 0, 5, 1]));
        assert!(eap.validate().is_empty());
        assert!(
            aka.with_eap_message(EapMessage::new(vec![1, 1, 0, 5, 1]))
                .validate()
                .iter()
                .any(|e| e.field == "eap_message")
        );
    }

    #[test]
    fn payload_container_types_and_registration_pair_are_checked() {
        let invalid =
            UlNasTransport::new(PayloadContainerType::new(0), PayloadContainer::new(vec![1]));
        assert!(
            invalid
                .validate()
                .iter()
                .any(|e| { e.field == "payload_container_type" && e.message.contains("reserved") })
        );

        let registration = RegistrationRequest::new(
            RegistrationType::new(0x01),
            KeySetIdentifier::new(0),
            MobileIdentity::new(vec![1, 2]),
        )
        .with_payload_container(PayloadContainer::new(vec![1]));
        assert!(
            registration
                .validate()
                .iter()
                .any(|e| e.field == "payload_container_type")
        );
        let wrong_kind = registration.with_payload_container_type(PayloadContainerType::from_kind(
            PayloadContainerKind::Sms,
        ));
        assert!(
            wrong_kind.validate().iter().any(|e| {
                e.field == "payload_container_type" && e.message.contains("UE policy")
            })
        );
    }

    #[test]
    fn establishment_sender_values_follow_strict_tables() {
        for value in [0x0000, 0x0101, 0xFFFF] {
            let request =
                PduSessionEstablishmentRequest::new(IntegrityProtectionMaximumDataRate::new(value));
            assert!(request.validate().is_empty(), "0x{value:04x}");
        }
        for value in [0x0002, 0x0200] {
            let request =
                PduSessionEstablishmentRequest::new(IntegrityProtectionMaximumDataRate::new(value));
            assert!(
                request
                    .validate()
                    .iter()
                    .any(|e| { e.field == "integrity_protection_maximum_data_rate" })
            );
        }
        let request =
            PduSessionEstablishmentRequest::new(IntegrityProtectionMaximumDataRate::new(0))
                .with_pdu_session_type(PduSessionType::new(7))
                .with_ssc_mode(SscMode::new(7));
        let findings = request.validate();
        assert!(findings.iter().any(|e| e.field == "pdu_session_type"));
        assert!(findings.iter().any(|e| e.field == "ssc_mode"));

        let accept = PduSessionEstablishmentAccept::new(
            PduSessionType::new(7),
            SscMode::new(1),
            QosRules::new(vec![]),
            SessionAmbr::new(vec![0; 6]),
        );
        assert!(
            accept
                .validate()
                .iter()
                .any(|e| e.field == "selected_pdu_session_type")
        );
        let mut accept = PduSessionEstablishmentAccept::new(
            PduSessionType::from_session_type(PduSessionTypeValue::Ipv4),
            SscMode::new(1),
            QosRules::new(vec![]),
            SessionAmbr::new(vec![0; 6]),
        );
        for value in [0, 4, 5, 6, 7, 9] {
            accept.selected_ssc_mode.value = value;
            assert!(
                accept
                    .validate()
                    .iter()
                    .any(|e| e.field == "selected_ssc_mode")
            );
        }
    }

    #[test]
    fn test_nia0_rejected() {
        let msg = SecurityModeCommand::new(
            SecurityAlgorithms::new(0x20), // NEA2 + NIA0
            KeySetIdentifier::new(0),
            UeSecurityCapability::new(vec![0xE0, 0xE0]),
        );
        let errs = msg.validate();
        assert!(
            errs.iter()
                .any(|e| e.message.contains("NIA0") && e.severity == Severity::Warning)
        );
    }

    #[test]
    fn test_synch_failure_needs_auts() {
        let msg = AuthenticationFailure::new(GmmCause::new(0x15)); // SynchFailure, no AUTS
        let errs = msg.validate();
        assert!(
            errs.iter()
                .any(|e| e.field == "authentication_failure_parameter")
        );
    }

    #[test]
    fn test_ul_nas_transport_needs_psi() {
        let msg = UlNasTransport::new(
            PayloadContainerType::new(0x01), // N1 SM
            PayloadContainer::new(vec![0x2E, 0x01, 0x01, 0xC1]),
        );
        // No PDU session ID set
        let errs = msg.validate();
        assert!(errs.iter().any(|e| e.field == "pdu_session_id"));
    }

    #[test]
    fn nas_transport_conditional_ies_cover_all_payload_kinds() {
        for kind in [
            PayloadContainerKind::N1SmInformation,
            PayloadContainerKind::CIoT,
        ] {
            let ul = UlNasTransport::new(
                PayloadContainerType::from_kind(kind),
                PayloadContainer::new(vec![0x01]),
            );
            let dl = DlNasTransport::new(
                PayloadContainerType::from_kind(kind),
                PayloadContainer::new(vec![0x01]),
            );
            assert!(ul.validate().iter().any(|e| e.field == "pdu_session_id"));
            assert!(dl.validate().iter().any(|e| e.field == "pdu_session_id"));
        }

        for kind in [
            PayloadContainerKind::LtePp,
            PayloadContainerKind::SlppMessageContainer,
        ] {
            let message = UlNasTransport::new(
                PayloadContainerType::from_kind(kind),
                PayloadContainer::new(vec![0x01]),
            );
            assert!(
                message
                    .validate()
                    .iter()
                    .any(|e| e.field == "additional_information")
            );
        }
        for kind in [
            PayloadContainerKind::LtePp,
            PayloadContainerKind::LocationServices,
            PayloadContainerKind::UppCmiContainer,
            PayloadContainerKind::SlppMessageContainer,
        ] {
            let message = DlNasTransport::new(
                PayloadContainerType::from_kind(kind),
                PayloadContainer::new(vec![0x01]),
            );
            assert!(
                message
                    .validate()
                    .iter()
                    .any(|e| e.field == "additional_information")
            );
        }
    }

    #[test]
    fn request_and_access_type_sender_values_are_strict() {
        let request = UlNasTransport::new(
            PayloadContainerType::from_kind(PayloadContainerKind::Sms),
            PayloadContainer::new(vec![1]),
        )
        .with_request_type(RequestType::new(7));
        assert!(request.validate().iter().any(|e| e.field == "request_type"));

        // A spare bit of the access type, and the spare half octet beside it.
        for access_type in [AccessType::new(0x0A), AccessType::new(0xF2)] {
            let notification = Notification::new(access_type);
            assert!(
                notification
                    .validate()
                    .iter()
                    .any(|e| e.field == "access_type")
            );
        }
        let decoded = Message::decode(&[0x7e, 0x00, 0x65, 0xfa]).unwrap();
        assert!(decoded.validate().iter().any(|e| e.field == "access_type"));
    }

    #[test]
    fn test_control_plane_service_request_ciot_must_be_exclusive() {
        let ciot = CiotSmallDataContainer::from_parsed(&CiotSmallDataContainerContents::Sms {
            data: vec![0xAA],
        })
        .unwrap();
        let msg = ControlPlaneServiceRequest::new(
            ControlPlaneServiceType::default(),
            KeySetIdentifier::default(),
        )
        .with_ciot_small_data_container(ciot)
        .with_release_assistance_indication(ReleaseAssistanceIndication::from_ddx(
            DownlinkDataExpected::NoFurtherData,
        ));

        let errs = msg.validate();
        assert!(
            errs.iter().any(|e| {
                e.field == "ciot_small_data_container" && e.severity == Severity::Error
            })
        );
    }

    #[test]
    fn test_registration_request_composes_fgmm_capability_strict_validation() {
        let mut msg = RegistrationRequest::new(
            RegistrationType::new(0x09),
            KeySetIdentifier::new(7),
            MobileIdentity::new(vec![0x01, 0x02]),
        );
        let mut capability = vec![0; 13];
        capability[12] = 0x01;
        msg.fgmm_capability = Some(GmmCapability::new(capability));

        let errs = msg.validate();
        assert!(
            errs.iter()
                .any(|e| e.field == "fgmm_capability" && e.severity == Severity::Error)
        );
    }

    #[test]
    fn test_pdu_session_modification_request_composes_ie_strict_validation() {
        let msg = PduSessionModificationRequest::new()
            .with_maximum_number_of_supported_packet_filters(
                MaximumNumberOfSupportedPacketFilters::new(vec![0x00, 0x01]),
            );

        let errs = msg.validate();
        assert!(errs.iter().any(|e| {
            e.field == "maximum_number_of_supported_packet_filters" && e.severity == Severity::Error
        }));
    }
}
