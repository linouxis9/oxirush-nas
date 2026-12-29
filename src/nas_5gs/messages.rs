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

//! The messages of 5G: their headers, their structs, and the functions that
//! decode and encode them.

use crate::common::display::Hidden;
use crate::common::{Answer, Direction, Octets, Reader, Writer};
use crate::nas_5gs::*;
use crate::prelude::*;
use core::convert::TryFrom;
use oxirush_utils::fields::{Borrowing, Copying, MakeOctets};
use oxirush_utils::identity::{PduSessionId, Pti};

// TS 24.007 §11.2.4 assigns 0x70..=0x7f to 5GS TLV-E IEs.
pub(crate) const UNKNOWN_TLVE_START: u8 = 0x70;

/// The PDU session identity of a message without a PDU session.
pub const PDU_SESSION_IDENTITY_UNASSIGNED: PduSessionId = PduSessionId(0);

pub(crate) use crate::common::UnknownIes;
use crate::common::{nas_message, nas_message_empty, nas_message_impl_default};

// ── Framework types ──────────────────────────────────────────────────────────

/// The header of a plain 5GMM message (3 octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GmmHeader {
    /// The extended protocol discriminator, 0x7E.
    pub extended_protocol_discriminator: u8,
    /// The security header type. It is plain in a plain message.
    pub security_header_type: SecurityHeaderType,
    /// Bits 8 to 5 of the second octet. A sender sets them to zero (§9.5). The
    /// decoder keeps the received value.
    pub spare_half_octet: u8,
    /// Message type.
    pub message_type: GmmMessageType,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct GmmHeader { extended_protocol_discriminator, security_header_type, spare_half_octet, message_type });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(GmmHeader);

impl GmmHeader {
    /// Creates a plain 5GMM header.
    pub fn new(message_type: GmmMessageType) -> Self {
        Self {
            extended_protocol_discriminator: EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM,
            security_header_type: SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected,
            spare_half_octet: 0,
            message_type,
        }
    }
}

/// The octet of a security header type `security_header_type` with the spare
/// half octet `spare_half_octet` in its bits 5 to 8.
fn security_header_type_octet(
    security_header_type: SecurityHeaderType,
    spare_half_octet: u8,
) -> Result<u8> {
    if spare_half_octet > 0x0F {
        return Err(Error::EncodingError(format!(
            "expected a spare half octet of at most 0x0f, found 0x{spare_half_octet:02x}"
        )));
    }
    Ok((spare_half_octet << 4) | security_header_type as u8)
}

impl GmmHeader {
    /// The octets of the header.
    fn octets(&self) -> Result<[u8; 3]> {
        if self.extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM {
            return Err(Error::EncodingError(format!(
                "expected the extended protocol discriminator 0x7e of 5GMM, found 0x{:02x}",
                self.extended_protocol_discriminator
            )));
        }
        if self.security_header_type
            != SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected
        {
            return Err(Error::EncodingError(format!(
                "expected the security header type of a plain message, found {:?}",
                self.security_header_type
            )));
        }

        Ok([
            self.extended_protocol_discriminator,
            security_header_type_octet(self.security_header_type, self.spare_half_octet)?,
            u8::from(self.message_type),
        ])
    }
}

impl Encode for GmmHeader {
    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
        buffer.extend_from_slice(&self.octets()?);
        Ok(())
    }

    fn encoded_len(&self) -> usize {
        3
    }
}

impl<'a> Decode<'a> for GmmHeader {
    fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
        buffer: &mut &'i [u8],
    ) -> Result<Self> {
        let Some((&octets, rest)) = buffer.split_first_chunk() else {
            return Err(Error::MessageTooShort);
        };
        *buffer = rest;
        let [
            extended_protocol_discriminator,
            security_header_type_octet,
            message_type_value,
        ] = octets;

        let security_header_type = SecurityHeaderType::try_from(security_header_type_octet & 0x0F)?;
        let message_type = GmmMessageType::from(message_type_value);

        if extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM {
            return Err(Error::DecodingError(format!(
                "expected the extended protocol discriminator 0x7e of 5GMM, found \
                 0x{extended_protocol_discriminator:02x}"
            )));
        }
        if security_header_type != SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected {
            return Err(Error::DecodingError(format!(
                "expected the security header type of a plain message, found \
                 {security_header_type:?}"
            )));
        }

        Ok(Self {
            extended_protocol_discriminator,
            security_header_type,
            spare_half_octet: security_header_type_octet >> 4,
            message_type,
        })
    }
}

/// The header of a 5GSM message (4 octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GsmHeader {
    /// The extended protocol discriminator, 0x2E.
    pub extended_protocol_discriminator: u8,
    /// The PDU session identity.
    pub pdu_session_identity: PduSessionId,
    /// The procedure transaction identity.
    pub procedure_transaction_identity: Pti,
    /// Message type.
    pub message_type: GsmMessageType,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct GsmHeader { extended_protocol_discriminator, pdu_session_identity, procedure_transaction_identity, message_type });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(GsmHeader);

impl GsmHeader {
    /// Creates a 5GSM header.
    pub fn new(
        message_type: GsmMessageType,
        pdu_session_identity: PduSessionId,
        procedure_transaction_identity: Pti,
    ) -> Self {
        Self {
            extended_protocol_discriminator: EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM,
            pdu_session_identity,
            procedure_transaction_identity,
            message_type,
        }
    }
}

impl GsmHeader {
    /// The octets of the header.
    fn octets(&self) -> Result<[u8; 4]> {
        if self.extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM {
            return Err(Error::EncodingError(format!(
                "expected the extended protocol discriminator 0x2e of 5GSM, found 0x{:02x}",
                self.extended_protocol_discriminator
            )));
        }
        // The reserved PTI 255 is encodable for negative tests; receivers
        // reject it on decode.
        Ok([
            self.extended_protocol_discriminator,
            self.pdu_session_identity.0,
            self.procedure_transaction_identity.0,
            u8::from(self.message_type),
        ])
    }
}

impl Encode for GsmHeader {
    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
        buffer.extend_from_slice(&self.octets()?);
        Ok(())
    }

    fn encoded_len(&self) -> usize {
        4
    }
}

impl<'a> Decode<'a> for GsmHeader {
    fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
        buffer: &mut &'i [u8],
    ) -> Result<Self> {
        if buffer.remaining() < 4 {
            return Err(Error::MessageTooShort);
        }

        let extended_protocol_discriminator = buffer.get_u8();
        let pdu_session_identity = PduSessionId(buffer.get_u8());
        let procedure_transaction_identity = Pti(buffer.get_u8());
        let message_type_value = buffer.get_u8();

        let message_type = GsmMessageType::from(message_type_value);

        if extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM {
            return Err(Error::DecodingError(format!(
                "expected the extended protocol discriminator 0x2e of 5GSM, found \
                 0x{extended_protocol_discriminator:02x}"
            )));
        }
        if pdu_session_identity.0 > 15 {
            return Err(Error::ReservedPduSessionIdentity {
                identity: pdu_session_identity,
                pti: procedure_transaction_identity,
                message_type: message_type_value,
            });
        }
        if procedure_transaction_identity == Pti(255) {
            return Err(Error::DecodingError(
                "expected a procedure transaction identity of at most 254, found 255".into(),
            ));
        }

        Ok(Self {
            extended_protocol_discriminator,
            pdu_session_identity,
            procedure_transaction_identity,
            message_type,
        })
    }
}

/// Returns whether `pdu` starts with a security header.
///
/// It is `false` for a 5GSM message and for one that is cut short.
pub fn is_security_protected(pdu: &[u8]) -> bool {
    if pdu.len() < SECURITY_HEADER_LEN + 2 || pdu.first().copied() != Some(0x7E) {
        return false;
    }

    matches!(
        SecurityHeaderType::try_from(pdu[1] & 0x0F),
        Ok(sht) if sht != SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected
    )
}

/// The length of a security header, in octets.
pub const SECURITY_HEADER_LEN: usize = 7;

/// The security header of a protected message (7 octets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityHeader {
    /// The extended protocol discriminator, 0x7E.
    pub extended_protocol_discriminator: u8,
    /// Security header type.
    pub security_header_type: SecurityHeaderType,
    /// Bits 8 to 5 of the second octet. A sender sets them to zero (§9.5), and
    /// the MAC does not cover them. The decoder keeps the received value.
    pub spare_half_octet: u8,
    /// Message authentication code.
    pub message_authentication_code: u32,
    /// The sequence number: the last eight bits of the NAS COUNT.
    pub sequence_number: u8,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SecurityHeader { extended_protocol_discriminator, security_header_type, spare_half_octet, message_authentication_code, sequence_number });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SecurityHeader);

impl Encode for SecurityHeader {
    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
        if self.extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM {
            return Err(Error::EncodingError(format!(
                "expected the extended protocol discriminator 0x7e of 5GMM, found 0x{:02x}",
                self.extended_protocol_discriminator
            )));
        }
        if self.security_header_type
            == SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected
        {
            return Err(Error::EncodingError(
                "expected the security header type of a protected message, found that of a plain \
                 one"
                .into(),
            ));
        }

        let security_header_type_octet =
            security_header_type_octet(self.security_header_type, self.spare_half_octet)?;

        buffer.put_u8(self.extended_protocol_discriminator);
        buffer.put_u8(security_header_type_octet);
        buffer.put_u32(self.message_authentication_code);
        buffer.put_u8(self.sequence_number);
        Ok(())
    }

    fn encoded_len(&self) -> usize {
        7
    }
}

impl<'a> Decode<'a> for SecurityHeader {
    fn decode_from_with<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
        buffer: &mut &'i [u8],
    ) -> Result<Self> {
        if buffer.remaining() < 7 {
            return Err(Error::MessageTooShort);
        }

        let extended_protocol_discriminator = buffer.get_u8();
        let security_header_type_octet = buffer.get_u8();
        let message_authentication_code = buffer.get_u32();
        let sequence_number = buffer.get_u8();

        let security_header_type = SecurityHeaderType::try_from(security_header_type_octet & 0x0F)?;

        if extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM {
            return Err(Error::DecodingError(format!(
                "expected the extended protocol discriminator 0x7e of 5GMM, found \
                 0x{extended_protocol_discriminator:02x}"
            )));
        }
        if security_header_type == SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected {
            return Err(Error::DecodingError(
                "expected the security header type of a protected message, found that of a plain \
                 one"
                .into(),
            ));
        }

        Ok(Self {
            extended_protocol_discriminator,
            security_header_type,
            spare_half_octet: security_header_type_octet >> 4,
            message_authentication_code,
            sequence_number,
        })
    }
}

// ── 5GMM Messages ──────────────────────────────────────────────────────────────

nas_message! {
    /// Registration Request (TS 24.501 §8.2.6).
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // An initial registration with the SUCI of the null scheme
    /// let octets = hex::decode("7e004179000d0102f8390000000000000010022e08a020000000000000")?;
    /// let message = Message::decode(&octets)?;
    /// let request = message.body::<RegistrationRequest>()?;
    /// let kind = request.fgs_registration_type.registration_type();
    /// assert_eq!(kind, RegistrationTypeValue::InitialRegistration);
    /// assert_eq!(request.ngksi.to_string(), "no key");
    /// let identity = request.fgs_mobile_identity.to_string();
    /// assert_eq!(identity, "suci-0-208-93-0000-0-0-0000000120");
    /// assert!(request.requested_nssai.is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub struct RegistrationRequest {
        mandatory {
            fgs_registration_type: RegistrationType [low_half_first],
            ngksi: KeySetIdentifier [high_half_last],
            fgs_mobile_identity: MobileIdentity<'a> {wire_len 6, usize::MAX}
        }
        optional {
            0xC0 => non_current_native_nas_key_set_identifier: KeySetIdentifier [tv1] {wire_len 1, 1},
            0x10 => fgmm_capability: GmmCapability<'a> {wire_len 3, 15},
            0x2E => ue_security_capability: UeSecurityCapability<'a> {wire_len 4, 10},
            0x2F => requested_nssai: Nssai<'a> {wire_len 4, 74},
            0x52 => last_visited_registered_tai: TrackingAreaIdentity<'a> {wire_len 7, 7},
            0x17 => s1_ue_network_capability: S1UeNetworkCapability<'a> {wire_len 4, 15},
            0x40 => uplink_data_status: UplinkDataStatus<'a> {wire_len 4, 34},
            0x50 => pdu_session_status: PduSessionStatus<'a> {wire_len 4, 34},
            0xB0 => mico_indication: MicoIndication [tv1] {wire_len 1, 1},
            0x2B => ue_status: UeStatus<'a> {wire_len 3, 3},
            0x77 => additional_guti: MobileIdentity<'a> {wire_len 14, 14},
            0x25 => allowed_pdu_session_status: AllowedPduSessionStatus<'a> {wire_len 4, 34},
            0x18 => ue_usage_setting: UeUsageSetting<'a> {wire_len 3, 3},
            0x51 => requested_drx_parameters: DrxParameters<'a> {wire_len 3, 3},
            0x70 => eps_nas_message_container: EpsNasMessageContainer<'a> {wire_len 4, usize::MAX},
            0x74 => ladn_indication: LadnIndication<'a> {wire_len 3, 811},
            0x80 => payload_container_type: PayloadContainerType [tv1] {wire_len 1, 1},
            0x7B => payload_container: PayloadContainer<'a> {wire_len 4, 65538},
            0x90 => network_slicing_indication: NetworkSlicingIndication [tv1] {wire_len 1, 1},
            0x53 => fgs_update_type: UpdateType<'a> {wire_len 3, 3},
            0x41 => mobile_station_classmark_2: MobileStationClassmark2<'a> {wire_len 5, 5},
            0x42 => supported_codecs: SupportedCodecList<'a> {wire_len 5, usize::MAX},
            0x71 => nas_message_container: MessageContainer<'a> {wire_len 4, usize::MAX},
            0x60 => eps_bearer_context_status: EpsBearerContextStatus<'a> {wire_len 4, 4},
            0x6E => requested_extended_drx_parameters: ExtendedDrxParameters<'a> {wire_len 3, 4},
            0x6A => t3324_value: GprsTimer3<'a> {wire_len 3, 3},
            0x67 => ue_radio_capability_id: UeRadioCapabilityId<'a> {wire_len 3, usize::MAX},
            0x35 => requested_mapped_nssai: MappedNssai<'a> {wire_len 3, 42},
            0x48 => additional_information_requested: AdditionalInformationRequested<'a> {wire_len 3, 3},
            0x1A => requested_wus_assistance_information: WusAssistanceInformation<'a> {wire_len 3, 3},
            0xA0 => n5gc_indication: N5gcIndication [tv1] {wire_len 1, 1},
            0x30 => requested_nb_n1_mode_drx_parameters: NbN1ModeDrxParameters<'a> {wire_len 3, 3},
            0x29 => ue_request_type: UeRequestType<'a> {wire_len 3, 3},
            0x28 => paging_restriction: PagingRestriction<'a> {wire_len 3, 35},
            0x72 => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x32 => nid: Nid<'a> {wire_len 8, 8},
            0x16 => ue_determined_plmn_with_disaster_condition: PlmnIdentity<'a> {wire_len 5, 5},
            0x2A => requested_peips_assistance_information: PeipsAssistanceInformation<'a> {wire_len 3, 3},
            0x3B => requested_t3512_value: T3512Value<'a> {wire_len 3, 3},
            0x3C => unavailability_information: UnavailabilityInformation<'a> {wire_len 3, 9},
            0x3F => non_3gpp_path_switching_information: Non3GppPathSwitchingInformation<'a> {wire_len 3, 3},
            0x56 => aun3_indication: Aun3Indication<'a> {wire_len 3, 3},
            0x64 => requested_lp_wusps_assistance_information: LpWuspsAssistanceInformation<'a> {wire_len 3, 3}
        }
    }
}

nas_message! {
    /// Registration Accept (TS 24.501 §8.2.7).
    ///
    /// ```
    /// use oxirush_nas::identity::{Guami, Guti5g, Plmn};
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // An ACCEPT on 3GPP access, with the 5G-GUTI that the AMF assigns
    /// let plmn = Plmn::new("208", "93")?;
    /// let guti = Guti5g::new(Guami::new(plmn, 0xca, 0x3fe, 0)?, 0x1122_3344);
    /// let result = RegistrationResult::from(RegistrationResultValue::ThreeGppAccess);
    /// let accept = RegistrationAccept::new(result)
    ///     .with_fg_guti(MobileIdentity::from(guti));
    /// let octets = Message::new_5gmm(accept).encode()?;
    /// assert_eq!(hex::encode(octets), "7e0042010177000bf202f839caff8011223344");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub struct RegistrationAccept {
        mandatory {
            fgs_registration_result: RegistrationResult<'a> {wire_len 2, 2}
        }
        optional {
            0x77 => fg_guti: MobileIdentity<'a> {wire_len 14, 14},
            0x4A => equivalent_plmns: PlmnList<'a> {wire_len 5, 47},
            0x54 => tai_list: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x15 => allowed_nssai: Nssai<'a> {wire_len 4, 74},
            0x11 => rejected_nssai: RejectedNssai<'a> {wire_len 4, 42},
            0x31 => configured_nssai: Nssai<'a> {wire_len 4, 146},
            0x21 => fgs_network_feature_support: NetworkFeatureSupport<'a> {wire_len 3, 6},
            0x50 => pdu_session_status: PduSessionStatus<'a> {wire_len 4, 34},
            0x26 => pdu_session_reactivation_result: PduSessionReactivationResult<'a> {wire_len 4, 34},
            0x72 => pdu_session_reactivation_result_error_cause: PduSessionReactivationResultErrorCause<'a> {wire_len 5, 515},
            0x79 => ladn_information: LadnInformation<'a> {wire_len 13, 1715},
            0xB0 => mico_indication: MicoIndication [tv1] {wire_len 1, 1},
            0x90 => network_slicing_indication: NetworkSlicingIndication [tv1] {wire_len 1, 1},
            0x27 => service_area_list: ServiceAreaList<'a> {wire_len 6, 114},
            0x5E => t3512_value: T3512Value<'a> {wire_len 3, 3},
            0x5D => non_3gpp_de_registration_timer_value: GprsTimer2<'a> {wire_len 3, 3},
            0x16 => t3502_value: GprsTimer2<'a> {wire_len 3, 3},
            0x34 => emergency_number_list: EmergencyNumberList<'a> {wire_len 5, 50},
            0x7A => extended_emergency_number_list: ExtendedEmergencyNumberList<'a> {wire_len 7, 65538},
            0x73 => sor_transparent_container: SorTransparentContainer<'a> {wire_len 20, usize::MAX},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0xA0 => nssai_inclusion_mode: NssaiInclusionMode [tv1] {wire_len 1, 1},
            0x76 => operator_defined_access_category_definitions: OperatorDefinedAccessCategoryDefinitions<'a> {wire_len 3, 8323},
            0x51 => negotiated_drx_parameters: DrxParameters<'a> {wire_len 3, 3},
            0xD0 => non_3gpp_nw_policies: Non3GppNwProvidedPolicies [tv1] {wire_len 1, 1},
            0x60 => eps_bearer_context_status: EpsBearerContextStatus<'a> {wire_len 4, 4},
            0x6E => negotiated_extended_drx_parameters: ExtendedDrxParameters<'a> {wire_len 3, 4},
            0x6C => t3447_value: GprsTimer3<'a> {wire_len 3, 3},
            0x6B => t3448_value: GprsTimer2<'a> {wire_len 3, 3},
            0x6A => t3324_value: GprsTimer3<'a> {wire_len 3, 3},
            0x67 => ue_radio_capability_id: UeRadioCapabilityId<'a> {wire_len 3, usize::MAX},
            0xE0 => ue_radio_capability_id_deletion_indication: UeRadioCapabilityIdDeletionIndication [tv1] {wire_len 1, 1},
            0x39 => pending_nssai: Nssai<'a> {wire_len 4, 146},
            0x74 => ciphering_key_data: CipheringKeyData<'a> {wire_len 34, usize::MAX},
            0x75 => cag_information_list: CagInformationList<'a> {wire_len 3, usize::MAX},
            0x1B => truncated_fg_s_tmsi_configuration: Truncated5gSTmsiConfiguration<'a> {wire_len 3, 3},
            0x1C => negotiated_wus_assistance_information: WusAssistanceInformation<'a> {wire_len 3, 3},
            0x29 => negotiated_nb_n1_mode_drx_parameters: NbN1ModeDrxParameters<'a> {wire_len 3, 3},
            0x68 => extended_rejected_nssai: ExtendedRejectedNssai<'a> {wire_len 5, 90},
            0x7B => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x33 => negotiated_peips_assistance_information: PeipsAssistanceInformation<'a> {wire_len 3, 3},
            0x35 => fgs_additional_request_result: AdditionalRequestResult<'a> {wire_len 3, 3},
            0x70 => nssrg_information: NssrgInformation<'a> {wire_len 7, 4099},
            0x14 => disaster_roaming_wait_range: RegistrationWaitRange<'a> {wire_len 4, 4},
            0x2C => disaster_return_wait_range: RegistrationWaitRange<'a> {wire_len 4, 4},
            0x13 => list_of_plmns_to_be_used_in_disaster_condition: ListOfPlmnsToBeUsedInDisasterCondition<'a> {wire_len 2, usize::MAX},
            0x1D => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x1E => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x71 => extended_cag_information_list: ExtendedCagInformationList<'a> {wire_len 3, usize::MAX},
            0x7C => nsag_information: NsagInformation<'a> {wire_len 9, 3143},
            0x3D => equivalent_snpns: SnpnList<'a> {wire_len 11, 137},
            0x32 => nid: Nid<'a> {wire_len 8, 8},
            0x7D => registration_accept_type_6_ie_container: Type6IeContainer<'a> {wire_len 6, 65538},
            0x4B => ran_timing_synchronization: RanTimingSynchronization<'a> {wire_len 3, 3},
            0x4C => alternative_nssai: AlternativeNssai<'a> {wire_len 2, 146},
            0x4F => discontinuous_coverage_maximum_time_offset: GprsTimer3<'a> {wire_len 3, 3},
            0x5B => s_nssai_time_validity_information: SNssaiTimeValidityInformation<'a> {wire_len 23, 257},
            0x3C => unavailability_configuration: UnavailabilityConfiguration<'a> {wire_len 3, 6},
            0x5C => feature_authorization_indication: FeatureAuthorizationIndication<'a> {wire_len 3, 257},
            0x61 => on_demand_nssai: OnDemandNssai<'a> {wire_len 5, 210},
            0x63 => access_technology_utilization_control: AccessTechnologyUtilizationControl<'a> {wire_len 4, 5},
            0x64 => negotiated_lp_wusps_assistance_information: LpWuspsAssistanceInformation<'a> {wire_len 3, 3},
            0x80 => lp_wus_status: LpWusStatus [tv1] {wire_len 1, 1}
        }
    }
}

nas_message! {
    /// Registration Complete (TS 24.501 §8.2.8).
    pub struct RegistrationComplete {
        mandatory { }
        optional {
            0x73 => sor_transparent_container: SorTransparentContainer<'a> {wire_len 20, 20}
        }
    }
}

nas_message! {
    /// Registration Reject (TS 24.501 §8.2.9).
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // Cause #22, and a T3346 value of ten minutes
    /// let cause = GmmCause::from(GmmCauseValue::Congestion);
    /// let reject = RegistrationReject::new(cause)
    ///     .with_t3346_value(GprsTimer2::from_seconds(600)?);
    /// let reject = Message::new_5gmm(reject);
    /// assert_eq!(reject.encode()?, [0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2a]);
    /// let shown = "5GMM RegistrationReject (5gmm-cause: #22 (Congestion), t3346-value: 10 min)";
    /// assert_eq!(reject.to_string(), shown);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub struct RegistrationReject {
        mandatory {
            fgmm_cause: GmmCause {wire_len 1, 1}
        }
        optional {
            0x5F => t3346_value: GprsTimer2<'a> {wire_len 3, 3},
            0x16 => t3502_value: GprsTimer2<'a> {wire_len 3, 3},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0x69 => rejected_nssai: RejectedNssai<'a> {wire_len 4, 42},
            0x75 => cag_information_list: CagInformationList<'a> {wire_len 3, usize::MAX},
            0x68 => extended_rejected_nssai: ExtendedRejectedNssai<'a> {wire_len 5, 90},
            0x2C => disaster_return_wait_range: RegistrationWaitRange<'a> {wire_len 4, 4},
            0x71 => extended_cag_information_list: ExtendedCagInformationList<'a> {wire_len 3, usize::MAX},
            0x3A => lower_bound_timer_value: GprsTimer3<'a> {wire_len 3, 3},
            0x1D | 0x3B => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x1E | 0x3C => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x3E => n3iwf_identifier: N3iwfIdentifier<'a> {wire_len 7, usize::MAX},
            0x4D => tnan_information: TnanInformation<'a> {wire_len 3, usize::MAX},
            0x62 => extended_5gmm_cause: ExtendedGmmCause<'a> {wire_len 3, 3},
            0x63 => access_technology_utilization_control: AccessTechnologyUtilizationControl<'a> {wire_len 4, 5}
        }
    }
}

nas_message! {
    /// Deregistration Request from UE (TS 24.501 §8.2.12).
    pub struct DeregistrationRequestUeOriginating {
        mandatory {
            de_registration_type: DeRegistrationType [low_half_first],
            ngksi: KeySetIdentifier [high_half_last],
            fgs_mobile_identity: MobileIdentity<'a> {wire_len 6, usize::MAX}
        }
        optional {
            0x3C => unavailability_information: UnavailabilityInformation<'a> {wire_len 3, 9},
            0x71 => nas_message_container: MessageContainer<'a> {wire_len 4, usize::MAX}
        }
    }
}

nas_message! {
    /// Deregistration Request to UE (TS 24.501 §8.2.14).
    pub struct DeregistrationRequestUeTerminated {
        mandatory {
            de_registration_type: DeRegistrationType {wire_len 1, 1}
        }
        optional {
            0x58 => fgmm_cause: GmmCause {wire_len 2, 2},
            0x5F => t3346_value: GprsTimer2<'a> {wire_len 3, 3},
            0x6D => rejected_nssai: RejectedNssai<'a> {wire_len 4, 42},
            0x75 => cag_information_list: CagInformationList<'a> {wire_len 3, usize::MAX},
            0x68 => extended_rejected_nssai: ExtendedRejectedNssai<'a> {wire_len 5, 90},
            0x2C => disaster_return_wait_range: RegistrationWaitRange<'a> {wire_len 4, 4},
            0x71 => extended_cag_information_list: ExtendedCagInformationList<'a> {wire_len 3, usize::MAX},
            0x3A => lower_bound_timer_value: GprsTimer3<'a> {wire_len 3, 3},
            0x1D | 0x3B => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x1E | 0x3C => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x63 => access_technology_utilization_control: AccessTechnologyUtilizationControl<'a> {wire_len 4, 5}
        }
    }
}

nas_message_empty!(
    /// Deregistration Accept sent to the UE (TS 24.501 §8.2.13).
    DeregistrationAcceptUeOriginating
);
nas_message_empty!(
    /// Deregistration Accept sent by the UE (TS 24.501 §8.2.15).
    DeregistrationAcceptUeTerminated
);
nas_message_empty!(
    /// Configuration Update Complete (TS 24.501 §8.2.20).
    ConfigurationUpdateComplete
);

nas_message! {
    /// Service Request (TS 24.501 §8.2.16).
    pub struct ServiceRequest {
        mandatory {
            ngksi: KeySetIdentifier [low_half_first],
            service_type: ServiceType [high_half_last],
            fg_s_tmsi: MobileIdentity<'a> {wire_len 9, 9}
        }
        optional {
            0x40 => uplink_data_status: UplinkDataStatus<'a> {wire_len 4, 34},
            0x50 => pdu_session_status: PduSessionStatus<'a> {wire_len 4, 34},
            0x25 => allowed_pdu_session_status: AllowedPduSessionStatus<'a> {wire_len 4, 34},
            0x71 => nas_message_container: MessageContainer<'a> {wire_len 4, usize::MAX},
            0x29 => ue_request_type: UeRequestType<'a> {wire_len 3, 3},
            0x28 => paging_restriction: PagingRestriction<'a> {wire_len 3, 35}
        }
    }
}

nas_message! {
    /// Service Reject (TS 24.501 §8.2.18).
    pub struct ServiceReject {
        mandatory {
            fgmm_cause: GmmCause {wire_len 1, 1}
        }
        optional {
            0x50 => pdu_session_status: PduSessionStatus<'a> {wire_len 4, 34},
            0x5F => t3346_value: GprsTimer2<'a> {wire_len 3, 3},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0x6B => t3448_value: GprsTimer2<'a> {wire_len 3, 3},
            0x75 => cag_information_list: CagInformationList<'a> {wire_len 3, usize::MAX},
            0x2C => disaster_return_wait_range: RegistrationWaitRange<'a> {wire_len 4, 4},
            0x71 => extended_cag_information_list: ExtendedCagInformationList<'a> {wire_len 3, usize::MAX},
            0x3A => lower_bound_timer_value: GprsTimer3<'a> {wire_len 3, 3},
            0x1D | 0x3B => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x1E | 0x3C => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x63 => access_technology_utilization_control: AccessTechnologyUtilizationControl<'a> {wire_len 4, 5}
        }
    }
}

nas_message! {
    /// Service Accept (TS 24.501 §8.2.17).
    pub struct ServiceAccept {
        mandatory { }
        optional {
            0x50 => pdu_session_status: PduSessionStatus<'a> {wire_len 4, 34},
            0x26 => pdu_session_reactivation_result: PduSessionReactivationResult<'a> {wire_len 4, 34},
            0x72 => pdu_session_reactivation_result_error_cause: PduSessionReactivationResultErrorCause<'a> {wire_len 5, 515},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0x6B => t3448_value: GprsTimer2<'a> {wire_len 3, 3},
            0x34 => fgs_additional_request_result: AdditionalRequestResult<'a> {wire_len 3, 3},
            0x1D => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x1E => forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service: TrackingAreaIdentityList<'a> {wire_len 9, 114}
        }
    }
}

nas_message! {
    /// Configuration Update Command (TS 24.501 §8.2.19).
    pub struct ConfigurationUpdateCommand {
        mandatory { }
        optional {
            0xD0 => configuration_update_indication: ConfigurationUpdateIndication [tv1] {wire_len 1, 1},
            0x77 => fg_guti: MobileIdentity<'a> {wire_len 14, 14},
            0x54 => tai_list: TrackingAreaIdentityList<'a> {wire_len 9, 114},
            0x15 => allowed_nssai: Nssai<'a> {wire_len 4, 74},
            0x27 => service_area_list: ServiceAreaList<'a> {wire_len 6, 114},
            0x43 => full_name_for_network: NetworkName<'a> {wire_len 3, usize::MAX},
            0x45 => short_name_for_network: NetworkName<'a> {wire_len 3, usize::MAX},
            0x46 => local_time_zone: TimeZone {wire_len 2, 2},
            0x47 => universal_time_and_local_time_zone: TimeZoneAndTime<'a> {wire_len 8, 8},
            0x49 => network_daylight_saving_time: DaylightSavingTime<'a> {wire_len 3, 3},
            0x79 => ladn_information: LadnInformation<'a> {wire_len 3, 1715},
            0xB0 => mico_indication: MicoIndication [tv1] {wire_len 1, 1},
            0x90 => network_slicing_indication: NetworkSlicingIndication [tv1] {wire_len 1, 1},
            0x31 => configured_nssai: Nssai<'a> {wire_len 4, 146},
            0x11 => rejected_nssai: RejectedNssai<'a> {wire_len 4, 42},
            0x76 => operator_defined_access_category_definitions: OperatorDefinedAccessCategoryDefinitions<'a> {wire_len 3, 8323},
            0xF0 => sms_indication: SmsIndication [tv1] {wire_len 1, 1},
            0x6C => t3447_value: GprsTimer3<'a> {wire_len 3, 3},
            0x75 => cag_information_list: CagInformationList<'a> {wire_len 3, usize::MAX},
            0x67 => ue_radio_capability_id: UeRadioCapabilityId<'a> {wire_len 3, usize::MAX},
            0xA0 => ue_radio_capability_id_deletion_indication: UeRadioCapabilityIdDeletionIndication [tv1] {wire_len 1, 1},
            0x44 => fgs_registration_result: RegistrationResult<'a> {wire_len 3, 3},
            0x1B => truncated_fg_s_tmsi_configuration: Truncated5gSTmsiConfiguration<'a> {wire_len 3, 3},
            0xC0 => additional_configuration_indication: AdditionalConfigurationIndication [tv1] {wire_len 1, 1},
            0x68 => extended_rejected_nssai: ExtendedRejectedNssai<'a> {wire_len 5, 90},
            0x72 => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x70 => nssrg_information: NssrgInformation<'a> {wire_len 7, 4099},
            0x14 => disaster_roaming_wait_range: RegistrationWaitRange<'a> {wire_len 4, 4},
            0x2C => disaster_return_wait_range: RegistrationWaitRange<'a> {wire_len 4, 4},
            0x13 => list_of_plmns_to_be_used_in_disaster_condition: ListOfPlmnsToBeUsedInDisasterCondition<'a> {wire_len 2, usize::MAX},
            0x71 => extended_cag_information_list: ExtendedCagInformationList<'a> {wire_len 3, usize::MAX},
            0x1F => updated_peips_assistance_information: PeipsAssistanceInformation<'a> {wire_len 3, 3},
            0x73 => nsag_information: NsagInformation<'a> {wire_len 9, 3143},
            0xE0 => priority_indicator: PriorityIndicator [tv1] {wire_len 1, 1},
            0x4B => ran_timing_synchronization: RanTimingSynchronization<'a> {wire_len 3, 3},
            0x78 => extended_ladn_information: ExtendedLadnInformation<'a> {wire_len 3, 1787},
            0x4C => alternative_nssai: AlternativeNssai<'a> {wire_len 2, 146},
            0x7B => s_nssai_location_validity_information: SNssaiLocationValidityInformation<'a> {wire_len 17, 38611},
            0x5B => s_nssai_time_validity_information: SNssaiTimeValidityInformation<'a> {wire_len 23, 257},
            0x4F => discontinuous_coverage_maximum_time_offset: GprsTimer3<'a> {wire_len 3, 3},
            0x74 => partially_allowed_nssai: PartialNssai<'a> {wire_len 3, 808},
            0x7A => partially_rejected_nssai: PartialNssai<'a> {wire_len 3, 808},
            0x5C => feature_authorization_indication: FeatureAuthorizationIndication<'a> {wire_len 3, 257},
            0x61 => on_demand_nssai: OnDemandNssai<'a> {wire_len 5, 210},
            0x63 => access_technology_utilization_control: AccessTechnologyUtilizationControl<'a> {wire_len 2, 5},
            0x64 => updated_lp_wusps_assistance_information: LpWuspsAssistanceInformation<'a> {wire_len 2, 3},
            0x80 => lp_wus_status: LpWusStatus [tv1] {wire_len 1, 1}
        }
    }
}

nas_message! {
    /// Authentication Request (TS 24.501 §8.2.1).
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // A challenge of 5G AKA under ngKSI 0: the ABBA, RAND and AUTN
    /// let ngksi = KeySetIdentifierValue::Native(0);
    /// let ngksi = KeySetIdentifier::from(ngksi);
    /// let request = AuthenticationRequest::new(ngksi, Abba::new(vec![0, 0]))
    ///     .with_authentication_parameter_rand(AuthenticationParameterRand::from_rand([0x23; 16]))
    ///     .with_authentication_parameter_autn(AuthenticationParameterAutn::from_autn([0x55; 16]));
    /// let octets = Message::new_5gmm(request).encode()?;
    ///
    /// // The header, ngKSI, the ABBA, then RAND after its IEI and AUTN after its
    /// // IEI and length
    /// assert_eq!(hex::encode(&octets[..8]), "7e00560002000021");
    /// assert_eq!(hex::encode(&octets[24..26]), "2010");
    /// assert_eq!(octets.len(), 42);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub struct AuthenticationRequest {
        mandatory {
            ngksi: KeySetIdentifier {wire_len 1, 1},
            abba: Abba<'a> {wire_len 3, usize::MAX}
        }
        optional {
            0x21 => authentication_parameter_rand: AuthenticationParameterRand<'a> {wire_len 17, 17},
            0x20 => authentication_parameter_autn: AuthenticationParameterAutn<'a> {wire_len 18, 18},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503}
        }
    }
}

nas_message! {
    /// Authentication Response (TS 24.501 §8.2.2).
    pub struct AuthenticationResponse {
        mandatory { }
        optional {
            0x2D => authentication_response_parameter: AuthenticationResponseParameter<'a> {wire_len 18, 18},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503}
        }
    }
}

nas_message! {
    /// Authentication Reject (TS 24.501 §8.2.5).
    pub struct AuthenticationReject {
        mandatory { }
        optional {
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503}
        }
    }
}

nas_message! {
    /// Authentication Failure (TS 24.501 §8.2.4).
    pub struct AuthenticationFailure {
        mandatory {
            fgmm_cause: GmmCause {wire_len 1, 1}
        }
        optional {
            0x30 => authentication_failure_parameter: AuthenticationFailureParameter<'a> {wire_len 16, 16}
        }
    }
}

nas_message! {
    /// Authentication Result (TS 24.501 §8.2.3).
    pub struct AuthenticationResult {
        mandatory {
            ngksi: KeySetIdentifier {wire_len 1, 1},
            eap_message: EapMessage<'a> {wire_len 6, 1502}
        }
        optional {
            0x38 => abba: Abba<'a> {wire_len 4, usize::MAX},
            0x55 => aun3_device_security_key: Aun3DeviceSecurityKey<'a> {wire_len 36, usize::MAX}
        }
    }
}

nas_message! {
    /// Identity Request (TS 24.501 §8.2.21).
    pub struct IdentityRequest {
        mandatory {
            identity_type: IdentityType {wire_len 1, 1}
        }
        optional { }
    }
}

nas_message! {
    /// Identity Response (TS 24.501 §8.2.22).
    pub struct IdentityResponse {
        mandatory {
            mobile_identity: MobileIdentity<'a> {wire_len 3, usize::MAX}
        }
        optional { }
    }
}

nas_message! {
    /// Security Mode Command (TS 24.501 §8.2.25).
    ///
    /// ```
    /// use oxirush_nas::identity::Algorithm;
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // NEA2 and NIA2 under ngKSI 0, and the UE security capability of the
    /// // REGISTRATION REQUEST replayed: EA0 and EA2, IA2
    /// let algorithms =
    ///     SecurityAlgorithms::from_algorithms(Algorithm::Aes, Algorithm::Aes);
    /// let ngksi = KeySetIdentifier::from(KeySetIdentifierValue::Native(0));
    /// let capability = UeSecurityCapability::new(vec![0xa0, 0x20]);
    /// let command = SecurityModeCommand::new(algorithms, ngksi, capability);
    ///
    /// // Plain here: SecurityContext::protect sends it integrity protected
    /// let octets = Message::new_5gmm(command).encode()?;
    /// assert_eq!(hex::encode(octets), "7e005d220002a020");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub struct SecurityModeCommand {
        mandatory {
            selected_nas_security_algorithms: SecurityAlgorithms {wire_len 1, 1},
            ngksi: KeySetIdentifier {wire_len 1, 1},
            replayed_ue_security_capabilities: UeSecurityCapability<'a> {wire_len 3, 9}
        }
        optional {
            0xE0 => imeisv_request: ImeisvRequest [tv1] {wire_len 1, 1},
            0x57 => selected_eps_nas_security_algorithms: EpsNasSecurityAlgorithms {wire_len 2, 2},
            0x36 => additional_5g_security_information: Additional5gSecurityInformation<'a> {wire_len 3, 3},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0x38 => abba: Abba<'a> {wire_len 4, usize::MAX},
            0x19 => replayed_s1_ue_security_capabilities: S1UeSecurityCapability<'a> {wire_len 4, 7},
            0x55 => aun3_device_security_key: Aun3DeviceSecurityKey<'a> {wire_len 36, 257}
        }
    }
}

nas_message! {
    /// Security Mode Complete (TS 24.501 §8.2.26).
    pub struct SecurityModeComplete {
        mandatory { }
        optional {
            0x77 => imeisv: MobileIdentity<'a> {wire_len 12, 12},
            0x71 => nas_message_container: MessageContainer<'a> {wire_len 4, usize::MAX},
            0x78 => non_imeisv_pei: MobileIdentity<'a> {wire_len 7, usize::MAX}
        }
    }
}

nas_message! {
    /// Security Mode Reject (TS 24.501 §8.2.27).
    pub struct SecurityModeReject {
        mandatory {
            fgmm_cause: GmmCause {wire_len 1, 1}
        }
        optional { }
    }
}

nas_message! {
    /// 5GMM Status (TS 24.501 §8.2.29).
    pub struct GmmStatus {
        mandatory {
            fgmm_cause: GmmCause {wire_len 1, 1}
        }
        optional { }
    }
}

nas_message! {
    /// Notification (TS 24.501 §8.2.23).
    pub struct Notification {
        mandatory {
            access_type: AccessType {wire_len 1, 1}
        }
        optional { }
    }
}

nas_message! {
    /// Notification Response (TS 24.501 §8.2.24).
    pub struct NotificationResponse {
        mandatory { }
        optional {
            0x50 => pdu_session_status: PduSessionStatus<'a> {wire_len 4, 34}
        }
    }
}

nas_message! {
    /// UL NAS Transport (TS 24.501 §8.2.10).
    ///
    /// ```
    /// use oxirush_nas::identity::{PduSessionId, Pti};
    /// use oxirush_nas::nas_5gs::{
    ///     IntegrityProtectionMaximumDataRate, Message, PduSessionEstablishmentRequest, UlNasTransport,
    /// };
    ///
    /// // It carries a PDU SESSION ESTABLISHMENT REQUEST of PDU session 5
    /// let rate = IntegrityProtectionMaximumDataRate::default();
    /// let request = PduSessionEstablishmentRequest::new(rate);
    /// let request = Message::new_5gsm(request, PduSessionId(5), Pti(1));
    /// let transport = UlNasTransport::from_5gsm(&request)?;
    /// let octets = Message::new_5gmm(transport).encode()?;
    /// assert_eq!(hex::encode(octets), "7e00670100062e0501c1ffff1205");
    /// # Ok::<(), oxirush_nas::Error>(())
    /// ```
    pub struct UlNasTransport {
        mandatory {
            payload_container_type: PayloadContainerType {wire_len 1, 1},
            payload_container: PayloadContainer<'a> {wire_len 3, 65537}
        }
        optional {
            0x12 => pdu_session_id: PduSessionIdentity2 {wire_len 2, 2},
            0x59 => old_pdu_session_id: PduSessionIdentity2 {wire_len 2, 2},
            0x80 => request_type: RequestType [tv1] {wire_len 1, 1},
            0x22 => s_nssai: SNssai<'a> {wire_len 3, 10},
            0x25 => dnn: Dnn<'a> {wire_len 3, 102},
            0x24 => additional_information: AdditionalInformation<'a> {wire_len 3, usize::MAX},
            0xA0 => ma_pdu_session_information: MaPduSessionInformation [tv1] {wire_len 1, 1},
            0xF0 => release_assistance_indication: ReleaseAssistanceIndication [tv1] {wire_len 1, 1},
            0x4E => non_3gpp_access_path_switching_indication: Non3GppAccessPathSwitchingIndication<'a> {wire_len 3, 3},
            0x5A => alternative_s_nssai: SNssai<'a> {wire_len 3, 10},
            0x90 => payload_container_information: PayloadContainerInformation [tv1] {wire_len 1, 1}
        }
    }
}

nas_message! {
    /// DL NAS Transport (TS 24.501 §8.2.11).
    pub struct DlNasTransport {
        mandatory {
            payload_container_type: PayloadContainerType {wire_len 1, 1},
            payload_container: PayloadContainer<'a> {wire_len 3, 65537}
        }
        optional {
            0x12 => pdu_session_id: PduSessionIdentity2 {wire_len 2, 2},
            0x24 => additional_information: AdditionalInformation<'a> {wire_len 3, usize::MAX},
            0x58 => fgmm_cause: GmmCause {wire_len 2, 2},
            0x37 => back_off_timer_value: GprsTimer3<'a> {wire_len 3, 3},
            0x3A => lower_bound_timer_value: GprsTimer3<'a> {wire_len 3, 3}
        }
    }
}

nas_message! {
    /// Control Plane Service Request (TS 24.501 §8.2.30).
    pub struct ControlPlaneServiceRequest {
        mandatory {
            control_plane_service_type: ControlPlaneServiceType [low_half_first],
            ngksi: KeySetIdentifier [high_half_last],
        }
        optional {
            0x6F => ciot_small_data_container: CiotSmallDataContainer<'a> {wire_len 4, 257},
            0x80 => payload_container_type: PayloadContainerType [tv1] {wire_len 1, 1},
            0x7B => payload_container: PayloadContainer<'a> {wire_len 4, 65538},
            0x12 => pdu_session_id: PduSessionIdentity2 {wire_len 2, 2},
            0x50 => pdu_session_status: PduSessionStatus<'a> {wire_len 4, 34},
            0xF0 => release_assistance_indication: ReleaseAssistanceIndication [tv1] {wire_len 1, 1},
            0x40 => uplink_data_status: UplinkDataStatus<'a> {wire_len 4, 34},
            0x71 => nas_message_container: MessageContainer<'a> {wire_len 4, usize::MAX},
            0x24 => additional_information: AdditionalInformation<'a> {wire_len 3, usize::MAX},
            0x25 => allowed_pdu_session_status: AllowedPduSessionStatus<'a> {wire_len 4, 34},
            0x29 => ue_request_type: UeRequestType<'a> {wire_len 3, 3},
            0x28 => paging_restriction: PagingRestriction<'a> {wire_len 3, 35}
        }
    }
}

impl ControlPlaneServiceRequest<'_> {
    /// Returns whether the CIoT small data container is the only optional IE.
    pub fn ciot_small_data_container_is_exclusive(&self) -> bool {
        self.ciot_small_data_container.is_none()
            || (self.payload_container_type.is_none()
                && self.payload_container.is_none()
                && self.pdu_session_id.is_none()
                && self.pdu_session_status.is_none()
                && self.release_assistance_indication.is_none()
                && self.uplink_data_status.is_none()
                && self.nas_message_container.is_none()
                && self.additional_information.is_none()
                && self.allowed_pdu_session_status.is_none()
                && self.ue_request_type.is_none()
                && self.paging_restriction.is_none())
    }
}

nas_message! {
    /// Network Slice-Specific Authentication Command (TS 24.501 §8.2.31).
    pub struct NetworkSliceSpecificAuthenticationCommand {
        mandatory {
            s_nssai: SNssai<'a> {wire_len 2, 5},
            eap_message: EapMessage<'a> {wire_len 6, 1502}
        }
        optional { }
    }
}

nas_message! {
    /// Network Slice-Specific Authentication Complete (TS 24.501 §8.2.32).
    pub struct NetworkSliceSpecificAuthenticationComplete {
        mandatory {
            s_nssai: SNssai<'a> {wire_len 2, 5},
            eap_message: EapMessage<'a> {wire_len 6, 1502}
        }
        optional { }
    }
}

nas_message! {
    /// Network Slice-Specific Authentication Result (TS 24.501 §8.2.33).
    pub struct NetworkSliceSpecificAuthenticationResult {
        mandatory {
            s_nssai: SNssai<'a> {wire_len 2, 5},
            eap_message: EapMessage<'a> {wire_len 6, 1502}
        }
        optional { }
    }
}

nas_message! {
    /// Relay Key Request (TS 24.501 §8.2.34).
    pub struct RelayKeyRequest {
        mandatory {
            prose_relay_transaction_identity: ProseRelayTransactionIdentity {wire_len 1, 1},
            relay_key_request_parameters: RelayKeyRequestParameters<'a> {wire_len 22, 65537}
        }
        optional { }
    }
}

nas_message! {
    /// Relay Key Accept (TS 24.501 §8.2.35).
    pub struct RelayKeyAccept {
        mandatory {
            prose_relay_transaction_identity: ProseRelayTransactionIdentity {wire_len 1, 1},
            relay_key_response_parameters: RelayKeyResponseParameters<'a> {wire_len 51, 65537}
        }
        optional {
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503}
        }
    }
}

nas_message! {
    /// Relay Key Reject (TS 24.501 §8.2.36).
    pub struct RelayKeyReject {
        mandatory {
            prose_relay_transaction_identity: ProseRelayTransactionIdentity {wire_len 1, 1}
        }
        optional {
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503}
        }
    }
}

nas_message! {
    /// Relay Authentication Request (TS 24.501 §8.2.37).
    pub struct RelayAuthenticationRequest {
        mandatory {
            prose_relay_transaction_identity: ProseRelayTransactionIdentity {wire_len 1, 1},
            eap_message: EapMessage<'a> {wire_len 7, 1503}
        }
        optional { }
    }
}

nas_message! {
    /// Relay Authentication Response (TS 24.501 §8.2.38).
    pub struct RelayAuthenticationResponse {
        mandatory {
            prose_relay_transaction_identity: ProseRelayTransactionIdentity {wire_len 1, 1},
            eap_message: EapMessage<'a> {wire_len 6, 1502}
        }
        optional { }
    }
}

// ── 5GSM Messages ──────────────────────────────────────────────────────────────

nas_message! {
    /// PDU Session Establishment Request (TS 24.501 §8.3.1).
    pub struct PduSessionEstablishmentRequest {
        mandatory {
            integrity_protection_maximum_data_rate: IntegrityProtectionMaximumDataRate {wire_len 2, 2}
        }
        optional {
            0x90 => pdu_session_type: PduSessionType [tv1] {wire_len 1, 1},
            0xA0 => ssc_mode: SscMode [tv1] {wire_len 1, 1},
            0x28 => fgsm_capability: GsmCapability<'a> {wire_len 3, 15},
            0x55 => maximum_number_of_supported_packet_filters: MaximumNumberOfSupportedPacketFilters<'a> {wire_len 3, 3},
            0xB0 => always_on_pdu_session_requested: AlwaysOnPduSessionRequested [tv1] {wire_len 1, 1},
            0x39 => sm_pdu_dn_request_container: SmPduDnRequestContainer<'a> {wire_len 3, 255},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538},
            0x66 => ip_header_compression_configuration: IpHeaderCompressionConfiguration<'a> {wire_len 5, 257},
            0x6E => ds_tt_ethernet_port_mac_address: DsTtEthernetPortMacAddress<'a> {wire_len 8, 8},
            0x6F => ue_ds_tt_residence_time: UeDsTtResidenceTime<'a> {wire_len 10, 10},
            0x74 => port_management_information_container: PortManagementInformationContainer<'a> {wire_len 8, 65538},
            0x1F => ethernet_header_compression_configuration: EthernetHeaderCompressionConfiguration<'a> {wire_len 3, 3},
            0x29 => suggested_interface_identifier: PduAddress<'a> {wire_len 11, 11},
            0x72 => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x70 => requested_mbs_container: RequestedMbsContainer<'a> {wire_len 8, 65538},
            0x34 => pdu_session_pair_id: PduSessionPairId<'a> {wire_len 3, 3},
            0x35 => rsn: Rsn<'a> {wire_len 3, 3},
            0x36 => ursp_rule_enforcement_reports: UrspRuleEnforcementReports<'a> {wire_len 4, usize::MAX}
        }
    }
}

nas_message! {
    /// PDU Session Establishment Accept (TS 24.501 §8.3.2).
    pub struct PduSessionEstablishmentAccept {
        mandatory {
            selected_pdu_session_type: PduSessionType [low_half_first],
            selected_ssc_mode: SscMode [high_half_last],
            authorized_qos_rules: QosRules<'a> {wire_len 6, 65538},
            session_ambr: SessionAmbr<'a> {wire_len 7, 7}
        }
        optional {
            0x59 => fgsm_cause: GsmCause {wire_len 2, 2},
            0x29 => pdu_address: PduAddress<'a> {wire_len 7, 31},
            0x56 => rq_timer_value: GprsTimer {wire_len 2, 2},
            0x22 => s_nssai: SNssai<'a> {wire_len 3, 10},
            0x80 => always_on_pdu_session_indication: AlwaysOnPduSessionIndication [tv1] {wire_len 1, 1},
            0x75 => mapped_eps_bearer_contexts: MappedEpsBearerContexts<'a> {wire_len 7, 65538},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0x79 => authorized_qos_flow_descriptions: QosFlowDescriptions<'a> {wire_len 6, 65538},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538},
            0x25 => dnn: Dnn<'a> {wire_len 3, 102},
            0x17 => fgsm_network_feature_support: GsmNetworkFeatureSupport<'a> {wire_len 3, 15},
            0x18 => serving_plmn_rate_control: ServingPlmnRateControl<'a> {wire_len 4, 4},
            0x77 => atsss_container: AtsssContainer<'a> {wire_len 3, 65538},
            0xC0 => control_plane_only_indication: ControlPlaneOnlyIndication [tv1] {wire_len 1, 1},
            0x66 => ip_header_compression_configuration: IpHeaderCompressionConfiguration<'a> {wire_len 5, 257},
            0x1F => ethernet_header_compression_configuration: EthernetHeaderCompressionConfiguration<'a> {wire_len 3, 3},
            0x72 => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x71 => received_mbs_container: ReceivedMbsContainer<'a> {wire_len 9, 65538},
            0x70 => n3_qai: N3Qai<'a> {wire_len 9, usize::MAX},
            0x73 => protocol_description: ProtocolDescription<'a> {wire_len 6, usize::MAX},
            0x38 => ecn_marking_for_l4s_indication: EcnMarkingForL4sIndication<'a> {wire_len 2, 257}
        }
    }
}

nas_message! {
    /// PDU Session Establishment Reject (TS 24.501 §8.3.3).
    pub struct PduSessionEstablishmentReject {
        mandatory {
            fgsm_cause: GsmCause {wire_len 1, 1}
        }
        optional {
            0x37 => back_off_timer_value: GprsTimer3<'a> {wire_len 3, 3},
            0xF0 => allowed_ssc_mode: AllowedSscMode [tv1] {wire_len 1, 1},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0x61 => fgsm_congestion_re_attempt_indicator: GsmCongestionReAttemptIndicator<'a> {wire_len 3, 3},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538},
            0x1D => re_attempt_indicator: ReAttemptIndicator<'a> {wire_len 3, 3},
            0x72 => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x77 => atsss_container: AtsssContainer<'a> {wire_len 3, 65538}
        }
    }
}

nas_message! {
    /// PDU Session Authentication Command (TS 24.501 §8.3.4).
    pub struct PduSessionAuthenticationCommand {
        mandatory {
            eap_message: EapMessage<'a> {wire_len 6, 1502}
        }
        optional {
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538}
        }
    }
}

nas_message! {
    /// PDU Session Authentication Complete (TS 24.501 §8.3.5).
    pub struct PduSessionAuthenticationComplete {
        mandatory {
            eap_message: EapMessage<'a> {wire_len 6, 1502}
        }
        optional {
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538}
        }
    }
}

nas_message! {
    /// PDU Session Authentication Result (TS 24.501 §8.3.6).
    pub struct PduSessionAuthenticationResult {
        mandatory { }
        optional {
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538}
        }
    }
}

nas_message! {
    /// PDU Session Modification Request (TS 24.501 §8.3.7).
    pub struct PduSessionModificationRequest {
        mandatory { }
        optional {
            0x28 => fgsm_capability: GsmCapability<'a> {wire_len 3, 15},
            0x59 => fgsm_cause: GsmCause {wire_len 2, 2},
            0x55 => maximum_number_of_supported_packet_filters: MaximumNumberOfSupportedPacketFilters<'a> {wire_len 3, 3},
            0xB0 => always_on_pdu_session_requested: AlwaysOnPduSessionRequested [tv1] {wire_len 1, 1},
            0x13 => integrity_protection_maximum_data_rate: IntegrityProtectionMaximumDataRate {wire_len 3, 3},
            0x7A => requested_qos_rules: QosRules<'a> {wire_len 7, 65538},
            0x79 => requested_qos_flow_descriptions: QosFlowDescriptions<'a> {wire_len 6, 65538},
            0x75 => mapped_eps_bearer_contexts: MappedEpsBearerContexts<'a> {wire_len 7, 65538},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538},
            0x74 => port_management_information_container: PortManagementInformationContainer<'a> {wire_len 4, 65538},
            0x66 => ip_header_compression_configuration: IpHeaderCompressionConfiguration<'a> {wire_len 5, 257},
            0x1F => ethernet_header_compression_configuration: EthernetHeaderCompressionConfiguration<'a> {wire_len 3, 3},
            0x70 => requested_mbs_container: RequestedMbsContainer<'a> {wire_len 8, 65538},
            0x72 => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x73 => non_3gpp_delay_budget: Non3GppDelayBudget<'a> {wire_len 6, usize::MAX},
            0x36 => ursp_rule_enforcement_reports: UrspRuleEnforcementReports<'a> {wire_len 4, usize::MAX},
            0x7C => non_3gpp_device_information: Non3GppDeviceInformation<'a> {wire_len 7, usize::MAX}
        }
    }
}

nas_message! {
    /// PDU Session Modification Reject (TS 24.501 §8.3.8).
    pub struct PduSessionModificationReject {
        mandatory {
            fgsm_cause: GsmCause {wire_len 1, 1}
        }
        optional {
            0x37 => back_off_timer_value: GprsTimer3<'a> {wire_len 3, 3},
            0x61 => fgsm_congestion_re_attempt_indicator: GsmCongestionReAttemptIndicator<'a> {wire_len 3, 3},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538},
            0x1D => re_attempt_indicator: ReAttemptIndicator<'a> {wire_len 3, 3}
        }
    }
}

nas_message! {
    /// PDU Session Modification Command (TS 24.501 §8.3.9).
    pub struct PduSessionModificationCommand {
        mandatory { }
        optional {
            0x59 => fgsm_cause: GsmCause {wire_len 2, 2},
            0x2A => session_ambr: SessionAmbr<'a> {wire_len 8, 8},
            0x56 => rq_timer_value: GprsTimer {wire_len 2, 2},
            0x80 => always_on_pdu_session_indication: AlwaysOnPduSessionIndication [tv1] {wire_len 1, 1},
            0x7A => authorized_qos_rules: QosRules<'a> {wire_len 7, 65538},
            0x75 => mapped_eps_bearer_contexts: MappedEpsBearerContexts<'a> {wire_len 7, 65538},
            0x79 => authorized_qos_flow_descriptions: QosFlowDescriptions<'a> {wire_len 6, 65538},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538},
            0x77 => atsss_container: AtsssContainer<'a> {wire_len 3, 65538},
            0x66 => ip_header_compression_configuration: IpHeaderCompressionConfiguration<'a> {wire_len 5, 257},
            0x74 => port_management_information_container: PortManagementInformationContainer<'a> {wire_len 4, 65538},
            0x1E => serving_plmn_rate_control: ServingPlmnRateControl<'a> {wire_len 4, 4},
            0x1F => ethernet_header_compression_configuration: EthernetHeaderCompressionConfiguration<'a> {wire_len 3, 3},
            0x71 => received_mbs_container: ReceivedMbsContainer<'a> {wire_len 9, 65538},
            0x72 => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x5A => alternative_s_nssai: SNssai<'a> {wire_len 3, 10},
            0x70 => n3_qai: N3Qai<'a> {wire_len 9, usize::MAX},
            0x73 => protocol_description: ProtocolDescription<'a> {wire_len 6, usize::MAX},
            0x38 => ecn_marking_for_l4s_indication: EcnMarkingForL4sIndication<'a> {wire_len 2, 257}
        }
    }
}

nas_message! {
    /// PDU Session Modification Complete (TS 24.501 §8.3.10).
    pub struct PduSessionModificationComplete {
        mandatory { }
        optional {
            0x59 => fgsm_cause: GsmCause,
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538},
            0x74 => port_management_information_container: PortManagementInformationContainer<'a> {wire_len 4, 65538}
        }
    }
}

nas_message! {
    /// PDU Session Modification Command Reject (TS 24.501 §8.3.11).
    pub struct PduSessionModificationCommandReject {
        mandatory {
            fgsm_cause: GsmCause {wire_len 1, 1}
        }
        optional {
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538}
        }
    }
}

nas_message! {
    /// PDU Session Release Request (TS 24.501 §8.3.12).
    pub struct PduSessionReleaseRequest {
        mandatory { }
        optional {
            0x59 => fgsm_cause: GsmCause {wire_len 2, 2},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538}
        }
    }
}

nas_message! {
    /// PDU Session Release Reject (TS 24.501 §8.3.13).
    pub struct PduSessionReleaseReject {
        mandatory {
            fgsm_cause: GsmCause {wire_len 1, 1}
        }
        optional {
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538}
        }
    }
}

nas_message! {
    /// PDU Session Release Command (TS 24.501 §8.3.14).
    pub struct PduSessionReleaseCommand {
        mandatory {
            fgsm_cause: GsmCause {wire_len 1, 1}
        }
        optional {
            0x37 => back_off_timer_value: GprsTimer3<'a> {wire_len 3, 3},
            0x78 => eap_message: EapMessage<'a> {wire_len 7, 1503},
            0x61 => fgsm_congestion_re_attempt_indicator: GsmCongestionReAttemptIndicator<'a> {wire_len 3, 3},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538},
            0xD0 => access_type: AccessType [tv1] {wire_len 1, 1},
            0x72 => service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 4, 65538},
            0x5A => alternative_s_nssai: SNssai<'a> {wire_len 3, 10}
        }
    }
}

nas_message! {
    /// PDU Session Release Complete (TS 24.501 §8.3.15).
    pub struct PduSessionReleaseComplete {
        mandatory { }
        optional {
            0x59 => fgsm_cause: GsmCause {wire_len 2, 2},
            0x7B => extended_protocol_configuration_options: ExtendedProtocolConfigurationOptions<'a> {wire_len 4, 65538}
        }
    }
}

nas_message! {
    /// 5GSM Status (TS 24.501 §8.3.16).
    pub struct GsmStatus {
        mandatory {
            fgsm_cause: GsmCause {wire_len 1, 1}
        }
        optional { }
    }
}

nas_message! {
    /// Service-Level Authentication Command (TS 24.501 §8.3.17).
    pub struct ServiceLevelAuthenticationCommand {
        mandatory {
            service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 5, 65538}
        }
        optional { }
    }
}

nas_message! {
    /// Service-Level Authentication Complete (TS 24.501 §8.3.18).
    pub struct ServiceLevelAuthenticationComplete {
        mandatory {
            service_level_aa_container: ServiceLevelAaContainer<'a> {wire_len 5, 65538}
        }
        optional { }
    }
}

nas_message! {
    /// Remote UE Report (TS 24.501 §8.3.19).
    pub struct RemoteUeReport {
        mandatory { }
        optional {
            0x76 => remote_ue_context_connected: RemoteUeContextList<'a> {wire_len 16, 65538},
            0x70 => remote_ue_context_disconnected: RemoteUeContextList<'a> {wire_len 16, 65538}
        }
    }
}

nas_message_empty!(
    /// Remote UE Report Response (TS 24.501 §8.3.20).
    RemoteUeReportResponse
);

// ── Message enums and dispatch ───────────────────────────────────────────────

crate::common::nas_messages! {
    /// A 5GMM message.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::{GmmCauseValue, GmmStatus, Message};
    ///
    /// // 5GMM STATUS, cause #22
    /// let message = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
    /// let status = message.body::<GmmStatus>()?;
    /// assert_eq!(status.fgmm_cause.cause(), GmmCauseValue::Congestion);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub enum GmmMessage of Message::Gmm;
    /// The type of a 5GMM message (§9.7).
    ///
    /// It converts from and to `u8`. A value that the table does not have is
    /// `Unknown`.
    ///
    /// It lists the IEs of its message, the messages that it answers and the
    /// timers that it starts:
    ///
    /// ```rust
    /// # #[cfg(feature = "tree")] {
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // The IEs of a REGISTRATION REJECT: the mandatory one, then the optional
    /// // ones with their IEIs
    /// let rows: Vec<String> = (GmmMessageType::RegistrationReject.ies().iter())
    ///     .map(|row| format!("{} {:02x?} {}", row.name, row.iei, row.mandatory))
    ///     .collect();
    /// assert_eq!(rows.len(), 16);
    /// let first = ["5gmm-cause [] true", "t3346-value [5f] false", "t3502-value [16] false"];
    /// assert_eq!(rows[..3], first);
    ///
    /// // The IEs that a SERVICE REQUEST sends in clear, outside its container
    /// let cleartext = GmmMessageType::ServiceRequest.cleartext_ies();
    /// assert_eq!(cleartext, Some(&["ngksi", "service-type", "5g-s-tmsi"][..]));
    ///
    /// // A REGISTRATION COMPLETE answers the ACCEPT, which answers the REQUEST
    /// let accept = GmmMessageType::RegistrationAccept;
    /// assert_eq!(GmmMessageType::RegistrationComplete.answers(), [accept]);
    /// assert_eq!(accept.answers(), [GmmMessageType::RegistrationRequest]);
    ///
    /// // The REQUEST starts T3510 in the UE, and T3519 when it has a fresh SUCI
    /// let timers = GmmMessageType::RegistrationRequest.timers(TimerSide::Ue);
    /// let values: Vec<_> = timers.iter().map(|timer| (timer.name, timer.seconds)).collect();
    /// assert_eq!(values, [("T3510", Some(15)), ("T3519", Some(60))]);
    /// # }
    /// ```
    pub enum GmmMessageType;
    {
        /// Registration request (TS 24.501 §8.2.6).
        RegistrationRequest = 65 => RegistrationRequest,
        /// Registration accept (TS 24.501 §8.2.7).
        RegistrationAccept = 66 => RegistrationAccept,
        /// Registration complete (TS 24.501 §8.2.8).
        RegistrationComplete = 67 => RegistrationComplete,
        /// Registration reject (TS 24.501 §8.2.9).
        RegistrationReject = 68 => RegistrationReject,
        /// De-registration request (UE originating de-registration) (TS 24.501 §8.2.12).
        DeregistrationRequestUeOriginating = 69 => DeregistrationRequestUeOriginating,
        /// De-registration accept (UE originating de-registration) (TS 24.501 §8.2.13).
        DeregistrationAcceptUeOriginating = 70 => DeregistrationAcceptUeOriginating,
        /// De-registration request (UE terminated de-registration) (TS 24.501 §8.2.14).
        DeregistrationRequestUeTerminated = 71 => DeregistrationRequestUeTerminated,
        /// De-registration accept (UE terminated de-registration) (TS 24.501 §8.2.15).
        DeregistrationAcceptUeTerminated = 72 => DeregistrationAcceptUeTerminated,
        /// Service request (TS 24.501 §8.2.16).
        ServiceRequest = 76 => ServiceRequest,
        /// Service reject (TS 24.501 §8.2.18).
        ServiceReject = 77 => ServiceReject,
        /// Service accept (TS 24.501 §8.2.17).
        ServiceAccept = 78 => ServiceAccept,
        /// Control Plane Service request (TS 24.501 §8.2.30).
        ControlPlaneServiceRequest = 79 => ControlPlaneServiceRequest,
        /// Network slice-specific authentication command (TS 24.501 §8.2.31).
        NetworkSliceSpecificAuthenticationCommand = 80 => NetworkSliceSpecificAuthenticationCommand,
        /// Network slice-specific authentication complete (TS 24.501 §8.2.32).
        NetworkSliceSpecificAuthenticationComplete = 81 => NetworkSliceSpecificAuthenticationComplete,
        /// Network slice-specific authentication result (TS 24.501 §8.2.33).
        NetworkSliceSpecificAuthenticationResult = 82 => NetworkSliceSpecificAuthenticationResult,
        /// Configuration update command (TS 24.501 §8.2.19).
        ConfigurationUpdateCommand = 84 => ConfigurationUpdateCommand,
        /// Configuration update complete (TS 24.501 §8.2.20).
        ConfigurationUpdateComplete = 85 => ConfigurationUpdateComplete,
        /// Authentication request (TS 24.501 §8.2.1).
        AuthenticationRequest = 86 => AuthenticationRequest,
        /// Authentication response (TS 24.501 §8.2.2).
        AuthenticationResponse = 87 => AuthenticationResponse,
        /// Authentication reject (TS 24.501 §8.2.5).
        AuthenticationReject = 88 => AuthenticationReject,
        /// Authentication failure (TS 24.501 §8.2.4).
        AuthenticationFailure = 89 => AuthenticationFailure,
        /// Authentication result (TS 24.501 §8.2.3).
        AuthenticationResult = 90 => AuthenticationResult,
        /// Identity request (TS 24.501 §8.2.21).
        IdentityRequest = 91 => IdentityRequest,
        /// Identity response (TS 24.501 §8.2.22).
        IdentityResponse = 92 => IdentityResponse,
        /// Security mode command (TS 24.501 §8.2.25).
        SecurityModeCommand = 93 => SecurityModeCommand,
        /// Security mode complete (TS 24.501 §8.2.26).
        SecurityModeComplete = 94 => SecurityModeComplete,
        /// Security mode reject (TS 24.501 §8.2.27).
        SecurityModeReject = 95 => SecurityModeReject,
        /// 5GMM status (TS 24.501 §8.2.29).
        FiveGmmStatus = 100 => GmmStatus,
        /// Notification (TS 24.501 §8.2.23).
        Notification = 101 => Notification,
        /// Notification response (TS 24.501 §8.2.24).
        NotificationResponse = 102 => NotificationResponse,
        /// UL NAS transport (TS 24.501 §8.2.10).
        UlNasTransport = 103 => UlNasTransport,
        /// DL NAS transport (TS 24.501 §8.2.11).
        DlNasTransport = 104 => DlNasTransport,
        /// Relay key request (TS 24.501 §8.2.34).
        RelayKeyRequest = 105 => RelayKeyRequest,
        /// Relay key accept (TS 24.501 §8.2.35).
        RelayKeyAccept = 106 => RelayKeyAccept,
        /// Relay key reject (TS 24.501 §8.2.36).
        RelayKeyReject = 107 => RelayKeyReject,
        /// Relay authentication request (TS 24.501 §8.2.37).
        RelayAuthenticationRequest = 108 => RelayAuthenticationRequest,
        /// Relay authentication response (TS 24.501 §8.2.38).
        RelayAuthenticationResponse = 109 => RelayAuthenticationResponse,
    }
}

impl GmmMessage<'_> {
    /// Returns the IEs that the decoder did not read: unknown, repeated,
    /// malformed or out of sequence.
    ///
    /// If
    /// [`UnknownIe::is_comprehension_required`](crate::UnknownIe::is_comprehension_required)
    /// is true for one of them, a receiver refuses the message (§7.5.1).
    pub fn unknown_ies(&self) -> &UnknownIes {
        self.any_body().unknown_ies()
    }
}

impl Encode for GmmMessage<'_> {
    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
        self.any_body().encode_into(buffer)
    }

    fn encoded_len(&self) -> usize {
        self.any_body().encoded_len()
    }

    fn encoded_capacity(&self) -> usize {
        self.any_body().encoded_capacity()
    }
}

impl<'a> TryFrom<(GmmMessageType, &mut &'a [u8])> for GmmMessage<'a> {
    type Error = Error;

    fn try_from((message_type, buffer): (GmmMessageType, &mut &'a [u8])) -> Result<Self> {
        Self::decode_keeping::<Borrowing>(
            message_type,
            buffer,
            &mut crate::common::Reading::strict(),
        )
    }
}

crate::common::nas_messages! {
    /// A 5GSM message.
    pub enum GsmMessage of Message::Gsm;
    /// The type of a 5GSM message (§9.7).
    ///
    /// It converts from and to `u8`. A value that the table does not have is
    /// `Unknown`.
    pub enum GsmMessageType;
    {
        /// PDU session establishment request (TS 24.501 §8.3.1).
        PduSessionEstablishmentRequest = 193 => PduSessionEstablishmentRequest,
        /// PDU session establishment accept (TS 24.501 §8.3.2).
        PduSessionEstablishmentAccept = 194 => PduSessionEstablishmentAccept,
        /// PDU session establishment reject (TS 24.501 §8.3.3).
        PduSessionEstablishmentReject = 195 => PduSessionEstablishmentReject,
        /// PDU session authentication command (TS 24.501 §8.3.4).
        PduSessionAuthenticationCommand = 197 => PduSessionAuthenticationCommand,
        /// PDU session authentication complete (TS 24.501 §8.3.5).
        PduSessionAuthenticationComplete = 198 => PduSessionAuthenticationComplete,
        /// PDU session authentication result (TS 24.501 §8.3.6).
        PduSessionAuthenticationResult = 199 => PduSessionAuthenticationResult,
        /// PDU session modification request (TS 24.501 §8.3.7).
        PduSessionModificationRequest = 201 => PduSessionModificationRequest,
        /// PDU session modification reject (TS 24.501 §8.3.8).
        PduSessionModificationReject = 202 => PduSessionModificationReject,
        /// PDU session modification command (TS 24.501 §8.3.9).
        PduSessionModificationCommand = 203 => PduSessionModificationCommand,
        /// PDU session modification complete (TS 24.501 §8.3.10).
        PduSessionModificationComplete = 204 => PduSessionModificationComplete,
        /// PDU session modification command reject (TS 24.501 §8.3.11).
        PduSessionModificationCommandReject = 205 => PduSessionModificationCommandReject,
        /// PDU session release request (TS 24.501 §8.3.12).
        PduSessionReleaseRequest = 209 => PduSessionReleaseRequest,
        /// PDU session release reject (TS 24.501 §8.3.13).
        PduSessionReleaseReject = 210 => PduSessionReleaseReject,
        /// PDU session release command (TS 24.501 §8.3.14).
        PduSessionReleaseCommand = 211 => PduSessionReleaseCommand,
        /// PDU session release complete (TS 24.501 §8.3.15).
        PduSessionReleaseComplete = 212 => PduSessionReleaseComplete,
        /// 5GSM status (TS 24.501 §8.3.16).
        FiveGsmStatus = 214 => GsmStatus,
        /// Service-level authentication command (TS 24.501 §8.3.17).
        ServiceLevelAuthenticationCommand = 216 => ServiceLevelAuthenticationCommand,
        /// Service-level authentication complete (TS 24.501 §8.3.18).
        ServiceLevelAuthenticationComplete = 217 => ServiceLevelAuthenticationComplete,
        /// Remote UE report (TS 24.501 §8.3.19).
        RemoteUeReport = 218 => RemoteUeReport,
        /// Remote UE report response (TS 24.501 §8.3.20).
        RemoteUeReportResponse = 219 => RemoteUeReportResponse,
    }
}

impl GsmMessage<'_> {
    /// Returns the IEs that the decoder did not read: unknown, repeated,
    /// malformed or out of sequence.
    ///
    /// If
    /// [`UnknownIe::is_comprehension_required`](crate::UnknownIe::is_comprehension_required)
    /// is true for one of them, a receiver refuses the message (§7.5.1).
    pub fn unknown_ies(&self) -> &UnknownIes {
        self.any_body().unknown_ies()
    }
}

impl Encode for GsmMessage<'_> {
    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
        self.any_body().encode_into(buffer)
    }

    fn encoded_len(&self) -> usize {
        self.any_body().encoded_len()
    }

    fn encoded_capacity(&self) -> usize {
        self.any_body().encoded_capacity()
    }
}

impl<'a> TryFrom<(GsmMessageType, &mut &'a [u8])> for GsmMessage<'a> {
    type Error = Error;

    fn try_from((message_type, buffer): (GsmMessageType, &mut &'a [u8])) -> Result<Self> {
        Self::decode_keeping::<Borrowing>(
            message_type,
            buffer,
            &mut crate::common::Reading::strict(),
        )
    }
}

/// A 5G NAS message.
///
/// ```rust
/// use oxirush_nas::nas_5gs::{GmmMessage, Message};
///
/// let bytes = hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000")?;
/// let msg = Message::decode(&bytes)?;
/// match msg {
///     Message::Gmm(hdr, GmmMessage::RegistrationRequest(reg)) => {
///         println!("Got registration request");
///     }
///     _ => {}
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[non_exhaustive]
#[derive(Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum Message<'a> {
    /// A plain 5GMM message, such as a REGISTRATION REQUEST.
    Gmm(GmmHeader, GmmMessage<'a>),
    /// A 5GSM message, such as a PDU SESSION ESTABLISHMENT REQUEST.
    Gsm(GsmHeader, GsmMessage<'a>),
    /// A protected message. The message inside is plain, or
    /// [`Opaque`](Self::Opaque) if it is ciphered.
    SecurityProtected(SecurityHeader, Box<Message<'a>>),
    /// The octets of a ciphered message. `Debug` prints only their length.
    Opaque(Octets<'a>),
}

impl core::fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Gmm(header, message) => {
                f.debug_tuple("Gmm").field(header).field(message).finish()
            }
            Self::Gsm(header, message) => {
                f.debug_tuple("Gsm").field(header).field(message).finish()
            }
            Self::SecurityProtected(header, inner) => (f.debug_tuple("SecurityProtected"))
                .field(header)
                .field(inner)
                .finish(),
            Self::Opaque(octets) => write!(f, "Opaque({})", Hidden(octets.len())),
        }
    }
}

/// A [`Message`] that borrows nothing. See [`Message::into_owned`].
pub type OwnedMessage = Message<'static>;

impl Message<'_> {
    /// Copies the octets that the message borrows, so that you can keep it.
    pub fn into_owned(self) -> OwnedMessage {
        match self {
            Message::Gmm(header, message) => Message::Gmm(header, message.into_owned()),
            Message::Gsm(header, message) => Message::Gsm(header, message.into_owned()),
            Message::SecurityProtected(header, inner) => {
                Message::SecurityProtected(header, Box::new(inner.into_owned()))
            }
            Message::Opaque(data) => Message::Opaque(data.into_owned()),
        }
    }
}

impl oxirush_utils::fields::IntoOwned for Message<'_> {
    type Owned = OwnedMessage;
    fn into_owned(self) -> OwnedMessage {
        Message::into_owned(self)
    }
}

pub(crate) fn validate_security_protected_inner_message(
    message: &Message,
    security_header_type: SecurityHeaderType,
) -> Result<()> {
    if security_header_type == SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected {
        return Err(Error::EncodingError(
            "expected the security header type of a protected message, found that of a plain one"
                .into(),
        ));
    }

    let (header, inner) = match message {
        Message::Gmm(header, inner) => (header, inner),
        Message::Gsm(_, _) => {
            return Err(Error::EncodingError(
                "expected a plain 5GMM message inside a protected one, found a 5GSM message: put \
                 it in a 5GMM message"
                    .into(),
            ));
        }
        Message::SecurityProtected(_, _) | Message::Opaque(_) => {
            return Err(Error::EncodingError(
                "expected a plain 5GMM message inside a protected one".into(),
            ));
        }
    };

    if header.extended_protocol_discriminator != EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM {
        return Err(Error::EncodingError(format!(
            "expected the extended protocol discriminator 0x7e of 5GMM inside a protected \
             message, found 0x{:02x}",
            header.extended_protocol_discriminator
        )));
    }
    if header.security_header_type != SecurityHeaderType::PlainFiveGsNasMessageNotSecurityProtected
    {
        return Err(Error::EncodingError(format!(
            "expected the security header type of a plain message inside a protected one, found \
             {:?}",
            header.security_header_type
        )));
    }
    if header.message_type != inner.message_type() {
        return Err(Error::EncodingError(format!(
            "expected the same message type in the header and in the body, found {:?} and {:?}",
            header.message_type,
            inner.message_type()
        )));
    }

    match security_header_type {
        _ if matches!(inner, GmmMessage::SecurityModeCommand(_))
            && security_header_type
                != SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext =>
        {
            Err(Error::EncodingError(
                "expected the header type \"integrity protected with new 5G NAS security \
                 context\" for a SECURITY MODE COMMAND".into(),
            ))
        }
        _ if matches!(inner, GmmMessage::SecurityModeComplete(_))
            && security_header_type
                != SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext =>
        {
            Err(Error::EncodingError(
                "expected the header type \"integrity protected and ciphered with new 5G NAS \
                 security context\" for a SECURITY MODE COMPLETE".into(),
            ))
        }
        SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext
            if !matches!(inner, GmmMessage::SecurityModeCommand(_)) =>
        {
            Err(Error::EncodingError(
                "expected a SECURITY MODE COMMAND under the header type \"integrity protected \
                 with new 5G NAS security context\" (TS 24.501 Table 9.3.1)"
                    .into(),
            ))
        }
        SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
            if !matches!(inner, GmmMessage::SecurityModeComplete(_)) =>
        {
            Err(Error::EncodingError(
                "expected a SECURITY MODE COMPLETE under the header type \"integrity protected \
                 and ciphered with new 5G NAS security context\" (TS 24.501 Table 9.3.1)"
                    .into(),
            ))
        }
        _ => Ok(()),
    }
}

impl<'a> Message<'a> {
    /// Creates a 5GMM message with its header.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // A plain 5GMM STATUS with cause #22
    /// let status = GmmStatus::new(GmmCause::from(GmmCauseValue::Congestion));
    /// let message = Message::new_5gmm(status);
    /// assert_eq!(message.encode()?, [0x7e, 0x00, 0x64, 0x16]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new_5gmm(message: impl Into<GmmMessage<'a>>) -> Self {
        let message = message.into();
        let header = GmmHeader::new(message.message_type());
        Message::Gmm(header, message)
    }

    /// Decodes the message inside a security header that uses the null
    /// ciphering algorithm (NEA0).
    ///
    /// It does not verify the MAC. Use a
    /// `SecurityContext` (feature `security`) if you have the
    /// keys.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::decode`], and [`Error::DecodingError`] if this
    /// message has no security header.
    pub fn decode_null_ciphered_payload(&self) -> Result<Message<'_>> {
        let Self::SecurityProtected(_, inner) = self else {
            return Err(Error::DecodingError(
                "expected a protected message, found a plain one".into(),
            ));
        };
        let Self::Opaque(payload) = inner.as_ref() else {
            return Ok(inner.as_ref().clone());
        };
        Message::decode(payload)
    }

    /// Creates a 5GSM message with its header, for a PDU session and a
    /// procedure transaction.
    ///
    /// ```
    /// use oxirush_nas::identity::{PduSessionId, Pti};
    /// use oxirush_nas::nas_5gs::{Message, PduSessionReleaseComplete};
    ///
    /// let complete = PduSessionReleaseComplete::new();
    /// let message = Message::new_5gsm(complete, PduSessionId(5), Pti(1));
    /// assert_eq!(message.encode()?, [0x2e, 0x05, 0x01, 0xd4]);
    /// # Ok::<(), oxirush_nas::Error>(())
    /// ```
    pub fn new_5gsm(
        message: impl Into<GsmMessage<'a>>,
        pdu_session_identity: PduSessionId,
        procedure_transaction_identity: Pti,
    ) -> Self {
        let message = message.into();
        let header = GsmHeader::new(
            message.message_type(),
            pdu_session_identity,
            procedure_transaction_identity,
        );
        Message::Gsm(header, message)
    }

    /// Adds a security header with the MAC and the sequence number that you
    /// give.
    ///
    /// It computes no MAC and does not cipher. To send a message, use
    /// `SecurityContext::protect`.
    ///
    /// # Errors
    ///
    /// [`Error::EncodingError`] for a header type that ciphers or that does not
    /// go with the message, for a 5GSM message, and for a message that has a
    /// security header already.
    pub fn protect(
        message: Message<'a>,
        security_header_type: SecurityHeaderType,
        message_authentication_code: u32,
        sequence_number: u8,
    ) -> Result<Self> {
        if matches!(
            security_header_type,
            SecurityHeaderType::IntegrityProtectedAndCiphered
                | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
        ) {
            return Err(Error::EncodingError(
                "expected a security header type that does not cipher (use \
                 `SecurityContext::protect` to cipher a message)"
                    .into(),
            ));
        }
        validate_security_protected_inner_message(&message, security_header_type)?;

        let security_header = SecurityHeader {
            // TS 24.501 §9.1.1 and §9.2 require the outer header of a
            // security-protected 5GS NAS message to use the 5GMM EPD.
            extended_protocol_discriminator: EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM,
            security_header_type,
            spare_half_octet: 0,
            message_authentication_code,
            sequence_number,
        };

        Ok(Message::SecurityProtected(
            security_header,
            Box::new(message),
        ))
    }

    fn decode_plain<'i, M: MakeOctets<'i, 'a>>(
        buffer: &mut &'i [u8],
        faults: crate::common::Faults<'_, '_>,
    ) -> Result<Self> {
        if buffer.remaining() < 1 {
            return Err(Error::MessageTooShort);
        }

        match buffer[0] {
            EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM => {
                if buffer.remaining() < 2 {
                    return Err(Error::MessageTooShort);
                }

                if buffer[1] & 0x0F != 0 {
                    let security_header_type = SecurityHeaderType::try_from(buffer[1] & 0x0F)?;
                    return Err(Error::DecodingError(format!(
                        "expected the security header type of a plain message, found \
                         {security_header_type:?}"
                    )));
                }

                let header = GmmHeader::decode_from(buffer)?;
                let message = GmmMessage::decode_keeping::<M>(header.message_type, buffer, faults)?;

                Ok(Message::Gmm(header, message))
            }
            EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM => {
                let header = GsmHeader::decode_from(buffer)?;
                if let GsmMessageType::Unknown(message_type) = header.message_type {
                    return Err(Error::UnknownSessionMessageType {
                        identity: header.pdu_session_identity.0,
                        pti: header.procedure_transaction_identity,
                        message_type,
                    });
                }
                let message = GsmMessage::decode_keeping::<M>(header.message_type, buffer, faults)?;

                Ok(Message::Gsm(header, message))
            }
            epd => Err(Error::UnknownProtocolDiscriminator(epd)),
        }
    }
}

impl<'a> Message<'a> {
    crate::common::body_methods! {
        /// ```
        /// use oxirush_nas::nas_5gs::*;
        ///
        /// // A REGISTRATION REJECT, cause #22, with the value of T3346
        /// let message = Message::decode(&[0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2a])?;
        /// let reject = message.body::<RegistrationReject>()?;
        /// assert_eq!(reject.fgmm_cause.cause(), GmmCauseValue::Congestion);
        /// assert_eq!(reject.t3346_value()?.to_seconds(), Some(600));
        ///
        /// let error = message.body::<RegistrationAccept>().unwrap_err();
        /// assert_eq!(error.to_string(), "expected RegistrationAccept, found RegistrationReject");
        /// # Ok::<(), oxirush_nas::Error>(())
        /// ```
    }

    /// Returns the header of a 5GSM message: its PDU session identity, its PTI and its type.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // A PDU SESSION RELEASE COMMAND for session 5, PTI 1, cause #36
    /// let command = Message::decode(&[0x2e, 0x05, 0x01, 0xd3, 0x24])?;
    /// let header = command.gsm_header()?;
    /// let (session, pti) = (header.pdu_session_identity, header.procedure_transaction_identity);
    /// let answer = Message::new_5gsm(PduSessionReleaseComplete::new(), session, pti);
    /// assert_eq!(answer.encode()?, [0x2e, 0x05, 0x01, 0xd4]);
    /// # Ok::<(), oxirush_nas::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// It is no 5GSM message.
    pub fn gsm_header(&self) -> core::result::Result<&GsmHeader, crate::WrongMessage> {
        match self {
            Self::Gsm(header, _) => Ok(header),
            other => Err(crate::WrongMessage {
                expected: "a 5GSM message",
                found: Some(other.body_name()),
            }),
        }
    }

    pub(crate) fn body_name(&self) -> &'static str {
        match self {
            Self::Gmm(_, message) => message.name(),
            Self::Gsm(_, message) => message.name(),
            Self::SecurityProtected(..) => "a protected message",
            Self::Opaque(_) => "a ciphered message",
        }
    }

    /// Returns the IEs that the decoder did not read, also of a message inside
    /// a security header. See [`GmmMessage::unknown_ies`].
    pub fn unknown_ies(&self) -> &UnknownIes {
        self.any_body()
            .map_or(&crate::common::NO_UNKNOWN_IES, |body| body.unknown_ies())
    }

    /// Returns the message, unless it has an unknown IE that the receiver must
    /// understand (§7.5.1).
    ///
    /// [`Self::decode`] accepts such a message. [`Self::answer_to`] returns the
    /// answer to it.
    ///
    /// # Errors
    ///
    /// [`Error::NotComprehended`]: the IEI of the first such IE.
    ///
    /// ```
    /// use oxirush_nas::Error;
    /// use oxirush_nas::nas_5gs::Message;
    ///
    /// // A REGISTRATION COMPLETE with the unknown IE 0x03
    /// let message = Message::decode(&[0x7e, 0x00, 0x43, 0x03, 0x01, 0x00])?;
    /// assert_eq!(message.comprehended(), Err(Error::NotComprehended { iei: 0x03 }));
    /// # Ok::<(), Error>(())
    /// ```
    pub fn comprehended(self) -> Result<Self> {
        let mut unknown = self.unknown_ies().iter();
        match unknown.find(|ie| ie.is_comprehension_required()) {
            Some(ie) => Err(Error::NotComprehended { iei: ie.iei }),
            None => Ok(self),
        }
    }

    /// Returns the raw IEs in wire order and why the decoder skipped each one.
    ///
    /// An unknown IEI or a raw IE added by hand has no recorded reason.
    /// After changing fields directly, decode the edited bytes to inspect
    /// what a new receiver ignores.
    pub fn ignored_ies(
        &self,
    ) -> impl Iterator<Item = (crate::UnknownIe<'_>, Option<crate::IgnoredIeReason>)> {
        crate::common::ignored_ies(self.any_body())
    }

    pub(crate) fn any_body(&self) -> Option<&dyn crate::common::AnyBody> {
        match self.innermost() {
            Self::Gmm(_, message) => Some(message.any_body()),
            Self::Gsm(_, message) => Some(message.any_body()),
            Self::SecurityProtected(..) | Self::Opaque(_) => None,
        }
    }

    /// Returns the message inside the security header, or the message itself if
    /// it has none.
    ///
    /// The message inside a ciphered one is [`Self::Opaque`].
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // A REGISTRATION COMPLETE, integrity protected
    /// let message = Message::decode(&[0x7e, 0x01, 0, 0, 0, 0, 0, 0x7e, 0x00, 0x43])?;
    /// assert!(matches!(
    ///     message.innermost(),
    ///     Message::Gmm(_, GmmMessage::RegistrationComplete(_))
    /// ));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn innermost(&self) -> &Self {
        let mut message = self;
        while let Self::SecurityProtected(_, inner) = message {
            message = inner;
        }
        message
    }
}

/// The header of a plain message, by which clause 7 chooses the answer.
enum Head {
    Gmm(GmmMessageType),
    Gsm(PduSessionId, Pti, GsmMessageType),
}

impl Head {
    /// Reads the header of the plain message `octets`.
    fn read(octets: &[u8]) -> Option<Self> {
        match *octets {
            [EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM, header, kind, ..] if header & 0x0f == 0 => {
                Some(Self::Gmm(kind.into()))
            }
            [
                EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM,
                identity,
                pti,
                kind,
                ..,
            ] => Some(Self::Gsm(PduSessionId(identity), Pti(pti), kind.into())),
            _ => None,
        }
    }

    fn of(message: &Message) -> Option<Self> {
        match message {
            Message::Gmm(header, _) => Some(Self::Gmm(header.message_type)),
            Message::Gsm(header, _) => Some(Self::Gsm(
                header.pdu_session_identity,
                header.procedure_transaction_identity,
                header.message_type,
            )),
            Message::SecurityProtected(..) | Message::Opaque(_) => None,
        }
    }

    /// The answer to the identities (§7.3), then to the message type (§7.4), then to
    /// a faulty mandatory IE if `faulty` (§7.5).
    fn answer(self, direction: Direction, faulty: bool) -> Answer<OwnedMessage> {
        use crate::nas_5gs::{GmmCauseValue, GsmCauseValue};
        match self {
            Self::Gmm(kind) => {
                let cause = match kind.is_defined_in(direction) {
                    false => GmmCauseValue::MessageTypeNonExistentOrNotImplemented,
                    true if faulty => GmmCauseValue::InvalidMandatoryInformation,
                    true => return Answer::NoError,
                };
                let status = GmmStatus::new(GmmCause::from(cause));
                Answer::Send(OwnedMessage::new_5gmm(status))
            }
            Self::Gsm(identity, pti, kind) => {
                match unforeseen(identity, pti, kind, direction) {
                    Answer::NoError => {}
                    answer => return answer,
                }
                let cause = match kind.is_defined_in(direction) {
                    false => GsmCauseValue::MessageTypeNonExistentOrNotImplemented,
                    true if faulty => GsmCauseValue::InvalidMandatoryInformation,
                    true => return Answer::NoError,
                };
                Answer::Send(refusal(identity, pti, kind, cause, direction))
            }
        }
    }
}

/// The answer to a 5GSM message whose header has a PTI or a PDU session
/// identity that its type does not have (§7.3), whatever the state of the
/// receiver. [`Answer::NoError`] where the identities are no fault.
fn unforeseen(
    identity: PduSessionId,
    pti: Pti,
    kind: GsmMessageType,
    direction: Direction,
) -> Answer<OwnedMessage> {
    use crate::nas_5gs::GsmCauseValue;
    use Direction::{Downlink, Uplink};
    use GsmMessageType as Type;
    let invalid_pti = || {
        let status = GsmStatus::new(GsmCause::from(GsmCauseValue::InvalidPtiValue));
        Answer::Send(OwnedMessage::new_5gsm(status, identity, pti))
    };
    // TS 24.007 §11.2.3.1a and §11.2.3.1b: 0 is no PTI and no PDU session
    // identity, 255 is a reserved PTI, and 16 to 255 are reserved PDU
    // session identities.
    let session = (1..=15).contains(&identity.0);
    match (direction, kind) {
        _ if pti == Pti(255) => Answer::Ignore,
        // §7.3.1 specifies no special answer to a remote UE report
        // with an unassigned PTI. A type in the wrong direction is §7.4.
        _ if kind.is_defined_in(direction)
            && !matches!(kind, Type::RemoteUeReport | Type::RemoteUeReportResponse)
            && !kind.pti_range().contains(&pti.0) =>
        {
            if direction == Downlink && pti == Pti(0) {
                Answer::Ignore
            } else {
                invalid_pti()
            }
        }
        (Uplink, Type::PduSessionModificationRequest | Type::PduSessionReleaseRequest)
            if !session =>
        {
            let cause = GsmCauseValue::InvalidPduSessionIdentity;
            Answer::Send(refusal(identity, pti, kind, cause, direction))
        }
        // §7.3.2 has a network ignore a reserved identity alone
        (Uplink, _) if identity.0 > 15 => Answer::Ignore,
        (Downlink, _) if !session => Answer::Ignore,
        _ => Answer::NoError,
    }
}

/// The answer that refuses a 5GSM message for `cause`: the message that
/// §7.3.2 and §7.5.3 name for its type, or 5GSM STATUS.
fn refusal(
    identity: PduSessionId,
    pti: Pti,
    kind: GsmMessageType,
    cause: crate::nas_5gs::GsmCauseValue,
    direction: Direction,
) -> OwnedMessage {
    use Direction::{Downlink, Uplink};
    use GsmMessageType as Type;
    let cause = GsmCause::from(cause);
    let answer: GsmMessage = match (direction, kind) {
        (Uplink, Type::PduSessionEstablishmentRequest) => {
            PduSessionEstablishmentReject::new(cause).into()
        }
        (Uplink, Type::PduSessionModificationRequest) => {
            PduSessionModificationReject::new(cause).into()
        }
        (Uplink, Type::PduSessionReleaseRequest) => PduSessionReleaseReject::new(cause).into(),
        (Downlink, Type::PduSessionEstablishmentAccept) => PduSessionReleaseRequest::new()
            .with_fgsm_cause(cause)
            .into(),
        (Downlink, Type::PduSessionReleaseCommand) => PduSessionReleaseComplete::new()
            .with_fgsm_cause(cause)
            .into(),
        _ => GsmStatus::new(cause).into(),
    };
    OwnedMessage::new_5gsm(answer, identity, pti)
}

impl Encode for Message<'_> {
    fn encoded_len(&self) -> usize {
        match self {
            Message::Gmm(header, message) => header.encoded_len() + message.encoded_len(),
            Message::Gsm(header, message) => header.encoded_len() + message.encoded_len(),
            Message::SecurityProtected(header, message) => {
                header.encoded_len() + message.encoded_len()
            }
            Message::Opaque(data) => data.len(),
        }
    }

    fn encoded_capacity(&self) -> usize {
        match self {
            Message::Gmm(header, message) => header.encoded_len() + message.encoded_capacity(),
            Message::Gsm(header, message) => header.encoded_len() + message.encoded_capacity(),
            Message::SecurityProtected(header, message) => {
                header.encoded_len() + message.encoded_capacity()
            }
            Message::Opaque(data) => data.len(),
        }
    }

    fn encode(&self) -> Result<Vec<u8>> {
        // A plain message, alone or in an envelope that is not ciphered, finds its body
        // once
        let (envelope, plain) = match self {
            Message::SecurityProtected(header, inner) if !ciphered(header) => {
                (Some(header), inner.as_ref())
            }
            _ => (None, self),
        };
        let envelope_len = envelope.map_or(0, |header| header.encoded_len());
        let mut out;
        match plain {
            Message::Gmm(header, message) if header.message_type == message.message_type() => {
                let body = message.any_body();
                out = Vec::with_capacity(
                    envelope_len + header.encoded_len() + body.encoded_capacity(),
                );
                if let Some(envelope) = envelope {
                    envelope.encode_into(&mut out)?;
                }
                header.encode_into(&mut out)?;
                body.encode_into(&mut out)?;
            }
            Message::Gsm(header, message) if header.message_type == message.message_type() => {
                let body = message.any_body();
                out = Vec::with_capacity(
                    envelope_len + header.encoded_len() + body.encoded_capacity(),
                );
                if let Some(envelope) = envelope {
                    envelope.encode_into(&mut out)?;
                }
                header.encode_into(&mut out)?;
                body.encode_into(&mut out)?;
            }
            _ => {
                out = Vec::with_capacity(self.encoded_capacity());
                self.encode_into(&mut out)?;
            }
        }
        Ok(out)
    }

    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
        match self {
            Message::Gmm(header, message) => {
                if header.message_type != message.message_type() {
                    return Err(Error::EncodingError(format!(
                        "expected the same message type in the header and in the body, found \
                         {:?} and {:?}",
                        header.message_type,
                        message.message_type()
                    )));
                }
                header.encode_into(buffer)?;
                message.encode_into(buffer)?;
            }
            Message::Gsm(header, message) => {
                if header.message_type != message.message_type() {
                    return Err(Error::EncodingError(format!(
                        "expected the same message type in the header and in the body, found \
                         {:?} and {:?}",
                        header.message_type,
                        message.message_type()
                    )));
                }
                header.encode_into(buffer)?;
                message.encode_into(buffer)?;
            }
            Message::SecurityProtected(header, message) => {
                let ciphered = ciphered(header);
                match message.as_ref() {
                    Message::Opaque(data) if ciphered && !data.is_empty() => {}
                    Message::Opaque(_) => {
                        return Err(Error::EncodingError(
                            "expected a ciphered security header type and at least 1 octet of \
                             ciphertext"
                                .into(),
                        ));
                    }
                    _ if ciphered => {
                        return Err(Error::EncodingError(
                            "expected ciphertext under a ciphered security header type, found a \
                             message in clear"
                                .into(),
                        ));
                    }
                    Message::SecurityProtected(_, _) => {
                        return Err(Error::EncodingError(
                            "expected a plain message inside a protected one, found another \
                             protected message"
                                .into(),
                        ));
                    }
                    Message::Gmm(_, _) | Message::Gsm(_, _) => {}
                }
                header.encode_into(buffer)?;
                message.encode_into(buffer)?;
            }
            Message::Opaque(data) => buffer.put_slice(data),
        }

        Ok(())
    }
}

/// Whether a security header says that the message that it carries is ciphered.
fn ciphered(header: &SecurityHeader) -> bool {
    matches!(
        header.security_header_type,
        SecurityHeaderType::IntegrityProtectedAndCiphered
            | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
    )
}

impl<'a> Decode<'a> for Message<'a> {
    fn decode_from_with<'i, M: MakeOctets<'i, 'a>>(buffer: &mut &'i [u8]) -> Result<Self> {
        Self::decode_keeping::<M>(buffer, &mut crate::common::Reading::strict())
    }

    fn decode_lenient_from_with<'i, M: MakeOctets<'i, 'a>>(
        buffer: &mut &'i [u8],
        faults: &mut Vec<Error>,
    ) -> Result<Self> {
        Self::decode_keeping::<M>(
            buffer,
            &mut crate::common::Reading::keeping(faults, crate::common::DecodeOptions::STRICT),
        )
    }
}

impl OwnedMessage {
    /// Decodes a message and copies its octets, so that you can keep it.
    ///
    /// It is faster than [`decode`](Message::decode) and then `into_owned`, and
    /// gives the same message.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::{Message, OwnedMessage};
    ///
    /// // A REGISTRATION REJECT, kept after the buffer that it came in
    /// let kept: OwnedMessage = {
    ///     let buffer = vec![0x7e, 0x00, 0x44, 0x16];
    ///     Message::decode_owned(&buffer)?
    /// };
    /// assert_eq!(kept.encode()?, [0x7e, 0x00, 0x44, 0x16]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The same as [`decode`](Message::decode).
    pub fn decode_owned(mut octets: &[u8]) -> Result<Self> {
        let message =
            Self::decode_keeping::<Copying>(&mut octets, &mut crate::common::Reading::strict())?;
        match octets.len() {
            0 => Ok(message),
            more => Err(crate::common::trailing(more)),
        }
    }

    /// Decodes a message with options and copies its octets, so that you can
    /// keep it.
    ///
    /// # Errors
    ///
    /// The same as [`decode_with`](Message::decode_with).
    pub fn decode_owned_with(
        mut octets: &[u8],
        options: crate::common::DecodeOptions,
    ) -> Result<Self> {
        let message = Self::decode_keeping::<Copying>(
            &mut octets,
            &mut crate::common::Reading::with(options),
        )?;
        match octets.len() {
            0 => Ok(message),
            more => Err(crate::common::trailing(more)),
        }
    }
}

impl<'a> Message<'a> {
    /// Decode a message with or without a security header, strictly or
    /// keeping the faults of its mandatory IEs.
    fn decode_keeping<'i, M: MakeOctets<'i, 'a>>(
        buffer: &mut &'i [u8],
        faults: crate::common::Faults<'_, '_>,
    ) -> Result<Self> {
        match **buffer {
            [EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM, octet, ..] if octet & 0x0F != 0 => {
                let sht = SecurityHeaderType::try_from(octet & 0x0F)?;
                let security_header = SecurityHeader::decode_from(buffer)?;
                let inner = if matches!(
                    sht,
                    SecurityHeaderType::IntegrityProtectedAndCiphered
                        | SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext
                ) {
                    if !buffer.has_remaining() {
                        return Err(Error::MessageTooShort);
                    }
                    Self::Opaque(M::octets(buffer.split_to(buffer.remaining())))
                } else {
                    Self::decode_plain::<M>(buffer, faults)?
                };

                Ok(Message::SecurityProtected(security_header, Box::new(inner)))
            }
            _ => Self::decode_plain::<M>(buffer, faults),
        }
    }
}

impl<'a> Message<'a> {
    /// Decodes a whole NAS message, such as the contents of the NAS-PDU IE of
    /// NGAP.
    ///
    /// The message can have a security header. Octets after the last IE are read
    /// as unknown IEs: see [`Self::unknown_ies`].
    ///
    /// # Errors
    ///
    /// - [`Error::MessageTooShort`]: the message ends inside its header.
    /// - [`Error::UnknownProtocolDiscriminator`]: this is no message of 5G.
    /// - [`Error::UnknownMessageType`], [`Error::UnknownSessionMessageType`]: the
    ///   message type does not exist.
    /// - [`Error::ReservedPduSessionIdentity`]: the PDU session identity is above
    ///   15.
    /// - [`Error::InvalidMandatoryIe`]: a mandatory IE is missing or malformed.
    /// - [`Error::UnknownIeCutShort`]: the message ends inside an unknown IE that
    ///   the receiver must understand.
    /// - [`Error::ReservedSecurityHeaderType`], [`Error::DecodingError`]: the
    ///   security header is wrong, or the PTI is the reserved value 255.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // A REGISTRATION REJECT, cause #22, and the message type of an EPS message
    /// let reject = Message::decode(&[0x7e, 0x00, 0x44, 0x16])?;
    /// assert_eq!(reject.to_string(), "5GMM RegistrationReject (5gmm-cause: #22 (Congestion))");
    /// assert!(Message::decode(&[0x07, 0x44, 0x03]).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn decode(octets: &'a [u8]) -> Result<Self> {
        <Self as Decode<'a>>::decode(octets)
    }

    /// Returns the answer to a message that [`Self::decode`] or
    /// [`Self::comprehended`] refused with `error` (clause 7), or `None` if a
    /// receiver ignores the message.
    ///
    /// `direction` is that of the received message: `Uplink` for a network,
    /// `Downlink` for a UE. The answer is plain. Protect it before you send it.
    ///
    /// | `error` | Answer |
    /// |---------|--------|
    /// | `MessageTooShort` | None (§7.2.1) |
    /// | `UnknownMessageType`, `UnknownSessionMessageType` | A STATUS message, cause #97 (§7.4) |
    /// | `InvalidMandatoryIe`, `UnknownIeCutShort`, `NotComprehended` | A STATUS message or the message of §7.5.3, cause #96. Cause #97 if the type is of the other direction (§7.4) |
    /// | `ReservedPduSessionIdentity`, or any of these errors in a 5GSM message with a wrong identity | The answer of §7.3. See [`Self::answer_to`] |
    /// | `AuthenticMessageRefused` | The answer to the error inside |
    /// | Any other | None |
    ///
    /// A STATUS message is 5GMM STATUS or 5GSM STATUS. These requests and
    /// commands have another answer to a faulty mandatory IE (§7.5.3):
    ///
    /// | Message | Answer |
    /// |---------|--------|
    /// | PDU SESSION ESTABLISHMENT, MODIFICATION or RELEASE REQUEST | Its REJECT |
    /// | PDU SESSION ESTABLISHMENT ACCEPT | PDU SESSION RELEASE REQUEST |
    /// | PDU SESSION RELEASE COMMAND | PDU SESSION RELEASE COMPLETE |
    ///
    /// A UE must send the answer. A network can also ignore the message, or
    /// process it in spite of the error ([`Self::decode_lenient`]).
    ///
    /// ```
    /// use oxirush_nas::Direction;
    /// use oxirush_nas::identity::{PduSessionId, Pti};
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // PDU SESSION ESTABLISHMENT REQUEST (PDU session 5, PTI 1) that ends
    /// // before its integrity protection maximum data rate
    /// let octets = [0x2e, 0x05, 0x01, 0xc1];
    /// let error = Message::decode(&octets).unwrap_err();
    /// let answer = Message::answer_to_refused(&octets, &error, Direction::Uplink);
    /// let reject = PduSessionEstablishmentReject::new(GsmCauseValue::InvalidMandatoryInformation);
    /// let reject = Message::new_5gsm(reject, PduSessionId(5), Pti(1));
    /// assert_eq!(answer, Some(reject));
    ///
    /// // A 5GMM message type that does not exist
    /// let octets = [0x7e, 0x00, 0x01];
    /// let error = Message::decode(&octets).unwrap_err();
    /// let answer = Message::answer_to_refused(&octets, &error, Direction::Downlink);
    /// let status = GmmStatus::new(GmmCauseValue::MessageTypeNonExistentOrNotImplemented);
    /// assert_eq!(answer, Some(Message::new_5gmm(status)));
    /// ```
    pub fn answer_to_refused(
        octets: &[u8],
        error: &Error,
        direction: Direction,
    ) -> Option<OwnedMessage> {
        let authentic = matches!(error, Error::AuthenticMessageRefused { .. });
        // The plain message: the one that the refusal of an authentic
        // message has deciphered, or `octets`, under their security header
        // if they have one.
        let (error, plain) = match error {
            Error::AuthenticMessageRefused { error, plain } => (error.as_ref(), &plain[..]),
            error => match octets {
                [EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM, header, ..] if header & 0x0f != 0 => {
                    (error, octets.get(7..)?)
                }
                plain => (error, plain),
            },
        };
        let faulty = matches!(
            error,
            Error::InvalidMandatoryIe { .. }
                | Error::UnknownIeCutShort { .. }
                | Error::NotComprehended { .. }
        );
        let unknown = matches!(
            error,
            Error::UnknownMessageType(_)
                | Error::UnknownSessionMessageType { .. }
                | Error::ReservedPduSessionIdentity { .. }
        );
        if !authentic && !faulty && !unknown {
            return None;
        }
        (Head::read(plain)?.answer(direction, faulty)).into_message()
    }

    /// Returns what the receiver of a message does with it (clause 7).
    ///
    /// The result is [`Answer::NoError`] for a message without an error,
    /// [`Answer::Ignore`] for one that the receiver ignores, and
    /// [`Answer::Send`] with the plain answer to any other.
    ///
    /// Pass the result of decoding `octets`. For a protected message, call
    /// `unprotect` once and use `.map(|verified| verified.message)` on its
    /// result to preserve errors.
    ///
    /// Use `Uplink` when the network receives the message and `Downlink` when
    /// the UE receives it. Protect the plain answer when required.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    /// use oxirush_nas::{Answer, Direction};
    ///
    /// // REGISTRATION COMPLETE with an unknown IE 0x03, comprehension
    /// // required, which `decode` reads
    /// let octets = [0x7e, 0x00, 0x43, 0x03, 0x01, 0x00];
    /// let received = Message::decode(&octets);
    /// assert!(received.is_ok());
    /// let answer = Message::answer_to(&octets, &received, Direction::Uplink);
    /// // 5GMM STATUS, cause #96
    /// let status = |cause: GmmCauseValue| Answer::Send(Message::new_5gmm(GmmStatus::new(cause)));
    /// assert_eq!(answer, status(GmmCauseValue::InvalidMandatoryInformation));
    ///
    /// // A message type that does not exist, and a message without a fault
    /// let refused = [0x7e, 0x00, 0x01];
    /// let answer = Message::answer_to(&refused, &Message::decode(&refused), Direction::Uplink);
    /// let unknown_type = status(GmmCauseValue::MessageTypeNonExistentOrNotImplemented);
    /// assert_eq!(answer, unknown_type);
    /// let sound = [0x7e, 0x00, 0x43];
    /// let answer = Message::answer_to(&sound, &Message::decode(&sound), Direction::Uplink);
    /// assert_eq!(answer, Answer::NoError);
    /// // The same message, sent to a UE: 5GMM STATUS, cause #97
    /// let answer = Message::answer_to(&sound, &Message::decode(&sound), Direction::Downlink);
    /// assert_eq!(answer, unknown_type);
    /// ```
    ///
    /// The first line that applies gives the answer:
    ///
    /// | `received` | Answer |
    /// |---------|--------|
    /// | A 5GSM message with a wrong identity | See the next table (§7.3) |
    /// | An error | See [`Self::answer_to_refused`] |
    /// | A message of the other direction | A STATUS message, cause #97 (§7.4) |
    /// | A message with an unknown IE that the receiver must understand | The same as for a faulty mandatory IE, cause #96 (§7.5) |
    /// | A message with a conditional IE error | 5GMM STATUS, cause #100 (§7.7.2) |
    ///
    /// # Wrong identities
    ///
    /// A PTI of 0 means none, and 255 is reserved. A PDU session identity of 0
    /// means none, and 16 to 255 are reserved.
    ///
    /// | Receiver | Message | Fault | Answer |
    /// |---------|--------|--------|--------|
    /// | both | any | reserved PTI | none |
    /// | network | PDU SESSION ESTABLISHMENT, MODIFICATION or RELEASE REQUEST | no PTI | 5GSM STATUS, cause #81 "invalid PTI value" |
    /// | network | PDU SESSION or SERVICE-LEVEL AUTHENTICATION COMPLETE | a PTI | 5GSM STATUS, cause #81 |
    /// | network | PDU SESSION MODIFICATION or RELEASE REQUEST | no PDU session identity, or a reserved one | the REJECT, cause #43 "invalid PDU session identity" |
    /// | network | any other | reserved PDU session identity | none |
    /// | UE | PDU SESSION AUTHENTICATION COMMAND or RESULT, SERVICE-LEVEL AUTHENTICATION COMMAND | a PTI | 5GSM STATUS, cause #81 |
    /// | UE | PDU SESSION ESTABLISHMENT ACCEPT or REJECT, MODIFICATION REJECT, RELEASE REJECT | no PTI | none |
    /// | UE | any | no PDU session identity, or a reserved one | none |
    ///
    /// `answer_to` returns [`Answer::NoError`] for the faults that depend on the state of your
    /// program. Check them yourself: a PTI that is not in use (cause #47), a PDU
    /// session that does not exist, and a UL NAS TRANSPORT that the network
    /// cannot forward (cause #90).
    ///
    /// # Conditional IE errors
    ///
    /// | Message | Error |
    /// |---------|--------|
    /// | `UlNasTransport`, `DlNasTransport` | no PDU session ID, for the payload "N1 SM information" or "CIoT user data container" (§8.2.10.2, §8.2.11.2) |
    /// | `ControlPlaneServiceRequest` | no PDU session ID, for the payload "CIoT user data container" (§8.2.30.5) |
    ///
    /// A required ID above 15 also gives cause #100 in DL NAS TRANSPORT
    /// and CONTROL PLANE SERVICE REQUEST. A routing failure is an exception.
    /// DL NAS TRANSPORT with cause #90 returns the uplink 5GSM message
    /// and its ID, even if the ID caused the failure (§§5.4.5.3.2 and 7.3.2).
    /// The caller can compare the returned payload with the original uplink.
    ///
    /// An unnecessary PDU session ID is ignored. A network can process a
    /// message with a conditional IE error (§7.7.2).
    pub fn answer_to(
        octets: &[u8],
        received: &Result<Self>,
        direction: Direction,
    ) -> Answer<OwnedMessage> {
        let message = match received {
            Err(error) => {
                let answer = Self::answer_to_refused(octets, error, direction);
                return answer.map_or(Answer::Ignore, Answer::Send);
            }
            Ok(message) => message,
        };
        let required = (message.unknown_ies().iter()).any(|ie| ie.is_comprehension_required());
        // The plain message, whose header the answer to a session message has
        let plain = match message {
            Self::SecurityProtected(_, inner) => inner.as_ref(),
            plain => plain,
        };
        let Some(head) = Head::of(plain) else {
            return Answer::NoError;
        };
        match head.answer(direction, required) {
            Answer::NoError if plain.has_conditional_ie_error() => {
                Answer::Send(Self::conditional_ie_error())
            }
            answer => answer,
        }
    }

    /// Whether a plain message has a conditional IE error. No 5GSM message
    /// has a conditional IE (TS 24.007 §11.2.5).
    fn has_conditional_ie_error(&self) -> bool {
        let Self::Gmm(_, message) = self else {
            return false;
        };
        match message {
            GmmMessage::UlNasTransport(message) => message.has_conditional_ie_error(),
            GmmMessage::DlNasTransport(message) => message.has_conditional_ie_error(),
            GmmMessage::ControlPlaneServiceRequest(message) => message.has_conditional_ie_error(),
            _ => false,
        }
    }

    /// The answer to a conditional IE error of a 5GMM message (§7.7.2).
    fn conditional_ie_error() -> OwnedMessage {
        let cause = GmmCause::from(crate::nas_5gs::GmmCauseValue::ConditionalIeError);
        OwnedMessage::new_5gmm(GmmStatus::new(cause))
    }

    /// Decodes a message, and keeps a mandatory IE that is too short or
    /// malformed.
    ///
    /// The IE has its octets as received. The list has an
    /// [`Error::InvalidMandatoryIe`] for each such IE, and is empty for a valid
    /// message. A receiver refuses such a message (§7.5.1). Report the IE
    /// name and fault. Keep the received octets out of logs.
    ///
    /// # Errors
    ///
    /// The same as [`decode`](Self::decode) for any other error.
    /// [`Self::read_incomplete`] reads a message that ends before a mandatory
    /// IE.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::{GmmCause, GmmCauseValue, GmmStatus, Message, RegistrationRequest, RegistrationTypeValue};
    /// use oxirush_nas::{IeFault, IeName, Error};
    ///
    /// // REGISTRATION REQUEST whose SUCI is a network specific identifier with
    /// // a realm of one label, `type1.rid678.schid0.useriduser17@operator`
    /// let octets = hex::decode(
    ///     "7e004179002a1174797065312e7269643637382e7363686964302e757365726964757365723137\
    ///      406f70657261746f72",
    /// )?;
    /// let refusal = Error::InvalidMandatoryIe {
    ///     ie: &IeName { message: "RegistrationRequest", field: "fgs_mobile_identity" },
    ///     fault: IeFault::Syntax,
    ///     reason: Some(Box::new(
    ///         "invalid realm: expected at least two labels, such as example.com".into(),
    ///     )),
    /// };
    /// assert_eq!(Message::decode(&octets), Err(refusal.clone()));
    ///
    /// // The AMF can inspect the malformed IE before choosing its answer.
    /// let (message, faults) = Message::decode_lenient(&octets, oxirush_nas::DecodeOptions::STRICT)?;
    /// assert_eq!(faults, [refusal]);
    /// let request = message.body::<RegistrationRequest>()?;
    /// let registration = request.fgs_registration_type.registration_type();
    /// assert_eq!(registration, RegistrationTypeValue::InitialRegistration);
    /// let identity = String::from_utf8_lossy(&request.fgs_mobile_identity.value[1..]);
    /// assert_eq!(identity, "type1.rid678.schid0.useriduser17@operator");
    ///
    /// // Its answer (§7.5.1): 5GMM STATUS with cause #96 "invalid mandatory information"
    /// let cause = GmmCause::from(GmmCauseValue::InvalidMandatoryInformation);
    /// let status = Message::new_5gmm(GmmStatus::new(cause));
    /// assert_eq!(status.encode()?, [0x7e, 0x00, 0x64, 0x60]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn decode_lenient(
        mut octets: &'a [u8],
        options: crate::common::DecodeOptions,
    ) -> Result<(Self, Vec<Error>)> {
        let mut faults = Vec::new();
        let mut reading = crate::common::Reading::keeping(&mut faults, options);
        let message = Self::decode_keeping::<Borrowing>(&mut octets, &mut reading)?;
        match octets.len() {
            0 => Ok((message, faults)),
            more => Err(crate::common::trailing(more)),
        }
    }

    /// Returns the tree of a message that ends before a mandatory IE, and the
    /// names of the missing IEs.
    ///
    /// [`Self::decode`] refuses such a message with [`IeFault::Missing`].
    /// Report the missing IE names. Keep the partial tree out of logs
    /// because it can contain keys or passwords.
    ///
    /// It returns `None` for any other message, including a valid one, one that
    /// ends inside an IE ([`IeFault::Truncated`]), and one with a security
    /// header. A security context returns the plain octets of a protected
    /// message in [`Error::AuthenticMessageRefused`].
    ///
    /// For a message in a container, call it again with the octets of the
    /// container.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::Message;
    /// use oxirush_nas::{DecodeOptions, tree};
    ///
    /// // AUTHENTICATION REQUEST that ends after its ngKSI, before its ABBA
    /// let octets = [0x7e, 0x00, 0x56, 0x01];
    /// let read = Message::read_incomplete(&octets, DecodeOptions::STRICT).ok_or("not incomplete")?;
    /// assert_eq!(read.missing[0].to_string(), "abba");
    /// let ngksi = tree!({"native": 1});
    /// assert_eq!(read.tree, tree!({"message-type": "authentication-request", "ngksi": ngksi}));
    /// assert!(Message::from_tree(read.tree).is_err());
    ///
    /// // One that ends inside its ABBA is not read
    /// assert!(Message::read_incomplete(&[0x7e, 0x00, 0x56, 0x01, 0x02, 0x00], DecodeOptions::STRICT).is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// [`IeFault::Missing`]: crate::IeFault::Missing
    /// [`IeFault::Truncated`]: crate::IeFault::Truncated
    /// [`Error::AuthenticMessageRefused`]: crate::Error::AuthenticMessageRefused
    #[cfg(feature = "tree")]
    pub fn read_incomplete(
        octets: &[u8],
        options: crate::common::DecodeOptions,
    ) -> Option<crate::common::message_tree::Incomplete> {
        let mut buffer = octets;
        let reading = &mut crate::common::Reading::with(options);
        let message = match *octets.first()? {
            EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM => {
                if *octets.get(1)? & 0x0f != 0 {
                    return None;
                }
                let header = GmmHeader::decode_from(&mut buffer).ok()?;
                let (message, missing) = GmmMessage::decode_incomplete::<Borrowing>(
                    header.message_type,
                    &mut buffer,
                    reading,
                )?;
                (Message::Gmm(header, message), missing)
            }
            EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM => {
                let header = GsmHeader::decode_from(&mut buffer).ok()?;
                let (message, missing) = GsmMessage::decode_incomplete::<Borrowing>(
                    header.message_type,
                    &mut buffer,
                    reading,
                )?;
                (Message::Gsm(header, message), missing)
            }
            _ => return None,
        };
        let (message, missing) = message;
        Some(crate::common::message_tree::Incomplete::of(
            message.to_tree(),
            missing,
        ))
    }

    /// Decodes a message with options, such as to accept optional IEs that are
    /// out of sequence. See [`DecodeOptions`](crate::DecodeOptions).
    ///
    /// # Errors
    ///
    /// The same as [`Self::decode`].
    ///
    /// ```
    /// use oxirush_nas::DecodeOptions;
    /// use oxirush_nas::nas_5gs::{GmmMessage, Message};
    ///
    /// // UL NAS TRANSPORT whose PDU session ID comes after its MA PDU
    /// // session information, which its table places after it
    /// let octets = hex::decode("7e00670100082e0101c1ffff9181a11201")?;
    /// let session = |message: &Message| match message {
    ///     Message::Gmm(_, GmmMessage::UlNasTransport(transport)) => {
    ///         transport.pdu_session_id.clone()
    ///     }
    ///     _ => None,
    /// };
    /// assert!(session(&Message::decode(&octets)?).is_none());
    /// let options = DecodeOptions::STRICT.with_out_of_sequence();
    /// let taken = Message::decode_with(&octets, options)?;
    /// assert!(session(&taken).is_some());
    ///
    /// // It is encoded in the order it came, and check() says so
    /// assert_eq!(taken.encode()?, octets);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn decode_with(
        mut octets: &'a [u8],
        options: crate::common::DecodeOptions,
    ) -> Result<Self> {
        let message = Self::decode_keeping::<Borrowing>(
            &mut octets,
            &mut crate::common::Reading::with(options),
        )?;
        match octets.len() {
            0 => Ok(message),
            more => Err(crate::common::trailing(more)),
        }
    }

    /// Encodes the message.
    ///
    /// # Errors
    ///
    /// [`Error::EncodingError`]: a value does not fit into its IE, such as a DNN
    /// of 300 octets. Or a header does not go with the message after it.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::*;
    ///
    /// // A REGISTRATION REJECT with cause #22 and a T3346 value of ten minutes
    /// let cause = GmmCause::from(GmmCauseValue::Congestion);
    /// let t3346 = GprsTimer2::from_seconds(600)?;
    /// let reject = RegistrationReject::new(cause).with_t3346_value(t3346);
    /// let octets = Message::new_5gmm(reject).encode()?;
    /// assert_eq!(octets, [0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2a]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn encode(&self) -> Result<Vec<u8>> {
        <Self as Encode>::encode(self)
    }

    /// Encodes the message at the end of `out`, which can be a buffer that you use again.
    ///
    /// # Errors
    ///
    /// The same as [`Self::encode`].
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        <Self as Encode>::encode_into(self, out)
    }

    /// Checks the message against the rules for its sender.
    ///
    /// The list is empty if the message breaks no rule. A message without a
    /// [`Severity::Error`](crate::Severity::Error) encodes.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::Message;
    ///
    /// // A REGISTRATION REJECT whose T3346 value is there twice
    /// let octets = hex::decode("7e0044165f012a5f012a")?;
    /// let findings = Message::decode(&octets)?.check();
    /// assert_eq!(findings[0].to_string(), "[Error] unknown_ies: IEI 0x5f was ignored as repeated");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn check(&self) -> Vec<crate::ValidationError> {
        crate::common::Validate::check(self)
    }
}

/// Formats the system, the message type and the IEs, such as `5GMM
/// RegistrationReject (5gmm-cause: #22 (Congestion))`.
impl core::fmt::Display for Message<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.show(f, false)
    }
}

impl Message<'_> {
    /// Writes the text of the message. `carried` says whether a container
    /// carries the message.
    pub(crate) fn show(
        &self,
        f: &mut core::fmt::Formatter<'_>,
        carried: bool,
    ) -> core::fmt::Result {
        match self {
            Message::Gmm(_, message) => {
                f.write_str("5GMM ")?;
                message.any_body().show(f, carried)
            }
            Message::Gsm(header, message) => {
                write!(
                    f,
                    "5GSM (PSI={}, PTI={}) ",
                    header.pdu_session_identity, header.procedure_transaction_identity
                )?;
                message.any_body().show(f, carried)
            }
            Message::SecurityProtected(header, inner) => {
                write!(
                    f,
                    "SecurityProtected (SHT={:?}, MAC={:#010x}, SN={}) ",
                    header.security_header_type,
                    header.message_authentication_code,
                    header.sequence_number
                )?;
                inner.show(f, carried)
            }
            Message::Opaque(data) => write!(f, "Opaque ({} octets)", data.len()),
        }
    }
}

#[cfg(test)]
mod envelope_tests {
    use super::*;
    use crate::common::UnknownIe;

    #[test]
    fn spare_half_octets_of_the_headers_are_kept() {
        // A plain message, and the same one in a security header
        let plain = [0x7e, 0xf0, 0x43];
        let protected = [0x7e, 0xa1, 0, 0, 0, 0, 0, 0x7e, 0xf0, 0x43];

        let message = Message::decode(&plain).unwrap();
        let Message::Gmm(header, GmmMessage::RegistrationComplete(_)) = &message else {
            panic!("expected a REGISTRATION COMPLETE");
        };
        assert_eq!(header.spare_half_octet, 0x0f);
        assert_eq!(message.encode().unwrap(), plain);

        let message = Message::decode(&protected).unwrap();
        let Message::SecurityProtected(header, inner) = &message else {
            panic!("expected a security protected message");
        };
        assert_eq!(header.spare_half_octet, 0x0a);
        assert_eq!(inner.encode().unwrap(), plain);
        assert_eq!(message.encode().unwrap(), protected);
    }

    #[test]
    fn a_spare_half_octet_has_four_bits() {
        let mut header = GmmHeader::new(GmmMessageType::RegistrationComplete);
        header.spare_half_octet = 0x10;
        assert!(header.encode().is_err());

        header.spare_half_octet = 0x0f;
        let mut encoded = Vec::new();
        header.encode_into(&mut encoded).unwrap();
        assert_eq!(encoded[..], [0x7e, 0xf0, 0x43]);
    }

    #[test]
    fn security_header_pairing_is_validation_not_wire_decoding() {
        let mut wire = vec![0x7e, 0x01, 0, 0, 0, 0, 0];
        wire.extend_from_slice(&hex::decode("7e005d020002a020e1360102").unwrap());
        let message = Message::decode(&wire).unwrap();
        assert!(
            message.check().iter().any(
                |finding| finding.field == "message" || finding.field == "security_header_type"
            )
        );
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn registration_request_carries_protected_eps_attach_request() {
        // TS 24.501 §8.2.6.16: the EPS NAS message container holds the complete
        // integrity protected ATTACH REQUEST. This one is packet 33 of the
        // S1AP capture used by the EPS tests.
        let attach = hex::decode(
            "17830224400307410108991007000020160605e0e000000000250243d011d1271d8080211001000010810600000000830600000000000a00000d00001000c0d0c1",
        )
        .unwrap();
        let mut wire =
            hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000").unwrap();
        wire.push(0x70);
        wire.extend_from_slice(&(attach.len() as u16).to_be_bytes());
        wire.extend_from_slice(&attach);

        let message = Message::decode(&wire).unwrap();
        assert_eq!(message.encode().unwrap(), wire);
        let Message::Gmm(_, GmmMessage::RegistrationRequest(request)) = &message else {
            panic!("expected REGISTRATION REQUEST");
        };
        let container = request.eps_nas_message_container.as_ref().unwrap();
        let eps = container.decode_as_eps_message().unwrap();
        let crate::nas_eps::Message::SecurityProtected(header, inner) = &eps else {
            panic!("expected an integrity protected EPS message");
        };
        assert_eq!(header.sequence_number, 3);
        let crate::nas_eps::Message::Emm(
            _,
            crate::nas_eps::EmmMessage::AttachRequest(attach_request),
        ) = inner.as_ref()
        else {
            panic!("expected ATTACH REQUEST");
        };
        assert_eq!(
            attach_request
                .eps_mobile_identity
                .as_imsi()
                .map(|identity| identity.to_string())
                .as_deref(),
            Some("901700000026160")
        );
        assert_eq!(
            EpsNasMessageContainer::from_eps_message(&eps)
                .unwrap()
                .value,
            attach
        );

        let status = crate::nas_eps::Message::decode(&[0x07, 0x60, 0x03]).unwrap();
        assert!(EpsNasMessageContainer::from_eps_message(&status).is_err());
        assert!(
            EpsNasMessageContainer::new(vec![0x07, 0x60, 0x03])
                .decode_as_eps_message()
                .is_err()
        );
    }

    #[test]
    fn truncated_and_bit_flipped_pdus_never_panic() {
        // Every accepted mutation must also format, validate, and re-encode to
        // a canonical form that decodes to the same structure.
        fn check(wire: &[u8]) {
            let Ok(message) = Message::decode(wire) else {
                return;
            };
            let _ = message.to_string();
            let _ = message.check();
            if let Ok(inner) = message.decode_null_ciphered_payload() {
                let _ = inner.to_string();
                let _ = inner.check();
            }
            let bytes = message.encode().expect("decodable PDU re-encodes");
            let again = Message::decode(&bytes).expect("canonical PDU decodes");
            assert_eq!(again, message, "structural round trip of {wire:02x?}");
            assert_eq!(again.encode().unwrap(), bytes);
        }
        for hex in [
            "7e004179000d0199f9070000000000000010022e08a020000000000000",
            "7e0042010177000bf299f907020040c00002df54074099f90700000115020101210201005e01a9",
            "7e004509000bf299f907020040c00002df",
            "7e004c100007040040c00002df7100157e004c100007040040c00002df4002020050020200",
            "7e004e5002020026020000",
            "7e0054430f90004f00700065006e00350047005346004742306202647100490100",
            "7e00560002000021ab6f2a1cc5c5938d38cba14dfe26b0012010a820e67b8896800076a638e98eed4747",
            "7e005d020002a020e1360102",
            "7e005e7700091511000000000000007100207e004109000d0199f9070000000000000010021001072e08a020000000000000",
            "7e00670100142e0101c1ffff917b000a80000a00000d00000300120181220101250908696e7465726e6574",
            "7e006801006d2e0101c211000901000631310101ff010603f42403f4242905010a2d00bd2201017900060120410101097b003580000d0408080808000d04080804040003102001486048600000000000000000888800031020014860486000000000000000008844250908696e7465726e65741201",
            "7e02123456780b7e005d020002a020e1360102",
        ] {
            let wire = hex::decode(hex).unwrap();
            for length in 0..wire.len() {
                check(&wire[..length]);
            }
            for bit in 0..wire.len() * 8 {
                let mut mutated = wire.clone();
                mutated[bit / 8] ^= 0x80 >> (bit % 8);
                check(&mutated);
            }
        }
    }

    #[test]
    fn unknown_comprehension_required_ies_are_reported() {
        // TS 24.007 §11.2.5: type 4 IEIs 0x00-0x0F and type 6 IEIs 0x7E-0x7F.
        for (wire, flagged) in [
            (&[0x7e, 0x00, 0x44, 0x16, 0x49, 0x01, 0xaa][..], false),
            (&[0x7e, 0x00, 0x44, 0x16, 0x0f, 0x01, 0xaa][..], true),
            (&[0x7e, 0x00, 0x44, 0x16, 0x7f, 0x00, 0x01, 0xaa][..], true),
            (&[0x7e, 0x00, 0x44, 0x16, 0x7b, 0x00, 0x01, 0xaa][..], false),
        ] {
            // A well-framed one is kept: the receiver applies TS 24.501
            // §7.5.1 to the flag, and a tool can inspect the message.
            let message = Message::decode(wire).unwrap();
            assert_eq!(message.encode().unwrap(), wire);
            assert_eq!(
                message
                    .unknown_ies()
                    .iter()
                    .any(|ie| ie.is_comprehension_required()),
                flagged,
                "{wire:02x?}"
            );
            assert_eq!(
                message
                    .check()
                    .iter()
                    .any(|error| error.field == "unknown_ies"),
                flagged,
                "{wire:02x?}"
            );
        }
    }

    #[test]
    fn truncated_unknown_comprehension_required_ies_are_invalid_mandatory_information() {
        // An unknown IE encoded as "comprehension required" that is cut
        // short has no boundary to keep it by. It is invalid mandatory
        // information (TS 24.501 §7.5.1 b), #96); the message itself is not
        // too short (§7.2).
        for wire in [
            &[0x7e, 0x00, 0x44, 0x16, 0x0f, 0x05, 0xaa][..],
            &[0x7e, 0x00, 0x44, 0x16, 0x7f, 0x00, 0x05, 0xaa][..],
            &[0x7e, 0x00, 0x44, 0x16, 0x0f][..],
        ] {
            assert!(
                matches!(
                    Message::decode(wire),
                    Err(Error::UnknownIeCutShort {
                        iei: 0x0f | 0x7f,
                        ..
                    })
                ),
                "{wire:02x?}"
            );
        }
        // A truncated IE that is not comprehension required is ignored.
        let wire = [0x7e, 0x00, 0x44, 0x16, 0x49, 0x05, 0xaa];
        assert_eq!(Message::decode(&wire).unwrap().encode().unwrap(), wire);
    }

    #[test]
    fn repeated_optional_ies_keep_first_occurrence() {
        // TS 24.501 §7.6.3: only the first repetition is handled. Later
        // repetitions are kept as ignored octets so relayed bytes are unchanged.
        let wire = [0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x21, 0x5f, 0x01, 0x22];
        let message = Message::decode(&wire).unwrap();
        let Message::Gmm(_, GmmMessage::RegistrationReject(reject)) = &message else {
            panic!("expected REGISTRATION REJECT");
        };
        assert_eq!(reject.t3346_value.as_ref().unwrap().value, [0x21]);
        assert_eq!(
            reject.unknown_ies.iter().collect::<Vec<_>>(),
            [UnknownIe {
                iei: 0x5f,
                data: &[0x01, 0x22],
            }]
        );
        assert_eq!(message.encode().unwrap(), wire);

        let wire = [0x7e, 0x00, 0x44, 0x16, 0x5f, 0x00, 0x5f, 0x01, 0x21];
        let message = Message::decode(&wire).unwrap();
        let Message::Gmm(_, GmmMessage::RegistrationReject(reject)) = &message else {
            panic!("expected REGISTRATION REJECT");
        };
        assert!(reject.t3346_value.is_none());
        assert_eq!(reject.unknown_ies.len(), 2);
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn relay_key_parameters_use_mandatory_lve_wire_format() {
        for (kind, value_len) in [(0x69, 20usize), (0x6a, 49)] {
            let mut wire = vec![0x7e, 0x00, kind, 0x01];
            wire.extend_from_slice(&(value_len as u16).to_be_bytes());
            wire.extend_from_slice(&vec![0; value_len]);
            let decoded = Message::decode(&wire).unwrap();
            assert_eq!(decoded.encode().unwrap(), wire);
        }
    }

    #[test]
    fn shared_optional_ie_types_use_untagged_mandatory_wire_format() {
        let slice_auth = [
            0x7e, 0x00, 0x50, 0x01, 0x01, 0x00, 0x04, 0x03, 0x01, 0x00, 0x04,
        ];
        let service_auth = [0x2e, 0x01, 0x00, 0xd8, 0x00, 0x03, 0x00, 0x00, 0x00];
        for wire in [&slice_auth[..], &service_auth[..]] {
            let decoded = Message::decode(wire).unwrap();
            assert_eq!(decoded.encode().unwrap(), wire);
        }
    }

    #[test]
    fn interleaved_optional_ies_keep_original_order() {
        let wire = [
            0x7e, 0x00, 0x54, 0x40, 0x01, 0xaa, 0x49, 0x01, 0x00, 0x43, 0x01, 0x80,
        ];
        let message = Message::decode(&wire).unwrap();
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn malformed_n3qai_is_ignored_and_preserved_verbatim() {
        let wire = hex::decode("2e0101c211000901000631310101ff010603f42403f42470000601010101ff00")
            .unwrap();
        let message = Message::decode(&wire).unwrap();
        let Message::Gsm(_, GsmMessage::PduSessionEstablishmentAccept(accept)) = &message else {
            panic!("expected PDU SESSION ESTABLISHMENT ACCEPT");
        };
        assert!(accept.n3_qai.is_none());
        assert!(accept.unknown_ies.iter().any(|ie| ie.iei == 0x70));
        assert!(message.check().iter().any(|finding| {
            finding.field == "unknown_ies" && finding.message.contains("malformed")
        }));
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn ciphered_envelope_round_trips_without_keys() {
        let wire = [0x7e, 0x02, 0, 0, 0, 0, 0, 0xff, 0xee];
        let message = Message::decode(&wire).unwrap();
        assert!(matches!(
            message,
            Message::SecurityProtected(_, ref inner)
                if matches!(inner.as_ref(), Message::Opaque(data) if data == &[0xff, 0xee])
        ));
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn ciphered_header_cannot_carry_cleartext() {
        let plain = Message::new_5gmm(DeregistrationAcceptUeOriginating::new());
        let sht = SecurityHeaderType::IntegrityProtectedAndCiphered;
        assert!(Message::protect(plain.clone(), sht, 0, 0).is_err());
        let wrapped = Message::SecurityProtected(
            SecurityHeader {
                extended_protocol_discriminator: EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM,
                security_header_type: sht,
                spare_half_octet: 0,
                message_authentication_code: 0,
                sequence_number: 0,
            },
            Box::new(plain),
        );
        assert!(wrapped.encode().is_err());
    }

    #[test]
    fn empty_message_preserves_unknown_optional_ie() {
        let wire = [0x7e, 0x00, 0x46, 0xff];
        let message = Message::decode(&wire).unwrap();
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn service_request_uses_all_four_service_type_bits() {
        let wire = hex::decode("7e004ca1000704000000000000").unwrap();
        let mut message = Message::decode_owned(&wire).unwrap();
        let Message::Gmm(_, GmmMessage::ServiceRequest(request)) = &mut message else {
            panic!("expected SERVICE REQUEST");
        };
        assert_eq!(request.service_type.service_type_raw(), 0x0a);
        assert_eq!(
            request.service_type.service_type().effective(),
            crate::nas_5gs::ServiceTypeValue::Data
        );
        assert_eq!(request.ngksi.value, 0x01);

        request
            .service_type
            .set_service_type(crate::nas_5gs::ServiceTypeValue::Data)
            .unwrap();
        assert_eq!(request.service_type.value, 0x01);
        let mut canonical = wire;
        canonical[3] = 0x11;
        assert_eq!(message.encode().unwrap(), canonical);
    }

    #[test]
    fn malformed_known_optional_ie_is_ignored_by_receiver() {
        let wire = hex::decode("7e004201015e00").unwrap();
        let message = Message::decode(&wire).unwrap();
        let Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) = message else {
            panic!("expected REGISTRATION ACCEPT");
        };
        assert!(accept.t3512_value.is_none());
    }

    #[test]
    fn message_table_minimum_ignores_contextually_short_optional_ie() {
        // Access technology utilization control has a whole-IE minimum of 4
        // here, but the same type has a valid two-octet removal form elsewhere.
        let wire = hex::decode("7e004201016300").unwrap();
        let message = Message::decode(&wire).unwrap();
        let Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) = message else {
            panic!("expected REGISTRATION ACCEPT");
        };
        assert!(accept.access_technology_utilization_control.is_none());
        assert!(accept.unknown_ies.iter().any(|ie| ie.iei == 0x63));
    }

    #[test]
    fn message_table_maximum_is_checked_per_occurrence() {
        let wire =
            hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000").unwrap();
        let mut message = Message::decode(&wire).unwrap();
        let Message::Gmm(_, GmmMessage::RegistrationRequest(request)) = &mut message else {
            panic!("expected REGISTRATION REQUEST");
        };
        // 37 valid length-one S-NSSAIs occupy 74 value octets. That fits the
        // type-wide configured-NSSAI maximum, but exceeds Requested NSSAI's
        // message-table maximum of 74 whole octets (72 value octets).
        request.requested_nssai = Some(Nssai::new([1, 1].repeat(37)));
        assert!(request.requested_nssai.as_ref().unwrap().is_well_formed());
        assert!(message.check().iter().any(|finding| {
            finding.severity == crate::common::Severity::Error
                && finding.field == "requested_nssai"
                && finding.message.contains("octets in the message")
        }));
    }

    #[test]
    fn malformed_mandatory_suci_is_rejected() {
        for wire in [
            // Reserved protection-scheme identifier 3.
            "7e00417900090102f839f0ff0301aa",
            // Network-specific SUCI with two at-signs in the NAI.
            "7e004179000b1162616440407265616c6d",
            // Null-scheme MSIN containing non-BCD nibbles.
            "7e00417900090102f839f0ff0000aa",
            // Binary NAS HNPKI 255, reserved by TS 24.501 table 9.11.3.4.1.
            "7e00417900090102f839f0ff01ff21",
        ] {
            assert!(matches!(
                Message::decode(&hex::decode(wire).unwrap()),
                Err(Error::InvalidMandatoryIe { .. })
            ));
        }
    }

    #[test]
    fn malformed_mandatory_registration_result_is_rejected() {
        let wire = hex::decode("7e004200").unwrap();
        assert!(matches!(
            Message::decode(&wire),
            Err(Error::InvalidMandatoryIe { .. })
        ));
    }

    #[test]
    fn sender_validation_rejects_excess_network_feature_support() {
        let wire = hex::decode("7e0042010121050000000000").unwrap();
        let message = Message::decode(&wire).unwrap();
        assert!(message.check().iter().any(|finding| {
            finding.severity == crate::common::Severity::Error
                && finding.field == "fgs_network_feature_support"
        }));
    }

    #[test]
    fn mobile_originated_qos_flow_description_rejects_eps_bearer_identity() {
        let wire = hex::decode("2e0101c9790006012041070150").unwrap();
        let message = Message::decode(&wire).unwrap();
        assert!(message.check().iter().any(|finding| {
            finding.field == "requested_qos_flow_descriptions"
                && finding.severity == crate::common::Severity::Error
        }));
        assert_eq!(message.encode().unwrap(), wire);
    }

    /// A QoS flow description with an error is an error of the procedure,
    /// which the SMF rejects with #84 (TS 24.501 §6.4.2.4), not of the IE.
    #[test]
    fn malformed_qos_flow_description_is_kept_for_the_5gsm_cause() {
        let wire = hex::decode("2e0101c979000701204101020900").unwrap();
        let message = Message::decode(&wire).unwrap();
        let Message::Gsm(_, GsmMessage::PduSessionModificationRequest(request)) = message else {
            panic!("expected PDU SESSION MODIFICATION REQUEST");
        };
        let descriptions = request.requested_qos_flow_descriptions.unwrap();
        assert!(descriptions.descriptions().is_err());
        let [Err(error)] = descriptions.parse_descriptions()[..] else {
            panic!("expected one QoS flow description error");
        };
        assert_eq!(error.qfi, 1);
        assert_eq!(
            error.gsm_cause(),
            crate::nas_5gs::GsmCauseValue::SyntacticalErrorInTheQosOperation
        );
    }

    /// The Authorized QoS rules of a PDU SESSION ESTABLISHMENT ACCEPT are
    /// mandatory, and their errors are handled per rule with #84 or #45
    /// (§6.4.1.3): the message decodes, and each rule reports its own error.
    #[test]
    fn qos_rule_errors_are_left_to_the_5gsm_procedure() {
        let rules = hex::decode(concat!(
            "010006", "31", "310101", "ff09", // default rule, match-all filter 1
            "020009", "23", "310101", "320101", "fe09", // three filters counted, two sent
            "030009", "22", "310101", "310101", "fd09", // filters 1 and 1
            "040007", "21", "31029901", "fc09", // reserved component type 0x99
        ))
        .unwrap();
        let mut wire = hex::decode("2e0501c211").unwrap();
        wire.extend_from_slice(&(rules.len() as u16).to_be_bytes());
        wire.extend_from_slice(&rules);
        wire.extend_from_slice(&hex::decode("06010101010101").unwrap());
        let message = Message::decode(&wire).unwrap();
        let Message::Gsm(_, GsmMessage::PduSessionEstablishmentAccept(accept)) = message else {
            panic!("expected PDU SESSION ESTABLISHMENT ACCEPT");
        };
        let parsed = accept.authorized_qos_rules.parse_rules();
        assert_eq!(parsed.len(), 4);
        assert!(
            parsed[0]
                .as_ref()
                .is_ok_and(|rule| rule.dqr && rule.qfi == Some(9))
        );
        let errors: Vec<_> = parsed[1..]
            .iter()
            .map(|rule| {
                let error = rule.as_ref().unwrap_err();
                (error.rule_id, error.dqr, error.error.gsm_cause())
            })
            .collect();
        assert_eq!(
            errors,
            [
                (
                    2,
                    Some(false),
                    crate::nas_5gs::GsmCauseValue::SyntacticalErrorInTheQosOperation
                ),
                (
                    3,
                    Some(false),
                    crate::nas_5gs::GsmCauseValue::SyntacticalErrorInPacketFilters
                ),
                (
                    4,
                    Some(false),
                    crate::nas_5gs::GsmCauseValue::SyntacticalErrorInPacketFilters
                ),
            ]
        );
        assert!(!accept.authorized_qos_rules.is_well_formed());
    }

    #[test]
    fn legacy_modification_complete_cause_is_receive_only() {
        let wire = hex::decode("2e0101cc591a").unwrap();
        let message = Message::decode(&wire).unwrap();
        assert!(message.check().iter().any(|finding| {
            finding.severity == crate::common::Severity::Error && finding.field == "fgsm_cause"
        }));
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn reserved_service_type_is_receiver_fallback_but_sender_error() {
        let wire = hex::decode("7e004ca1000704000000000000").unwrap();
        let mut message = Message::decode(&wire).unwrap();
        let Message::Gmm(_, GmmMessage::ServiceRequest(request)) = &mut message else {
            panic!("expected SERVICE REQUEST");
        };
        request.service_type.value = 0x0c;
        assert_eq!(request.service_type.service_type().effective().name(), None);
        assert!(message.check().iter().any(|finding| {
            finding.severity == crate::common::Severity::Error && finding.field == "service_type"
        }));
    }

    #[test]
    fn reserved_5gsm_pti_is_encodable_but_rejected_on_receipt() {
        // Negative tests can send PTI 255; a receiver rejects it on decode.
        let header = GsmHeader::new(
            GsmMessageType::PduSessionEstablishmentRequest,
            PduSessionId(1),
            Pti(255),
        );
        let mut buffer = Vec::new();
        header.encode_into(&mut buffer).unwrap();
        assert_eq!(buffer, [0x2e, 1, 255, 193]);
        assert!(GsmHeader::decode(&[0x2e, 1, 255, 193]).is_err());
    }

    #[test]
    fn reserved_5gsm_pdu_session_identity_is_rejected_on_receipt() {
        let wire = hex::decode("2e1001d4").unwrap();
        // TS 24.501 §7.3.2: the network answers a PDU SESSION MODIFICATION
        // or RELEASE REQUEST with a reserved PDU session identity with cause
        // #43, which needs the PTI and the message type.
        assert_eq!(
            Message::decode(&wire),
            Err(Error::ReservedPduSessionIdentity {
                identity: PduSessionId(16),
                pti: Pti(1),
                message_type: 0xd4,
            })
        );
        assert_eq!(
            Message::decode(&hex::decode("2eff05c9").unwrap()),
            Err(Error::ReservedPduSessionIdentity {
                identity: PduSessionId(255),
                pti: Pti(5),
                message_type: 0xc9,
            })
        );

        let message = Message::Gsm(
            GsmHeader::new(
                GsmMessageType::PduSessionReleaseComplete,
                PduSessionId(16),
                Pti(1),
            ),
            GsmMessage::PduSessionReleaseComplete(Box::default()),
        );
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn unknown_ies_re_encode_in_linear_time() {
        // A REGISTRATION COMPLETE padded with 65000 one-octet unknown IEs
        // (TS 24.501 §7.6.1). Re-encoding it, as check() does, must not
        // take time quadratic in the number of IEs.
        let mut wire = vec![0x7e, 0x00, 0x43];
        wire.resize(65003, 0x81);
        let message = Message::decode(&wire).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(message.encode().unwrap(), wire);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "re-encoding took {:?}",
            start.elapsed()
        );
    }

    /// A short message is refused by the first thing that it lacks, also under a
    /// security header.
    #[test]
    fn a_short_message_is_refused_by_what_it_lacks_first() {
        for (octets, refused) in [
            (&[0x00][..], Error::UnknownProtocolDiscriminator(0)),
            (&[0x7e], Error::MessageTooShort),
            (&[0x7e, 0x0f], Error::ReservedSecurityHeaderType(15)),
            (
                &[0x7e, 0x01, 1, 2, 3, 4, 0, 0x00],
                Error::UnknownProtocolDiscriminator(0),
            ),
            (&[0x7e, 0x01, 1, 2, 3, 4, 0, 0x7e], Error::MessageTooShort),
            (
                &[0x7e, 0x01, 1, 2, 3, 4, 0, 0x7e, 0x01],
                Error::DecodingError(
                    "expected the security header type of a plain message, found \
                     IntegrityProtected"
                        .into(),
                ),
            ),
        ] {
            assert_eq!(Message::decode(octets), Err(refused), "{octets:02x?}");
        }
        // A security header is seven octets, and a protected message one more at least
        let header = SecurityHeader::decode(&[0x7e, 0x02, 1, 2, 3, 4, 9]).unwrap();
        assert_eq!(header.sequence_number, 9);
        assert!(is_security_protected(&[
            0x7e, 0x02, 1, 2, 3, 4, 0, 0x7e, 0x00
        ]));
        assert!(!is_security_protected(&[0x7e, 0x02, 1, 2, 3, 4, 0, 0x7e]));
        assert!(!is_security_protected(&[
            0x7e, 0x00, 0x43, 0, 0, 0, 0, 0, 0
        ]));
        assert!(!is_security_protected(&[
            0x2e, 0x02, 1, 2, 3, 4, 0, 0x7e, 0x00
        ]));
        // The PDU session identity 15 is one
        let release = [0x2e, 0x0f, 0x01, 0xd4];
        assert!(Message::decode(&release).is_ok());
    }

    /// A security header type says what a protected message may hold: new keys for
    /// the SECURITY MODE messages alone, and opaque ciphertext for a ciphered one.
    #[test]
    fn a_security_header_type_says_what_its_message_holds() {
        use SecurityHeaderType as Sht;
        let complete = Message::new_5gmm(RegistrationComplete::new());
        let refused = validate_security_protected_inner_message(
            &complete,
            Sht::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext,
        );
        assert!(refused.is_err());
        assert!(
            validate_security_protected_inner_message(&complete, Sht::IntegrityProtected).is_ok()
        );
        let protected = |sht, inner| {
            let header = SecurityHeader {
                extended_protocol_discriminator: EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM,
                security_header_type: sht,
                spare_half_octet: 0,
                message_authentication_code: 0,
                sequence_number: 0,
            };
            Message::SecurityProtected(header, Box::new(inner)).encode()
        };
        let ciphered = Sht::IntegrityProtectedAndCiphered;
        assert_eq!(
            protected(ciphered, Message::Opaque(vec![1].into())),
            Ok(vec![0x7e, 0x02, 0, 0, 0, 0, 0, 1])
        );
        assert!(protected(ciphered, Message::Opaque(Vec::new().into())).is_err());
        assert!(protected(Sht::IntegrityProtected, Message::Opaque(vec![1].into())).is_err());
    }

    /// A CONTROL PLANE SERVICE REQUEST without a small data container has it alone,
    /// whatever else it has.
    #[test]
    fn a_service_request_without_small_data_has_it_alone() {
        let mut request = ControlPlaneServiceRequest::new(
            ControlPlaneServiceType::new(0),
            KeySetIdentifier::new(0),
        );
        request.pdu_session_id = Some(PduSessionIdentity2::new(5));
        assert!(request.ciot_small_data_container_is_exclusive());
    }

    /// A refused message is answered from the plain message under its security header,
    /// and an invalid mandatory IE of a 5GSM request or command by its own answer.
    #[test]
    fn an_invalid_mandatory_ie_is_answered_by_the_message_that_answers_its_message() {
        let invalid = Error::InvalidMandatoryIe {
            ie: &crate::common::IeName {
                message: "X",
                field: "x",
            },
            fault: crate::common::IeFault::Syntax,
            reason: None,
        };
        let answered = |octets: &[u8], direction| {
            Message::answer_to_refused(octets, &invalid, direction)
                .map(|answer| answer.encode().unwrap())
        };
        // PDU SESSION MODIFICATION REQUEST and RELEASE REQUEST: their REJECT, cause #96
        assert_eq!(
            answered(&[0x2e, 0x05, 0x01, 0xc9], Direction::Uplink),
            Some(vec![0x2e, 0x05, 0x01, 0xca, 0x60])
        );
        assert_eq!(
            answered(&[0x2e, 0x05, 0x01, 0xd1], Direction::Uplink),
            Some(vec![0x2e, 0x05, 0x01, 0xd2, 0x60])
        );
        // PDU SESSION RELEASE COMMAND: RELEASE COMPLETE, cause #96
        assert_eq!(
            answered(&[0x2e, 0x05, 0x01, 0xd3], Direction::Downlink),
            Some(vec![0x2e, 0x05, 0x01, 0xd4, 0x59, 0x60])
        );
        // The same request under a security header
        assert_eq!(
            answered(
                &[0x7e, 0x01, 1, 2, 3, 4, 0, 0x2e, 0x05, 0x01, 0xc9],
                Direction::Uplink
            ),
            Some(vec![0x2e, 0x05, 0x01, 0xca, 0x60])
        );
    }

    /// A known IE in `unknown_ies` is a finding. A type 1 IE is found by the
    /// half octet of its IEI.
    #[test]
    fn an_unknown_ie_of_an_iei_of_the_table_is_a_finding() {
        let Message::Gmm(_, GmmMessage::RegistrationAccept(mut accept)) =
            Message::decode(&[0x7e, 0x00, 0x42, 0x01, 0x01]).unwrap()
        else {
            panic!("a REGISTRATION ACCEPT");
        };
        // A MICO indication, of the IEI 0xB-
        accept.unknown_ies.push(0xb1, &[]);
        accept
            .optional_ie_order
            .push(crate::common::Placed::Unknown);
        let findings = accept.ie_order_findings();
        let messages: Vec<&str> = findings
            .iter()
            .map(|finding| finding.message.as_str())
            .collect();
        assert_eq!(
            messages,
            ["IEI 0xb1 was ignored as malformed, repeated, or out of sequence"]
        );
    }

    /// An optional IE longer than a sender writes it is a finding of the message.
    #[test]
    fn an_ie_longer_than_a_sender_writes_it_is_a_finding() {
        // REGISTRATION REQUEST with a 5GMM capability of 14 octets: 13 at most
        let mut octets = hex::decode("7e004101000d0102f8390000000021436587f9").unwrap();
        octets.extend([0x10, 14]);
        octets.extend([0; 14]);
        let request = Message::decode(&octets).unwrap();
        let findings = request.check();
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("expected 1 to 13 octets")),
            "{findings:?}"
        );
    }

    /// An optional IE that is set after decoding is written at its place in the
    /// table, before the decoded IEs of a later place. The message keeps the
    /// order of its other IEs.
    #[test]
    fn an_ie_set_after_decoding_is_written_at_its_place_in_the_table() {
        // PDU SESSION ESTABLISHMENT REQUEST with its SSC mode, then a PDU session type out
        // of sequence, which is ignored
        let decoded = Message::decode_owned(&hex::decode("2e0101c1ffffa191").unwrap()).unwrap();
        let Message::Gsm(header, GsmMessage::PduSessionEstablishmentRequest(mut request)) = decoded
        else {
            panic!("a PDU SESSION ESTABLISHMENT REQUEST");
        };
        request.pdu_session_type = Some(PduSessionType::new(0x02));
        let message = Message::Gsm(header, GsmMessage::PduSessionEstablishmentRequest(request));
        assert_eq!(hex::encode(message.encode().unwrap()), "2e0101c1ffff92a191");
    }

    #[test]
    fn innermost_is_the_message_inside_the_security_envelopes() {
        // A REGISTRATION COMPLETE, plain and integrity protected
        let plain = Message::decode(&[0x7e, 0x00, 0x43]).unwrap();
        assert_eq!(plain.innermost(), &plain);
        let protected = Message::decode(&[0x7e, 0x01, 0, 0, 0, 0, 0, 0x7e, 0x00, 0x43]).unwrap();
        assert_eq!(protected.innermost(), &plain);

        // An envelope in an envelope, which a program can build
        let Message::SecurityProtected(header, _) = &protected else {
            panic!("expected a security protected message");
        };
        let nested = Message::SecurityProtected(header.clone(), Box::new(protected.clone()));
        assert_eq!(nested.innermost(), &plain);

        // A ciphered message: its ciphertext
        let ciphered = Message::decode(&[0x7e, 0x02, 0, 0, 0, 0, 0, 0xaa, 0xbb]).unwrap();
        assert_eq!(
            ciphered.innermost(),
            &Message::Opaque(vec![0xaa, 0xbb].into())
        );
    }
}
