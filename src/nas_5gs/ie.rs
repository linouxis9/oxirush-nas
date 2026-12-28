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

//! The typed contents of the 5GS IEs.
//!
//! The IE types are in `types.rs`, each with its octets in the public field
//! `value`. This module adds methods to read these octets and constructors to
//! write them.
//!
//! ```text
//! Layer 3 — This module: typed enums, accessor methods, builder helpers
//! Layer 2 — messages.rs:  NAS message structs with IEI dispatch
//! Layer 1 — types.rs:     raw TLV/TV/V/LV wire codec
//! ```

use crate::prelude::*;

pub(crate) use crate::common::Plmn;
use crate::common::field_table::field_row;
use crate::common::{Octets, coded, counted, sized, within};
use crate::nas_5gs::*;

/// How an S-NSSAI is made, for the refusal of one that is not.
const S_NSSAI_LENGTHS: &str = "1, 2, 4, 5 or 8 octets";

// ============================================================================
// Core IEs — identity, registration, security, tracking area
// ============================================================================

// ---------------------------------------------------------------------------
// 5GS Mobile Identity (§9.11.3.4)
// ---------------------------------------------------------------------------

// The identities of a 5GS mobile identity are those of oxirush-utils, which the
// OxiRush crates share, in `crate::identity`.
pub(crate) use oxirush_utils::identity::{
    Guti5g, Imei, Imeisv, ImsiSuci, MobileIdentityType5gs, NaiSuci, RoutingIndicator, STmsi5g,
    Suci, SupiType,
};

impl MobileIdentity<'_> {
    /// Returns the type of identity: bits 3 to 1 of the first octet.
    pub fn identity_type(&self) -> Option<MobileIdentityType5gs> {
        Some(MobileIdentityType5gs::of(*self.value.first()?))
    }

    /// Returns the 5G-GUTI (figure 9.11.3.4.1).
    ///
    /// Like a receiver, it ignores the spare and filler bits of the first
    /// octet, and the octets after the eleventh. [`Self::is_well_formed`]
    /// checks them.
    pub fn as_guti(&self) -> Option<Guti5g> {
        let mut octets: [u8; 11] = self.value.get(..11)?.try_into().ok()?;
        (octets[0] & 0x07 == 0x02).then_some(())?;
        octets[0] = 0xf2;
        Guti5g::from_nas_octets(&octets).ok()
    }

    /// Returns the 5G-S-TMSI (figure 9.11.3.4.5).
    ///
    /// Like a receiver, it ignores the spare and filler bits of the first
    /// octet, and the octets after the seventh.
    pub fn as_s_tmsi(&self) -> Option<STmsi5g> {
        let mut octets: [u8; 7] = self.value.get(..7)?.try_into().ok()?;
        (octets[0] & 0x07 == 0x04).then_some(())?;
        octets[0] = 0xf4;
        STmsi5g::from_nas_octets(&octets).ok()
    }

    /// Returns the SUCI (figures 9.11.3.4.3 and 9.11.3.4.4), or `None` if a
    /// part of it is invalid.
    ///
    /// Examples are a routing indicator that is not made of digits, and a public
    /// key identifier that does not match the scheme (TS 23.003 §2.2B).
    ///
    /// Like a receiver, it ignores the spare bits, and reads the SUPI formats 4
    /// to 7 as an IMSI (table 9.11.3.4.1).
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::MobileIdentity;
    /// use oxirush_nas::identity::Suci;
    ///
    /// // The SUCI of a REGISTRATION REQUEST, with the null scheme: its IMSI is
    /// // in clear, and is the SUPI
    /// let identity = MobileIdentity::new(hex::decode("0102f8390000000000000010").unwrap());
    /// let Some(Suci::Imsi(suci)) = identity.as_suci() else { unreachable!() };
    /// assert_eq!(suci.to_string(), "suci-0-208-93-0000-0-0-00000001");
    /// assert_eq!(suci.imsi().unwrap().to_string(), "2089300000001");
    /// ```
    pub fn as_suci(&self) -> Option<Suci> {
        Suci::from_nas_octets_tolerant(&self.value)
            .ok()
            .map(|(suci, _)| suci)
    }

    /// Returns the text of a SUCI in the NAI format, even if it is not a valid
    /// NAI.
    ///
    /// [`Self::as_suci`] returns only a valid one.
    pub fn suci_nai(&self) -> Option<(SupiType, &str)> {
        let supi_type = self.supi_type()?;
        if supi_type == SupiType::Imsi {
            return None;
        }
        let nai = core::str::from_utf8(self.value.get(1..)?).ok()?;
        Some((supi_type, nai))
    }

    /// Returns the IMEI: 15 digits, of the first eight octets.
    pub fn as_imei(&self) -> Option<Imei> {
        (crate::common::of_type(&self.value, 0x03)).then_some(())?;
        Imei::from_nas_octets::<MobileIdentityType5gs>(self.value.get(..8)?).ok()
    }

    /// Returns the IMEISV: 16 digits in the first nine octets.
    ///
    /// It ignores the last half octet, because some UEs send 0000 instead of
    /// 1111 there. [`Self::is_well_formed`] checks it.
    pub fn as_imeisv(&self) -> Option<Imeisv> {
        (crate::common::of_type(&self.value, 0x05)).then_some(())?;
        let octets = self.value.get(..9)?;
        let (imeisv, _) = Imeisv::from_nas_octets_tolerant::<MobileIdentityType5gs>(octets).ok()?;
        Some(imeisv)
    }

    /// Returns the MAC address, or `None` for another type of identity.
    pub fn as_mac_address(&self) -> Option<[u8; 6]> {
        if self.value.len() < 7 || (self.value[0] & 0x07) != 0x06 {
            return None;
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&self.value[1..7]);
        Some(mac)
    }

    /// Returns the MAURI flag of a MAC address: the address cannot be used to
    /// identify the equipment. It returns `None` for another type of identity.
    pub fn mauri(&self) -> Option<bool> {
        if self.value.is_empty() || (self.value[0] & 0x07) != 0x06 {
            return None;
        }
        Some((self.value[0] & 0x08) != 0)
    }

    /// Sets the MAURI bit of a MAC address. It returns an error for another
    /// type of identity.
    pub fn set_mauri(&mut self, mauri: bool) -> core::result::Result<&mut Self, ValueError> {
        if self.value.is_empty() || (self.value[0] & 0x07) != 0x06 {
            let rule = "a MAC address (no other identity has this bit)";
            return Err(ValueError::combination("mauri", rule));
        }
        self.value[0] = 0x06 | if mauri { 0x08 } else { 0x00 };
        Ok(self)
    }

    /// Creates a MAC address, without the MAURI flag (§9.11.3.4).
    pub fn from_mac_address(mac: [u8; 6]) -> Self {
        Self::from_mac_address_with_mauri(mac, false)
    }

    /// Creates a MAC address with its MAURI flag.
    pub fn from_mac_address_with_mauri(mac: [u8; 6], mauri: bool) -> Self {
        let mut value = Vec::with_capacity(7);
        // TS 24.501 §9.11.3.4: spare bits 8-5 = 0000, bit 4 = MAURI, type = 110.
        value.push(0x06 | if mauri { 0x08 } else { 0x00 });
        value.extend_from_slice(&mac);
        Self::new(value)
    }

    /// Returns the EUI-64, or `None` for another type of identity.
    pub fn as_eui64(&self) -> Option<[u8; 8]> {
        if self.value.len() < 9 || (self.value[0] & 0x07) != 0x07 {
            return None;
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&self.value[1..9]);
        Some(id)
    }

    /// Creates an EUI-64 (§9.11.3.4).
    pub fn from_eui64(id: [u8; 8]) -> Self {
        let mut value = Vec::with_capacity(9);
        // TS 24.501 §9.11.3.4: spare bits 8-4 = 00000, type = 111 (EUI-64).
        value.push(0x07);
        value.extend_from_slice(&id);
        Self::new(value)
    }

    /// Returns the type of the SUPI in a SUCI (bits 7 to 5 of the first octet).
    /// The reserved formats 4 to 7 are an IMSI (table 9.11.3.4.1).
    pub fn supi_type(&self) -> Option<SupiType> {
        let first = *self.value.first()?;
        if first & 0x07 != 0x01 {
            return None;
        }
        Some(SupiType::from_nas_format((first >> 4) & 0x07).unwrap_or(SupiType::Imsi))
    }

    /// Returns the 5G-TMSI of a 5G-GUTI or of a 5G-S-TMSI.
    pub fn tmsi(&self) -> Option<u32> {
        match self.identity_type()? {
            MobileIdentityType5gs::Guti => self.as_guti().map(|guti| guti.tmsi()),
            MobileIdentityType5gs::STmsi => self.as_s_tmsi().map(|s_tmsi| s_tmsi.tmsi()),
            _ => None,
        }
    }

    /// Returns the PLMN of a 5G-GUTI, or of a SUCI whose SUPI is an IMSI.
    pub fn plmn(&self) -> Option<Plmn> {
        match self.identity_type()? {
            MobileIdentityType5gs::Suci => match self.as_suci()? {
                Suci::Imsi(suci) => Some(suci.plmn()),
                Suci::Nai(_) => None,
            },
            MobileIdentityType5gs::Guti => crate::common::plmn_at(self.value.get(1..)?),
            _ => None,
        }
    }

    /// Returns the mobile identity of a 5G-GUTI.
    pub fn from_guti(guti: Guti5g) -> Self {
        Self::new(guti.to_nas_octets().to_vec())
    }

    /// Returns the mobile identity of a 5G-S-TMSI.
    pub fn from_s_tmsi(s_tmsi: STmsi5g) -> Self {
        Self::new(s_tmsi.to_nas_octets().to_vec())
    }

    /// Creates the IE from a SUCI.
    ///
    /// It returns an error for a NAI whose SUPI is an IMSI: the IE needs the
    /// PLMN, and the NAI does not contain it (figure 9.11.3.4.3).
    pub fn from_suci(suci: &Suci) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(suci.to_nas_octets()?))
    }

    /// Creates the IE from a SUCI in the NAI format (TS 23.003 §28.7.3). The
    /// type in the NAI gives the SUPI format.
    pub fn from_suci_nai(nai: &str) -> core::result::Result<Self, ValueError> {
        Self::from_suci(&Suci::Nai(nai.parse()?))
    }

    /// Creates an IMEI mobile identity of 15 decimal digits.
    pub fn from_imei(imei: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(
            Imei::new(imei)?.to_nas_octets::<MobileIdentityType5gs>(),
        ))
    }

    /// Creates an IMEI from its first 14 digits: the TAC and the serial number.
    ///
    /// The fifteenth digit is zero, not the Luhn check digit (TS 23.003
    /// §6.2.1).
    pub fn from_imei_tac_snr(tac_snr: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(
            Imei::with_spare_digit(tac_snr)?.to_nas_octets::<MobileIdentityType5gs>(),
        ))
    }

    /// Creates an IMEISV mobile identity of 16 decimal digits.
    pub fn from_imeisv(imeisv: &str) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(
            Imeisv::new(imeisv)?.to_nas_octets::<MobileIdentityType5gs>(),
        ))
    }

    /// Creates the identity of the type "no identity".
    pub fn from_no_identity() -> Self {
        Self::new([0x00])
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "an identity as TS 24.501 §9.11.3.4 codes it: \
                                                  no identity as the octet 00, or a SUCI, \
                                                  5G-GUTI, IMEI, 5G-S-TMSI, IMEISV, MAC address \
                                                  or EUI-64 with the length of its type and \
                                                  spare bits of 1";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        match self.identity_type() {
            Some(MobileIdentityType5gs::NoIdentity) => self.value.as_slice() == [0x00],
            Some(MobileIdentityType5gs::Suci) => match self.supi_type() {
                Some(SupiType::Imsi) => ImsiSuci::from_nas_octets(&self.value).is_ok(),
                Some(_) => NaiSuci::from_nas_octets(&self.value).is_ok(),
                None => false,
            },
            Some(MobileIdentityType5gs::Guti) => Guti5g::from_nas_octets(&self.value).is_ok(),
            Some(MobileIdentityType5gs::Imei) => {
                Imei::from_nas_octets::<MobileIdentityType5gs>(&self.value).is_ok()
            }
            Some(MobileIdentityType5gs::STmsi) => STmsi5g::from_nas_octets(&self.value).is_ok(),
            Some(MobileIdentityType5gs::Imeisv) => {
                Imeisv::from_nas_octets::<MobileIdentityType5gs>(&self.value).is_ok()
            }
            Some(MobileIdentityType5gs::MacAddress) => {
                self.value.len() == 7
                    && self.value[0] & 0xf7 == 0x06
                    && self.as_mac_address().is_some()
            }
            Some(MobileIdentityType5gs::Eui64) => {
                self.value.len() == 9 && self.value[0] == 0x07 && self.as_eui64().is_some()
            }
            _ => false,
        }
    }

    pub(crate) fn receiver_syntax_is_valid(&self) -> bool {
        match self.identity_type() {
            Some(MobileIdentityType5gs::NoIdentity) => !self.value.is_empty(),
            Some(MobileIdentityType5gs::Suci) => {
                Suci::from_nas_octets_tolerant(&self.value).is_ok()
            }
            Some(MobileIdentityType5gs::Guti) => self.as_guti().is_some(),
            Some(MobileIdentityType5gs::Imei) => self.as_imei().is_some(),
            Some(MobileIdentityType5gs::STmsi) => self.as_s_tmsi().is_some(),
            Some(MobileIdentityType5gs::Imeisv) => self.as_imeisv().is_some(),
            Some(MobileIdentityType5gs::MacAddress) => self.as_mac_address().is_some(),
            Some(MobileIdentityType5gs::Eui64) => self.as_eui64().is_some(),
            _ => false,
        }
    }

    /// Why a receiver does not read the identity as one of its type, in the
    /// words of oxirush-utils: "invalid 5g-guti: expected 11 octets, found 10".
    pub(crate) fn receiver_fault(&self) -> Option<String> {
        let value = &self.value[..];
        let first = *value.first()?;
        let first_of = |length: usize| value.get(..length).unwrap_or(value);
        // The identity with the first octet that its type writes, which a
        // receiver reads whatever its spare bits are
        let written = |length: usize, octet: u8| {
            let mut octets = first_of(length).to_vec();
            octets[0] = octet;
            octets
        };
        let fault = match MobileIdentityType5gs::of(first) {
            MobileIdentityType5gs::Suci => match (first >> 4) & 0x07 {
                1..=3 => NaiSuci::from_nas_octets_tolerant(value).err()?.to_string(),
                _ => ImsiSuci::from_nas_octets_tolerant(value).err()?.to_string(),
            },
            MobileIdentityType5gs::Guti => Guti5g::from_nas_octets(&written(11, 0xf2))
                .err()?
                .to_string(),
            MobileIdentityType5gs::STmsi => STmsi5g::from_nas_octets(&written(7, 0xf4))
                .err()?
                .to_string(),
            MobileIdentityType5gs::Imei => {
                Imei::from_nas_octets::<MobileIdentityType5gs>(first_of(8))
                    .err()?
                    .to_string()
            }
            MobileIdentityType5gs::Imeisv => {
                Imeisv::from_nas_octets_tolerant::<MobileIdentityType5gs>(first_of(9))
                    .err()?
                    .to_string()
            }
            MobileIdentityType5gs::MacAddress => {
                sized("mac-address", "octets", value.len(), 7, usize::MAX)
                    .err()?
                    .to_string()
            }
            MobileIdentityType5gs::Eui64 => sized("eui-64", "octets", value.len(), 9, usize::MAX)
                .err()?
                .to_string(),
            _ => return None,
        };
        Some(fault)
    }
}

/// Whether two octets are a routing indicator (TS 24.501 §9.11.3.4): one to
/// four decimal digits, the first in the low half of the first octet, and
/// 1111 in the place of each digit after them.
pub(crate) fn valid_routing_indicator(value: &[u8]) -> bool {
    <[u8; 2]>::try_from(value).is_ok_and(|octets| RoutingIndicator::from_nas_octets(octets).is_ok())
}

// ---------------------------------------------------------------------------
// NAS Security Algorithms (§9.11.3.34)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// 5G NAS ciphering algorithm (TS 33.501 &sect;5.5).
    pub(crate) enum CipheringAlgorithm "" bits 8 {
        0x00 NEA0 "nea0" tree "nea0",
        0x01 NEA1 "nea1" tree "nea1",
        0x02 NEA2 "nea2" tree "nea2",
        0x03 NEA3 "nea3" tree "nea3",
        0x04 NEA4 "nea4" tree "nea4",
        0x05 NEA5 "nea5" tree "nea5",
        0x06 NEA6 "nea6" tree "nea6",
        0x07 NEA7 "nea7" tree "nea7",
    }
}
crate::common::enums::values_readable!(CipheringAlgorithm);

oxirush_utils::named_values! {
    /// 5G NAS integrity algorithm (TS 33.501 &sect;5.5).
    pub(crate) enum IntegrityAlgorithm "" bits 8 {
        0x00 NIA0 "nia0" tree "nia0",
        0x01 NIA1 "nia1" tree "nia1",
        0x02 NIA2 "nia2" tree "nia2",
        0x03 NIA3 "nia3" tree "nia3",
        0x04 NIA4 "nia4" tree "nia4",
        0x05 NIA5 "nia5" tree "nia5",
        0x06 NIA6 "nia6" tree "nia6",
        0x07 NIA7 "nia7" tree "nia7",
    }
}
crate::common::enums::values_readable!(IntegrityAlgorithm);

crate::common::ts24301::nas_security_algorithms_ie!(SecurityAlgorithms, 0x0f);

impl N1ModeToS1ModeNasTransparentContainer {
    /// Returns the sequence number (octet 2 of table 9.11.2.7.1).
    pub fn sequence_number(&self) -> u8 {
        self.value
    }

    /// Sets the sequence number.
    pub fn set_sequence_number(&mut self, sequence_number: u8) -> &mut Self {
        self.value = sequence_number;
        self
    }

    /// Creates the IE from a sequence number.
    pub fn from_sequence_number(sequence_number: u8) -> Self {
        Self::new(sequence_number)
    }
}

// ---------------------------------------------------------------------------
// 5GS Registration Type (§9.11.3.7)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The type of a registration (§9.11.3.7).
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::{RegistrationType, RegistrationTypeValue};
    ///
    /// // The table has no registration type 0. A receiver reads it as an initial
    /// // registration
    /// let received = RegistrationType::new(0x08).registration_type();
    /// assert_eq!(received, RegistrationTypeValue::Other(0));
    /// assert_eq!(received.effective(), RegistrationTypeValue::InitialRegistration);
    ///
    /// // 8 does not fit into the three bits of the field
    /// let mut kind = RegistrationType::new(0x08);
    /// let refused = kind.set_registration_type(RegistrationTypeValue::Other(8)).unwrap_err();
    /// assert_eq!(
    ///     refused.to_string(),
    ///     "invalid 5GS registration type value: expected at most 7, found 8"
    /// );
    /// assert_eq!(kind.value, 0x08);
    /// ```
    pub enum RegistrationTypeValue "TS 24.501 Table 9.11.3.7.1" bits 3 others as 1 {
        1 InitialRegistration "initial registration" tree "initial-registration",
        2 MobilityRegistrationUpdating "mobility registration updating" tree "mobility-registration-updating",
        3 PeriodicRegistrationUpdating "periodic registration updating" tree "periodic-registration-updating",
        4 EmergencyRegistration "emergency registration" tree "emergency-registration",
        5 SnpnOnboardingRegistration "SNPN onboarding registration" tree "snpn-onboarding-registration",
        6 DisasterRoamingMobilityRegistrationUpdating "disaster roaming mobility registration updating" tree "disaster-roaming-mobility-registration-updating",
        7 DisasterRoamingInitialRegistration "disaster roaming initial registration" tree "disaster-roaming-initial-registration",
    }
}
crate::common::enums::values_readable!(RegistrationTypeValue);

impl Default for RegistrationType {
    /// An initial registration, without a follow-on request.
    fn default() -> Self {
        Self::new(RegistrationTypeValue::InitialRegistration.value())
    }
}

impl RegistrationType {
    /// Creates the IE from a registration type, without a follow-on request.
    pub fn from_registration_type(
        reg_type: RegistrationTypeValue,
    ) -> core::result::Result<Self, ValueError> {
        coded("registration-type", reg_type, 3).map(Self::new)
    }
}

// The value is the half octet of a type 1 IE: octet 1, bits 4 to 1.
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl RegistrationType (value) "9.11.3.7" octets 1 {
        registration_type "5GS registration type value": 0 1 3 as RegistrationTypeValue,
        follow_on_request "FOR": 0 4 1,
    }
}
crate::common::field_table::table_ie!(RegistrationType, octet, 1..=1, receives 1);

// ---------------------------------------------------------------------------
// NAS Key Set Identifier (§9.11.3.32)
// ---------------------------------------------------------------------------

pub use crate::common::ts24301::NAS_KSI_NO_KEY_AVAILABLE;

impl Default for KeySetIdentifier {
    /// No key is available, and the security context is native.
    fn default() -> Self {
        Self::new(NAS_KSI_NO_KEY_AVAILABLE)
    }
}

crate::common::ts24301::key_set_identifier_ie!(KeySetIdentifier, builders);
pub use crate::common::ts24301::KeySetIdentifierValue;

// ---------------------------------------------------------------------------
// 5GS Identity Type (§9.11.3.3)
// ---------------------------------------------------------------------------

impl IdentityType {
    /// Returns the type of the requested identity (bits 3 to 1). A UE reads an
    /// unused value as SUCI (§9.11.3.3).
    pub fn identity_type(&self) -> Option<MobileIdentityType5gs> {
        match self.value & 0x07 {
            0x00 => Some(MobileIdentityType5gs::Suci),
            value => MobileIdentityType5gs::try_from(value).ok(),
        }
    }

    /// Returns the type of the requested identity, or `None` for an unused
    /// value. [`Self::identity_type`] reads such a value as a UE does.
    pub fn identity_type_strict(&self) -> Option<MobileIdentityType5gs> {
        match self.value & 0x07 {
            0x00 => None,
            value => MobileIdentityType5gs::try_from(value).ok(),
        }
    }

    /// Sets the type of the requested identity. "No identity" is an error.
    pub fn set_identity_type(
        &mut self,
        identity_type: MobileIdentityType5gs,
    ) -> core::result::Result<&mut Self, ValueError> {
        self.value = (self.value & !0x07) | Self::requested(identity_type)?;
        Ok(self)
    }

    /// Creates the IE from the type of the requested identity. "No identity" is
    /// an error.
    pub fn from_identity_type(t: MobileIdentityType5gs) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(Self::requested(t)?))
    }

    /// The code of an identity type that an identity is asked for by.
    fn requested(identity_type: MobileIdentityType5gs) -> core::result::Result<u8, ValueError> {
        match identity_type {
            MobileIdentityType5gs::NoIdentity => {
                let rule = "a type other than `no-identity`";
                Err(ValueError::combination("type-of-identity", rule))
            }
            asked => Ok(asked as u8),
        }
    }
}

// ============================================================================
// Cause codes, timers, payload containers
// ============================================================================

// ---------------------------------------------------------------------------
// 5GMM Cause (§9.11.3.2, Table 9.11.3.2.1)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The causes of the 5GMM messages (table 9.11.3.2.1).
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::GmmCauseValue;
    ///
    /// assert_eq!(GmmCauseValue::named(22), Some(GmmCauseValue::Congestion));
    /// assert_eq!(u8::from(GmmCauseValue::Congestion), 22);
    /// assert_eq!(GmmCauseValue::Congestion.name(), Some("Congestion"));
    /// ```
    pub enum GmmCauseValue "TS 24.501 Table 9.11.3.2.1" bits 8 others as 111 {
        3 IllegalUe "Illegal UE" tree "illegal-ue",
        5 PeiNotAccepted "PEI not accepted" tree "pei-not-accepted",
        6 IllegalMe "Illegal ME" tree "illegal-me",
        7 FiveGsServicesNotAllowed "5GS services not allowed" tree "5gs-services-not-allowed",
        9 UeIdentityCannotBeDerivedByTheNetwork "UE identity cannot be derived by the network" tree "ue-identity-cannot-be-derived-by-the-network",
        10 ImplicitlyDeregistered "Implicitly de-registered" tree "implicitly-deregistered",
        11 PlmnNotAllowed "PLMN not allowed" tree "plmn-not-allowed",
        12 TrackingAreaNotAllowed "Tracking area not allowed" tree "tracking-area-not-allowed",
        13 RoamingNotAllowedInThisTrackingArea "Roaming not allowed in this tracking area" tree "roaming-not-allowed-in-this-tracking-area",
        15 NoSuitableCellsInTrackingArea "No suitable cells in tracking area" tree "no-suitable-cells-in-tracking-area",
        20 MacFailure "MAC failure" tree "mac-failure",
        21 SynchFailure "Synch failure" tree "synch-failure",
        22 Congestion "Congestion" tree "congestion",
        23 UeSecurityCapabilitiesMismatch "UE security capabilities mismatch" tree "ue-security-capabilities-mismatch",
        24 SecurityModeRejectedUnspecified "Security mode rejected, unspecified" tree "security-mode-rejected-unspecified",
        26 NonFiveGAuthenticationUnacceptable "Non-5G authentication unacceptable" tree "non-5g-authentication-unacceptable",
        27 N1ModeNotAllowed "N1 mode not allowed" tree "n1-mode-not-allowed",
        28 RestrictedServiceArea "Restricted service area" tree "restricted-service-area",
        31 RedirectionToEpcRequired "Redirection to EPC required" tree "redirection-to-epc-required",
        36 IabNodeOperationNotAuthorized "IAB-node operation not authorized" tree "iab-node-operation-not-authorized",
        43 LadnNotAvailable "LADN not available" tree "ladn-not-available",
        62 NoNetworkSlicesAvailable "No network slices available" tree "no-network-slices-available",
        65 MaximumNumberOfPduSessionsReached "Maximum number of PDU sessions reached" tree "maximum-number-of-pdu-sessions-reached",
        67 InsufficientResourcesForSpecificSliceAndDnn "Insufficient resources for specific slice and DNN" tree "insufficient-resources-for-specific-slice-and-dnn",
        69 InsufficientResourcesForSpecificSlice "Insufficient resources for specific slice" tree "insufficient-resources-for-specific-slice",
        71 NgKsiAlreadyInUse "ngKSI already in use" tree "ng-ksi-already-in-use",
        72 Non3GppAccessToFiveGcnNotAllowed "Non-3GPP access to 5GCN not allowed" tree "non-3gpp-access-to-5gcn-not-allowed",
        73 ServingNetworkNotAuthorized "Serving network not authorized" tree "serving-network-not-authorized",
        74 TemporarilyNotAuthorizedForThisSnpn "Temporarily not authorized for this SNPN" tree "temporarily-not-authorized-for-this-snpn",
        75 PermanentlyNotAuthorizedForThisSnpn "Permanently not authorized for this SNPN" tree "permanently-not-authorized-for-this-snpn",
        76 NotAuthorizedForThisCagOrAuthorizedForCagCellsOnly "Not authorized for this CAG or authorized for CAG cells only" tree "not-authorized-for-this-cag-or-authorized-for-cag-cells-only",
        77 WirelineAccessAreaNotAllowed "Wireline access area not allowed" tree "wireline-access-area-not-allowed",
        78 PlmnNotAllowedToOperateAtThePresentUeLocation "PLMN not allowed to operate at the present UE location" tree "plmn-not-allowed-to-operate-at-the-present-ue-location",
        79 UasServicesNotAllowed "UAS services not allowed" tree "uas-services-not-allowed",
        80 DisasterRoamingForTheDeterminedPlmnWithDisasterConditionNotAllowed "Disaster roaming for the determined PLMN with disaster condition not allowed" tree "disaster-roaming-for-the-determined-plmn-with-disaster-condition-not-allowed",
        81 SelectedN3iwfIsNotCompatibleWithTheAllowedNssai "Selected N3IWF is not compatible with the allowed NSSAI" tree "selected-n3iwf-is-not-compatible-with-the-allowed-nssai",
        82 SelectedTngfIsNotCompatibleWithTheAllowedNssai "Selected TNGF is not compatible with the allowed NSSAI" tree "selected-tngf-is-not-compatible-with-the-allowed-nssai",
        90 PayloadWasNotForwarded "Payload was not forwarded" tree "payload-was-not-forwarded",
        91 DnnNotSupportedOrNotSubscribedInTheSlice "DNN not supported or not subscribed in the slice" tree "dnn-not-supported-or-not-subscribed-in-the-slice",
        92 InsufficientUserPlaneResourcesForThePduSession "Insufficient user-plane resources for the PDU session" tree "insufficient-user-plane-resources-for-the-pdu-session",
        93 OnboardingServicesTerminated "Onboarding services terminated" tree "onboarding-services-terminated",
        94 UserPlanePositioningNotAuthorized "User plane positioning not authorized" tree "user-plane-positioning-not-authorized",
        95 SemanticallyIncorrectMessage "Semantically incorrect message" tree "semantically-incorrect-message",
        96 InvalidMandatoryInformation "Invalid mandatory information" tree "invalid-mandatory-information",
        97 MessageTypeNonExistentOrNotImplemented "Message type non-existent or not implemented" tree "message-type-non-existent-or-not-implemented",
        98 MessageTypeNotCompatibleWithTheProtocolState "Message type not compatible with the protocol state" tree "message-type-not-compatible-with-the-protocol-state",
        99 InformationElementNonExistentOrNotImplemented "Information element non-existent or not implemented" tree "information-element-non-existent-or-not-implemented",
        100 ConditionalIeError "Conditional IE error" tree "conditional-ie-error",
        101 MessageNotCompatibleWithTheProtocolState "Message not compatible with the protocol state" tree "message-not-compatible-with-the-protocol-state",
        111 ProtocolErrorUnspecified "Protocol error, unspecified" tree "protocol-error-unspecified",
    }
}
crate::common::enums::values_readable!(GmmCauseValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl GmmCause (value) "" octets 1 {
        cause "CAUSE": 0 1 8 as GmmCauseValue,
    }
}
crate::common::field_table::table_ie!(GmmCause, octet, 1..=1, receives 1, code);

impl GmmCause {
    /// Returns the cause that a receiver reads: it treats an unknown code as
    /// #111 (table 9.11.3.2.1).
    pub fn cause_received(&self) -> GmmCauseValue {
        GmmCauseValue::from_value(self.value).effective()
    }

    /// Returns the name of the cause, or its code in hexadecimal if the code
    /// has no name.
    pub fn description(&self) -> String {
        match self.cause().name() {
            Some(name) => name.to_string(),
            None => format!("Unknown 5GMM cause 0x{:02x}", self.value),
        }
    }

    /// Creates the IE from a cause.
    pub fn from_cause(cause: GmmCauseValue) -> Self {
        Self::new(u8::from(cause))
    }
}

// ---------------------------------------------------------------------------
// 5GSM Cause (§9.11.4.2, Table 9.11.4.2.1)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The causes of the 5GSM messages (table 9.11.4.2.1).
    pub enum GsmCauseValue "TS 24.501 Table 9.11.4.2.1" bits 8 {
        0x08 OperatorDeterminedBarring "Operator determined barring" tree "operator-determined-barring",
        0x1A InsufficientResources "Insufficient resources" tree "insufficient-resources",
        0x1B MissingOrUnknownDnn "Missing or unknown DNN" tree "missing-or-unknown-dnn",
        0x1C UnknownPduSessionType "Unknown PDU session type" tree "unknown-pdu-session-type",
        0x1D UserAuthenticationOrAuthorizationFailed "User authentication or authorization failed" tree "user-authentication-or-authorization-failed",
        0x1F RequestRejectedUnspecified "Request rejected, unspecified" tree "request-rejected-unspecified",
        0x20 ServiceOptionNotSupported "Service option not supported" tree "service-option-not-supported",
        0x21 RequestedServiceOptionNotSubscribed "Requested service option not subscribed" tree "requested-service-option-not-subscribed",
        0x23 PtiAlreadyInUse "PTI already in use" tree "pti-already-in-use",
        0x24 RegularDeactivation "Regular deactivation" tree "regular-deactivation",
        0x25 FiveGsQosNotAccepted "5GS QoS not accepted" tree "5gs-qos-not-accepted",
        0x26 NetworkFailure "Network failure" tree "network-failure",
        0x27 ReactivationRequested "Reactivation requested" tree "reactivation-requested",
        0x29 SemanticErrorInTheTftOperation "Semantic error in the TFT operation" tree "semantic-error-in-the-tft-operation",
        0x2A SyntacticalErrorInTheTftOperation "Syntactical error in the TFT operation" tree "syntactical-error-in-the-tft-operation",
        0x2B InvalidPduSessionIdentity "Invalid PDU session identity" tree "invalid-pdu-session-identity",
        0x2C SemanticErrorsInPacketFilters "Semantic errors in packet filter(s)" tree "semantic-errors-in-packet-filters",
        0x2D SyntacticalErrorInPacketFilters "Syntactical error in packet filter(s)" tree "syntactical-error-in-packet-filters",
        0x2E OutOfLadnServiceArea "Out of LADN service area" tree "out-of-ladn-service-area",
        0x2F PtiMismatch "PTI mismatch" tree "pti-mismatch",
        0x32 PduSessionTypeIpv4OnlyAllowed "PDU session type IPv4 only allowed" tree "pdu-session-type-ipv4-only-allowed",
        0x33 PduSessionTypeIpv6OnlyAllowed "PDU session type IPv6 only allowed" tree "pdu-session-type-ipv6-only-allowed",
        0x36 PduSessionDoesNotExist "PDU session does not exist" tree "pdu-session-does-not-exist",
        0x39 PduSessionTypeIpv4v6OnlyAllowed "PDU session type IPv4v6 only allowed" tree "pdu-session-type-ipv4v6-only-allowed",
        0x3A PduSessionTypeUnstructuredOnlyAllowed "PDU session type Unstructured only allowed" tree "pdu-session-type-unstructured-only-allowed",
        0x3B Unsupported5QiValue "Unsupported 5QI value" tree "unsupported5-qi-value",
        0x3D PduSessionTypeEthernetOnlyAllowed "PDU session type Ethernet only allowed" tree "pdu-session-type-ethernet-only-allowed",
        0x43 InsufficientResourcesForSpecificSliceAndDnn "Insufficient resources for specific slice and DNN" tree "insufficient-resources-for-specific-slice-and-dnn",
        0x44 NotSupportedSscMode "Not supported SSC mode" tree "not-supported-ssc-mode",
        0x45 InsufficientResourcesForSpecificSlice "Insufficient resources for specific slice" tree "insufficient-resources-for-specific-slice",
        0x46 MissingOrUnknownDnnInASlice "Missing or unknown DNN in a slice" tree "missing-or-unknown-dnn-in-a-slice",
        0x51 InvalidPtiValue "Invalid PTI value" tree "invalid-pti-value",
        0x52 MaximumDataRatePerUeForUserPlaneIntegrityProtectionIsTooLow "Maximum data rate per UE for user-plane integrity protection is too low" tree "maximum-data-rate-per-ue-for-user-plane-integrity-protection-is-too-low",
        0x53 SemanticErrorInTheQosOperation "Semantic error in the QoS operation" tree "semantic-error-in-the-qos-operation",
        0x54 SyntacticalErrorInTheQosOperation "Syntactical error in the QoS operation" tree "syntactical-error-in-the-qos-operation",
        0x55 InvalidMappedEpsBearerIdentity "Invalid mapped EPS bearer identity" tree "invalid-mapped-eps-bearer-identity",
        0x56 UasServicesNotAllowed "UAS services not allowed" tree "uas-services-not-allowed",
        0x57 QosDifferentiationForNon3GppDeviceIdentifiersNotAvailable "QoS differentiation for non-3GPP device identifier(s) not available" tree "qos-differentiation-for-non-3gpp-device-identifiers-not-available",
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
crate::common::enums::values_readable!(GsmCauseValue);

impl GsmCauseValue {
    /// Returns the cause that a UE reads: it treats an unknown code as #31
    /// (§9.11.4.2).
    pub fn from_u8_for_ue(v: u8) -> Self {
        Self::named(v).unwrap_or(Self::RequestRejectedUnspecified)
    }

    /// Returns the cause that the network reads: it treats an unknown code as
    /// #111 (§9.11.4.2).
    pub fn from_u8_for_network(v: u8) -> Self {
        Self::named(v).unwrap_or(Self::ProtocolErrorUnspecified)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl GsmCause (value) "" octets 1 {
        cause "CAUSE": 0 1 8 as GsmCauseValue,
    }
}
crate::common::field_table::table_ie!(GsmCause, octet, 1..=1, receives 1, code);

impl GsmCause {
    /// Returns the cause that a UE reads (§9.11.4.2).
    pub fn cause_for_ue(&self) -> GsmCauseValue {
        GsmCauseValue::from_u8_for_ue(self.value)
    }

    /// Returns the cause that the network reads (§9.11.4.2).
    pub fn cause_for_network(&self) -> GsmCauseValue {
        GsmCauseValue::from_u8_for_network(self.value)
    }

    /// Returns the name of the cause.
    pub fn description(&self) -> String {
        match self.cause().name() {
            Some(name) => name.to_string(),
            None => format!("Unknown 5GSM cause 0x{:02x}", self.value),
        }
    }

    /// Creates the IE from a cause.
    pub fn from_cause(cause: GsmCauseValue) -> Self {
        Self::new(u8::from(cause))
    }
}

// ---------------------------------------------------------------------------
// GPRS timer, GPRS timer 2 and GPRS timer 3 (§9.11.2.3 to §9.11.2.5)
// ---------------------------------------------------------------------------

pub use crate::common::ts24008::{GprsTimer3Unit, GprsTimerUnit, GprsTimerValue};
pub use crate::common::ts24301::PreferredCiotBehavior;

impl T3512Value<'_> {
    /// Returns the unit and the value. It ignores octets after the first.
    pub fn timer(&self) -> Option<(GprsTimer3Unit, u8)> {
        let octet = *self.value.first()?;
        Some((
            GprsTimer3Unit::from_value(octet >> 5).effective(),
            octet & 0x1f,
        ))
    }

    /// Returns the unit.
    pub fn unit(&self) -> Option<GprsTimer3Unit> {
        self.timer().map(|(unit, _)| unit)
    }

    /// Returns the number of units, 0 to 31.
    pub fn timer_value(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x1f)
    }

    /// Returns the value for a UE.
    ///
    /// A zero value deactivates the timer (§5.3.7). The unit 110 is 320 hours
    /// if the message is integrity protected, and 1 hour if it is not (TS
    /// 24.008 table 10.5.163a NOTE 1).
    pub fn value_for_ue(&self, integrity_protected: bool) -> Option<GprsTimerValue> {
        let (unit, value) = self.timer()?;
        Some(match unit {
            GprsTimer3Unit::Deactivated => GprsTimerValue::Deactivated,
            _ if value == 0 => GprsTimerValue::Deactivated,
            GprsTimer3Unit::ThreeHundredTwentyHours if !integrity_protected => {
                GprsTimerValue::Seconds(3_600 * u64::from(value))
            }
            unit => GprsTimerValue::Seconds(unit.seconds_multiplier() * u64::from(value)),
        })
    }

    /// Returns the value of a requested T3512 for the network. The unit 110 is
    /// 1 hour (TS 24.008 table 10.5.163a NOTE 1).
    pub fn value_for_network(&self) -> Option<GprsTimerValue> {
        let (unit, value) = self.timer()?;
        Some(match unit {
            GprsTimer3Unit::Deactivated => GprsTimerValue::Deactivated,
            GprsTimer3Unit::ThreeHundredTwentyHours => {
                GprsTimerValue::Seconds(3_600 * u64::from(value))
            }
            unit => GprsTimerValue::Seconds(unit.seconds_multiplier() * u64::from(value)),
        })
    }

    /// Returns the value of T3512 in a REGISTRATION ACCEPT, which is always
    /// integrity protected.
    pub fn value(&self) -> Option<GprsTimerValue> {
        self.value_for_ue(true)
    }

    /// Returns the seconds of T3512 in a REGISTRATION ACCEPT, or `None` if the
    /// timer is deactivated or missing.
    ///
    /// Use [`Self::to_seconds_with_integrity`] for a message without integrity
    /// protection.
    pub fn to_seconds(&self) -> Option<u64> {
        self.to_seconds_with_integrity(true)
    }

    /// Returns the seconds for a UE, or `None` if the timer is deactivated or
    /// missing.
    pub fn to_seconds_with_integrity(&self, integrity_protected: bool) -> Option<u64> {
        match self.value_for_ue(integrity_protected)? {
            GprsTimerValue::Seconds(seconds) => Some(seconds),
            GprsTimerValue::Deactivated => None,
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

    /// Creates the smallest exact encoding of a duration, of 320 hours too.
    pub fn from_seconds(seconds: u64) -> core::result::Result<Self, ValueError> {
        let long = GprsTimer3Unit::ThreeHundredTwentyHours;
        match crate::common::ts24008::gprs_timer3_octet_from_seconds("seconds", seconds) {
            Ok(octet) => Ok(Self::new([octet])),
            Err(_)
                if seconds.is_multiple_of(long.seconds_multiplier())
                    && seconds / long.seconds_multiplier() <= 31 =>
            {
                Self::from_unit_value(long, (seconds / long.seconds_multiplier()) as u8)
            }
            Err(error) => Err(error),
        }
    }

    /// Creates a deactivated timer.
    pub fn deactivated() -> Self {
        Self::new([(u8::from(GprsTimer3Unit::Deactivated)) << 5])
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "exactly one value octet, of any unit";
    /// Returns whether a sender may send this value: one value octet, with any
    /// unit.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 1
    }
}

// ---------------------------------------------------------------------------
// Payload Container Type (§9.11.3.40)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// What a payload container carries.
    pub enum PayloadContainerKind "TS 24.501 Table 9.11.3.40.1" bits 4 {
        0x01 N1SmInformation "N1 SM information" tree "n1-sm-information",
        0x02 Sms "SMS" tree "sms",
        0x03 LtePp "LTE positioning protocol" tree "lte-pp",
        0x04 SorTransparentContainer "SOR transparent container" tree "sor-transparent-container",
        0x05 UePolicy "UE policy" tree "ue-policy",
        0x06 UeParametersUpdate "UE parameters update" tree "ue-parameters-update",
        0x07 LocationServices "location services" tree "location-services",
        0x08 CIoT "CIoT user data" tree "ciot",
        0x09 ServiceLevelAaContainer "service-level-AA container" tree "service-level-aa-container",
        0x0A EventNotification "event notification" tree "event-notification",
        0x0B UppCmiContainer "UPP-CMI container" tree "upp-cmi-container",
        0x0C SlppMessageContainer "SLPP message container" tree "slpp-message-container",
        0x0F MultiplePayloads "multiple payloads" tree "multiple-payloads",
    }
}
crate::common::enums::values_readable!(PayloadContainerKind);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl PayloadContainerType (value) "" octets 1 {
        kind "KIND": 0 1 4 as PayloadContainerKind,
    }
}
crate::common::field_table::table_ie!(PayloadContainerType, octet, 1..=1, receives 1, code);

impl PayloadContainerType {
    /// Returns whether the container carries N1 SM information, that is a 5GSM
    /// message.
    pub fn is_n1_sm(&self) -> bool {
        (self.value & 0x0F) == 0x01
    }

    /// Creates the IE from the kind of the payload.
    pub fn from_kind(kind: PayloadContainerKind) -> core::result::Result<Self, ValueError> {
        coded("kind", kind, 4).map(Self::new)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "a defined payload container type, bits 8 to 5 clear";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        self.value & 0xF0 == 0 && self.kind().name().is_some()
    }
}

// ---------------------------------------------------------------------------
// PDU Session Type (§9.11.4.11)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The type of a PDU session (§9.11.4.11).
    pub enum PduSessionTypeValue "TS 24.501 §9.11.4.11" bits 3 read [0x00 ..= 0x00 as 0x03, 0x06 ..= 0x06 as 0x03] {
        0x01 Ipv4 "IPv4" tree "ipv4",
        0x02 Ipv6 "IPv6" tree "ipv6",
        0x03 Ipv4v6 "IPv4v6" tree "ipv4v6",
        0x04 Unstructured "unstructured" tree "unstructured",
        0x05 Ethernet "ethernet" tree "ethernet",
    }
}
crate::common::enums::values_readable!(PduSessionTypeValue);

impl PduSessionTypeValue {
    /// Returns the name that the service based interfaces use (TS 29.502), or
    /// `None` if the value has no name.
    pub fn sbi_str(&self) -> Option<&'static str> {
        match self {
            Self::Ipv4 => Some("IPV4"),
            Self::Ipv6 => Some("IPV6"),
            Self::Ipv4v6 => Some("IPV4V6"),
            Self::Unstructured => Some("UNSTRUCTURED"),
            Self::Ethernet => Some("ETHERNET"),
            Self::Other(_) => None,
        }
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl PduSessionType (value) "" octets 1 {
        session_type "SESSION-TYPE": 0 1 3 as PduSessionTypeValue,
    }
}
crate::common::field_table::table_ie!(PduSessionType, octet, 1..=1, receives 1, code);

impl PduSessionType {
    /// Creates the IE from the type of a PDU session.
    pub fn from_session_type(st: PduSessionTypeValue) -> core::result::Result<Self, ValueError> {
        coded("session-type", st, 3).map(Self::new)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "a defined PDU session type, bit 4 clear";
    /// Returns whether a sender may send this value: a defined type, and zero
    /// spare bits.
    pub fn is_well_formed(&self) -> bool {
        self.value & !0x07 == 0 && PduSessionTypeValue::named(self.value & 0x07).is_some()
    }
}

// ---------------------------------------------------------------------------
// Access Type (§9.11.2.1A)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The access that a message is about (§9.11.2.1A).
    pub enum AccessTypeValue "TS 24.501 §9.11.2.1A" bits 2 {
        0x01 ThreeGppAccess "3GPP access" tree "3gpp-access",
        0x02 Non3GppAccess "non-3GPP access" tree "non-3gpp-access",
    }
}
crate::common::enums::values_readable!(AccessTypeValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AccessType (value) "" octets 1 {
        access_type "ACCESS-TYPE": 0 1 2 as AccessTypeValue,
    }
}
crate::common::field_table::table_ie!(AccessType, octet, 1..=1, receives 1, code);

impl AccessType {
    /// Creates the IE from an access type.
    pub fn from_access_type(at: AccessTypeValue) -> core::result::Result<Self, ValueError> {
        coded("access-type", at, 2).map(Self::new)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "3GPP access or non-3GPP access, bits 4 and 3 clear";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        self.value & !0x03 == 0 && self.access_type().name().is_some()
    }
}

// ---------------------------------------------------------------------------
// Request Type (§9.11.3.47)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// Why the UE asks for a PDU session (§9.11.3.47).
    pub enum RequestTypeValue "TS 24.501 §9.11.3.47" bits 3 read [0x00 ..= 0x00 as 0x01] {
        0x01 InitialRequest "initial request" tree "initial-request",
        0x02 ExistingPduSession "existing PDU session" tree "existing-pdu-session",
        0x03 InitialEmergencyRequest "initial emergency request" tree "initial-emergency-request",
        0x04 ExistingEmergencyPduSession "existing emergency PDU session" tree "existing-emergency-pdu-session",
        0x05 ModificationRequest "modification request" tree "modification-request",
        0x06 MaPduRequest "MA PDU request" tree "ma-pdu-request",
    }
}
crate::common::enums::values_readable!(RequestTypeValue);

// ---------------------------------------------------------------------------
// SSC Mode (§9.11.4.16)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The session and service continuity (SSC) mode of a PDU session
    /// (§9.11.4.16).
    pub enum SscModeValue "TS 24.501 §9.11.4.16" bits 3 read [0x04 ..= 0x04 as 0x01, 0x05 ..= 0x05 as 0x02, 0x06 ..= 0x06 as 0x03] {
        0x01 Ssc1 "SSC mode 1" tree "ssc1",
        0x02 Ssc2 "SSC mode 2" tree "ssc2",
        0x03 Ssc3 "SSC mode 3" tree "ssc3",
    }
}
crate::common::enums::values_readable!(SscModeValue);

// ---------------------------------------------------------------------------
// NSSAI Inclusion Mode (§9.11.3.37A)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The NSSAI inclusion mode (§9.11.3.37A): in which access stratum messages
    /// the UE sends its NSSAI.
    pub enum NssaiInclusionModeValue "TS 24.501 §9.11.3.37A" bits 2 others as 0x03 {
        0x00 A "mode A" tree "a",
        0x01 B "mode B" tree "b",
        0x02 C "mode C" tree "c",
        0x03 D "mode D" tree "d",
    }
}
crate::common::enums::values_readable!(NssaiInclusionModeValue);

// ---------------------------------------------------------------------------
// 5GS Registration Result (§9.11.3.6)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The access that a UE is registered for (§9.11.3.6).
    pub enum RegistrationResultValue "TS 24.501 §9.11.3.6" bits 3 read [0x00 ..= 0x00 as 0x01, 0x04 ..= 0x06 as 0x01] {
        0x01 ThreeGppAccess "3GPP access" tree "3gpp-access",
        0x02 Non3GppAccess "non-3GPP access" tree "non-3gpp-access",
        0x03 ThreeGppAccessAndNon3GppAccess "3GPP access and non-3GPP access" tree "3gpp-access-and-non-3gpp-access",
    }
}
crate::common::enums::values_readable!(RegistrationResultValue);

// ---------------------------------------------------------------------------
// Daylight Saving Time (§9.11.3.19)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Integrity Protection Maximum Data Rate (§9.11.4.7)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The maximum data rate for integrity protection (§9.11.4.7).
    pub enum MaxDataRate "TS 24.501 §9.11.4.7" bits 8 others as 0x00 {
        0x00 Kbps64 "64 kbps" tree "kbps64",
        0x01 Null "null" tree "null",
        0xFF FullRate "full rate" tree "full-rate",
    }
}
crate::common::enums::values_readable!(MaxDataRate);

// ============================================================================

// ---------------------------------------------------------------------------
// UE Security Capability (§9.11.3.54)
// ---------------------------------------------------------------------------

impl UeSecurityCapability<'_> {
    /// Returns the octet of the 5GS ciphering algorithms: bit 8 is 5G-EA0, bit
    /// 1 is 5G-EA7.
    pub fn ea_byte(&self) -> u8 {
        self.value.first().copied().unwrap_or(0)
    }

    /// Returns the octet of the 5GS integrity algorithms: bit 8 is 5G-IA0, bit
    /// 1 is 5G-IA7.
    pub fn ia_byte(&self) -> u8 {
        self.value.get(1).copied().unwrap_or(0)
    }

    /// Returns whether the UE has the ciphering algorithm 5G-EA`algo`, 0 to 7.
    pub fn supports_ea(&self, algo: u8) -> bool {
        if algo > 7 {
            return false;
        }
        (self.ea_byte() >> (7 - algo)) & 1 != 0
    }

    /// Returns whether the UE has the integrity algorithm 5G-IA`algo`, 0 to 7.
    pub fn supports_ia(&self, algo: u8) -> bool {
        if algo > 7 {
            return false;
        }
        (self.ia_byte() >> (7 - algo)) & 1 != 0
    }

    /// Returns the octet of the EPS ciphering algorithms EEA0 to EEA7, or zero
    /// if the IE does not have it.
    pub fn eea_byte(&self) -> u8 {
        self.value.get(2).copied().unwrap_or(0)
    }

    /// Returns the octet of the EPS integrity algorithms EIA0 to EIA7, or zero
    /// if the IE does not have it.
    pub fn eia_byte(&self) -> u8 {
        self.value.get(3).copied().unwrap_or(0)
    }

    /// Returns whether the UE has the EPS ciphering algorithm EEA`algo`, 0 to
    /// 7.
    pub fn supports_eea(&self, algo: u8) -> bool {
        if algo > 7 {
            return false;
        }
        (self.eea_byte() >> (7 - algo)) & 1 != 0
    }

    /// Returns whether the UE has the EPS integrity algorithm EIA`algo`, 0 to
    /// 7.
    pub fn supports_eia(&self, algo: u8) -> bool {
        if algo > 7 {
            return false;
        }
        (self.eia_byte() >> (7 - algo)) & 1 != 0
    }

    /// Returns whether the IE has the two octets of the EPS algorithms.
    pub fn has_eps_algorithms(&self) -> bool {
        self.value.len() >= 4
    }

    /// Creates the IE from the octets of the 5GS algorithms only.
    pub fn from_capabilities(ea: u8, ia: u8) -> Self {
        Self::new([ea, ia])
    }

    /// Creates the IE from the octets of the 5GS and of the EPS algorithms.
    pub fn from_capabilities_extended(ea: u8, ia: u8, eea: u8, eia: u8) -> Self {
        Self::new([ea, ia, eea, eia])
    }
}

// ---------------------------------------------------------------------------
// PDU Session Status (§9.11.3.44)
// ---------------------------------------------------------------------------

impl PduSessionStatus<'_> {
    /// Returns whether the PDU session `session_id`, 1 to 15, is active.
    pub fn is_active(&self, session_id: u8) -> bool {
        if !(1..=15).contains(&session_id) {
            return false;
        }
        let byte_idx = (session_id / 8) as usize;
        let bit_idx = session_id % 8;
        self.value
            .get(byte_idx)
            .map(|b| (b >> bit_idx) & 1 != 0)
            .unwrap_or(false)
    }

    /// Returns the identities of the active PDU sessions.
    pub fn active_sessions(&self) -> Vec<u8> {
        (1..=15).filter(|&id| self.is_active(id)).collect()
    }

    /// Creates the IE from the active PDU session identities, each 1 to 15.
    pub fn from_sessions(sessions: &[u8]) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(psi_bitmap(sessions)?))
    }
}

/// The octets of PSI(1) to PSI(15) with the bits of the PDU session identities
/// `sessions` (§9.11.3.44).
///
/// It returns an error for 0, whose bit is spare, and for an identity above 15,
/// which has no bit. The error names the entry.
fn psi_bitmap(sessions: &[u8]) -> core::result::Result<[u8; 2], ValueError> {
    let mut octets = [0u8; 2];
    for (entry, &identity) in sessions.iter().enumerate() {
        within("pdu-session-identity", identity, 1, 15).map_err(|error| error.at(entry))?;
        octets[usize::from(identity / 8)] |= 1 << (identity % 8);
    }
    Ok(octets)
}

// ---------------------------------------------------------------------------
// S-NSSAI (§9.11.2.8)
// ---------------------------------------------------------------------------

/// What an [`SNssai`] contains.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SNssaiContents {
    /// The slice/service type (SST).
    pub sst: u8,
    /// The slice differentiator (SD).
    pub sd: Option<[u8; 3]>,
    /// The SST of the S-NSSAI of the HPLMN that this one is mapped to.
    pub mapped_sst: Option<u8>,
    /// The SD of the S-NSSAI of the HPLMN that this one is mapped to.
    pub mapped_sd: Option<[u8; 3]>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SNssaiContents { sst, sd, mapped_sst, mapped_sd });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SNssaiContents);

impl SNssaiContents {
    /// Creates the value from its members.
    pub fn new(
        sst: u8,
        sd: Option<[u8; 3]>,
        mapped_sst: Option<u8>,
        mapped_sd: Option<[u8; 3]>,
    ) -> Self {
        Self {
            sst,
            sd,
            mapped_sst,
            mapped_sd,
        }
    }
}

impl SNssaiContents {
    /// Encodes these contents as an [`SNssai`].
    ///
    /// A mapped SD needs a mapped SST and an SD (table 9.11.2.8.1). The IE has
    /// 1, 2, 4, 5 or 8 octets.
    pub fn to_snssai(&self) -> core::result::Result<OwnedSNssai, ValueError> {
        // Reject illegal combinations.
        if self.mapped_sd.is_some() && self.mapped_sst.is_none() {
            return Err(ValueError::combination("mapped-sd", "`mapped-sst` with it"));
        }
        if self.mapped_sd.is_some() && self.sd.is_none() {
            return Err(ValueError::combination("mapped-sd", "`sd` with it"));
        }
        let mut value = vec![self.sst];
        if let Some(sd) = self.sd {
            value.extend_from_slice(&sd);
        }
        if let Some(mapped_sst) = self.mapped_sst {
            value.push(mapped_sst);
        }
        if let Some(mapped_sd) = self.mapped_sd {
            value.extend_from_slice(&mapped_sd);
        }
        Ok(SNssai::new(value))
    }
}

impl SNssai<'_> {
    /// Returns the parts of the S-NSSAI, or `None` if the IE does not have 1,
    /// 2, 4, 5 or 8 octets.
    pub fn parse(&self) -> Option<SNssaiContents> {
        if self.value.is_empty() {
            return None;
        }
        let sst = self.value[0];
        let mut sd = None;
        let mut mapped_sst = None;
        let mut mapped_sd = None;

        match self.value.len() {
            1 => {} // SST only
            4 => {
                // SST + SD
                sd = Some([self.value[1], self.value[2], self.value[3]]);
            }
            5 => {
                // SST + SD + mapped SST
                sd = Some([self.value[1], self.value[2], self.value[3]]);
                mapped_sst = Some(self.value[4]);
            }
            8 => {
                // SST + SD + mapped SST + mapped SD
                sd = Some([self.value[1], self.value[2], self.value[3]]);
                mapped_sst = Some(self.value[4]);
                mapped_sd = Some([self.value[5], self.value[6], self.value[7]]);
            }
            2 => {
                // SST + mapped SST (no SD)
                mapped_sst = Some(self.value[1]);
            }
            _ => return None,
        }

        Some(SNssaiContents {
            sst,
            sd,
            mapped_sst,
            mapped_sd,
        })
    }

    /// Creates the IE from its octets. It returns an error if they are not 1,
    /// 2, 4, 5 or 8 (§9.11.2.8).
    pub fn from_value(value: Vec<u8>) -> core::result::Result<Self, ValueError> {
        let snssai = Self::new(value);
        match snssai.parse() {
            Some(_) => Ok(snssai),
            None => Err(ValueError::combination("s-nssai", S_NSSAI_LENGTHS)),
        }
    }

    /// Creates the IE from the parts of an S-NSSAI.
    pub fn from_contents(contents: SNssaiContents) -> core::result::Result<Self, ValueError> {
        contents.to_snssai()
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "an SST alone, with an SD, with a mapped SST, or with a mapped SST and SD: 1, 2, 4, 5 or 8 octets";
    /// Returns whether a sender may send this value: 1, 2, 4, 5 or 8 octets.
    pub fn is_well_formed(&self) -> bool {
        self.parse().is_some()
    }

    /// Creates the IE from SST and optional SD.
    pub fn from_sst_sd(sst: u8, sd: Option<[u8; 3]>) -> Self {
        let mut value = vec![sst];
        value.extend_from_slice(sd.as_ref().map_or(&[], |sd| sd.as_slice()));
        Self::new(value)
    }
}

// ---------------------------------------------------------------------------
// DNN (§9.11.2.1B)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// De-registration Type (§9.11.3.20)
// ---------------------------------------------------------------------------

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl DeRegistrationType (value) "9.11.3.20" octets 1 {
        switch_off "Switch off": 0 4 1,
        re_registration_required "Re-registration required": 0 3 1,
        access_type "Access type": 0 1 2 as DeregistrationAccessType,
    }
}
crate::common::field_table::table_ie!(DeRegistrationType, octet, 1..=1, receives 1);

impl DeRegistrationType {}

impl Default for DeRegistrationType {
    /// 3GPP access, without switch-off or re-registration.
    fn default() -> Self {
        Self::new(u8::from(AccessTypeValue::ThreeGppAccess))
    }
}

oxirush_utils::named_values! {
    /// The access that a deregistration is for (§9.11.3.20).
    pub enum DeregistrationAccessType "TS 24.501 §9.11.3.20" bits 2 {
        0x01 ThreeGppAccess "3GPP access" tree "3gpp-access",
        0x02 Non3GppAccess "non-3GPP access" tree "non-3gpp-access",
        0x03 ThreeGppAccessAndNon3GppAccess "3GPP access and non-3GPP access" tree "3gpp-access-and-non-3gpp-access",
    }
}
crate::common::enums::values_readable!(DeregistrationAccessType);

// ---------------------------------------------------------------------------
// 5GS Registration Result (§9.11.3.6)
// ---------------------------------------------------------------------------

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl RegistrationResult<'_> (value) "9.11.3.6" octets 1 {
        result "5GS registration result value": 0 1 3 as RegistrationResultValue,
        sms_allowed "SMS allowed": 0 4 1,
        nssaa_performed "NSSAA Performed": 0 5 1,
        emergency_registered "Emergency registered": 0 6 1,
        disaster_roaming "Disaster roaming registration result value": 0 7 1,
    }
}
crate::common::field_table::table_ie!(RegistrationResult, octets, 1..=1, receives 1);

impl RegistrationResult<'_> {
    /// Creates the IE from a result, with no flag set.
    pub fn from_result(result: RegistrationResultValue) -> core::result::Result<Self, ValueError> {
        coded("result", result, 3).map(|octet| Self::new([octet]))
    }
}

impl RegistrationResult<'_> {
    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "one octet with bit 8 clear and a defined result";
    /// Returns whether this mandatory LV has its exact sender length and
    /// defined value.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 1 && self.value[0] & 0x80 == 0 && self.result().name().is_some()
    }
}

impl Default for RegistrationResult<'_> {
    /// A registration for 3GPP access, with no flag set.
    fn default() -> Self {
        Self::new([u8::from(RegistrationResultValue::ThreeGppAccess)])
    }
}

// ---------------------------------------------------------------------------
// Service type (§9.11.3.50)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// The type of a service request (§9.11.3.50).
    pub enum ServiceTypeValue "TS 24.501 §9.11.3.50" bits 4 read [0x07 ..= 0x07 as 0x00, 0x08 ..= 0x08 as 0x00, 0x09 ..= 0x0B as 0x01] {
        0x00 Signalling "signalling" tree "signalling",
        0x01 Data "data" tree "data",
        0x02 MobileTerminatedServices "mobile terminated services" tree "mobile-terminated-services",
        0x03 EmergencyServices "emergency services" tree "emergency-services",
        0x04 EmergencyServicesFallback "emergency services fallback" tree "emergency-services-fallback",
        0x05 HighPriorityAccess "high priority access" tree "high-priority-access",
        0x06 ElevatedSignalling "elevated signalling" tree "elevated-signalling",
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

impl ServiceType {
    /// Creates the IE from a service type.
    pub fn from_service_type(value: ServiceTypeValue) -> core::result::Result<Self, ValueError> {
        coded("service-type", value, 4).map(Self::new)
    }
}

// ---------------------------------------------------------------------------
// NAS Message Container (§9.11.3.33) — recursive decode
// ---------------------------------------------------------------------------

impl MessageContainer<'_> {
    /// Decodes the plain NAS message that the container carries.
    pub fn decode_as_nas_message(&self) -> crate::nas_5gs::Result<crate::nas_5gs::Message<'_>> {
        crate::nas_5gs::Message::decode(&self.value)
    }

    /// Creates a container with a plain message.
    pub fn from_nas_message(msg: &crate::nas_5gs::Message) -> crate::nas_5gs::Result<Self> {
        let bytes = msg.encode()?;
        Ok(Self::new(bytes))
    }
}

// ---------------------------------------------------------------------------
// Payload Container (§9.11.3.39)
// ---------------------------------------------------------------------------

impl<'a> PayloadContainer<'a> {
    /// Decodes the 5GSM message of a payload container of the type "N1 SM
    /// information".
    ///
    /// The container does not contain its type. Check the payload container
    /// type IE of the message first.
    pub fn decode_as_n1_sm_message(&self) -> crate::nas_5gs::Result<crate::nas_5gs::Message<'_>> {
        crate::nas_5gs::Message::decode(&self.value)
    }

    /// Creates the IE from an N1 SM message.
    pub fn from_n1_sm_message(msg: &crate::nas_5gs::Message) -> crate::nas_5gs::Result<Self> {
        Ok(Self::new(msg.encode()?))
    }

    /// Decodes the payload as a SOR transparent container (§9.11.3.39 /
    /// §9.11.3.51).
    pub fn decode_as_sor_transparent_container(
        &self,
    ) -> crate::nas_5gs::Result<SorTransparentContainer<'_>> {
        let container = SorTransparentContainer::new(self.value.clone());
        if !container.receiver_syntax_is_valid() {
            return Err(Error::DecodingError(
                "invalid SOR transparent container: expected its list type and complete lists"
                    .into(),
            ));
        }
        Ok(container)
    }

    /// Creates the IE from a SOR transparent container payload.
    pub fn from_sor_transparent_container(container: &SorTransparentContainer<'a>) -> Self {
        Self::new(container.value.clone())
    }

    /// Decodes the payload as a UE parameters update transparent container
    /// (§9.11.3.39 / §9.11.3.53A).
    pub fn decode_as_ue_parameters_update_container(
        &self,
    ) -> crate::nas_5gs::Result<UeParametersUpdateTransparentContainer<'_>> {
        let container = UeParametersUpdateTransparentContainer::new(self.value.clone());
        if container.parse().is_none() {
            return Err(Error::DecodingError(
                "invalid UE parameters update transparent container: expected its data type and \
                 complete data sets"
                    .into(),
            ));
        }
        Ok(container)
    }

    /// Creates the IE from a UE parameters update transparent container
    /// payload.
    pub fn from_ue_parameters_update_container(
        container: &UeParametersUpdateTransparentContainer<'a>,
    ) -> Self {
        Self::new(container.value.clone())
    }

    /// Returns the user data of a payload container of the type "CIoT user data
    /// container" (§9.11.3.39).
    pub fn decode_as_ciot_user_data_container(&self) -> &[u8] {
        &self.value
    }

    /// Creates a CIoT user data container payload from user data.
    pub fn from_ciot_user_data_container(user_data: &'a [u8]) -> Self {
        Self::new(user_data)
    }

    /// Decodes the payload as a service-level-AA container (§9.11.3.39 /
    /// §9.11.2.10).
    pub fn decode_as_service_level_aa_container(
        &self,
    ) -> crate::nas_5gs::Result<ServiceLevelAaContainer<'_>> {
        let container = ServiceLevelAaContainer::new(self.value.clone());
        container.validate_strict()?;
        Ok(container)
    }

    /// Creates the IE from a service-level-AA container payload.
    pub fn from_service_level_aa_container(container: &ServiceLevelAaContainer<'a>) -> Self {
        Self::new(container.value.clone())
    }

    /// Decodes the payload as an event notification container (§9.11.3.39).
    pub fn decode_as_event_notification_container(
        &self,
    ) -> crate::nas_5gs::Result<crate::nas_5gs::EventNotificationContainer> {
        crate::nas_5gs::EventNotificationContainer::decode(&self.value)
    }

    /// Creates the IE from an event notification container payload.
    pub fn from_event_notification_container(
        container: &crate::nas_5gs::EventNotificationContainer,
    ) -> crate::nas_5gs::Result<Self> {
        Ok(Self::new(container.encode()?))
    }

    /// Decodes the payload as a multiple-payload container (§9.11.3.39).
    pub fn decode_as_multiple_payload_container(
        &self,
    ) -> crate::nas_5gs::Result<crate::nas_5gs::MultiplePayloadContainer> {
        crate::nas_5gs::MultiplePayloadContainer::decode(&self.value)
    }

    /// Creates the IE from a multiple-payload container payload.
    pub fn from_multiple_payload_container(
        container: &crate::nas_5gs::MultiplePayloadContainer,
    ) -> crate::nas_5gs::Result<Self> {
        Ok(Self::new(container.encode()?))
    }
}

// ---------------------------------------------------------------------------
// NSSAI list (§9.11.3.37) — multi-S-NSSAI parsing and building
// ---------------------------------------------------------------------------

impl Nssai<'_> {
    /// Returns the S-NSSAIs, or `None` if one of them is malformed.
    pub fn try_parse_all(&self) -> Option<Vec<SNssaiContents>> {
        if self.value.is_empty() {
            return None;
        }
        let mut entries = Vec::new();
        let mut pos = 0;
        while pos < self.value.len() {
            let entry_len = *self.value.get(pos)? as usize;
            pos += 1;
            if !matches!(entry_len, 1 | 2 | 4 | 5 | 8) {
                return None;
            }
            let end = pos.checked_add(entry_len)?;
            let parsed = SNssai::new(self.value.get(pos..end)?).parse()?;
            entries.push(parsed);
            pos = end;
        }
        (!entries.is_empty()).then_some(entries)
    }

    /// Reads entries up to the number that a receiver stores (§9.11.3.37). An
    /// allowed NSSAI can have malformed octets after 8 entries: the function
    /// does not know which IE this is, so it accepts them in every one.
    fn receiver_entries(
        &self,
        limit: usize,
        tolerate_allowed_tail: bool,
    ) -> Option<Vec<SNssaiContents>> {
        let mut entries = Vec::new();
        self.receiver_scan(limit, tolerate_allowed_tail, |entry| entries.push(entry))
            .then_some(entries)
    }

    /// Give `each` the entries that [`Self::receiver_entries`] reads, and
    /// say whether there are any to store: a receiver checks the value
    /// without keeping the entries.
    fn receiver_scan(
        &self,
        limit: usize,
        tolerate_allowed_tail: bool,
        mut each: impl FnMut(SNssaiContents),
    ) -> bool {
        if self.value.is_empty() {
            return false;
        }
        let (mut pos, mut count) = (0, 0);
        while pos < self.value.len() && count < limit {
            let entry = self.value.get(pos).and_then(|&length| {
                let length = usize::from(length);
                let end = pos.checked_add(1 + length)?;
                if !matches!(length, 1 | 2 | 4 | 5 | 8) {
                    return None;
                }
                Some((SNssai::new(self.value.get(pos + 1..end)?).parse()?, end))
            });
            match entry {
                Some((entry, end)) => {
                    each(entry);
                    count += 1;
                    pos = end;
                }
                None if tolerate_allowed_tail && count >= 8 => break,
                None => return false,
            }
        }
        true
    }

    /// Returns the S-NSSAIs that a receiver stores, at most 16 (§9.11.3.37).
    ///
    /// Use it for a requested, configured or pending NSSAI, and
    /// [`Self::parse_allowed`] for an allowed one.
    ///
    /// It returns an empty list if one of the first 8 is malformed, and stops
    /// at a malformed one after them. Use [`Self::try_parse_all`] to refuse a
    /// malformed list.
    pub fn parse_all(&self) -> Vec<SNssaiContents> {
        self.receiver_entries(16, true).unwrap_or_default()
    }

    /// Returns the first 8 S-NSSAIs of an allowed NSSAI (§9.11.3.37), or an
    /// empty list if one of them is malformed.
    pub fn parse_allowed(&self) -> Vec<SNssaiContents> {
        self.receiver_entries(8, false).unwrap_or_default()
    }

    /// Returns whether a receiver can store the value's S-NSSAIs.
    pub fn receiver_syntax_is_valid(&self) -> bool {
        self.receiver_scan(16, true, |_| {})
    }

    pub(crate) fn receiver_syntax_is_valid_for_field(&self, field: &str) -> bool {
        let limit = match field {
            "allowed_nssai" => 8,
            "configured_nssai" | "pending_nssai" => 16,
            _ => usize::MAX,
        };
        self.receiver_scan(limit, false, |_| {})
    }

    /// Creates an NSSAI IE from checked S-NSSAI entries.
    pub fn from_snssais(snssais: &[SNssai]) -> core::result::Result<Self, ValueError> {
        counted("s-nssais", snssais.len(), 1, usize::MAX)?;
        let mut value = Vec::new();
        for (entry, snssai) in snssais.iter().enumerate() {
            if snssai.parse().is_none() {
                return Err(ValueError::combination("s-nssai", S_NSSAI_LENGTHS).at(entry));
            }
            value.push(snssai.value.len() as u8);
            value.extend_from_slice(&snssai.value);
        }
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "complete S-NSSAIs, each of a length that an S-NSSAI has";
    /// Returns whether a sender may send this value: every S-NSSAI is well
    /// formed.
    pub fn is_well_formed(&self) -> bool {
        self.receiver_scan(usize::MAX, false, |_| {})
    }
}

// ---------------------------------------------------------------------------
// 5GS Tracking Area Identity (§9.11.3.8) — single TAI
// ---------------------------------------------------------------------------

// The tracking area identity (TS 24.501 §9.11.3.8) is that of oxirush-utils: a
// PLMN and a TAC of 24 bits.
pub(crate) use oxirush_utils::identity::Tai5gs;

/// The TAI of a PLMN and of the three octets of a TAC: three octets are 24
/// bits, and always a TAC.
pub(crate) fn tai_of(plmn: Plmn, tac: [u8; 3]) -> Option<Tai5gs> {
    Tai5gs::new(plmn, u32::from_be_bytes([0, tac[0], tac[1], tac[2]])).ok()
}

/// What a 5GS tracking area identity contains, as a receiver reads it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceivedTrackingAreaIdentity {
    /// An assigned TAI with decimal PLMN digits and a non-deletion TAC.
    Assigned(Tai5gs),
    /// A deleted TAI, with its PLMN octets as received.
    Deleted {
        /// The octets of a PLMN identity that is deleted.
        raw_plmn: [u8; 3],
        /// The TAC.
        tac: u32,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum ReceivedTrackingAreaIdentity { Assigned(Tai5gs as tai), Deleted { raw_plmn, tac } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ReceivedTrackingAreaIdentity);

impl TrackingAreaIdentity<'_> {
    /// Returns the TAI, or `None` if it is deleted.
    pub fn tai(&self) -> Option<Tai5gs> {
        match self.receiver_value()? {
            ReceivedTrackingAreaIdentity::Assigned(tai) => Some(tai),
            ReceivedTrackingAreaIdentity::Deleted { .. } => None,
        }
    }

    /// Returns the TAI, or that it is deleted.
    ///
    /// A TAI is deleted if its MCC contains a digit that is not decimal
    /// (§9.11.3.8), or if its TAC is `FF FF FE` or `00 00 00`.
    pub fn receiver_value(&self) -> Option<ReceivedTrackingAreaIdentity> {
        let raw: [u8; 6] = self.value.as_slice().try_into().ok()?;
        let raw_plmn = [raw[0], raw[1], raw[2]];
        let tac = [raw[3], raw[4], raw[5]];
        let assigned = crate::common::plmn_at(&raw_plmn)
            .filter(|_| !matches!(tac, [0xff, 0xff, 0xfe] | [0x00, 0x00, 0x00]))
            .and_then(|plmn| tai_of(plmn, tac));
        Some(match assigned {
            Some(tai) => ReceivedTrackingAreaIdentity::Assigned(tai),
            None => ReceivedTrackingAreaIdentity::Deleted {
                raw_plmn,
                tac: u32::from_be_bytes([0, tac[0], tac[1], tac[2]]),
            },
        })
    }

    /// Returns whether the TAI is deleted.
    pub fn is_deleted(&self) -> bool {
        matches!(
            self.receiver_value(),
            Some(ReceivedTrackingAreaIdentity::Deleted { .. })
        )
    }

    /// Creates a TAI from a PLMN and a TAC of 24 bits. 000000 and FFFFFE are
    /// errors: they mean a deleted TAI.
    pub fn from_plmn_tac(plmn: &Plmn, tac: u32) -> core::result::Result<Self, ValueError> {
        if !Tai5gs::is_assignable_tac(tac) {
            let assigned = "a TAC of 24 bits other than 0 and 0xfffffe, which mark a deleted TAI";
            return Err(ValueError::value("tac", tac, assigned));
        }
        let mut value = plmn.to_nas_octets().to_vec();
        value.extend_from_slice(&tac.to_be_bytes()[1..]);
        Ok(Self::new(value))
    }

    /// Creates a deleted TAI of a PLMN.
    pub fn from_deleted(plmn: &Plmn) -> Self {
        let mut value = plmn.to_nas_octets().to_vec();
        value.extend_from_slice(&[0xff, 0xff, 0xfe]);
        Self::new(value)
    }
}

// ---------------------------------------------------------------------------
// 5GS Tracking Area Identity List (§9.11.3.9) — TAI list parsing
// ---------------------------------------------------------------------------

pub use crate::common::ts24301::TaiListType;

crate::common::ts24301::tai_list_ie!(TrackingAreaIdentityList, Tai5gs, u32, 3);

// ---------------------------------------------------------------------------
// Allowed PDU Session Status (§9.11.3.13) — same bitmask as PDU Session Status
// ---------------------------------------------------------------------------

impl AllowedPduSessionStatus<'_> {
    /// Returns whether the PDU session `session_id`, 1 to 15, is allowed.
    pub fn is_allowed(&self, session_id: u8) -> bool {
        if !(1..=15).contains(&session_id) {
            return false;
        }
        let byte_idx = (session_id / 8) as usize;
        let bit_idx = session_id % 8;
        self.value
            .get(byte_idx)
            .map(|b| (b >> bit_idx) & 1 != 0)
            .unwrap_or(false)
    }

    /// Returns the identities of the allowed PDU sessions.
    pub fn allowed_sessions(&self) -> Vec<u8> {
        (1..=15).filter(|&id| self.is_allowed(id)).collect()
    }

    /// Creates the IE from the allowed PDU session identities, each 1 to 15.
    pub fn from_sessions(sessions: &[u8]) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(psi_bitmap(sessions)?))
    }
}

// ---------------------------------------------------------------------------
// Session-AMBR (§9.11.4.14) — DL/UL aggregate maximum bit rate
// ---------------------------------------------------------------------------

/// A session-AMBR in kbps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAmbrValue {
    /// The rate of the downlink in kbps.
    pub dl_kbps: u64,
    /// The rate of the uplink in kbps.
    pub ul_kbps: u64,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SessionAmbrValue { dl_kbps, ul_kbps });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SessionAmbrValue);

oxirush_utils::named_values! {
    /// The unit of a session-AMBR.
    pub enum SessionAmbrUnit "TS 24.501 Table 9.11.4.14.1" bits 8 read [0x1A ..= 0xFF as 0x19] {
        0x00 NotUsed "not used" tree "not-used",
        0x01 Kbps1 "1 kbps" tree "kbps1",
        0x02 Kbps4 "4 kbps" tree "kbps4",
        0x03 Kbps16 "16 kbps" tree "kbps16",
        0x04 Kbps64 "64 kbps" tree "kbps64",
        0x05 Kbps256 "256 kbps" tree "kbps256",
        0x06 Mbps1 "1 Mbps" tree "mbps1",
        0x07 Mbps4 "4 Mbps" tree "mbps4",
        0x08 Mbps16 "16 Mbps" tree "mbps16",
        0x09 Mbps64 "64 Mbps" tree "mbps64",
        0x0A Mbps256 "256 Mbps" tree "mbps256",
        0x0B Gbps1 "1 Gbps" tree "gbps1",
        0x0C Gbps4 "4 Gbps" tree "gbps4",
        0x0D Gbps16 "16 Gbps" tree "gbps16",
        0x0E Gbps64 "64 Gbps" tree "gbps64",
        0x0F Gbps256 "256 Gbps" tree "gbps256",
        0x10 Tbps1 "1 Tbps" tree "tbps1",
        0x11 Tbps4 "4 Tbps" tree "tbps4",
        0x12 Tbps16 "16 Tbps" tree "tbps16",
        0x13 Tbps64 "64 Tbps" tree "tbps64",
        0x14 Tbps256 "256 Tbps" tree "tbps256",
        0x15 Pbps1 "1 Pbps" tree "pbps1",
        0x16 Pbps4 "4 Pbps" tree "pbps4",
        0x17 Pbps16 "16 Pbps" tree "pbps16",
        0x18 Pbps64 "64 Pbps" tree "pbps64",
        0x19 Pbps256 "256 Pbps" tree "pbps256",
    }
}
crate::common::enums::values_readable!(SessionAmbrUnit);

impl SessionAmbrUnit {
    /// Returns the unit in kbps, or `None` for a code without a rate.
    pub fn kbps_multiplier(self) -> Option<u64> {
        ambr_unit_to_kbps(u8::from(self))
    }
}

impl SessionAmbr<'_> {
    fn ensure_len(&mut self) {
        if self.value.len() < 6 {
            self.value.resize(6, 0);
        }
    }

    /// Returns the octet of the downlink unit.
    pub fn downlink_unit_raw(&self) -> u8 {
        self.value.first().copied().unwrap_or(0)
    }

    /// Returns the downlink unit. Use `effective()` to read an unknown unit as
    /// a receiver does.
    pub fn downlink_unit(&self) -> SessionAmbrUnit {
        SessionAmbrUnit::from_value(self.downlink_unit_raw())
    }

    /// Returns the number of units of the downlink.
    pub fn downlink_value(&self) -> u16 {
        if self.value.len() < 3 {
            return 0;
        }
        u16::from_be_bytes([self.value[1], self.value[2]])
    }

    /// Returns the rate of the downlink in kbps, or `None` for a unit without a
    /// rate.
    pub fn downlink_kbps(&self) -> Option<u64> {
        if self.value.len() < 6 {
            return None;
        }
        (self.downlink_value() as u64).checked_mul(ambr_unit_to_kbps(self.downlink_unit_raw())?)
    }

    /// Returns the octet of the uplink unit.
    pub fn uplink_unit_raw(&self) -> u8 {
        self.value.get(3).copied().unwrap_or(0)
    }

    /// Returns the uplink unit. Use `effective()` to read an unknown unit as a
    /// receiver does.
    pub fn uplink_unit(&self) -> SessionAmbrUnit {
        SessionAmbrUnit::from_value(self.uplink_unit_raw())
    }

    /// Returns the number of units of the uplink.
    pub fn uplink_value(&self) -> u16 {
        if self.value.len() < 6 {
            return 0;
        }
        u16::from_be_bytes([self.value[4], self.value[5]])
    }

    /// Returns the rate of the uplink in kbps, or `None` for a unit without a
    /// rate.
    pub fn uplink_kbps(&self) -> Option<u64> {
        if self.value.len() < 6 {
            return None;
        }
        (self.uplink_value() as u64).checked_mul(ambr_unit_to_kbps(self.uplink_unit_raw())?)
    }

    /// Sets the unit and the number of units of the downlink.
    pub fn set_downlink(&mut self, unit: u8, value: u16) {
        self.ensure_len();
        self.value[0] = unit;
        self.value[1..3].copy_from_slice(&value.to_be_bytes());
    }

    /// Sets the unit and the number of units of the uplink.
    pub fn set_uplink(&mut self, unit: u8, value: u16) {
        self.ensure_len();
        self.value[3] = unit;
        self.value[4..6].copy_from_slice(&value.to_be_bytes());
    }

    /// Creates the IE from the codes of the units and the numbers of units.
    pub fn from_raw_fields(dl_unit: u8, dl_value: u16, ul_unit: u8, ul_value: u16) -> Self {
        Self::new([
            dl_unit,
            (dl_value >> 8) as u8,
            dl_value as u8,
            ul_unit,
            (ul_value >> 8) as u8,
            ul_value as u8,
        ])
    }

    /// Decodes the units and the values of both directions (table 9.11.4.14.1).
    pub fn parse(&self) -> Option<SessionAmbrValue> {
        if self.value.len() < 6 {
            return None;
        }
        Some(SessionAmbrValue {
            dl_kbps: self.downlink_kbps()?,
            ul_kbps: self.uplink_kbps()?,
        })
    }

    /// Creates the IE from two rates in kbps. It returns an error for a rate
    /// that no unit gives exactly.
    pub fn from_kbps(dl_kbps: u64, ul_kbps: u64) -> core::result::Result<Self, ValueError> {
        let exact = "up to 65535 times a unit of the session AMBR, 1 kbps to 256 Pbps";
        let coded =
            |member, kbps| kbps_to_ambr_unit(kbps).ok_or(ValueError::value(member, kbps, exact));
        let (dl_unit, dl_val) = coded("dl-kbps", dl_kbps)?;
        let (ul_unit, ul_val) = coded("ul-kbps", ul_kbps)?;
        Ok(Self::from_raw_fields(dl_unit, dl_val, ul_unit, ul_val))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "six octets with a downlink and an uplink unit of 0x01 to 0x19";
    /// Returns whether a sender may send this value: assigned unit codes.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 6
            && matches!(self.downlink_unit_raw(), 0x01..=0x19)
            && matches!(self.uplink_unit_raw(), 0x01..=0x19)
    }
}

/// Returns the kbps of a unit (table 9.11.4.14.1).
fn ambr_unit_to_kbps(unit: u8) -> Option<u64> {
    match unit {
        0x00 => Some(1),
        0x01..=0x05 => Some(4u64.pow((unit - 0x01) as u32)),
        0x06..=0x0A => Some(1_000 * 4u64.pow((unit - 0x06) as u32)),
        0x0B..=0x0F => Some(1_000_000 * 4u64.pow((unit - 0x0B) as u32)),
        0x10..=0x14 => Some(1_000_000_000 * 4u64.pow((unit - 0x10) as u32)),
        0x15..=0x19 => Some(1_000_000_000_000 * 4u64.pow((unit - 0x15) as u32)),
        _ => Some(256_000_000_000_000),
    }
}

/// Returns the largest unit that gives `kbps` exactly, and the number of units.
fn kbps_to_ambr_unit(kbps: u64) -> Option<(u8, u16)> {
    // Walk the table from largest to smallest unit.
    const UNITS: [(u8, u64); 25] = [
        (0x19, 256_000_000_000_000),
        (0x18, 64_000_000_000_000),
        (0x17, 16_000_000_000_000),
        (0x16, 4_000_000_000_000),
        (0x15, 1_000_000_000_000),
        (0x14, 256_000_000_000),
        (0x13, 64_000_000_000),
        (0x12, 16_000_000_000),
        (0x11, 4_000_000_000),
        (0x10, 1_000_000_000),
        (0x0F, 256_000_000),
        (0x0E, 64_000_000),
        (0x0D, 16_000_000),
        (0x0C, 4_000_000),
        (0x0B, 1_000_000),
        (0x0A, 256_000),
        (0x09, 64_000),
        (0x08, 16_000),
        (0x07, 4_000),
        (0x06, 1_000),
        (0x05, 256),
        (0x04, 64),
        (0x03, 16),
        (0x02, 4),
        (0x01, 1),
    ];
    // A unit that is larger than the rate, or that needs a larger value, is passed over
    // without a division.
    let fits = |multiplier: u64| {
        (multiplier <= kbps || kbps == 0) && kbps <= multiplier * u64::from(u16::MAX)
    };
    (UNITS.iter().filter(|(_, multiplier)| fits(*multiplier)))
        .find(|(_, multiplier)| kbps.is_multiple_of(*multiplier))
        .map(|&(unit, multiplier)| (unit, (kbps / multiplier) as u16))
}

// ---------------------------------------------------------------------------
// EPS NAS Security Algorithms (§9.11.3.25)
// ---------------------------------------------------------------------------

// The EPS algorithm identifiers (EEA and EIA) are those of TS 24.301.
crate::common::ts24301::nas_security_algorithms_ie!(EpsNasSecurityAlgorithms, 0x07);

// ---------------------------------------------------------------------------
// 5GS Network Feature Support (§9.11.3.5)
// ---------------------------------------------------------------------------

oxirush_utils::named_values! {
    /// Whether the network supports emergency services.
    pub enum EmergencyServiceSupport "TS 24.501 Table 9.11.3.5.1" bits 2 {
        0x00 NotSupported "not supported" tree "not-supported",
        0x01 NrOnly "NR only" tree "nr-only",
        0x02 EutraOnly "E-UTRA only" tree "eutra-only",
        0x03 NrAndEutra "NR and E-UTRA" tree "nr-and-eutra",
    }
}
crate::common::enums::values_readable!(EmergencyServiceSupport);

oxirush_utils::named_values! {
    /// Whether the network supports the emergency services fallback.
    pub enum EmergencyFallbackSupport "TS 24.501 Table 9.11.3.5.1" bits 2 {
        0x00 NotSupported "not supported" tree "not-supported",
        0x01 NrOnly "NR only" tree "nr-only",
        0x02 EutraOnly "E-UTRA only" tree "eutra-only",
        0x03 NrAndEutra "NR and E-UTRA" tree "nr-and-eutra",
    }
}
crate::common::enums::values_readable!(EmergencyFallbackSupport);

oxirush_utils::named_values! {
    /// How the network restricts the use of enhanced coverage.
    pub enum RestrictionOnEnhancedCoverage "TS 24.501 Table 9.11.3.5.1" bits 2 {
        0x00 NotRestricted "not restricted" tree "not-restricted",
        0x01 Restricted "restricted" tree "restricted",
        0x02 CeModeBRestricted "CE mode B restricted" tree "ce-mode-b-restricted",
        0x03 Reserved "reserved" tree "reserved",
    }
}
crate::common::enums::values_readable!(RestrictionOnEnhancedCoverage);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl NetworkFeatureSupport<'_> (value) "9.11.3.5" octets 4 {
        emc "EMC": 0 3 2 as EmergencyServiceSupport,
        emf "EMF": 0 5 2 as EmergencyFallbackSupport,
        restrict_ec "RestrictEC": 1 3 2 as RestrictionOnEnhancedCoverage,
        ims_vops_3gpp "IMS-VoPS-3GPP": 0 1 1,
        ims_vops_n3gpp "IMS-VoPS-N3GPP": 0 2 1,
        iwk_n26 "IWK N26": 0 7 1,
        mpsi "MPSI": 0 8 1,
        emcn3 "EMCN3": 1 1 1,
        mcsi "MCSI": 1 2 1,
        cp_ciot "5G-CP CIoT": 1 5 1,
        n3_data "N3 data": 1 6 1,
        iphc_cp_ciot "5G-IPHC-CP CIoT": 1 7 1,
        up_ciot "5G-UP CIoT": 1 8 1,
        lcs_5g "5G-LCS": 2 1 1,
        ats_ind "ATS-IND": 2 2 1,
        ehc_cp_ciot "5G-EHC-CP CIoT": 2 3 1,
        ncr "NCR": 2 4 1,
        piv "PIV": 2 5 1,
        rpr "RPR": 2 6 1,
        pr "PR": 2 7 1,
        un_per "UN-PER": 2 8 1,
        naps "NAPS": 3 1 1,
        lcs_upp "LCS-UPP": 3 2 1,
        supl "SUPL": 3 3 1,
        rslp "RSLP": 3 4 1,
        mlcsup "MLCSUP": 3 5 1,
        ef5l "EF5L": 3 6 1,
    }
}
crate::common::field_table::table_ie!(NetworkFeatureSupport, octets, 1..=4, receives 0, trailing);

impl NetworkFeatureSupport<'_> {
    /// Returns whether access identity 1 is valid (MPSI).
    pub fn access_identity_1_valid(&self) -> bool {
        self.mpsi()
    }

    /// Returns whether access identity 2 is valid (MCSI).
    pub fn access_identity_2_valid(&self) -> bool {
        self.mcsi()
    }

    /// Returns an octet of the value, or zero if the IE does not have it.
    /// `octet(1)` is octet 3 of the specification.
    pub fn octet(&self, index: usize) -> u8 {
        if index == 0 {
            return 0;
        }
        self.value.get(index - 1).copied().unwrap_or(0)
    }

    /// Creates the IE from individual feature flags (octet 1 + optional octet
    /// 2).
    #[allow(clippy::too_many_arguments)]
    pub fn from_features(
        ims_vops_3gpp: bool,
        ims_vops_n3gpp: bool,
        emc: EmergencyServiceSupport,
        emf: EmergencyFallbackSupport,
        iwk_n26: bool,
        mpsi: bool,
        mcsi: bool,
        emcn3: bool,
    ) -> core::result::Result<Self, ValueError> {
        let emc = coded("emc", emc, 2)?;
        let emf = coded("emf", emf, 2)?;
        let mut b0: u8 = 0;
        if ims_vops_3gpp {
            b0 |= 0x01;
        }
        if ims_vops_n3gpp {
            b0 |= 0x02;
        }
        b0 |= emc << 2 | emf << 4;
        if iwk_n26 {
            b0 |= 0x40;
        }
        if mpsi {
            b0 |= 0x80;
        }
        let mut b1: u8 = 0;
        if emcn3 {
            b1 |= 0x01;
        }
        if mcsi {
            b1 |= 0x02;
        }
        Ok(match b1 {
            0 => Self::new([b0]),
            _ => Self::new([b0, b1]),
        })
    }
}

impl NetworkFeatureSupport<'_> {
    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "one to four value octets";
    /// Returns whether a sender may send this value: 1 to 4 octets.
    pub fn is_well_formed(&self) -> bool {
        (1..=4).contains(&self.value.len())
    }
}

impl Default for NetworkFeatureSupport<'_> {
    fn default() -> Self {
        Self::new([0])
    }
}

// ---------------------------------------------------------------------------
// TV-1 half-byte types
// ---------------------------------------------------------------------------

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AdditionalConfigurationIndication (value) "9.11.3.74" octets 1 {
        scmr "SCMR": 0 1 1,
    }
}
crate::common::field_table::table_ie!(AdditionalConfigurationIndication, octet, 1..=1, receives 1);

impl AdditionalConfigurationIndication {
    /// Creates the IE from its flag.
    pub fn from_scmr(scmr: bool) -> Self {
        Self::new(if scmr { 0x01 } else { 0x00 })
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AllowedSscMode (value) "9.11.4.5" octets 1 {
        ssc1 "SSC1": 0 1 1,
        ssc2 "SSC2": 0 2 1,
        ssc3 "SSC3": 0 3 1,
    }
}
crate::common::field_table::table_ie!(AllowedSscMode, octet, 1..=1, receives 1);

impl AllowedSscMode {
    /// Creates the IE from the SSC modes that are allowed.
    pub fn from_modes(ssc1: bool, ssc2: bool, ssc3: bool) -> Self {
        let mut v: u8 = 0;
        if ssc1 {
            v |= 0x01;
        }
        if ssc2 {
            v |= 0x02;
        }
        if ssc3 {
            v |= 0x04;
        }
        Self::new(v)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AlwaysOnPduSessionIndication (value) "" octets 1 {
        apsi "APSI": 0 1 1,
    }
}
crate::common::field_table::table_ie!(AlwaysOnPduSessionIndication, octet, 1..=1, receives 1);

impl AlwaysOnPduSessionIndication {
    /// Creates the IE from the flag APSI: the PDU session is an always-on one.
    pub fn from_apsi(apsi: bool) -> Self {
        Self::new(if apsi { 0x01 } else { 0x00 })
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AlwaysOnPduSessionRequested (value) "" octets 1 {
        apsr "APSR": 0 1 1,
    }
}
crate::common::field_table::table_ie!(AlwaysOnPduSessionRequested, octet, 1..=1, receives 1);

impl AlwaysOnPduSessionRequested {
    /// Creates the IE from the flag APSR: the UE asks for an always-on PDU
    /// session.
    pub fn from_apsr(apsr: bool) -> Self {
        Self::new(if apsr { 0x01 } else { 0x00 })
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ConfigurationUpdateIndication (value) "9.11.3.18" octets 1 {
        ack "ACK": 0 1 1,
        red "RED": 0 2 1,
    }
}
crate::common::field_table::table_ie!(ConfigurationUpdateIndication, octet, 1..=1, receives 1);

impl ConfigurationUpdateIndication {
    /// Creates the IE from the flags ACK (the UE acknowledges the command) and
    /// RED (the UE registers again).
    pub fn from_flags(ack: bool, red: bool) -> Self {
        let mut v: u8 = 0;
        if ack {
            v |= 0x01;
        }
        if red {
            v |= 0x02;
        }
        Self::new(v)
    }
}

oxirush_utils::named_values! {
    /// What the UE asks for with a CONTROL PLANE SERVICE REQUEST (§9.11.3.18D).
    pub enum ControlPlaneServiceTypeValue "TS 24.501 §9.11.3.18D" bits 3 others as 0x00 {
        0x00 MobileOriginatingRequest "mobile originating request" tree "mobile-originating-request",
        0x01 MobileTerminatingRequest "mobile terminating request" tree "mobile-terminating-request",
        0x02 EmergencyServices "emergency services" tree "emergency-services",
        0x03 EmergencyServicesFallback "emergency services fallback" tree "emergency-services-fallback",
    }
}
crate::common::enums::values_readable!(ControlPlaneServiceTypeValue);

impl Default for ControlPlaneServiceType {
    /// A request of the UE, not an answer to paging.
    fn default() -> Self {
        Self::new(u8::from(
            ControlPlaneServiceTypeValue::MobileOriginatingRequest,
        ))
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ControlPlaneServiceType (value) "9.11.3.18D" octets 1 {
        service_type "Control plane service type value": 0 1 3 as ControlPlaneServiceTypeValue,
    }
}
crate::common::field_table::table_ie!(ControlPlaneServiceType, octet, 1..=1, receives 1);

impl ControlPlaneServiceType {
    /// Creates the IE from a control plane service type.
    pub fn from_service_type(
        service_type: ControlPlaneServiceTypeValue,
    ) -> core::result::Result<Self, ValueError> {
        coded("service-type", service_type, 3).map(Self::new)
    }
}

crate::common::ts24301::control_plane_only_indication_ie!(ControlPlaneOnlyIndication);

pub use crate::common::ts24008::ImeisvRequestValue;
crate::common::ts24008::access_point_name_ie!(Dnn, "dnn");
pub use crate::common::ts24008::EutraMode;
pub use crate::common::ts24008::{
    DaylightSavingAdjustment, EmergencyNumber, NetworkNameCodingScheme,
};
pub use crate::common::ts24301::ExtendedEmergencyNumber;
pub use crate::common::ts24301::{UePagingProbability, UeRequestTypeValue};
pub use crate::common::ts24501::RadioCapabilityIdDeletionRequest;

pub use crate::common::ts24008::{Pco, PcoDirection, PcoEntry};
pub use crate::common::ts24301::DownlinkDataExpected;
pub use crate::common::ts24301::{IpHdrCompAdditionalSetupType, IpHdrCompProfiles};
crate::common::ts24301::header_compression_configuration_ie!(IpHeaderCompressionConfiguration);

oxirush_utils::named_values! {
    /// Whether the network can make a multi-access (MA) PDU session of the
    /// request (§9.11.3.31A).
    pub enum MaPduSessionInfoValue "TS 24.501 §9.11.3.31A" bits 4 {
        0x00 NoAdditionalInformation "no additional information" tree "no-additional-information",
        0x01 NetworkUpgradeAllowed "network upgrade allowed" tree "network-upgrade-allowed",
    }
}
crate::common::enums::values_readable!(MaPduSessionInfoValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl MaPduSessionInformation (value) "" octets 1 {
        info "INFO": 0 1 4 as MaPduSessionInfoValue,
    }
}
crate::common::field_table::table_ie!(MaPduSessionInformation, octet, 1..=1, receives 1, code);

impl MaPduSessionInformation {
    /// Creates the IE from the MA PDU session information.
    pub fn from_info(info: MaPduSessionInfoValue) -> core::result::Result<Self, ValueError> {
        coded("info", info, 4).map(Self::new)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl MicoIndication (value) "9.11.3.31" octets 1 {
        raai "RAAI": 0 1 1,
        sprti "SPRTI": 0 2 1,
    }
}
crate::common::field_table::table_ie!(MicoIndication, octet, 1..=1, receives 1);

impl MicoIndication {
    /// Creates the IE from the flags RAAI (all PLMN registration area) and
    /// SPRTI (strictly periodic registration timer).
    pub fn from_flags(raai: bool, sprti: bool) -> Self {
        let mut v: u8 = 0;
        if raai {
            v |= 0x01;
        }
        if sprti {
            v |= 0x02;
        }
        Self::new(v)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl N5gcIndication (value) "9.11.3.72" octets 1 {
        n5gc "N5GCREG": 0 1 1,
    }
}
crate::common::field_table::table_ie!(N5gcIndication, octet, 1..=1, receives 1);

impl N5gcIndication {
    /// Creates the IE from the flag N5GCREG: the registration is for an N5GC
    /// device.
    pub fn from_n5gc(n5gc: bool) -> Self {
        Self::new(if n5gc { 0x01 } else { 0x00 })
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl NetworkSlicingIndication (value) "9.11.3.36" octets 1 {
        nssci "NSSCI": 0 1 1,
        dcni "DCNI": 0 2 1,
    }
}
crate::common::field_table::table_ie!(NetworkSlicingIndication, octet, 1..=1, receives 1);

impl NetworkSlicingIndication {
    /// Creates the IE from the flags NSSCI (the subscription to network slicing
    /// changed) and DCNI (the UE used the default configured NSSAI).
    pub fn from_flags(nssci: bool, dcni: bool) -> Self {
        let mut v: u8 = 0;
        if nssci {
            v |= 0x01;
        }
        if dcni {
            v |= 0x02;
        }
        Self::new(v)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl NssaiInclusionMode (value) "" octets 1 {
        mode "MODE": 0 1 2 as NssaiInclusionModeValue,
    }
}
crate::common::field_table::table_ie!(NssaiInclusionMode, octet, 1..=1, receives 1, code);

impl NssaiInclusionMode {
    /// Creates the IE from an NSSAI inclusion mode.
    pub fn from_mode(mode: NssaiInclusionModeValue) -> core::result::Result<Self, ValueError> {
        coded("mode", mode, 2).map(Self::new)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl PriorityIndicator (value) "9.11.3.91" octets 1 {
        mpsi "MPSI": 0 1 1,
        mcsi "MCSI": 0 2 1,
    }
}
crate::common::field_table::table_ie!(PriorityIndicator, octet, 1..=1, receives 1);

impl PriorityIndicator {
    /// Returns whether access identity 1 is valid (MPSI).
    pub fn access_identity_1_valid(&self) -> bool {
        self.mpsi()
    }

    /// Returns whether access identity 2 is valid (MCSI).
    pub fn access_identity_2_valid(&self) -> bool {
        self.mcsi()
    }

    /// Creates the IE from the flags MPSI (access identity 1 is valid) and MCSI
    /// (access identity 2 is valid).
    pub fn from_flags(mpsi: bool, mcsi: bool) -> Self {
        Self::new((mpsi as u8) | ((mcsi as u8) << 1))
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl RequestType (value) "" octets 1 {
        request_type "REQUEST-TYPE": 0 1 3 as RequestTypeValue,
    }
}
crate::common::field_table::table_ie!(RequestType, octet, 1..=1, receives 1, code);

impl RequestType {
    /// Returns whether this is an initial request.
    pub fn is_initial(&self) -> bool {
        self.request_type().effective() == RequestTypeValue::InitialRequest
    }

    /// Returns whether this is a request for an existing PDU session.
    pub fn is_existing(&self) -> bool {
        self.request_type().effective() == RequestTypeValue::ExistingPduSession
    }

    /// Returns whether this is an emergency request, initial or for an existing
    /// PDU session.
    pub fn is_emergency(&self) -> bool {
        matches!(
            self.request_type().effective(),
            RequestTypeValue::InitialEmergencyRequest
                | RequestTypeValue::ExistingEmergencyPduSession
        )
    }

    /// Creates the IE from the type of the request.
    pub fn from_request_type(rt: RequestTypeValue) -> core::result::Result<Self, ValueError> {
        coded("request-type", rt, 3).map(Self::new)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "a defined request type, bit 4 clear";
    /// Returns whether a sender may send this value: a defined type, and a zero
    /// spare bit.
    pub fn is_well_formed(&self) -> bool {
        self.value & !0x07 == 0 && RequestTypeValue::named(self.value & 0x07).is_some()
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl SmsIndication (value) "9.11.3.50A" octets 1 {
        sai "SAI": 0 1 1,
    }
}
crate::common::field_table::table_ie!(SmsIndication, octet, 1..=1, receives 1);

impl SmsIndication {
    /// Creates the IE from the flag SAI: SMS over NAS is available.
    pub fn from_sai(sai: bool) -> Self {
        Self::new(if sai { 0x01 } else { 0x00 })
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl SscMode (value) "" octets 1 {
        mode "MODE": 0 1 3 as SscModeValue,
    }
}
crate::common::field_table::table_ie!(SscMode, octet, 1..=1, receives 1, code);

impl SscMode {
    /// Creates the IE from an SSC mode.
    pub fn from_mode(mode: SscModeValue) -> core::result::Result<Self, ValueError> {
        coded("mode", mode, 3).map(Self::new)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "a defined SSC mode, bit 4 clear";
    /// Returns whether a sender may send this value: a defined code and a zero
    /// spare bit.
    pub fn is_well_formed(&self) -> bool {
        self.value & !0x07 == 0 && SscModeValue::named(self.value & 0x07).is_some()
    }
}

// ---------------------------------------------------------------------------
// TV types (1-byte value)
// ---------------------------------------------------------------------------

impl PduSessionIdentity2 {
    /// Returns the PDU session identity.
    pub fn pdu_session_id(&self) -> u8 {
        self.value
    }

    /// Creates the IE from a PDU session identity.
    pub fn from_pdu_session_id(id: u8) -> Self {
        Self::new(id)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "a PDU session identity from 1 to 15";
    /// Returns whether the identity is 1 to 15 (TS 24.007 table 11.2.3.1b.1).
    pub fn is_well_formed(&self) -> bool {
        (1..=15).contains(&self.value)
    }
}

// ---------------------------------------------------------------------------
// TV-fixed types (multi-byte value)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// V types
// ---------------------------------------------------------------------------

impl IntegrityProtectionMaximumDataRate {
    /// Returns the maximum uplink rate.
    pub fn ul(&self) -> Option<MaxDataRate> {
        Some(MaxDataRate::from_value((self.value >> 8) as u8).effective())
    }
    /// Returns the maximum downlink rate.
    pub fn dl(&self) -> Option<MaxDataRate> {
        Some(MaxDataRate::from_value((self.value & 0xFF) as u8).effective())
    }
    /// Returns the octet of the uplink rate.
    pub fn ul_raw(&self) -> u8 {
        (self.value >> 8) as u8
    }
    /// Returns the octet of the downlink rate.
    pub fn dl_raw(&self) -> u8 {
        (self.value & 0xFF) as u8
    }

    /// Creates the IE from the uplink and the downlink rate (§9.11.4.7).
    pub fn from_rates(ul: MaxDataRate, dl: MaxDataRate) -> Self {
        Self::new(((u16::from(u8::from(ul))) << 8) | (u16::from(u8::from(dl))))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "a defined rate for uplink and for downlink";
    /// Returns whether a sender may send this value: two defined rates.
    pub fn is_well_formed(&self) -> bool {
        MaxDataRate::named(self.ul_raw()).is_some() && MaxDataRate::named(self.dl_raw()).is_some()
    }
}

impl MaximumNumberOfSupportedPacketFilters<'_> {
    /// Returns the number of packet filters that the UE supports, or 0 if the
    /// IE does not have two octets.
    pub fn max_filters(&self) -> u16 {
        if self.value.len() < 2 {
            return 0;
        }
        (((self.value[0] as u16) << 3) | ((self.value[1] as u16) >> 5)) & 0x7FF
    }

    /// Creates the IE from a number of packet filters, 17 to 1024 (§9.11.4.9).
    pub fn from_max_filters(n: u16) -> core::result::Result<Self, ValueError> {
        within("maximum-number-of-supported-packet-filters", n, 17, 1024)?;
        let b0 = (n >> 3) as u8;
        let b1 = ((n & 0x07) << 5) as u8;
        Ok(Self::new([b0, b1]))
    }

    /// Returns whether the spare bits of the second octet are zero.
    pub fn spare_bits_are_zero(&self) -> bool {
        self.value.get(1).copied().unwrap_or(0) & 0x1F == 0
    }

    /// Returns an error if a sender may not send this value (§9.11.4.9).
    pub fn validate_strict(&self) -> Result<()> {
        if self.value.len() != 2 {
            return Err(Error::DecodingError(format!(
                "invalid maximum number of supported packet filters: expected 2 octets, found {}",
                self.value.len()
            )));
        }
        if !self.spare_bits_are_zero() {
            return Err(Error::DecodingError(
                "invalid maximum number of supported packet filters: expected spare bits of zero"
                    .into(),
            ));
        }
        if !(17..=1024).contains(&self.max_filters()) {
            return Err(Error::DecodingError(format!(
                "invalid maximum number of supported packet filters: expected 17 to 1024, found {}",
                self.max_filters()
            )));
        }
        Ok(())
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "two octets: 17 to 1024 packet filters, the spare bits clear (TS 24.501 §9.11.4.9)";
    /// Returns whether a sender may send this value (§9.11.4.9).
    pub fn is_well_formed(&self) -> bool {
        self.validate_strict().is_ok()
    }
}

// ---------------------------------------------------------------------------
// LV types
// ---------------------------------------------------------------------------

impl Abba<'_> {
    /// Returns the octets of the ABBA.
    pub fn abba(&self) -> &[u8] {
        &self.value
    }
}

// ---------------------------------------------------------------------------
// TLV types — commonly used
// ---------------------------------------------------------------------------

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl Additional5gSecurityInformation<'_> (value) "" octets 1 {
        rinmr "RINMR": 0 2 1,
        hdp "HDP": 0 1 1,
    }
}
crate::common::field_table::table_ie!(Additional5gSecurityInformation, octets, 1..=1, receives 1);

impl Additional5gSecurityInformation<'_> {
    /// Creates the IE from the flags RINMR (the UE sends its initial NAS
    /// message again) and HDP (the K_AMF is derived again).
    pub fn from_flags(rinmr: bool, hdp: bool) -> Self {
        let mut v: u8 = 0;
        if rinmr {
            v |= 0x02;
        }
        if hdp {
            v |= 0x01;
        }
        Self::new([v])
    }
}

impl IntraN1ModeNasTransparentContainer<'_> {
    fn ensure_value_len(&mut self) -> &mut [u8] {
        self.value.resize(7, 0);
        &mut self.value
    }

    /// Returns the message authentication code.
    pub fn message_authentication_code(&self) -> Option<u32> {
        Some(u32::from_be_bytes(copy_array::<4>(self.value.get(0..4)?)?))
    }

    /// Returns the octet of the security algorithms.
    pub fn security_algorithms(&self) -> Option<SecurityAlgorithms> {
        self.value.get(4).copied().map(SecurityAlgorithms::new)
    }

    /// Returns whether a new K_AMF is derived.
    pub fn k_amf_change_flag(&self) -> Option<bool> {
        self.value.get(5).map(|octet| octet & 0x10 != 0)
    }

    /// Returns the NAS key set identifier, with its TSC flag in bit 4.
    pub fn key_set_identifier(&self) -> Option<KeySetIdentifier> {
        self.value
            .get(5)
            .map(|octet| KeySetIdentifier::new(octet & 0x0F))
    }

    /// Returns the sequence number.
    pub fn sequence_number(&self) -> Option<u8> {
        self.value.get(6).copied()
    }

    /// Sets the message authentication code.
    pub fn set_message_authentication_code(&mut self, mac: u32) -> &mut Self {
        self.ensure_value_len()[0..4].copy_from_slice(&mac.to_be_bytes());
        self
    }

    /// Sets the octet of the security algorithms.
    pub fn set_security_algorithms(&mut self, algorithms: SecurityAlgorithms) -> &mut Self {
        self.ensure_value_len()[4] = algorithms.value;
        self
    }

    /// Sets whether a new K_AMF is derived.
    pub fn set_k_amf_change_flag(&mut self, k_amf_change_flag: bool) -> &mut Self {
        let octet = &mut self.ensure_value_len()[5];
        *octet = (*octet & 0x0F) | if k_amf_change_flag { 0x10 } else { 0x00 };
        self
    }

    /// Sets the key set identifier. It keeps the K_AMF change flag.
    pub fn set_key_set_identifier(&mut self, key_set_identifier: KeySetIdentifier) -> &mut Self {
        let octet = &mut self.ensure_value_len()[5];
        *octet = (*octet & 0x10) | (key_set_identifier.value & 0x0F);
        self
    }

    /// Sets the sequence number.
    pub fn set_sequence_number(&mut self, sequence_number: u8) -> &mut Self {
        self.ensure_value_len()[6] = sequence_number;
        self
    }

    /// Creates the IE from its fields.
    pub fn from_fields(
        message_authentication_code: u32,
        security_algorithms: SecurityAlgorithms,
        k_amf_change_flag: bool,
        key_set_identifier: KeySetIdentifier,
        sequence_number: u8,
    ) -> Self {
        let mut ie = Self::new([0; 7]);
        ie.set_message_authentication_code(message_authentication_code)
            .set_security_algorithms(security_algorithms)
            .set_k_amf_change_flag(k_amf_change_flag)
            .set_key_set_identifier(key_set_identifier)
            .set_sequence_number(sequence_number);
        ie
    }
}

impl S1ModeToN1ModeNasTransparentContainer<'_> {
    fn ensure_value_len(&mut self) -> &mut [u8] {
        self.value.resize(8, 0);
        &mut self.value
    }

    /// Returns the message authentication code.
    pub fn message_authentication_code(&self) -> Option<u32> {
        Some(u32::from_be_bytes(copy_array::<4>(self.value.get(0..4)?)?))
    }

    /// Returns the octet of the security algorithms.
    pub fn security_algorithms(&self) -> Option<SecurityAlgorithms> {
        self.value.get(4).copied().map(SecurityAlgorithms::new)
    }

    /// Returns the next hop chaining counter (NCC).
    pub fn ncc(&self) -> Option<u8> {
        self.value.get(5).map(|octet| (octet >> 4) & 0x07)
    }

    /// Returns the NAS key set identifier, with its TSC flag in bit 4.
    pub fn key_set_identifier(&self) -> Option<KeySetIdentifier> {
        self.value
            .get(5)
            .map(|octet| KeySetIdentifier::new(octet & 0x0F))
    }

    /// Returns whether the spare octets 9 and 10 are zero (§9.11.2.9).
    pub fn spare_octets_are_zero(&self) -> bool {
        self.value.get(6).copied().unwrap_or(0) == 0 && self.value.get(7).copied().unwrap_or(0) == 0
    }

    /// Sets the message authentication code.
    pub fn set_message_authentication_code(&mut self, mac: u32) -> &mut Self {
        self.ensure_value_len()[0..4].copy_from_slice(&mac.to_be_bytes());
        self
    }

    /// Sets the octet of the security algorithms.
    pub fn set_security_algorithms(&mut self, algorithms: SecurityAlgorithms) -> &mut Self {
        self.ensure_value_len()[4] = algorithms.value;
        self
    }

    /// Sets the NCC, 0 to 7. It keeps the key set identifier.
    pub fn set_ncc(&mut self, ncc: u8) -> core::result::Result<&mut Self, ValueError> {
        within("ncc", ncc, 0, 7)?;
        let octet = &mut self.ensure_value_len()[5];
        *octet = (*octet & 0x0F) | (ncc << 4);
        Ok(self)
    }

    /// Sets the key set identifier. It keeps the NCC bits.
    pub fn set_key_set_identifier(&mut self, key_set_identifier: KeySetIdentifier) -> &mut Self {
        let octet = &mut self.ensure_value_len()[5];
        *octet = (*octet & 0x70) | (key_set_identifier.value & 0x0F);
        self
    }

    /// Sets octets 9 and 10 to zero.
    pub fn set_zeroed_spare_octets(&mut self) -> &mut Self {
        let value = self.ensure_value_len();
        value[6] = 0;
        value[7] = 0;
        self
    }

    /// Creates the IE from its fields. The next hop chaining counter is 0 to 7.
    pub fn from_fields(
        message_authentication_code: u32,
        security_algorithms: SecurityAlgorithms,
        ncc: u8,
        key_set_identifier: KeySetIdentifier,
    ) -> core::result::Result<Self, ValueError> {
        let mut ie = Self::new([0; 8]);
        ie.set_message_authentication_code(message_authentication_code)
            .set_security_algorithms(security_algorithms)
            .set_ncc(ncc)?
            .set_key_set_identifier(key_set_identifier)
            .set_zeroed_spare_octets();
        Ok(ie)
    }
}

impl TimeDuration<'_> {
    /// Returns the time in seconds (§9.11.2.19), or `None` if the IE is too
    /// short.
    pub fn seconds(&self) -> Option<u32> {
        crate::common::ts24301::read_time_duration(&self.value)
    }

    /// Sets the time in seconds.
    pub fn set_seconds(&mut self, seconds: u32) -> core::result::Result<&mut Self, ValueError> {
        within("seconds", seconds, 0, 0x00FF_FFFF)?;
        self.value = seconds.to_be_bytes()[1..].to_vec().into();
        Ok(self)
    }

    /// Creates the IE from a time in seconds.
    pub fn from_seconds(seconds: u32) -> core::result::Result<Self, ValueError> {
        within("seconds", seconds, 0, 0x00FF_FFFF)?;
        Ok(Self::new(
            Octets::from(&seconds.to_be_bytes()[1..]).into_owned(),
        ))
    }
}

const FGMM_CAPABILITY_MAX_CONTENT_OCTETS: usize = 13;
const FGMM_CAPABILITY_SPARE_ONLY_START_INDEX: usize = 11;

// Flag accessors: the value octet index (0 is octet 3 on the wire) and
// the bit as numbered in TS 24.501 §9.11.3.1 (bit 8 is the most significant).
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl GmmCapability<'_> (value) "9.11.3.1" octets 13 {
        sgc "SGC": 0 8 1,
        iphc_cp_ciot "5G-IPHC-CP CIoT": 0 7 1,
        n3_data "N3 data": 0 6 1,
        cp_ciot "5G-CP CIoT": 0 5 1,
        restrict_ec "RestrictEC": 0 4 1,
        lpp "LPP": 0 3 1,
        ho_attach "HO attach": 0 2 1,
        s1_mode "S1 mode": 0 1 1,
        racs "RACS": 1 8 1,
        nssaa "NSSAA": 1 7 1,
        lcs_5g "5G-LCS": 1 6 1,
        v2x_cnpc5 "V2XCNPC5": 1 5 1,
        v2x_cepc5 "V2XCEPC5": 1 4 1,
        v2x "V2X-Uu": 1 3 1,
        up_ciot "5G-UP CIoT": 1 2 1,
        srvcc_5g "5GSRVCC": 1 1 1,
        prose_l2_relay "5G ProSe-l2relay": 2 8 1,
        prose_dc "5G ProSe-dc": 2 7 1,
        prose_dd "5G ProSe-dd": 2 6 1,
        er_nssai "ER-NSSAI": 2 5 1,
        ehc_cp_ciot "5G-EHC-CP CIoT": 2 4 1,
        multiple_up "multipleUP": 2 3 1,
        wusa "WUSA": 2 2 1,
        cag "CAG": 2 1 1,
        pr "PR": 3 8 1,
        rpr "RPR": 3 7 1,
        piv "PIV": 3 6 1,
        ncr "NCR": 3 5 1,
        nr_pssi "NR-PSSI": 3 4 1,
        prose_l3_remote "5G ProSe-l3rmt": 3 3 1,
        prose_l2_remote "5G ProSe-l2rmt": 3 2 1,
        prose_l3_relay "5G ProSe-l3relay": 3 1 1,
        mpsiu "MPSIU": 4 8 1,
        uas "UAS": 4 7 1,
        nsag "NSAG": 4 6 1,
        ex_cag "Ex-CAG": 4 5 1,
        ssnpnsi "SSNPNSI": 4 4 1,
        event_notification "EventNotification": 4 3 1,
        mint "MINT": 4 2 1,
        nssrg "NSSRG": 4 1 1,
        sbts "SBTS": 5 8 1,
        nsr "NSR": 5 7 1,
        ladn_ds "LADN-DS": 5 6 1,
        ran_timing "RAN timing": 5 5 1,
        eci "ECI": 5 4 1,
        esi "ESI": 5 3 1,
        rcman "RCMAN": 5 2 1,
        rcmap "RCMAP": 5 1 1,
        prose_l2_endpoint "5G ProSe-l2end": 6 8 1,
        prose_l3_u2u_relay "5G ProSe-l3U2U relay": 6 7 1,
        prose_l2_u2u_relay "5G ProSe-l2U2U relay": 6 6 1,
        rslps "RSLPS": 6 5 1,
        sbns "SBNS": 6 4 1,
        un_per "UN-PER": 6 3 1,
        a2x_npc5 "A2XNPC5": 6 2 1,
        a2x_epc5 "A2XEPC5": 6 1 1,
        a2x_uu "A2X-Uu": 7 8 1,
        slvi "SLVI": 7 7 1,
        temp_ns "TempNS": 7 6 1,
        supl "SUPL": 7 5 1,
        lcs_upp "LCS-UPP": 7 4 1,
        pns "PNS": 7 3 1,
        rslp "RSLP": 7 2 1,
        prose_l3_endpoint "5G ProSe-l3end": 7 1 1,
        lp_wus_psai "LP-WUSPSAI-SI": 8 8 1,
        atuc "ATUC": 8 7 1,
        rslppu "RSLPPU": 8 6 1,
        rslpvu "RSLPVU": 8 5 1,
        nsuc "NSUC": 8 4 1,
        rslpl "RSLPL": 8 3 1,
        nvl_satnr "NVL-SATNR": 8 2 1,
        mcsiu "MCSIU": 8 1 1,
        lwd "LWD": 9 8 1,
        ef5l "EF5L": 9 7 1,
        mint_eps "MINT-EPS": 9 6 1,
        prose_l2_im_relay "5G ProSe-L2IMrelay": 9 5 1,
        prose_l3_im_relay "5G ProSe-L3IMrelay": 9 4 1,
        mlcsup "MLCSUP": 9 3 1,
        prose_mci "5G ProSe-MCI": 9 2 1,
        ophpae "OPHPAE": 9 1 1,
        non_sat_lsp "NonSATLSP": 10 1 1,
        nssaa_epc "NSSAA-EPC": 10 2 1,
        aiot_ue_reader "AIoTUR": 10 3 1,
        lcscdl "LCSCDL": 10 4 1,
    }
}
crate::common::field_table::table_ie!(GmmCapability, octets, 1..=13, receives 0, trailing);

impl GmmCapability<'_> {
    // ──────────────────────────────────────────────────────────────────
    // Construction / raw access
    // ──────────────────────────────────────────────────────────────────

    /// Creates a 5GMM capability of one octet from the usual flags of Release
    /// 15.
    ///
    /// Use the setters or [`Self::from_octets`] for the other flags.
    #[allow(clippy::too_many_arguments)]
    pub fn from_flags(
        sgc: bool,
        iphc_cp_ciot: bool,
        n3_data: bool,
        cp_ciot: bool,
        restrict_ec: bool,
        lpp: bool,
        ho_attach: bool,
        s1_mode: bool,
    ) -> Self {
        let mut b: u8 = 0;
        if sgc {
            b |= 0x80;
        }
        if iphc_cp_ciot {
            b |= 0x40;
        }
        if n3_data {
            b |= 0x20;
        }
        if cp_ciot {
            b |= 0x10;
        }
        if restrict_ec {
            b |= 0x08;
        }
        if lpp {
            b |= 0x04;
        }
        if ho_attach {
            b |= 0x02;
        }
        if s1_mode {
            b |= 0x01;
        }
        Self::new([b])
    }

    /// Creates the IE from its octets, 1 to 13. `octets[0]` is octet 3 of the
    /// specification.
    ///
    /// The spare bits must be zero (§9.11.3.1). Bits 2 and 3 of octet 13 can be
    /// set, because Release 20 defines them.
    pub fn from_octets(octets: Vec<u8>) -> core::result::Result<Self, ValueError> {
        let limit = FGMM_CAPABILITY_MAX_CONTENT_OCTETS;
        sized("5gmm-capability", "octets", octets.len(), 1, limit)?;
        if octets.get(10).is_some_and(|octet| octet & 0xf0 != 0)
            || octets
                .iter()
                .skip(FGMM_CAPABILITY_SPARE_ONLY_START_INDEX)
                .any(|octet| *octet != 0)
        {
            let rule = "spare bits of zero: bits 8 to 5 of octet 13, and octets 14 and 15";
            return Err(ValueError::combination("5gmm-capability", rule));
        }
        Ok(Self::new(octets))
    }

    /// Returns whether the spare bits of octets 13 to 15 are zero.
    ///
    /// Bits 2 and 3 of octet 13 are not checked: V20.1.0 defines them, and
    /// V19.8.0 does not.
    pub fn spare_octets_are_zero(&self) -> bool {
        self.value.get(10).is_none_or(|octet| octet & 0xf0 == 0)
            && self
                .value
                .iter()
                .skip(FGMM_CAPABILITY_SPARE_ONLY_START_INDEX)
                .all(|octet| *octet == 0)
    }

    /// Checks the length and the spare bits (§9.11.3.1). See
    /// [`Self::spare_octets_are_zero`].
    pub fn validate_strict(&self) -> Result<()> {
        if self.value.is_empty() {
            return Err(Error::DecodingError(
                "invalid 5GMM capability: expected 1 to 13 octets, found none".into(),
            ));
        }
        if self.value.len() > FGMM_CAPABILITY_MAX_CONTENT_OCTETS {
            return Err(Error::DecodingError(format!(
                "invalid 5GMM capability: expected at most 13 octets, found {}",
                self.value.len()
            )));
        }
        if !self.spare_octets_are_zero() {
            return Err(Error::DecodingError(
                "invalid 5GMM capability: expected spare bits of zero in octets 13 to 15".into(),
            ));
        }
        Ok(())
    }

    /// Returns an octet of the value, or zero if the IE does not have it.
    /// `octet(1)` is octet 3 of the specification.
    pub fn octet(&self, index: usize) -> u8 {
        if index == 0 {
            return 0;
        }
        self.value.get(index - 1).copied().unwrap_or(0)
    }
}

oxirush_utils::named_values! {
    /// The length of the DRX cycle (§9.11.3.2A).
    pub enum DrxValue "TS 24.501 §9.11.3.2A" bits 4 others as 0x00 {
        0x00 NotSpecified "not specified" tree "not-specified",
        0x01 Cycle32 "T = 32" tree "cycle32",
        0x02 Cycle64 "T = 64" tree "cycle64",
        0x03 Cycle128 "T = 128" tree "cycle128",
        0x04 Cycle256 "T = 256" tree "cycle256",
    }
}
crate::common::enums::values_readable!(DrxValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl DrxParameters<'_> (value) "" octets 1 {
        drx_value "DRX-VALUE": 0 1 4 as DrxValue,
    }
}
crate::common::field_table::table_ie!(DrxParameters, octets, 1..=1, receives 1, name);

impl DrxParameters<'_> {
    /// Creates the IE from the length of the DRX cycle.
    pub fn from_drx_value(drx: DrxValue) -> core::result::Result<Self, ValueError> {
        coded("drx-value", drx, 4).map(|octet| Self::new([octet]))
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl UpdateType<'_> (value) "9.11.3.9A" octets 1 {
        sms_requested "SMS requested": 0 1 1,
        ng_ran_rcu "NG-RAN-RCU": 0 2 1,
        pnb_ciot "5GS PNB-CIoT": 0 3 2 as PreferredCiotBehavior,
        eps_pnb_ciot "EPS-PNB-CIoT": 0 5 2 as PreferredCiotBehavior,
    }
}
crate::common::field_table::table_ie!(UpdateType, octets, 1..=1, receives 1);

impl Default for UpdateType<'_> {
    fn default() -> Self {
        Self::new([0])
    }
}

// The 5GSM capability (TS 24.501 §9.11.4.1): its fields, then its flags.
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl GsmCapability<'_> (value) "9.11.4.1" octets 13 {
        atsss_st "ATSSS-ST": 0 4 4 as AtsssSteeringFunctionality,
        atsss_ll "ATSSS-LL": 1 4 2 as AtsssLowLayerFunctionality,
        tpmic "TPMIC": 0 8 1,
        ept_s1 "EPT-S1": 0 3 1,
        mh6_pdu "MH6-PDU": 0 2 1,
        rqos "RQoS": 0 1 1,
        mpquic_ip "MPQUIC-IP": 1 8 1,
        mpquic_udp "MPQUIC-UDP": 1 7 1,
        mptcp "MPTCP": 1 6 1,
        rtpmmii "RTPMMII": 1 3 1,
        sdnaepc "SDNAEPC": 1 2 1,
        apmqf "APMQF": 1 1 1,
        e8pcpdei "E8PCPDEI": 2 2 1,
        mpquic_e "MPQUIC-E": 2 1 1,
    }
}
crate::common::field_table::table_ie!(GsmCapability, octets, 1..=13, receives 0, trailing);

impl GsmCapability<'_> {
    /// Creates a 5GSM capability of one octet from the usual flags of Release
    /// 15.
    pub fn from_flags(
        tpmic: bool,
        atsss_st: AtsssSteeringFunctionality,
        ept_s1: bool,
        mh6_pdu: bool,
        rqos: bool,
    ) -> core::result::Result<Self, ValueError> {
        let mut b = coded("atsss-st", atsss_st, 4)? << 3;
        if tpmic {
            b |= 0x80;
        }
        if ept_s1 {
            b |= 0x04;
        }
        if mh6_pdu {
            b |= 0x02;
        }
        if rqos {
            b |= 0x01;
        }
        Ok(Self::new([b]))
    }

    /// Creates the IE from its octets, 1 to 13.
    pub fn from_octets(octets: Vec<u8>) -> core::result::Result<Self, ValueError> {
        sized("5gsm-capability", "octets", octets.len(), 1, 13)?;
        let defined = "a defined value";
        let steering = (octets[0] >> 3) & 0x0F;
        if AtsssSteeringFunctionality::named(steering).is_none() {
            return Err(ValueError::value("atsss-st", steering, defined));
        }
        if let Some(low_layer) = octets.get(1).map(|octet| (octet >> 3) & 0x03)
            && AtsssLowLayerFunctionality::named(low_layer).is_none()
        {
            return Err(ValueError::value("atsss-low-layer", low_layer, defined));
        }
        if octets.get(2).is_some_and(|octet| (octet & !0x03) != 0)
            || octets.iter().skip(3).any(|octet| *octet != 0)
        {
            let rule = "spare bits of zero: bits 8 to 3 of octet 5, and the octets after it";
            return Err(ValueError::combination("5gsm-capability", rule));
        }
        Ok(Self::new(octets))
    }

    /// Returns an octet of the value, or zero if the IE does not have it.
    /// `octet(1)` is octet 3 of the specification.
    pub fn octet(&self, index: usize) -> u8 {
        if index == 0 {
            return 0;
        }
        self.value.get(index - 1).copied().unwrap_or(0)
    }
}

impl Default for GsmCapability<'_> {
    fn default() -> Self {
        Self::new([0])
    }
}

oxirush_utils::named_values! {
    /// The steering functionalities and steering modes of ATSSS that a UE
    /// supports.
    pub enum AtsssSteeringFunctionality "TS 24.501 Table 9.11.4.1.1" bits 8 {
        0x00 NotSupported "not supported" tree "not-supported",
        0x01 LowLayerAnySteering "low-layer any steering" tree "low-layer-any-steering",
        0x02 MptcpAnyAndLowLayerActiveStandby "MPTCP any and low-layer active standby" tree "mptcp-any-and-low-layer-active-standby",
        0x03 MptcpAnyAndLowLayerAny "MPTCP any and low-layer any" tree "mptcp-any-and-low-layer-any",
    }
}
crate::common::enums::values_readable!(AtsssSteeringFunctionality);

oxirush_utils::named_values! {
    /// Whether the UE supports the low-layer functionality (ATSSS-LL) of ATSSS.
    pub enum AtsssLowLayerFunctionality "TS 24.501 Table 9.11.4.1.1" bits 8 {
        0x00 NotSupported "not supported" tree "not-supported",
        0x01 ActiveStandbyOnly "active standby only" tree "active-standby-only",
        0x02 AnySteering "any steering" tree "any-steering",
    }
}
crate::common::enums::values_readable!(AtsssLowLayerFunctionality);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl GsmCongestionReAttemptIndicator<'_> (value) "" octets 1 {
        abo "ABO": 0 1 1,
        catbo "CATBO": 0 2 1,
    }
}
crate::common::field_table::table_ie!(GsmCongestionReAttemptIndicator, octets, 1..=1, receives 1);

impl GsmCongestionReAttemptIndicator<'_> {
    /// Creates the IE from both flags.
    pub fn from_flags(abo: bool, catbo: bool) -> Self {
        let mut b = 0u8;
        if abo {
            b |= 0x01;
        }
        if catbo {
            b |= 0x02;
        }
        Self::new([b])
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl GsmNetworkFeatureSupport<'_> (value) "9.11.4.18" octets 1 {
        ept_s1 "EPT-S1": 0 1 1,
        naps "NAPS": 0 2 1,
    }
}
crate::common::field_table::table_ie!(GsmNetworkFeatureSupport, octets, 1..=1, receives 1);

impl GsmNetworkFeatureSupport<'_> {
    /// Creates the IE from both flags.
    pub fn from_flags(ept_s1: bool, naps: bool) -> Self {
        let mut b = 0u8;
        if ept_s1 {
            b |= 0x01;
        }
        if naps {
            b |= 0x02;
        }
        Self::new([b])
    }
}

impl MappedNssai<'_> {
    /// Returns the mapped S-NSSAIs, or `None` if one is malformed. Each has an
    /// SST, or an SST and an SD.
    pub fn try_parse_all(&self) -> Option<Vec<SNssaiContents>> {
        let mut entries = Vec::new();
        let mut pos = 0;
        while pos < self.value.len() {
            let entry_len = usize::from(*self.value.get(pos)?);
            pos += 1;
            if entry_len != 1 && entry_len != 4 {
                return None;
            }
            let end = pos.checked_add(entry_len)?;
            let snssai = SNssai::new(self.value.get(pos..end)?);
            entries.push(snssai.parse()?);
            pos = end;
        }
        (!entries.is_empty()).then_some(entries)
    }

    /// Returns the mapped S-NSSAIs, or an empty list if one is malformed.
    pub fn parse_all(&self) -> Vec<SNssaiContents> {
        self.try_parse_all().unwrap_or_default()
    }

    /// Creates the IE from 1 to 8 S-NSSAIs. Each has an SST, or an SST and an
    /// SD.
    pub fn from_snssais(snssais: &[SNssai]) -> core::result::Result<Self, ValueError> {
        counted("s-nssais", snssais.len(), 1, 8)?;
        let mut value = Vec::new();
        for (entry, s) in snssais.iter().enumerate() {
            if s.value.len() != 1 && s.value.len() != 4 || s.parse().is_none() {
                let rule = "an SST, or an SST and an SD";
                return Err(ValueError::combination("s-nssai", rule).at(entry));
            }
            value.push(s.value.len() as u8);
            value.extend_from_slice(&s.value);
        }
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "1 to 8 S-NSSAIs, each an SST, or an SST and an SD";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        snssai_list_is_well_formed(&self.value, 8)
    }
}

impl PduAddress<'_> {
    /// Returns the type of the PDU session.
    pub fn session_type(&self) -> Option<PduSessionTypeValue> {
        match self.session_type_raw() {
            0x01 => Some(PduSessionTypeValue::Ipv4),
            0x02 => Some(PduSessionTypeValue::Ipv6),
            0x03 => Some(PduSessionTypeValue::Ipv4v6),
            _ => None,
        }
    }

    /// Returns the type of the address, or `None` if it is not IPv4, IPv6 or
    /// IPv4v6 (§9.11.4.10).
    pub fn address_type(&self) -> Option<PduAddressTypeValue> {
        PduAddressTypeValue::named(self.session_type_raw() & 0x07)
    }

    /// Returns the code of the type of the PDU session.
    pub fn session_type_raw(&self) -> u8 {
        self.value.first().map(|b| b & 0x07).unwrap_or(0)
    }

    /// Returns the IPv4 address, if the type has one.
    pub fn ipv4(&self) -> Option<[u8; 4]> {
        match self.session_type() {
            Some(PduSessionTypeValue::Ipv4) if self.value.len() >= 5 => {
                Some([self.value[1], self.value[2], self.value[3], self.value[4]])
            }
            Some(PduSessionTypeValue::Ipv4v6) if self.value.len() >= 13 => Some([
                self.value[9],
                self.value[10],
                self.value[11],
                self.value[12],
            ]),
            _ => None,
        }
    }

    /// Returns the interface identifier of the IPv6 address, if the type has
    /// one.
    pub fn ipv6_interface_id(&self) -> Option<[u8; 8]> {
        match self.session_type() {
            Some(PduSessionTypeValue::Ipv6 | PduSessionTypeValue::Ipv4v6) => {
                self.value.get(1..9)?.try_into().ok()
            }
            _ => None,
        }
    }

    fn smf_ipv6_link_local_address_offset(&self) -> Option<usize> {
        if !self.smf_ipv6_ll_indicator() {
            return None;
        }
        match self.session_type() {
            Some(PduSessionTypeValue::Ipv4) if self.value.len() >= 21 => Some(5),
            Some(PduSessionTypeValue::Ipv6) if self.value.len() >= 25 => Some(9),
            Some(PduSessionTypeValue::Ipv4v6) if self.value.len() >= 29 => Some(13),
            _ => None,
        }
    }

    /// Returns the IPv6 link-local address of the SMF, if the IE has it.
    pub fn smf_ipv6_link_local_address(&self) -> Option<[u8; 16]> {
        let offset = self.smf_ipv6_link_local_address_offset()?;
        self.value
            .get(offset..offset + 16)
            .and_then(|bytes| bytes.try_into().ok())
    }

    /// Creates an IPv4 PDU address.
    pub fn from_ipv4(addr: [u8; 4]) -> Self {
        let mut v = vec![u8::from(PduSessionTypeValue::Ipv4)];
        v.extend_from_slice(&addr);
        Self::new(v)
    }

    /// Creates an IPv6 PDU address from its interface identifier.
    pub fn from_ipv6_iid(iid: [u8; 8]) -> Self {
        let mut v = vec![u8::from(PduSessionTypeValue::Ipv6)];
        v.extend_from_slice(&iid);
        Self::new(v)
    }

    /// Creates an IPv4v6 PDU address from IPv6 interface identifier and IPv4
    /// address.
    pub fn from_ipv4v6(iid: [u8; 8], ipv4: [u8; 4]) -> Self {
        let mut v = vec![u8::from(PduSessionTypeValue::Ipv4v6)];
        v.extend_from_slice(&iid);
        v.extend_from_slice(&ipv4);
        Self::new(v)
    }

    /// Returns whether the IE says that it has the IPv6 link-local address of
    /// the SMF.
    pub fn smf_ipv6_ll_indicator(&self) -> bool {
        self.value
            .first()
            .map(|b| (b >> 3) & 0x01 != 0)
            .unwrap_or(false)
    }

    /// Returns whether the spare bits of the first octet are zero.
    pub fn spare_bits_are_zero(&self) -> bool {
        self.value.first().copied().unwrap_or(0) & 0xF0 == 0
    }

    /// Creates an IPv4 PDU address with an additional SMF IPv6 link-local
    /// address.
    pub fn from_ipv4_with_smf_ipv6_link_local_address(
        addr: [u8; 4],
        smf_ipv6_link_local_address: [u8; 16],
    ) -> Self {
        let mut v = vec![(u8::from(PduSessionTypeValue::Ipv4)) | 0x08];
        v.extend_from_slice(&addr);
        v.extend_from_slice(&smf_ipv6_link_local_address);
        Self::new(v)
    }

    /// Creates an IPv6 PDU address with an additional SMF IPv6 link-local
    /// address.
    pub fn from_ipv6_iid_with_smf_ipv6_link_local_address(
        iid: [u8; 8],
        smf_ipv6_link_local_address: [u8; 16],
    ) -> Self {
        let mut v = vec![(u8::from(PduSessionTypeValue::Ipv6)) | 0x08];
        v.extend_from_slice(&iid);
        v.extend_from_slice(&smf_ipv6_link_local_address);
        Self::new(v)
    }

    /// Creates an IPv4v6 PDU address with an additional SMF IPv6 link-local
    /// address.
    pub fn from_ipv4v6_with_smf_ipv6_link_local_address(
        iid: [u8; 8],
        ipv4: [u8; 4],
        smf_ipv6_link_local_address: [u8; 16],
    ) -> Self {
        let mut v = vec![(u8::from(PduSessionTypeValue::Ipv4v6)) | 0x08];
        v.extend_from_slice(&iid);
        v.extend_from_slice(&ipv4);
        v.extend_from_slice(&smf_ipv6_link_local_address);
        Self::new(v)
    }

    fn required_value_length(&self) -> Option<usize> {
        // Bits 5 to 8 of octet 3 are spare (Table 9.11.4.10.1).
        let first = *self.value.first()?;
        let base = match self.address_type()? {
            PduAddressTypeValue::Other(_) => return None,
            PduAddressTypeValue::Ipv4 => 5,
            PduAddressTypeValue::Ipv6 => 9,
            PduAddressTypeValue::Ipv4v6 => 13,
        };
        Some(base + if first & 0x08 != 0 { 16 } else { 0 })
    }

    /// Returns whether a receiver accepts this value. It ignores octets after
    /// the defined ones (TS 24.007 §11.4.2).
    pub fn receiver_syntax_is_valid(&self) -> bool {
        self.required_value_length()
            .is_some_and(|required| self.value.len() >= required)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "an address of the length of its PDU session type, the spare bits clear";
    /// Returns whether a sender may send this value: the exact length of the
    /// type of the address, and zero spare bits.
    pub fn is_well_formed(&self) -> bool {
        self.spare_bits_are_zero() && self.required_value_length() == Some(self.value.len())
    }
}

oxirush_utils::named_values! {
    /// The type of a PDU address (§9.11.4.10).
    pub enum PduAddressTypeValue "TS 24.501 §9.11.4.10" bits 3 {
        0x01 Ipv4 "IPv4" tree "ipv4",
        0x02 Ipv6 "IPv6" tree "ipv6",
        0x03 Ipv4v6 "IPv4v6" tree "ipv4v6",
    }
}
crate::common::enums::values_readable!(PduAddressTypeValue);

impl PduSessionReactivationResult<'_> {
    /// Returns whether the network could not reactivate the user plane of the
    /// PDU session, 1 to 15.
    pub fn reactivation_failed(&self, session_id: u8) -> bool {
        if !(1..=15).contains(&session_id) {
            return false;
        }
        let byte_idx = (session_id / 8) as usize;
        let bit_idx = session_id % 8;
        self.value
            .get(byte_idx)
            .map(|byte| byte >> bit_idx & 1 != 0)
            .unwrap_or(false)
    }

    /// Returns the PDU sessions whose user plane the network could not or did
    /// not set up again.
    pub fn failed_sessions(&self) -> Vec<u8> {
        (1..=15)
            .filter(|session_id| self.reactivation_failed(*session_id))
            .collect()
    }

    /// Creates the IE from the PDU sessions whose user plane was not set up
    /// again, 1 to 15.
    pub fn from_failed_sessions(sessions: &[u8]) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(psi_bitmap(sessions)?))
    }
}

oxirush_utils::named_values! {
    /// Why the network rejects an S-NSSAI (§9.11.3.46).
    pub enum RejectedNssaiCause "TS 24.501 §9.11.3.46" bits 8 {
        0 NotAvailableInPlmnOrSnpn "not available in PLMN or SNPN" tree "not-available-in-plmn-or-snpn",
        1 NotAvailableInRegistrationArea "not available in registration area" tree "not-available-in-registration-area",
        2 AuthenticationOrAuthorizationFailedOrRevoked "authentication or authorization failed or revoked" tree "authentication-or-authorization-failed-or-revoked",
    }
}
crate::common::enums::values_readable!(RejectedNssaiCause);

impl RejectedNssai<'_> {
    /// The first eight entries, which a receiver stores; the octets after
    /// them are ignored (TS 24.501 §9.11.3.46).
    fn receiver_entries_raw(&self) -> Option<Vec<(u8, SNssai<'_>)>> {
        let mut result = Vec::new();
        let framed = self.scan_entries(8, |cause, snssai| {
            result.push((cause, SNssai::new(snssai)));
        });
        framed.then_some(result)
    }

    /// Calls `each` with the cause and the S-NSSAI of up to `limit` entries.
    /// Returns whether there is an entry and each one is framed.
    fn scan_entries<'s>(&'s self, limit: usize, mut each: impl FnMut(u8, &'s [u8])) -> bool {
        let mut remaining = self.value.as_slice();
        let mut count = 0;
        while let Some((&header, rest)) = remaining.split_first().filter(|_| count < limit) {
            let length = usize::from(header >> 4);
            let Some((snssai, rest)) = rest.split_at_checked(length) else {
                return false;
            };
            if !matches!(length, 1 | 4) {
                return false;
            }
            each(header & 0x0f, snssai);
            count += 1;
            remaining = rest;
        }
        count > 0
    }

    /// Returns the first 8 rejected S-NSSAIs. It leaves out those with a
    /// reserved cause, which [`Self::entries_raw`] returns.
    pub fn entries(&self) -> Vec<(RejectedNssaiCause, SNssaiContents)> {
        self.receiver_entries_raw()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(cause, snssai)| {
                Some((RejectedNssaiCause::named(cause)?, snssai.parse()?))
            })
            .collect()
    }

    /// Returns the first 8 rejected S-NSSAIs with the code of their cause,
    /// reserved codes too.
    pub fn entries_raw(&self) -> Vec<(u8, SNssaiContents)> {
        self.receiver_entries_raw()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(cause, snssai)| Some((cause, snssai.parse()?)))
            .collect()
    }

    /// Creates the IE from 1 to 8 pairs of a cause and an S-NSSAI.
    pub fn from_entries(
        entries: &[(RejectedNssaiCause, &SNssai)],
    ) -> core::result::Result<Self, ValueError> {
        let raw = entries
            .iter()
            .map(|(cause, snssai)| (u8::from(*cause), *snssai))
            .collect::<Vec<_>>();
        Self::from_entries_raw(&raw)
    }

    /// Creates the IE from 1 to 8 pairs of a cause and an S-NSSAI. The cause
    /// must be a defined one. The S-NSSAI has an SST, or an SST and an SD.
    pub fn from_entries_raw(entries: &[(u8, &SNssai)]) -> core::result::Result<Self, ValueError> {
        counted("rejected-s-nssais", entries.len(), 1, 8)?;
        let mut value = Vec::new();
        for (entry, &(cause, snssai)) in entries.iter().enumerate() {
            let len = snssai.value.len();
            if RejectedNssaiCause::named(cause).is_none() {
                return Err(ValueError::value("cause", cause, "a defined cause").at(entry));
            }
            if (len != 1 && len != 4) || snssai.parse().is_none() {
                let rule = "an SST, or an SST and an SD";
                return Err(ValueError::combination("s-nssai", rule).at(entry));
            }
            value.push(((len as u8) << 4) | cause);
            value.extend_from_slice(&snssai.value);
        }
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "at most eight rejected S-NSSAIs with defined causes";
    /// Returns whether a sender may send this value: at most eight entries.
    pub fn is_well_formed(&self) -> bool {
        let (mut count, mut defined) = (0, true);
        let framed = self.scan_entries(usize::MAX, |cause, _| {
            count += 1;
            defined &= RejectedNssaiCause::named(cause).is_some();
        });
        framed && defined && count <= 8
    }

    /// Returns whether a receiver can read the entries that it stores.
    pub fn receiver_syntax_is_valid(&self) -> bool {
        self.scan_entries(8, |_, _| {})
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl UeUsageSetting<'_> (value) "" octets 1 {
        data_centric "DATA-CENTRIC": 0 1 1,
    }
}
crate::common::field_table::table_ie!(UeUsageSetting, octets, 1..=1, receives 1);

impl UeUsageSetting<'_> {
    /// Creates the IE from the usage setting: data centric, or voice centric.
    pub fn from_data_centric(data_centric: bool) -> Self {
        Self::new([if data_centric { 0x01 } else { 0x00 }])
    }
}

impl UplinkDataStatus<'_> {
    /// Returns whether the PDU session `session_id`, 1 to 15, has uplink data.
    pub fn has_data(&self, session_id: u8) -> bool {
        if !(1..=15).contains(&session_id) {
            return false;
        }
        let byte_idx = (session_id / 8) as usize;
        let bit_idx = session_id % 8;
        self.value
            .get(byte_idx)
            .map(|b| (b >> bit_idx) & 1 != 0)
            .unwrap_or(false)
    }

    /// Returns the identities of the PDU sessions with uplink data.
    pub fn sessions_with_data(&self) -> Vec<u8> {
        (1..=15).filter(|&id| self.has_data(id)).collect()
    }

    /// Creates the IE from the identities, 1 to 15, of the PDU sessions with
    /// pending uplink data.
    pub fn from_sessions(sessions: &[u8]) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(psi_bitmap(sessions)?))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "2 to 32 octets with PSI(0) clear and the octets after the second zero (TS 24.501 §9.11.3.57)";
    /// Returns whether a sender may send this value: at most 32 octets, where
    /// the bit of identity 0 and the octets after the second are zero
    /// (§9.11.3.57).
    pub fn is_well_formed(&self) -> bool {
        (2..=32).contains(&self.value.len())
            && self.value[0] & 0x01 == 0
            && self.value[2..].iter().all(|octet| *octet == 0)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ReAttemptIndicator<'_> (value) "9.11.4.17" octets 1 {
        ratc_not_allowed "RATC": 0 1 1,
        eplmnc_not_allowed "EPLMNC": 0 2 1,
    }
}
crate::common::field_table::table_ie!(ReAttemptIndicator, octets, 1..=1, receives 0, trailing);

impl ReAttemptIndicator<'_> {
    /// Creates the IE from the two flags of the table, both of which say what
    /// is not allowed.
    pub fn from_flags(eplmnc_not_allowed: bool, ratc_not_allowed: bool) -> Self {
        let mut v: u8 = 0;
        if eplmnc_not_allowed {
            v |= 0x02;
        }
        if ratc_not_allowed {
            v |= 0x01;
        }
        Self::new([v])
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "one octet with all six spare bits clear";
    /// Returns whether a sender may send this value: one octet with zero spare
    /// bits.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [octet] if octet & 0xfc == 0)
    }
}

oxirush_utils::named_values! {
    /// The redundancy sequence number (RSN) of a PDU session (§9.11.4.33).
    pub enum RsnValue "TS 24.501 §9.11.4.33" bits 8 {
        0x00 V1 "V1" tree "v1",
        0x01 V2 "V2" tree "v2",
    }
}
crate::common::enums::values_readable!(RsnValue);

impl Rsn<'_> {
    /// Returns the RSN.
    pub fn rsn(&self) -> Option<RsnValue> {
        self.value.first().and_then(|b| RsnValue::named(*b))
    }

    /// Returns the code of the RSN.
    pub fn rsn_raw(&self) -> u8 {
        self.value.first().copied().unwrap_or(0)
    }

    /// Creates the IE from an RSN.
    pub fn from_rsn(rsn: RsnValue) -> Self {
        Self::new([u8::from(rsn)])
    }

    /// Creates the IE from the code of an RSN.
    pub fn from_rsn_raw(rsn: u8) -> Self {
        Self::new([rsn])
    }
}

pub use crate::common::ts24301::PagingRestrictionDecision;
crate::common::ts24301::additional_request_result_ie!(AdditionalRequestResult);

crate::common::ts24301::ue_network_capability_ie!(S1UeNetworkCapability);
crate::common::ts24301::ue_security_capability_ie!(S1UeSecurityCapability, S1UeNetworkCapability);

// ============================================================================
// Remaining TLV / TLV-E / LV-E IE accessors
// ============================================================================

// ── Authentication IEs ───────────────────────────────────────────────────────

// ── EAP / NAS container IEs ─────────────────────────────────────────────────

oxirush_utils::named_values! {
    /// The type of an EAP packet (RFC 3748 §4).
    pub enum EapCode "RFC 3748 §4" bits 8 {
        1 Request "request" tree "request",
        2 Response "response" tree "response",
        3 Success "success" tree "success",
        4 Failure "failure" tree "failure",
        5 Initiate "initiate" tree "initiate",
        6 Finish "finish" tree "finish",
    }
}
crate::common::enums::values_readable!(EapCode);

oxirush_utils::named_values! {
    /// The type of an EAP request or response (RFC 3748 §5) that a UE of 5GS meets.
    pub enum EapType "RFC 3748 §5" bits 8 {
        1 Identity "identity" tree "identity",
        2 Notification "notification" tree "notification",
        3 Nak "nak" tree "nak",
        23 Aka "EAP-AKA" tree "eap-aka",
        50 AkaPrime "EAP-AKA'" tree "eap-aka-prime",
    }
}
crate::common::enums::values_readable!(EapType);

impl EapMessage<'_> {
    /// Checks the packet length and the fields allowed for its code.
    ///
    /// # Errors
    ///
    /// - The length is outside 4 to 1500 octets or differs from the EAP header.
    /// - A Request or Response lacks its Type (RFC 3748 §4.1).
    /// - A Success or Failure contains data after the header (RFC 3748 §4.2).
    pub fn validate_strict(&self) -> Result<()> {
        if !(4..=1500).contains(&self.value.len())
            || self.eap_length() != Some(self.value.len() as u16)
        {
            return Err(Error::DecodingError(
                "invalid EAP message: expected 4 to 1500 octets and the same length in the EAP \
                 header"
                    .into(),
            ));
        }
        match self.eap_code() {
            Some(EapCode::Request | EapCode::Response) if self.value.len() == 4 => {
                Err(Error::DecodingError(
                    "invalid EAP message: expected a type after the header".into(),
                ))
            }
            Some(EapCode::Success | EapCode::Failure) if self.value.len() != 4 => {
                Err(Error::DecodingError(
                    "invalid EAP message: expected no data after a success or failure".into(),
                ))
            }
            _ => Ok(()),
        }
    }

    /// Returns the type of the EAP packet.
    pub fn eap_code(&self) -> Option<EapCode> {
        self.value.first().and_then(|&b| EapCode::named(b))
    }

    /// Returns the identifier of the EAP packet, which a response repeats.
    pub fn eap_identifier(&self) -> Option<u8> {
        self.value.get(1).copied()
    }

    /// Returns the type of the EAP request or response.
    ///
    /// It returns `None` for another EAP packet, and for a type that has no name here.
    pub fn eap_type(&self) -> Option<EapType> {
        (self.eap_code())
            .filter(|code| matches!(code, EapCode::Request | EapCode::Response))
            .and_then(|_| EapType::named(*self.value.get(4)?))
    }

    /// Returns the length that the EAP packet has inside.
    pub fn eap_length(&self) -> Option<u16> {
        if self.value.len() >= 4 {
            Some(u16::from_be_bytes([self.value[2], self.value[3]]))
        } else {
            None
        }
    }
}

/// Formats the header of the EAP packet and its length.
///
/// It hides the attributes, because an EAP-AKA' response contains RES in AT_RES
/// (RFC 4187 §9.4).
impl core::fmt::Debug for EapMessage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug = f.debug_struct("EapMessage");
        match (self.eap_code(), self.value.first()) {
            (Some(code), _) => debug.field("code", &code),
            (None, Some(code)) => debug.field("code", code),
            (None, None) => &mut debug,
        };
        if let Some(identifier) = self.eap_identifier() {
            debug.field("identifier", &identifier);
        }
        if matches!(self.eap_code(), Some(EapCode::Request | EapCode::Response))
            && let Some(&kind) = self.value.get(4)
        {
            debug.field("type", &kind);
            // EAP-SIM, EAP-AKA and EAP-AKA'
            if matches!(kind, 18 | 23 | 50)
                && let Some(subtype) = self.value.get(5)
            {
                debug.field("subtype", subtype);
            }
        }
        debug
            .field("length", &self.value.len())
            .finish_non_exhaustive()
    }
}

impl EpsNasMessageContainer<'_> {
    /// Decodes the EPS NAS message: an ATTACH REQUEST or a TRACKING AREA UPDATE
    /// REQUEST with integrity protection (§8.2.6.16 and §9.11.3.24). It refuses
    /// any other message.
    ///
    /// Verify the MAC with a
    /// `nas_eps::SecurityContext` (feature `security`) if you
    /// have the EPS keys. A malformed container does not make the REGISTRATION
    /// REQUEST invalid (§7.5.2).
    pub fn decode_as_eps_message(&self) -> crate::common::Result<crate::nas_eps::Message<'_>> {
        let message = crate::nas_eps::Message::decode_with(
            &self.value,
            crate::DecodeOptions::STRICT.with_direction(crate::common::Direction::Uplink),
        )?;
        if eps_container_message_is_supported(&message) {
            Ok(message)
        } else {
            Err(crate::common::Error::DecodingError(
                "expected an ATTACH REQUEST or a TRACKING AREA UPDATE REQUEST in the EPS NAS \
                 message container"
                    .into(),
            ))
        }
    }

    /// Creates a container with an ATTACH REQUEST or a TRACKING AREA UPDATE
    /// REQUEST that has integrity protection.
    pub fn from_eps_message(message: &crate::nas_eps::Message) -> crate::common::Result<Self> {
        if !eps_container_message_is_supported(message) {
            return Err(crate::common::Error::EncodingError(
                "expected an ATTACH REQUEST or a TRACKING AREA UPDATE REQUEST in the EPS NAS \
                 message container"
                    .into(),
            ));
        }
        Ok(Self::new(message.encode()?))
    }
}

/// Whether an EPS PDU is a request that TS 24.501 §8.2.6.16 allows in the
/// EPS NAS message container. The plain form is accepted for receive
/// tolerance; senders use the integrity protected form.
fn eps_container_message_is_supported(message: &crate::nas_eps::Message) -> bool {
    use crate::nas_eps::{EmmMessage, Message, SecurityHeaderType};
    let inner = match message {
        Message::SecurityProtected(header, inner)
            if header.security_header_type == SecurityHeaderType::IntegrityProtected =>
        {
            inner.as_ref()
        }
        plain => plain,
    };
    matches!(
        inner,
        Message::Emm(
            _,
            EmmMessage::AttachRequest(_) | EmmMessage::TrackingAreaUpdateRequest(_)
        )
    )
}

oxirush_utils::named_values! {
    /// What the receiver does with a QoS rule (§9.11.4.13).
    pub enum QosRuleOpCode "TS 24.501 §9.11.4.13" bits 3 others as 7 {
        0 Reserved "reserved" tree "reserved",
        1 Create "create" tree "create",
        2 Delete "delete" tree "delete",
        3 ModifyAdd "modify add" tree "modify-add",
        4 ModifyReplace "modify replace" tree "modify-replace",
        5 ModifyDelete "modify delete" tree "modify-delete",
        6 ModifyNoFilters "modify no filters" tree "modify-no-filters",
        7 ReservedHigh "reserved high" tree "reserved-high",
    }
}
crate::common::enums::values_readable!(QosRuleOpCode);

oxirush_utils::named_values! {
    /// The direction of the packets that a filter matches (§9.11.4.13).
    pub enum QosPacketFilterDirection "TS 24.501 §9.11.4.13" bits 2 others as 3 {
        0 Reserved "reserved" tree "reserved",
        1 Downlink "downlink" tree "downlink",
        2 Uplink "uplink" tree "uplink",
        3 Bidirectional "bidirectional" tree "bidirectional",
    }
}
crate::common::enums::values_readable!(QosPacketFilterDirection);

/// One stream of the component "(S)RTP multiplexed media identification
/// information".
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosSrtpMultiplexedMediaIdentificationInformationEntry {
    /// The SSRC of the stream.
    pub ssrc: Option<u32>,
    /// The RTP payload type.
    pub payload_type: Option<u8>,
    /// The media identification tag (MID).
    pub mid_identification_tag: Option<Vec<u8>>,
    /// The identifiers of the RTP header extensions for SDES items.
    pub rtp_sdes_header_extension_id: Option<Vec<u8>>,
    /// The RTCP packet type.
    pub rtcp_packet_type: Option<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct QosSrtpMultiplexedMediaIdentificationInformationEntry { ssrc, payload_type, mid_identification_tag, rtp_sdes_header_extension_id, rtcp_packet_type });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(QosSrtpMultiplexedMediaIdentificationInformationEntry);

impl QosSrtpMultiplexedMediaIdentificationInformationEntry {
    /// Creates the value from its members.
    pub fn new(
        ssrc: Option<u32>,
        payload_type: Option<u8>,
        mid_identification_tag: Option<Vec<u8>>,
        rtp_sdes_header_extension_id: Option<Vec<u8>>,
        rtcp_packet_type: Option<u8>,
    ) -> Self {
        Self {
            ssrc,
            payload_type,
            mid_identification_tag,
            rtp_sdes_header_extension_id,
            rtcp_packet_type,
        }
    }
}

/// One condition of a packet filter (§9.11.4.13). A packet matches a filter if
/// it matches all its components.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QosPacketFilterComponent {
    /// Matches every packet.
    MatchAll,
    /// The IPv4 address of the other end.
    Ipv4RemoteAddress {
        /// The IPv4 address.
        address: [u8; 4],
        /// The mask of the address.
        mask: [u8; 4],
    },
    /// The IPv4 address of the UE.
    Ipv4LocalAddress {
        /// The IPv4 address.
        address: [u8; 4],
        /// The mask of the address.
        mask: [u8; 4],
    },
    /// The IPv6 prefix of the other end.
    Ipv6RemoteAddressPrefix {
        /// The IPv6 address.
        address: [u8; 16],
        /// The length of the prefix in bits.
        prefix_length: u8,
    },
    /// The IPv6 prefix of the UE.
    Ipv6LocalAddressPrefix {
        /// The IPv6 address.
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
    /// The flow label of IPv6.
    FlowLabel([u8; 3]),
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
        /// Whether the filter compares the PCP.
        pcp_present: bool,
        /// Whether the filter compares the DEI.
        dei_present: bool,
        /// The priority code point, 0 to 7.
        pcp: u8,
        /// The drop eligible indicator.
        dei: bool,
    },
    /// The priority (PCP) and the drop eligible indicator (DEI) of the S-TAG.
    STagPcpDei {
        /// Whether the filter compares the PCP.
        pcp_present: bool,
        /// Whether the filter compares the DEI.
        dei_present: bool,
        /// The priority code point, 0 to 7.
        pcp: u8,
        /// The drop eligible indicator.
        dei: bool,
    },
    /// The PCP and the DEI of the C-TAG, each of which can be left out.
    ExtendedCTagPcpDei {
        /// Whether the filter compares the PCP.
        pcp_present: bool,
        /// Whether the filter compares the DEI.
        dei_present: bool,
        /// The priority code point, 0 to 7.
        pcp: u8,
        /// The drop eligible indicator.
        dei: bool,
    },
    /// The PCP and the DEI of the S-TAG, each of which can be left out.
    ExtendedSTagPcpDei {
        /// Whether the filter compares the PCP.
        pcp_present: bool,
        /// Whether the filter compares the DEI.
        dei_present: bool,
        /// The priority code point, 0 to 7.
        pcp: u8,
        /// The drop eligible indicator.
        dei: bool,
    },
    /// The Ethertype.
    Ethertype(u16),
    /// A range of destination MAC addresses.
    DestinationMacAddressRange {
        /// The first address.
        low: [u8; 6],
        /// The last address.
        high: [u8; 6],
    },
    /// A range of source MAC addresses.
    SourceMacAddressRange {
        /// The first address.
        low: [u8; 6],
        /// The last address.
        high: [u8; 6],
    },
    /// The "(S)RTP multiplexed media identification information": the streams
    /// that the filter matches.
    SrtpMultiplexedMediaIdentificationInformation {
        /// The streams.
        entries: Vec<QosSrtpMultiplexedMediaIdentificationInformationEntry>,
    },
    /// A component that this version of the crate does not know.
    Unknown {
        /// The type of the component.
        component_type: u8,
        /// The octets of the contents.
        contents: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum QosPacketFilterComponent { MatchAll, Ipv4RemoteAddress { address, mask }, Ipv4LocalAddress { address, mask }, Ipv6RemoteAddressPrefix { address, prefix_length }, Ipv6LocalAddressPrefix { address, prefix_length }, ProtocolIdentifierOrNextHeader(u8), SingleLocalPort(u16), LocalPortRange { low, high }, SingleRemotePort(u16), RemotePortRange { low, high }, SecurityParameterIndex(u32), TypeOfServiceOrTrafficClass { value, mask }, FlowLabel([u8; 3]), DestinationMacAddress([u8; 6]), SourceMacAddress([u8; 6]), CTagVid(u16), STagVid(u16), CTagPcpDei { pcp_present, dei_present, pcp, dei }, STagPcpDei { pcp_present, dei_present, pcp, dei }, ExtendedCTagPcpDei { pcp_present, dei_present, pcp, dei }, ExtendedSTagPcpDei { pcp_present, dei_present, pcp, dei }, Ethertype(u16), DestinationMacAddressRange { low, high }, SourceMacAddressRange { low, high }, SrtpMultiplexedMediaIdentificationInformation { entries }, Unknown { component_type, contents } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(QosPacketFilterComponent);

/// A packet filter of a QoS rule (§9.11.4.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QosPacketFilter {
    /// A packet filter to delete.
    Delete {
        /// The identifier of the packet filter, 0 to 15.
        identifier: u8,
    },
    /// A packet filter to add, or to put in the place of another one.
    Match {
        /// The direction of the packets.
        direction: QosPacketFilterDirection,
        /// The identifier of the packet filter, 0 to 15.
        identifier: u8,
        /// The components, all of which a packet matches.
        components: Vec<QosPacketFilterComponent>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum QosPacketFilter { Delete { identifier }, Match { direction, identifier, components } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(QosPacketFilter);

impl QosPacketFilter {
    /// Returns the identifier of the packet filter.
    pub fn identifier(&self) -> u8 {
        match self {
            Self::Delete { identifier } | Self::Match { identifier, .. } => *identifier,
        }
    }
}

fn qos_packet_filter_components_are_semantically_valid(
    components: &[QosPacketFilterComponent],
) -> bool {
    if components.is_empty() {
        return false;
    }
    if components
        .iter()
        .any(|component| matches!(component, QosPacketFilterComponent::MatchAll))
    {
        return components.len() == 1;
    }

    let mut address_family = None;
    let mut ipv4_remote = false;
    let mut ipv4_local = false;
    let mut ipv6_remote = false;
    let mut ipv6_local = false;
    let mut protocol = false;
    let mut local_port = false;
    let mut remote_port = false;
    let mut spi = false;
    let mut tos = false;
    let mut flow_label = false;
    let mut dst_mac = false;
    let mut src_mac = false;
    let mut ctag_vid = false;
    let mut stag_vid = false;
    let mut ctag_pcp_dei = false;
    let mut stag_pcp_dei = false;
    let mut ethertype = None;
    let mut srtp_info = false;

    for component in components {
        match component {
            QosPacketFilterComponent::MatchAll => return false,
            QosPacketFilterComponent::Ipv4RemoteAddress { .. } => {
                if ipv4_remote || address_family == Some(6) {
                    return false;
                }
                ipv4_remote = true;
                address_family = Some(4);
            }
            QosPacketFilterComponent::Ipv4LocalAddress { .. } => {
                if ipv4_local || address_family == Some(6) {
                    return false;
                }
                ipv4_local = true;
                address_family = Some(4);
            }
            QosPacketFilterComponent::Ipv6RemoteAddressPrefix { prefix_length, .. } => {
                if ipv6_remote || address_family == Some(4) || *prefix_length > 128 {
                    return false;
                }
                ipv6_remote = true;
                address_family = Some(6);
            }
            QosPacketFilterComponent::Ipv6LocalAddressPrefix { prefix_length, .. } => {
                if ipv6_local || address_family == Some(4) || *prefix_length > 128 {
                    return false;
                }
                ipv6_local = true;
                address_family = Some(6);
            }
            QosPacketFilterComponent::ProtocolIdentifierOrNextHeader(_) => {
                if protocol {
                    return false;
                }
                protocol = true;
            }
            QosPacketFilterComponent::SingleLocalPort(_)
            | QosPacketFilterComponent::LocalPortRange { .. } => {
                if local_port {
                    return false;
                }
                if let QosPacketFilterComponent::LocalPortRange { low, high } = component
                    && low > high
                {
                    return false;
                }
                local_port = true;
            }
            QosPacketFilterComponent::SingleRemotePort(_)
            | QosPacketFilterComponent::RemotePortRange { .. } => {
                if remote_port {
                    return false;
                }
                if let QosPacketFilterComponent::RemotePortRange { low, high } = component
                    && low > high
                {
                    return false;
                }
                remote_port = true;
            }
            QosPacketFilterComponent::SecurityParameterIndex(_) => {
                if spi {
                    return false;
                }
                spi = true;
            }
            QosPacketFilterComponent::TypeOfServiceOrTrafficClass { .. } => {
                if tos {
                    return false;
                }
                tos = true;
            }
            QosPacketFilterComponent::FlowLabel(value) => {
                if flow_label || value[0] & 0xF0 != 0 {
                    return false;
                }
                flow_label = true;
            }
            QosPacketFilterComponent::DestinationMacAddress(_)
            | QosPacketFilterComponent::DestinationMacAddressRange { .. } => {
                if dst_mac {
                    return false;
                }
                dst_mac = true;
            }
            QosPacketFilterComponent::SourceMacAddress(_)
            | QosPacketFilterComponent::SourceMacAddressRange { .. } => {
                if src_mac {
                    return false;
                }
                src_mac = true;
            }
            QosPacketFilterComponent::CTagVid(value) => {
                if ctag_vid || *value > 0x0FFF {
                    return false;
                }
                ctag_vid = true;
            }
            QosPacketFilterComponent::STagVid(value) => {
                if stag_vid || *value > 0x0FFF {
                    return false;
                }
                stag_vid = true;
            }
            QosPacketFilterComponent::CTagPcpDei { .. }
            | QosPacketFilterComponent::ExtendedCTagPcpDei { .. } => {
                if ctag_pcp_dei {
                    return false;
                }
                ctag_pcp_dei = true;
            }
            QosPacketFilterComponent::STagPcpDei { .. }
            | QosPacketFilterComponent::ExtendedSTagPcpDei { .. } => {
                if stag_pcp_dei {
                    return false;
                }
                stag_pcp_dei = true;
            }
            QosPacketFilterComponent::Ethertype(value) => {
                if ethertype.is_some() {
                    return false;
                }
                ethertype = Some(*value);
            }
            QosPacketFilterComponent::SrtpMultiplexedMediaIdentificationInformation { entries } => {
                if srtp_info || entries.is_empty() {
                    return false;
                }
                if entries.iter().any(|entry| {
                    entry.ssrc.is_none()
                        && entry.payload_type.is_none()
                        && entry.mid_identification_tag.is_none()
                        && entry.rtp_sdes_header_extension_id.is_none()
                        && entry.rtcp_packet_type.is_none()
                        || entry
                            .rtp_sdes_header_extension_id
                            .as_ref()
                            .is_some_and(Vec::is_empty)
                }) {
                    return false;
                }
                if entries
                    .iter()
                    .filter_map(|entry| entry.payload_type)
                    .any(|payload_type| payload_type > 127)
                {
                    return false;
                }
                srtp_info = true;
            }
            QosPacketFilterComponent::Unknown { .. } => return false,
        }
    }

    // An ethertype other than those of IPv4 and IPv6 has no IP packet
    // filter component with it, and (S)RTP information has one (Table
    // 9.11.4.13.1).
    let ip = ipv4_remote
        || ipv4_local
        || ipv6_remote
        || ipv6_local
        || protocol
        || local_port
        || remote_port
        || spi
        || tos
        || flow_label;
    let other_ethertype = ethertype.is_some_and(|value| !matches!(value, 0x0800 | 0x86dd));
    !(other_ethertype && ip || srtp_info && !ip)
}

fn qos_rule_is_semantically_valid(rule: &QosRule) -> bool {
    // QFI 0 is "no QoS flow identifier assigned", which a UE sends for a new
    // QoS rule; only the network shall not set it (Table 9.11.4.13.1).
    if rule.qfi.is_some_and(|qfi| qfi > 63) {
        return false;
    }

    let mut identifiers = [false; 16];
    for packet_filter in &rule.packet_filters {
        let identifier = packet_filter.identifier();
        if identifier > 15 {
            return false;
        }
        // A UE sets the identifier of every packet filter it requests to 0
        // (Table 9.11.4.13.1), so only the assigned identifiers are unique.
        if identifier != 0 && identifiers[identifier as usize] {
            return false;
        }
        identifiers[identifier as usize] = true;

        if let QosPacketFilter::Match {
            direction,
            components,
            ..
        } = packet_filter
            && (!matches!(u8::from(*direction), 1..=3)
                || !qos_packet_filter_components_are_semantically_valid(components))
        {
            return false;
        }
    }

    true
}

/// A QoS rule (§9.11.4.13).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosRule {
    /// The identifier of the rule.
    pub rule_id: u8,
    /// What the receiver does with the rule.
    pub op_code: QosRuleOpCode,
    /// Whether this is the default QoS rule (DQR).
    pub dqr: bool,
    /// The packet filters. An operation that deletes the rule or keeps its
    /// filters has none.
    pub packet_filters: Vec<QosPacketFilter>,
    /// The precedence of the rule. A lower number is compared first.
    pub precedence: Option<u8>,
    /// The identifier of the QoS flow (QFI) that the packets take, 0 to 63.
    pub qfi: Option<u8>,
    /// The segregation bit. It has a meaning only from the UE.
    pub segregation: Option<bool>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct QosRule { rule_id, op_code, dqr, packet_filters, precedence, qfi, segregation } then QosRule::with_unwritten_segregation);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(QosRule);

impl QosRule {
    /// Creates a rule with an identifier and an operation. Add the rest with
    /// the `with_` methods.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::{QosRules, QosPacketFilter, QosPacketFilterComponent, QosPacketFilterDirection, QosRule, QosRuleOpCode};
    ///
    /// // The default rule 1 of QFI 1: every packet, in both directions
    /// let filter = QosPacketFilter::Match {
    ///     direction: QosPacketFilterDirection::Bidirectional,
    ///     identifier: 1,
    ///     components: vec![QosPacketFilterComponent::MatchAll],
    /// };
    /// let rule = QosRule::new(1, QosRuleOpCode::Create)
    ///     .with_default_rule(true)
    ///     .with_packet_filters(vec![filter])
    ///     .with_precedence(255)
    ///     .with_qfi(1);
    /// let rules = QosRules::from_rules(&[rule]).unwrap();
    /// assert_eq!(hex::encode(&rules.value), "01000631310101ff01");
    ///
    /// // A UE reads them
    /// for rule in rules.rules() {
    ///     assert_eq!((rule.rule_id, rule.qfi, rule.precedence), (1, Some(1), Some(255)));
    ///     assert!(rule.dqr && matches!(rule.packet_filters[..], [QosPacketFilter::Match { .. }]));
    /// }
    /// ```
    pub fn new(rule_id: u8, op_code: QosRuleOpCode) -> Self {
        Self {
            rule_id,
            op_code,
            dqr: false,
            packet_filters: Vec::new(),
            precedence: None,
            qfi: None,
            segregation: None,
        }
    }

    /// The rule as the default QoS rule, or as another one.
    pub fn with_default_rule(mut self, dqr: bool) -> Self {
        self.dqr = dqr;
        self
    }

    /// The rule with the packet filters `packet_filters`.
    pub fn with_packet_filters(mut self, packet_filters: Vec<QosPacketFilter>) -> Self {
        self.packet_filters = packet_filters;
        self
    }

    /// The rule with the precedence `precedence`.
    pub fn with_precedence(mut self, precedence: u8) -> Self {
        self.precedence = Some(precedence);
        self
    }

    /// The rule with the QoS flow identifier `qfi`.
    pub fn with_qfi(mut self, qfi: u8) -> Self {
        self.qfi = Some(qfi);
        self
    }

    /// The rule that a tree without `segregation` describes. The octet of the
    /// QFI has the bit (figure 9.11.4.13.2), which is then not set.
    #[cfg(feature = "tree")]
    fn with_unwritten_segregation(mut self) -> Self {
        if self.qfi.is_some() {
            self.segregation.get_or_insert(false);
        }
        self
    }

    /// Sets the segregation bit. Only a UE sets it.
    pub fn with_segregation(mut self, segregation: bool) -> Self {
        self.segregation = Some(segregation);
        self
    }
}

/// The kind of error in a received QoS rule (§6.3.2.4 and §6.4.1.3).
///
/// It is an error of the procedure: the message is valid, and a receiver
/// answers with the 5GSM cause. [`TftError`](crate::nas_eps::TftError) is the
/// same for a TFT in 4G.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QosError {
    /// The rule is not encoded correctly, such as with a reserved operation or
    /// a wrong number of packet filters (5GSM cause #84).
    SyntacticalQosOperation,
    /// A packet filter is not encoded correctly, or two packet filters of the
    /// rule have the same identifier (5GSM cause #45).
    SyntacticalPacketFilter,
}

impl QosError {
    /// Returns the 5GSM cause that the receiver sends.
    pub fn gsm_cause(self) -> GsmCauseValue {
        match self {
            Self::SyntacticalQosOperation => GsmCauseValue::SyntacticalErrorInTheQosOperation,
            Self::SyntacticalPacketFilter => GsmCauseValue::SyntacticalErrorInPacketFilters,
        }
    }
}

/// A received QoS rule with an error.
///
/// A UE rejects a PDU SESSION MODIFICATION COMMAND with such a rule (§6.3.2.4).
/// In a PDU SESSION ESTABLISHMENT ACCEPT, it releases the session if this is
/// the default rule, and else requests the deletion of the rule (§6.4.1.3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QosRuleError {
    /// The identifier of the rule.
    pub rule_id: u8,
    /// Whether this is the default QoS rule, if the octets have that bit.
    pub dqr: Option<bool>,
    /// What is wrong with the rule.
    pub error: QosError,
}

fn copy_array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() < N {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[..N]);
    Some(out)
}

fn hex_digit_char(value: u8) -> char {
    match value & 0x0F {
        0..=9 => (b'0' + (value & 0x0F)) as char,
        value => (b'a' + (value - 10)) as char,
    }
}

fn hex_digit_value(ch: char) -> Option<u8> {
    match ch {
        '0'..='9' => Some(ch as u8 - b'0'),
        'a'..='f' => Some(ch as u8 - b'a' + 10),
        'A'..='F' => Some(ch as u8 - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_digit_string(bytes: &[u8]) -> String {
    let mut digits = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        digits.push(hex_digit_char(byte & 0x0F));
        digits.push(hex_digit_char((byte >> 4) & 0x0F));
    }
    digits
}

/// The (S)RTP multiplexed media identification information at the start of
/// `data` (figures 9.11.4.13.5 and 9.11.4.13.6), and its length: the number of
/// its entries and the length of each say where it ends, and another packet
/// filter component may follow it.
fn parse_qos_srtp_entries(
    data: &[u8],
) -> Option<(
    Vec<QosSrtpMultiplexedMediaIdentificationInformationEntry>,
    usize,
)> {
    let entry_count = *data.first()? as usize;
    let mut entries = Vec::with_capacity(entry_count);
    let mut pos = 1;
    for _ in 0..entry_count {
        if pos >= data.len() {
            return None;
        }
        let entry_len = data[pos] as usize;
        pos += 1;
        if pos + entry_len > data.len() || entry_len == 0 {
            return None;
        }
        let entry_end = pos + entry_len;
        let flags = data[pos];
        pos += 1;

        let ssrc = if flags & 0x01 != 0 {
            let value = u32::from_be_bytes(copy_array::<4>(&data[pos..entry_end])?);
            pos += 4;
            Some(value)
        } else {
            None
        };

        let payload_type = if flags & 0x02 != 0 {
            let value = *data.get(pos)?;
            pos += 1;
            Some(value)
        } else {
            None
        };

        let mid_identification_tag = if flags & 0x04 != 0 {
            let len = *data.get(pos)? as usize;
            pos += 1;
            if pos + len > entry_end {
                return None;
            }
            let tag = data[pos..pos + len].to_vec();
            pos += len;
            Some(tag)
        } else {
            None
        };

        // The id that RSHEMPI says is included has an octet at least.
        let rtp_sdes_header_extension_id = if flags & 0x08 != 0 {
            let trailing_rtcp_len = usize::from(flags & 0x10 != 0);
            if pos + trailing_rtcp_len >= entry_end {
                return None;
            }
            let len = entry_end.saturating_sub(pos + trailing_rtcp_len);
            let value = data[pos..pos + len].to_vec();
            pos += len;
            Some(value)
        } else {
            None
        };

        let rtcp_packet_type = if flags & 0x10 != 0 {
            let value = *data.get(pos)?;
            pos += 1;
            Some(value)
        } else {
            None
        };

        if pos != entry_end {
            return None;
        }

        entries.push(QosSrtpMultiplexedMediaIdentificationInformationEntry {
            ssrc,
            payload_type,
            mid_identification_tag,
            rtp_sdes_header_extension_id,
            rtcp_packet_type,
        });
    }

    Some((entries, pos))
}

fn encode_qos_srtp_entries(
    entries: &[QosSrtpMultiplexedMediaIdentificationInformationEntry],
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    out.push(entries.len().try_into().ok()?);
    for entry in entries {
        let mut flags = 0u8;
        let mut body = Vec::new();
        if let Some(ssrc) = entry.ssrc {
            flags |= 0x01;
            body.extend_from_slice(&ssrc.to_be_bytes());
        }
        if let Some(payload_type) = entry.payload_type {
            flags |= 0x02;
            body.push(payload_type);
        }
        if let Some(mid) = &entry.mid_identification_tag {
            flags |= 0x04;
            body.push(mid.len().try_into().ok()?);
            body.extend_from_slice(mid);
        }
        if let Some(id) = &entry.rtp_sdes_header_extension_id {
            flags |= 0x08;
            body.extend_from_slice(id);
        }
        if let Some(rtcp_packet_type) = entry.rtcp_packet_type {
            flags |= 0x10;
            body.push(rtcp_packet_type);
        }
        out.push((1 + body.len()).try_into().ok()?);
        out.push(flags);
        out.extend_from_slice(&body);
    }
    Some(out)
}

fn parse_qos_packet_filter_components(data: &[u8]) -> Option<Vec<QosPacketFilterComponent>> {
    let mut components = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let component_type = data[pos];
        pos += 1;
        let component = match component_type {
            0x01 => QosPacketFilterComponent::MatchAll,
            0x10 => {
                let address = copy_array::<4>(&data[pos..])?;
                pos += 4;
                let mask = copy_array::<4>(&data[pos..])?;
                pos += 4;
                QosPacketFilterComponent::Ipv4RemoteAddress { address, mask }
            }
            0x11 => {
                let address = copy_array::<4>(&data[pos..])?;
                pos += 4;
                let mask = copy_array::<4>(&data[pos..])?;
                pos += 4;
                QosPacketFilterComponent::Ipv4LocalAddress { address, mask }
            }
            0x21 => {
                let address = copy_array::<16>(&data[pos..])?;
                pos += 16;
                let prefix_length = *data.get(pos)?;
                pos += 1;
                QosPacketFilterComponent::Ipv6RemoteAddressPrefix {
                    address,
                    prefix_length,
                }
            }
            0x23 => {
                let address = copy_array::<16>(&data[pos..])?;
                pos += 16;
                let prefix_length = *data.get(pos)?;
                pos += 1;
                QosPacketFilterComponent::Ipv6LocalAddressPrefix {
                    address,
                    prefix_length,
                }
            }
            0x30 => {
                let value = *data.get(pos)?;
                pos += 1;
                QosPacketFilterComponent::ProtocolIdentifierOrNextHeader(value)
            }
            0x40 => {
                let value = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
                pos += 2;
                QosPacketFilterComponent::SingleLocalPort(value)
            }
            0x41 => {
                let low = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
                pos += 2;
                let high = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
                pos += 2;
                QosPacketFilterComponent::LocalPortRange { low, high }
            }
            0x50 => {
                let value = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
                pos += 2;
                QosPacketFilterComponent::SingleRemotePort(value)
            }
            0x51 => {
                let low = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
                pos += 2;
                let high = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
                pos += 2;
                QosPacketFilterComponent::RemotePortRange { low, high }
            }
            0x60 => {
                let value = u32::from_be_bytes(copy_array::<4>(&data[pos..])?);
                pos += 4;
                QosPacketFilterComponent::SecurityParameterIndex(value)
            }
            0x70 => {
                let value = *data.get(pos)?;
                let mask = *data.get(pos + 1)?;
                pos += 2;
                QosPacketFilterComponent::TypeOfServiceOrTrafficClass { value, mask }
            }
            0x80 => {
                let mut value = copy_array::<3>(&data[pos..])?;
                pos += 3;
                // Bits 8 to 5 of the first octet are spare.
                value[0] &= 0x0F;
                QosPacketFilterComponent::FlowLabel(value)
            }
            0x81 => {
                let value = copy_array::<6>(&data[pos..])?;
                pos += 6;
                QosPacketFilterComponent::DestinationMacAddress(value)
            }
            0x82 => {
                let value = copy_array::<6>(&data[pos..])?;
                pos += 6;
                QosPacketFilterComponent::SourceMacAddress(value)
            }
            // Bits 8 to 5 of the first VID octet are spare.
            0x83 => {
                let value = u16::from_be_bytes(copy_array::<2>(&data[pos..])?) & 0x0FFF;
                pos += 2;
                QosPacketFilterComponent::CTagVid(value)
            }
            0x84 => {
                let value = u16::from_be_bytes(copy_array::<2>(&data[pos..])?) & 0x0FFF;
                pos += 2;
                QosPacketFilterComponent::STagVid(value)
            }
            0x85 | 0x86 => {
                let value = *data.get(pos)?;
                pos += 1;
                let pcp = (value & 0x0E) >> 1;
                let dei = value & 0x01 != 0;
                if component_type == 0x85 {
                    QosPacketFilterComponent::CTagPcpDei {
                        pcp_present: true,
                        dei_present: true,
                        pcp,
                        dei,
                    }
                } else {
                    QosPacketFilterComponent::STagPcpDei {
                        pcp_present: true,
                        dei_present: true,
                        pcp,
                        dei,
                    }
                }
            }
            0x8A | 0x8B => {
                let value = *data.get(pos)?;
                pos += 1;
                let pcp_present = value & 0x20 != 0;
                let dei_present = value & 0x10 != 0;
                let pcp = if pcp_present { (value & 0x0E) >> 1 } else { 0 };
                let dei = dei_present && value & 0x01 != 0;
                if component_type == 0x8A {
                    QosPacketFilterComponent::ExtendedCTagPcpDei {
                        pcp_present,
                        dei_present,
                        pcp,
                        dei,
                    }
                } else {
                    QosPacketFilterComponent::ExtendedSTagPcpDei {
                        pcp_present,
                        dei_present,
                        pcp,
                        dei,
                    }
                }
            }
            0x87 => {
                let value = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
                pos += 2;
                QosPacketFilterComponent::Ethertype(value)
            }
            0x88 => {
                let low = copy_array::<6>(&data[pos..])?;
                pos += 6;
                let high = copy_array::<6>(&data[pos..])?;
                pos += 6;
                QosPacketFilterComponent::DestinationMacAddressRange { low, high }
            }
            0x89 => {
                let low = copy_array::<6>(&data[pos..])?;
                pos += 6;
                let high = copy_array::<6>(&data[pos..])?;
                pos += 6;
                QosPacketFilterComponent::SourceMacAddressRange { low, high }
            }
            0x91 => {
                let (entries, length) = parse_qos_srtp_entries(&data[pos..])?;
                pos += length;
                QosPacketFilterComponent::SrtpMultiplexedMediaIdentificationInformation { entries }
            }
            _ => {
                let contents = data[pos..].to_vec();
                pos = data.len();
                QosPacketFilterComponent::Unknown {
                    component_type,
                    contents,
                }
            }
        };
        components.push(component);
    }
    Some(components)
}

fn qos_packet_filter_component_len(component: &QosPacketFilterComponent) -> Option<usize> {
    Some(match component {
        QosPacketFilterComponent::MatchAll => 1,
        QosPacketFilterComponent::Ipv4RemoteAddress { .. }
        | QosPacketFilterComponent::Ipv4LocalAddress { .. } => 1 + 8,
        QosPacketFilterComponent::Ipv6RemoteAddressPrefix { .. }
        | QosPacketFilterComponent::Ipv6LocalAddressPrefix { .. } => 1 + 17,
        QosPacketFilterComponent::ProtocolIdentifierOrNextHeader(_) => 1 + 1,
        QosPacketFilterComponent::SingleLocalPort(_)
        | QosPacketFilterComponent::SingleRemotePort(_) => 1 + 2,
        QosPacketFilterComponent::LocalPortRange { .. }
        | QosPacketFilterComponent::RemotePortRange { .. } => 1 + 4,
        QosPacketFilterComponent::SecurityParameterIndex(_) => 1 + 4,
        QosPacketFilterComponent::TypeOfServiceOrTrafficClass { .. } => 1 + 2,
        QosPacketFilterComponent::FlowLabel(_) => 1 + 3,
        QosPacketFilterComponent::DestinationMacAddress(_)
        | QosPacketFilterComponent::SourceMacAddress(_) => 1 + 6,
        QosPacketFilterComponent::CTagVid(_) | QosPacketFilterComponent::STagVid(_) => 1 + 2,
        QosPacketFilterComponent::CTagPcpDei { .. }
        | QosPacketFilterComponent::STagPcpDei { .. }
        | QosPacketFilterComponent::ExtendedCTagPcpDei { .. }
        | QosPacketFilterComponent::ExtendedSTagPcpDei { .. } => 1 + 1,
        QosPacketFilterComponent::Ethertype(_) => 1 + 2,
        QosPacketFilterComponent::DestinationMacAddressRange { .. }
        | QosPacketFilterComponent::SourceMacAddressRange { .. } => 1 + 12,
        QosPacketFilterComponent::SrtpMultiplexedMediaIdentificationInformation { entries } => {
            1 + encode_qos_srtp_entries(entries)?.len()
        }
        QosPacketFilterComponent::Unknown { contents, .. } => 1 + contents.len(),
    })
}

/// The bits 2 to 4 of a PCP and DEI component. `None` if the PCP has more
/// than three bits.
fn pcp_bits(pcp: u8) -> Option<u8> {
    (pcp <= 7).then_some(pcp << 1)
}

/// Writes a component. `None` if a value has more bits than its field.
fn encode_qos_packet_filter_component(
    out: &mut Vec<u8>,
    component: &QosPacketFilterComponent,
) -> Option<()> {
    match component {
        QosPacketFilterComponent::MatchAll => out.push(0x01),
        QosPacketFilterComponent::Ipv4RemoteAddress { address, mask } => {
            out.push(0x10);
            out.extend_from_slice(address);
            out.extend_from_slice(mask);
        }
        QosPacketFilterComponent::Ipv4LocalAddress { address, mask } => {
            out.push(0x11);
            out.extend_from_slice(address);
            out.extend_from_slice(mask);
        }
        QosPacketFilterComponent::Ipv6RemoteAddressPrefix {
            address,
            prefix_length,
        } => {
            out.push(0x21);
            out.extend_from_slice(address);
            out.push(*prefix_length);
        }
        QosPacketFilterComponent::Ipv6LocalAddressPrefix {
            address,
            prefix_length,
        } => {
            out.push(0x23);
            out.extend_from_slice(address);
            out.push(*prefix_length);
        }
        QosPacketFilterComponent::ProtocolIdentifierOrNextHeader(value) => {
            out.push(0x30);
            out.push(*value);
        }
        QosPacketFilterComponent::SingleLocalPort(value) => {
            out.push(0x40);
            out.extend_from_slice(&value.to_be_bytes());
        }
        QosPacketFilterComponent::LocalPortRange { low, high } => {
            out.push(0x41);
            out.extend_from_slice(&low.to_be_bytes());
            out.extend_from_slice(&high.to_be_bytes());
        }
        QosPacketFilterComponent::SingleRemotePort(value) => {
            out.push(0x50);
            out.extend_from_slice(&value.to_be_bytes());
        }
        QosPacketFilterComponent::RemotePortRange { low, high } => {
            out.push(0x51);
            out.extend_from_slice(&low.to_be_bytes());
            out.extend_from_slice(&high.to_be_bytes());
        }
        QosPacketFilterComponent::SecurityParameterIndex(value) => {
            out.push(0x60);
            out.extend_from_slice(&value.to_be_bytes());
        }
        QosPacketFilterComponent::TypeOfServiceOrTrafficClass { value, mask } => {
            out.push(0x70);
            out.push(*value);
            out.push(*mask);
        }
        QosPacketFilterComponent::FlowLabel(value) => {
            if value[0] > 0x0f {
                return None;
            }
            out.push(0x80);
            out.extend_from_slice(value);
        }
        QosPacketFilterComponent::DestinationMacAddress(value) => {
            out.push(0x81);
            out.extend_from_slice(value);
        }
        QosPacketFilterComponent::SourceMacAddress(value) => {
            out.push(0x82);
            out.extend_from_slice(value);
        }
        QosPacketFilterComponent::CTagVid(value) => {
            if *value > 0x0fff {
                return None;
            }
            out.push(0x83);
            out.extend_from_slice(&value.to_be_bytes());
        }
        QosPacketFilterComponent::STagVid(value) => {
            if *value > 0x0fff {
                return None;
            }
            out.push(0x84);
            out.extend_from_slice(&value.to_be_bytes());
        }
        QosPacketFilterComponent::CTagPcpDei {
            pcp_present: _,
            dei_present: _,
            pcp,
            dei,
        } => {
            out.push(0x85);
            out.push(pcp_bits(*pcp)? | u8::from(*dei));
        }
        QosPacketFilterComponent::STagPcpDei {
            pcp_present: _,
            dei_present: _,
            pcp,
            dei,
        } => {
            out.push(0x86);
            out.push(pcp_bits(*pcp)? | u8::from(*dei));
        }
        QosPacketFilterComponent::ExtendedCTagPcpDei {
            pcp_present,
            dei_present,
            pcp,
            dei,
        } => {
            out.push(0x8A);
            out.push(
                (if *pcp_present { 0x20 } else { 0 })
                    | (if *dei_present { 0x10 } else { 0 })
                    | (if *pcp_present { pcp_bits(*pcp)? } else { 0 })
                    | (if *dei_present { u8::from(*dei) } else { 0 }),
            );
        }
        QosPacketFilterComponent::ExtendedSTagPcpDei {
            pcp_present,
            dei_present,
            pcp,
            dei,
        } => {
            out.push(0x8B);
            out.push(
                (if *pcp_present { 0x20 } else { 0 })
                    | (if *dei_present { 0x10 } else { 0 })
                    | (if *pcp_present { pcp_bits(*pcp)? } else { 0 })
                    | (if *dei_present { u8::from(*dei) } else { 0 }),
            );
        }
        QosPacketFilterComponent::Ethertype(value) => {
            out.push(0x87);
            out.extend_from_slice(&value.to_be_bytes());
        }
        QosPacketFilterComponent::DestinationMacAddressRange { low, high } => {
            out.push(0x88);
            out.extend_from_slice(low);
            out.extend_from_slice(high);
        }
        QosPacketFilterComponent::SourceMacAddressRange { low, high } => {
            out.push(0x89);
            out.extend_from_slice(low);
            out.extend_from_slice(high);
        }
        QosPacketFilterComponent::SrtpMultiplexedMediaIdentificationInformation { entries } => {
            out.push(0x91);
            out.extend_from_slice(&encode_qos_srtp_entries(entries)?);
        }
        QosPacketFilterComponent::Unknown {
            component_type,
            contents,
        } => {
            out.push(*component_type);
            out.extend_from_slice(contents);
        }
    }
    Some(())
}

/// Parses the QoS rule at `pos`: the rule or its error, and where the next
/// rule starts, or `None` when the rule runs past the IE.
fn parse_qos_rule(
    data: &[u8],
    pos: usize,
) -> (core::result::Result<QosRule, QosRuleError>, Option<usize>) {
    let rule_id = data[pos];
    let length = data
        .get(pos + 1..pos + 3)
        .map(|length| usize::from(u16::from_be_bytes([length[0], length[1]])));
    let body = length
        .filter(|&length| length > 0)
        .and_then(|length| data.get(pos + 3..pos + 3 + length));
    let Some(body) = body else {
        let dqr = length
            .filter(|&length| length > 0)
            .and_then(|_| data.get(pos + 3))
            .map(|header| header & 0x10 != 0);
        let error = QosError::SyntacticalQosOperation;
        return (
            Err(QosRuleError {
                rule_id,
                dqr,
                error,
            }),
            None,
        );
    };
    let rule = parse_qos_rule_body(rule_id, body).map_err(|error| QosRuleError {
        rule_id,
        dqr: Some(body[0] & 0x10 != 0),
        error,
    });
    (rule, Some(pos + 3 + body.len()))
}

/// Parses the contents of a QoS rule after its length (Figure 9.11.4.13.3).
fn parse_qos_rule_body(rule_id: u8, body: &[u8]) -> core::result::Result<QosRule, QosError> {
    use QosError::{SyntacticalPacketFilter, SyntacticalQosOperation};
    let header = body[0];
    let op_code = QosRuleOpCode::from_value((header >> 5) & 0x07).effective();
    let filter_count = header & 0x0F;
    if matches!(
        op_code,
        QosRuleOpCode::Reserved | QosRuleOpCode::ReservedHigh
    ) || matches!(
        op_code,
        QosRuleOpCode::Delete | QosRuleOpCode::ModifyNoFilters
    ) && filter_count != 0
    {
        return Err(SyntacticalQosOperation);
    }

    let mut pos = 1;
    let mut filters = Vec::with_capacity(usize::from(filter_count));
    for _ in 0..filter_count {
        let first = *body.get(pos).ok_or(SyntacticalQosOperation)?;
        pos += 1;
        if matches!(op_code, QosRuleOpCode::ModifyDelete) {
            filters.push((first, None));
            continue;
        }
        let length = usize::from(*body.get(pos).ok_or(SyntacticalQosOperation)?);
        pos += 1;
        let contents = body.get(pos..pos + length).ok_or(SyntacticalQosOperation)?;
        filters.push((first, Some(contents)));
        pos += length;
    }

    // Only "delete existing QoS rule" omits the precedence and QFI, and
    // "create new QoS rule" needs both (Table 9.11.4.13.1).
    let (precedence, qfi, segregation) = match (op_code, &body[pos..]) {
        (_, []) => (None, None, None),
        (QosRuleOpCode::Delete, _) => return Err(SyntacticalQosOperation),
        (_, [precedence]) => (Some(*precedence), None, None),
        (_, [precedence, qfi]) => (Some(*precedence), Some(qfi & 0x3F), Some(qfi & 0x40 != 0)),
        _ => return Err(SyntacticalQosOperation),
    };
    if matches!(op_code, QosRuleOpCode::Create) && qfi.is_none() {
        return Err(SyntacticalQosOperation);
    }

    let mut identifiers = [false; 16];
    let mut packet_filters = Vec::with_capacity(filters.len());
    for (first, contents) in filters {
        let identifier = first & 0x0F;
        // A UE sets the identifier of every packet filter it requests to 0
        // (Table 9.11.4.13.1), so only the assigned identifiers are unique.
        if identifier != 0 && core::mem::replace(&mut identifiers[usize::from(identifier)], true) {
            return Err(SyntacticalPacketFilter);
        }
        let Some(contents) = contents else {
            packet_filters.push(QosPacketFilter::Delete { identifier });
            continue;
        };
        let direction = QosPacketFilterDirection::from_value((first >> 4) & 0x03).effective();
        let components = parse_qos_packet_filter_components(contents)
            .filter(|components| {
                !matches!(direction, QosPacketFilterDirection::Reserved)
                    && qos_packet_filter_components_are_semantically_valid(components)
            })
            .ok_or(SyntacticalPacketFilter)?;
        packet_filters.push(QosPacketFilter::Match {
            direction,
            identifier,
            components,
        });
    }

    Ok(QosRule {
        rule_id,
        op_code,
        dqr: header & 0x10 != 0,
        packet_filters,
        precedence,
        qfi,
        segregation,
    })
}

impl QosRules<'_> {
    /// Returns the rules without an error. Use [`Self::parse_rules`] to answer
    /// the other ones.
    pub fn rules(&self) -> Vec<QosRule> {
        self.parse_rules().into_iter().flatten().collect()
    }

    /// Creates the IE from at least one rule.
    pub fn from_rules(rules: &[QosRule]) -> core::result::Result<Self, ValueError> {
        counted("qos-rules", rules.len(), 1, usize::MAX)?;
        let mut value = Vec::new();
        for (at, rule) in rules.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let reserved = "a defined operation";
            if matches!(
                rule.op_code,
                QosRuleOpCode::Reserved | QosRuleOpCode::ReservedHigh
            ) {
                return Err(at(ValueError::combination("rule-operation-code", reserved)));
            }
            if let Some(qfi) = rule.qfi {
                within("qfi", qfi, 0, 63).map_err(at)?;
            }
            counted("packet-filters", rule.packet_filters.len(), 0, 0x0F).map_err(at)?;
            if !qos_rule_is_semantically_valid(rule) {
                let rule = "identifiers up to 15, each once, a direction, and components that \
                            can go together";
                return Err(at(ValueError::combination("packet-filters", rule)));
            }
            if rule.qfi.is_some() && rule.precedence.is_none() {
                return Err(at(ValueError::combination("qfi", "`precedence` with it")));
            }
            if rule.segregation.is_some() && rule.qfi.is_none() {
                return Err(at(ValueError::combination("segregation", "`qfi` with it")));
            }
            if matches!(rule.op_code, QosRuleOpCode::Create)
                && (rule.precedence.is_none() || rule.qfi.is_none())
            {
                let rule = "`precedence` and `qfi` with an operation that creates a rule";
                return Err(at(ValueError::combination("rule-operation-code", rule)));
            }

            let header_filter_count = match rule.op_code {
                QosRuleOpCode::Delete | QosRuleOpCode::ModifyNoFilters => {
                    // Only "delete existing QoS rule" omits the precedence
                    // and QFI (Table 9.11.4.13.1).
                    if !rule.packet_filters.is_empty()
                        || matches!(rule.op_code, QosRuleOpCode::Delete)
                            && (rule.precedence.is_some()
                                || rule.qfi.is_some()
                                || rule.segregation.is_some())
                    {
                        let rule = "no packet filters with an operation that deletes a rule or \
                                    does not change its filters, and no precedence, QFI or \
                                    segregation with one that deletes a rule";
                        return Err(at(ValueError::combination("rule-operation-code", rule)));
                    }
                    0
                }
                QosRuleOpCode::ModifyDelete => {
                    if rule.packet_filters.iter().any(|packet_filter| {
                        !matches!(packet_filter, QosPacketFilter::Delete { .. })
                    }) {
                        let rule = "identifiers alone with an operation that deletes filters";
                        return Err(at(ValueError::combination("packet-filters", rule)));
                    }
                    rule.packet_filters.len() as u8
                }
                QosRuleOpCode::Create | QosRuleOpCode::ModifyAdd | QosRuleOpCode::ModifyReplace => {
                    if rule.packet_filters.iter().any(|packet_filter| {
                        !matches!(packet_filter, QosPacketFilter::Match { .. })
                    }) {
                        let rule = "a direction and components for filters that are created, \
                                    added or replaced";
                        return Err(at(ValueError::combination("packet-filters", rule)));
                    }
                    rule.packet_filters.len() as u8
                }
                QosRuleOpCode::Reserved | QosRuleOpCode::ReservedHigh | QosRuleOpCode::Other(_) => {
                    return Err(at(ValueError::combination("rule-operation-code", reserved)));
                }
            };

            let mut body = Vec::new();
            body.push(
                ((u8::from(rule.op_code)) << 5)
                    | (if rule.dqr { 0x10 } else { 0 })
                    | header_filter_count,
            );

            for packet_filter in &rule.packet_filters {
                match packet_filter {
                    QosPacketFilter::Delete { identifier } => body.push(identifier & 0x0F),
                    QosPacketFilter::Match {
                        direction,
                        identifier,
                        components,
                    } => {
                        let widths = "values with the widths of TS 24.501 Table 9.11.4.13.1";
                        let refused = || at(ValueError::combination("components", widths));
                        let pf_len = components.iter().try_fold(0usize, |len, component| {
                            len.checked_add(qos_packet_filter_component_len(component)?)
                        });
                        let pf_len = pf_len.ok_or_else(refused)?;
                        sized("components", "octets", pf_len, 0, 255).map_err(at)?;
                        body.push(((u8::from(*direction)) << 4) | (identifier & 0x0F));
                        body.push(pf_len as u8);
                        for component in components {
                            encode_qos_packet_filter_component(&mut body, component)
                                .ok_or_else(refused)?;
                        }
                    }
                }
            }

            if let Some(precedence) = rule.precedence {
                body.push(precedence);
                if let Some(qfi) = rule.qfi {
                    body.push(
                        (qfi & 0x3F)
                            | if rule.segregation.unwrap_or(false) {
                                0x40
                            } else {
                                0
                            },
                    );
                }
            }

            value.push(rule.rule_id);
            value.extend_from_slice(&(body.len() as u16).to_be_bytes());
            value.extend_from_slice(&body);
        }
        sized("qos-rules", "octets", value.len(), 0, usize::from(u16::MAX))?;
        Ok(Self::new(value))
    }

    /// Returns each rule or its error, as a receiver finds them (§6.3.2.4 and
    /// §6.4.1.3).
    ///
    /// A rule that runs past the end of the IE is the last one.
    pub fn parse_rules(&self) -> Vec<core::result::Result<QosRule, QosRuleError>> {
        let mut out = Vec::new();
        let mut next = Some(0);
        while let Some(pos) = next.filter(|&pos| pos < self.value.len()) {
            let (rule, following) = parse_qos_rule(&self.value, pos);
            out.push(rule);
            next = following;
        }
        out
    }

    /// Returns an error if a sender may not send these rules (§9.11.4.13).
    pub fn validate_strict(&self) -> Result<()> {
        let rules = self.rules();
        if !self.value.is_empty() && rules.is_empty() {
            return Err(Error::DecodingError("expected complete QoS rules".into()));
        }
        let rebuilt =
            Self::from_rules(&rules).map_err(|error| Error::DecodingError(error.to_string()))?;
        if rebuilt.value != self.value {
            return Err(Error::DecodingError(
                "expected QoS rules that encode to the same octets".into(),
            ));
        }
        Ok(())
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "complete QoS rules whose operation codes, packet filters and precedences the clause allows";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        self.validate_strict().is_ok()
    }
}

oxirush_utils::named_values! {
    /// What the receiver does with a QoS flow description (§9.11.4.12).
    pub enum QosFlowOpCode "TS 24.501 §9.11.4.12" bits 3 others as 0 {
        0 Reserved "reserved" tree "reserved",
        1 Create "create" tree "create",
        2 Delete "delete" tree "delete",
        3 Modify "modify" tree "modify",
    }
}
crate::common::enums::values_readable!(QosFlowOpCode);

oxirush_utils::named_values! {
    /// The parameters of a QoS flow description (§9.11.4.12).
    pub enum QosFlowParamId "TS 24.501 §9.11.4.12" bits 8 {
        0x01 FiveQi "5QI" tree "5qi",
        0x02 GfbrUl "GFBR UL" tree "gfbr-ul",
        0x03 GfbrDl "GFBR DL" tree "gfbr-dl",
        0x04 MfbrUl "MFBR UL" tree "mfbr-ul",
        0x05 MfbrDl "MFBR DL" tree "mfbr-dl",
        0x06 AveragingWindow "averaging window" tree "averaging-window",
        0x07 EpsBearerId "EPS bearer identity" tree "eps-bearer-id",
    }
}
crate::common::enums::values_readable!(QosFlowParamId);

/// A bit rate of a QoS flow description, in the units of a session-AMBR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QosFlowBitRate {
    /// The code of the unit.
    pub unit: u8,
    /// The number of units.
    pub value: u16,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct QosFlowBitRate { unit, value });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(QosFlowBitRate);

impl QosFlowBitRate {
    /// Returns the unit. Use `effective()` to read an unknown unit as a
    /// receiver does.
    pub fn unit_value(&self) -> SessionAmbrUnit {
        SessionAmbrUnit::from_value(self.unit)
    }

    /// Returns the rate in kbps, or `None` for a unit without a rate.
    pub fn kbps(&self) -> Option<u64> {
        (self.value as u64).checked_mul(ambr_unit_to_kbps(self.unit)?)
    }

    /// Creates the rate from kbps. It returns an error for a rate that no unit
    /// gives exactly.
    pub fn from_kbps(kbps: u64) -> core::result::Result<Self, ValueError> {
        let exact = "up to 65535 times a unit from 1 kbps to 256 Pbps";
        let (unit, value) =
            kbps_to_ambr_unit(kbps).ok_or(ValueError::value("kbps", kbps, exact))?;
        Ok(Self { unit, value })
    }
}

/// A parameter of a QoS flow description.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QosFlowParameter {
    /// The 5G QoS identifier (5QI).
    FiveQi(u8),
    /// The guaranteed flow bit rate (GFBR) of the uplink.
    GfbrUl(QosFlowBitRate),
    /// The guaranteed flow bit rate (GFBR) of the downlink.
    GfbrDl(QosFlowBitRate),
    /// The maximum flow bit rate (MFBR) of the uplink.
    MfbrUl(QosFlowBitRate),
    /// The maximum flow bit rate (MFBR) of the downlink.
    MfbrDl(QosFlowBitRate),
    /// The averaging window in milliseconds.
    AveragingWindow(u16),
    /// The EPS bearer identity that the flow gets in 4G.
    EpsBearerId(u8),
    /// A parameter that this version of the crate does not know.
    Unknown {
        /// The identifier of the parameter.
        param_id: u8,
        /// The octets of the contents.
        contents: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum QosFlowParameter { FiveQi(u8), GfbrUl(QosFlowBitRate), GfbrDl(QosFlowBitRate), MfbrUl(QosFlowBitRate), MfbrDl(QosFlowBitRate), AveragingWindow(u16), EpsBearerId(u8), Unknown { param_id, contents } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(QosFlowParameter);

impl QosFlowParameter {
    /// Returns the identifier of the parameter.
    pub fn param_id(&self) -> u8 {
        match self {
            Self::FiveQi(_) => u8::from(QosFlowParamId::FiveQi),
            Self::GfbrUl(_) => u8::from(QosFlowParamId::GfbrUl),
            Self::GfbrDl(_) => u8::from(QosFlowParamId::GfbrDl),
            Self::MfbrUl(_) => u8::from(QosFlowParamId::MfbrUl),
            Self::MfbrDl(_) => u8::from(QosFlowParamId::MfbrDl),
            Self::AveragingWindow(_) => u8::from(QosFlowParamId::AveragingWindow),
            Self::EpsBearerId(_) => u8::from(QosFlowParamId::EpsBearerId),
            Self::Unknown { param_id, .. } => *param_id,
        }
    }

    fn encoded_contents(&self) -> Vec<u8> {
        match self {
            Self::FiveQi(value) => vec![*value],
            Self::EpsBearerId(value) => vec![(*value & 0x0F) << 4],
            Self::GfbrUl(rate) | Self::GfbrDl(rate) | Self::MfbrUl(rate) | Self::MfbrDl(rate) => {
                let mut out = Vec::with_capacity(3);
                out.push(rate.unit);
                out.extend_from_slice(&rate.value.to_be_bytes());
                out
            }
            Self::AveragingWindow(value) => value.to_be_bytes().to_vec(),
            Self::Unknown { contents, .. } => contents.clone(),
        }
    }
}

/// A QoS flow description (§9.11.4.12).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosFlowDescription {
    /// The identifier of the QoS flow (QFI), 0 to 63.
    pub qfi: u8,
    /// What the receiver does with the description.
    pub op_code: QosFlowOpCode,
    /// The E flag. In a modification, `true` means that these parameters
    /// replace the previous ones, and `false` that they extend them.
    pub e_flag: bool,
    /// The parameters.
    pub params: Vec<QosFlowParameter>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct QosFlowDescription { qfi, op_code, e_flag, params });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(QosFlowDescription);

impl QosFlowDescription {
    /// Creates the value from its members.
    pub fn new(
        qfi: u8,
        op_code: QosFlowOpCode,
        e_flag: bool,
        params: Vec<QosFlowParameter>,
    ) -> Self {
        Self {
            qfi,
            op_code,
            e_flag,
            params,
        }
    }
}

/// A received QoS flow description with an error of syntax, 5GSM cause #84.
///
/// A UE rejects a PDU SESSION MODIFICATION COMMAND with such a description
/// (§6.3.2.4). After a PDU SESSION ESTABLISHMENT ACCEPT, it releases the
/// session if the default QoS rule uses the description, and else requests its
/// deletion (§6.4.1.3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QosFlowDescriptionError {
    /// The identifier of the QoS flow.
    pub qfi: u8,
}

impl QosFlowDescriptionError {
    /// Returns the 5GSM cause that the receiver sends.
    pub fn gsm_cause(self) -> GsmCauseValue {
        GsmCauseValue::SyntacticalErrorInTheQosOperation
    }
}

/// Parses the QoS flow description at `pos`: the description or its error,
/// and where the next description starts, or `None` when the description
/// runs past the IE.
fn parse_qos_flow_description(
    data: &[u8],
    pos: usize,
) -> (
    core::result::Result<QosFlowDescription, QosFlowDescriptionError>,
    Option<usize>,
) {
    // Spare bits (Figure 9.11.4.12.2) are ignored; QFI 0 is "no QoS flow
    // identifier assigned" (§6.4.2.2).
    let qfi = data[pos] & 0x3f;
    let error = QosFlowDescriptionError { qfi };
    let Some(&[_, op_byte, count_byte]) = data.get(pos..pos + 3) else {
        return (Err(error), None);
    };
    let op_code = QosFlowOpCode::from_value((op_byte >> 5) & 0x07).effective();
    let e_flag = count_byte & 0x40 != 0;
    let num_params = (count_byte & 0x3f) as usize;
    let mut valid = !(matches!(op_code, QosFlowOpCode::Reserved)
        || matches!(op_code, QosFlowOpCode::Create) && (!e_flag || num_params == 0)
        || matches!(op_code, QosFlowOpCode::Delete) && (e_flag || num_params != 0)
        || matches!(op_code, QosFlowOpCode::Modify) && num_params == 0);

    let mut pos = pos + 3;
    let mut params = Vec::with_capacity(num_params);
    for _ in 0..num_params {
        let Some(&[param_id, length]) = data.get(pos..pos + 2) else {
            return (Err(error), None);
        };
        let end = pos + 2 + usize::from(length);
        let Some(contents) = data.get(pos + 2..end) else {
            return (Err(error), None);
        };
        pos = end;
        let parameter = match (QosFlowParamId::named(param_id), contents) {
            (Some(QosFlowParamId::FiveQi), &[five_qi]) => QosFlowParameter::FiveQi(five_qi),
            (Some(QosFlowParamId::GfbrUl), &[unit, high, low]) => {
                QosFlowParameter::GfbrUl(QosFlowBitRate {
                    unit,
                    value: u16::from_be_bytes([high, low]),
                })
            }
            (Some(QosFlowParamId::GfbrDl), &[unit, high, low]) => {
                QosFlowParameter::GfbrDl(QosFlowBitRate {
                    unit,
                    value: u16::from_be_bytes([high, low]),
                })
            }
            (Some(QosFlowParamId::MfbrUl), &[unit, high, low]) => {
                QosFlowParameter::MfbrUl(QosFlowBitRate {
                    unit,
                    value: u16::from_be_bytes([high, low]),
                })
            }
            (Some(QosFlowParamId::MfbrDl), &[unit, high, low]) => {
                QosFlowParameter::MfbrDl(QosFlowBitRate {
                    unit,
                    value: u16::from_be_bytes([high, low]),
                })
            }
            (Some(QosFlowParamId::AveragingWindow), &[high, low]) => {
                QosFlowParameter::AveragingWindow(u16::from_be_bytes([high, low]))
            }
            // Bits 1 to 4 of the EPS bearer identity are spare.
            (Some(QosFlowParamId::EpsBearerId), &[identity]) => {
                QosFlowParameter::EpsBearerId(identity >> 4)
            }
            (Some(_), _) => {
                valid = false;
                continue;
            }
            (None, _) => QosFlowParameter::Unknown {
                param_id,
                contents: contents.to_vec(),
            },
        };
        params.push(parameter);
    }
    let description = QosFlowDescription {
        qfi,
        op_code,
        e_flag,
        params,
    };
    let valid = valid && !mfbr_is_zero_in_both_directions(&description.params);
    (valid.then_some(description).ok_or(error), Some(pos))
}

/// Whether the MFBR is 0 kbps both uplink and downlink, which TS 24.501
/// §9.11.4.12 makes a syntactical error for sender and receiver.
fn mfbr_is_zero_in_both_directions(params: &[QosFlowParameter]) -> bool {
    let zero = |uplink: bool| {
        params.iter().any(|parameter| match parameter {
            QosFlowParameter::MfbrUl(rate) if uplink => rate.value == 0,
            QosFlowParameter::MfbrDl(rate) if !uplink => rate.value == 0,
            _ => false,
        })
    };
    zero(true) && zero(false)
}

impl QosFlowDescriptions<'_> {
    /// Returns the descriptions, or `None` if the IE is empty or a description
    /// has an error.
    ///
    /// [`Self::parse_descriptions`] returns the errors.
    pub fn try_descriptions(&self) -> Option<Vec<QosFlowDescription>> {
        if self.value.is_empty() {
            return None;
        }
        self.parse_descriptions()
            .into_iter()
            .collect::<core::result::Result<_, _>>()
            .ok()
    }

    /// Returns each description or its error, as a receiver finds them
    /// (§6.3.2.4 and §6.4.1.3).
    ///
    /// A description that runs past the end of the IE is the last one.
    pub fn parse_descriptions(
        &self,
    ) -> Vec<core::result::Result<QosFlowDescription, QosFlowDescriptionError>> {
        let mut out = Vec::new();
        let mut next = Some(0);
        while let Some(pos) = next.filter(|&pos| pos < self.value.len()) {
            let (description, following) = parse_qos_flow_description(&self.value, pos);
            out.push(description);
            next = following;
        }
        out
    }

    /// Creates the IE from at least one QoS flow description.
    pub fn from_descriptions(
        descs: &[QosFlowDescription],
    ) -> core::result::Result<Self, ValueError> {
        let mut value = Vec::new();
        for (at, d) in descs.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            within("qfi", d.qfi, 0, 0x3F).map_err(at)?;
            counted("parameters", d.params.len(), 0, 0x3F).map_err(at)?;
            let rule = match d.op_code {
                QosFlowOpCode::Reserved | QosFlowOpCode::Other(_) => Some("a defined operation"),
                QosFlowOpCode::Create if !d.e_flag || d.params.is_empty() => {
                    Some("the E bit and parameters with an operation that creates a description")
                }
                QosFlowOpCode::Delete if d.e_flag || !d.params.is_empty() => {
                    Some("no E bit and no parameters with an operation that deletes a description")
                }
                QosFlowOpCode::Modify if d.params.is_empty() => {
                    Some("parameters with an operation that modifies a description")
                }
                _ => None,
            };
            if let Some(rule) = rule {
                return Err(at(ValueError::combination("operation-code", rule)));
            }
            let mut seen = Vec::new();
            for parameter in &d.params {
                let id = parameter.param_id();
                if seen.contains(&id) {
                    return Err(at(ValueError::repeated("parameter-identifier", id)));
                }
                seen.push(id);
                match parameter {
                    QosFlowParameter::FiveQi(value) => {
                        within("5qi", *value, 1, 254).map_err(at)?;
                    }
                    QosFlowParameter::GfbrUl(rate)
                    | QosFlowParameter::GfbrDl(rate)
                    | QosFlowParameter::MfbrUl(rate)
                    | QosFlowParameter::MfbrDl(rate) => {
                        if SessionAmbrUnit::named(rate.unit).is_none() {
                            let defined = "a unit from 1 kbps to 256 Pbps";
                            return Err(at(ValueError::value("unit", rate.unit, defined)));
                        }
                    }
                    QosFlowParameter::AveragingWindow(_) => {}
                    QosFlowParameter::EpsBearerId(value) => {
                        within("eps-bearer-identity", *value, 5, 15).map_err(at)?;
                    }
                    QosFlowParameter::Unknown { .. } => {
                        let rule = "parameters of TS 24.501 Table 9.11.4.12.1";
                        return Err(at(ValueError::combination("parameters", rule)));
                    }
                }
            }
            if mfbr_is_zero_in_both_directions(&d.params) {
                return Err(at(ValueError::combination(
                    "mfbr",
                    "a rate above 0 in at least one direction",
                )));
            }

            value.push(d.qfi);
            value.push((u8::from(d.op_code)) << 5);
            let mut count = (d.params.len() as u8) & 0x3F;
            if d.e_flag {
                count |= 0x40;
            }
            value.push(count);
            for p in &d.params {
                let contents = p.encoded_contents();
                sized("parameter-contents", "octets", contents.len(), 0, 255).map_err(at)?;
                value.push(p.param_id());
                value.push(contents.len() as u8);
                value.extend_from_slice(&contents);
            }
        }
        Ok(Self::new(value))
    }

    /// Returns whether a description has an EPS bearer identity.
    pub fn contains_eps_bearer_identity(&self) -> bool {
        self.try_descriptions().is_some_and(|descriptions| {
            descriptions.iter().any(|description| {
                description
                    .params
                    .iter()
                    .any(|parameter| matches!(parameter, QosFlowParameter::EpsBearerId(_)))
            })
        })
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "complete QoS flow descriptions with the parameters that their operation codes allow";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        let Some(descriptions) = self.try_descriptions() else {
            return false;
        };
        Self::from_descriptions(&descriptions).is_ok_and(|rebuilt| rebuilt.value == self.value)
    }
}

// ── Protocol Configuration / Container IEs ──────────────────────────────────

oxirush_utils::named_values! {
    /// The type of the address of a service-level-AA server (§9.11.2.12).
    pub enum ServiceLevelAaServerAddressType "TS 24.501 §9.11.2.12" bits 8 {
        0x01 Ipv4 "IPv4" tree "ipv4",
        0x02 Ipv6 "IPv6" tree "ipv6",
        0x03 Ipv4v6 "IPv4v6" tree "ipv4v6",
        0x04 Fqdn "FQDN" tree "fqdn",
    }
}
crate::common::enums::values_readable!(ServiceLevelAaServerAddressType);

#[derive(Debug, Clone, PartialEq, Eq)]
/// The address of a service-level-AA server.
#[non_exhaustive]
pub enum ServiceLevelAaServerAddress {
    /// An IPv4 address.
    Ipv4([u8; 4]),
    /// An IPv6 address.
    Ipv6([u8; 16]),
    /// An IPv4 and an IPv6 address.
    Ipv4v6 {
        /// The IPv4 address.
        ipv4: [u8; 4],
        /// The IPv6 address.
        ipv6: [u8; 16],
    },
    /// A domain name. The IE encodes it as DNS labels.
    Fqdn(String),
    /// An address of a type that this version of the crate does not know.
    Unknown {
        /// The code of the type.
        address_type: u8,
        /// The octets of the contents.
        contents: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum ServiceLevelAaServerAddress { Ipv4([u8; 4]), Ipv6([u8; 16]), Ipv4v6 { ipv4, ipv6 }, Fqdn(String), Unknown { address_type, contents } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ServiceLevelAaServerAddress);

oxirush_utils::named_values! {
    /// The result of the authorization for C2 communication, which controls an
    /// uncrewed aerial vehicle.
    pub enum ServiceLevelAaResponseC2AuthorizationResult "TS 24.501 Table 9.11.2.14.1" bits 2 others as 3 {
        0 NoInformation "no information" tree "no-information",
        1 Successful "successful" tree "successful",
        2 NotSuccessfulOrRevoked "not successful or revoked" tree "not-successful-or-revoked",
        3 Reserved "reserved" tree "reserved",
    }
}
crate::common::enums::values_readable!(ServiceLevelAaResponseC2AuthorizationResult);

oxirush_utils::named_values! {
    /// The result of the service-level authentication and authorization.
    pub enum ServiceLevelAaResponseResult "TS 24.501 Table 9.11.2.14.1" bits 8 others as 3 {
        0 NoInformation "no information" tree "no-information",
        1 Successful "successful" tree "successful",
        2 NotSuccessfulOrRevoked "not successful or revoked" tree "not-successful-or-revoked",
        3 Reserved "reserved" tree "reserved",
    }
}
crate::common::enums::values_readable!(ServiceLevelAaResponseResult);

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// The response of the service-level authentication and authorization.
pub struct ServiceLevelAaResponse {
    /// The result of the authorization for C2 communication.
    pub c2ar: ServiceLevelAaResponseC2AuthorizationResult,
    /// The result of the service-level authentication and authorization.
    pub slar: ServiceLevelAaResponseResult,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ServiceLevelAaResponse { c2ar, slar });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ServiceLevelAaResponse);

impl ServiceLevelAaResponse {
    /// Creates the value from its members.
    pub fn new(
        c2ar: ServiceLevelAaResponseC2AuthorizationResult,
        slar: ServiceLevelAaResponseResult,
    ) -> Self {
        Self { c2ar, slar }
    }
}

oxirush_utils::named_values! {
    /// What a service-level-AA payload is for.
    pub enum ServiceLevelAaPayloadType "TS 24.501 Table 9.11.2.15.1" bits 8 {
        0x01 Uuaa "UUAA" tree "uuaa",
        0x02 C2Authorization "C2 authorization" tree "c2-authorization",
    }
}
crate::common::enums::values_readable!(ServiceLevelAaPayloadType);

/// A parameter of the service-level-AA container.
///
/// `Debug` and `Display` print only the length of a payload and of an unknown
/// parameter, because a payload can contain the answer to a challenge.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServiceLevelAaParameter {
    /// The identifier of the device.
    DeviceId(String),
    /// The address of the server.
    ServerAddress(ServiceLevelAaServerAddress),
    /// The response.
    Response(ServiceLevelAaResponse),
    /// What the payload is for.
    PayloadType(ServiceLevelAaPayloadType),
    /// The payload.
    Payload(Vec<u8>),
    /// Whether the service-level authentication and authorization is pending.
    PendingIndication(bool),
    /// Whether the service is available.
    ServiceStatusIndication(bool),
    /// A parameter that this version of the crate does not know.
    Unknown {
        /// The identifier of the parameter.
        parameter_type: u8,
        /// The octets of the contents.
        contents: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum ServiceLevelAaParameter { DeviceId(String), ServerAddress(ServiceLevelAaServerAddress), Response(ServiceLevelAaResponse), PayloadType(ServiceLevelAaPayloadType), Payload(Vec<u8>), PendingIndication(bool), ServiceStatusIndication(bool), Unknown { parameter_type, contents } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(secret ServiceLevelAaParameter);

impl core::fmt::Debug for ServiceLevelAaParameter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut one =
            |name: &str, value: &dyn core::fmt::Debug| f.debug_tuple(name).field(value).finish();
        let hidden = |octets: &[u8]| crate::common::display::Hidden(octets.len());
        match self {
            Self::DeviceId(device) => one("DeviceId", device),
            Self::ServerAddress(address) => one("ServerAddress", address),
            Self::Response(response) => one("Response", response),
            Self::PayloadType(kind) => one("PayloadType", kind),
            Self::Payload(payload) => one("Payload", &hidden(payload)),
            Self::PendingIndication(pending) => one("PendingIndication", pending),
            Self::ServiceStatusIndication(status) => one("ServiceStatusIndication", status),
            Self::Unknown {
                parameter_type,
                contents,
            } => f
                .debug_struct("Unknown")
                .field("parameter_type", parameter_type)
                .field("contents", &hidden(contents))
                .finish(),
        }
    }
}

impl ServiceLevelAaContainer<'_> {
    /// Decodes the parameters of the container. It is [`Self::try_parameters`].
    pub fn parameters(&self) -> Result<Vec<ServiceLevelAaParameter>> {
        self.try_parameters()
    }

    /// Decodes the parameters of the container. It returns an error if one of
    /// them is malformed.
    pub fn try_parameters(&self) -> Result<Vec<ServiceLevelAaParameter>> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let type_octet = *data.get(pos).ok_or_else(crate::common::too_short)?;
            let parameter_type = if type_octet & 0xF0 == 0xA0 {
                0xA0
            } else {
                type_octet
            };
            pos += 1;

            if parameter_type == 0xA0 {
                out.push(ServiceLevelAaParameter::PendingIndication(
                    type_octet & 0x01 != 0,
                ));
                continue;
            }
            // Other parameters with bit 8 set are unknown type 1 or 2 IEs of
            // one octet, and 0x70 to 0x7F are type 6 IEs (TS 24.007 §11.2.4).
            if type_octet >= 0x80 {
                continue;
            }

            let length = if (0x70..=0x7F).contains(&parameter_type) {
                if pos + 2 > data.len() {
                    return Err(Error::BufferTooShort);
                }
                let length = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                pos += 2;
                length
            } else {
                let length = *data.get(pos).ok_or_else(crate::common::too_short)? as usize;
                pos += 1;
                length
            };

            if pos + length > data.len() {
                return Err(Error::BufferTooShort);
            }
            let contents = &data[pos..pos + length];
            pos += length;

            let parameter = match parameter_type {
                0x10 => ServiceLevelAaParameter::DeviceId(
                    core::str::from_utf8(contents)
                        .map_err(|_| {
                            Error::DecodingError(
                                "invalid service-level device ID: expected UTF-8".into(),
                            )
                        })?
                        .to_owned(),
                ),
                0x20 => {
                    let (&address_type, rest) = contents.split_first().ok_or_else(|| {
                        Error::DecodingError(
                            "invalid service-level-AA server address: expected an address type \
                             octet, found nothing"
                                .into(),
                        )
                    })?;
                    let address = match (address_type, rest.len()) {
                        (0x01, 4) => ServiceLevelAaServerAddress::Ipv4(
                            copy_array::<4>(rest).unwrap_or_default(),
                        ),
                        (0x02, 16) => ServiceLevelAaServerAddress::Ipv6(
                            copy_array::<16>(rest).unwrap_or_default(),
                        ),
                        (0x03, 20) => ServiceLevelAaServerAddress::Ipv4v6 {
                            ipv4: copy_array::<4>(rest).unwrap_or_default(),
                            ipv6: copy_array::<16>(&rest[4..]).unwrap_or_default(),
                        },
                        (0x04, _) => ServiceLevelAaServerAddress::Fqdn(
                            crate::common::decode_labels_with_maximum(rest, 254).ok_or_else(
                                || {
                                    Error::DecodingError(
                                        "invalid service-level-AA server address: expected an \
                                         FQDN of valid labels"
                                            .into(),
                                    )
                                },
                            )?,
                        ),
                        _ => ServiceLevelAaServerAddress::Unknown {
                            address_type,
                            contents: rest.to_vec(),
                        },
                    };
                    if matches!(address_type, 0x01..=0x03)
                        && matches!(address, ServiceLevelAaServerAddress::Unknown { .. })
                    {
                        return Err(Error::DecodingError(format!(
                            "invalid service-level-AA server address: expected an address of \
                             type 0x{address_type:02x}, found {} octets",
                            rest.len()
                        )));
                    }
                    ServiceLevelAaParameter::ServerAddress(address)
                }
                0x30 if contents.len() == 1 => {
                    ServiceLevelAaParameter::Response(ServiceLevelAaResponse {
                        c2ar: ServiceLevelAaResponseC2AuthorizationResult::from_value(
                            (contents[0] >> 2) & 0x03,
                        )
                        .effective(),
                        slar: ServiceLevelAaResponseResult::from_value(contents[0] & 0x03)
                            .effective(),
                    })
                }
                0x30 => {
                    return Err(Error::DecodingError(format!(
                        "invalid service-level-AA response: expected 1 octet, found {}",
                        contents.len()
                    )));
                }
                0x40 if contents.len() == 1 => {
                    match ServiceLevelAaPayloadType::named(contents[0]) {
                        Some(payload_type) => ServiceLevelAaParameter::PayloadType(payload_type),
                        None => ServiceLevelAaParameter::Unknown {
                            parameter_type,
                            contents: contents.to_vec(),
                        },
                    }
                }
                0x40 => {
                    return Err(Error::DecodingError(format!(
                        "invalid service-level-AA payload type: expected 1 octet, found {}",
                        contents.len()
                    )));
                }
                0x50 if contents.len() == 1 => {
                    ServiceLevelAaParameter::ServiceStatusIndication(contents[0] & 0x01 != 0)
                }
                0x50 => {
                    return Err(Error::DecodingError(format!(
                        "invalid service-level-AA service status indication: expected 1 octet, \
                         found {}",
                        contents.len()
                    )));
                }
                0x70 => ServiceLevelAaParameter::Payload(contents.to_vec()),
                _ => continue,
            };
            out.push(parameter);
        }
        Ok(out)
    }

    /// Checks the rules for a sender: the spare bits, a payload type for each
    /// payload, and the length of each known parameter.
    pub fn validate_strict(&self) -> Result<()> {
        self.try_parameters()?;

        let data = &self.value;
        let mut pos = 0usize;
        let mut payload_type_needs_payload = false;
        while pos < data.len() {
            let type_octet = *data.get(pos).ok_or_else(crate::common::too_short)?;
            let parameter_type = if type_octet & 0xF0 == 0xA0 {
                0xA0
            } else {
                type_octet
            };
            pos += 1;

            if payload_type_needs_payload && parameter_type != 0x70 {
                return Err(Error::DecodingError(
                    "expected a service-level-AA payload right after its type".into(),
                ));
            }

            if parameter_type == 0xA0 {
                if type_octet & 0x0E != 0 {
                    return Err(Error::DecodingError(
                        "invalid service-level-AA pending indication: expected spare bits of zero"
                            .into(),
                    ));
                }
                if type_octet & 0x01 == 0 {
                    return Err(Error::DecodingError(
                        "invalid service-level-AA pending indication: expected 1, found 0".into(),
                    ));
                }
                payload_type_needs_payload = false;
                continue;
            }
            if type_octet >= 0x80 {
                payload_type_needs_payload = false;
                continue;
            }

            let length = if (0x70..=0x7F).contains(&parameter_type) {
                if pos + 2 > data.len() {
                    return Err(Error::BufferTooShort);
                }
                let length = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                pos += 2;
                length
            } else {
                let length = *data.get(pos).ok_or_else(crate::common::too_short)? as usize;
                pos += 1;
                length
            };

            if pos + length > data.len() {
                return Err(Error::BufferTooShort);
            }
            let contents = &data[pos..pos + length];
            pos += length;

            match parameter_type {
                0x10 => {
                    if contents.is_empty() || core::str::from_utf8(contents).is_err() {
                        return Err(Error::DecodingError(
                            "invalid service-level device ID: expected at least 1 octet of UTF-8"
                                .into(),
                        ));
                    }
                    payload_type_needs_payload = false;
                }
                0x20 => {
                    let Some((&address_type, address)) = contents.split_first() else {
                        return Err(Error::DecodingError(
                            "invalid service-level-AA server address: expected an address type \
                             octet, found nothing"
                                .into(),
                        ));
                    };
                    let valid = match address_type {
                        0x01 => address.len() == 4,
                        0x02 => address.len() == 16,
                        0x03 => address.len() == 20,
                        0x04 => crate::common::labels_are_valid(address, 254),
                        _ => false,
                    };
                    if !valid {
                        return Err(Error::DecodingError(
                            "invalid service-level-AA server address: expected a defined type \
                             and an address of its length"
                                .into(),
                        ));
                    }
                    payload_type_needs_payload = false;
                }
                0x30 => {
                    if contents.len() != 1
                        || contents[0] & 0xF0 != 0
                        || contents[0] & 0x03 == 0x03
                        || (contents[0] >> 2) & 0x03 == 0x03
                    {
                        return Err(Error::DecodingError(
                            "invalid service-level-AA response: expected 1 octet with defined \
                             results and spare bits of zero"
                                .into(),
                        ));
                    }
                    payload_type_needs_payload = false;
                }
                0x40 => {
                    if contents.len() != 1 || !matches!(contents[0], 0x01 | 0x02) {
                        return Err(Error::DecodingError(format!(
                            "invalid service-level-AA payload type: expected 1 octet, 1 or 2, \
                             found {contents:?}"
                        )));
                    }
                    payload_type_needs_payload = true;
                }
                0x50 => {
                    if contents.len() != 1 {
                        return Err(Error::DecodingError(format!(
                            "invalid service-level-AA service status indication: expected 1 \
                             octet, found {}",
                            contents.len()
                        )));
                    }
                    if contents[0] & !0x01 != 0 {
                        return Err(Error::DecodingError(
                            "invalid service-level-AA service status indication: expected spare \
                             bits of zero"
                                .into(),
                        ));
                    }
                    payload_type_needs_payload = false;
                }
                0x70 => {
                    payload_type_needs_payload = false;
                }
                _ => {
                    payload_type_needs_payload = false;
                }
            }
        }

        if payload_type_needs_payload {
            return Err(Error::DecodingError(
                "expected a service-level-AA payload right after its type".into(),
            ));
        }

        Ok(())
    }

    /// Creates the IE from at least one parameter. Each parameter can be there
    /// once.
    pub fn from_parameters(
        parameters: &[ServiceLevelAaParameter],
    ) -> core::result::Result<Self, ValueError> {
        counted(
            "service-level-aa-container",
            parameters.len(),
            1,
            usize::MAX,
        )?;
        let mut value = Vec::new();
        for (at, parameter) in parameters.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            match parameter {
                ServiceLevelAaParameter::DeviceId(device_id) => {
                    let octets = device_id.len();
                    sized("service-level-device-id", "octets", octets, 1, 255).map_err(at)?;
                    value.push(0x10);
                    value.push(octets as u8);
                    value.extend_from_slice(device_id.as_bytes());
                }
                ServiceLevelAaParameter::ServerAddress(address) => {
                    value.push(0x20);
                    let mut contents = Vec::new();
                    match address {
                        ServiceLevelAaServerAddress::Ipv4(ipv4) => {
                            contents.push(u8::from(ServiceLevelAaServerAddressType::Ipv4));
                            contents.extend_from_slice(ipv4);
                        }
                        ServiceLevelAaServerAddress::Ipv6(ipv6) => {
                            contents.push(u8::from(ServiceLevelAaServerAddressType::Ipv6));
                            contents.extend_from_slice(ipv6);
                        }
                        ServiceLevelAaServerAddress::Ipv4v6 { ipv4, ipv6 } => {
                            contents.push(u8::from(ServiceLevelAaServerAddressType::Ipv4v6));
                            contents.extend_from_slice(ipv4);
                            contents.extend_from_slice(ipv6);
                        }
                        ServiceLevelAaServerAddress::Fqdn(fqdn) => {
                            contents.push(u8::from(ServiceLevelAaServerAddressType::Fqdn));
                            let labels = crate::common::encode_labels("fqdn", fqdn, 254);
                            contents.extend_from_slice(&labels.map_err(at)?);
                        }
                        ServiceLevelAaServerAddress::Unknown {
                            address_type,
                            contents: raw,
                        } => {
                            contents.push(*address_type);
                            contents.extend_from_slice(raw);
                        }
                    }
                    let member = "service-level-aa-server-address";
                    sized(member, "octets", contents.len(), 0, 255).map_err(at)?;
                    value.push(contents.len() as u8);
                    value.extend_from_slice(&contents);
                }
                ServiceLevelAaParameter::Response(response) => {
                    let (c2ar, slar) = (u8::from(response.c2ar), u8::from(response.slar));
                    if c2ar > 2 || slar > 2 {
                        let rule = "defined results";
                        return Err(at(ValueError::combination(
                            "service-level-aa-response",
                            rule,
                        )));
                    }
                    value.push(0x30);
                    value.push(1);
                    value.push(c2ar << 2 | slar);
                }
                ServiceLevelAaParameter::PayloadType(payload_type) => {
                    value.push(0x40);
                    value.push(1);
                    value.push(u8::from(*payload_type));
                }
                ServiceLevelAaParameter::Payload(payload) => {
                    value.push(0x70);
                    let octets = payload.len();
                    sized("service-level-aa-payload", "octets", octets, 0, 65535).map_err(at)?;
                    value.extend_from_slice(&(octets as u16).to_be_bytes());
                    value.extend_from_slice(payload);
                }
                ServiceLevelAaParameter::PendingIndication(pending) => {
                    if !pending {
                        let rule = "true: leave the parameter out for false";
                        return Err(at(ValueError::combination(
                            "service-level-aa-pending-indication",
                            rule,
                        )));
                    }
                    value.push(0xA0 | u8::from(*pending));
                }
                ServiceLevelAaParameter::ServiceStatusIndication(enabled) => {
                    value.push(0x50);
                    value.push(1);
                    value.push(u8::from(*enabled));
                }
                ServiceLevelAaParameter::Unknown {
                    parameter_type,
                    contents,
                } => {
                    value.push(*parameter_type);
                    // An IEI with bit 8 set is a whole IE of one octet, and one
                    // of 70 to 7F has two length octets (TS 24.007 §11.2.4)
                    if *parameter_type >= 0x80 {
                        sized("contents", "octets", contents.len(), 0, 0).map_err(at)?;
                    } else if (0x70..=0x7F).contains(parameter_type) {
                        sized("contents", "octets", contents.len(), 0, 65535).map_err(at)?;
                        value.extend_from_slice(&(contents.len() as u16).to_be_bytes());
                    } else {
                        sized("contents", "octets", contents.len(), 0, 255).map_err(at)?;
                        value.push(contents.len() as u8);
                    }
                    value.extend_from_slice(contents);
                }
            }
        }
        sized(
            "service-level-aa-container",
            "octets",
            value.len(),
            0,
            65535,
        )?;
        let result = Self::new(value);
        if result.validate_strict().is_err() {
            let rule =
                "defined values, each parameter at most once, and a payload right after its type";
            return Err(ValueError::combination("service-level-aa-container", rule));
        }
        Ok(result)
    }
}

impl<'a> SmPduDnRequestContainer<'a> {
    /// Returns the container as text, or `None` if it is not valid UTF-8.
    pub fn as_utf8_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.value).ok()
    }

    /// Creates the IE from a UTF-8 string (TS 24.501 §9.11.4.15).
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &'a str) -> Self {
        Self::new(s.as_bytes())
    }
}

/// The direction of a SOR transparent container.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SorTransparentContainerDirection {
    /// From the network: steering of roaming information.
    NetworkToUe,
    /// From the UE: an acknowledgement.
    UeToNetwork,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum SorTransparentContainerDirection {
        NetworkToUe,
        UeToNetwork,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SorTransparentContainerDirection);

/// What a SOR transparent container carries.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SorDataType {
    /// Steering of roaming information of the network.
    Information,
    /// The acknowledgement of the UE.
    Acknowledgement,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum SorDataType {
        Information,
        Acknowledgement,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SorDataType);

/// The form of the list in the steering of roaming information.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SorListType {
    /// A secured packet of TS 31.115.
    SecuredPacket,
    /// A list of PLMN identities with their access technologies.
    PlmnAccessTechnologyList,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum SorListType {
        SecuredPacket,
        PlmnAccessTechnologyList,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SorListType);

/// What a [`SorTransparentContainer`] contains.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SorTransparentContainerContents {
    /// Steering of roaming information of the network.
    Information {
        /// Whether the information has a list.
        list_indication: bool,
        /// The form of the list.
        list_type: SorListType,
        /// Whether the UE acknowledges the information.
        acknowledgement_requested: bool,
        /// Whether the additional parameters of Release 17 follow.
        additional_parameters: bool,
        /// The message authentication code of the AUSF.
        sor_mac_iausf: [u8; 16],
        /// The counter that the AUSF computed the code with.
        counter_sor: u16,
        /// The octets after the counter, which the flags above describe.
        body: Vec<u8>,
    },
    /// The acknowledgement of the UE.
    Acknowledgement {
        /// Whether the UE supports SOR-CMCI.
        mssi: bool,
        /// Whether the UE supports the SNPN selection information
        /// (SOR-SNPN-SI).
        mssnpnsi: bool,
        /// Whether the UE supports the SNPN selection information for localized
        /// services (SOR-SNPN-SI-LS).
        msssnpnsils: bool,
        /// The message authentication code of the UE.
        sor_mac_iue: [u8; 16],
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum SorTransparentContainerContents { Information { list_indication, list_type, acknowledgement_requested, additional_parameters, sor_mac_iausf, counter_sor, body }, Acknowledgement { mssi, mssnpnsi, msssnpnsils, sor_mac_iue } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SorTransparentContainerContents);

fn sor_take_u16_range(data: &[u8], position: &mut usize) -> Option<core::ops::Range<usize>> {
    let length = u16::from_be_bytes([*data.get(*position)?, *data.get(*position + 1)?]) as usize;
    *position += 2;
    let end = position.checked_add(length)?;
    (end <= data.len()).then(|| {
        let range = *position..end;
        *position = end;
        range
    })
}

/// Each rule of SOR-CMCI has the length of its contents in two octets
/// (figure 9.11.3.51.8).
fn sor_cmci_is_valid(contents: &[u8], canonical: bool) -> bool {
    let mut position = 0usize;
    while position < contents.len() {
        let Some(range) = sor_take_u16_range(contents, &mut position) else {
            return false;
        };
        let rule = &contents[range];
        let Some(&criterion_type) = rule.get(1) else {
            return false;
        };
        let defined_length = match criterion_type {
            0x01 => {
                let Some(dnn_length) = rule.get(2).copied().map(usize::from) else {
                    return false;
                };
                let Some(length) = 3usize.checked_add(dnn_length) else {
                    return false;
                };
                let Some(value) = rule.get(3..length) else {
                    return false;
                };
                let dnn = Dnn::new(value);
                let valid = if canonical {
                    dnn.is_well_formed()
                } else {
                    dnn.receiver_syntax_is_valid()
                };
                if !valid {
                    return false;
                }
                length
            }
            0x02 => 3,
            0x03 => 6,
            0x04..=0x08 | 0xff => 2,
            _ if canonical => return false,
            _ => continue,
        };
        if rule.len() < defined_length || canonical && rule.len() != defined_length {
            return false;
        }
    }
    true
}

fn sor_snpn_information_is_valid(contents: &[u8], canonical: bool) -> bool {
    let Some(&flags) = contents.first() else {
        return false;
    };
    if canonical && flags & 0xfc != 0 {
        return false;
    }
    let mut position = 1usize;
    for mask in [0x01, 0x02] {
        if flags & mask != 0 {
            let Some(range) = sor_take_u16_range(contents, &mut position) else {
                return false;
            };
            if range.len() % 9 != 0 {
                return false;
            }
        }
    }
    position == contents.len()
}

/// Each SNPN info and GIN info has the length of its contents in two octets
/// (figures 9.11.3.51.10B and 9.11.3.51.12B).
fn sor_location_assistance_list_is_valid(contents: &[u8]) -> bool {
    let mut position = 0usize;
    while position < contents.len() {
        let Some(record) = sor_take_u16_range(contents, &mut position) else {
            return false;
        };
        // Indicator octet followed by the nine-octet SNPN or GIN identity.
        if record.len() < 10 {
            return false;
        }
    }
    true
}

fn sor_snpn_location_information_is_valid(contents: &[u8], canonical: bool) -> bool {
    let Some(&flags) = contents.first() else {
        return false;
    };
    if canonical && flags & 0xfc != 0 {
        return false;
    }
    let mut position = 1usize;
    for mask in [0x01, 0x02] {
        if flags & mask != 0 {
            let Some(range) = sor_take_u16_range(contents, &mut position) else {
                return false;
            };
            if !sor_location_assistance_list_is_valid(&contents[range]) {
                return false;
            }
        }
    }
    position == contents.len()
}

fn sor_information_body_is_valid(data: &[u8], header: u8, canonical: bool) -> bool {
    let list_indication = header & 0x02 != 0;
    let plmn_list = header & 0x04 != 0;
    let additional_parameters = header & 0x10 != 0;
    if !plmn_list {
        return !additional_parameters && (!canonical || !list_indication);
    }

    let mut position = 19usize;
    if !additional_parameters {
        return if list_indication {
            let list_length = data.len().saturating_sub(position);
            list_length <= 80 && list_length.is_multiple_of(5)
        } else {
            data.len() == position
        };
    }

    // The list has the length of its contents in one octet (figure
    // 9.11.3.51.2A).
    if list_indication {
        let Some(&length) = data.get(position) else {
            return false;
        };
        position += 1 + usize::from(length);
        if length > 80 || length % 5 != 0 || position > data.len() {
            return false;
        }
    }
    let Some(&flags) = data.get(position) else {
        return false;
    };
    position += 1;
    if canonical && flags & 0xf0 != 0 {
        return false;
    }

    if flags & 0x01 != 0 {
        let Some(range) = sor_take_u16_range(data, &mut position) else {
            return false;
        };
        if !sor_cmci_is_valid(&data[range], canonical) {
            return false;
        }
    }
    // SSCMI (bit 2) is an instruction to store SOR-CMCI; it carries no field.
    if flags & 0x04 != 0 {
        let Some(range) = sor_take_u16_range(data, &mut position) else {
            return false;
        };
        if !sor_snpn_information_is_valid(&data[range], canonical) {
            return false;
        }
    }
    if flags & 0x08 != 0 {
        let Some(range) = sor_take_u16_range(data, &mut position) else {
            return false;
        };
        if !sor_snpn_location_information_is_valid(&data[range], canonical) {
            return false;
        }
    }
    position == data.len()
}

impl SorTransparentContainer<'_> {
    /// Returns the first octet, the SOR header.
    pub fn sor_header(&self) -> Option<u8> {
        self.value.first().copied()
    }

    /// Returns what the container carries.
    pub fn data_type(&self) -> Option<SorDataType> {
        self.sor_header().map(|header| {
            if header & 0x01 == 0 {
                SorDataType::Information
            } else {
                SorDataType::Acknowledgement
            }
        })
    }

    /// Returns whether the container has the acknowledgement of the UE.
    pub fn sor_data_type_ack(&self) -> bool {
        self.data_type() == Some(SorDataType::Acknowledgement)
    }

    /// Returns whether the information has a list. It has no meaning in an
    /// acknowledgement.
    pub fn sor_list_ind(&self) -> bool {
        self.sor_header().is_some_and(|header| header & 0x02 != 0)
    }

    /// Returns the form of the list, or `None` for an acknowledgement.
    pub fn list_type(&self) -> Option<SorListType> {
        let header = self.sor_header()?;
        let list_type = match header & 0x04 {
            0 => SorListType::SecuredPacket,
            _ => SorListType::PlmnAccessTechnologyList,
        };
        (self.data_type()? == SorDataType::Information).then_some(list_type)
    }

    /// Returns whether the list has PLMN identities and access technologies.
    pub fn sor_list_type_plmn_list(&self) -> bool {
        self.list_type() == Some(SorListType::PlmnAccessTechnologyList)
    }

    /// Returns whether the UE is asked for an acknowledgement.
    pub fn ack_requested(&self) -> bool {
        self.sor_header().is_some_and(|header| header & 0x08 != 0)
    }

    /// Returns whether the additional parameters of Release 17 follow.
    pub fn additional_parameters(&self) -> bool {
        self.sor_header().is_some_and(|header| header & 0x10 != 0)
    }

    /// Returns whether the UE supports SOR-CMCI, in an acknowledgement.
    pub fn mssi(&self) -> bool {
        self.sor_data_type_ack() && self.sor_header().is_some_and(|header| header & 0x02 != 0)
    }

    /// Returns whether the UE supports SOR-SNPN-SI, in an acknowledgement.
    pub fn mssnpnsi(&self) -> bool {
        self.sor_data_type_ack() && self.sor_header().is_some_and(|header| header & 0x04 != 0)
    }

    /// Returns whether the UE supports SOR-SNPN-SI-LS, in an acknowledgement.
    pub fn msssnpnsils(&self) -> bool {
        self.sor_data_type_ack() && self.sor_header().is_some_and(|header| header & 0x08 != 0)
    }

    /// Returns the message authentication code of the UE, in an
    /// acknowledgement.
    pub fn sor_mac_iue(&self) -> Option<[u8; 16]> {
        let mac = copy_array::<16>(self.value.get(1..17)?)?;
        self.sor_data_type_ack().then_some(mac)
    }

    /// Returns the message authentication code of the AUSF, in steering of
    /// roaming information.
    pub fn sor_mac_iausf(&self) -> Option<[u8; 16]> {
        let mac = copy_array::<16>(self.value.get(1..17)?)?;
        (self.data_type()? == SorDataType::Information).then_some(mac)
    }

    /// Returns the counter of the AUSF, in steering of roaming information.
    pub fn counter_sor(&self) -> Option<u16> {
        (self.data_type()? == SorDataType::Information && self.value.len() >= 19)
            .then(|| u16::from_be_bytes([self.value[17], self.value[18]]))
    }

    /// Returns the secured packet of TS 31.115, if the information has one.
    pub fn secured_packet(&self) -> Option<&[u8]> {
        (self.receiver_syntax_is_valid() && self.list_type() == Some(SorListType::SecuredPacket))
            .then(|| &self.value[19..])
    }

    /// Returns the list of PLMN identities and access technologies, without the
    /// lengths and flags of Release 17.
    pub fn plmn_list_payload(&self) -> Option<&[u8]> {
        if !self.receiver_syntax_is_valid()
            || self.list_type() != Some(SorListType::PlmnAccessTechnologyList)
            || !self.sor_list_ind()
        {
            return None;
        }
        if !self.additional_parameters() {
            return Some(&self.value[19..]);
        }
        let length = usize::from(self.value[19]);
        Some(&self.value[20..20 + length])
    }

    /// Decodes the contents, or returns `None` if they are malformed.
    pub fn parse(&self) -> Option<SorTransparentContainerContents> {
        if !self.receiver_syntax_is_valid() {
            return None;
        }
        match self.data_type()? {
            SorDataType::Acknowledgement => {
                Some(SorTransparentContainerContents::Acknowledgement {
                    mssi: self.mssi(),
                    mssnpnsi: self.mssnpnsi(),
                    msssnpnsils: self.msssnpnsils(),
                    sor_mac_iue: self.sor_mac_iue()?,
                })
            }
            SorDataType::Information => Some(SorTransparentContainerContents::Information {
                list_indication: self.sor_list_ind(),
                list_type: self.list_type()?,
                acknowledgement_requested: self.ack_requested(),
                additional_parameters: self.additional_parameters(),
                sor_mac_iausf: self.sor_mac_iausf()?,
                counter_sor: self.counter_sor()?,
                body: self.value[19..].to_vec(),
            }),
        }
    }

    fn syntax_is_valid(&self, canonical: bool) -> bool {
        let (Some(header), Some(data_type)) = (self.sor_header(), self.data_type()) else {
            return false;
        };
        match data_type {
            // A receiver ignores octets beyond SOR-MAC-IUE (TS 24.007
            // §11.4.2).
            SorDataType::Acknowledgement => {
                (self.value.len() == 17 || !canonical && self.value.len() > 17)
                    && (!canonical || header & 0xf0 == 0)
            }
            SorDataType::Information => {
                self.value.len() >= 19
                    && (!canonical || header & 0xe0 == 0)
                    && sor_information_body_is_valid(&self.value, header, canonical)
            }
        }
    }

    /// Returns whether a receiver can read the container. A receiver ignores
    /// the spare bits, and SOR-CMCI rules that it does not know.
    pub fn receiver_syntax_is_valid(&self) -> bool {
        self.syntax_is_valid(false)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "a steering of roaming container of its type with complete lists";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        self.syntax_is_valid(true)
    }

    /// Returns whether a receiver can read the container in a message of this
    /// direction.
    pub fn receiver_syntax_is_valid_for(
        &self,
        direction: SorTransparentContainerDirection,
    ) -> bool {
        self.receiver_syntax_is_valid()
            && matches!(
                (direction, self.data_type()),
                (
                    SorTransparentContainerDirection::NetworkToUe,
                    Some(SorDataType::Information)
                ) | (
                    SorTransparentContainerDirection::UeToNetwork,
                    Some(SorDataType::Acknowledgement)
                )
            )
    }

    /// Returns whether a sender may send the container in a message of this
    /// direction.
    pub fn is_well_formed_for(&self, direction: SorTransparentContainerDirection) -> bool {
        self.is_well_formed() && self.receiver_syntax_is_valid_for(direction)
    }

    /// Creates the acknowledgement of a UE.
    pub fn from_ack(mssi: bool, mssnpnsi: bool, msssnpnsils: bool, sor_mac_iue: [u8; 16]) -> Self {
        let mut header = 0x01;
        header |= u8::from(mssi) << 1;
        header |= u8::from(mssnpnsi) << 2;
        header |= u8::from(msssnpnsils) << 3;
        let mut value = Vec::with_capacity(17);
        value.push(header);
        value.extend_from_slice(&sor_mac_iue);
        Self::new(value)
    }

    /// Creates the information that the network sends.
    ///
    /// `body` starts after CounterSOR. Its form must match `list_type`,
    /// `list_indication` and `additional_parameters`.
    pub fn from_information(
        list_indication: bool,
        list_type: SorListType,
        acknowledgement_requested: bool,
        additional_parameters: bool,
        sor_mac_iausf: [u8; 16],
        counter_sor: u16,
        body: &[u8],
    ) -> core::result::Result<Self, ValueError> {
        let mut header = u8::from(list_indication) << 1;
        header |= u8::from(list_type == SorListType::PlmnAccessTechnologyList) << 2;
        header |= u8::from(acknowledgement_requested) << 3;
        header |= u8::from(additional_parameters) << 4;
        let mut value = Vec::with_capacity(19 + body.len());
        value.push(header);
        value.extend_from_slice(&sor_mac_iausf);
        value.extend_from_slice(&counter_sor.to_be_bytes());
        value.extend_from_slice(body);
        let container = Self::new(value);
        if !container.is_well_formed_for(SorTransparentContainerDirection::NetworkToUe) {
            let rule = "the format that the list type, the list indication and the additional \
                        parameters select";
            return Err(ValueError::combination("body", rule));
        }
        Ok(container)
    }
}

oxirush_utils::named_values! {
    /// What the receiver does with a mapped EPS bearer context (§9.11.4.8).
    pub enum MappedEpsBearerOpCode "TS 24.501 §9.11.4.8" bits 2 {
        0x00 Reserved "reserved" tree "reserved",
        0x01 Create "create" tree "create",
        0x02 Delete "delete" tree "delete",
        0x03 Modify "modify" tree "modify",
    }
}
crate::common::enums::values_readable!(MappedEpsBearerOpCode);

oxirush_utils::named_values! {
    /// The parameters of a mapped EPS bearer context (§9.11.4.8).
    pub enum MappedEpsBearerParamId "TS 24.501 §9.11.4.8" bits 8 {
        0x01 EpsQos "EPS QoS" tree "eps-qos",
        0x02 ExtendedEpsQos "extended EPS QoS" tree "extended-eps-qos",
        0x03 TrafficFlowTemplate "traffic flow template" tree "traffic-flow-template",
        0x04 ApnAmbr "APN-AMBR" tree "apn-ambr",
        0x05 ExtendedApnAmbr "extended APN-AMBR" tree "extended-apn-ambr",
    }
}
crate::common::enums::values_readable!(MappedEpsBearerParamId);

/// A parameter of a mapped EPS bearer context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedEpsBearerParam {
    /// The identifier of the parameter. `MappedEpsBearerParamId::named` gives
    /// its name.
    pub param_id: u8,
    /// The octets of the contents. Their format depends on `param_id`.
    pub contents: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct MappedEpsBearerParam { param_id, contents });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(MappedEpsBearerParam);

impl MappedEpsBearerParam {
    fn contents_for(&self, id: MappedEpsBearerParamId) -> Option<&[u8]> {
        (self.param_id == u8::from(id)).then_some(self.contents.as_slice())
    }

    /// Returns the mapped EPS QoS parameters (TS 24.301 §9.9.4.3).
    pub fn eps_qos(&self) -> Option<crate::nas_eps::EpsQos> {
        crate::nas_eps::EpsQos::from_bytes(self.contents_for(MappedEpsBearerParamId::EpsQos)?)
    }

    /// Returns the mapped extended EPS QoS parameters (TS 24.301 §9.9.4.30).
    pub fn extended_eps_qos(&self) -> Option<crate::nas_eps::ExtendedEpsQos> {
        crate::nas_eps::ExtendedEpsQos::from_bytes(
            self.contents_for(MappedEpsBearerParamId::ExtendedEpsQos)?,
        )
    }

    /// Returns the traffic flow template (TS 24.008 §10.5.6.12), as a receiver
    /// reads it.
    pub fn tft(&self) -> Option<crate::nas_eps::Tft> {
        crate::nas_eps::Tft::from_bytes(
            self.contents_for(MappedEpsBearerParamId::TrafficFlowTemplate)?,
        )
    }

    /// Returns the APN-AMBR (TS 24.301 §9.9.4.2).
    pub fn apn_ambr(&self) -> Option<crate::nas_eps::ApnAmbr> {
        crate::nas_eps::ApnAmbr::from_bytes(self.contents_for(MappedEpsBearerParamId::ApnAmbr)?)
    }

    /// Returns the extended APN-AMBR (TS 24.301 §9.9.4.29).
    pub fn extended_apn_ambr(&self) -> Option<crate::nas_eps::ExtendedApnAmbr> {
        crate::nas_eps::ExtendedApnAmbr::from_bytes(
            self.contents_for(MappedEpsBearerParamId::ExtendedApnAmbr)?,
        )
    }

    /// Returns the identifier of the parameter, or `None` if this version of
    /// the crate does not know it.
    pub fn parameter_id(&self) -> Option<MappedEpsBearerParamId> {
        MappedEpsBearerParamId::named(self.param_id)
    }

    /// Creates the parameter from an EPS QoS.
    pub fn from_eps_qos(value: crate::nas_eps::EpsQos) -> core::result::Result<Self, ValueError> {
        Ok(Self {
            param_id: u8::from(MappedEpsBearerParamId::EpsQos),
            contents: value.to_bytes()?,
        })
    }

    /// Creates the parameter from an extended EPS QoS.
    pub fn from_extended_eps_qos(value: crate::nas_eps::ExtendedEpsQos) -> Self {
        Self {
            param_id: u8::from(MappedEpsBearerParamId::ExtendedEpsQos),
            contents: value.to_bytes().to_vec(),
        }
    }

    /// Creates the parameter from a traffic flow template.
    pub fn from_tft(value: &crate::nas_eps::Tft) -> core::result::Result<Self, ValueError> {
        Ok(Self {
            param_id: u8::from(MappedEpsBearerParamId::TrafficFlowTemplate),
            contents: value.to_bytes()?,
        })
    }

    /// Creates the parameter from an APN-AMBR.
    pub fn from_apn_ambr(value: crate::nas_eps::ApnAmbr) -> core::result::Result<Self, ValueError> {
        Ok(Self {
            param_id: u8::from(MappedEpsBearerParamId::ApnAmbr),
            contents: value.to_bytes()?,
        })
    }

    /// Creates the parameter from an extended APN-AMBR.
    pub fn from_extended_apn_ambr(value: crate::nas_eps::ExtendedApnAmbr) -> Self {
        Self {
            param_id: u8::from(MappedEpsBearerParamId::ExtendedApnAmbr),
            contents: value.to_bytes().to_vec(),
        }
    }

    /// Returns whether a sender may send this parameter.
    pub fn is_well_formed(&self) -> bool {
        match self.parameter_id() {
            Some(MappedEpsBearerParamId::EpsQos) => {
                crate::nas_eps::EpsQos::from_bytes_strict(&self.contents)
                    .and_then(|qos| qos.to_bytes().ok())
                    .as_deref()
                    == Some(self.contents.as_slice())
            }
            Some(MappedEpsBearerParamId::ExtendedEpsQos) => self.contents.len() == 10,
            Some(MappedEpsBearerParamId::TrafficFlowTemplate) => {
                crate::nas_eps::Tft::from_bytes_strict(&self.contents).is_some()
            }
            Some(MappedEpsBearerParamId::ApnAmbr) => {
                crate::nas_eps::ApnAmbr::from_bytes_strict(&self.contents)
                    .and_then(|ambr| ambr.to_bytes().ok())
                    .as_deref()
                    == Some(self.contents.as_slice())
            }
            Some(MappedEpsBearerParamId::ExtendedApnAmbr) => self.contents.len() == 6,
            Some(MappedEpsBearerParamId::Other(_)) | None => false,
        }
    }
}

/// A mapped EPS bearer context (§9.11.4.8): the bearer that a PDU session or a
/// QoS flow gets in 4G.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedEpsBearerContext {
    /// The EPS bearer identity.
    pub eps_bearer_id: u8,
    /// The code of the operation. [`Self::operation`] gives its name.
    pub op_code: u8,
    /// The E flag. In a modification, `true` means that these parameters
    /// replace the previous ones, and `false` that they extend them.
    pub e_flag: bool,
    /// The parameters.
    pub params: Vec<MappedEpsBearerParam>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct MappedEpsBearerContext { eps_bearer_id, op_code, e_flag, params });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(MappedEpsBearerContext);

impl MappedEpsBearerContext {
    /// Returns what the receiver does with the context, or `None` for a
    /// reserved code.
    pub fn operation(&self) -> Option<MappedEpsBearerOpCode> {
        MappedEpsBearerOpCode::named(self.op_code & 0x03)
            .filter(|operation| *operation != MappedEpsBearerOpCode::Reserved)
    }

    /// Creates a context from an operation and its parameters.
    pub fn new(
        eps_bearer_id: u8,
        operation: MappedEpsBearerOpCode,
        e_flag: bool,
        params: Vec<MappedEpsBearerParam>,
    ) -> core::result::Result<Self, ValueError> {
        let context = Self {
            eps_bearer_id,
            op_code: u8::from(operation),
            e_flag,
            params,
        };
        if !context.is_well_formed() {
            let rule = "an EPS bearer identity from 5 to 15, at most 15 parameters, each at most \
                        once, and the E bit and the parameters of its operation";
            return Err(ValueError::combination("mapped-eps-bearer-context", rule));
        }
        Ok(context)
    }

    /// Returns whether a sender may send this context (§9.11.4.8).
    pub fn is_well_formed(&self) -> bool {
        if !(5..=15).contains(&self.eps_bearer_id)
            || self.params.len() > 15
            || self
                .params
                .iter()
                .any(|parameter| !parameter.is_well_formed())
        {
            return false;
        }
        let mut identifiers = [false; 256];
        if self.params.iter().any(|parameter| {
            core::mem::replace(&mut identifiers[usize::from(parameter.param_id)], true)
        }) {
            return false;
        }
        match self.operation() {
            Some(MappedEpsBearerOpCode::Create) => self.e_flag && !self.params.is_empty(),
            Some(MappedEpsBearerOpCode::Delete) => !self.e_flag && self.params.is_empty(),
            Some(MappedEpsBearerOpCode::Modify) => !self.params.is_empty(),
            Some(MappedEpsBearerOpCode::Reserved | MappedEpsBearerOpCode::Other(_)) | None => false,
        }
    }
}

impl MappedEpsBearerContexts<'_> {
    /// Returns the mapped EPS bearer contexts, or `None` if a length or a count
    /// is wrong.
    ///
    /// It keeps the parameters with an unknown identifier.
    pub fn contexts(&self) -> Option<Vec<MappedEpsBearerContext>> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let first = *data.get(pos)?;
            let eps_bearer_id = first >> 4;
            pos += 1;
            let length = usize::from(u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]));
            pos += 2;
            if length == 0 {
                return None;
            }
            let end = pos.checked_add(length)?;
            let header = *data.get(pos)?;
            if end > data.len() {
                return None;
            }
            let op_code = header >> 6;
            let e_flag = header & 0x10 != 0;
            let num_params = usize::from(header & 0x0f);
            let mut parameter_pos = pos + 1;
            let mut params = Vec::with_capacity(num_params);
            for _ in 0..num_params {
                let param_id = *data.get(parameter_pos)?;
                let parameter_length = usize::from(*data.get(parameter_pos + 1)?);
                parameter_pos += 2;
                let parameter_end = parameter_pos.checked_add(parameter_length)?;
                if parameter_end > end {
                    return None;
                }
                params.push(MappedEpsBearerParam {
                    param_id,
                    contents: data[parameter_pos..parameter_end].to_vec(),
                });
                parameter_pos = parameter_end;
            }
            if parameter_pos != end {
                return None;
            }
            out.push(MappedEpsBearerContext {
                eps_bearer_id,
                op_code,
                e_flag,
                params,
            });
            pos = end;
        }
        (!out.is_empty()).then_some(out)
    }

    /// Creates the IE from at least one context.
    pub fn from_contexts(
        contexts: &[MappedEpsBearerContext],
    ) -> core::result::Result<Self, ValueError> {
        counted("mapped-eps-bearer-contexts", contexts.len(), 1, usize::MAX)?;
        let mut identities = [false; 16];
        let mut value = Vec::new();
        for (at, context) in contexts.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            if !context.is_well_formed() {
                let rule = "an EPS bearer identity from 5 to 15, at most 15 parameters, each at \
                            most once, and the E bit and the parameters of its operation";
                return Err(at(ValueError::combination(
                    "mapped-eps-bearer-context",
                    rule,
                )));
            }
            let identity = context.eps_bearer_id;
            if core::mem::replace(&mut identities[usize::from(identity)], true) {
                return Err(at(ValueError::repeated("eps-bearer-identity", identity)));
            }
            let mut body = Vec::new();
            body.push(
                (context.op_code << 6)
                    | if context.e_flag { 0x10 } else { 0 }
                    | context.params.len() as u8,
            );
            for parameter in &context.params {
                body.push(parameter.param_id);
                let octets = parameter.contents.len();
                sized("parameter-contents", "octets", octets, 0, 255).map_err(at)?;
                body.push(octets as u8);
                body.extend_from_slice(&parameter.contents);
            }
            value.push(context.eps_bearer_id << 4);
            value.extend_from_slice(&(body.len() as u16).to_be_bytes());
            value.extend_from_slice(&body);
        }
        sized(
            "mapped-eps-bearer-contexts",
            "octets",
            value.len(),
            0,
            65535,
        )?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "complete contexts of different EPS bearers, with the parameters that their operation \
         codes allow";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        self.contexts().is_some_and(|contexts| {
            Self::from_contexts(&contexts).is_ok_and(|canonical| canonical.value == self.value)
        })
    }

    /// Returns whether a receiver can read every context and parameter.
    pub fn receiver_syntax_is_valid(&self) -> bool {
        self.contexts().is_some()
    }
}

/// The temporary mobile group identity (TMGI) of an MBS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbsTmgi {
    /// The identifier of the MBMS service.
    pub service_id: [u8; 3],
    /// The PLMN. Without it, the TMGI is of the serving PLMN.
    pub plmn: Option<Plmn>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct MbsTmgi { service_id, plmn as plmn_option });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(MbsTmgi);

oxirush_utils::named_values! {
    /// What the UE asks for an MBS session.
    pub enum RequestedMbsOperation "TS 24.501 Table 9.11.4.30.1" bits 8 {
        1 Join "join" tree "join",
        2 Leave "leave" tree "leave",
    }
}
crate::common::enums::values_readable!(RequestedMbsOperation);

/// The identity of a multicast session.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestedMbsSessionId {
    /// The temporary mobile group identity.
    Tmgi(MbsTmgi),
    /// An IPv4 source and the address of its multicast group.
    Ipv4 {
        /// The address of the source.
        source: [u8; 4],
        /// The address of the multicast group.
        destination: [u8; 4],
    },
    /// An IPv6 source and the address of its multicast group.
    Ipv6 {
        /// The address of the source.
        source: [u8; 16],
        /// The address of the multicast group.
        destination: [u8; 16],
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum RequestedMbsSessionId { Tmgi(MbsTmgi), Ipv4 { source, destination }, Ipv6 { source, destination } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RequestedMbsSessionId);

/// What the UE asks for one MBS session.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedMbsSession {
    /// The operation.
    pub operation: RequestedMbsOperation,
    /// The identity of the session.
    pub session_id: RequestedMbsSessionId,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct RequestedMbsSession { operation, session_id });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RequestedMbsSession);

impl RequestedMbsSession {
    /// Creates the value from its members.
    pub fn new(operation: RequestedMbsOperation, session_id: RequestedMbsSessionId) -> Self {
        Self {
            operation,
            session_id,
        }
    }
}

oxirush_utils::named_values! {
    /// What the network decides about an MBS session.
    /// [`ReceivedMbsContainer::sessions`] reads a reserved code as
    /// `NoIndication`.
    pub enum MbsDecision "TS 24.501 Table 9.11.4.31.1" bits 8 {
        0 NoIndication "no indication" tree "no-indication",
        1 ServiceAreaUpdate "service area update" tree "service-area-update",
        2 JoinAccepted "join accepted" tree "join-accepted",
        3 JoinRejected "join rejected" tree "join-rejected",
        4 RemoveUe "remove UE" tree "remove-ue",
        5 SecurityInformationUpdate "security information update" tree "security-information-update",
    }
}
crate::common::enums::values_readable!(MbsDecision);

impl MbsDecision {
    fn from_received(value: u8) -> Self {
        match value & 0x07 {
            1 => Self::ServiceAreaUpdate,
            2 => Self::JoinAccepted,
            3 => Self::JoinRejected,
            4 => Self::RemoveUe,
            5 => Self::SecurityInformationUpdate,
            _ => Self::NoIndication,
        }
    }
}

oxirush_utils::named_values! {
    /// Why the network rejects or removes an MBS session.
    /// [`ReceivedMbsContainer::sessions`] reads a reserved code as
    /// `NoAdditionalInformation`.
    pub enum MbsRejectionCause "TS 24.501 Table 9.11.4.31.1" bits 8 {
        0 NoAdditionalInformation "no additional information" tree "no-additional-information",
        1 InsufficientResources "insufficient resources" tree "insufficient-resources",
        2 NotAuthorized "not authorized" tree "not-authorized",
        3 SessionNotStarted "session not started" tree "session-not-started",
        4 OutsideServiceArea "outside service area" tree "outside-service-area",
        5 ContextNotFound "context not found" tree "context-not-found",
        6 SessionReleased "session released" tree "session-released",
    }
}
crate::common::enums::values_readable!(MbsRejectionCause);

impl MbsRejectionCause {
    fn from_received(value: u8) -> Self {
        match value & 0x07 {
            1 => Self::InsufficientResources,
            2 => Self::NotAuthorized,
            3 => Self::SessionNotStarted,
            4 => Self::OutsideServiceArea,
            5 => Self::ContextNotFound,
            6 => Self::SessionReleased,
            _ => Self::NoAdditionalInformation,
        }
    }
}

/// An NR cell of an MBS service area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbsNrCgi {
    /// The identity of the cell in its PLMN, 36 bits.
    pub nr_cell_id: u64,
    /// The PLMN.
    pub plmn: Plmn,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct MbsNrCgi { nr_cell_id, plmn as plmn });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(MbsNrCgi);

/// The area where an MBS session is available.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MbsServiceArea {
    /// Tracking areas.
    TaiList(Vec<TaiListEntry>),
    /// Cells.
    NrCgiList(Vec<MbsNrCgi>),
    /// Tracking areas and cells.
    TaiAndNrCgi {
        /// The tracking areas.
        tais: Vec<TaiListEntry>,
        /// The cells.
        nr_cgis: Vec<MbsNrCgi>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum MbsServiceArea { TaiList(Vec<TaiListEntry>), NrCgiList(Vec<MbsNrCgi>), TaiAndNrCgi { tais, nr_cgis } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(MbsServiceArea);

/// A timer of an MBS session.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MbsTimer {
    /// The start of the session, in the 6 octets of a time of TS 24.008.
    StartTime([u8; 6]),
    /// The back-off time, in the octet of a GPRS timer 3.
    Backoff(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum MbsTimer {
        StartTime([u8; 6]),
        Backoff(u8),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(MbsTimer);

/// A set of keys for MBS. `Debug` prints only the length of the MSK.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct MbsSecurityKeySet {
    /// The identifier of the key domain.
    pub key_domain_id: [u8; 3],
    /// The identifier of the MBS service key (MSK).
    pub msk_id: [u8; 4],
    /// The MBS service key (MSK).
    pub msk: [u8; 16],
    /// The identifier of the MBS traffic key (MTK).
    pub mtk_id: Option<[u8; 2]>,
    /// The encrypted MBS traffic key (MTK).
    pub encrypted_mtk: Option<[u8; 16]>,
}

impl core::fmt::Debug for MbsSecurityKeySet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msk = crate::common::display::Hidden(self.msk.len());
        f.debug_struct("MbsSecurityKeySet")
            .field("key_domain_id", &self.key_domain_id)
            .field("msk_id", &self.msk_id)
            .field("msk", &format_args!("{msk}"))
            .field("mtk_id", &self.mtk_id)
            .field("encrypted_mtk", &self.encrypted_mtk)
            .finish()
    }
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct MbsSecurityKeySet { key_domain_id, msk_id, msk, mtk_id, encrypted_mtk });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(secret MbsSecurityKeySet);

impl MbsSecurityKeySet {
    /// Creates the value from its members.
    pub fn new(
        key_domain_id: [u8; 3],
        msk_id: [u8; 4],
        msk: [u8; 16],
        mtk_id: Option<[u8; 2]>,
        encrypted_mtk: Option<[u8; 16]>,
    ) -> Self {
        Self {
            key_domain_id,
            msk_id,
            msk,
            mtk_id,
            encrypted_mtk,
        }
    }
}

/// What the network says about one MBS session.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedMbsSession {
    /// The decision.
    pub decision: MbsDecision,
    /// Why the network rejects or removes the session. The other decisions have
    /// none.
    pub rejection_cause: Option<MbsRejectionCause>,
    /// The temporary mobile group identity.
    pub tmgi: MbsTmgi,
    /// The IPv4 source and the address of its multicast group.
    pub ipv4: Option<([u8; 4], [u8; 4])>,
    /// The IPv6 source and the address of its multicast group.
    pub ipv6: Option<([u8; 16], [u8; 16])>,
    /// The area where the session is available.
    pub service_area: Option<MbsServiceArea>,
    /// When the session starts, or how long the UE waits.
    pub timer: Option<MbsTimer>,
    /// The keys of the session.
    pub security_keys: Vec<MbsSecurityKeySet>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ReceivedMbsSession { decision, rejection_cause, tmgi, ipv4, ipv6, service_area, timer, security_keys });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(secret ReceivedMbsSession);

impl ReceivedMbsSession {
    /// Creates the value from its members.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        decision: MbsDecision,
        rejection_cause: Option<MbsRejectionCause>,
        tmgi: MbsTmgi,
        ipv4: Option<([u8; 4], [u8; 4])>,
        ipv6: Option<([u8; 16], [u8; 16])>,
        service_area: Option<MbsServiceArea>,
        timer: Option<MbsTimer>,
        security_keys: Vec<MbsSecurityKeySet>,
    ) -> Self {
        Self {
            decision,
            rejection_cause,
            tmgi,
            ipv4,
            ipv6,
            service_area,
            timer,
            security_keys,
        }
    }
}

fn parse_mbs_tmgi(data: &[u8], pos: &mut usize) -> Option<MbsTmgi> {
    let len = *data.get(*pos)? as usize;
    *pos += 1;
    if !matches!(len, 3 | 6) {
        return None;
    }
    let end = pos.checked_add(len)?;
    let contents = data.get(*pos..end)?;
    let service_id = contents[..3].try_into().ok()?;
    let plmn = (len == 6)
        .then(|| crate::common::plmn_at(&contents[3..6]))
        .flatten();
    if len == 6 && plmn.is_none() {
        return None;
    }
    *pos = end;
    Some(MbsTmgi { service_id, plmn })
}

fn encode_mbs_tmgi(tmgi: &MbsTmgi, out: &mut Vec<u8>) {
    out.push(if tmgi.plmn.is_some() { 6 } else { 3 });
    out.extend_from_slice(&tmgi.service_id);
    if let Some(plmn) = tmgi.plmn {
        out.extend_from_slice(&plmn.to_nas_octets());
    }
}

fn parse_mbs_tai_list(data: &[u8], pos: &mut usize) -> Option<Vec<TaiListEntry>> {
    let len = *data.get(*pos)? as usize;
    *pos += 1;
    let end = pos.checked_add(len)?;
    let ie = TrackingAreaIdentityList::new(data.get(*pos..end)?);
    let entries = ie.entries();
    if entries.is_empty() {
        return None;
    }
    *pos = end;
    Some(entries)
}

fn encode_mbs_tai_list(
    entries: &[TaiListEntry],
    out: &mut Vec<u8>,
) -> core::result::Result<(), ValueError> {
    let ie = TrackingAreaIdentityList::from_entries(entries)?;
    sized("tai-list", "octets", ie.value.len(), 1, 255)?;
    out.push(ie.value.len() as u8);
    out.extend_from_slice(&ie.value);
    Ok(())
}

fn parse_mbs_nr_cgis(data: &[u8], pos: &mut usize) -> Option<Vec<MbsNrCgi>> {
    let len = *data.get(*pos)? as usize;
    *pos += 1;
    if len == 0 || !len.is_multiple_of(8) {
        return None;
    }
    let end = pos.checked_add(len)?;
    let contents = data.get(*pos..end)?;
    let mut result = Vec::with_capacity(len / 8);
    for value in contents.as_chunks::<8>().0 {
        // Bits 1 to 4 of the fifth NR cell identity octet are spare.
        let encoded =
            u64::from_be_bytes([0, 0, 0, value[0], value[1], value[2], value[3], value[4]]);
        result.push(MbsNrCgi {
            nr_cell_id: encoded >> 4,
            plmn: crate::common::plmn_at(&value[5..8])?,
        });
    }
    *pos = end;
    Some(result)
}

fn encode_mbs_nr_cgis(
    entries: &[MbsNrCgi],
    out: &mut Vec<u8>,
) -> core::result::Result<(), ValueError> {
    counted("nr-cgis", entries.len(), 1, 31)?;
    out.push((entries.len() * 8) as u8);
    for entry in entries {
        within("nr-cell-id", entry.nr_cell_id, 0, 0x0f_ffff_ffff)?;
        let encoded = (entry.nr_cell_id << 4).to_be_bytes();
        out.extend_from_slice(&encoded[3..8]);
        out.extend_from_slice(&entry.plmn.to_nas_octets());
    }
    Ok(())
}

impl ReceivedMbsContainer<'_> {
    /// Returns the sessions, or `None` if one is malformed. A reserved code is
    /// read as the table says.
    pub fn try_sessions(&self) -> Option<Vec<ReceivedMbsSession>> {
        if self.value.len() < 6 {
            return None;
        }
        let data = &self.value;
        let mut pos = 0;
        let mut records = Vec::new();
        while pos < data.len() {
            let header = *data.get(pos)?;
            let flags = *data.get(pos + 1)?;
            pos += 2;

            let decision = MbsDecision::from_received(header & 0x07);
            let area_kind = header >> 3 & 0x03;
            let rejection_cause =
                matches!(decision, MbsDecision::JoinRejected | MbsDecision::RemoveUe)
                    .then(|| MbsRejectionCause::from_received(header >> 5));

            let ip_present = flags & 0x01 != 0;
            let timer_kind = match flags >> 1 & 0x03 {
                1 => 1,
                2 => 2,
                _ => 0,
            };
            let security_present = flags & 0x08 != 0;
            let ipv6 = flags & 0x10 != 0;
            let tmgi = parse_mbs_tmgi(data, &mut pos)?;

            let (ipv4, ipv6_pair) = if ip_present && ipv6 {
                let source: [u8; 16] = data.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let destination: [u8; 16] = data.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                (None, Some((source, destination)))
            } else if ip_present {
                let source: [u8; 4] = data.get(pos..pos + 4)?.try_into().ok()?;
                pos += 4;
                let destination: [u8; 4] = data.get(pos..pos + 4)?.try_into().ok()?;
                pos += 4;
                (Some((source, destination)), None)
            } else {
                (None, None)
            };

            let service_area = match area_kind {
                0 => None,
                1 => Some(MbsServiceArea::TaiList(parse_mbs_tai_list(data, &mut pos)?)),
                2 => Some(MbsServiceArea::NrCgiList(parse_mbs_nr_cgis(
                    data, &mut pos,
                )?)),
                // The indication has two bits.
                _ => Some(MbsServiceArea::TaiAndNrCgi {
                    tais: parse_mbs_tai_list(data, &mut pos)?,
                    nr_cgis: parse_mbs_nr_cgis(data, &mut pos)?,
                }),
            };

            let timer = match timer_kind {
                1 => {
                    let value: [u8; 6] = data.get(pos..pos + 6)?.try_into().ok()?;
                    pos += 6;
                    Some(MbsTimer::StartTime(value))
                }
                2 => {
                    let value = *data.get(pos)?;
                    pos += 1;
                    Some(MbsTimer::Backoff(value))
                }
                _ => None,
            };

            let mut security_keys = Vec::new();
            if security_present {
                let count = *data.get(pos)? as usize;
                pos += 1;
                for _ in 0..count {
                    let key_flags = *data.get(pos)?;
                    pos += 1;
                    let key_domain_id = data.get(pos..pos + 3)?.try_into().ok()?;
                    pos += 3;
                    let msk_id = data.get(pos..pos + 4)?.try_into().ok()?;
                    pos += 4;
                    let msk = data.get(pos..pos + 16)?.try_into().ok()?;
                    pos += 16;
                    let (mtk_id, encrypted_mtk) = if key_flags & 0x01 != 0 {
                        let id = data.get(pos..pos + 2)?.try_into().ok()?;
                        pos += 2;
                        let key = data.get(pos..pos + 16)?.try_into().ok()?;
                        pos += 16;
                        (Some(id), Some(key))
                    } else {
                        (None, None)
                    };
                    security_keys.push(MbsSecurityKeySet {
                        key_domain_id,
                        msk_id,
                        msk,
                        mtk_id,
                        encrypted_mtk,
                    });
                }
            }

            records.push(ReceivedMbsSession {
                decision,
                rejection_cause,
                tmgi,
                ipv4,
                ipv6: ipv6_pair,
                service_area,
                timer,
                security_keys,
            });
        }
        (!records.is_empty()).then_some(records)
    }

    /// Returns the sessions, or an empty list if one is malformed.
    pub fn sessions(&self) -> Vec<ReceivedMbsSession> {
        self.try_sessions().unwrap_or_default()
    }

    /// Creates the IE from sessions. It returns an error for one that a sender
    /// may not send.
    pub fn try_from_sessions(
        records: &[ReceivedMbsSession],
    ) -> core::result::Result<Self, ValueError> {
        counted("mbs-sessions", records.len(), 1, usize::MAX)?;
        let mut value = Vec::new();
        for (at, record) in records.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            if record.decision == MbsDecision::NoIndication {
                return Err(at(ValueError::combination(
                    "mbsdi",
                    "a decision of the network",
                )));
            }
            let cause = if matches!(
                record.decision,
                MbsDecision::JoinRejected | MbsDecision::RemoveUe
            ) {
                let rule = "a cause when the join is rejected or the UE is removed";
                let cause = record.rejection_cause;
                cause.ok_or(at(ValueError::combination("rejection-cause", rule)))?
            } else {
                if record.rejection_cause.is_some() {
                    let rule = "no cause unless the join is rejected or the UE is removed";
                    return Err(at(ValueError::combination("rejection-cause", rule)));
                }
                MbsRejectionCause::NoAdditionalInformation
            };
            let area_kind = match &record.service_area {
                None => 0,
                Some(MbsServiceArea::TaiList(_)) => 1,
                Some(MbsServiceArea::NrCgiList(_)) => 2,
                Some(MbsServiceArea::TaiAndNrCgi { .. }) => 3,
            };
            let decision = coded("mbsdi", record.decision, 3).map_err(at)?;
            let cause = coded("rejection-cause", cause, 3).map_err(at)?;
            let header = decision | (area_kind << 3) | (cause << 5);

            let (ip_present, ip_is_v6) = match (&record.ipv4, &record.ipv6) {
                (None, None) => (false, false),
                (Some(_), None) => (true, false),
                (None, Some(_)) => (true, true),
                (Some(_), Some(_)) => {
                    return Err(at(ValueError::combination(
                        "ipv4",
                        "`ipv4` or `ipv6`, not both",
                    )));
                }
            };
            if record.decision == MbsDecision::RemoveUe && ip_present {
                let rule = "no address when the UE is removed from the session";
                return Err(at(ValueError::combination("ipv4", rule)));
            }
            let timer_kind = match record.timer {
                None => 0,
                Some(MbsTimer::StartTime(_)) => 1,
                Some(MbsTimer::Backoff(_)) => 2,
            };
            let flags = u8::from(ip_present)
                | (timer_kind << 1)
                | (u8::from(!record.security_keys.is_empty()) << 3)
                | (u8::from(ip_is_v6) << 4);
            value.extend_from_slice(&[header, flags]);
            encode_mbs_tmgi(&record.tmgi, &mut value);
            if let Some((source, destination)) = record.ipv4 {
                value.extend_from_slice(&source);
                value.extend_from_slice(&destination);
            }
            if let Some((source, destination)) = record.ipv6 {
                value.extend_from_slice(&source);
                value.extend_from_slice(&destination);
            }
            match &record.service_area {
                None => {}
                Some(MbsServiceArea::TaiList(tais)) => {
                    encode_mbs_tai_list(tais, &mut value).map_err(at)?;
                }
                Some(MbsServiceArea::NrCgiList(cgis)) => {
                    encode_mbs_nr_cgis(cgis, &mut value).map_err(at)?;
                }
                Some(MbsServiceArea::TaiAndNrCgi { tais, nr_cgis }) => {
                    encode_mbs_tai_list(tais, &mut value).map_err(at)?;
                    encode_mbs_nr_cgis(nr_cgis, &mut value).map_err(at)?;
                }
            }
            match record.timer {
                None => {}
                Some(MbsTimer::StartTime(start)) => value.extend_from_slice(&start),
                Some(MbsTimer::Backoff(timer)) => value.push(timer),
            }
            if !record.security_keys.is_empty() {
                counted("security-keys", record.security_keys.len(), 0, 255).map_err(at)?;
                value.push(record.security_keys.len() as u8);
                for key in &record.security_keys {
                    let mtk = match (key.mtk_id, key.encrypted_mtk) {
                        (None, None) => None,
                        (Some(id), Some(encrypted)) => Some((id, encrypted)),
                        _ => {
                            return Err(at(ValueError::combination(
                                "mtk-id",
                                "`encrypted-mtk` with it",
                            )));
                        }
                    };
                    value.push(u8::from(mtk.is_some()));
                    value.extend_from_slice(&key.key_domain_id);
                    value.extend_from_slice(&key.msk_id);
                    value.extend_from_slice(&key.msk);
                    if let Some((id, encrypted)) = mtk {
                        value.extend_from_slice(&id);
                        value.extend_from_slice(&encrypted);
                    }
                }
            }
        }
        sized("received-mbs-container", "octets", value.len(), 0, 65535)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "at least one complete MBS session, the spare bits clear";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        let Some(records) = self.try_sessions() else {
            return false;
        };
        Self::try_from_sessions(&records).is_ok_and(|rebuilt| rebuilt.value == self.value)
    }
}

impl RequestedMbsContainer<'_> {
    /// Returns the sessions, or `None` if one is malformed.
    pub fn try_sessions(&self) -> Option<Vec<RequestedMbsSession>> {
        if self.value.len() < 5 {
            return None;
        }
        let data = &self.value;
        let mut pos = 0;
        let mut records = Vec::new();
        while pos < data.len() {
            // Bits 5 to 8 of the control octet are spare (Table 9.11.4.30.1).
            let control = *data.get(pos)?;
            pos += 1;
            let operation = match control >> 2 & 0x03 {
                1 => RequestedMbsOperation::Join,
                2 => RequestedMbsOperation::Leave,
                _ => return None,
            };
            let session_id = match control & 0x03 {
                1 => RequestedMbsSessionId::Tmgi(parse_mbs_tmgi(data, &mut pos)?),
                2 => {
                    let source = data.get(pos..pos + 4)?.try_into().ok()?;
                    pos += 4;
                    let destination = data.get(pos..pos + 4)?.try_into().ok()?;
                    pos += 4;
                    RequestedMbsSessionId::Ipv4 {
                        source,
                        destination,
                    }
                }
                3 => {
                    let source = data.get(pos..pos + 16)?.try_into().ok()?;
                    pos += 16;
                    let destination = data.get(pos..pos + 16)?.try_into().ok()?;
                    pos += 16;
                    RequestedMbsSessionId::Ipv6 {
                        source,
                        destination,
                    }
                }
                _ => return None,
            };
            records.push(RequestedMbsSession {
                operation,
                session_id,
            });
        }
        (!records.is_empty()).then_some(records)
    }

    /// Returns the sessions, or an empty list if one is malformed.
    pub fn sessions(&self) -> Vec<RequestedMbsSession> {
        self.try_sessions().unwrap_or_default()
    }

    /// Creates the IE from sessions. It returns an error for one that a sender
    /// may not send.
    pub fn try_from_sessions(
        records: &[RequestedMbsSession],
    ) -> core::result::Result<Self, ValueError> {
        counted("mbs-sessions", records.len(), 1, usize::MAX)?;
        let mut value = Vec::new();
        for (at, record) in records.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let id_type = match record.session_id {
                RequestedMbsSessionId::Tmgi(_) => 1,
                RequestedMbsSessionId::Ipv4 { .. } => 2,
                RequestedMbsSessionId::Ipv6 { .. } => 3,
            };
            value.push(id_type | coded("operation", record.operation, 2).map_err(at)? << 2);
            match &record.session_id {
                RequestedMbsSessionId::Tmgi(tmgi) => encode_mbs_tmgi(tmgi, &mut value),
                RequestedMbsSessionId::Ipv4 {
                    source,
                    destination,
                } => {
                    value.extend_from_slice(source);
                    value.extend_from_slice(destination);
                }
                RequestedMbsSessionId::Ipv6 {
                    source,
                    destination,
                } => {
                    value.extend_from_slice(source);
                    value.extend_from_slice(destination);
                }
            }
        }
        sized("requested-mbs-container", "octets", value.len(), 0, 65535)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "at least one complete MBS session, the spare bits clear";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        let Some(records) = self.try_sessions() else {
            return false;
        };
        Self::try_from_sessions(&records).is_ok_and(|rebuilt| rebuilt.value == self.value)
    }
}

// ── NSSAI / Slice related IEs ───────────────────────────────────────────────

oxirush_utils::named_values! {
    /// Why the network rejects an S-NSSAI of an [`ExtendedRejectedNssai`].
    pub enum ExtendedRejectedSNssaiCause "TS 24.501 §9.11.3.75" bits 8 {
        0x00 NotAvailableInPlmn "not available in PLMN" tree "not-available-in-plmn",
        0x01 NotAvailableInRegArea "not available in registration area" tree "not-available-in-reg-area",
        0x02 FailedOrRevokedAuth "failed or revoked authorization" tree "failed-or-revoked-auth",
        0x03 MaxUesReached "max UEs reached" tree "max-ues-reached",
    }
}
crate::common::enums::values_readable!(ExtendedRejectedSNssaiCause);

/// A rejected S-NSSAI of an [`ExtendedRejectedNssai`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedRejectedSNssai {
    /// The code of the cause. `ExtendedRejectedSNssaiCause::named` gives its
    /// name.
    pub cause: u8,
    /// The octets of the S-NSSAI. [`Self::parsed_s_nssai`] decodes them.
    pub s_nssai: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ExtendedRejectedSNssai { cause, s_nssai as s_nssai_octets });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ExtendedRejectedSNssai);

impl ExtendedRejectedSNssai {
    /// Returns the cause, or `None` for a reserved code.
    pub fn cause_value(&self) -> Option<ExtendedRejectedSNssaiCause> {
        ExtendedRejectedSNssaiCause::named(self.cause)
    }

    /// Returns the parts of the S-NSSAI.
    pub fn parsed_s_nssai(&self) -> Option<SNssaiContents> {
        SNssai::from_value(self.s_nssai.clone()).ok()?.parse()
    }
}

/// A partial list of an [`ExtendedRejectedNssai`] (§9.11.3.75).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedRejectedNssaiPartialList {
    /// The type of the list (bits 7 to 5 of the header octet). With 0, no
    /// back-off timer goes with it. With 1, one timer applies to all entries.
    pub type_of_list: u8,
    /// The back-off time, in the octet of a GPRS timer 3. A list of the type 0
    /// has none.
    pub back_off_timer: Option<OwnedGprsTimer3>,
    /// The rejected S-NSSAIs.
    pub rejected: Vec<ExtendedRejectedSNssai>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ExtendedRejectedNssaiPartialList { type_of_list, back_off_timer as tree_option, rejected });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ExtendedRejectedNssaiPartialList);

impl ExtendedRejectedNssaiPartialList {
    /// Creates the value from its members.
    pub fn new(
        type_of_list: u8,
        back_off_timer: Option<OwnedGprsTimer3>,
        rejected: Vec<ExtendedRejectedSNssai>,
    ) -> Self {
        Self {
            type_of_list,
            back_off_timer,
            rejected,
        }
    }
}

impl ExtendedRejectedNssai<'_> {
    fn try_partial_lists(&self) -> Option<Vec<ExtendedRejectedNssaiPartialList>> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        let mut total = 0usize;
        while pos < data.len() && total < 8 {
            // Bit 8 of the header octet is spare (Table 9.11.3.75.1).
            let header = *data.get(pos)?;
            let type_of_list = (header >> 4) & 0x07;
            if type_of_list > 1 {
                return None;
            }
            let num_elements = match header & 0x0f {
                count @ 0..=7 => usize::from(count) + 1,
                _ => 8,
            };
            pos += 1;
            let back_off_timer = if type_of_list == 1 {
                Some(GprsTimer3::new([*data.get(pos)?]))
            } else {
                None
            };
            pos += usize::from(type_of_list == 1);
            let retained = num_elements.min(8 - total);
            let mut rejected = Vec::with_capacity(retained);
            for _ in 0..retained {
                let len_cause = *data.get(pos)?;
                let nssai_len = usize::from(len_cause >> 4);
                let cause = len_cause & 0x0f;
                pos += 1;
                let end = pos.checked_add(nssai_len)?;
                let s_nssai = data.get(pos..end)?.to_vec();
                SNssai::from_value(s_nssai.clone()).ok()?.parse()?;
                rejected.push(ExtendedRejectedSNssai { cause, s_nssai });
                total += 1;
                pos = end;
            }
            out.push(ExtendedRejectedNssaiPartialList {
                type_of_list,
                back_off_timer,
                rejected,
            });
            if retained < num_elements {
                return Some(out);
            }
        }
        (!out.is_empty()).then_some(out)
    }

    /// Returns the partial lists. A receiver reads at most 8 S-NSSAIs.
    pub fn partial_lists(&self) -> Vec<ExtendedRejectedNssaiPartialList> {
        self.try_partial_lists().unwrap_or_default()
    }

    /// Creates the IE from partial lists with 1 to 8 rejected S-NSSAIs in all.
    pub fn from_partial_lists(
        lists: &[ExtendedRejectedNssaiPartialList],
    ) -> core::result::Result<Self, ValueError> {
        counted("partial-lists", lists.len(), 1, usize::MAX)?;
        let mut total = 0usize;
        let mut value = Vec::new();
        for (at, list) in lists.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let count = list.rejected.len();
            total = total.saturating_add(count);
            counted("rejected-s-nssais", count, 1, 8).map_err(at)?;
            counted("rejected-s-nssais", total, 1, 8)?;
            within("type-of-list", list.type_of_list, 0, 1).map_err(at)?;
            let timed = (list.back_off_timer.as_ref())
                .is_some_and(|timer| timer.value.len() == 1 && timer.is_well_formed());
            if list.type_of_list == 0 && list.back_off_timer.is_some()
                || list.type_of_list == 1 && !timed
            {
                let rule = "one octet in a list of type 1, and no timer in a list of another type";
                return Err(at(ValueError::combination("back-off-timer", rule)));
            }
            value.push((list.type_of_list << 4) | (count - 1) as u8);
            if let Some(timer) = &list.back_off_timer {
                value.push(timer.value[0]);
            }
            for rejected in &list.rejected {
                if rejected.cause_value().is_none() {
                    let defined = "a defined cause";
                    return Err(at(ValueError::value("cause", rejected.cause, defined)));
                }
                if SNssai::from_value(rejected.s_nssai.clone()).is_err() {
                    return Err(at(ValueError::combination(
                        "s-nssai",
                        "1, 2, 4, 5 or 8 octets",
                    )));
                }
                value.push(((rejected.s_nssai.len() as u8) << 4) | rejected.cause);
                value.extend_from_slice(&rejected.s_nssai);
            }
        }
        sized("extended-rejected-nssai", "octets", value.len(), 0, 88)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "complete partial lists with 1 to 8 S-NSSAIs in all and defined causes";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        self.try_partial_lists().is_some_and(|lists| {
            Self::from_partial_lists(&lists).is_ok_and(|canonical| canonical.value == self.value)
        })
    }

    /// Returns whether a receiver can read the first 8 S-NSSAIs.
    pub fn receiver_syntax_is_valid(&self) -> bool {
        self.try_partial_lists().is_some()
    }
}

/// Receiver grammar of a nested TAI list value (TS 24.501 §9.11.3.9).
fn tai_list_value_is_received(value: &[u8]) -> bool {
    TrackingAreaIdentityList::new(value).receiver_syntax_is_valid()
}

fn tai_list_value_is_well_formed(value: &[u8]) -> bool {
    TrackingAreaIdentityList::new(value).is_well_formed()
}

/// The S-NSSAIs that a configured NSSAI holds at most (§9.11.3.87).
const CONFIGURED_S_NSSAIS: usize = 16;

/// Whether `value` is 1 to `maximum` S-NSSAIs, each an SST, or an SST and an SD,
/// with its length before it.
fn snssai_list_is_well_formed(value: &[u8], maximum: usize) -> bool {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < value.len() {
        let length = usize::from(value[pos]);
        pos += 1;
        if !matches!(length, 1 | 4) {
            return false;
        }
        let Some(end) = pos.checked_add(length) else {
            return false;
        };
        if end > value.len() || SNssai::new(&value[pos..end]).parse().is_none() {
            return false;
        }
        count += 1;
        pos = end;
    }
    count > 0 && count <= maximum
}

/// A network slice AS group (NSAG) (§9.11.3.87).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsagInfoEntry {
    /// The identifier of the group.
    pub nsag_id: u8,
    /// The S-NSSAIs of the group, each with its length octet before it.
    pub s_nssai: Vec<u8>,
    /// The priority of the group.
    pub priority: u8,
    /// The octets of a 5GS tracking area identity list. It can be empty.
    pub tai_list: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct NsagInfoEntry { nsag_id, s_nssai as s_nssai_octets, priority, tai_list as tai_list_5gs_octets });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(NsagInfoEntry);

impl NsagInfoEntry {
    /// Creates the value from its members.
    pub fn new(nsag_id: u8, s_nssai: Vec<u8>, priority: u8, tai_list: Vec<u8>) -> Self {
        Self {
            nsag_id,
            s_nssai,
            priority,
            tai_list,
        }
    }
}

impl NsagInformation<'_> {
    /// Returns the first 32 groups. It stops at a malformed one.
    pub fn entries(&self) -> Vec<NsagInfoEntry> {
        let mut out = Vec::new();
        let mut pos = 0;
        let mut entries_with_tai = 0usize;
        while pos < self.value.len() && out.len() < 32 {
            let length = usize::from(self.value[pos]);
            pos += 1;
            let Some(end) = pos.checked_add(length) else {
                break;
            };
            if length < 5 || end > self.value.len() {
                break;
            }
            let nsag_id = self.value[pos];
            pos += 1;
            let snssai_length = usize::from(self.value[pos]);
            pos += 1;
            let Some(snssai_end) = pos.checked_add(snssai_length) else {
                break;
            };
            if snssai_end >= end {
                break;
            }
            let s_nssai = self.value[pos..snssai_end].to_vec();
            if !snssai_list_is_well_formed(&s_nssai, CONFIGURED_S_NSSAIS) {
                break;
            }
            pos = snssai_end;
            let priority = self.value[pos];
            pos += 1;
            let tai_list = if pos < end {
                let tai_length = usize::from(self.value[pos]);
                pos += 1;
                let Some(tai_end) = pos.checked_add(tai_length) else {
                    break;
                };
                if tai_end != end {
                    break;
                }
                let value = self.value[pos..tai_end].to_vec();
                if !tai_list_value_is_received(&value) {
                    break;
                }
                entries_with_tai += 1;
                if entries_with_tai > 4 {
                    break;
                }
                value
            } else {
                Vec::new()
            };
            out.push(NsagInfoEntry {
                nsag_id,
                s_nssai,
                priority,
                tai_list,
            });
            pos = end;
        }
        out
    }

    /// Creates the IE from 1 to 32 entries. At most four can have a TAI list.
    pub fn from_entries(entries: &[NsagInfoEntry]) -> core::result::Result<Self, ValueError> {
        counted("nsag-information", entries.len(), 1, 32)?;
        let with_tais = entries.iter().filter(|entry| !entry.tai_list.is_empty());
        counted("entries-with-a-tai-list", with_tais.count(), 0, 4)?;
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            if !snssai_list_is_well_formed(&entry.s_nssai, CONFIGURED_S_NSSAIS) {
                let rule = "a list of S-NSSAIs, each with its length";
                return Err(at(ValueError::combination("s-nssai-list", rule)));
            }
            if !entry.tai_list.is_empty() && !tai_list_value_is_well_formed(&entry.tai_list) {
                let rule = "the value of a 5GS tracking area identity list";
                return Err(at(ValueError::combination("tai-list", rule)));
            }
            let mut body = Vec::new();
            body.push(entry.nsag_id);
            sized("s-nssai-list", "octets", entry.s_nssai.len(), 0, 255).map_err(at)?;
            body.push(entry.s_nssai.len() as u8);
            body.extend_from_slice(&entry.s_nssai);
            body.push(entry.priority);
            if !entry.tai_list.is_empty() {
                sized("tai-list", "octets", entry.tai_list.len(), 0, 255).map_err(at)?;
                body.push(entry.tai_list.len() as u8);
                body.extend_from_slice(&entry.tai_list);
            }
            sized("nsag", "octets", body.len(), 0, 255).map_err(at)?;
            value.push(body.len() as u8);
            value.extend_from_slice(&body);
        }
        sized("nsag-information", "octets", value.len(), 0, 3140)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "1 to 32 complete entries, at most 4 of them with a TAI list";
    /// Returns whether a sender may send this value: complete entries, whose
    /// number is allowed.
    pub fn is_well_formed(&self) -> bool {
        Self::from_entries(&self.entries()).is_ok_and(|canonical| canonical.value == self.value)
    }
}

/// The slice groups (NSSRG) of an S-NSSAI (§9.11.3.82).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NssrgInfoEntry {
    /// The octets of the S-NSSAI, without its length octet.
    pub s_nssai: Vec<u8>,
    /// The NSSRG values, one octet each.
    pub nssrg_values: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct NssrgInfoEntry { s_nssai as s_nssai_octets, nssrg_values });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(NssrgInfoEntry);

impl NssrgInformation<'_> {
    /// Returns the entries. A receiver keeps at most 16 NSSRG values for each
    /// S-NSSAI.
    pub fn entries(&self) -> Vec<NssrgInfoEntry> {
        let mut out = Vec::new();
        let mut pos = 0;
        // One entry per S-NSSAI of the configured NSSAI, up to 16
        // (§9.11.3.82 NOTE 2).
        while pos < self.value.len() && out.len() < 16 {
            let length = usize::from(self.value[pos]);
            pos += 1;
            let Some(end) = pos.checked_add(length) else {
                break;
            };
            if length < 3 || end > self.value.len() {
                break;
            }
            let snssai_length = usize::from(self.value[pos]);
            pos += 1;
            let Some(snssai_end) = pos.checked_add(snssai_length) else {
                break;
            };
            if snssai_end >= end {
                break;
            }
            let s_nssai = self.value[pos..snssai_end].to_vec();
            if SNssai::new(s_nssai.clone()).parse().is_none() {
                break;
            }
            let nssrg_values = self.value[snssai_end..end]
                .iter()
                .copied()
                .take(16)
                .collect();
            out.push(NssrgInfoEntry {
                s_nssai,
                nssrg_values,
            });
            pos = end;
        }
        out
    }

    /// Creates the IE from 1 to 16 S-NSSAIs with 1 to 16 NSSRG values each.
    pub fn from_entries(entries: &[NssrgInfoEntry]) -> core::result::Result<Self, ValueError> {
        counted("nssrg-information", entries.len(), 1, 16)?;
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            if SNssai::new(entry.s_nssai.clone()).parse().is_none() {
                return Err(at(ValueError::combination(
                    "s-nssai",
                    "1, 2, 4, 5 or 8 octets",
                )));
            }
            counted("nssrg-values", entry.nssrg_values.len(), 1, 16).map_err(at)?;
            let body_length = 1 + entry.s_nssai.len() + entry.nssrg_values.len();
            value.push(body_length as u8);
            value.push(entry.s_nssai.len() as u8);
            value.extend_from_slice(&entry.s_nssai);
            value.extend_from_slice(&entry.nssrg_values);
        }
        sized("nssrg-information", "octets", value.len(), 0, 4096)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "1 to 16 S-NSSAIs, each with 1 to 16 NSSRG values";
    /// Returns whether a sender may send this value: complete entries with
    /// valid S-NSSAIs, whose number is allowed.
    pub fn is_well_formed(&self) -> bool {
        Self::from_entries(&self.entries()).is_ok_and(|canonical| canonical.value == self.value)
    }
}

/// What an operator-defined access category applies to (§9.11.3.38).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorAccessCategoryCriterion {
    /// DNNs, each as labels with their length octets.
    Dnns(Vec<Vec<u8>>),
    /// Pairs of an operating system, 16 octets, and an application of it.
    OsApps(Vec<(Vec<u8>, Vec<u8>)>),
    /// S-NSSAIs, each as its octets without a length.
    SNssais(Vec<Vec<u8>>),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum OperatorAccessCategoryCriterion {
        Dnns(Vec<Vec<u8>>),
        OsApps(Vec<(Vec<u8>, Vec<u8>)>),
        SNssais(Vec<Vec<u8>>),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(OperatorAccessCategoryCriterion);

/// An operator-defined access category (§9.11.3.38).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorAccessCategoryDefinition {
    /// The precedence. A UE compares the definitions in this order.
    pub precedence: u8,
    /// The PSAC flag: whether the definition has a standardised access
    /// category.
    pub psac: bool,
    /// The code of the access category, 0 to 31. [`Self::category_number`]
    /// gives the number.
    pub category_number_raw: u8,
    /// What the category applies to.
    pub criteria: Vec<OperatorAccessCategoryCriterion>,
    /// The standardised access category, if `psac` is `true`.
    pub standardised_category: Option<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct OperatorAccessCategoryDefinition { precedence, psac, category_number_raw, criteria, standardised_category });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(OperatorAccessCategoryDefinition);

impl OperatorAccessCategoryDefinition {
    /// Creates the value from its members.
    pub fn new(
        precedence: u8,
        psac: bool,
        category_number_raw: u8,
        criteria: Vec<OperatorAccessCategoryCriterion>,
        standardised_category: Option<u8>,
    ) -> Self {
        Self {
            precedence,
            psac,
            category_number_raw,
            criteria,
            standardised_category,
        }
    }
}

impl OperatorAccessCategoryDefinition {
    /// Returns the number of the access category, 32 to 63.
    pub fn category_number(&self) -> u8 {
        self.category_number_raw.saturating_add(32)
    }
}

impl OperatorDefinedAccessCategoryDefinitions<'_> {
    /// Returns the definitions, or `None` if one is malformed.
    pub fn try_definitions(&self) -> Option<Vec<OperatorAccessCategoryDefinition>> {
        let data = &self.value;
        let mut definitions = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            if definitions.len() == 32 {
                return None;
            }
            let entry_length = usize::from(*data.get(pos)?);
            pos += 1;
            if entry_length < 3 {
                return None;
            }
            let entry_end = pos.checked_add(entry_length)?;
            if entry_end > data.len() {
                return None;
            }
            let precedence = *data.get(pos)?;
            // Bits 7 and 6 of the PSAC octet are spare (Figure 9.11.3.38.2).
            let psac_octet = *data.get(pos + 1)?;
            let psac = psac_octet & 0x80 != 0;
            let category_number_raw = psac_octet & 0x1f;
            let criteria_length = usize::from(*data.get(pos + 2)?);
            pos += 3;
            if criteria_length == 0 {
                return None;
            }
            let criteria_end = pos.checked_add(criteria_length)?;
            if criteria_end > entry_end || entry_end != criteria_end + usize::from(psac) {
                return None;
            }
            let mut criteria = Vec::new();
            while pos < criteria_end {
                let criterion_type = *data.get(pos)?;
                let count = usize::from(*data.get(pos + 1)?);
                pos += 2;
                if count == 0 {
                    return None;
                }
                match criterion_type {
                    0 => {
                        let mut dnns = Vec::with_capacity(count);
                        for _ in 0..count {
                            let length = usize::from(*data.get(pos)?);
                            pos += 1;
                            let end = pos.checked_add(length)?;
                            let dnn = data.get(pos..end)?.to_vec();
                            if end > criteria_end || !crate::common::labels_are_framed(&dnn, 100) {
                                return None;
                            }
                            dnns.push(dnn);
                            pos = end;
                        }
                        criteria.push(OperatorAccessCategoryCriterion::Dnns(dnns));
                    }
                    1 => {
                        let mut apps = Vec::with_capacity(count);
                        for _ in 0..count {
                            let os_id = data.get(pos..pos.checked_add(16)?)?.to_vec();
                            pos += 16;
                            let app_length = usize::from(*data.get(pos)?);
                            pos += 1;
                            let end = pos.checked_add(app_length)?;
                            if end > criteria_end {
                                return None;
                            }
                            apps.push((os_id, data[pos..end].to_vec()));
                            pos = end;
                        }
                        criteria.push(OperatorAccessCategoryCriterion::OsApps(apps));
                    }
                    2 => {
                        let mut snssais = Vec::with_capacity(count);
                        for _ in 0..count {
                            let length = usize::from(*data.get(pos)?);
                            pos += 1;
                            let end = pos.checked_add(length)?;
                            let s_nssai = data.get(pos..end)?.to_vec();
                            if end > criteria_end
                                || !matches!(length, 1 | 4)
                                || SNssai::from_value(s_nssai.clone())
                                    .ok()
                                    .and_then(|value| value.parse())
                                    .is_none()
                            {
                                return None;
                            }
                            snssais.push(s_nssai);
                            pos = end;
                        }
                        criteria.push(OperatorAccessCategoryCriterion::SNssais(snssais));
                    }
                    _ => return None,
                }
            }
            if pos != criteria_end {
                return None;
            }
            let standardised_category = if psac {
                // Bits 8 to 6 are spare (Figure 9.11.3.38.2).
                let octet = *data.get(pos)? & 0x1f;
                if !matches!(octet, 0..=7 | 9 | 10) {
                    return None;
                }
                pos += 1;
                Some(octet)
            } else {
                None
            };
            if pos != entry_end {
                return None;
            }
            definitions.push(OperatorAccessCategoryDefinition {
                precedence,
                psac,
                category_number_raw,
                criteria,
                standardised_category,
            });
        }
        Some(definitions)
    }

    /// Returns the definitions, or an empty list if one is malformed.
    pub fn definitions(&self) -> Vec<OperatorAccessCategoryDefinition> {
        self.try_definitions().unwrap_or_default()
    }

    /// Creates the IE from at most 32 definitions. It returns an error for one
    /// that a sender may not send.
    pub fn from_definitions(
        definitions: &[OperatorAccessCategoryDefinition],
    ) -> core::result::Result<Self, ValueError> {
        counted("definitions", definitions.len(), 0, 32)?;
        let mut value = Vec::new();
        for (at, definition) in definitions.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let number = definition.category_number_raw;
            within("operator-defined-access-category-number", number, 0, 0x1f).map_err(at)?;
            counted("criteria", definition.criteria.len(), 1, usize::MAX).map_err(at)?;
            if definition.psac != definition.standardised_category.is_some() {
                let rule = "a category if `psac` is true, and none if it is false";
                return Err(at(ValueError::combination(
                    "standardized-access-category",
                    rule,
                )));
            }
            if let Some(category) = definition.standardised_category
                && !matches!(category, 0..=7 | 9 | 10)
            {
                let known = "0 to 7, 9 or 10";
                return Err(at(ValueError::value(
                    "standardized-access-category",
                    category,
                    known,
                )));
            }
            let mut criteria = Vec::new();
            for criterion in &definition.criteria {
                match criterion {
                    OperatorAccessCategoryCriterion::Dnns(dnns) => {
                        counted("dnns", dnns.len(), 1, 255).map_err(at)?;
                        criteria.extend_from_slice(&[0, dnns.len() as u8]);
                        for dnn in dnns {
                            Dnn::check_name(dnn).map_err(at)?;
                            criteria.push(dnn.len() as u8);
                            criteria.extend_from_slice(dnn);
                        }
                    }
                    OperatorAccessCategoryCriterion::OsApps(apps) => {
                        counted("os-apps", apps.len(), 1, 255).map_err(at)?;
                        criteria.extend_from_slice(&[1, apps.len() as u8]);
                        for (os_id, app_id) in apps {
                            sized("os-id", "octets", os_id.len(), 16, 16).map_err(at)?;
                            sized("os-app-id", "octets", app_id.len(), 0, 255).map_err(at)?;
                            criteria.extend_from_slice(os_id);
                            criteria.push(app_id.len() as u8);
                            criteria.extend_from_slice(app_id);
                        }
                    }
                    OperatorAccessCategoryCriterion::SNssais(snssais) => {
                        counted("s-nssais", snssais.len(), 1, 255).map_err(at)?;
                        criteria.extend_from_slice(&[2, snssais.len() as u8]);
                        for s_nssai in snssais {
                            if !matches!(s_nssai.len(), 1 | 4)
                                || SNssai::from_value(s_nssai.clone()).is_err()
                            {
                                let rule = "an SST, or an SST and an SD";
                                return Err(at(ValueError::combination("s-nssai", rule)));
                            }
                            criteria.push(s_nssai.len() as u8);
                            criteria.extend_from_slice(s_nssai);
                        }
                    }
                }
            }
            sized("criteria", "octets", criteria.len(), 0, 255).map_err(at)?;
            let criteria_length = criteria.len() as u8;
            let mut body = Vec::with_capacity(3 + criteria.len() + usize::from(definition.psac));
            body.push(definition.precedence);
            body.push((if definition.psac { 0x80 } else { 0 }) | definition.category_number_raw);
            body.push(criteria_length);
            body.extend_from_slice(&criteria);
            if let Some(category) = definition.standardised_category {
                body.push(category);
            }
            sized("definition", "octets", body.len(), 0, 255).map_err(at)?;
            value.push(body.len() as u8);
            value.extend_from_slice(&body);
        }
        sized(
            "operator-defined-access-category-definitions",
            "octets",
            value.len(),
            0,
            8320,
        )?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "complete definitions with valid criteria";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        self.try_definitions().is_some_and(|definitions| {
            Self::from_definitions(&definitions)
                .is_ok_and(|canonical| canonical.value == self.value)
        })
    }
}

// ── LADN IEs ────────────────────────────────────────────────────────────────

impl LadnIndication<'_> {
    /// Returns the first 8 DNNs. It stops at a DNN that is cut short.
    pub fn dnn_values(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < self.value.len() && out.len() < 8 {
            let length = usize::from(self.value[pos]);
            pos += 1;
            let Some(end) = pos.checked_add(length) else {
                break;
            };
            if end > self.value.len() {
                break;
            }
            let dnn = &self.value[pos..end];
            if !Dnn::new(dnn).receiver_syntax_is_valid() {
                break;
            }
            out.push(dnn.to_vec());
            pos = end;
        }
        out
    }

    /// Creates the IE from at most 8 DNNs, each as labels with their length
    /// octets.
    pub fn from_dnn_values(dnns: &[Vec<u8>]) -> core::result::Result<Self, ValueError> {
        counted("dnns", dnns.len(), 0, 8)?;
        let mut value = Vec::new();
        for (at, dnn) in dnns.iter().enumerate() {
            Dnn::check_name(dnn).map_err(|error| error.at(at))?;
            value.push(dnn.len() as u8);
            value.extend_from_slice(dnn);
        }
        sized("ladn-indication", "octets", value.len(), 0, 808)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "at most 8 complete DNNs";
    /// Returns whether a sender may send this value: complete entries with
    /// valid DNNs, whose number is allowed.
    pub fn is_well_formed(&self) -> bool {
        Self::from_dnn_values(&self.dnn_values())
            .is_ok_and(|canonical| canonical.value == self.value)
    }
}

/// A LADN: a DNN and the tracking areas where it is available (§9.11.3.30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LadnInfoEntry {
    /// The DNN, as labels with a length octet.
    pub dnn: Vec<u8>,
    /// The value of the 5GS tracking area identity list, without its length
    /// octet. Decode it with [`TrackingAreaIdentityList::entries`].
    pub tai_list: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct LadnInfoEntry { dnn as dnn_octets, tai_list as tai_list_5gs_octets });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(LadnInfoEntry);

impl LadnInformation<'_> {
    /// Returns the first 8 LADNs. It stops at a LADN that is cut short.
    pub fn entries(&self) -> Vec<LadnInfoEntry> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < self.value.len() && out.len() < 8 {
            let dnn_length = usize::from(self.value[pos]);
            pos += 1;
            let Some(dnn_end) = pos.checked_add(dnn_length) else {
                break;
            };
            if dnn_end > self.value.len() {
                break;
            }
            let dnn = &self.value[pos..dnn_end];
            if !Dnn::new(dnn).receiver_syntax_is_valid() {
                break;
            }
            pos = dnn_end;
            let Some(&tai_length) = self.value.get(pos) else {
                break;
            };
            pos += 1;
            let Some(tai_end) = pos.checked_add(usize::from(tai_length)) else {
                break;
            };
            if tai_end > self.value.len() {
                break;
            }
            let tai_list = self.value[pos..tai_end].to_vec();
            if !tai_list_value_is_received(&tai_list) {
                break;
            }
            out.push(LadnInfoEntry {
                dnn: dnn.to_vec(),
                tai_list,
            });
            pos = tai_end;
        }
        out
    }

    /// Creates the IE from 1 to 8 LADNs.
    pub fn from_entries(entries: &[LadnInfoEntry]) -> core::result::Result<Self, ValueError> {
        counted("ladn-information", entries.len(), 1, 8)?;
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            Dnn::check_name(&entry.dnn).map_err(at)?;
            if !tai_list_value_is_well_formed(&entry.tai_list) {
                let rule = "the value of a 5GS tracking area identity list";
                return Err(at(ValueError::combination("tai-list", rule)));
            }
            sized("tai-list", "octets", entry.tai_list.len(), 1, 255).map_err(at)?;
            value.push(entry.dnn.len() as u8);
            value.extend_from_slice(&entry.dnn);
            value.push(entry.tai_list.len() as u8);
            value.extend_from_slice(&entry.tai_list);
        }
        sized("ladn-information", "octets", value.len(), 0, 1712)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "nothing, or 1 to 8 DNNs, each with its TAI list";
    /// Returns whether a sender may send this value. An empty value deletes the
    /// LADN information (§9.11.3.30).
    pub fn is_well_formed(&self) -> bool {
        self.value.is_empty()
            || Self::from_entries(&self.entries())
                .is_ok_and(|canonical| canonical.value == self.value)
    }
}

// ── CAG / CipheringKeyData IEs ──────────────────────────────────────────────

/// The closed access groups (CAG) of a PLMN (§9.11.3.18A and §9.11.3.86).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CagInformationEntry {
    /// The PLMN.
    pub plmn: Plmn,
    /// The "CAG only" flag. If `true`, the UE can access the PLMN only through
    /// CAG cells.
    pub cag_only: bool,
    /// The CAILI flag. It says that the list of CAG-IDs with additional
    /// information is present. Only the extended CAG information list has it.
    pub caili: bool,
    /// The LCI flag. It says that the list of CAG-IDs without additional
    /// information is present. Only the extended CAG information list has it.
    pub lci: bool,
    /// The CAG-IDs without additional information.
    pub cag_ids: Vec<u32>,
    /// The CAG-IDs with additional information. Only the extended list has
    /// them.
    pub cag_ids_with_info: Vec<CagIdWithAdditionalInfo>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct CagInformationEntry { plmn as plmn, cag_only, caili, lci, cag_ids, cag_ids_with_info });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(CagInformationEntry);

impl CagInformationEntry {
    /// Creates the value from its members.
    pub fn new(
        plmn: Plmn,
        cag_only: bool,
        caili: bool,
        lci: bool,
        cag_ids: Vec<u32>,
        cag_ids_with_info: Vec<CagIdWithAdditionalInfo>,
    ) -> Self {
        Self {
            plmn,
            cag_only,
            caili,
            lci,
            cag_ids,
            cag_ids_with_info,
        }
    }
}

/// A CAG-ID with additional information, of an extended list.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CagIdWithAdditionalInfo {
    /// The CAG-ID.
    pub cag_id: u32,
    /// The flags for a validity information of a later release. If one is set,
    /// a receiver ignores the CAG-ID.
    pub svii_bits: u8,
    /// The TVII flag: whether the CAG-ID has periods.
    pub tvii: bool,
    /// The periods in which the CAG-ID is valid: a start and an end of 8 octets
    /// each.
    pub time_periods: Vec<[u8; 16]>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct CagIdWithAdditionalInfo { cag_id, svii_bits, tvii, time_periods });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(CagIdWithAdditionalInfo);

impl CagIdWithAdditionalInfo {
    /// Creates the value from its members.
    pub fn new(cag_id: u32, svii_bits: u8, tvii: bool, time_periods: Vec<[u8; 16]>) -> Self {
        Self {
            cag_id,
            svii_bits,
            tvii,
            time_periods,
        }
    }
}

/// Reads the entries of both lists. An entry of an extended list has a length
/// of two octets, and the flags CAILI and LCI.
fn parse_cag_information_list(value: &[u8], is_extended: bool) -> Vec<CagInformationEntry> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < value.len() {
        let entry_length = if is_extended {
            let Some(length) = value.get(pos..pos + 2) else {
                break;
            };
            pos += 2;
            usize::from(u16::from_be_bytes([length[0], length[1]]))
        } else {
            let Some(&length) = value.get(pos) else {
                break;
            };
            pos += 1;
            usize::from(length)
        };
        let Some(entry_end) = pos.checked_add(entry_length) else {
            break;
        };
        if entry_length < 4 || entry_end > value.len() {
            break;
        }
        let Some(plmn) = crate::common::plmn_at(&value[pos..entry_end]) else {
            break;
        };
        pos += 3;
        let Some(&flags) = value.get(pos) else {
            break;
        };
        pos += 1;
        // The other bits are spare (Figures 9.11.3.18A.2 and 9.11.3.86.2).
        let cag_only = flags & 0x01 != 0;
        let lci = is_extended && flags & 0x04 != 0;
        let caili = is_extended && flags & 0x08 != 0;
        if caili && !lci {
            break;
        }

        let cag_ids_end = if lci {
            let Some(length) = value.get(pos..pos + 2) else {
                break;
            };
            pos += 2;
            let Some(end) =
                pos.checked_add(usize::from(u16::from_be_bytes([length[0], length[1]])))
            else {
                break;
            };
            if end > entry_end {
                break;
            }
            end
        } else {
            entry_end
        };
        let mut cag_ids = Vec::new();
        while pos + 4 <= cag_ids_end {
            cag_ids.push(u32::from_be_bytes([
                value[pos],
                value[pos + 1],
                value[pos + 2],
                value[pos + 3],
            ]));
            pos += 4;
        }
        // Without LCI the CAG-IDs end with the extended entry, whose
        // superfluous octets a receiver ignores (Table 9.11.3.86.1).
        if pos != cag_ids_end && (lci || !is_extended) {
            break;
        }

        let mut cag_ids_with_info = Vec::new();
        if caili {
            let Some(length) = value.get(pos..pos + 2) else {
                break;
            };
            pos += 2;
            let Some(list_end) =
                pos.checked_add(usize::from(u16::from_be_bytes([length[0], length[1]])))
            else {
                break;
            };
            if list_end > entry_end {
                break;
            }
            while pos < list_end {
                let Some(length) = value.get(pos..pos + 2) else {
                    break;
                };
                pos += 2;
                let Some(item_end) =
                    pos.checked_add(usize::from(u16::from_be_bytes([length[0], length[1]])))
                else {
                    break;
                };
                if item_end > list_end || item_end < pos + 5 {
                    pos = list_end + 1;
                    break;
                }
                let cag_id = u32::from_be_bytes([
                    value[pos],
                    value[pos + 1],
                    value[pos + 2],
                    value[pos + 3],
                ]);
                pos += 4;
                let flags = value[pos];
                pos += 1;
                let svii_bits = (flags >> 1) & 0x3f;
                let tvii = flags & 0x01 != 0;
                let mut time_periods = Vec::new();
                if tvii {
                    let Some(&count) = value.get(pos) else {
                        pos = list_end + 1;
                        break;
                    };
                    pos += 1;
                    let Some(periods_end) = pos.checked_add(usize::from(count) * 16) else {
                        pos = list_end + 1;
                        break;
                    };
                    if periods_end > item_end {
                        pos = list_end + 1;
                        break;
                    }
                    for period in value[pos..periods_end].as_chunks::<16>().0 {
                        time_periods.push(*period);
                    }
                }
                // SVII denotes a future validity format. Release 19 requires the
                // receiver to ignore that CAG-ID-with-additional-information.
                if svii_bits == 0 {
                    cag_ids_with_info.push(CagIdWithAdditionalInfo {
                        cag_id,
                        svii_bits,
                        tvii,
                        time_periods,
                    });
                }
                pos = item_end;
            }
            if pos != list_end {
                break;
            }
        }

        entries.push(CagInformationEntry {
            plmn,
            cag_only,
            caili,
            lci,
            cag_ids,
            cag_ids_with_info,
        });
        // TS 24.501 permits superfluous octets at the end of an extended
        // entry; typed parsing ignores them while the IE retains its raw value.
        pos = entry_end;
    }
    entries
}

fn build_cag_information_list(
    entries: &[CagInformationEntry],
    is_extended: bool,
) -> core::result::Result<Vec<u8>, ValueError> {
    let mut value = Vec::new();
    for (at, entry) in entries.iter().enumerate() {
        let at = |error: ValueError| error.at(at);
        let mut body = Vec::new();
        body.extend_from_slice(&entry.plmn.to_nas_octets());
        if !is_extended && (entry.caili || entry.lci || !entry.cag_ids_with_info.is_empty()) {
            let rule = "no CAILI, no LCI and no CAG-ID with additional information: they belong \
                        in an extended CAG information list";
            return Err(at(ValueError::combination("cag-information", rule)));
        }
        if entry.caili == entry.cag_ids_with_info.is_empty() || entry.caili && !entry.lci {
            let rule = "CAILI and LCI set if there are CAG-IDs with additional information, and \
                        CAILI clear if there are none";
            return Err(at(ValueError::combination("caili", rule)));
        }
        let mut flags = u8::from(entry.cag_only);
        if entry.lci {
            flags |= 0x04;
        }
        if entry.caili {
            flags |= 0x08;
        }
        body.push(flags);

        if entry.lci {
            counted("cag-ids", entry.cag_ids.len(), 0, 16383).map_err(at)?;
            body.extend_from_slice(&((entry.cag_ids.len() * 4) as u16).to_be_bytes());
        }
        for cag_id in &entry.cag_ids {
            body.extend_from_slice(&cag_id.to_be_bytes());
        }

        if entry.caili {
            let mut with_info = Vec::new();
            for info in &entry.cag_ids_with_info {
                within("svii", info.svii_bits, 0, 0).map_err(at)?;
                if info.tvii == info.time_periods.is_empty() {
                    let rule = "true if there are time periods, and false if there are none";
                    return Err(at(ValueError::combination("tvii", rule)));
                }
                let mut item = Vec::new();
                item.extend_from_slice(&info.cag_id.to_be_bytes());
                item.push(u8::from(info.tvii));
                if info.tvii {
                    counted("time-periods", info.time_periods.len(), 1, 255).map_err(at)?;
                    item.push(info.time_periods.len() as u8);
                    for period in &info.time_periods {
                        item.extend_from_slice(period);
                    }
                }
                sized(
                    "cag-id-with-additional-information",
                    "octets",
                    item.len(),
                    0,
                    65535,
                )
                .map_err(at)?;
                with_info.extend_from_slice(&(item.len() as u16).to_be_bytes());
                with_info.extend_from_slice(&item);
            }
            let octets = with_info.len();
            sized(
                "cag-ids-with-additional-information",
                "octets",
                octets,
                0,
                65535,
            )
            .map_err(at)?;
            body.extend_from_slice(&(octets as u16).to_be_bytes());
            body.extend_from_slice(&with_info);
        }

        if is_extended {
            sized("entry", "octets", body.len(), 0, 65535).map_err(at)?;
            value.extend_from_slice(&(body.len() as u16).to_be_bytes());
        } else {
            sized("entry", "octets", body.len(), 0, 255).map_err(at)?;
            value.push(body.len() as u8);
        }
        value.extend_from_slice(&body);
    }
    sized("cag-information-list", "octets", value.len(), 0, 65535)?;
    Ok(value)
}

impl CagInformationList<'_> {
    /// Returns the entries (§9.11.3.18A).
    pub fn entries(&self) -> Vec<CagInformationEntry> {
        parse_cag_information_list(&self.value, false)
    }

    /// Creates the IE from entries.
    pub fn from_entries(entries: &[CagInformationEntry]) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(build_cag_information_list(entries, false)?))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "canonical lengths, PLMNs, flags and CAG-IDs";
    /// Returns whether a sender may send this value: complete entries with
    /// valid PLMNs, flags and CAG-IDs.
    pub fn is_well_formed(&self) -> bool {
        build_cag_information_list(&self.entries(), false).as_deref() == Ok(self.value.as_slice())
    }
}

impl ExtendedCagInformationList<'_> {
    /// Returns the entries (§9.11.3.86).
    pub fn entries(&self) -> Vec<CagInformationEntry> {
        parse_cag_information_list(&self.value, true)
    }

    /// Creates the IE from entries.
    pub fn from_entries(entries: &[CagInformationEntry]) -> core::result::Result<Self, ValueError> {
        Ok(Self::new(build_cag_information_list(entries, true)?))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "canonical lengths, flags, optional lists and validity fields";
    /// Returns whether a sender may send this value: complete entries with
    /// valid flags, lists and times.
    pub fn is_well_formed(&self) -> bool {
        build_cag_information_list(&self.entries(), true).as_deref() == Ok(self.value.as_slice())
    }
}

/// A ciphering data set of [`CipheringKeyData`] (§9.11.3.18C). `Debug` prints
/// only the length of the key.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct CipheringDataSet {
    /// The identifier of the set.
    pub set_id: u16,
    /// The ciphering key.
    pub ciphering_key: [u8; 16],
    /// c0, without its length octet. It can be empty.
    pub c0: Vec<u8>,
    /// The E-UTRA positioning SIBs of the key, one bit each.
    pub eutra_pos_sib_types: Vec<u8>,
    /// The NR positioning SIBs of the key, one bit each.
    pub nr_pos_sib_types: Vec<u8>,
    /// The start of the validity: year since 2000, month, day, hour and minute.
    /// Each octet is two BCD digits, the tens in bits 4 to 1 (TS 24.008
    /// §10.5.3.9).
    pub validity_start_time: [u8; 5],
    /// How long the set is valid, in minutes.
    pub validity_duration: u16,
    /// The octets of a 5GS tracking area identity list. Empty means the whole
    /// PLMN.
    pub tai_list: Vec<u8>,
}

impl core::fmt::Debug for CipheringDataSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let key = crate::common::display::Hidden(self.ciphering_key.len());
        f.debug_struct("CipheringDataSet")
            .field("set_id", &self.set_id)
            .field("ciphering_key", &format_args!("{key}"))
            .field("c0", &self.c0)
            .field("eutra_pos_sib_types", &self.eutra_pos_sib_types)
            .field("nr_pos_sib_types", &self.nr_pos_sib_types)
            .field("validity_start_time", &self.validity_start_time)
            .field("validity_duration", &self.validity_duration)
            .field("tai_list", &self.tai_list)
            .finish()
    }
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct CipheringDataSet { set_id, ciphering_key, c0, eutra_pos_sib_types, nr_pos_sib_types, validity_start_time, validity_duration, tai_list as tai_list_5gs_octets });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(secret CipheringDataSet);

impl CipheringDataSet {
    /// Creates the value from its members.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        set_id: u16,
        ciphering_key: [u8; 16],
        c0: Vec<u8>,
        eutra_pos_sib_types: Vec<u8>,
        nr_pos_sib_types: Vec<u8>,
        validity_start_time: [u8; 5],
        validity_duration: u16,
        tai_list: Vec<u8>,
    ) -> Self {
        Self {
            set_id,
            ciphering_key,
            c0,
            eutra_pos_sib_types,
            nr_pos_sib_types,
            validity_start_time,
            validity_duration,
            tai_list,
        }
    }

    /// Returns the tracking areas of the set, or `None` for the whole serving
    /// PLMN.
    pub fn tai_list_value(&self) -> Option<TrackingAreaIdentityList<'_>> {
        (!self.tai_list.is_empty()).then(|| TrackingAreaIdentityList::new(&self.tai_list))
    }
}

fn valid_ciphering_start_time(value: [u8; 5]) -> bool {
    fn bcd(octet: u8) -> Option<u8> {
        let tens = octet & 0x0f;
        let units = octet >> 4;
        (tens <= 9 && units <= 9).then_some(tens * 10 + units)
    }
    bcd(value[0]).is_some()
        && bcd(value[1]).is_some_and(|month| (1..=12).contains(&month))
        && bcd(value[2]).is_some_and(|day| (1..=31).contains(&day))
        && bcd(value[3]).is_some_and(|hour| hour <= 23)
        && bcd(value[4]).is_some_and(|minute| minute <= 59)
}

impl CipheringKeyData<'_> {
    /// Returns the first 16 data sets. It stops at a data set that is cut
    /// short, and ignores the spare bits.
    pub fn data_sets(&self) -> Vec<CipheringDataSet> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() && out.len() < 16 {
            if pos + 29 > data.len() {
                break;
            }
            let set_id = u16::from_be_bytes([data[pos], data[pos + 1]]);
            pos += 2;
            let mut ciphering_key = [0u8; 16];
            ciphering_key.copy_from_slice(&data[pos..pos + 16]);
            pos += 16;

            let c0_len = usize::from(data[pos] & 0x1f);
            pos += 1;
            if c0_len > 16 || pos + c0_len > data.len() {
                break;
            }
            let c0 = data[pos..pos + c0_len].to_vec();
            pos += c0_len;

            let Some(&eutra_length) = data.get(pos) else {
                break;
            };
            pos += 1;
            let eutra_length = usize::from(eutra_length & 0x0f);
            if pos + eutra_length > data.len() {
                break;
            }
            let eutra_pos_sib_types = data[pos..pos + eutra_length].to_vec();
            pos += eutra_length;

            let Some(&nr_length) = data.get(pos) else {
                break;
            };
            pos += 1;
            let nr_length = usize::from(nr_length & 0x0f);
            if pos + nr_length + 8 > data.len() {
                break;
            }
            let nr_pos_sib_types = data[pos..pos + nr_length].to_vec();
            pos += nr_length;

            let mut validity_start_time = [0u8; 5];
            validity_start_time.copy_from_slice(&data[pos..pos + 5]);
            pos += 5;
            let validity_duration = u16::from_be_bytes([data[pos], data[pos + 1]]);
            pos += 2;
            let tai_length = usize::from(data[pos]);
            pos += 1;
            if pos + tai_length > data.len() {
                break;
            }
            let tai_list = data[pos..pos + tai_length].to_vec();
            pos += tai_length;
            out.push(CipheringDataSet {
                set_id,
                ciphering_key,
                c0,
                eutra_pos_sib_types,
                nr_pos_sib_types,
                validity_start_time,
                validity_duration,
                tai_list,
            });
        }
        out
    }

    /// Creates the IE from 1 to 16 data sets.
    ///
    /// Each data set needs an octet of the positioning SIB bitmap of E-UTRA or
    /// of NR (§9.11.3.18C).
    pub fn from_data_sets(sets: &[CipheringDataSet]) -> core::result::Result<Self, ValueError> {
        counted("ciphering-data-sets", sets.len(), 1, 16)?;
        let mut value = Vec::new();
        for (at, set) in sets.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let tai_is_valid = set.tai_list.is_empty()
                || TrackingAreaIdentityList::from_entries(
                    &TrackingAreaIdentityList::new(set.tai_list.clone()).entries(),
                )
                .is_ok_and(|canonical| canonical.value == set.tai_list);
            sized("c0", "octets", set.c0.len(), 0, 16).map_err(at)?;
            let (eutra, nr) = (set.eutra_pos_sib_types.len(), set.nr_pos_sib_types.len());
            sized("eutra-pos-sib-types", "octets", eutra, 0, 6).map_err(at)?;
            sized("nr-pos-sib-types", "octets", nr, 0, 7).map_err(at)?;
            if eutra == 0 && nr == 0 {
                let rule = "at least one octet in it or in `nr-pos-sib-types`";
                return Err(at(ValueError::combination("eutra-pos-sib-types", rule)));
            }
            if set
                .eutra_pos_sib_types
                .get(5)
                .is_some_and(|last| last & 0x07 != 0)
            {
                let rule = "spare bits of zero in its sixth octet";
                return Err(at(ValueError::combination("eutra-pos-sib-types", rule)));
            }
            if !valid_ciphering_start_time(set.validity_start_time) {
                let rule = "a date and a time in BCD digits";
                return Err(at(ValueError::combination("validity-start-time", rule)));
            }
            if !tai_is_valid {
                let rule = "the value of a 5GS tracking area identity list as a sender codes it";
                return Err(at(ValueError::combination("tai-list", rule)));
            }
            sized("tai-list", "octets", set.tai_list.len(), 0, 255).map_err(at)?;
            value.extend_from_slice(&set.set_id.to_be_bytes());
            value.extend_from_slice(&set.ciphering_key);
            value.push(set.c0.len() as u8);
            value.extend_from_slice(&set.c0);
            value.push(eutra as u8);
            value.extend_from_slice(&set.eutra_pos_sib_types);
            value.push(nr as u8);
            value.extend_from_slice(&set.nr_pos_sib_types);
            value.extend_from_slice(&set.validity_start_time);
            value.extend_from_slice(&set.validity_duration.to_be_bytes());
            value.push(set.tai_list.len() as u8);
            value.extend_from_slice(&set.tai_list);
        }
        sized("ciphering-key-data", "octets", value.len(), 0, 2672)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "1 to 16 complete data sets with valid times, bitmaps and TAI lists";
    /// Returns whether a sender may send this value: 1 to 16 complete data sets
    /// with valid times, bitmaps and TAI lists.
    pub fn is_well_formed(&self) -> bool {
        Self::from_data_sets(&self.data_sets()).is_ok_and(|canonical| canonical.value == self.value)
    }
}

// ── Emergency Number IEs ────────────────────────────────────────────────────

// ── PDU Session IEs ─────────────────────────────────────────────────────────

impl PduSessionPairId<'_> {
    /// Returns the identifier of the PDU session pair.
    pub fn pair_id(&self) -> Option<u8> {
        self.value.first().copied()
    }

    /// Creates the IE from the identifier of a pair.
    pub fn from_pair_id(id: u8) -> Self {
        Self::new([id])
    }
}

impl PduSessionReactivationResultErrorCause<'_> {
    /// Returns the sessions and their causes. It leaves out an unknown cause,
    /// which [`Self::entries_raw`] returns.
    pub fn entries(&self) -> Vec<(u8, GmmCauseValue)> {
        self.entries_raw()
            .into_iter()
            .filter_map(|(psi, cause)| GmmCauseValue::named(cause).map(|cause| (psi, cause)))
            .collect()
    }

    /// Returns the sessions and their cause values. It leaves out a pair with a
    /// reserved PDU session identity (§9.4).
    pub fn entries_raw(&self) -> Vec<(u8, u8)> {
        self.value
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|pair| (1..=15).contains(&pair[0]))
            .map(|pair| (pair[0], pair[1]))
            .collect()
    }

    /// Creates the IE from 1 to 15 pairs of a PDU session identity and a cause.
    pub fn from_entries(entries: &[(u8, GmmCauseValue)]) -> core::result::Result<Self, ValueError> {
        let raw = entries
            .iter()
            .map(|(psi, cause)| (*psi, u8::from(*cause)))
            .collect::<Vec<_>>();
        Self::from_entries_raw(&raw)
    }

    /// Creates the IE from 1 to 15 pairs of a PDU session identity and a cause
    /// value. Each session can be there once.
    pub fn from_entries_raw(entries: &[(u8, u8)]) -> core::result::Result<Self, ValueError> {
        counted("pdu-sessions", entries.len(), 1, 15)?;
        let mut seen = [false; 16];
        let mut value = Vec::with_capacity(entries.len() * 2);
        for (at, &(psi, cause)) in entries.iter().enumerate() {
            within("pdu-session-identity", psi, 1, 15).map_err(|error| error.at(at))?;
            if core::mem::replace(&mut seen[usize::from(psi)], true) {
                return Err(ValueError::repeated("pdu-session-identity", psi).at(at));
            }
            value.push(psi);
            value.push(cause);
        }
        Ok(Self::new(value))
    }

    /// Returns whether a receiver can read the value: at least one complete
    /// pair.
    pub fn receiver_syntax_is_valid(&self) -> bool {
        self.value.len() >= 2
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "1 to 15 different PDU session identities, each with a defined 5GMM cause";
    /// Returns whether a sender may send this value: different identities, and
    /// known causes.
    pub fn is_well_formed(&self) -> bool {
        let entries = self.entries_raw();
        !entries.is_empty()
            && entries.len() <= 15
            && entries
                .iter()
                .all(|(_, cause)| GmmCauseValue::named(*cause).is_some())
            && Self::from_entries_raw(&entries).is_ok_and(|canonical| canonical.value == self.value)
    }
}

// ── Registration / Paging IEs ───────────────────────────────────────────────

oxirush_utils::named_values! {
    /// How the UE restricts paging (§9.11.3.77).
    pub enum PagingRestrictionType "TS 24.501 §9.11.3.77" bits 8 {
        0x01 AllRestricted "all restricted" tree "all-restricted",
        0x02 AllRestrictedExceptVoice "all restricted except voice" tree "all-restricted-except-voice",
        0x03 AllRestrictedExceptSpecifiedPduSessions "all restricted except specified PDU sessions" tree "all-restricted-except-specified-pdu-sessions",
        0x04 AllRestrictedExceptVoiceAndSpecifiedPduSessions "all restricted except voice and specified PDU sessions" tree "all-restricted-except-voice-and-specified-pdu-sessions",
    }
}
crate::common::enums::values_readable!(PagingRestrictionType);

crate::common::ts24301::paging_restriction_ie!(
    PagingRestriction,
    PagingRestrictionType {
        AllRestrictedExceptSpecifiedPduSessions,
        AllRestrictedExceptVoiceAndSpecifiedPduSessions
    },
    unrestricted_psis,
    "unrestricted-psis",
    "pdu-session-identity"
);

// ── Header Compression IEs ──────────────────────────────────────────────────

oxirush_utils::named_values! {
    /// The length of the context identifier (CID) of the Ethernet header
    /// compression (§9.11.4.28).
    pub enum EthHdrCompCidLen "TS 24.501 §9.11.4.28" bits 2 others as 0x01 {
        0x00 NotUsed "not used" tree "not-used",
        0x01 SevenBits "seven bits" tree "seven-bits",
        0x02 FifteenBits "fifteen bits" tree "fifteen-bits",
    }
}
crate::common::enums::values_readable!(EthHdrCompCidLen);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl EthernetHeaderCompressionConfiguration<'_> (value) "" octets 1 {
        cid_length "CID-LENGTH": 0 1 2 as EthHdrCompCidLen,
    }
}
crate::common::field_table::table_ie!(EthernetHeaderCompressionConfiguration, octets, 1..=1, receives 1, name);

impl EthernetHeaderCompressionConfiguration<'_> {
    /// Creates the IE from the length of the CID.
    pub fn from_cid_length(cid: EthHdrCompCidLen) -> core::result::Result<Self, ValueError> {
        coded("cid-length", cid, 2).map(|octet| Self::new([octet]))
    }
}

// ── Additional / Misc TLV IEs ───────────────────────────────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl AdditionalInformationRequested<'_> (value) "9.11.3.12A" octets 1 {
        cipher_key_data_requested "CipherKey": 0 1 1,
    }
}
crate::common::field_table::table_ie!(AdditionalInformationRequested, octets, 1..=1, receives 1);

impl AdditionalInformationRequested<'_> {
    /// Creates the IE from its flag: the UE asks for ciphering keys.
    pub fn from_cipher_key_data_requested(requested: bool) -> Self {
        Self::new([if requested { 0x01 } else { 0x00 }])
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "one value octet with bits 8 to 2 spare and clear";
    /// Returns whether a sender may send this value: one octet, where bits 8 to
    /// 2 are zero.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [octet] if octet & 0xfe == 0)
    }
}

impl DsTtEthernetPortMacAddress<'_> {
    /// Returns the MAC address of the DS-TT Ethernet port.
    pub fn mac_address(&self) -> Option<[u8; 6]> {
        if self.value.len() >= 6 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&self.value[..6]);
            Some(mac)
        } else {
            None
        }
    }

    /// Creates the IE from the MAC address of a DS-TT Ethernet port.
    pub fn from_mac_address(mac: [u8; 6]) -> Self {
        Self::new(mac)
    }
}

oxirush_utils::named_values! {
    /// Whether the areas of a service area list are allowed or not allowed
    /// (§9.11.3.49).
    pub enum ServiceAreaListAllowedType "TS 24.501 §9.11.3.49" bits 8 {
        0 Allowed "allowed" tree "allowed",
        1 NonAllowed "non allowed" tree "non-allowed",
    }
}
crate::common::enums::values_readable!(ServiceAreaListAllowedType);

/// A partial service area list, in one of its four forms (§9.11.3.49).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceAreaListEntry {
    /// Type 0: tracking areas of one PLMN.
    OnePlmnNonConsecutive {
        /// Whether the areas are allowed or not allowed.
        allowed: ServiceAreaListAllowedType,
        /// The PLMN.
        plmn: Plmn,
        /// The TACs.
        tacs: Vec<u32>,
    },
    /// Type 1: consecutive tracking areas of one PLMN.
    OnePlmnConsecutive {
        /// Whether the areas are allowed or not allowed.
        allowed: ServiceAreaListAllowedType,
        /// The PLMN.
        plmn: Plmn,
        /// The first TAC.
        first_tac: u32,
        /// The number of tracking areas.
        count: u8,
    },
    /// Type 2: tracking areas of several PLMNs.
    DifferentPlmns {
        /// Whether the areas are allowed or not allowed.
        allowed: ServiceAreaListAllowedType,
        /// The tracking areas.
        tais: Vec<Tai5gs>,
    },
    /// Type 3: all tracking areas of one PLMN.
    PlmnOnly {
        /// Whether the areas are allowed or not allowed.
        allowed: ServiceAreaListAllowedType,
        /// The PLMN.
        plmn: Plmn,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum ServiceAreaListEntry { OnePlmnNonConsecutive { allowed, plmn as plmn, tacs }, OnePlmnConsecutive { allowed, plmn as plmn, first_tac, count }, DifferentPlmns { allowed, tais as tai_list }, PlmnOnly { allowed, plmn as plmn } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ServiceAreaListEntry);

impl ServiceAreaList<'_> {
    /// Returns the partial service area lists (§9.11.3.49).
    pub fn entries(&self) -> Vec<ServiceAreaListEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        let mut total_tais = 0usize;

        while pos < data.len() {
            let remaining_tais = 16usize.saturating_sub(total_tais);
            if remaining_tais == 0 {
                break;
            }
            let header = data[pos];
            let allowed = if (header & 0x80) != 0 {
                ServiceAreaListAllowedType::NonAllowed
            } else {
                ServiceAreaListAllowedType::Allowed
            };
            let list_type = (header >> 5) & 0x03;
            let count_field = (header & 0x1F) as usize;
            let num_elements = if count_field <= 0x0F {
                count_field + 1
            } else {
                16
            };
            pos += 1;

            match list_type {
                0x00 => {
                    if pos + 3 > data.len() {
                        break;
                    }
                    let plmn = match crate::common::plmn_at(&data[pos..pos + 3]) {
                        Some(p) => p,
                        None => break,
                    };
                    pos += 3;
                    let mut tacs = Vec::with_capacity(num_elements.min(remaining_tais));
                    for index in 0..num_elements {
                        if pos + 3 > data.len() {
                            break;
                        }
                        if index < remaining_tais {
                            tacs.push(u32::from_be_bytes([
                                0,
                                data[pos],
                                data[pos + 1],
                                data[pos + 2],
                            ]));
                            total_tais += 1;
                        }
                        pos += 3;
                    }
                    out.push(ServiceAreaListEntry::OnePlmnNonConsecutive {
                        allowed,
                        plmn,
                        tacs,
                    });
                }
                0x01 => {
                    if pos + 6 > data.len() {
                        break;
                    }
                    let plmn = match crate::common::plmn_at(&data[pos..pos + 3]) {
                        Some(p) => p,
                        None => break,
                    };
                    pos += 3;
                    let first_tac =
                        u32::from_be_bytes([0, data[pos], data[pos + 1], data[pos + 2]]);
                    pos += 3;
                    let count = num_elements.min(remaining_tais);
                    total_tais += count;
                    out.push(ServiceAreaListEntry::OnePlmnConsecutive {
                        allowed,
                        plmn,
                        first_tac,
                        count: count as u8,
                    });
                }
                0x02 => {
                    let mut tais = Vec::with_capacity(num_elements.min(remaining_tais));
                    for index in 0..num_elements {
                        if pos + 6 > data.len() {
                            break;
                        }
                        let plmn = match crate::common::plmn_at(&data[pos..pos + 3]) {
                            Some(p) => p,
                            None => break,
                        };
                        let tac = [data[pos + 3], data[pos + 4], data[pos + 5]];
                        pos += 6;
                        if index < remaining_tais {
                            tais.extend(tai_of(plmn, tac));
                            total_tais += 1;
                        }
                    }
                    out.push(ServiceAreaListEntry::DifferentPlmns { allowed, tais });
                }
                0x03 => {
                    if pos + 3 > data.len() {
                        break;
                    }
                    let plmn = match crate::common::plmn_at(&data[pos..pos + 3]) {
                        Some(p) => p,
                        None => break,
                    };
                    pos += 3;
                    out.push(ServiceAreaListEntry::PlmnOnly {
                        allowed: ServiceAreaListAllowedType::Allowed,
                        plmn,
                    });
                }
                _ => break,
            }
        }
        out
    }

    fn receiver_prefix_length(&self) -> Option<usize> {
        let data = self.value.as_slice();
        let mut pos = 0usize;
        let mut total_tais = 0usize;
        let mut expected_allowed = None;
        let mut saw_entry = false;
        while pos < data.len() {
            if total_tais == 16 {
                return Some(pos);
            }
            let header = *data.get(pos)?;
            let list_type = (header >> 5) & 0x03;
            let allowed = if list_type == 3 || header & 0x80 == 0 {
                ServiceAreaListAllowedType::Allowed
            } else {
                ServiceAreaListAllowedType::NonAllowed
            };
            if expected_allowed.is_some_and(|expected| expected != allowed) {
                return None;
            }
            expected_allowed = Some(allowed);
            saw_entry = true;
            let count = if header & 0x1F <= 0x0F {
                usize::from(header & 0x1F) + 1
            } else {
                16
            };
            let take = count.min(16 - total_tais);
            pos += 1;
            match list_type {
                0 => {
                    crate::common::plmn_at(data.get(pos..pos + 3)?)?;
                    pos += 3 + 3usize.checked_mul(take)?;
                    data.get(..pos)?;
                    total_tais += take;
                }
                1 => {
                    crate::common::plmn_at(data.get(pos..pos + 3)?)?;
                    pos += 6;
                    data.get(..pos)?;
                    total_tais += take;
                }
                2 => {
                    for _ in 0..take {
                        crate::common::plmn_at(data.get(pos..pos + 3)?)?;
                        pos += 6;
                        data.get(..pos)?;
                    }
                    total_tais += take;
                }
                // Octets 2 to 4 of type "11" can be ignored (Table 9.11.3.49.1).
                // The type has two bits: this is the last of its values.
                _ => {
                    data.get(pos..pos + 3)?;
                    pos += 3;
                }
            }
        }
        saw_entry.then_some(pos)
    }

    /// Returns whether a receiver can read every partial list. It accepts the
    /// reserved counts 16 to 31.
    pub fn receiver_syntax_is_valid(&self) -> bool {
        self.receiver_prefix_length().is_some()
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "complete partial lists with assignable TACs and one allowed or non-allowed type";
    /// Returns whether the partial lists have one type and assignable TACs.
    pub fn is_well_formed(&self) -> bool {
        let entries = self.entries();
        self.receiver_prefix_length() == Some(self.value.len())
            && Self::from_entries(&entries).is_ok_and(|built| built.value == self.value)
    }

    /// Creates a list of one partial list of the type 0.
    pub fn from_plmn_tacs(
        allowed: ServiceAreaListAllowedType,
        plmn: &Plmn,
        tacs: &[u32],
    ) -> core::result::Result<Self, ValueError> {
        Self::from_one_entry(ServiceAreaListEntry::OnePlmnNonConsecutive {
            allowed,
            plmn: *plmn,
            tacs: tacs.to_vec(),
        })
    }

    /// Creates a list of one partial list of the type 1.
    pub fn from_consecutive_tacs(
        allowed: ServiceAreaListAllowedType,
        plmn: &Plmn,
        first_tac: u32,
        count: u8,
    ) -> core::result::Result<Self, ValueError> {
        Self::from_one_entry(ServiceAreaListEntry::OnePlmnConsecutive {
            allowed,
            plmn: *plmn,
            first_tac,
            count,
        })
    }

    /// Creates a list of one partial list of the type 2.
    pub fn from_different_plmns(
        allowed: ServiceAreaListAllowedType,
        tais: &[Tai5gs],
    ) -> core::result::Result<Self, ValueError> {
        Self::from_one_entry(ServiceAreaListEntry::DifferentPlmns {
            allowed,
            tais: tais.to_vec(),
        })
    }

    /// Creates a list of one partial list of the type 3.
    pub fn from_plmn_only(
        allowed: ServiceAreaListAllowedType,
        plmn: &Plmn,
    ) -> core::result::Result<Self, ValueError> {
        Self::from_one_entry(ServiceAreaListEntry::PlmnOnly {
            allowed,
            plmn: *plmn,
        })
    }

    /// The list of one partial list, for the constructors that are given
    /// its tracking areas: what is refused is of what they were given, and
    /// not of an entry of a list that the caller did not write.
    fn from_one_entry(entry: ServiceAreaListEntry) -> core::result::Result<Self, ValueError> {
        Self::from_entries(core::slice::from_ref(&entry)).map_err(ValueError::without_entry)
    }

    /// Creates the IE from partial service area lists (§9.11.3.49).
    ///
    /// The lists have 1 to 16 tracking areas and the same "allowed" type. A
    /// list of the type "11", which is every tracking area of a PLMN, must be
    /// an allowed one. The network must be able to assign every tracking
    /// area code in the list, including the codes inside a range.
    pub fn from_entries(
        entries: &[ServiceAreaListEntry],
    ) -> core::result::Result<Self, ValueError> {
        let allowed_of = |entry: &ServiceAreaListEntry| match entry {
            ServiceAreaListEntry::OnePlmnNonConsecutive { allowed, .. }
            | ServiceAreaListEntry::OnePlmnConsecutive { allowed, .. }
            | ServiceAreaListEntry::DifferentPlmns { allowed, .. }
            | ServiceAreaListEntry::PlmnOnly { allowed, .. } => *allowed,
        };
        counted("service-area-list", entries.len(), 1, usize::MAX)?;
        let allowed = allowed_of(&entries[0]);
        let one_type = entries.iter().all(|entry| {
            allowed_of(entry) == allowed
                && (allowed == ServiceAreaListAllowedType::Allowed
                    || !matches!(entry, ServiceAreaListEntry::PlmnOnly { .. }))
        });
        if !one_type {
            let rule = "partial lists that are all allowed or all non-allowed, and a whole PLMN \
                        only in an allowed list";
            return Err(ValueError::combination("allowed", rule));
        }
        // The first octet of a partial list of `count` elements.
        let header =
            |member, list_type: u8, count: usize| -> core::result::Result<u8, ValueError> {
                counted(member, count, 1, 16)?;
                let non_allowed = u8::from(allowed == ServiceAreaListAllowedType::NonAllowed);
                Ok(non_allowed << 7 | list_type << 5 | (count - 1) as u8)
            };

        let tac24 = |member: &'static str, tac: u32| {
            if tac > 0x00ff_ffff {
                return Err(ValueError::value(member, tac, "a TAC of 24 bits"));
            }
            if !Tai5gs::is_assignable_tac(tac) {
                return Err(ValueError::value(
                    member,
                    tac,
                    "an assignable tracking area code",
                ));
            }
            Ok([(tac >> 16) as u8, (tac >> 8) as u8, tac as u8])
        };
        let mut value = Vec::new();
        let mut total_tais = 0usize;
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            match entry {
                ServiceAreaListEntry::OnePlmnNonConsecutive { plmn, tacs, .. } => {
                    total_tais += tacs.len();
                    value.push(header("tacs", 0, tacs.len()).map_err(at)?);
                    value.extend_from_slice(&plmn.to_nas_octets());
                    for &tac in tacs {
                        value.extend_from_slice(&tac24("tac", tac).map_err(at)?);
                    }
                }
                ServiceAreaListEntry::OnePlmnConsecutive {
                    plmn,
                    first_tac,
                    count,
                    ..
                } => {
                    within("count", *count, 1, 16).map_err(at)?;
                    // The first TAC has 24 bits, so that the last one is counted
                    // without overflow.
                    let first = tac24("first-tac", *first_tac).map_err(at)?;
                    for offset in 1..u32::from(*count) {
                        tac24("first-tac", first_tac + offset).map_err(at)?;
                    }
                    total_tais += usize::from(*count);
                    value.push(header("count", 1, usize::from(*count)).map_err(at)?);
                    value.extend_from_slice(&plmn.to_nas_octets());
                    value.extend_from_slice(&first);
                }
                ServiceAreaListEntry::DifferentPlmns { tais, .. } => {
                    total_tais += tais.len();
                    value.push(header("tais", 2, tais.len()).map_err(at)?);
                    for tai in tais {
                        tac24("tac", tai.tac()).map_err(at)?;
                        value.extend_from_slice(&tai.to_nas_octets());
                    }
                }
                ServiceAreaListEntry::PlmnOnly { plmn, .. } => {
                    value.push(header("plmn", 3, 1).map_err(at)?);
                    value.extend_from_slice(&plmn.to_nas_octets());
                }
            }
            counted("tracking-areas", total_tais, 0, 16)?;
        }
        Ok(Self::new(value))
    }
}

pub use crate::common::ts24008::MsRevisionLevel;

oxirush_utils::named_values! {
    /// The length of the DRX cycle in NB-N1 mode (§9.11.3.73).
    pub enum NbN1DrxValue "TS 24.501 §9.11.3.73" bits 4 others as 0x00 {
        0x00 NotSpecified "not specified" tree "not-specified",
        0x01 T32 "T = 32" tree "t32",
        0x02 T64 "T = 64" tree "t64",
        0x03 T128 "T = 128" tree "t128",
        0x04 T256 "T = 256" tree "t256",
        0x05 T512 "T = 512" tree "t512",
        0x07 T1024 "T = 1024" tree "t1024",
    }
}
crate::common::enums::values_readable!(NbN1DrxValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl NbN1ModeDrxParameters<'_> (value) "" octets 1 {
        drx_value "DRX-VALUE": 0 1 4 as NbN1DrxValue,
    }
}
crate::common::field_table::table_ie!(NbN1ModeDrxParameters, octets, 1..=1, receives 1, name);

impl NbN1ModeDrxParameters<'_> {
    /// Creates the IE from the length of the DRX cycle.
    pub fn from_drx_value(drx: NbN1DrxValue) -> core::result::Result<Self, ValueError> {
        coded("drx-value", drx, 4).map(|octet| Self::new([octet]))
    }
}

impl Nid<'_> {
    /// Returns the assignment mode of the NID (octet 1, bits 4 to 1).
    pub fn assignment_mode_raw(&self) -> u8 {
        self.value.first().map(|b| b & 0x0F).unwrap_or(0)
    }

    /// Returns the 12 hexadecimal digits of the octets, the low half of each
    /// octet first.
    pub fn nid_value(&self) -> String {
        decode_hex_digit_string(&self.value)
    }

    /// Creates the IE from 12 hexadecimal digits, the low half of each octet
    /// first.
    pub fn from_nid_value(nid_value: &str) -> core::result::Result<Self, ValueError> {
        sized("nid", "digits", nid_value.len(), 12, 12)?;
        let digit = |ch: char| {
            hex_digit_value(ch).ok_or(ValueError::character("nid", ch, "hexadecimal digits"))
        };
        let mut value = Vec::with_capacity(6);
        let mut chars = nid_value.chars();
        while let (Some(lo), Some(hi)) = (chars.next(), chars.next()) {
            value.push((digit(hi)? << 4) | digit(lo)?);
        }
        Ok(Self::new(value))
    }

    /// Sets the assignment mode (octet 1, bits 4 to 1), 0 to 15.
    pub fn set_assignment_mode_raw(
        &mut self,
        assignment_mode_raw: u8,
    ) -> core::result::Result<&mut Self, ValueError> {
        within("assignment-mode", assignment_mode_raw, 0, 15)?;
        if self.value.is_empty() {
            self.value.resize(6, 0);
        }
        self.value[0] = (self.value[0] & 0xF0) | assignment_mode_raw;
        Ok(self)
    }
}

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl Truncated5gSTmsiConfiguration<'_> (value) "9.11.3.70" octets 1 {
        truncated_amf_set_id_length "Truncated AMF Set ID value": 0 5 4,
        truncated_amf_pointer_length "Truncated AMF Pointer value": 0 1 4,
    }
}
crate::common::field_table::table_ie!(Truncated5gSTmsiConfiguration, octets, 1..=1, receives 1);

impl Truncated5gSTmsiConfiguration<'_> {
    /// Returns the length of the AMF Set ID in bits. A length that is not 1 to
    /// 10 is read as 10.
    pub fn effective_amf_set_id_length(&self) -> Option<u8> {
        self.value
            .first()
            .map(|_| self.truncated_amf_set_id_length())
            .map(|length| {
                if (1..=10).contains(&length) {
                    length
                } else {
                    10
                }
            })
    }

    /// Returns the length of the AMF Pointer in bits. A length that is not 1 to
    /// 6 is read as 6.
    pub fn effective_amf_pointer_length(&self) -> Option<u8> {
        (self
            .value
            .first()
            .map(|_| self.truncated_amf_pointer_length()))
        .map(|length| if (1..=6).contains(&length) { length } else { 6 })
    }

    /// Creates the IE from the length of the AMF Set ID, 1 to 10 bits, and of
    /// the AMF Pointer, 1 to 6 bits. Together they have at least 8 bits (TS
    /// 23.003 §2.12).
    pub fn try_from_lengths(
        set_id_length: u8,
        pointer_length: u8,
    ) -> core::result::Result<Self, ValueError> {
        within("set-id-length", set_id_length, 1, 10)?;
        within("pointer-length", pointer_length, 1, 6)?;
        if set_id_length + pointer_length < 8 {
            let rule = "at least 8 bits together with `pointer-length`";
            return Err(ValueError::combination("set-id-length", rule));
        }
        Ok(Self::new([(set_id_length << 4) | pointer_length]))
    }

    fn first_byte_or_zero(&self) -> u8 {
        self.value.first().copied().unwrap_or(0)
    }

    /// Sets the length of the AMF Set ID, 1 to 10 bits.
    pub fn set_set_id_length(
        &mut self,
        set_id_length: u8,
    ) -> core::result::Result<&mut Self, ValueError> {
        within("set-id-length", set_id_length, 1, 10)?;
        let octet = (self.first_byte_or_zero() & 0x0f) | (set_id_length << 4);
        if self.value.is_empty() {
            self.value.push(octet);
        } else {
            self.value[0] = octet;
        }
        Ok(self)
    }

    /// Sets the length of the AMF Pointer, 1 to 6 bits.
    pub fn set_pointer_length(
        &mut self,
        pointer_length: u8,
    ) -> core::result::Result<&mut Self, ValueError> {
        within("pointer-length", pointer_length, 1, 6)?;
        let octet = (self.first_byte_or_zero() & 0xf0) | pointer_length;
        if self.value.is_empty() {
            self.value.push(octet);
        } else {
            self.value[0] = octet;
        }
        Ok(self)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "one octet of the lengths that the clause allows";
    /// Returns whether a sender may send this value: two lengths that TS 24.501
    /// and TS 23.003 allow.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 1
            && Self::try_from_lengths(
                self.truncated_amf_set_id_length(),
                self.truncated_amf_pointer_length(),
            )
            .is_ok_and(|canonical| canonical.value == self.value)
    }
}

impl Default for Truncated5gSTmsiConfiguration<'_> {
    fn default() -> Self {
        Self::new([0])
    }
}

/// A correctionField of IEEE 1588: a time in nanoseconds times 65,536.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DsTtCorrectionField([u8; 8]);

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct DsTtCorrectionField([u8; 8]));
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(DsTtCorrectionField);

impl DsTtCorrectionField {
    /// The value that says that the time does not fit.
    pub const OVERFLOW: Self = Self([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]);

    /// Creates the value from its 8 octets.
    pub const fn from_wire_bytes(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// Returns the 8 octets.
    pub const fn wire_bytes(self) -> [u8; 8] {
        self.0
    }

    /// Returns whether the value says that the time does not fit.
    pub const fn is_overflow(self) -> bool {
        self.0[0] == 0xff
            && self.0[1] == 0xff
            && self.0[2] == 0xff
            && self.0[3] == 0xff
            && self.0[4] == 0xff
            && self.0[5] == 0xff
            && self.0[6] == 0xff
            && self.0[7] == 0x7f
    }
}

impl UeDsTtResidenceTime<'_> {
    /// Returns the correctionField. It ignores octets after the eighth.
    pub fn correction_field(&self) -> Option<DsTtCorrectionField> {
        Some(DsTtCorrectionField::from_wire_bytes(
            self.value.get(..8)?.try_into().ok()?,
        ))
    }

    /// Returns whether the value says that the time does not fit.
    pub fn is_overflow(&self) -> bool {
        self.correction_field()
            .is_some_and(DsTtCorrectionField::is_overflow)
    }

    /// Creates the IE from a correctionField.
    pub fn from_correction_field(value: DsTtCorrectionField) -> Self {
        Self::new(value.wire_bytes())
    }

    /// Creates the IE that says that the time does not fit.
    pub fn overflow() -> Self {
        Self::from_correction_field(DsTtCorrectionField::OVERFLOW)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "eight octets";
    /// Returns whether a sender may send this value: 8 octets.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 8
    }
}

impl PeipsAssistanceInformation<'_> {
    /// Returns the one parameter of the IE, or an error if it is malformed.
    pub fn entry(&self) -> Option<PeipsAssistanceInformationEntry> {
        (self.value.len() == 1).then(|| PeipsAssistanceInformationEntry::from_byte(self.value[0]))
    }

    /// Returns the entry, or an empty list if the value does not have one octet
    /// (§9.11.3.80).
    pub fn entries(&self) -> Vec<PeipsAssistanceInformationEntry> {
        self.entry().into_iter().collect()
    }

    /// Creates the IE from exactly one entry. [`Self::from_entry`] is simpler.
    pub fn from_entries(
        entries: &[PeipsAssistanceInformationEntry],
    ) -> core::result::Result<Self, ValueError> {
        match entries {
            [entry] => Self::from_entry(*entry),
            _ => Err(ValueError::count(
                "peips-assistance-information",
                entries.len(),
                1,
                1,
            )),
        }
    }

    /// Creates the IE from one entry. A paging subgroup ID is at most 7, and a
    /// UE paging probability at most 20.
    pub fn from_entry(
        entry: PeipsAssistanceInformationEntry,
    ) -> core::result::Result<Self, ValueError> {
        Ok(Self::new([entry.to_validated_byte()?]))
    }

    /// Creates the IE from a paging subgroup ID, 0 to 7.
    pub fn from_paging_subgroup_id(value: u8) -> core::result::Result<Self, ValueError> {
        Self::from_entry(PeipsAssistanceInformationEntry::PagingSubgroupId(value))
    }

    /// Creates the IE from a UE paging probability, 0 to 20.
    pub fn from_ue_paging_probability_information(
        value: u8,
    ) -> core::result::Result<Self, ValueError> {
        Self::from_entry(PeipsAssistanceInformationEntry::UePagingProbabilityInformation(value))
    }
}

oxirush_utils::named_values! {
    /// The type of a PEIPS assistance information (§9.11.3.80).
    pub enum PeipsAssistanceInformationType "TS 24.501 §9.11.3.80" bits 8 {
        0x00 PagingSubgroupId "paging subgroup id" tree "paging-subgroup-id",
        0x01 UePagingProbabilityInformation "UE paging probability information" tree "ue-paging-probability-information",
    }
}
crate::common::enums::values_readable!(PeipsAssistanceInformationType);

/// A PEIPS assistance information: how the network subgroups the UE for paging.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeipsAssistanceInformationEntry {
    /// The identifier of the paging subgroup.
    PagingSubgroupId(u8),
    /// The probability that the UE is paged.
    UePagingProbabilityInformation(u8),
    /// A type that this version of the crate does not know.
    Reserved {
        /// The code of the type, 0 to 7.
        info_type_raw: u8,
        /// The value, 0 to 31.
        value: u8,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum PeipsAssistanceInformationEntry { PagingSubgroupId(u8), UePagingProbabilityInformation(u8), Reserved { info_type_raw, value } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(PeipsAssistanceInformationEntry);

impl PeipsAssistanceInformationEntry {
    fn from_byte(byte: u8) -> Self {
        let info_type_raw = (byte >> 5) & 0x07;
        let value = byte & 0x1F;
        match PeipsAssistanceInformationType::named(info_type_raw) {
            Some(PeipsAssistanceInformationType::PagingSubgroupId) => {
                Self::PagingSubgroupId(if value <= 7 { value } else { 0 })
            }
            Some(PeipsAssistanceInformationType::UePagingProbabilityInformation) => {
                Self::UePagingProbabilityInformation(value.min(20))
            }
            Some(PeipsAssistanceInformationType::Other(_)) | None => Self::Reserved {
                info_type_raw,
                value,
            },
        }
    }

    /// The octet of the parameter, whose value is one that its type has.
    fn to_validated_byte(self) -> core::result::Result<u8, ValueError> {
        match self {
            Self::PagingSubgroupId(value) => within("paging-subgroup-id", value, 0, 7),
            Self::UePagingProbabilityInformation(value) => {
                Ok(0x20 | within("ue-paging-probability-information", value, 0, 20)?)
            }
            Self::Reserved { .. } => {
                let rule = "a paging subgroup ID or a UE paging probability information";
                Err(ValueError::combination("type", rule))
            }
        }
    }
}

// ============================================================================
// Later-release and extended IE accessors
// ============================================================================
//
// Each of these IEs is defined in TS 24.501 but the inner structure varies,
// and several are best treated as opaque byte containers at this layer:
// their value is their octets.

oxirush_utils::named_values! {
    /// What a UE parameters update transparent container carries.
    pub enum UeParametersUpdateDataType "TS 24.501 Table 9.11.3.53A.1" bits 1 {
        0x00 UpdateList "update list" tree "update-list",
        0x01 Acknowledgement "acknowledgement" tree "acknowledgement",
    }
}
crate::common::enums::values_readable!(UeParametersUpdateDataType);

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// The type of a data set of a UE parameters update.
pub enum UeParametersUpdateDataSetType {
    /// A secured packet with a new routing indicator.
    RoutingIndicatorUpdateData,
    /// A new default configured NSSAI.
    DefaultConfiguredNssaiUpdateData,
    /// Information for roaming in a disaster.
    DisasterRoamingInformationUpdateData,
    /// A new routing indicator for the ME.
    MeRoutingIndicatorUpdateData,
    /// The header, protected.
    ProtectedUeParametersUpdateHeaderInformation,
    /// A type that this version of the crate does not know.
    Unknown(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum UeParametersUpdateDataSetType {
        RoutingIndicatorUpdateData,
        DefaultConfiguredNssaiUpdateData,
        DisasterRoamingInformationUpdateData,
        MeRoutingIndicatorUpdateData,
        ProtectedUeParametersUpdateHeaderInformation,
        Unknown(u8),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(UeParametersUpdateDataSetType);

impl UeParametersUpdateDataSetType {
    /// Returns the name of a code.
    pub fn from_u8(value: u8) -> Self {
        match value & 0x0F {
            0x01 => Self::RoutingIndicatorUpdateData,
            0x02 => Self::DefaultConfiguredNssaiUpdateData,
            0x03 => Self::DisasterRoamingInformationUpdateData,
            0x04 => Self::MeRoutingIndicatorUpdateData,
            0x05 => Self::ProtectedUeParametersUpdateHeaderInformation,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::RoutingIndicatorUpdateData => 0x01,
            Self::DefaultConfiguredNssaiUpdateData => 0x02,
            Self::DisasterRoamingInformationUpdateData => 0x03,
            Self::MeRoutingIndicatorUpdateData => 0x04,
            Self::ProtectedUeParametersUpdateHeaderInformation => 0x05,
            Self::Unknown(value) => value & 0x0F,
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
/// The header of a UE parameters update, which the message authentication code
/// protects.
pub struct UeParametersUpdateProtectedHeaderInformation {
    /// Whether the UE acknowledges the update.
    pub acknowledgement_requested: bool,
    /// Whether the UE registers again.
    pub re_registration_requested: bool,
    /// What the container carries.
    pub data_type: UeParametersUpdateDataType,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct UeParametersUpdateProtectedHeaderInformation { acknowledgement_requested, re_registration_requested, data_type });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(UeParametersUpdateProtectedHeaderInformation);

impl UeParametersUpdateProtectedHeaderInformation {
    /// Creates the value from its members.
    pub fn new(
        acknowledgement_requested: bool,
        re_registration_requested: bool,
        data_type: UeParametersUpdateDataType,
    ) -> Self {
        Self {
            acknowledgement_requested,
            re_registration_requested,
            data_type,
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
/// Information for roaming in a disaster.
pub struct UeParametersUpdateDisasterRoamingInformation {
    /// Whether roaming in a disaster is enabled in 5GS.
    pub disaster_roaming_enabled_in_5gs: bool,
    /// Whether the UE uses the list of PLMNs for a disaster that a visited PLMN
    /// gave it.
    pub vplmn_disaster_condition_lists_applicable: bool,
    /// Whether roaming in a disaster is enabled in EPS.
    pub disaster_roaming_enabled_in_eps: bool,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct UeParametersUpdateDisasterRoamingInformation { disaster_roaming_enabled_in_5gs, vplmn_disaster_condition_lists_applicable, disaster_roaming_enabled_in_eps });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(UeParametersUpdateDisasterRoamingInformation);

impl UeParametersUpdateDisasterRoamingInformation {
    /// Creates the value from its members.
    pub fn new(
        disaster_roaming_enabled_in_5gs: bool,
        vplmn_disaster_condition_lists_applicable: bool,
        disaster_roaming_enabled_in_eps: bool,
    ) -> Self {
        Self {
            disaster_roaming_enabled_in_5gs,
            vplmn_disaster_condition_lists_applicable,
            disaster_roaming_enabled_in_eps,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// A data set of a UE parameters update.
#[non_exhaustive]
pub enum UeParametersUpdateDataSet {
    /// A secured packet of TS 31.115 with the new routing indicator.
    RoutingIndicatorUpdateData(Vec<u8>),
    /// A new default configured NSSAI.
    DefaultConfiguredNssaiUpdateData(OwnedNssai),
    /// Information for roaming in a disaster.
    DisasterRoamingInformationUpdateData(UeParametersUpdateDisasterRoamingInformation),
    /// A new routing indicator for the ME.
    MeRoutingIndicatorUpdateData([u8; 2]),
    /// The header, protected.
    ProtectedUeParametersUpdateHeaderInformation(UeParametersUpdateProtectedHeaderInformation),
    /// A data set of a type that this version of the crate does not know.
    Unknown {
        /// The code of the type.
        data_set_type: u8,
        /// The octets of the contents.
        contents: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum UeParametersUpdateDataSet { RoutingIndicatorUpdateData(Vec<u8>), DefaultConfiguredNssaiUpdateData(Nssai as tree), DisasterRoamingInformationUpdateData(UeParametersUpdateDisasterRoamingInformation), MeRoutingIndicatorUpdateData([u8; 2]), ProtectedUeParametersUpdateHeaderInformation(UeParametersUpdateProtectedHeaderInformation), Unknown { data_set_type, contents } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(UeParametersUpdateDataSet);

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
/// The update that the network sends.
pub struct UeParametersUpdateListContents {
    /// Whether the UE acknowledges the update.
    pub acknowledgement_requested: bool,
    /// Whether the UE registers again.
    pub re_registration_requested: bool,
    /// The message authentication code of the AUSF.
    pub upu_mac_iausf: [u8; 16],
    /// The counter that the AUSF computed the code with.
    pub counter_upu: u16,
    /// The data sets.
    pub data_sets: Vec<UeParametersUpdateDataSet>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct UeParametersUpdateListContents { acknowledgement_requested, re_registration_requested, upu_mac_iausf, counter_upu, data_sets });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(UeParametersUpdateListContents);

impl UeParametersUpdateListContents {
    /// Creates the value from its members.
    pub fn new(
        acknowledgement_requested: bool,
        re_registration_requested: bool,
        upu_mac_iausf: [u8; 16],
        counter_upu: u16,
        data_sets: Vec<UeParametersUpdateDataSet>,
    ) -> Self {
        Self {
            acknowledgement_requested,
            re_registration_requested,
            upu_mac_iausf,
            counter_upu,
            data_sets,
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
/// The acknowledgement that the UE sends.
pub struct UeParametersUpdateAcknowledgementContents {
    /// Whether the UE supports the protection of the header.
    pub header_protection_supported: bool,
    /// The message authentication code of the UE.
    pub upu_mac_iue: [u8; 16],
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct UeParametersUpdateAcknowledgementContents { header_protection_supported, upu_mac_iue });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(UeParametersUpdateAcknowledgementContents);

impl UeParametersUpdateAcknowledgementContents {
    /// Creates the value from its members.
    pub fn new(header_protection_supported: bool, upu_mac_iue: [u8; 16]) -> Self {
        Self {
            header_protection_supported,
            upu_mac_iue,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// What a [`UeParametersUpdateTransparentContainer`] contains.
#[non_exhaustive]
pub enum UeParametersUpdateTransparentContainerContents {
    /// The update of the network.
    UpdateList(UeParametersUpdateListContents),
    /// The acknowledgement of the UE.
    Acknowledgement(UeParametersUpdateAcknowledgementContents),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum UeParametersUpdateTransparentContainerContents {
        UpdateList(UeParametersUpdateListContents),
        Acknowledgement(UeParametersUpdateAcknowledgementContents),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(UeParametersUpdateTransparentContainerContents);

impl UeParametersUpdateTransparentContainer<'_> {
    /// Returns the first octet, the header.
    pub fn header_octet(&self) -> Option<u8> {
        self.value.first().copied()
    }

    /// Returns what the container carries.
    pub fn data_type(&self) -> Option<UeParametersUpdateDataType> {
        UeParametersUpdateDataType::named((self.header_octet()?) & 0x01)
    }

    /// Returns whether the UE is asked for an acknowledgement.
    pub fn acknowledgement_requested(&self) -> Option<bool> {
        (self.data_type() == Some(UeParametersUpdateDataType::UpdateList))
            .then_some(self.header_octet()? & 0x02 != 0)
    }

    /// Returns whether the UE is asked to register again.
    pub fn re_registration_requested(&self) -> Option<bool> {
        (self.data_type() == Some(UeParametersUpdateDataType::UpdateList))
            .then_some(self.header_octet()? & 0x04 != 0)
    }

    /// Returns whether the UE supports the protection of the header.
    pub fn header_protection_supported(&self) -> Option<bool> {
        (self.data_type() == Some(UeParametersUpdateDataType::Acknowledgement))
            .then_some(self.header_octet()? & 0x02 != 0)
    }

    /// Decodes the contents, or returns `None` if they are malformed.
    pub fn parse(&self) -> Option<UeParametersUpdateTransparentContainerContents> {
        let header = self.header_octet()?;
        match self.data_type()? {
            UeParametersUpdateDataType::Other(_) => None,
            UeParametersUpdateDataType::UpdateList => {
                if self.value.len() < 19 {
                    return None;
                }
                let upu_mac_iausf = copy_array::<16>(&self.value[1..17])?;
                let counter_upu = u16::from_be_bytes([self.value[17], self.value[18]]);
                let mut data_sets = Vec::new();
                let mut pos = 19usize;
                while pos < self.value.len() {
                    if pos + 3 > self.value.len() {
                        return None;
                    }
                    let data_set_type_raw = self.value[pos] & 0x0F;
                    pos += 1;
                    let data_set_len =
                        u16::from_be_bytes([self.value[pos], self.value[pos + 1]]) as usize;
                    pos += 2;
                    if pos + data_set_len > self.value.len() {
                        return None;
                    }
                    let contents = &self.value[pos..pos + data_set_len];
                    pos += data_set_len;
                    let data_set = match UeParametersUpdateDataSetType::from_u8(data_set_type_raw) {
                        UeParametersUpdateDataSetType::RoutingIndicatorUpdateData => {
                            if contents.is_empty() {
                                return None;
                            }
                            UeParametersUpdateDataSet::RoutingIndicatorUpdateData(contents.to_vec())
                        }
                        UeParametersUpdateDataSetType::DefaultConfiguredNssaiUpdateData => {
                            let nssai = Nssai::new(contents);
                            nssai.try_parse_all()?;
                            UeParametersUpdateDataSet::DefaultConfiguredNssaiUpdateData(
                                nssai.into_owned(),
                            )
                        }
                        UeParametersUpdateDataSetType::DisasterRoamingInformationUpdateData => {
                            if contents.len() != 1 {
                                return None;
                            }
                            UeParametersUpdateDataSet::DisasterRoamingInformationUpdateData(
                                UeParametersUpdateDisasterRoamingInformation {
                                    disaster_roaming_enabled_in_5gs: contents[0] & 0x01 != 0,
                                    vplmn_disaster_condition_lists_applicable: contents[0] & 0x02
                                        != 0,
                                    disaster_roaming_enabled_in_eps: contents[0] & 0x04 != 0,
                                },
                            )
                        }
                        UeParametersUpdateDataSetType::MeRoutingIndicatorUpdateData => {
                            if !valid_routing_indicator(contents) {
                                return None;
                            }
                            UeParametersUpdateDataSet::MeRoutingIndicatorUpdateData(
                                copy_array::<2>(contents)?,
                            )
                        }
                        UeParametersUpdateDataSetType::ProtectedUeParametersUpdateHeaderInformation => {
                            if contents.len() != 1
                                || UeParametersUpdateDataType::named(contents[0] & 0x01)
                                    != Some(UeParametersUpdateDataType::UpdateList)
                            {
                                return None;
                            }
                            UeParametersUpdateDataSet::ProtectedUeParametersUpdateHeaderInformation(
                                UeParametersUpdateProtectedHeaderInformation {
                                    acknowledgement_requested: contents[0] & 0x02 != 0,
                                    re_registration_requested: contents[0] & 0x04 != 0,
                                    data_type: UeParametersUpdateDataType::UpdateList,
                                },
                            )
                        }
                        UeParametersUpdateDataSetType::Unknown(data_set_type) => {
                            UeParametersUpdateDataSet::Unknown {
                                data_set_type,
                                contents: contents.to_vec(),
                            }
                        }
                    };
                    data_sets.push(data_set);
                }
                Some(UeParametersUpdateTransparentContainerContents::UpdateList(
                    UeParametersUpdateListContents {
                        acknowledgement_requested: header & 0x02 != 0,
                        re_registration_requested: header & 0x04 != 0,
                        upu_mac_iausf,
                        counter_upu,
                        data_sets,
                    },
                ))
            }
            UeParametersUpdateDataType::Acknowledgement => {
                if self.value.len() != 17 {
                    return None;
                }
                Some(
                    UeParametersUpdateTransparentContainerContents::Acknowledgement(
                        UeParametersUpdateAcknowledgementContents {
                            header_protection_supported: header & 0x02 != 0,
                            upu_mac_iue: copy_array::<16>(&self.value[1..17])?,
                        },
                    ),
                )
            }
        }
    }

    /// Creates the IE from its contents.
    pub fn from_parsed(
        contents: &UeParametersUpdateTransparentContainerContents,
    ) -> core::result::Result<Self, ValueError> {
        let mut value = Vec::new();
        match contents {
            UeParametersUpdateTransparentContainerContents::UpdateList(update) => {
                let mut header = u8::from(UeParametersUpdateDataType::UpdateList);
                if update.acknowledgement_requested {
                    header |= 0x02;
                }
                if update.re_registration_requested {
                    header |= 0x04;
                }
                value.push(header);
                value.extend_from_slice(&update.upu_mac_iausf);
                value.extend_from_slice(&update.counter_upu.to_be_bytes());
                for data_set in &update.data_sets {
                    let (data_set_type, data_set_contents) = match data_set {
                        UeParametersUpdateDataSet::RoutingIndicatorUpdateData(secured_packet) => {
                            let octets = secured_packet.len();
                            sized("secured-packet", "octets", octets, 1, 65535)?;
                            (
                                UeParametersUpdateDataSetType::RoutingIndicatorUpdateData.as_u8(),
                                secured_packet.clone(),
                            )
                        }
                        UeParametersUpdateDataSet::DefaultConfiguredNssaiUpdateData(nssai) => {
                            if nssai.value.len() > 144
                                || nssai
                                    .try_parse_all()
                                    .is_none_or(|entries| entries.len() > 16)
                            {
                                let rule = "at most 16 S-NSSAIs in at most 144 octets";
                                return Err(ValueError::combination(
                                    "default-configured-nssai",
                                    rule,
                                ));
                            }
                            (
                                UeParametersUpdateDataSetType::DefaultConfiguredNssaiUpdateData
                                    .as_u8(),
                                nssai.value.to_vec(),
                            )
                        }
                        UeParametersUpdateDataSet::DisasterRoamingInformationUpdateData(info) => {
                            let mut octet = 0u8;
                            if info.disaster_roaming_enabled_in_5gs {
                                octet |= 0x01;
                            }
                            if info.vplmn_disaster_condition_lists_applicable {
                                octet |= 0x02;
                            }
                            if info.disaster_roaming_enabled_in_eps {
                                octet |= 0x04;
                            }
                            (
                                UeParametersUpdateDataSetType::DisasterRoamingInformationUpdateData
                                    .as_u8(),
                                vec![octet],
                            )
                        }
                        UeParametersUpdateDataSet::MeRoutingIndicatorUpdateData(
                            routing_indicator,
                        ) => {
                            if !valid_routing_indicator(routing_indicator) {
                                let rule = "one to four decimal digits, and 1111 in the digits \
                                            after them";
                                return Err(ValueError::combination("routing-indicator", rule));
                            }
                            (
                                UeParametersUpdateDataSetType::MeRoutingIndicatorUpdateData.as_u8(),
                                routing_indicator.to_vec(),
                            )
                        }
                        UeParametersUpdateDataSet::ProtectedUeParametersUpdateHeaderInformation(
                            protected_header,
                        ) => {
                            if protected_header.data_type != UeParametersUpdateDataType::UpdateList
                            {
                                let rule = "the header of an update list";
                                return Err(ValueError::combination(
                                    "ue-parameters-update-header",
                                    rule,
                                ));
                            }
                            let mut octet = u8::from(protected_header.data_type);
                            if protected_header.acknowledgement_requested {
                                octet |= 0x02;
                            }
                            if protected_header.re_registration_requested {
                                octet |= 0x04;
                            }
                            (
                                UeParametersUpdateDataSetType::ProtectedUeParametersUpdateHeaderInformation
                                    .as_u8(),
                                vec![octet],
                            )
                        }
                        UeParametersUpdateDataSet::Unknown { .. } => {
                            let rule = "types of TS 24.501 Table 9.11.3.53A.2";
                            return Err(ValueError::combination("data-sets", rule));
                        }
                    };
                    value.push(data_set_type);
                    let octets = data_set_contents.len();
                    sized("data-set", "octets", octets, 0, 65535)?;
                    value.extend_from_slice(&(octets as u16).to_be_bytes());
                    value.extend_from_slice(&data_set_contents);
                }
            }
            UeParametersUpdateTransparentContainerContents::Acknowledgement(ack) => {
                let mut header = u8::from(UeParametersUpdateDataType::Acknowledgement);
                if ack.header_protection_supported {
                    header |= 0x02;
                }
                value.push(header);
                value.extend_from_slice(&ack.upu_mac_iue);
            }
        }
        let member = "ue-parameters-update-transparent-container";
        sized(member, "octets", value.len(), 0, 65535)?;
        Ok(Self::new(value))
    }
}

// ── 9.11.4.34 ECS address ───────────────────────────────────────────────────

oxirush_utils::named_values! {
    /// The type of the address of an edge configuration server (ECS)
    /// (§9.11.4.34).
    pub enum EcsAddressType "TS 24.501 §9.11.4.34" bits 4 {
        0x00 Ipv4 "IPv4" tree "ipv4",
        0x01 Ipv6 "IPv6" tree "ipv6",
        0x02 Fqdn "FQDN" tree "fqdn",
        0x0F Unspecified "unspecified" tree "unspecified",
    }
}
crate::common::enums::values_readable!(EcsAddressType);

oxirush_utils::named_values! {
    /// The type of the area where the address of an ECS is valid (§9.11.4.34).
    pub enum EcsSpatialValidityType "TS 24.501 §9.11.4.34" bits 4 {
        0x00 None "none" tree "none",
        0x01 GeographicalServiceArea "geographical service area" tree "geographical-service-area",
        0x02 TrackingArea "tracking area" tree "tracking-area",
        0x03 CountryWide "country wide" tree "country-wide",
    }
}
crate::common::enums::values_readable!(EcsSpatialValidityType);

impl EcsAddress<'_> {
    /// First content octet (octet 4 in the wire format) — type fields.
    fn type_octet(&self) -> Option<u8> {
        self.value.first().copied()
    }

    /// Returns the type of the address.
    pub fn address_type(&self) -> Option<EcsAddressType> {
        EcsAddressType::named(self.type_octet()? & 0x0F)
    }

    /// Returns the type of the area where the address is valid.
    pub fn spatial_validity_type(&self) -> Option<EcsSpatialValidityType> {
        EcsSpatialValidityType::named((self.type_octet()? >> 4) & 0x0F)
    }

    /// Returns the octets of the ECS address, or `None` if the type is unknown
    /// or the value is cut short.
    ///
    /// An FQDN comes without its length octet. The type `Unspecified` returns
    /// all the octets that follow.
    pub fn ecs_address_bytes(&self) -> Option<&[u8]> {
        let body = self.value.get(1..)?;
        match self.address_type()? {
            EcsAddressType::Other(_) => None,
            EcsAddressType::Ipv4 => body.get(..4),
            EcsAddressType::Ipv6 => body.get(..16),
            EcsAddressType::Fqdn => {
                let len = *body.first()? as usize;
                body.get(1..1 + len)
            }
            EcsAddressType::Unspecified => Some(body),
        }
    }
}

// ============================================================================
// Structured parsers for the Rel-17/18 IEs
// ============================================================================
//
// The IEs above are their octets. The impls below add typed accessors and builders for the IEs whose structure this crate
// exposes directly. Each structured impl is paired with the 3GPP TS 24.501
// reference for the exact field layout.

pub use crate::common::ts24501::PortRange;

// ── 9.11.4.36 N3QAI ─────────────────────────────────────────────────────────

/// The parameters of an N3QAI (§9.11.4.36).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N3QaiParameterIdentifier {
    /// The 5G QoS identifier (5QI).
    FiveQi,
    /// The guaranteed flow bit rate of the uplink.
    GfbrUplink,
    /// The guaranteed flow bit rate of the downlink.
    GfbrDownlink,
    /// The maximum flow bit rate of the uplink.
    MfbrUplink,
    /// The maximum flow bit rate of the downlink.
    MfbrDownlink,
    /// The averaging window.
    AveragingWindow,
    /// The resource type.
    ResourceType,
    /// The priority level.
    PriorityLevel,
    /// The packet delay budget.
    PacketDelayBudget,
    /// The packet error rate.
    PacketErrorRate,
    /// The maximum data burst volume.
    MaximumDataBurstVolume,
    /// The maximum packet loss rate of the downlink.
    MaximumPacketLossRateDownlink,
    /// The maximum packet loss rate of the uplink.
    MaximumPacketLossRateUplink,
    /// The allocation and retention priority (ARP).
    Arp,
    /// The periodicity.
    Periodicity,
    /// An identifier that this version of the crate does not know.
    Unknown(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum N3QaiParameterIdentifier {
        FiveQi,
        GfbrUplink,
        GfbrDownlink,
        MfbrUplink,
        MfbrDownlink,
        AveragingWindow,
        ResourceType,
        PriorityLevel,
        PacketDelayBudget,
        PacketErrorRate,
        MaximumDataBurstVolume,
        MaximumPacketLossRateDownlink,
        MaximumPacketLossRateUplink,
        Arp,
        Periodicity,
        Unknown(u8),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(N3QaiParameterIdentifier);

impl N3QaiParameterIdentifier {
    /// Returns the name of a code.
    pub fn from_u8(value: u8) -> Self {
        match value {
            0x01 => Self::FiveQi,
            0x02 => Self::GfbrUplink,
            0x03 => Self::GfbrDownlink,
            0x04 => Self::MfbrUplink,
            0x05 => Self::MfbrDownlink,
            0x06 => Self::AveragingWindow,
            0x07 => Self::ResourceType,
            0x08 => Self::PriorityLevel,
            0x09 => Self::PacketDelayBudget,
            0x0A => Self::PacketErrorRate,
            0x0B => Self::MaximumDataBurstVolume,
            0x0C => Self::MaximumPacketLossRateDownlink,
            0x0D => Self::MaximumPacketLossRateUplink,
            0x0E => Self::Arp,
            0x0F => Self::Periodicity,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::FiveQi => 0x01,
            Self::GfbrUplink => 0x02,
            Self::GfbrDownlink => 0x03,
            Self::MfbrUplink => 0x04,
            Self::MfbrDownlink => 0x05,
            Self::AveragingWindow => 0x06,
            Self::ResourceType => 0x07,
            Self::PriorityLevel => 0x08,
            Self::PacketDelayBudget => 0x09,
            Self::PacketErrorRate => 0x0A,
            Self::MaximumDataBurstVolume => 0x0B,
            Self::MaximumPacketLossRateDownlink => 0x0C,
            Self::MaximumPacketLossRateUplink => 0x0D,
            Self::Arp => 0x0E,
            Self::Periodicity => 0x0F,
            Self::Unknown(value) => value,
        }
    }
}

/// A parameter of an [`N3QaiEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct N3QaiParameter {
    /// What the parameter says.
    pub identifier: N3QaiParameterIdentifier,
    /// The octets of the contents.
    pub contents: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct N3QaiParameter { identifier, contents });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(N3QaiParameter);

/// The resource type of a QoS flow.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N3QaiResourceType {
    /// With a guaranteed bit rate (GBR).
    Gbr,
    /// With a guaranteed bit rate, and delay-critical.
    DelayedCriticalGbr,
    /// Without a guaranteed bit rate.
    NonGbr,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum N3QaiResourceType {
        Gbr,
        DelayedCriticalGbr,
        NonGbr,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(N3QaiResourceType);

/// The contents of an N3QAI parameter (§9.11.4.36 and TS 24.502 §9.3.1.1).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum N3QaiParameterValue {
    /// The 5G QoS identifier (5QI).
    FiveQi(u8),
    /// The guaranteed flow bit rate of the uplink.
    GfbrUplink(QosFlowBitRate),
    /// The guaranteed flow bit rate of the downlink.
    GfbrDownlink(QosFlowBitRate),
    /// The maximum flow bit rate of the uplink.
    MfbrUplink(QosFlowBitRate),
    /// The maximum flow bit rate of the downlink.
    MfbrDownlink(QosFlowBitRate),
    /// The averaging window in milliseconds.
    AveragingWindow(u16),
    /// The resource type.
    ResourceType(N3QaiResourceType),
    /// The priority level.
    PriorityLevel(u8),
    /// The packet delay budget, in units of 0.5 ms.
    PacketDelayBudget(u16),
    /// The packet error rate: `scalar` times 10 to the power of minus
    /// `exponent`.
    PacketErrorRate {
        /// The scalar, 0 to 9.
        scalar: u8,
        /// The exponent, 0 to 9.
        exponent: u8,
    },
    /// The maximum data burst volume in octets.
    MaximumDataBurstVolume(u16),
    /// The maximum packet loss rate of the downlink, in tenths of a percent.
    MaximumPacketLossRateDownlink(u16),
    /// The maximum packet loss rate of the uplink, in tenths of a percent.
    MaximumPacketLossRateUplink(u16),
    /// The priority level of the allocation and retention priority (ARP).
    Arp(u8),
    /// The periodicity in microseconds, big-endian. Its length is not fixed.
    Periodicity(Vec<u8>),
    /// A parameter that this version of the crate does not know.
    Unsupported {
        /// The identifier of the parameter.
        identifier: u8,
        /// The octets of the contents.
        contents: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum N3QaiParameterValue { FiveQi(u8), GfbrUplink(QosFlowBitRate), GfbrDownlink(QosFlowBitRate), MfbrUplink(QosFlowBitRate), MfbrDownlink(QosFlowBitRate), AveragingWindow(u16), ResourceType(N3QaiResourceType), PriorityLevel(u8), PacketDelayBudget(u16), PacketErrorRate { scalar, exponent }, MaximumDataBurstVolume(u16), MaximumPacketLossRateDownlink(u16), MaximumPacketLossRateUplink(u16), Arp(u8), Periodicity(Vec<u8>), Unsupported { identifier, contents } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(N3QaiParameterValue);

impl N3QaiParameter {
    /// Returns the contents, or `None` if a known parameter has a wrong length.
    pub fn value(&self) -> Option<N3QaiParameterValue> {
        let value = match self.identifier {
            N3QaiParameterIdentifier::FiveQi if self.contents.len() == 1 => {
                N3QaiParameterValue::FiveQi(self.contents[0])
            }
            N3QaiParameterIdentifier::GfbrUplink if self.contents.len() == 3 => {
                N3QaiParameterValue::GfbrUplink(decode_n3qai_bit_rate(&self.contents))
            }
            N3QaiParameterIdentifier::GfbrDownlink if self.contents.len() == 3 => {
                N3QaiParameterValue::GfbrDownlink(decode_n3qai_bit_rate(&self.contents))
            }
            N3QaiParameterIdentifier::MfbrUplink if self.contents.len() == 3 => {
                N3QaiParameterValue::MfbrUplink(decode_n3qai_bit_rate(&self.contents))
            }
            N3QaiParameterIdentifier::MfbrDownlink if self.contents.len() == 3 => {
                N3QaiParameterValue::MfbrDownlink(decode_n3qai_bit_rate(&self.contents))
            }
            N3QaiParameterIdentifier::AveragingWindow if self.contents.len() == 2 => {
                N3QaiParameterValue::AveragingWindow(u16::from_be_bytes([
                    self.contents[0],
                    self.contents[1],
                ]))
            }
            N3QaiParameterIdentifier::ResourceType if self.contents.len() == 1 => {
                N3QaiParameterValue::ResourceType(match self.contents[0] {
                    0 => N3QaiResourceType::Gbr,
                    1 => N3QaiResourceType::DelayedCriticalGbr,
                    2 => N3QaiResourceType::NonGbr,
                    _ => return None,
                })
            }
            N3QaiParameterIdentifier::PriorityLevel if self.contents.len() == 1 => {
                N3QaiParameterValue::PriorityLevel(self.contents[0])
            }
            N3QaiParameterIdentifier::PacketDelayBudget if self.contents.len() == 2 => {
                N3QaiParameterValue::PacketDelayBudget(u16::from_be_bytes([
                    self.contents[0],
                    self.contents[1],
                ]))
            }
            N3QaiParameterIdentifier::PacketErrorRate if self.contents.len() == 2 => {
                N3QaiParameterValue::PacketErrorRate {
                    scalar: self.contents[0],
                    exponent: self.contents[1],
                }
            }
            N3QaiParameterIdentifier::MaximumDataBurstVolume if self.contents.len() == 2 => {
                N3QaiParameterValue::MaximumDataBurstVolume(u16::from_be_bytes([
                    self.contents[0],
                    self.contents[1],
                ]))
            }
            N3QaiParameterIdentifier::MaximumPacketLossRateDownlink if self.contents.len() == 2 => {
                N3QaiParameterValue::MaximumPacketLossRateDownlink(u16::from_be_bytes([
                    self.contents[0],
                    self.contents[1],
                ]))
            }
            N3QaiParameterIdentifier::MaximumPacketLossRateUplink if self.contents.len() == 2 => {
                N3QaiParameterValue::MaximumPacketLossRateUplink(u16::from_be_bytes([
                    self.contents[0],
                    self.contents[1],
                ]))
            }
            N3QaiParameterIdentifier::Arp if self.contents.len() == 1 => {
                N3QaiParameterValue::Arp(self.contents[0])
            }
            N3QaiParameterIdentifier::Periodicity if !self.contents.is_empty() => {
                N3QaiParameterValue::Periodicity(self.contents.clone())
            }
            N3QaiParameterIdentifier::Unknown(identifier) => N3QaiParameterValue::Unsupported {
                identifier,
                contents: self.contents.clone(),
            },
            _ => return None,
        };
        Some(value)
    }

    /// Creates a parameter from its contents.
    pub fn from_value(value: N3QaiParameterValue) -> core::result::Result<Self, ValueError> {
        let unit = |unit: u8| match SessionAmbrUnit::named(unit) {
            Some(_) => Ok(()),
            None => Err(ValueError::value(
                "unit",
                unit,
                "a unit from 1 kbps to 256 Pbps",
            )),
        };
        let (identifier, contents) = match value {
            N3QaiParameterValue::FiveQi(value) => {
                within("5qi", value, 1, 254)?;
                (N3QaiParameterIdentifier::FiveQi, vec![value])
            }
            N3QaiParameterValue::GfbrUplink(rate) => {
                unit(rate.unit)?;
                (
                    N3QaiParameterIdentifier::GfbrUplink,
                    encode_n3qai_bit_rate(rate),
                )
            }
            N3QaiParameterValue::GfbrDownlink(rate) => {
                unit(rate.unit)?;
                (
                    N3QaiParameterIdentifier::GfbrDownlink,
                    encode_n3qai_bit_rate(rate),
                )
            }
            N3QaiParameterValue::MfbrUplink(rate) => {
                unit(rate.unit)?;
                (
                    N3QaiParameterIdentifier::MfbrUplink,
                    encode_n3qai_bit_rate(rate),
                )
            }
            N3QaiParameterValue::MfbrDownlink(rate) => {
                unit(rate.unit)?;
                (
                    N3QaiParameterIdentifier::MfbrDownlink,
                    encode_n3qai_bit_rate(rate),
                )
            }
            N3QaiParameterValue::AveragingWindow(value) => (
                N3QaiParameterIdentifier::AveragingWindow,
                value.to_be_bytes().to_vec(),
            ),
            N3QaiParameterValue::ResourceType(value) => (
                N3QaiParameterIdentifier::ResourceType,
                vec![match value {
                    N3QaiResourceType::Gbr => 0,
                    N3QaiResourceType::DelayedCriticalGbr => 1,
                    N3QaiResourceType::NonGbr => 2,
                }],
            ),
            N3QaiParameterValue::PriorityLevel(value) => {
                within("priority-level", value, 1, 127)?;
                (N3QaiParameterIdentifier::PriorityLevel, vec![value])
            }
            N3QaiParameterValue::PacketDelayBudget(value) => (
                N3QaiParameterIdentifier::PacketDelayBudget,
                within("packet-delay-budget", value, 0, 0x03ff)?
                    .to_be_bytes()
                    .to_vec(),
            ),
            N3QaiParameterValue::PacketErrorRate { scalar, exponent } => {
                within("scalar", scalar, 0, 9)?;
                within("exponent", exponent, 0, 9)?;
                (
                    N3QaiParameterIdentifier::PacketErrorRate,
                    vec![scalar, exponent],
                )
            }
            N3QaiParameterValue::MaximumDataBurstVolume(value) => (
                N3QaiParameterIdentifier::MaximumDataBurstVolume,
                within("maximum-data-burst-volume", value, 0, 0x0fff)?
                    .to_be_bytes()
                    .to_vec(),
            ),
            N3QaiParameterValue::MaximumPacketLossRateDownlink(value) => (
                N3QaiParameterIdentifier::MaximumPacketLossRateDownlink,
                within("maximum-packet-loss-rate-downlink", value, 0, 1000)?
                    .to_be_bytes()
                    .to_vec(),
            ),
            N3QaiParameterValue::MaximumPacketLossRateUplink(value) => (
                N3QaiParameterIdentifier::MaximumPacketLossRateUplink,
                within("maximum-packet-loss-rate-uplink", value, 0, 1000)?
                    .to_be_bytes()
                    .to_vec(),
            ),
            N3QaiParameterValue::Arp(value) => {
                within("arp", value, 1, 15)?;
                (N3QaiParameterIdentifier::Arp, vec![value])
            }
            N3QaiParameterValue::Periodicity(contents) => {
                sized("periodicity", "octets", contents.len(), 1, 255)?;
                (N3QaiParameterIdentifier::Periodicity, contents)
            }
            N3QaiParameterValue::Unsupported { identifier, .. } => {
                return Err(ValueError::value(
                    "identifier",
                    identifier,
                    "a defined parameter from 1 to 15",
                ));
            }
        };
        Ok(Self {
            identifier,
            contents,
        })
    }

    fn sender_is_valid(&self) -> bool {
        self.value()
            .is_some_and(|value| Self::from_value(value).is_ok_and(|rebuilt| rebuilt == *self))
    }
}

fn decode_n3qai_bit_rate(contents: &[u8]) -> QosFlowBitRate {
    QosFlowBitRate {
        unit: contents[0],
        value: u16::from_be_bytes([contents[1], contents[2]]),
    }
}

fn encode_n3qai_bit_rate(rate: QosFlowBitRate) -> Vec<u8> {
    let mut contents = vec![rate.unit];
    contents.extend_from_slice(&rate.value.to_be_bytes());
    contents
}

/// The QoS of some QoS flows over non-3GPP access (§9.11.4.36).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct N3QaiEntry {
    /// The identifiers of the QoS flows.
    pub qfis: Vec<u8>,
    /// The parameters.
    pub parameters: Vec<N3QaiParameter>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct N3QaiEntry { qfis, parameters });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(N3QaiEntry);

impl N3QaiEntry {
    /// Creates the value from its members.
    pub fn new(qfis: Vec<u8>, parameters: Vec<N3QaiParameter>) -> Self {
        Self { qfis, parameters }
    }
}

impl N3Qai<'_> {
    /// Returns the entries as a receiver reads them. It leaves out unknown
    /// parameters (§9.11.4.36), which [`Self::entries`] returns.
    pub fn entries_spec(&self) -> Vec<N3QaiEntry> {
        self.entries()
            .into_iter()
            .map(|mut entry| {
                entry.parameters.retain(|parameter| {
                    !matches!(parameter.identifier, N3QaiParameterIdentifier::Unknown(_))
                });
                entry
            })
            .collect()
    }

    /// Returns the entries, or `None` if a length or a count is wrong.
    ///
    /// It accepts a spare QFI and an unknown parameter.
    /// [`Self::is_well_formed`] refuses them.
    pub fn try_entries(&self) -> Option<Vec<N3QaiEntry>> {
        let data = &self.value;
        if data.len() < 6 {
            return None;
        }
        let mut entries = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            let qfi_count = *data.get(pos)? as usize;
            pos += 1;
            if pos + qfi_count >= data.len() {
                return None;
            }
            let qfis = data[pos..pos + qfi_count]
                .iter()
                .copied()
                .filter(|qfi| (1..=63).contains(qfi))
                .collect();
            pos += qfi_count;

            let parameter_count = data[pos] as usize;
            pos += 1;
            let mut parameters = Vec::with_capacity(parameter_count);
            for _ in 0..parameter_count {
                if pos + 2 > data.len() {
                    return None;
                }
                let identifier = N3QaiParameterIdentifier::from_u8(data[pos]);
                let contents_len = data[pos + 1] as usize;
                pos += 2;
                if pos + contents_len > data.len() {
                    return None;
                }
                let parameter = N3QaiParameter {
                    identifier,
                    contents: data[pos..pos + contents_len].to_vec(),
                };
                parameter.value()?;
                parameters.push(parameter);
                pos += contents_len;
            }
            entries.push(N3QaiEntry { qfis, parameters });
        }
        (!entries.is_empty()).then_some(entries)
    }

    /// Returns the entries, or an empty list if a length or a count is wrong.
    pub fn entries(&self) -> Vec<N3QaiEntry> {
        self.try_entries().unwrap_or_default()
    }

    /// Creates the IE from entries. It returns an error for one that a sender
    /// may not send.
    pub fn from_entries(entries: &[N3QaiEntry]) -> core::result::Result<Self, ValueError> {
        counted("n3qai", entries.len(), 1, usize::MAX)?;
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            counted("qfis", entry.qfis.len(), 1, 255).map_err(at)?;
            counted("parameters", entry.parameters.len(), 1, 255).map_err(at)?;
            value.push(entry.qfis.len() as u8);
            for &qfi in &entry.qfis {
                value.push(within("qfi", qfi, 1, 63).map_err(at)?);
            }
            value.push(entry.parameters.len() as u8);
            let mut seen = Vec::new();
            for parameter in &entry.parameters {
                let identifier = parameter.identifier.as_u8();
                if seen.contains(&identifier) {
                    return Err(at(ValueError::repeated("parameter-identifier", identifier)));
                }
                if !parameter.sender_is_valid() {
                    let rule = "contents that the type of the parameter allows";
                    return Err(at(ValueError::combination("parameters", rule)));
                }
                seen.push(identifier);
                value.push(identifier);
                value.push(parameter.contents.len() as u8);
                value.extend_from_slice(&parameter.contents);
            }
        }
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "complete entries, each with QFIs and different parameters";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        self.try_entries().is_some_and(|entries| {
            Self::from_entries(&entries).is_ok_and(|rebuilt| rebuilt.value == self.value)
        })
    }
}

// ── 9.11.4.41 Non-3GPP device information ──────────────────────────────────

/// The IPv4 address of a device behind the UE, in an IPv4v6 PDU session.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Non3GppIpv4AddressInformation {
    /// The IE says that no IPv4 address applies.
    NotApplicable,
    /// An IPv4 address.
    Address([u8; 4]),
    /// The IPv4 address of the PDU session applies.
    PduSessionAddressApplies,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum Non3GppIpv4AddressInformation {
        NotApplicable,
        Address([u8; 4]),
        PduSessionAddressApplies,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(Non3GppIpv4AddressInformation);

/// The IPv6 address or prefix of a device behind the UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Non3GppIpv6AddressInformation {
    /// An IPv6 address.
    Address([u8; 16]),
    /// An IPv6 prefix.
    Prefix {
        /// The prefix, in the first bits of the address.
        address: [u8; 16],
        /// The length of the prefix in bits.
        prefix_length: u8,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum Non3GppIpv6AddressInformation { Address([u8; 16]), Prefix { address, prefix_length } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(Non3GppIpv6AddressInformation);

/// How the packets of a device behind the UE are recognized (§9.11.4.41).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Non3GppDeviceConnectionInformation {
    /// In an IPv4 PDU session.
    Ipv4 {
        /// The IPv4 address. Without it, the device uses the address of the PDU
        /// session.
        ipv4_address: Option<[u8; 4]>,
        /// The ports, for IPv4.
        ipv4_port_ranges: Vec<PortRange>,
    },
    /// In an IPv6 PDU session.
    Ipv6 {
        /// The IPv6 address or prefix.
        ipv6: Non3GppIpv6AddressInformation,
        /// The ports, for IPv6.
        ipv6_port_ranges: Vec<PortRange>,
    },
    /// In an IPv4v6 PDU session.
    Ipv4v6 {
        /// The IPv4 address.
        ipv4: Non3GppIpv4AddressInformation,
        /// The ports, for IPv4.
        ipv4_port_ranges: Vec<PortRange>,
        /// The IPv6 address or prefix.
        ipv6: Option<Non3GppIpv6AddressInformation>,
        /// The ports, for IPv6.
        ipv6_port_ranges: Vec<PortRange>,
    },
    /// In an Ethernet PDU session.
    Ethernet {
        /// The MAC address.
        mac_address: [u8; 6],
        /// The VLAN identifier, 0 to 4095, as V20.1.0 encodes it (§9.11.4.41).
        /// V19.8.0 has a VLAN tag of 16 bits instead.
        vlan_tag_id: Option<u16>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum Non3GppDeviceConnectionInformation { Ipv4 { ipv4_address, ipv4_port_ranges }, Ipv6 { ipv6, ipv6_port_ranges }, Ipv4v6 { ipv4, ipv4_port_ranges, ipv6, ipv6_port_ranges }, Ethernet { mac_address, vlan_tag_id } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(Non3GppDeviceConnectionInformation);

/// A device behind the UE that has no 3GPP access of its own (§9.11.4.41).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Non3GppDeviceInformationEntry {
    /// The identifier of the device.
    pub device_identifier: Vec<u8>,
    /// How its packets are recognized.
    pub connection_information: Option<Non3GppDeviceConnectionInformation>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct Non3GppDeviceInformationEntry { device_identifier, connection_information });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(Non3GppDeviceInformationEntry);

impl Non3GppDeviceInformationEntry {
    /// Creates the value from its members.
    pub fn new(
        device_identifier: Vec<u8>,
        connection_information: Option<Non3GppDeviceConnectionInformation>,
    ) -> Self {
        Self {
            device_identifier,
            connection_information,
        }
    }
}

impl Non3GppDeviceInformationEntry {
    /// Creates an entry without connection information. It suspends the QoS
    /// differentiation of the device (§9.11.4.41).
    pub fn without_connection_information(device_identifier: Vec<u8>) -> Self {
        Self {
            device_identifier,
            connection_information: None,
        }
    }

    /// Returns whether this entry has connection information.
    pub fn has_connection_information(&self) -> bool {
        self.connection_information.is_some()
    }

    /// Returns whether this entry suspends the QoS differentiation of the
    /// device: it has no connection information.
    pub fn is_qos_differentiation_suspended(&self) -> bool {
        self.connection_information.is_none()
    }
}

impl Non3GppDeviceInformation<'_> {
    /// Returns the type of the PDU session, or `None` for one that the IE is
    /// not for.
    pub fn pdu_session_type(&self) -> Option<PduSessionTypeValue> {
        match self.value.first().copied().unwrap_or(0) & 0x07 {
            0x01 => Some(PduSessionTypeValue::Ipv4),
            0x02 => Some(PduSessionTypeValue::Ipv6),
            0x03 => Some(PduSessionTypeValue::Ipv4v6),
            0x05 => Some(PduSessionTypeValue::Ethernet),
            _ => None,
        }
    }

    /// Returns the entries before the first malformed one.
    pub fn entries(&self) -> Vec<Non3GppDeviceInformationEntry> {
        let Some(session_type) = self.pdu_session_type() else {
            return Vec::new();
        };
        let data = &self.value;
        let mut entries = Vec::new();
        let mut pos = 1usize;
        while pos + 2 <= data.len() {
            let entry_len = data[pos] as usize;
            pos += 1;
            if entry_len == 0 || pos + entry_len > data.len() {
                break;
            }
            let entry_end = pos + entry_len;
            if data[pos] & 0xC0 != 0 {
                break;
            }
            let identifier_len = (data[pos] & 0x3F) as usize;
            pos += 1;
            if pos + identifier_len > entry_end {
                break;
            }
            let device_identifier = data[pos..pos + identifier_len].to_vec();
            pos += identifier_len;
            let connection_information = if pos == entry_end {
                None
            } else {
                let parsed = parse_non_3gpp_device_connection_information(
                    session_type,
                    &data[pos..entry_end],
                );
                if parsed.is_none() {
                    break;
                }
                parsed
            };
            pos = entry_end;
            entries.push(Non3GppDeviceInformationEntry {
                device_identifier,
                connection_information,
            });
        }
        entries
    }

    /// Creates the IE from entries for a PDU session of the type
    /// `session_type`.
    pub fn from_entries(
        session_type: PduSessionTypeValue,
        entries: &[Non3GppDeviceInformationEntry],
    ) -> core::result::Result<Self, ValueError> {
        if !matches!(
            session_type,
            PduSessionTypeValue::Ipv4
                | PduSessionTypeValue::Ipv6
                | PduSessionTypeValue::Ipv4v6
                | PduSessionTypeValue::Ethernet
        ) {
            let rule = "IPv4, IPv6, IPv4v6 or Ethernet";
            return Err(ValueError::combination("pdu-session-type", rule));
        }
        let mut value = vec![u8::from(session_type)];
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let octets = entry.device_identifier.len();
            sized("device-identifier", "octets", octets, 0, 0x3F).map_err(at)?;
            let mut body = Vec::new();
            body.push(octets as u8);
            body.extend_from_slice(&entry.device_identifier);
            if let Some(connection_information) = &entry.connection_information {
                let information = encode_non_3gpp_device_connection_information(
                    session_type,
                    connection_information,
                );
                let rule = "the information of the PDU session type, with a VLAN ID of 12 bits";
                let refused = at(ValueError::combination("connection-information", rule));
                body.extend_from_slice(&information.ok_or(refused)?);
            }
            sized("non-3gpp-device", "octets", body.len(), 0, 255).map_err(at)?;
            value.push(body.len() as u8);
            value.extend_from_slice(&body);
        }
        Ok(Self::new(value))
    }

    /// Returns an error if a sender may not send this value (§9.11.4.41).
    pub fn validate_strict(&self) -> Result<()> {
        let Some(first) = self.value.first().copied() else {
            return Err(Error::DecodingError(
                "invalid non-3GPP device information: expected at least 1 octet, found none".into(),
            ));
        };
        if first & !0x07 != 0 {
            return Err(Error::DecodingError(
                "invalid non-3GPP device information: expected spare bits of zero beside the PDU \
                 session type"
                    .into(),
            ));
        }
        let session_type = self.pdu_session_type().ok_or_else(|| {
            Error::DecodingError(
                "invalid non-3GPP device information: expected the PDU session type IPv4, IPv6, \
                 IPv4v6 or Ethernet"
                    .into(),
            )
        })?;

        let data = &self.value;
        let mut pos = 1usize;
        while pos < data.len() {
            let Some(entry_len) = data.get(pos).copied() else {
                return Err(Error::BufferTooShort);
            };
            let entry_len = entry_len as usize;
            pos += 1;
            if entry_len == 0 || pos + entry_len > data.len() {
                return Err(Error::DecodingError(
                    "invalid non-3GPP device information: expected an entry of its stated length"
                        .into(),
                ));
            }
            let entry_end = pos + entry_len;
            let header = data[pos];
            if header & 0xC0 != 0 {
                return Err(Error::DecodingError(
                    "invalid non-3GPP device information: expected spare bits of zero in the \
                     header of an entry"
                        .into(),
                ));
            }
            let identifier_len = (header & 0x3F) as usize;
            pos += 1;
            if pos + identifier_len > entry_end {
                return Err(Error::BufferTooShort);
            }
            pos += identifier_len;
            if pos < entry_end {
                let connection_data = &data[pos..entry_end];
                if !non_3gpp_device_connection_flags_spare_bits_are_zero(
                    session_type,
                    connection_data,
                ) {
                    return Err(Error::DecodingError(
                        "invalid non-3GPP device information: expected spare bits of zero in the \
                         connection flags"
                            .into(),
                    ));
                }
                parse_non_3gpp_device_connection_information(session_type, connection_data)
                    .ok_or_else(|| {
                        Error::DecodingError(
                            "invalid non-3GPP device information: expected connection \
                             information of the PDU session type"
                                .into(),
                        )
                    })?;
            }
            pos = entry_end;
        }
        Ok(())
    }
}

fn parse_port_ranges(data: &[u8], count: usize) -> Option<(Vec<PortRange>, usize)> {
    if count.checked_mul(4)? > data.len() {
        return None;
    }
    let mut port_ranges = Vec::with_capacity(count);
    let mut pos = 0usize;
    for _ in 0..count {
        let low = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
        pos += 2;
        let high = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
        pos += 2;
        port_ranges.push(PortRange { low, high });
    }
    Some((port_ranges, pos))
}

fn encode_port_ranges(port_ranges: &[PortRange]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    out.push(port_ranges.len().try_into().ok()?);
    for port_range in port_ranges {
        out.extend_from_slice(&port_range.low.to_be_bytes());
        out.extend_from_slice(&port_range.high.to_be_bytes());
    }
    Some(out)
}

fn parse_non_3gpp_device_connection_information(
    session_type: PduSessionTypeValue,
    data: &[u8],
) -> Option<Non3GppDeviceConnectionInformation> {
    let flags = *data.first()?;
    let mut pos = 1usize;
    let parsed = match session_type {
        PduSessionTypeValue::Ipv4 => {
            let ipv4_address = if flags & 0x01 != 0 {
                let address = copy_array::<4>(&data[pos..])?;
                pos += 4;
                Some(address)
            } else {
                None
            };
            let ipv4_port_ranges = if flags & 0x02 != 0 {
                let range_count = *data.get(pos)? as usize;
                pos += 1;
                let (port_ranges, consumed) = parse_port_ranges(&data[pos..], range_count)?;
                pos += consumed;
                port_ranges
            } else {
                Vec::new()
            };
            Non3GppDeviceConnectionInformation::Ipv4 {
                ipv4_address,
                ipv4_port_ranges,
            }
        }
        PduSessionTypeValue::Ipv6 => {
            let ipv6 = if flags & 0x01 != 0 {
                let address = copy_array::<16>(&data[pos..])?;
                pos += 16;
                let prefix_length = *data.get(pos)?;
                pos += 1;
                Non3GppIpv6AddressInformation::Prefix {
                    address,
                    prefix_length,
                }
            } else {
                let address = copy_array::<16>(&data[pos..])?;
                pos += 16;
                Non3GppIpv6AddressInformation::Address(address)
            };
            let ipv6_port_ranges = if flags & 0x02 != 0 {
                let range_count = *data.get(pos)? as usize;
                pos += 1;
                let (port_ranges, consumed) = parse_port_ranges(&data[pos..], range_count)?;
                pos += consumed;
                port_ranges
            } else {
                Vec::new()
            };
            Non3GppDeviceConnectionInformation::Ipv6 {
                ipv6,
                ipv6_port_ranges,
            }
        }
        PduSessionTypeValue::Ipv4v6 => {
            let ipv4 = match flags & 0x03 {
                0x00 => Non3GppIpv4AddressInformation::NotApplicable,
                0x01 => {
                    let address = copy_array::<4>(&data[pos..])?;
                    pos += 4;
                    Non3GppIpv4AddressInformation::Address(address)
                }
                0x02 => Non3GppIpv4AddressInformation::PduSessionAddressApplies,
                _ => return None,
            };
            let ipv4_port_ranges = if flags & 0x04 != 0 {
                let range_count = *data.get(pos)? as usize;
                pos += 1;
                let (port_ranges, consumed) = parse_port_ranges(&data[pos..], range_count)?;
                pos += consumed;
                port_ranges
            } else {
                Vec::new()
            };
            let ipv6 = match (flags >> 3) & 0x03 {
                0x00 => None,
                0x01 => {
                    let address = copy_array::<16>(&data[pos..])?;
                    pos += 16;
                    Some(Non3GppIpv6AddressInformation::Address(address))
                }
                0x02 => {
                    let address = copy_array::<16>(&data[pos..])?;
                    pos += 16;
                    let prefix_length = *data.get(pos)?;
                    pos += 1;
                    Some(Non3GppIpv6AddressInformation::Prefix {
                        address,
                        prefix_length,
                    })
                }
                _ => return None,
            };
            let ipv6_port_ranges = if flags & 0x20 != 0 {
                let range_count = *data.get(pos)? as usize;
                pos += 1;
                let (port_ranges, consumed) = parse_port_ranges(&data[pos..], range_count)?;
                pos += consumed;
                port_ranges
            } else {
                Vec::new()
            };
            Non3GppDeviceConnectionInformation::Ipv4v6 {
                ipv4,
                ipv4_port_ranges,
                ipv6,
                ipv6_port_ranges,
            }
        }
        PduSessionTypeValue::Ethernet => {
            let mac_address = copy_array::<6>(&data[pos..])?;
            pos += 6;
            let vlan_tag_id = if flags & 0x01 != 0 {
                let vlan_tag_id = u16::from_be_bytes(copy_array::<2>(&data[pos..])?);
                pos += 2;
                Some(vlan_tag_id >> 4)
            } else {
                None
            };
            Non3GppDeviceConnectionInformation::Ethernet {
                mac_address,
                vlan_tag_id,
            }
        }
        _ => return None,
    };
    (pos == data.len()).then_some(parsed)
}

fn non_3gpp_device_connection_flags_spare_bits_are_zero(
    session_type: PduSessionTypeValue,
    data: &[u8],
) -> bool {
    let Some(flags) = data.first().copied() else {
        return false;
    };
    match session_type {
        PduSessionTypeValue::Ipv4 | PduSessionTypeValue::Ipv6 => flags & !0x03 == 0,
        PduSessionTypeValue::Ipv4v6 => flags & !0x3F == 0,
        PduSessionTypeValue::Ethernet => {
            flags & !0x01 == 0
                && (flags & 0x01 == 0 || data.get(8).is_some_and(|octet| octet & 0x0f == 0))
        }
        PduSessionTypeValue::Unstructured | PduSessionTypeValue::Other(_) => false,
    }
}

fn encode_non_3gpp_device_connection_information(
    session_type: PduSessionTypeValue,
    connection_information: &Non3GppDeviceConnectionInformation,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match (session_type, connection_information) {
        (
            PduSessionTypeValue::Ipv4,
            Non3GppDeviceConnectionInformation::Ipv4 {
                ipv4_address,
                ipv4_port_ranges,
            },
        ) => {
            let mut flags = 0u8;
            if ipv4_address.is_some() {
                flags |= 0x01;
            }
            if !ipv4_port_ranges.is_empty() {
                flags |= 0x02;
            }
            out.push(flags);
            if let Some(ipv4_address) = ipv4_address {
                out.extend_from_slice(ipv4_address);
            }
            if !ipv4_port_ranges.is_empty() {
                out.extend_from_slice(&encode_port_ranges(ipv4_port_ranges)?);
            }
        }
        (
            PduSessionTypeValue::Ipv6,
            Non3GppDeviceConnectionInformation::Ipv6 {
                ipv6,
                ipv6_port_ranges,
            },
        ) => {
            let mut flags = 0u8;
            if matches!(ipv6, Non3GppIpv6AddressInformation::Prefix { .. }) {
                flags |= 0x01;
            }
            if !ipv6_port_ranges.is_empty() {
                flags |= 0x02;
            }
            out.push(flags);
            match ipv6 {
                Non3GppIpv6AddressInformation::Address(address) => out.extend_from_slice(address),
                Non3GppIpv6AddressInformation::Prefix {
                    address,
                    prefix_length,
                } => {
                    out.extend_from_slice(address);
                    out.push(*prefix_length);
                }
            }
            if !ipv6_port_ranges.is_empty() {
                out.extend_from_slice(&encode_port_ranges(ipv6_port_ranges)?);
            }
        }
        (
            PduSessionTypeValue::Ipv4v6,
            Non3GppDeviceConnectionInformation::Ipv4v6 {
                ipv4,
                ipv4_port_ranges,
                ipv6,
                ipv6_port_ranges,
            },
        ) => {
            let mut flags = match ipv4 {
                Non3GppIpv4AddressInformation::NotApplicable => 0x00,
                Non3GppIpv4AddressInformation::Address(_) => 0x01,
                Non3GppIpv4AddressInformation::PduSessionAddressApplies => 0x02,
            };
            if !ipv4_port_ranges.is_empty() {
                flags |= 0x04;
            }
            flags |= match ipv6 {
                None => 0x00,
                Some(Non3GppIpv6AddressInformation::Address(_)) => 0x08,
                Some(Non3GppIpv6AddressInformation::Prefix { .. }) => 0x10,
            };
            if !ipv6_port_ranges.is_empty() {
                flags |= 0x20;
            }
            out.push(flags);
            if let Non3GppIpv4AddressInformation::Address(address) = ipv4 {
                out.extend_from_slice(address);
            }
            if !ipv4_port_ranges.is_empty() {
                out.extend_from_slice(&encode_port_ranges(ipv4_port_ranges)?);
            }
            if let Some(ipv6) = ipv6 {
                match ipv6 {
                    Non3GppIpv6AddressInformation::Address(address) => {
                        out.extend_from_slice(address);
                    }
                    Non3GppIpv6AddressInformation::Prefix {
                        address,
                        prefix_length,
                    } => {
                        out.extend_from_slice(address);
                        out.push(*prefix_length);
                    }
                }
            }
            if !ipv6_port_ranges.is_empty() {
                out.extend_from_slice(&encode_port_ranges(ipv6_port_ranges)?);
            }
        }
        (
            PduSessionTypeValue::Ethernet,
            Non3GppDeviceConnectionInformation::Ethernet {
                mac_address,
                vlan_tag_id,
            },
        ) => {
            out.push(if vlan_tag_id.is_some() { 0x01 } else { 0x00 });
            out.extend_from_slice(mac_address);
            if let Some(vlan_tag_id) = vlan_tag_id {
                if *vlan_tag_id > 0x0fff {
                    return None;
                }
                out.extend_from_slice(&(vlan_tag_id << 4).to_be_bytes());
            }
        }
        _ => return None,
    }
    Some(out)
}

// ── 9.11.4.29 Remote UE context list ───────────────────────────────────────

/// The form of the identifier of a remote UE (§9.11.4.29).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteUeIdFormat {
    /// A network access identifier (NAI).
    Nai,
    /// A string of 64 bits.
    BitString64,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum RemoteUeIdFormat {
        Nai,
        BitString64,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RemoteUeIdFormat);

impl RemoteUeIdFormat {
    /// Returns the form that a bit says.
    pub fn from_bit(value: bool) -> Self {
        if value { Self::BitString64 } else { Self::Nai }
    }

    /// Returns the bit.
    pub fn bit(self) -> u8 {
        match self {
            Self::Nai => 0x00,
            Self::BitString64 => 0x08,
        }
    }
}

/// The type of the identifier of a remote UE (§9.11.4.29).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteUeIdType {
    /// The identifier of a UP-PRUK, the key of a remote UE over the user plane.
    UpPrukId,
    /// The identifier of a CP-PRUK, the key of a remote UE over the control
    /// plane.
    CpPrukId,
    /// An IMEI.
    Imei,
    /// An IMEISV.
    Imeisv,
    /// A type that this version of the crate does not know.
    Unknown(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum RemoteUeIdType {
        UpPrukId,
        CpPrukId,
        Imei,
        Imeisv,
        Unknown(u8),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RemoteUeIdType);

impl RemoteUeIdType {
    /// Returns the name of a code.
    pub fn from_u8(value: u8) -> Self {
        match value & 0x07 {
            0x01 => Self::UpPrukId,
            0x02 => Self::CpPrukId,
            0x03 => Self::Imei,
            0x04 => Self::Imeisv,
            other => Self::Unknown(other),
        }
    }

    /// Returns the code.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::UpPrukId => 0x01,
            Self::CpPrukId => 0x02,
            Self::Imei => 0x03,
            Self::Imeisv => 0x04,
            Self::Unknown(value) => value & 0x07,
        }
    }
}

/// The identifier of a remote UE (§9.11.4.29).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteUeIdentifier {
    /// The identifier of a UP-PRUK, the key of a remote UE over the user plane.
    UpPrukId {
        /// The form of the identifier.
        format: RemoteUeIdFormat,
        /// The octets of the identifier.
        value: Vec<u8>,
    },
    /// The identifier of a CP-PRUK, the key of a remote UE over the control
    /// plane.
    CpPrukId {
        /// The form of the identifier.
        format: RemoteUeIdFormat,
        /// The octets of the identifier.
        value: Vec<u8>,
    },
    /// An IMEI.
    Imei {
        /// The octets of the identifier.
        value: Vec<u8>,
    },
    /// An IMEISV.
    Imeisv {
        /// The octets of the identifier.
        value: Vec<u8>,
    },
    /// An identifier of a type that this version of the crate does not know.
    Unknown {
        /// The code of the type.
        id_type_raw: u8,
        /// The form of the identifier.
        format: RemoteUeIdFormat,
        /// The octets of the identifier.
        value: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum RemoteUeIdentifier { UpPrukId { format, value }, CpPrukId { format, value }, Imei { value }, Imeisv { value }, Unknown { id_type_raw, format, value } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RemoteUeIdentifier);

/// The addresses and ports that a remote UE uses (§9.11.4.29).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteUeProtocolInformation {
    /// No IP information.
    NoIpInfo,
    /// An IPv4 address.
    Ipv4 {
        /// The address.
        address: [u8; 4],
        /// The UDP ports.
        udp_port_range: Option<PortRange>,
        /// The TCP ports.
        tcp_port_range: Option<PortRange>,
    },
    /// An IPv6 prefix.
    Ipv6 {
        /// The prefix of 64 bits.
        prefix: [u8; 8],
    },
    /// Unstructured data.
    Unstructured,
    /// An Ethernet address.
    Ethernet {
        /// The MAC address.
        mac_address: [u8; 6],
    },
    /// A protocol that this version of the crate does not know.
    Unknown {
        /// The code of the protocol.
        protocol_raw: u8,
        /// Whether the octets have UDP ports.
        udp_port_range_present: bool,
        /// Whether the octets have TCP ports.
        tcp_port_range_present: bool,
        /// The octets of the address and the ports.
        address_information: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum RemoteUeProtocolInformation { NoIpInfo, Ipv4 { address, udp_port_range, tcp_port_range }, Ipv6 { prefix }, Unstructured, Ethernet { mac_address }, Unknown { protocol_raw, udp_port_range_present, tcp_port_range_present, address_information } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RemoteUeProtocolInformation);

/// A remote UE that a relay UE connects (§9.11.4.29).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteUeContext {
    /// The identifier of the remote UE.
    pub remote_ue_identifier: RemoteUeIdentifier,
    /// The addresses and ports that it uses.
    pub protocol_information: RemoteUeProtocolInformation,
    /// The HPLMN of the remote UE.
    pub hplmn_id: Option<Plmn>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct RemoteUeContext { remote_ue_identifier, protocol_information, hplmn_id as plmn_option });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RemoteUeContext);

impl RemoteUeContext {
    /// Creates the value from its members.
    pub fn new(
        remote_ue_identifier: RemoteUeIdentifier,
        protocol_information: RemoteUeProtocolInformation,
        hplmn_id: Option<Plmn>,
    ) -> Self {
        Self {
            remote_ue_identifier,
            protocol_information,
            hplmn_id,
        }
    }
}

impl RemoteUeContextList<'_> {
    /// Returns the remote UEs, or `None` if one is malformed.
    pub fn contexts(&self) -> Option<Vec<RemoteUeContext>> {
        let data = &self.value;
        let &context_count = data.first()?;
        let mut contexts = Vec::with_capacity(context_count as usize);
        let mut pos = 1usize;
        for _ in 0..context_count {
            if pos + 2 > data.len() {
                return None;
            }
            let context_len = data[pos] as usize;
            pos += 1;
            if context_len == 0 || pos + context_len > data.len() {
                return None;
            }
            let context_end = pos + context_len;
            let id_type_octet = data[pos];
            pos += 1;
            let id_type = RemoteUeIdType::from_u8(id_type_octet & 0x07);
            let id_format = RemoteUeIdFormat::from_bit(id_type_octet & 0x08 != 0);
            let &id_len = data.get(pos)?;
            let id_len = id_len as usize;
            pos += 1;
            if pos + id_len > context_end {
                return None;
            }
            let id_value = data[pos..pos + id_len].to_vec();
            pos += id_len;

            let &protocol_octet = data.get(pos)?;
            pos += 1;
            let protocol_raw = protocol_octet & 0x07;
            let tcp_port_range_present = protocol_octet & 0x08 != 0;
            let udp_port_range_present = protocol_octet & 0x10 != 0;

            let hplmn_expected = matches!(
                (&id_type, id_format),
                (
                    RemoteUeIdType::UpPrukId | RemoteUeIdType::CpPrukId,
                    RemoteUeIdFormat::BitString64
                )
            );
            let hplmn_len = if hplmn_expected { 3 } else { 0 };
            if context_end < pos + hplmn_len {
                return None;
            }
            let address_end = context_end - hplmn_len;
            let address_information = &data[pos..address_end];
            let protocol_information = match protocol_raw {
                0x00 => {
                    if !address_information.is_empty() {
                        return None;
                    }
                    RemoteUeProtocolInformation::NoIpInfo
                }
                0x01 => {
                    let mut address_pos = 0usize;
                    let address = copy_array::<4>(&address_information[address_pos..])?;
                    address_pos += 4;
                    let udp_port_range = if udp_port_range_present {
                        let low_bytes = copy_array::<2>(&address_information[address_pos..])?;
                        let low = u16::from_be_bytes(low_bytes);
                        address_pos += 2;
                        let high_bytes = copy_array::<2>(&address_information[address_pos..])?;
                        let high = u16::from_be_bytes(high_bytes);
                        address_pos += 2;
                        Some(PortRange { low, high })
                    } else {
                        None
                    };
                    let tcp_port_range = if tcp_port_range_present {
                        let low_bytes = copy_array::<2>(&address_information[address_pos..])?;
                        let low = u16::from_be_bytes(low_bytes);
                        address_pos += 2;
                        let high_bytes = copy_array::<2>(&address_information[address_pos..])?;
                        let high = u16::from_be_bytes(high_bytes);
                        address_pos += 2;
                        Some(PortRange { low, high })
                    } else {
                        None
                    };
                    if address_pos != address_information.len() {
                        return None;
                    }
                    RemoteUeProtocolInformation::Ipv4 {
                        address,
                        udp_port_range,
                        tcp_port_range,
                    }
                }
                0x02 => {
                    if address_information.len() != 8 {
                        return None;
                    }
                    let prefix = copy_array::<8>(address_information)?;
                    RemoteUeProtocolInformation::Ipv6 { prefix }
                }
                0x04 => {
                    if !address_information.is_empty() {
                        return None;
                    }
                    RemoteUeProtocolInformation::Unstructured
                }
                0x05 => {
                    if address_information.len() != 6 {
                        return None;
                    }
                    let mac_address = copy_array::<6>(address_information)?;
                    RemoteUeProtocolInformation::Ethernet { mac_address }
                }
                _ => RemoteUeProtocolInformation::Unknown {
                    protocol_raw,
                    udp_port_range_present,
                    tcp_port_range_present,
                    address_information: address_information.to_vec(),
                },
            };
            pos = address_end;

            let hplmn_id = if hplmn_expected {
                let hplmn = crate::common::plmn_at(&data[pos..pos + 3])?;
                pos += 3;
                Some(hplmn)
            } else {
                None
            };

            let remote_ue_identifier = match id_type {
                RemoteUeIdType::UpPrukId => RemoteUeIdentifier::UpPrukId {
                    format: id_format,
                    value: id_value,
                },
                RemoteUeIdType::CpPrukId => RemoteUeIdentifier::CpPrukId {
                    format: id_format,
                    value: id_value,
                },
                RemoteUeIdType::Imei => RemoteUeIdentifier::Imei { value: id_value },
                RemoteUeIdType::Imeisv => RemoteUeIdentifier::Imeisv { value: id_value },
                RemoteUeIdType::Unknown(raw) => RemoteUeIdentifier::Unknown {
                    id_type_raw: raw,
                    format: id_format,
                    value: id_value,
                },
            };

            contexts.push(RemoteUeContext {
                remote_ue_identifier,
                protocol_information,
                hplmn_id,
            });
        }
        Some(contexts)
    }

    /// Creates the IE from remote UEs.
    pub fn from_contexts(contexts: &[RemoteUeContext]) -> core::result::Result<Self, ValueError> {
        counted("remote-ue-contexts", contexts.len(), 0, 255)?;
        let mut value = Vec::new();
        value.push(contexts.len() as u8);
        for (at, context) in contexts.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let (id_type, id_format, id_value) = match &context.remote_ue_identifier {
                RemoteUeIdentifier::UpPrukId { format, value } => {
                    (RemoteUeIdType::UpPrukId, *format, value)
                }
                RemoteUeIdentifier::CpPrukId { format, value } => {
                    (RemoteUeIdType::CpPrukId, *format, value)
                }
                RemoteUeIdentifier::Imei { value } => {
                    (RemoteUeIdType::Imei, RemoteUeIdFormat::Nai, value)
                }
                RemoteUeIdentifier::Imeisv { value } => {
                    (RemoteUeIdType::Imeisv, RemoteUeIdFormat::Nai, value)
                }
                RemoteUeIdentifier::Unknown {
                    id_type_raw,
                    format,
                    value,
                } => (RemoteUeIdType::Unknown(*id_type_raw), *format, value),
            };
            // The HPLMN ID is there for a PRUK ID of the 64-bit string format,
            // and only for one (Table 9.11.4.29.2).
            let hplmn_expected = matches!(
                (&id_type, id_format),
                (
                    RemoteUeIdType::UpPrukId | RemoteUeIdType::CpPrukId,
                    RemoteUeIdFormat::BitString64
                )
            );
            if context.hplmn_id.is_some() != hplmn_expected {
                let rule = "an HPLMN ID for a PRUK ID in the 64-bit string format, and none for \
                            another identity";
                return Err(at(ValueError::combination("hplmn-id", rule)));
            }
            let mut body = Vec::new();
            body.push(id_type.as_u8() | id_format.bit());
            sized("remote-ue-id", "octets", id_value.len(), 0, 255).map_err(at)?;
            body.push(id_value.len() as u8);
            body.extend_from_slice(id_value);

            let protocol_octet_pos = body.len();
            body.push(0);
            match &context.protocol_information {
                RemoteUeProtocolInformation::NoIpInfo => {}
                RemoteUeProtocolInformation::Ipv4 {
                    address,
                    udp_port_range,
                    tcp_port_range,
                } => {
                    body[protocol_octet_pos] = 0x01
                        | if tcp_port_range.is_some() { 0x08 } else { 0 }
                        | if udp_port_range.is_some() { 0x10 } else { 0 };
                    body.extend_from_slice(address);
                    if let Some(port_range) = udp_port_range {
                        body.extend_from_slice(&port_range.low.to_be_bytes());
                        body.extend_from_slice(&port_range.high.to_be_bytes());
                    }
                    if let Some(port_range) = tcp_port_range {
                        body.extend_from_slice(&port_range.low.to_be_bytes());
                        body.extend_from_slice(&port_range.high.to_be_bytes());
                    }
                }
                RemoteUeProtocolInformation::Ipv6 { prefix } => {
                    body[protocol_octet_pos] = 0x02;
                    body.extend_from_slice(prefix);
                }
                RemoteUeProtocolInformation::Unstructured => {
                    body[protocol_octet_pos] = 0x04;
                }
                RemoteUeProtocolInformation::Ethernet { mac_address } => {
                    body[protocol_octet_pos] = 0x05;
                    body.extend_from_slice(mac_address);
                }
                RemoteUeProtocolInformation::Unknown {
                    protocol_raw,
                    udp_port_range_present,
                    tcp_port_range_present,
                    address_information,
                } => {
                    body[protocol_octet_pos] = (protocol_raw & 0x07)
                        | if *tcp_port_range_present { 0x08 } else { 0 }
                        | if *udp_port_range_present { 0x10 } else { 0 };
                    body.extend_from_slice(address_information);
                }
            }

            if let Some(hplmn_id) = context.hplmn_id {
                body.extend_from_slice(&hplmn_id.to_nas_octets());
            }
            sized("remote-ue-context", "octets", body.len(), 0, 255).map_err(at)?;
            value.push(body.len() as u8);
            value.extend_from_slice(&body);
        }
        Ok(Self::new(value))
    }
}

// ── 9.11.4.37 Non-3GPP delay budget ────────────────────────────────────────

/// The delay budget of some packets over the network behind the UE
/// (§9.11.4.37).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Non3GppDelayBudgetEntry {
    /// The delay budget, in units of 0.5 ms.
    pub delay_budget: u16,
    /// The QoS flows that it is for.
    pub qfis: Vec<u8>,
    /// The packet filters that it is for.
    pub packet_filters: Vec<QosPacketFilter>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct Non3GppDelayBudgetEntry { delay_budget, qfis, packet_filters });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(Non3GppDelayBudgetEntry);

impl Non3GppDelayBudgetEntry {
    /// Creates the value from its members.
    pub fn new(delay_budget: u16, qfis: Vec<u8>, packet_filters: Vec<QosPacketFilter>) -> Self {
        Self {
            delay_budget,
            qfis,
            packet_filters,
        }
    }
}

impl Non3GppDelayBudget<'_> {
    /// Returns the entries, or an empty list if one is malformed.
    pub fn entries(&self) -> Vec<Non3GppDelayBudgetEntry> {
        parse_non_3gpp_delay_budget_entries(&self.value).unwrap_or_default()
    }

    /// Creates the IE from entries.
    pub fn from_entries(
        entries: &[Non3GppDelayBudgetEntry],
    ) -> core::result::Result<Self, ValueError> {
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            value.extend_from_slice(&entry.delay_budget.to_be_bytes());
            let mut flags = 0u8;
            if !entry.packet_filters.is_empty() {
                flags |= 0x01;
            }
            if !entry.qfis.is_empty() {
                flags |= 0x02;
            }
            value.push(flags);
            if !entry.qfis.is_empty() {
                counted("qfis", entry.qfis.len(), 0, 255).map_err(at)?;
                value.push(entry.qfis.len() as u8);
                for &qfi in &entry.qfis {
                    value.push(within("qfi", qfi, 1, 63).map_err(at)?);
                }
            }
            if !entry.packet_filters.is_empty() {
                let filters = encode_qos_match_packet_filters(&entry.packet_filters);
                let rule = "a direction, an identifier up to 15, and components with the widths \
                            of TS 24.501 Table 9.11.4.13.1";
                let refused = at(ValueError::combination("packet-filters", rule));
                value.extend_from_slice(&filters.ok_or(refused)?);
            }
        }
        Ok(Self::new(value))
    }
}

fn parse_non_3gpp_delay_budget_entries(data: &[u8]) -> Option<Vec<Non3GppDelayBudgetEntry>> {
    /// Delay budget, PFPI, QFIs, and the offset after them.
    fn header(data: &[u8], offset: usize) -> Option<(u16, bool, Vec<u8>, usize)> {
        if offset + 3 > data.len() {
            return None;
        }
        let delay_budget = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let flags = data[offset + 2];
        let packet_filter_present = flags & 0x01 != 0;
        let qfi_present = flags & 0x02 != 0;
        let mut pos = offset + 3;

        let mut qfis = Vec::new();
        if qfi_present {
            let qfi_count = *data.get(pos)? as usize;
            pos += 1;
            if pos + qfi_count > data.len() {
                return None;
            }
            for &qfi in &data[pos..pos + qfi_count] {
                if (1..=63).contains(&qfi) {
                    qfis.push(qfi);
                }
            }
            pos += qfi_count;
        }
        Some((delay_budget, packet_filter_present, qfis, pos))
    }

    // A packet filter list has no count or length (Figure 9.11.4.37.2), so
    // it ends at the first packet filter after which the rest of the IE
    // parses as entries. Compute from the end which suffixes parse, so the
    // search is linear: `entries_parse[p]` for zero or more entries from
    // offset p, `filters_then_entries_parse[p]` for one or more packet
    // filters followed by such entries.
    let length = data.len();
    let mut entries_parse = vec![false; length + 1];
    let mut filters_then_entries_parse = vec![false; length + 1];
    entries_parse[length] = true;
    for offset in (0..length).rev() {
        filters_then_entries_parse[offset] = parse_single_qos_match_packet_filter(&data[offset..])
            .is_some_and(|(_, consumed)| {
                entries_parse[offset + consumed] || filters_then_entries_parse[offset + consumed]
            });
        entries_parse[offset] =
            header(data, offset).is_some_and(|(_, packet_filter_present, _, pos)| {
                if packet_filter_present {
                    filters_then_entries_parse[pos]
                } else {
                    entries_parse[pos]
                }
            });
    }
    if !entries_parse[0] {
        return None;
    }

    let mut out = Vec::new();
    let mut offset = 0;
    while offset < length {
        let (delay_budget, packet_filter_present, qfis, mut pos) = header(data, offset)?;
        let mut packet_filters = Vec::new();
        if packet_filter_present {
            loop {
                let (packet_filter, consumed) = parse_single_qos_match_packet_filter(&data[pos..])?;
                packet_filters.push(packet_filter);
                pos += consumed;
                if entries_parse[pos] {
                    break;
                }
            }
        }
        out.push(Non3GppDelayBudgetEntry {
            delay_budget,
            qfis,
            packet_filters,
        });
        offset = pos;
    }
    Some(out)
}

fn parse_single_qos_match_packet_filter(data: &[u8]) -> Option<(QosPacketFilter, usize)> {
    if data.len() < 2 {
        return None;
    }
    let id_byte = data[0];
    let packet_filter_len = data[1] as usize;
    if data.len() < 2 + packet_filter_len {
        return None;
    }
    let direction = QosPacketFilterDirection::from_value((id_byte >> 4) & 0x03).effective();
    let identifier = id_byte & 0x0F;
    let components = parse_qos_packet_filter_components(&data[2..2 + packet_filter_len])?;
    Some((
        QosPacketFilter::Match {
            direction,
            identifier,
            components,
        },
        2 + packet_filter_len,
    ))
}

fn encode_qos_match_packet_filters(packet_filters: &[QosPacketFilter]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for packet_filter in packet_filters {
        let QosPacketFilter::Match {
            direction,
            identifier,
            components,
        } = packet_filter
        else {
            return None;
        };
        let mut contents = Vec::new();
        let contents_len = components.iter().try_fold(0usize, |total, component| {
            Some(total + qos_packet_filter_component_len(component)?)
        })?;
        if contents_len > u8::MAX as usize {
            return None;
        }
        for component in components {
            encode_qos_packet_filter_component(&mut contents, component)?;
        }
        if *identifier > 15 || u8::from(*direction) > 3 {
            return None;
        }
        out.push((u8::from(*direction) << 4) | identifier);
        out.push(contents.len().try_into().ok()?);
        out.extend_from_slice(&contents);
    }
    Some(out)
}

// ── 9.11.4.38 URSP rule enforcement reports ────────────────────────────────

/// A report that the UE enforced a rule of URSP (§9.11.4.38).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrspRuleEnforcementReport {
    /// The identifiers of the connection capabilities of the rule.
    pub connection_capability_identifiers: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct UrspRuleEnforcementReport { connection_capability_identifiers });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(UrspRuleEnforcementReport);

impl UrspRuleEnforcementReport {
    /// Creates the value from its members.
    pub fn new(connection_capability_identifiers: Vec<u8>) -> Self {
        Self {
            connection_capability_identifiers,
        }
    }
}

impl UrspRuleEnforcementReports<'_> {
    /// Returns the reports, or an empty list if one is malformed.
    pub fn reports(&self) -> Vec<UrspRuleEnforcementReport> {
        let mut reports = Vec::new();
        let mut pos = 0usize;
        while pos < self.value.len() {
            let identifier_count = self.value[pos] as usize;
            pos += 1;
            if identifier_count == 0 || pos + identifier_count > self.value.len() {
                return Vec::new();
            }
            reports.push(UrspRuleEnforcementReport {
                connection_capability_identifiers: self.value[pos..pos + identifier_count].to_vec(),
            });
            pos += identifier_count;
        }
        reports
    }

    /// Creates the IE from reports.
    pub fn from_reports(
        reports: &[UrspRuleEnforcementReport],
    ) -> core::result::Result<Self, ValueError> {
        counted(
            "ursp-rule-enforcement-reports",
            reports.len(),
            1,
            usize::MAX,
        )?;
        let mut value = Vec::new();
        for (at, report) in reports.iter().enumerate() {
            let identifiers = report.connection_capability_identifiers.len();
            counted("connection-capability-identifiers", identifiers, 1, 255)
                .map_err(|error| error.at(at))?;
            value.push(identifiers as u8);
            value.extend_from_slice(&report.connection_capability_identifiers);
        }
        Ok(Self::new(value))
    }
}

// ── 9.11.4.39 Protocol description ─────────────────────────────────────────

/// The transport protocol of a media stream (§9.11.4.39).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolDescriptionTransportProtocol {
    /// RTP.
    Rtp,
    /// SRTP.
    Srtp,
    /// A code that this version of the crate does not know.
    Unknown(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum ProtocolDescriptionTransportProtocol {
        Rtp,
        Srtp,
        Unknown(u8),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ProtocolDescriptionTransportProtocol);

impl ProtocolDescriptionTransportProtocol {
    /// Returns the name of a code.
    pub fn from_u8(value: u8) -> Self {
        match value & 0x0F {
            0x01 => Self::Rtp,
            0x02 => Self::Srtp,
            other => Self::Unknown(other),
        }
    }

    /// Returns the name of a code, or `None` if it is reserved.
    pub fn from_u8_strict(value: u8) -> Option<Self> {
        match value & 0x0F {
            0x01 => Some(Self::Rtp),
            0x02 => Some(Self::Srtp),
            _ => None,
        }
    }

    /// Returns the code.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Rtp => 0x01,
            Self::Srtp => 0x02,
            Self::Unknown(value) => value & 0x0F,
        }
    }
}

/// The type of an RTP header extension (§9.11.4.39).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolDescriptionRtpHeaderExtensionType {
    /// The extension that marks PDU sets.
    PduSetMarking,
    /// A code that this version of the crate does not know.
    Unknown(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum ProtocolDescriptionRtpHeaderExtensionType {
        PduSetMarking,
        Unknown(u8),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ProtocolDescriptionRtpHeaderExtensionType);

impl ProtocolDescriptionRtpHeaderExtensionType {
    /// Returns the name of a code.
    pub fn from_u8(value: u8) -> Self {
        match value {
            0x01 => Self::PduSetMarking,
            other => Self::Unknown(other),
        }
    }

    /// Returns the name of a code, or `None` if it is reserved.
    pub fn from_u8_strict(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::PduSetMarking),
            _ => None,
        }
    }

    /// Returns the code.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::PduSetMarking => 0x01,
            Self::Unknown(value) => value,
        }
    }
}

/// The format of an RTP payload (§9.11.4.39).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolDescriptionRtpPayloadFormat {
    /// H.264 (AVC).
    H264Avc,
    /// H.265 (HEVC).
    H265Hevc,
    /// A code that this version of the crate does not know.
    Unknown(u8),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum ProtocolDescriptionRtpPayloadFormat {
        H264Avc,
        H265Hevc,
        Unknown(u8),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ProtocolDescriptionRtpPayloadFormat);

impl ProtocolDescriptionRtpPayloadFormat {
    /// Returns the name of a code.
    pub fn from_u8(value: u8) -> Self {
        match value {
            0x01 => Self::H264Avc,
            0x02 => Self::H265Hevc,
            other => Self::Unknown(other),
        }
    }

    /// Returns the name of a code, or `None` if it is reserved.
    pub fn from_u8_strict(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::H264Avc),
            0x02 => Some(Self::H265Hevc),
            _ => None,
        }
    }

    /// Returns the code.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::H264Avc => 0x01,
            Self::H265Hevc => 0x02,
            Self::Unknown(value) => value,
        }
    }
}

/// The RTP payload types of a format (§9.11.4.39).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolDescriptionRtpPayloadInformation {
    /// The format.
    pub payload_format: ProtocolDescriptionRtpPayloadFormat,
    /// The payload types.
    pub payload_types: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ProtocolDescriptionRtpPayloadInformation { payload_format, payload_types });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ProtocolDescriptionRtpPayloadInformation);

impl ProtocolDescriptionRtpPayloadInformation {
    /// Creates the value from its members.
    pub fn new(
        payload_format: ProtocolDescriptionRtpPayloadFormat,
        payload_types: Vec<u8>,
    ) -> Self {
        Self {
            payload_format,
            payload_types,
        }
    }
}

/// The protocol of the media of a QoS rule (§9.11.4.39).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolDescriptionEntry {
    /// Deletes the description of a QoS rule.
    Delete {
        /// The identifier of the QoS rule.
        qri: u8,
    },
    /// Describes the protocol of a QoS rule.
    Description {
        /// The identifier of the QoS rule.
        qri: u8,
        /// The transport protocol.
        transport_protocol: ProtocolDescriptionTransportProtocol,
        /// The type and the identifier of an RTP header extension.
        rtp_header_extension: Option<(ProtocolDescriptionRtpHeaderExtensionType, u8)>,
        /// The RTP payload types and their formats.
        rtp_payload_information_list: Vec<ProtocolDescriptionRtpPayloadInformation>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum ProtocolDescriptionEntry { Delete { qri }, Description { qri, transport_protocol, rtp_header_extension, rtp_payload_information_list } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ProtocolDescriptionEntry);

impl ProtocolDescription<'_> {
    /// Returns the entries before the first malformed one.
    pub fn entries(&self) -> Vec<ProtocolDescriptionEntry> {
        let data = &self.value;
        let mut entries = Vec::new();
        let mut pos = 0usize;
        while pos + 3 <= data.len() {
            let entry_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            if entry_len == 0 || pos + entry_len > data.len() {
                break;
            }
            let entry_end = pos + entry_len;
            let qri = data[pos];
            pos += 1;
            if entry_len == 1 {
                entries.push(ProtocolDescriptionEntry::Delete { qri });
                continue;
            }

            if pos >= entry_end {
                break;
            }
            // Bits 8 and 7 of octet 7 are spare (Figure 9.11.4.39.2).
            let flags = data[pos];
            pos += 1;
            let Some(transport_protocol) =
                ProtocolDescriptionTransportProtocol::from_u8_strict(flags & 0x0F)
            else {
                pos = entry_end;
                continue;
            };
            let header_extension_present = flags & 0x10 != 0;
            let payload_information_present = flags & 0x20 != 0;

            let rtp_header_extension = if header_extension_present {
                if pos + 2 > entry_end {
                    break;
                }
                let Some(extension_type) =
                    ProtocolDescriptionRtpHeaderExtensionType::from_u8_strict(data[pos])
                else {
                    break;
                };
                let extension_id = data[pos + 1];
                if extension_id == 0 {
                    break;
                }
                pos += 2;
                Some((extension_type, extension_id))
            } else {
                None
            };

            let mut rtp_payload_information_list = Vec::new();
            if payload_information_present {
                if pos + 2 > entry_end {
                    break;
                }
                let payload_list_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                pos += 2;
                if pos + payload_list_len > entry_end {
                    break;
                }
                let payload_list_end = pos + payload_list_len;
                while pos < payload_list_end {
                    if pos + 2 > payload_list_end {
                        break;
                    }
                    let payload_format_raw = data[pos];
                    let payload_type_count = data[pos + 1] as usize;
                    pos += 2;
                    if pos + payload_type_count > payload_list_end {
                        break;
                    }
                    if let Some(payload_format) =
                        ProtocolDescriptionRtpPayloadFormat::from_u8_strict(payload_format_raw)
                    {
                        let payload_types = data[pos..pos + payload_type_count]
                            .iter()
                            .copied()
                            .filter(|payload_type| *payload_type <= 127)
                            .collect();
                        rtp_payload_information_list.push(
                            ProtocolDescriptionRtpPayloadInformation {
                                payload_format,
                                payload_types,
                            },
                        );
                    }
                    pos += payload_type_count;
                }
                pos = payload_list_end;
                if pos != payload_list_end {
                    break;
                }
            }

            if pos != entry_end {
                break;
            }
            entries.push(ProtocolDescriptionEntry::Description {
                qri,
                transport_protocol,
                rtp_header_extension,
                rtp_payload_information_list,
            });
        }
        entries
    }

    /// Creates the IE from entries.
    pub fn from_entries(
        entries: &[ProtocolDescriptionEntry],
    ) -> core::result::Result<Self, ValueError> {
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let mut body = Vec::new();
            match entry {
                ProtocolDescriptionEntry::Delete { qri } => {
                    body.push(*qri);
                }
                ProtocolDescriptionEntry::Description {
                    qri,
                    transport_protocol,
                    rtp_header_extension,
                    rtp_payload_information_list,
                } => {
                    if matches!(
                        transport_protocol,
                        ProtocolDescriptionTransportProtocol::Unknown(_)
                    ) {
                        let rule = "a defined transport protocol";
                        return Err(at(ValueError::combination("transport-protocol", rule)));
                    }
                    body.push(*qri);
                    let mut flags = transport_protocol.as_u8() & 0x0F;
                    if rtp_header_extension.is_some() {
                        flags |= 0x10;
                    }
                    if !rtp_payload_information_list.is_empty() {
                        flags |= 0x20;
                    }
                    body.push(flags);
                    if let Some((extension_type, extension_id)) = rtp_header_extension {
                        if matches!(
                            extension_type,
                            ProtocolDescriptionRtpHeaderExtensionType::Unknown(_)
                        ) || *extension_id == 0
                        {
                            let rule = "a defined type, and an identifier above 0";
                            return Err(at(ValueError::combination("rtp-header-extension", rule)));
                        }
                        body.push(extension_type.as_u8());
                        body.push(*extension_id);
                    }
                    if !rtp_payload_information_list.is_empty() {
                        let mut payload_list = Vec::new();
                        for payload_information in rtp_payload_information_list {
                            if matches!(
                                payload_information.payload_format,
                                ProtocolDescriptionRtpPayloadFormat::Unknown(_)
                            ) || payload_information
                                .payload_types
                                .iter()
                                .any(|payload_type| *payload_type > 127)
                            {
                                let rule = "a defined format, and payload types of at most 127";
                                return Err(at(ValueError::combination(
                                    "rtp-payload-information",
                                    rule,
                                )));
                            }
                            let types = payload_information.payload_types.len();
                            counted("payload-types", types, 0, 255).map_err(at)?;
                            payload_list.push(payload_information.payload_format.as_u8());
                            payload_list.push(types as u8);
                            payload_list.extend_from_slice(&payload_information.payload_types);
                        }
                        let octets = payload_list.len();
                        sized("rtp-payload-information-list", "octets", octets, 0, 65535)
                            .map_err(at)?;
                        body.extend_from_slice(&(payload_list.len() as u16).to_be_bytes());
                        body.extend_from_slice(&payload_list);
                    }
                }
            }
            sized("protocol-description", "octets", body.len(), 0, 65535).map_err(at)?;
            value.extend_from_slice(&(body.len() as u16).to_be_bytes());
            value.extend_from_slice(&body);
        }
        sized("protocol-description", "octets", value.len(), 0, 65535)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "at least one complete protocol description";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        let entries = self.entries();
        !entries.is_empty()
            && Self::from_entries(&entries).is_ok_and(|canonical| canonical.value == self.value)
    }
}

// ── 9.11.3.18B CIoT small data container ───────────────────────────────────

oxirush_utils::named_values! {
    /// What a CIoT small data container carries.
    pub enum CiotSmallDataContainerType "TS 24.501 Table 9.11.3.18B.1" bits 3 {
        0x00 ControlPlaneUserData "control plane user data" tree "control-plane-user-data",
        0x01 Sms "SMS" tree "sms",
        0x02 LocationServicesMessageContainer "location services message container" tree "location-services-message-container",
    }
}
crate::common::enums::values_readable!(CiotSmallDataContainerType);

oxirush_utils::named_values! {
    /// Whether the UE expects data after the ones that it sends.
    pub enum CiotSmallDataDownlinkDataExpected "TS 24.501 Table 9.11.3.18B.1" bits 2 others as 0x03 {
        0x00 NoInformationAvailable "no information available" tree "no-information-available",
        0x01 NoFurtherUplinkOrDownlink "no further uplink or downlink" tree "no-further-uplink-or-downlink",
        0x02 SingleDownlinkNoFurtherUplink "single downlink no further uplink" tree "single-downlink-no-further-uplink",
        0x03 Reserved "reserved" tree "reserved",
    }
}
crate::common::enums::values_readable!(CiotSmallDataDownlinkDataExpected);

#[derive(Debug, Clone, PartialEq, Eq)]
/// What a [`CiotSmallDataContainer`] contains.
#[non_exhaustive]
pub enum CiotSmallDataContainerContents {
    /// User data over the control plane.
    ControlPlaneUserData {
        /// Whether the UE expects data after these.
        downlink_data_expected: CiotSmallDataDownlinkDataExpected,
        /// The PDU session identity, 1 to 7, or 0 for none.
        pdu_session_id: u8,
        /// The data.
        data: Vec<u8>,
    },
    /// An SMS message.
    Sms {
        /// The message.
        data: Vec<u8>,
    },
    /// A message of the location services.
    LocationServicesMessageContainer {
        /// Whether the UE expects data after these.
        downlink_data_expected: CiotSmallDataDownlinkDataExpected,
        /// The routing information of the location application. It can be
        /// empty.
        additional_information: Vec<u8>,
        /// The message.
        data: Vec<u8>,
    },
    /// Data of a type that this version of the crate does not know.
    Unknown {
        /// The code of the type.
        data_type_raw: u8,
        /// The octets of the contents.
        contents: Vec<u8>,
    },
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum CiotSmallDataContainerContents { ControlPlaneUserData { downlink_data_expected, pdu_session_id, data }, Sms { data }, LocationServicesMessageContainer { downlink_data_expected, additional_information, data }, Unknown { data_type_raw, contents } });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(CiotSmallDataContainerContents);

impl CiotSmallDataContainer<'_> {
    /// Decodes the contents, or returns `None` if they are malformed.
    pub fn parse(&self) -> Option<CiotSmallDataContainerContents> {
        if self.value.len() > 255 {
            return None;
        }
        let first = *self.value.first()?;
        let data_type_raw = (first >> 5) & 0x07;
        Some(
            match CiotSmallDataContainerType::named(data_type_raw & 0x07) {
                Some(CiotSmallDataContainerType::ControlPlaneUserData) => {
                    CiotSmallDataContainerContents::ControlPlaneUserData {
                        downlink_data_expected: CiotSmallDataDownlinkDataExpected::from_value(
                            (first >> 3) & 0x03,
                        )
                        .effective(),
                        pdu_session_id: first & 0x07,
                        data: self.value[1..].to_vec(),
                    }
                }
                Some(CiotSmallDataContainerType::Sms) => {
                    if first & 0x1F != 0 {
                        return None;
                    }
                    CiotSmallDataContainerContents::Sms {
                        data: self.value[1..].to_vec(),
                    }
                }
                Some(CiotSmallDataContainerType::LocationServicesMessageContainer) => {
                    if first & 0x07 != 0 {
                        return None;
                    }
                    let add_info_len = *self.value.get(1)? as usize;
                    if 2 + add_info_len > self.value.len() {
                        return None;
                    }
                    CiotSmallDataContainerContents::LocationServicesMessageContainer {
                        downlink_data_expected: CiotSmallDataDownlinkDataExpected::from_value(
                            (first >> 3) & 0x03,
                        )
                        .effective(),
                        additional_information: self.value[2..2 + add_info_len].to_vec(),
                        data: self.value[2 + add_info_len..].to_vec(),
                    }
                }
                Some(CiotSmallDataContainerType::Other(_)) | None => return None,
            },
        )
    }

    /// Creates the IE from its contents.
    pub fn from_parsed(
        contents: &CiotSmallDataContainerContents,
    ) -> core::result::Result<Self, ValueError> {
        let reserved = "a defined value";
        let mut value = Vec::new();
        match contents {
            CiotSmallDataContainerContents::ControlPlaneUserData {
                downlink_data_expected,
                pdu_session_id,
                data,
            } => {
                let ddx = u8::from(*downlink_data_expected);
                if ddx > 2 {
                    return Err(ValueError::combination("ddx", reserved));
                }
                within("pdu-session-id", *pdu_session_id, 0, 7)?;
                value.push(
                    ((u8::from(CiotSmallDataContainerType::ControlPlaneUserData)) << 5)
                        | (ddx << 3)
                        | pdu_session_id,
                );
                value.extend_from_slice(data);
            }
            CiotSmallDataContainerContents::Sms { data } => {
                value.push((u8::from(CiotSmallDataContainerType::Sms)) << 5);
                value.extend_from_slice(data);
            }
            CiotSmallDataContainerContents::LocationServicesMessageContainer {
                downlink_data_expected,
                additional_information,
                data,
            } => {
                let ddx = u8::from(*downlink_data_expected);
                if ddx > 2 {
                    return Err(ValueError::combination("ddx", reserved));
                }
                value.push(
                    ((u8::from(CiotSmallDataContainerType::LocationServicesMessageContainer)) << 5)
                        | (ddx << 3),
                );
                let octets = additional_information.len();
                sized("additional-information", "octets", octets, 0, 255)?;
                value.push(octets as u8);
                value.extend_from_slice(additional_information);
                value.extend_from_slice(data);
            }
            CiotSmallDataContainerContents::Unknown {
                data_type_raw: _,
                contents: _,
            } => {
                let rule = "control plane user data, an SMS or a location services message";
                return Err(ValueError::combination("data-type", rule));
            }
        }
        sized("ciot-small-data-container", "octets", value.len(), 1, 255)?;
        Ok(Self::new(value))
    }

    /// Returns an error if a sender may not send this value.
    pub fn validate_strict(&self) -> Result<()> {
        if self.value.is_empty() || self.value.len() > 255 {
            return Err(Error::DecodingError(format!(
                "invalid CIoT small data container: expected 1 to 255 octets, found {}",
                self.value.len()
            )));
        }
        let first = self.value[0];
        let data_type =
            CiotSmallDataContainerType::named((first >> 5) & 0x07).ok_or_else(|| {
                Error::DecodingError(
                    "invalid CIoT small data container: expected a defined data type".into(),
                )
            })?;
        let dde = CiotSmallDataDownlinkDataExpected::from_value((first >> 3) & 0x03).effective();
        match data_type {
            // `named()` names the type.
            CiotSmallDataContainerType::Other(_) => {}
            CiotSmallDataContainerType::ControlPlaneUserData => {
                if matches!(dde, CiotSmallDataDownlinkDataExpected::Reserved) {
                    return Err(Error::DecodingError(
                        "invalid CIoT small data container: expected a defined DDX value".into(),
                    ));
                }
            }
            CiotSmallDataContainerType::Sms => {
                if first & 0x1F != 0 {
                    return Err(Error::DecodingError(
                        "invalid CIoT small data container: expected spare bits of zero before \
                         an SMS"
                            .into(),
                    ));
                }
            }
            CiotSmallDataContainerType::LocationServicesMessageContainer => {
                if matches!(dde, CiotSmallDataDownlinkDataExpected::Reserved) {
                    return Err(Error::DecodingError(
                        "invalid CIoT small data container: expected a defined DDX value".into(),
                    ));
                }
                if first & 0x07 != 0 {
                    return Err(Error::DecodingError(
                        "invalid CIoT small data container: expected spare bits of zero before a \
                         location services message"
                            .into(),
                    ));
                }
                let add_info_len =
                    *self.value.get(1).ok_or_else(crate::common::too_short)? as usize;
                if 2 + add_info_len > self.value.len() {
                    return Err(Error::BufferTooShort);
                }
            }
        }
        self.parse().ok_or_else(|| {
            Error::DecodingError(
                "invalid CIoT small data container: expected complete contents".into(),
            )
        })?;
        Ok(())
    }
}

// ── 9.11.3.88 ProSe relay transaction identity ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// What a [`ProseRelayTransactionIdentity`] says.
pub enum ProseRelayTransactionIdentityValue {
    /// No transaction.
    Unassigned,
    /// A transaction, 1 to 254.
    Assigned(u8),
    /// The reserved code 255.
    Reserved,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum ProseRelayTransactionIdentityValue {
        Unassigned,
        Assigned(u8),
        Reserved,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ProseRelayTransactionIdentityValue);

impl ProseRelayTransactionIdentity {
    /// Returns the transaction, or `None` if the IE is empty.
    pub fn identity(&self) -> Option<ProseRelayTransactionIdentityValue> {
        Some(match self.value {
            0 => ProseRelayTransactionIdentityValue::Unassigned,
            0xFF => ProseRelayTransactionIdentityValue::Reserved,
            value => ProseRelayTransactionIdentityValue::Assigned(value),
        })
    }

    /// Creates the IE from an identity of 1 to 254.
    pub fn from_identity(
        identity: ProseRelayTransactionIdentityValue,
    ) -> core::result::Result<Self, ValueError> {
        let value = match identity {
            ProseRelayTransactionIdentityValue::Unassigned => 0,
            ProseRelayTransactionIdentityValue::Assigned(value) => {
                within("assigned", value, 1, 254)?
            }
            ProseRelayTransactionIdentityValue::Reserved => 0xFF,
        };
        Ok(Self::new(value))
    }
}

// ── 9.11.3.96 Extended LADN information ────────────────────────────────────

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
/// A LADN of a slice: a DNN, an S-NSSAI and the tracking areas where it is
/// available.
pub struct ExtendedLadnInformationEntry {
    /// The DNN.
    pub dnn: OwnedDnn,
    /// The S-NSSAI.
    pub s_nssai: OwnedSNssai,
    /// The tracking areas.
    pub tai_list: OwnedTrackingAreaIdentityList,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct ExtendedLadnInformationEntry { dnn as tree, s_nssai as tree, tai_list as tree });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(ExtendedLadnInformationEntry);

impl ExtendedLadnInformationEntry {
    /// Creates the value from its members.
    pub fn new(
        dnn: OwnedDnn,
        s_nssai: OwnedSNssai,
        tai_list: OwnedTrackingAreaIdentityList,
    ) -> Self {
        Self {
            dnn,
            s_nssai,
            tai_list,
        }
    }
}

impl ExtendedLadnInformation<'_> {
    fn receiver_syntax_is_valid(&self) -> bool {
        let mut pos = 0;
        let mut count = 0;
        while pos < self.value.len() && count < 8 {
            let Some(dnn) = take_nested_lv(&self.value, &mut pos) else {
                return false;
            };
            let Some(slice) = take_nested_lv(&self.value, &mut pos) else {
                return false;
            };
            let Some(tai) = take_nested_lv(&self.value, &mut pos) else {
                return false;
            };
            if !Dnn::new(dnn).receiver_syntax_is_valid()
                || SNssai::new(slice).parse().is_none()
                || !tai_list_value_is_received(tai)
            {
                return false;
            }
            count += 1;
        }
        // 9.11.3.96 explicitly ignores octets following the first eight LADNs.
        true
    }

    fn is_well_formed(&self) -> bool {
        let entries = self.entries();
        Self::from_entries(&entries).is_ok_and(|ie| ie.value == self.value)
    }
    /// Returns the entries before the first malformed one.
    pub fn entries(&self) -> Vec<ExtendedLadnInformationEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let dnn_len = match data.get(pos) {
                Some(length) => *length as usize,
                None => break,
            };
            pos += 1;
            if pos + dnn_len > data.len() {
                break;
            }
            let dnn = Dnn::new(&data[pos..pos + dnn_len]).into_owned();
            pos += dnn_len;

            let s_nssai_len = match data.get(pos) {
                Some(length) => *length as usize,
                None => break,
            };
            pos += 1;
            if pos + s_nssai_len > data.len() {
                break;
            }
            let s_nssai = match SNssai::from_value(data[pos..pos + s_nssai_len].to_vec()) {
                Ok(s_nssai) => s_nssai,
                Err(_) => break,
            };
            pos += s_nssai_len;

            let tai_list_len = match data.get(pos) {
                Some(length) => *length as usize,
                None => break,
            };
            pos += 1;
            if pos + tai_list_len > data.len() {
                break;
            }
            let tai_list =
                TrackingAreaIdentityList::new(&data[pos..pos + tai_list_len]).into_owned();
            pos += tai_list_len;

            out.push(ExtendedLadnInformationEntry {
                dnn,
                s_nssai,
                tai_list,
            });
        }
        out
    }

    /// Creates the IE from entries.
    pub fn from_entries(
        entries: &[ExtendedLadnInformationEntry],
    ) -> core::result::Result<Self, ValueError> {
        counted("extended-ladn-information", entries.len(), 0, 8)?;
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            Dnn::check_name(&entry.dnn.value).map_err(at)?;
            if !entry.s_nssai.is_well_formed() {
                return Err(at(ValueError::combination("s-nssai", S_NSSAI_LENGTHS)));
            }
            if !entry.tai_list.is_well_formed() {
                return Err(at(ValueError::combination(
                    "tai-list",
                    TrackingAreaIdentityList::SENDER_RULE,
                )));
            }
            value.push(entry.dnn.value.len() as u8);
            value.extend_from_slice(&entry.dnn.value);
            value.push(entry.s_nssai.value.len() as u8);
            value.extend_from_slice(&entry.s_nssai.value);
            value.push(entry.tai_list.value.len() as u8);
            value.extend_from_slice(&entry.tai_list.value);
        }
        sized("extended-ladn-information", "octets", value.len(), 0, 1784)?;
        Ok(Self::new(value))
    }
}

// ── 9.11.3.98 Type 6 IE container ──────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
/// An IE of a [`Type6IeContainer`].
#[non_exhaustive]
pub enum Type6IeContainerEntry {
    /// The extended LADN information.
    ExtendedLadnInformation(OwnedExtendedLadnInformation),
    /// The S-NSSAI location validity information.
    SNssaiLocationValidityInformation(OwnedSNssaiLocationValidityInformation),
    /// The partially allowed NSSAI.
    PartiallyAllowedNssai(OwnedPartialNssai),
    /// The partially rejected NSSAI.
    PartiallyRejectedNssai(OwnedPartialNssai),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum Type6IeContainerEntry {
        ExtendedLadnInformation(ExtendedLadnInformation as tree),
        SNssaiLocationValidityInformation(SNssaiLocationValidityInformation as tree),
        PartiallyAllowedNssai(PartialNssai as tree),
        PartiallyRejectedNssai(PartialNssai as tree),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(Type6IeContainerEntry);

fn take_nested_lv<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = usize::from(*data.get(*pos)?);
    *pos += 1;
    let contents = data.get(*pos..*pos + len)?;
    *pos += len;
    Some(contents)
}

impl Type6IeContainer<'_> {
    /// Returns the IEs before the first malformed one. It leaves out an unknown
    /// IE, and one that is repeated or out of order.
    pub fn entries(&self) -> Vec<Type6IeContainerEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        let mut last_iei = 0u8;
        while pos + 3 <= data.len() {
            let iei = data[pos];
            let len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
            pos += 3;
            if pos + len > data.len() {
                break;
            }
            let contents = data[pos..pos + len].to_vec();
            pos += len;
            if iei <= last_iei {
                continue;
            }
            let entry = match iei {
                0x01 => Some(Type6IeContainerEntry::ExtendedLadnInformation(
                    ExtendedLadnInformation::new(contents),
                )),
                0x02 => Some(Type6IeContainerEntry::SNssaiLocationValidityInformation(
                    SNssaiLocationValidityInformation::new(contents),
                )),
                0x03 => Some(Type6IeContainerEntry::PartiallyAllowedNssai(
                    PartialNssai::new(contents),
                )),
                0x04 => Some(Type6IeContainerEntry::PartiallyRejectedNssai(
                    PartialNssai::new(contents),
                )),
                _ => None,
            };
            if let Some(entry) = entry {
                let valid = match &entry {
                    Type6IeContainerEntry::ExtendedLadnInformation(ie) => {
                        ie.receiver_syntax_is_valid()
                    }
                    Type6IeContainerEntry::SNssaiLocationValidityInformation(ie) => {
                        ie.receiver_syntax_is_valid()
                    }
                    Type6IeContainerEntry::PartiallyAllowedNssai(ie)
                    | Type6IeContainerEntry::PartiallyRejectedNssai(ie) => {
                        ie.receiver_syntax_is_valid()
                    }
                };
                // §7.7.3.1: a malformed IE is not present in the container, and the
                // receiver goes on with the next one. One of the same IEI is then the
                // first, and no repetition (§7.6.4.3).
                if !valid {
                    continue;
                }
                last_iei = iei;
                out.push(entry);
            }
        }
        out
    }

    /// Creates the IE from different IEs in the order of their IEIs, at least
    /// one.
    pub fn from_entries(
        entries: &[Type6IeContainerEntry],
    ) -> core::result::Result<Self, ValueError> {
        counted(
            "registration-accept-type-6-ie-container",
            entries.len(),
            1,
            4,
        )?;
        let entry_iei = |entry: &Type6IeContainerEntry| match entry {
            Type6IeContainerEntry::ExtendedLadnInformation(_) => 0x01,
            Type6IeContainerEntry::SNssaiLocationValidityInformation(_) => 0x02,
            Type6IeContainerEntry::PartiallyAllowedNssai(_) => 0x03,
            Type6IeContainerEntry::PartiallyRejectedNssai(_) => 0x04,
        };
        let mut seen = [false; 5];
        for (at, entry) in entries.iter().enumerate() {
            use crate::common::IeRules;
            let at = |error: ValueError| error.at(at);
            let valid = match entry {
                Type6IeContainerEntry::ExtendedLadnInformation(ie) => {
                    ie.sender_length_fault().is_none() && ie.is_well_formed()
                }
                Type6IeContainerEntry::SNssaiLocationValidityInformation(ie) => {
                    ie.sender_length_fault().is_none() && ie.is_well_formed()
                }
                Type6IeContainerEntry::PartiallyAllowedNssai(ie)
                | Type6IeContainerEntry::PartiallyRejectedNssai(ie) => {
                    ie.sender_length_fault().is_none() && ie.is_well_formed()
                }
            };
            if !valid {
                let rule = "a value of its type and length, as a sender codes it";
                return Err(at(ValueError::combination("ie", rule)));
            }
            let iei = entry_iei(entry);
            if core::mem::replace(&mut seen[usize::from(iei)], true) {
                return Err(at(ValueError::repeated("iei", iei)));
            }
        }
        let mut value = Vec::new();
        for iei in [0x01u8, 0x02, 0x03, 0x04] {
            let Some(entry) = entries.iter().find(|entry| entry_iei(entry) == iei) else {
                continue;
            };
            let contents = match entry {
                Type6IeContainerEntry::ExtendedLadnInformation(ie) => &ie.value,
                Type6IeContainerEntry::SNssaiLocationValidityInformation(ie) => &ie.value,
                Type6IeContainerEntry::PartiallyAllowedNssai(ie)
                | Type6IeContainerEntry::PartiallyRejectedNssai(ie) => &ie.value,
            };
            value.push(iei);
            sized("ie", "octets", contents.len(), 0, 65535)?;
            value.extend_from_slice(&(contents.len() as u16).to_be_bytes());
            value.extend_from_slice(contents);
        }
        sized(
            "registration-accept-type-6-ie-container",
            "octets",
            value.len(),
            0,
            65535,
        )?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "1 to 4 different IEs with valid contents, in the order of their IEIs";
    /// Returns whether a sender may send this value: IEs that are not repeated.
    pub fn is_well_formed(&self) -> bool {
        let entries = self.entries();
        Self::from_entries(&entries).is_ok_and(|canonical| canonical.value == self.value)
    }
}

// ── 9.11.3.100 S-NSSAI location validity information ───────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
/// An NR cell where an S-NSSAI is valid.
pub struct SNssaiLocationValidityNrCgi {
    /// The identity of the cell in its PLMN, 36 bits.
    pub nr_cell_id: [u8; 5],
    /// PLMN.
    pub plmn: Plmn,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SNssaiLocationValidityNrCgi { nr_cell_id, plmn as plmn });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SNssaiLocationValidityNrCgi);

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
/// The cells where an S-NSSAI is valid.
pub struct SNssaiLocationValidityEntry {
    /// The S-NSSAI.
    pub s_nssai: OwnedSNssai,
    /// The cells.
    pub nr_cgis: Vec<SNssaiLocationValidityNrCgi>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SNssaiLocationValidityEntry { s_nssai as tree, nr_cgis });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SNssaiLocationValidityEntry);

impl SNssaiLocationValidityEntry {
    /// Creates the value from its members.
    pub fn new(s_nssai: OwnedSNssai, nr_cgis: Vec<SNssaiLocationValidityNrCgi>) -> Self {
        Self { s_nssai, nr_cgis }
    }
}

impl SNssaiLocationValidityInformation<'_> {
    fn receiver_syntax_is_valid(&self) -> bool {
        if self.value.len() < 14 {
            return false;
        }
        let mut pos = 0;
        let mut count = 0;
        while pos < self.value.len() {
            if count == 16 {
                return false;
            }
            let Some(length) = self.value.get(pos..pos + 2) else {
                return false;
            };
            let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
            pos += 2;
            let Some(entry) = self.value.get(pos..pos + length) else {
                return false;
            };
            let mut cursor = 0;
            let Some(slice) = take_nested_lv(entry, &mut cursor) else {
                return false;
            };
            if SNssai::new(slice).parse().is_none() {
                return false;
            }
            let Some(cgi_count) = entry.get(cursor..cursor + 2) else {
                return false;
            };
            let cgi_count = usize::from(u16::from_be_bytes([cgi_count[0], cgi_count[1]]));
            cursor += 2;
            if cgi_count == 0 || cgi_count > 300 {
                return false;
            }
            for _ in 0..cgi_count {
                let Some(cgi) = entry.get(cursor..cursor + 8) else {
                    return false;
                };
                if crate::common::plmn_at(&cgi[5..]).is_none() {
                    return false;
                }
                // NR cell identity's low nibble is spare and ignored on receipt.
                cursor += 8;
            }
            if cursor != entry.len() {
                return false;
            }
            pos += length;
            count += 1;
        }
        true
    }
    /// Returns the first 16 entries. It stops at a malformed one.
    pub fn entries(&self) -> Vec<SNssaiLocationValidityEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 4 <= data.len() && out.len() < 16 {
            let entry_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            if entry_len == 0 || pos + entry_len > data.len() {
                break;
            }
            let entry_end = pos + entry_len;
            let s_nssai_len = data[pos] as usize;
            pos += 1;
            if pos + s_nssai_len > entry_end {
                break;
            }
            let s_nssai = match SNssai::from_value(data[pos..pos + s_nssai_len].to_vec()) {
                Ok(s_nssai) => s_nssai,
                Err(_) => break,
            };
            pos += s_nssai_len;
            if pos + 2 > entry_end {
                break;
            }
            let nr_cgi_count = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            if nr_cgi_count == 0 || nr_cgi_count > 300 {
                break;
            }
            let mut nr_cgis = Vec::with_capacity(nr_cgi_count);
            let mut valid = true;
            for _ in 0..nr_cgi_count {
                if pos + 8 > entry_end {
                    valid = false;
                    break;
                }
                let Some(mut nr_cell_id) = copy_array::<5>(&data[pos..]) else {
                    valid = false;
                    break;
                };
                // TS 24.007 11.4.2: receive-side semantic access ignores spare bits.
                nr_cell_id[4] &= 0xf0;
                pos += 5;
                let plmn = match crate::common::plmn_at(&data[pos..pos + 3]) {
                    Some(plmn) => plmn,
                    None => {
                        valid = false;
                        break;
                    }
                };
                pos += 3;
                nr_cgis.push(SNssaiLocationValidityNrCgi { nr_cell_id, plmn });
            }
            if !valid {
                break;
            }
            pos = entry_end;
            out.push(SNssaiLocationValidityEntry { s_nssai, nr_cgis });
        }
        out
    }

    /// Creates the IE from entries.
    pub fn from_entries(
        entries: &[SNssaiLocationValidityEntry],
    ) -> core::result::Result<Self, ValueError> {
        counted(
            "s-nssai-location-validity-information",
            entries.len(),
            1,
            16,
        )?;
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            counted("nr-cgis", entry.nr_cgis.len(), 1, 300).map_err(at)?;
            sized("s-nssai", "octets", entry.s_nssai.value.len(), 0, 255).map_err(at)?;
            let mut body = Vec::new();
            body.push(entry.s_nssai.value.len() as u8);
            body.extend_from_slice(&entry.s_nssai.value);
            body.extend_from_slice(&(entry.nr_cgis.len() as u16).to_be_bytes());
            for nr_cgi in &entry.nr_cgis {
                if nr_cgi.nr_cell_id[4] & 0x0f != 0 {
                    let rule = "36 bits, and zero in the 4 bits after them";
                    return Err(at(ValueError::combination("nr-cell-id", rule)));
                }
                body.extend_from_slice(&nr_cgi.nr_cell_id);
                body.extend_from_slice(&nr_cgi.plmn.to_nas_octets());
            }
            sized("entry", "octets", body.len(), 0, 65535).map_err(at)?;
            value.extend_from_slice(&(body.len() as u16).to_be_bytes());
            value.extend_from_slice(&body);
        }
        let member = "s-nssai-location-validity-information";
        sized(member, "octets", value.len(), 0, 38608)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `validate()` says it.
    pub(crate) const SENDER_RULE: &'static str = "1 to 16 S-NSSAIs, each with 1 to 300 NR CGIs";
    /// Returns whether a sender may send this value.
    pub fn is_well_formed(&self) -> bool {
        let entries = self.entries();
        Self::from_entries(&entries).is_ok_and(|canonical| canonical.value == self.value)
    }
}

// ── 9.11.3.101 S-NSSAI time validity information ───────────────────────────

oxirush_utils::named_values! {
    /// How often a time window of an S-NSSAI repeats.
    pub enum SNssaiTimeWindowRecurrencePattern "TS 24.501 Table 9.11.3.101.1" bits 4 {
        0 Everyday "everyday" tree "everyday",
        1 EveryWeekday "every weekday" tree "every-weekday",
        2 EveryWeek "every week" tree "every-week",
        3 EveryTwoWeeks "every two weeks" tree "every-two-weeks",
        4 EveryMonthAbsolute "every month absolute" tree "every-month-absolute",
        5 EveryMonthRelative "every month relative" tree "every-month-relative",
        6 EveryQuarterAbsolute "every quarter absolute" tree "every-quarter-absolute",
        7 EveryQuarterRelative "every quarter relative" tree "every-quarter-relative",
        8 EverySixMonthsAbsolute "every six months absolute" tree "every-six-months-absolute",
        9 EverySixMonthsRelative "every six months relative" tree "every-six-months-relative",
    }
}
crate::common::enums::values_readable!(SNssaiTimeWindowRecurrencePattern);

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
/// A time in which an S-NSSAI is valid.
pub struct SNssaiTimeWindow {
    /// The start, as a 64-bit NTP timestamp.
    pub start_time: [u8; 8],
    /// The end, as a 64-bit NTP timestamp.
    pub stop_time: [u8; 8],
    /// How often the window repeats.
    pub recurrence_pattern: Option<SNssaiTimeWindowRecurrencePattern>,
    /// The end of the repetition, as a 64-bit NTP timestamp.
    pub recurrence_end_time: Option<[u8; 8]>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SNssaiTimeWindow { start_time, stop_time, recurrence_pattern, recurrence_end_time });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SNssaiTimeWindow);

impl SNssaiTimeWindow {
    /// Creates the value from its members.
    pub fn new(
        start_time: [u8; 8],
        stop_time: [u8; 8],
        recurrence_pattern: Option<SNssaiTimeWindowRecurrencePattern>,
        recurrence_end_time: Option<[u8; 8]>,
    ) -> Self {
        Self {
            start_time,
            stop_time,
            recurrence_pattern,
            recurrence_end_time,
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
/// The times in which an S-NSSAI is valid.
pub struct SNssaiTimeValidityEntry {
    /// The S-NSSAI.
    pub s_nssai: OwnedSNssai,
    /// The times.
    pub time_windows: Vec<SNssaiTimeWindow>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SNssaiTimeValidityEntry { s_nssai as tree, time_windows });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SNssaiTimeValidityEntry);

impl SNssaiTimeValidityEntry {
    /// Creates the value from its members.
    pub fn new(s_nssai: OwnedSNssai, time_windows: Vec<SNssaiTimeWindow>) -> Self {
        Self {
            s_nssai,
            time_windows,
        }
    }
}

impl SNssaiTimeValidityInformation<'_> {
    /// Returns the entries before the first malformed one.
    pub fn entries(&self) -> Vec<SNssaiTimeValidityEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 2 <= data.len() {
            let entry_len = data[pos] as usize;
            pos += 1;
            if entry_len == 0 || pos + entry_len > data.len() {
                break;
            }
            let entry_end = pos + entry_len;
            let s_nssai_len = data[pos] as usize;
            pos += 1;
            if pos + s_nssai_len > entry_end {
                break;
            }
            let s_nssai = SNssai::new(&data[pos..pos + s_nssai_len]).into_owned();
            pos += s_nssai_len;
            let time_info_len = match data.get(pos) {
                Some(length) => *length as usize,
                None => break,
            };
            pos += 1;
            if pos + time_info_len > entry_end {
                break;
            }
            let time_info_end = pos + time_info_len;
            let mut time_windows = Vec::new();
            while pos < time_info_end {
                let time_window_len = match data.get(pos) {
                    Some(length) => *length as usize,
                    None => break,
                };
                pos += 1;
                if !matches!(time_window_len, 16 | 17 | 25) || pos + time_window_len > time_info_end
                {
                    break;
                }
                let time_window_end = pos + time_window_len;
                let (Some(start_time), Some(stop_time)) = (
                    copy_array::<8>(&data[pos..]),
                    data.get(pos + 8..).and_then(copy_array::<8>),
                ) else {
                    break;
                };
                pos += 16;

                let recurrence_pattern = if time_window_len >= 17 {
                    let pattern = SNssaiTimeWindowRecurrencePattern::named(data[pos] & 0x0F);
                    pos += 1;
                    match pattern {
                        Some(pattern) => Some(pattern),
                        None => break,
                    }
                } else {
                    None
                };

                let recurrence_end_time = match time_window_len {
                    25 => copy_array::<8>(&data[pos..]),
                    _ => None,
                };

                time_windows.push(SNssaiTimeWindow {
                    start_time,
                    stop_time,
                    recurrence_pattern,
                    recurrence_end_time,
                });
                pos = time_window_end;
            }
            pos = entry_end;
            out.push(SNssaiTimeValidityEntry {
                s_nssai,
                time_windows,
            });
        }
        out
    }

    /// Creates the IE from entries.
    pub fn from_entries(
        entries: &[SNssaiTimeValidityEntry],
    ) -> core::result::Result<Self, ValueError> {
        counted("s-nssai-time-validity-information", entries.len(), 0, 16)?;
        let mut value = Vec::new();
        for (at, entry) in entries.iter().enumerate() {
            let at = |error: ValueError| error.at(at);
            let mut body = Vec::new();
            SNssai::from_value(entry.s_nssai.value.to_vec()).map_err(at)?;
            body.push(entry.s_nssai.value.len() as u8);
            body.extend_from_slice(&entry.s_nssai.value);

            let mut time_info = Vec::new();
            for time_window in &entry.time_windows {
                let mut time_window_len = 16u8;
                if time_window.recurrence_pattern.is_some() {
                    time_window_len = 17;
                }
                if time_window.recurrence_end_time.is_some() {
                    if time_window.recurrence_pattern.is_none() {
                        let rule = "`recurrence-pattern` with it";
                        return Err(at(ValueError::combination("recurrence-end-time", rule)));
                    }
                    time_window_len = 25;
                }
                time_info.push(time_window_len);
                time_info.extend_from_slice(&time_window.start_time);
                time_info.extend_from_slice(&time_window.stop_time);
                if let Some(recurrence_pattern) = time_window.recurrence_pattern {
                    let pattern = coded("recurrence-pattern", recurrence_pattern, 4);
                    time_info.push(pattern.map_err(at)?);
                }
                if let Some(recurrence_end_time) = time_window.recurrence_end_time {
                    time_info.extend_from_slice(&recurrence_end_time);
                }
            }

            sized("time-windows", "octets", time_info.len(), 0, 255).map_err(at)?;
            body.push(time_info.len() as u8);
            body.extend_from_slice(&time_info);
            sized("entry", "octets", body.len(), 0, 255).map_err(at)?;
            value.push(body.len() as u8);
            value.extend_from_slice(&body);
        }
        Ok(Self::new(value))
    }
}

// ── 9.11.3.93 N3IWF identifier ──────────────────────────────────────────────

oxirush_utils::named_values! {
    /// The type of the identifier of an N3IWF (§9.11.3.93).
    pub enum N3iwfIdentifierType "TS 24.501 §9.11.3.93" bits 8 {
        0x01 Ipv4 "IPv4" tree "ipv4",
        0x02 Ipv6 "IPv6" tree "ipv6",
        0x03 Ipv4v6 "IPv4v6" tree "ipv4v6",
        0x04 Fqdn "FQDN" tree "fqdn",
    }
}
crate::common::enums::values_readable!(N3iwfIdentifierType);

/// The address or the name of an N3IWF (§9.11.3.93).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum N3iwfAddress {
    /// An IPv4 address.
    Ipv4([u8; 4]),
    /// An IPv6 address.
    Ipv6([u8; 16]),
    /// An IPv4 and an IPv6 address.
    Ipv4v6 {
        /// The IPv4 address.
        ipv4: [u8; 4],
        /// The IPv6 address.
        ipv6: [u8; 16],
    },
    /// A name (FQDN), as labels with their length octets.
    Fqdn(Vec<u8>),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(enum N3iwfAddress { Ipv4([u8; 4]), Ipv6([u8; 16]), Ipv4v6 { ipv4, ipv6 }, Fqdn(Vec<u8>) });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(N3iwfAddress);

impl N3iwfIdentifier<'_> {
    /// Returns the type of the identifier.
    pub fn id_type(&self) -> Option<N3iwfIdentifierType> {
        self.value
            .first()
            .and_then(|b| N3iwfIdentifierType::named(*b))
    }

    /// Returns the address or the name, or `None` if it is malformed.
    pub fn address(&self) -> Option<N3iwfAddress> {
        let id_type = self.id_type()?;
        let body = self.value.get(1..)?;
        match id_type {
            N3iwfIdentifierType::Other(_) => None,
            N3iwfIdentifierType::Ipv4 => {
                if body.len() != 4 {
                    return None;
                }
                let mut ip = [0u8; 4];
                ip.copy_from_slice(body);
                Some(N3iwfAddress::Ipv4(ip))
            }
            N3iwfIdentifierType::Ipv6 => {
                if body.len() != 16 {
                    return None;
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(body);
                Some(N3iwfAddress::Ipv6(ip))
            }
            N3iwfIdentifierType::Ipv4v6 => {
                if body.len() != 20 {
                    return None;
                }
                let mut ipv4 = [0u8; 4];
                ipv4.copy_from_slice(&body[..4]);
                let mut ipv6 = [0u8; 16];
                ipv6.copy_from_slice(&body[4..20]);
                Some(N3iwfAddress::Ipv4v6 { ipv4, ipv6 })
            }
            N3iwfIdentifierType::Fqdn => Some(N3iwfAddress::Fqdn(body.to_vec())),
        }
    }

    /// Creates the IE from an address or a name.
    pub fn from_address(addr: &N3iwfAddress) -> Self {
        let mut value = Vec::new();
        match addr {
            N3iwfAddress::Ipv4(ip) => {
                value.push(u8::from(N3iwfIdentifierType::Ipv4));
                value.extend_from_slice(ip);
            }
            N3iwfAddress::Ipv6(ip) => {
                value.push(u8::from(N3iwfIdentifierType::Ipv6));
                value.extend_from_slice(ip);
            }
            N3iwfAddress::Ipv4v6 { ipv4, ipv6 } => {
                value.push(u8::from(N3iwfIdentifierType::Ipv4v6));
                value.extend_from_slice(ipv4);
                value.extend_from_slice(ipv6);
            }
            N3iwfAddress::Fqdn(bytes) => {
                value.push(u8::from(N3iwfIdentifierType::Fqdn));
                value.extend_from_slice(bytes);
            }
        }
        Self::new(value)
    }
}

// ── 9.11.3.94 TNAN information ──────────────────────────────────────────────

impl TnanInformation<'_> {
    /// The value with these subfields: an error for a TNGF identifier of more
    /// than 255 octets or an SSID of more than 32.
    fn encode_value(
        tngf_id: Option<&[u8]>,
        ssid: Option<&[u8]>,
    ) -> core::result::Result<Vec<u8>, ValueError> {
        sized("tngf-id", "octets", tngf_id.map_or(0, <[u8]>::len), 0, 255)?;
        sized("ssid", "octets", ssid.map_or(0, <[u8]>::len), 0, 32)?;
        let mut header: u8 = 0;
        if tngf_id.is_some() {
            header |= 0x01;
        }
        if ssid.is_some() {
            header |= 0x02;
        }
        let mut value = vec![header];
        if let Some(t) = tngf_id {
            value.push(t.len() as u8);
            value.extend_from_slice(t);
        }
        if let Some(s) = ssid {
            value.push(s.len() as u8);
            value.extend_from_slice(s);
        }
        Ok(value)
    }

    fn first(&self) -> u8 {
        self.value.first().copied().unwrap_or(0)
    }

    /// Returns whether the IE says that it has a TNGF identifier.
    pub fn tngf_id_indicator(&self) -> bool {
        self.first() & 0x01 != 0
    }

    /// Returns whether the IE says that it has an SSID.
    pub fn ssid_indicator(&self) -> bool {
        self.first() & 0x02 != 0
    }

    /// Returns whether the spare bits of the first octet are zero.
    pub fn spare_bits_are_zero(&self) -> bool {
        self.first() & !0x03 == 0
    }

    /// Returns the TNGF identifier.
    pub fn tngf_id(&self) -> Option<&[u8]> {
        if !self.spare_bits_are_zero() {
            return None;
        }
        if !self.tngf_id_indicator() || self.value.len() < 3 {
            return None;
        }
        let len = self.value[1] as usize;
        let start = 2;
        if start + len > self.value.len() {
            return None;
        }
        Some(&self.value[start..start + len])
    }

    /// Returns the SSID.
    pub fn ssid(&self) -> Option<&[u8]> {
        if !self.spare_bits_are_zero() {
            return None;
        }
        if !self.ssid_indicator() {
            return None;
        }
        // Skip the TNGF block (if any) before reading the SSID block.
        let mut pos = 1usize;
        if self.tngf_id_indicator() {
            if pos >= self.value.len() {
                return None;
            }
            let len = self.value[pos] as usize;
            pos += 1 + len;
        }
        if pos + 1 > self.value.len() {
            return None;
        }
        let ssid_len = self.value[pos] as usize;
        pos += 1;
        if pos + ssid_len > self.value.len() {
            return None;
        }
        if ssid_len > 32 {
            return None;
        }
        Some(&self.value[pos..pos + ssid_len])
    }

    /// Sets or removes the TNGF identifier, at most 255 octets.
    pub fn set_tngf_id(
        &mut self,
        tngf_id: Option<&[u8]>,
    ) -> core::result::Result<&mut Self, ValueError> {
        let ssid = self.ssid().map(|value| value.to_vec());
        self.value = Self::encode_value(tngf_id, ssid.as_deref())?.into();
        Ok(self)
    }

    /// Sets or removes the SSID, at most 32 octets.
    pub fn set_ssid(&mut self, ssid: Option<&[u8]>) -> core::result::Result<&mut Self, ValueError> {
        let tngf_id = self.tngf_id().map(|value| value.to_vec());
        self.value = Self::encode_value(tngf_id.as_deref(), ssid)?.into();
        Ok(self)
    }

    /// Creates the IE from a TNGF identifier of at most 255 octets.
    pub fn from_tngf_id(tngf_id: &[u8]) -> core::result::Result<Self, ValueError> {
        Self::encode_value(Some(tngf_id), None).map(Self::new)
    }

    /// Creates the IE from an SSID of at most 32 octets.
    pub fn from_ssid(ssid: &[u8]) -> core::result::Result<Self, ValueError> {
        Self::encode_value(None, Some(ssid)).map(Self::new)
    }
}

// ── 9.11.3.95 RAN timing synchronisation ────────────────────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl RanTimingSynchronization<'_> (value) "9.11.3.95" octets 1 {
        recreation_request "Rec Req": 0 1 1,
    }
}
crate::common::field_table::table_ie!(RanTimingSynchronization, octets, 1..=1, receives 1);

impl RanTimingSynchronization<'_> {
    /// Creates the IE from its flag: the UE connects again when the RAN timing
    /// synchronization status changes.
    pub fn from_recreation_request(req: bool) -> Self {
        Self::new([if req { 0x01 } else { 0x00 }])
    }
}

// ── 9.11.3.99 Non-3GPP access path switching indication ─────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl Non3GppAccessPathSwitchingIndication<'_> (value) "" octets 1 {
        naps "NAPS": 0 1 1,
    }
}
crate::common::field_table::table_ie!(Non3GppAccessPathSwitchingIndication, octets, 1..=1, receives 1);

impl Non3GppAccessPathSwitchingIndication<'_> {
    /// Creates the IE from the flag NAPS: the switch of the non-3GPP access
    /// path is supported.
    pub fn from_naps(naps: bool) -> Self {
        Self::new([if naps { 0x01 } else { 0x00 }])
    }
}

// ── 9.11.3.102 Non-3GPP path switching information ──────────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl Non3GppPathSwitchingInformation<'_> (value) "" octets 1 {
        nsonr "NSONR": 0 1 1,
    }
}
crate::common::field_table::table_ie!(Non3GppPathSwitchingInformation, octets, 1..=1, receives 1);

impl Non3GppPathSwitchingInformation<'_> {
    /// Creates the IE from the flag NSONR: the UE keeps the old non-3GPP
    /// resources during the switch.
    pub fn from_nsonr(nsonr: bool) -> Self {
        Self::new([if nsonr { 0x01 } else { 0x00 }])
    }
}

// ── 9.11.3.104 AUN3 indication ──────────────────────────────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl Aun3Indication<'_> (value) "9.11.3.104" octets 1 {
        aun3reg "AUN3REG": 0 1 1,
    }
}
crate::common::field_table::table_ie!(Aun3Indication, octets, 1..=1, receives 1);

impl Aun3Indication<'_> {
    /// Creates the IE from the flag AUN3REG: the registration is for an AUN3
    /// device.
    pub fn from_aun3reg(aun3reg: bool) -> Self {
        Self::new([if aun3reg { 0x01 } else { 0x00 }])
    }
}

// ── 9.11.3.105 Feature authorization indication ─────────────────────────────

oxirush_utils::named_values! {
    /// Whether a mobile base station relay (MBSR) is authorized (§9.11.3.105).
    pub enum FeatureAuthMbsraiValue "TS 24.501 §9.11.3.105" bits 2 {
        0 NoInformation "no information" tree "no-information",
        1 NotAuthorizedAsMbsrAllowedAsUe "not authorized as MBSR, allowed as UE" tree "not-authorized-as-mbsr-allowed-as-ue",
        2 AuthorizedAsMbsr "authorized as MBSR" tree "authorized-as-mbsr",
    }
}
crate::common::enums::values_readable!(FeatureAuthMbsraiValue);

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl FeatureAuthorizationIndication<'_> (value) "9.11.3.105" octets 1 {
        hpase "HPASE": 0 3 1,
        mbsrai "MBSRAI": 0 1 2 as FeatureAuthMbsraiValue,
    }
}
crate::common::field_table::table_ie!(FeatureAuthorizationIndication, octets, 1..=1, receives 1);

impl FeatureAuthorizationIndication<'_> {
    /// Creates the IE from the HPASE bit and the MBSRAI.
    ///
    /// HPASE is `true` if service area restrictions also apply to a UE with
    /// high priority access.
    pub fn from_flags(
        hpase: bool,
        mbsrai: FeatureAuthMbsraiValue,
    ) -> core::result::Result<Self, ValueError> {
        let mbsrai = coded("mbsrai", mbsrai, 2)?;
        Ok(Self::new([mbsrai | u8::from(hpase) << 2]))
    }
}

// ── 9.11.3.106 Payload container information ───────────────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl PayloadContainerInformation (value) "9.11.3.106" octets 1 {
        pru "PRU": 0 1 1,
    }
}
crate::common::field_table::table_ie!(PayloadContainerInformation, octet, 1..=1, receives 1);

impl PayloadContainerInformation {
    /// Creates the IE from the flag PRU: the payload is about a positioning
    /// reference unit.
    pub fn from_pru(pru: bool) -> Self {
        Self::new(if pru { 0x01 } else { 0x00 })
    }
}

// ── 9.11.3.107 AUN3 device security key ────────────────────────────────────

oxirush_utils::named_values! {
    /// The type of the key of an AUN3 device (§9.11.3.107).
    pub enum Aun3DeviceSecurityKeyType "TS 24.501 §9.11.3.107" bits 2 others as 0 {
        0 MasterSessionKey "master session key" tree "master-session-key",
        1 KWagfKey "K_WAGF key" tree "k-wagf-key",
    }
}
crate::common::enums::values_readable!(Aun3DeviceSecurityKeyType);

impl Aun3DeviceSecurityKey<'_> {
    /// Returns the type of the key.
    pub fn askt(&self) -> Option<Aun3DeviceSecurityKeyType> {
        self.value
            .first()
            .map(|b| Aun3DeviceSecurityKeyType::from_value(*b & 0x03).effective())
    }

    /// Returns the length of the key.
    pub fn key_length(&self) -> Option<u8> {
        self.value.get(1).copied()
    }

    /// Returns the key.
    pub fn key(&self) -> Option<&[u8]> {
        let len = self.key_length()? as usize;
        if 2 + len > self.value.len() {
            return None;
        }
        Some(&self.value[2..2 + len])
    }

    /// Creates the IE from the type of the key and the key, 32 to 253 octets.
    pub fn from_typed(
        askt: Aun3DeviceSecurityKeyType,
        key: &[u8],
    ) -> core::result::Result<Self, ValueError> {
        sized("key", "octets", key.len(), 32, 253)?;
        let mut value = Vec::with_capacity(2 + key.len());
        value.push(coded("askt", askt, 2)?);
        value.push(key.len() as u8);
        value.extend_from_slice(key);
        Ok(Self::new(value))
    }
}

// ── 9.11.3.108 On-demand NSSAI ──────────────────────────────────────────────

/// An S-NSSAI that the UE uses on demand (§9.11.3.108).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnDemandNssaiEntry {
    /// The octets of the S-NSSAI.
    pub s_nssai: Vec<u8>,
    /// The slice deregistration inactivity timer, in the 3 octets of its value.
    pub slice_dereg_inactivity_timer: Option<[u8; 3]>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct OnDemandNssaiEntry { s_nssai as s_nssai_octets, slice_dereg_inactivity_timer });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(OnDemandNssaiEntry);

impl OnDemandNssaiEntry {
    /// Creates the value from its members.
    pub fn new(s_nssai: Vec<u8>, slice_dereg_inactivity_timer: Option<[u8; 3]>) -> Self {
        Self {
            s_nssai,
            slice_dereg_inactivity_timer,
        }
    }
}

impl OnDemandNssai<'_> {
    /// Returns the first 16 entries. It stops at a malformed one.
    pub fn entries(&self) -> Vec<OnDemandNssaiEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() && out.len() < 16 {
            let start = pos;
            let entry_len = data[pos] as usize;
            pos += 1;
            if entry_len == 0 || start + 1 + entry_len > data.len() {
                break;
            }
            let entry_end = start + 1 + entry_len;
            let s_nssai_len = data[pos] as usize;
            pos += 1;
            if pos + s_nssai_len > entry_end {
                break;
            }
            let s_nssai = data[pos..pos + s_nssai_len].to_vec();
            if SNssai::from_value(s_nssai.clone()).is_err() {
                break;
            }
            pos += s_nssai_len;
            let timer = match entry_end - pos {
                0 => None,
                3 => {
                    let t = [data[pos], data[pos + 1], data[pos + 2]];
                    Some(t)
                }
                _ => break,
            };
            out.push(OnDemandNssaiEntry {
                s_nssai,
                slice_dereg_inactivity_timer: timer,
            });
            pos = entry_end;
        }
        out
    }

    /// Creates the IE from at most 16 entries, 208 octets in total.
    pub fn from_entries(entries: &[OnDemandNssaiEntry]) -> core::result::Result<Self, ValueError> {
        counted("entries", entries.len(), 0, 16)?;
        let mut value = Vec::new();
        for (at, e) in entries.iter().enumerate() {
            if SNssai::new(e.s_nssai.as_slice()).parse().is_none() {
                return Err(ValueError::combination("s-nssai", S_NSSAI_LENGTHS).at(at));
            }
            // An S-NSSAI has 8 octets at most: the length fits its octet.
            let body_len = 1
                + e.s_nssai.len()
                + if e.slice_dereg_inactivity_timer.is_some() {
                    3
                } else {
                    0
                };
            value.push(body_len as u8);
            value.push(e.s_nssai.len() as u8);
            value.extend_from_slice(&e.s_nssai);
            if let Some(t) = e.slice_dereg_inactivity_timer {
                value.extend_from_slice(&t);
            }
        }
        sized("on-demand-nssai", "octets", value.len(), 0, 208)?;
        Ok(Self::new(value))
    }
}

// ── 9.11.3.109 Extended 5GMM cause ──────────────────────────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ExtendedGmmCause<'_> (value) "" octets 1 {
        satellite_nr_not_allowed "SATELLITE-NR-NOT-ALLOWED": 0 1 1,
    }
}
crate::common::field_table::table_ie!(ExtendedGmmCause, octets, 1..=1, receives 1);

impl ExtendedGmmCause<'_> {
    /// Returns whether satellite NG-RAN is allowed in the PLMN.
    pub fn satellite_nr_allowed(&self) -> bool {
        !self.satellite_nr_not_allowed()
    }

    /// Creates the IE from whether satellite NG-RAN is allowed in the PLMN.
    pub fn from_satellite_nr_allowed(allowed: bool) -> Self {
        Self::new([if allowed { 0x00 } else { 0x01 }])
    }

    /// Creates the IE from whether satellite NG-RAN is not allowed in the PLMN.
    pub fn from_satellite_nr_not_allowed(not_allowed: bool) -> Self {
        Self::new([if not_allowed { 0x01 } else { 0x00 }])
    }

    /// Returns an error if a sender may not send this value.
    pub fn validate_strict(&self) -> Result<()> {
        if self.value.len() != 1 {
            return Err(Error::DecodingError(format!(
                "invalid extended 5GMM cause: expected 1 octet, found {}",
                self.value.len()
            )));
        }
        if !self.spare_bits_are_zero() {
            return Err(Error::DecodingError(
                "invalid extended 5GMM cause: expected spare bits of zero".into(),
            ));
        }
        Ok(())
    }
}

// ── 9.11.3.111 LP-WUSPS assistance information ──────────────────────────────

oxirush_utils::named_values! {
    /// The type of an LP-WUSPS assistance information (§9.11.3.111).
    pub enum LpWuspsAssistanceInformationType "TS 24.501 §9.11.3.111" bits 3 {
        0 PagingSubgroupId "paging subgroup id" tree "paging-subgroup-id",
        1 UePagingProbability "UE paging probability" tree "ue-paging-probability",
    }
}
crate::common::enums::values_readable!(LpWuspsAssistanceInformationType);

impl LpWuspsAssistanceInformation<'_> {
    fn first_octet(&self) -> u8 {
        self.value.first().copied().unwrap_or(0)
    }

    /// Returns the type field (octet 1 bits 8-6) — see
    /// [`LpWuspsAssistanceInformationType`].
    pub fn info_type(&self) -> Option<LpWuspsAssistanceInformationType> {
        LpWuspsAssistanceInformationType::named((self.first_octet() >> 5) & 0x07)
    }

    /// Returns the code of the type.
    pub fn info_type_raw(&self) -> u8 {
        (self.first_octet() >> 5) & 0x07
    }

    /// Returns the identifier of the paging subgroup.
    pub fn paging_subgroup_id(&self) -> Option<u8> {
        matches!(
            self.info_type(),
            Some(LpWuspsAssistanceInformationType::PagingSubgroupId)
        )
        .then(|| {
            let value = self.first_octet() & 0x1F;
            (value <= 30).then_some(value)
        })
        .flatten()
    }

    /// Returns the probability that the UE is paged.
    pub fn ue_paging_probability_information(&self) -> Option<u8> {
        matches!(
            self.info_type(),
            Some(LpWuspsAssistanceInformationType::UePagingProbability)
        )
        .then_some((self.first_octet() & 0x1F).min(20))
    }

    /// Returns the 5 bits of the value.
    pub fn reserved_bits(&self) -> Option<u8> {
        (self.info_type_raw() >= 2).then_some(self.first_octet() & 0x1F)
    }

    /// Creates the IE from the identifier of a paging subgroup, 0 to 30.
    pub fn from_paging_subgroup_id(
        paging_subgroup_id: u8,
    ) -> core::result::Result<Self, ValueError> {
        within("paging-subgroup-id", paging_subgroup_id, 0, 30)?;
        Ok(Self::new([paging_subgroup_id & 0x1F]))
    }

    /// Creates the IE from the probability that the UE is paged, 0 to 20.
    pub fn from_ue_paging_probability_information(
        probability_information: u8,
    ) -> core::result::Result<Self, ValueError> {
        let member = "ue-paging-probability-information";
        within(member, probability_information, 0, 20)?;
        Ok(Self::new([(1 << 5) | (probability_information & 0x1F)]))
    }
}

// ── 9.11.3.112 LP-WUS status ────────────────────────────────────────────────

oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl LpWusStatus (value) "" octets 1 {
        lp_wus_disabled "LP-WUS-DISABLED": 0 1 1,
    }
}
crate::common::field_table::table_ie!(LpWusStatus, octet, 1..=1, receives 1);

impl LpWusStatus {
    /// Creates the IE from whether the low-power wake-up signal is disabled.
    pub fn from_disabled(disabled: bool) -> Self {
        Self::new(if disabled { 0x01 } else { 0x00 })
    }

    /// Returns an error if a sender may not send this value (§9.11.3.112).
    pub fn validate_strict(&self) -> Result<()> {
        if !self.spare_bits_are_zero() {
            return Err(Error::DecodingError(
                "invalid LP-WUS status: expected spare bits of zero".into(),
            ));
        }
        Ok(())
    }
}

// ── 9.11.3.103 Partial NSSAI ────────────────────────────────────────────────

/// An S-NSSAI and the tracking areas where it is allowed or rejected
/// (§9.11.3.103).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialNssaiEntry {
    /// The octets of the S-NSSAI.
    pub s_nssai: Vec<u8>,
    /// 5GS Tracking Area Identity list, without its length octet. It can be
    /// empty.
    pub tai_list: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct PartialNssaiEntry { s_nssai as s_nssai_octets, tai_list as tai_list_5gs_octets });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(PartialNssaiEntry);

impl PartialNssai<'_> {
    fn receiver_syntax_is_valid(&self) -> bool {
        let mut pos = 0;
        let mut count = 0;
        while pos < self.value.len() {
            if count == 7 {
                return false;
            }
            let Some(slice) = take_nested_lv(&self.value, &mut pos) else {
                return false;
            };
            let Some(tai) = take_nested_lv(&self.value, &mut pos) else {
                return false;
            };
            if SNssai::new(slice).parse().is_none()
                || (!tai.is_empty() && !tai_list_value_is_received(tai))
            {
                return false;
            }
            count += 1;
        }
        true
    }

    fn is_well_formed(&self) -> bool {
        Self::from_entries(&self.entries()).is_ok_and(|ie| ie.value == self.value)
    }
    /// Returns the first 7 entries. It stops at a malformed one.
    pub fn entries(&self) -> Vec<PartialNssaiEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() && out.len() < 7 {
            let s_len = data[pos] as usize;
            pos += 1;
            if pos + s_len > data.len() {
                break;
            }
            let s_nssai = data[pos..pos + s_len].to_vec();
            if SNssai::from_value(s_nssai.clone()).is_err() {
                break;
            }
            pos += s_len;
            if pos >= data.len() {
                break;
            }
            let t_len = data[pos] as usize;
            pos += 1;
            if pos + t_len > data.len() {
                break;
            }
            let tai_list = data[pos..pos + t_len].to_vec();
            pos += t_len;
            out.push(PartialNssaiEntry { s_nssai, tai_list });
        }
        out
    }

    /// Creates the IE from at most 7 entries. Each has an S-NSSAI and at most
    /// 15 tracking areas.
    pub fn from_entries(entries: &[PartialNssaiEntry]) -> core::result::Result<Self, ValueError> {
        counted("entries", entries.len(), 0, 7)?;
        let mut value = Vec::new();
        for (at, e) in entries.iter().enumerate() {
            if SNssai::new(e.s_nssai.as_slice()).parse().is_none() {
                return Err(ValueError::combination("s-nssai", S_NSSAI_LENGTHS).at(at));
            }
            sized("tai-list", "octets", e.tai_list.len(), 0, 255).map_err(|error| error.at(at))?;
            validate_partial_nssai_tai_list(&e.tai_list).map_err(|error| error.at(at))?;
            value.push(e.s_nssai.len() as u8);
            value.extend_from_slice(&e.s_nssai);
            value.push(e.tai_list.len() as u8);
            value.extend_from_slice(&e.tai_list);
        }
        Ok(Self::new(value))
    }
}

/// Whether `data` is the value of a 5GS tracking area identity list that a
/// partial NSSAI has: no octets, or the partial lists of 15 tracking areas
/// at most and nothing after them.
fn validate_partial_nssai_tai_list(data: &[u8]) -> core::result::Result<(), ValueError> {
    if data.is_empty() {
        return Ok(());
    }

    let whole = "the value of a 5GS tracking area identity list (TS 24.501 §9.11.3.9), with no \
                 octets after its last partial list";
    let tai_list = TrackingAreaIdentityList::new(data);
    let entries = tai_list.entries();
    if entries.is_empty() {
        return Err(ValueError::combination("tai-list", whole));
    }

    let tai_count: usize = entries
        .iter()
        .map(|entry| entry.tracking_area_identities().len())
        .sum();
    counted("tracking-area-identities", tai_count, 1, 15)?;

    let rebuilt = TrackingAreaIdentityList::from_entries(&entries)?;
    if rebuilt.value != data {
        return Err(ValueError::combination("tai-list", whole));
    }

    Ok(())
}

// ── 9.11.3.97 Alternative NSSAI ─────────────────────────────────────────────

/// An S-NSSAI and its alternative (§9.11.3.97).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlternativeNssaiEntry {
    /// The octets of the S-NSSAI that is replaced.
    pub replaced: Vec<u8>,
    /// The octets of the alternative S-NSSAI.
    pub alternative: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct AlternativeNssaiEntry { replaced, alternative });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(AlternativeNssaiEntry);

impl AlternativeNssai<'_> {
    /// Returns the first 8 entries. It stops at a malformed one.
    pub fn entries(&self) -> Vec<AlternativeNssaiEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() && out.len() < 8 {
            if pos >= data.len() {
                break;
            }
            let r_len = data[pos] as usize;
            pos += 1;
            if pos + r_len > data.len() {
                break;
            }
            let replaced = data[pos..pos + r_len].to_vec();
            if SNssai::from_value(replaced.clone()).is_err() {
                break;
            }
            pos += r_len;
            if pos >= data.len() {
                break;
            }
            let a_len = data[pos] as usize;
            pos += 1;
            if pos + a_len > data.len() {
                break;
            }
            let alternative = data[pos..pos + a_len].to_vec();
            if SNssai::from_value(alternative.clone()).is_err() {
                break;
            }
            pos += a_len;
            out.push(AlternativeNssaiEntry {
                replaced,
                alternative,
            });
        }
        out
    }

    /// Creates the IE from at most 8 pairs of S-NSSAIs, 144 octets in total.
    pub fn from_entries(
        entries: &[AlternativeNssaiEntry],
    ) -> core::result::Result<Self, ValueError> {
        counted("entries", entries.len(), 0, 8)?;
        let mut value = Vec::new();
        for (at, e) in entries.iter().enumerate() {
            for (member, s_nssai) in [("replaced", &e.replaced), ("alternative", &e.alternative)] {
                if SNssai::new(s_nssai.as_slice()).parse().is_none() {
                    return Err(ValueError::combination(member, S_NSSAI_LENGTHS).at(at));
                }
            }
            value.push(e.replaced.len() as u8);
            value.extend_from_slice(&e.replaced);
            value.push(e.alternative.len() as u8);
            value.extend_from_slice(&e.alternative);
        }
        sized("alternative-nssai", "octets", value.len(), 0, 144)?;
        Ok(Self::new(value))
    }
}

// ── 9.11.3.92 SNPN list ─────────────────────────────────────────────────────

/// An SNPN: a PLMN identity and a network identifier (NID) of hexadecimal
/// digits (§9.11.3.92).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpnListEntry {
    /// The PLMN.
    pub plmn: Plmn,
    /// The 6 octets of the network identifier (NID).
    pub nid: [u8; 6],
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct SnpnListEntry { plmn as plmn, nid });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(SnpnListEntry);

impl SnpnList<'_> {
    /// Returns the entries before the first malformed one.
    pub fn entries(&self) -> Vec<SnpnListEntry> {
        let data = &self.value;
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 9 <= data.len() {
            let plmn = match crate::common::plmn_at(&data[pos..pos + 3]) {
                Some(p) => p,
                None => break,
            };
            pos += 3;
            let mut nid = [0u8; 6];
            nid.copy_from_slice(&data[pos..pos + 6]);
            pos += 6;
            out.push(SnpnListEntry { plmn, nid });
        }
        out
    }

    /// Creates the IE from entries.
    pub fn from_entries(entries: &[SnpnListEntry]) -> Self {
        let mut value = Vec::with_capacity(entries.len() * 9);
        for e in entries {
            value.extend_from_slice(&e.plmn.to_nas_octets());
            value.extend_from_slice(&e.nid);
        }
        Self::new(value)
    }
}

// ── 9.11.3.89 Relay key request parameters ──────────────────────────────────

/// What a [`RelayKeyRequestParameters`] contains (§9.11.3.89).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayKeyRequestParametersValue {
    /// The relay service code, 24 bits.
    pub relay_service_code: u32,
    /// The nonce 1.
    pub nonce_1: [u8; 16],
    /// The type of the identity: `true` for a CP-PRUK ID, `false` for a SUCI.
    pub uit: bool,
    /// The octets of the identity of the UE.
    pub ue_id: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct RelayKeyRequestParametersValue { relay_service_code, nonce_1, uit, ue_id });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(RelayKeyRequestParametersValue);

impl RelayKeyRequestParametersValue {
    /// Creates the value from its members.
    pub fn new(relay_service_code: u32, nonce_1: [u8; 16], uit: bool, ue_id: Vec<u8>) -> Self {
        Self {
            relay_service_code,
            nonce_1,
            uit,
            ue_id,
        }
    }
}

impl RelayKeyRequestParameters<'_> {
    /// Decodes the contents, or returns `None` if they are malformed.
    pub fn parse(&self) -> Option<RelayKeyRequestParametersValue> {
        let data = &self.value;
        if data.len() < 20 {
            return None;
        }
        let relay_service_code =
            ((data[0] as u32) << 16) | ((data[1] as u32) << 8) | (data[2] as u32);
        let mut nonce_1 = [0u8; 16];
        nonce_1.copy_from_slice(&data[3..19]);
        let uit = data[19] & 0x01 != 0;
        let ue_id = data[20..].to_vec();
        Some(RelayKeyRequestParametersValue {
            relay_service_code,
            nonce_1,
            uit,
            ue_id,
        })
    }

    /// Creates the IE from its contents. A relay service code has 24 bits.
    pub fn from_parsed(
        p: &RelayKeyRequestParametersValue,
    ) -> core::result::Result<Self, ValueError> {
        within("relay-service-code", p.relay_service_code, 0, 0x00ff_ffff)?;
        let mut value = Vec::with_capacity(20 + p.ue_id.len());
        value.extend_from_slice(&p.relay_service_code.to_be_bytes()[1..]);
        value.extend_from_slice(&p.nonce_1);
        value.push(if p.uit { 0x01 } else { 0x00 });
        value.extend_from_slice(&p.ue_id);
        Ok(Self::new(value))
    }
}

// ── 9.11.3.90 Relay key response parameters ─────────────────────────────────

/// The contents of [`RelayKeyResponseParameters`] (§9.11.3.90). `Debug` prints
/// only the length of K_NR_ProSe.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct RelayKeyResponseParametersValue {
    /// The key K_NR_ProSe.
    pub key_knr_prose: [u8; 32],
    /// The nonce 2.
    pub nonce_2: [u8; 16],
    /// The octets of the CP-PRUK ID.
    pub cp_pruk_id: Vec<u8>,
}

impl core::fmt::Debug for RelayKeyResponseParametersValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let key = crate::common::display::Hidden(self.key_knr_prose.len());
        f.debug_struct("RelayKeyResponseParametersValue")
            .field("key_knr_prose", &format_args!("{key}"))
            .field("nonce_2", &self.nonce_2)
            .field("cp_pruk_id", &self.cp_pruk_id)
            .finish()
    }
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct RelayKeyResponseParametersValue { key_knr_prose, nonce_2, cp_pruk_id });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(secret RelayKeyResponseParametersValue);

impl RelayKeyResponseParametersValue {
    /// Creates the value from its members.
    pub fn new(key_knr_prose: [u8; 32], nonce_2: [u8; 16], cp_pruk_id: Vec<u8>) -> Self {
        Self {
            key_knr_prose,
            nonce_2,
            cp_pruk_id,
        }
    }
}

impl RelayKeyResponseParameters<'_> {
    /// Decodes the contents, or returns `None` if they are malformed.
    pub fn parse(&self) -> Option<RelayKeyResponseParametersValue> {
        let data = &self.value;
        if data.len() < 49 {
            return None;
        }
        let mut key_knr_prose = [0u8; 32];
        key_knr_prose.copy_from_slice(&data[..32]);
        let mut nonce_2 = [0u8; 16];
        nonce_2.copy_from_slice(&data[32..48]);
        let cp_pruk_id = data[48..].to_vec();
        Some(RelayKeyResponseParametersValue {
            key_knr_prose,
            nonce_2,
            cp_pruk_id,
        })
    }

    /// Creates the IE from its contents. The CP-PRUK ID has at least one octet.
    pub fn from_parsed(
        p: &RelayKeyResponseParametersValue,
    ) -> core::result::Result<Self, ValueError> {
        sized("cp-pruk-id", "octets", p.cp_pruk_id.len(), 1, 65535 - 48)?;
        let mut value = Vec::with_capacity(48 + p.cp_pruk_id.len());
        value.extend_from_slice(&p.key_knr_prose);
        value.extend_from_slice(&p.nonce_2);
        value.extend_from_slice(&p.cp_pruk_id);
        Ok(Self::new(value))
    }
}

// ── 9.11.4.40 ECN marking for L4S indication ────────────────────────────────

impl<'a> EcnMarkingForL4sIndication<'a> {
    /// Returns the identifiers of the QoS rules whose packets are marked for
    /// L4S (§9.11.4.40).
    pub fn qri_values(&self) -> &[u8] {
        &self.value
    }

    /// Creates the IE from the identifiers of QoS rules.
    pub fn from_qri_values(qris: &'a [u8]) -> Self {
        Self::new(qris)
    }

    /// Creates the IE from QRI values of 1 to 255: 0 is none.
    pub fn try_from_qri_values(qris: &'a [u8]) -> core::result::Result<Self, ValueError> {
        for (at, qri) in qris.iter().enumerate() {
            within("qri", *qri, 1, 255).map_err(|error| error.at(at))?;
        }
        Ok(Self::new(qris))
    }
}

// ============================================================================
// Tests
// ============================================================================

// Raw value access for IEs whose counterpart in the other protocol has it.

/// The `Display` of the IEs that have one of their own. The `Display` of a
/// message shows them.
///
/// A cause has its number and its name, `#22 (Congestion)`. A timer has its
/// unit. RAND, AUTN and AUTS are whole, because they are sent in clear. A key
/// is only its length. An identity is whole, as the service based interfaces
/// write it.
mod shown {
    use crate::common::display;
    use crate::nas_5gs::*;
    use crate::prelude::*;
    use core::fmt;

    // ============================================================================
    // IEs
    // ============================================================================

    /// A 5GMM cause by its number and its name: `#22 (Congestion)`.
    impl fmt::Display for GmmCause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let name = self.cause().name();
            display::cause(f, self.value, name)
        }
    }

    /// A 5GSM cause by its number and its name: `#26 (Insufficient resources)`.
    impl fmt::Display for GsmCause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let name = self.cause().name();
            display::cause(f, self.value, name)
        }
    }

    /// An ngKSI: `0`, `mapped 3` or `no key`.
    impl fmt::Display for KeySetIdentifier {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.key_set_identifier().fmt(f)
        }
    }

    /// The selected algorithms: `NEA2 NIA2`.
    impl fmt::Display for SecurityAlgorithms {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let (ciphering, integrity) = (self.ciphering_raw(), self.integrity_raw());
            let ciphering = Coded(CipheringAlgorithm::named(ciphering), ciphering);
            let integrity = Coded(IntegrityAlgorithm::named(integrity), integrity);
            write!(f, "{ciphering} {integrity}")
        }
    }

    /// The selected EPS algorithms of a SECURITY MODE COMMAND: `EEA2 EIA2`.
    impl fmt::Display for EpsNasSecurityAlgorithms {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            use crate::common::ts24301::{CipheringAlgorithm, IntegrityAlgorithm};
            let (ciphering, integrity) = (self.ciphering_raw(), self.integrity_raw());
            let ciphering = Coded(CipheringAlgorithm::named(ciphering), ciphering);
            let integrity = Coded(IntegrityAlgorithm::named(integrity), integrity);
            write!(f, "{ciphering} {integrity}")
        }
    }

    /// Formats the algorithms, such as `EA0 EA2 / IA2`. Those of EPS follow a
    /// `+`.
    impl fmt::Display for UeSecurityCapability<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let ea = |number| self.supports_ea(number);
            let ia = |number| self.supports_ia(number);
            display::algorithms(f, ("EA", "IA"), ea, ia)?;
            if self.eea_byte() | self.eia_byte() != 0 {
                f.write_str(" + ")?;
                let eea = |number| self.supports_eea(number);
                let eia = |number| self.supports_eia(number);
                display::algorithms(f, ("EEA", "EIA"), eea, eia)?;
            }
            Ok(())
        }
    }

    /// Formats the identity as the service based interfaces write it, such as
    /// `suci-0-208-93-0-0-0-0000000001`, `5g-guti-...`, `imeisv-...` or `no
    /// identity`.
    ///
    /// It prints the octets of an identity that does not decode.
    impl fmt::Display for MobileIdentity<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let octets = &self.value[..];
            let shown = match self.identity_type() {
                Some(MobileIdentityType5gs::Suci) => self.as_suci().map(|suci| suci.fmt(f)),
                Some(MobileIdentityType5gs::Guti) => self.as_guti().map(|guti| guti.fmt(f)),
                Some(MobileIdentityType5gs::STmsi) => self.as_s_tmsi().map(|s_tmsi| s_tmsi.fmt(f)),
                Some(MobileIdentityType5gs::Imei) => {
                    self.as_imei().map(|imei| write!(f, "imei-{imei}"))
                }
                Some(MobileIdentityType5gs::Imeisv) => {
                    self.as_imeisv().map(|imeisv| write!(f, "imeisv-{imeisv}"))
                }
                Some(MobileIdentityType5gs::MacAddress) => self.as_mac_address().map(|address| {
                    let suffix = if self.mauri() == Some(true) {
                        "-untrusted"
                    } else {
                        ""
                    };
                    display::hyphenated(f, "mac", &address, suffix)
                }),
                Some(MobileIdentityType5gs::Eui64) => self
                    .as_eui64()
                    .map(|identifier| display::hyphenated(f, "eui", &identifier, "")),
                Some(MobileIdentityType5gs::NoIdentity) => Some(f.write_str("no identity")),
                _ => None,
            };
            match (shown, self.identity_type()) {
                (Some(shown), _) => shown,
                (None, Some(kind)) => display::unread_identity(f, identity_type_name(kind), octets),
                (None, None) => display::unread_identity(f, "identity", octets),
            }
        }
    }

    /// A list of tracking areas: `[208-93-000001, 208-93-000002]`.
    impl fmt::Display for TrackingAreaIdentityList<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let tais: Vec<Tai5gs> = (self.entries().iter())
                .flat_map(TaiListEntry::tracking_area_identities)
                .collect();
            match tais.is_empty() {
                true => display::Octets(&self.value).fmt(f),
                false => display::List(&tais).fmt(f),
            }
        }
    }

    /// A tracking area identity: `208-93-000001`.
    impl fmt::Display for TrackingAreaIdentity<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.tai() {
                Some(tai) => tai.fmt(f),
                None if self.is_deleted() => f.write_str("deleted"),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// Formats the S-NSSAI as `1` or `1/0000ff`: the SST and the SD. The mapped
    /// S-NSSAI follows.
    impl fmt::Display for SNssaiContents {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let s_nssai = |f: &mut fmt::Formatter<'_>, sst: u8, sd: Option<[u8; 3]>| match sd {
                Some(sd) => write!(f, "{sst}/{}", display::Hex(&sd)),
                None => write!(f, "{sst}"),
            };
            s_nssai(f, self.sst, self.sd)?;
            if let Some(mapped) = self.mapped_sst {
                f.write_str(" mapped to ")?;
                s_nssai(f, mapped, self.mapped_sd)?;
            }
            Ok(())
        }
    }

    /// An S-NSSAI: `1/0000ff`.
    impl fmt::Display for SNssai<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.parse() {
                Some(s_nssai) => s_nssai.fmt(f),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// An NSSAI: `[1, 1/000001]`.
    impl fmt::Display for Nssai<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.try_parse_all() {
                Some(s_nssais) => display::List(&s_nssais).fmt(f),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// A rejected NSSAI: each S-NSSAI with the cause of its rejection,
    /// `[1/000001 NotAvailableInRegistrationArea]`.
    impl fmt::Display for RejectedNssai<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            struct Rejected(RejectedNssaiCause, SNssaiContents);
            impl fmt::Display for Rejected {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "{} {:?}", self.1, self.0)
                }
            }
            let entries: Vec<Rejected> = (self.entries().into_iter())
                .map(|(cause, s_nssai)| Rejected(cause, s_nssai))
                .collect();
            match entries.is_empty() {
                true => display::Octets(&self.value).fmt(f),
                false => display::List(&entries).fmt(f),
            }
        }
    }

    /// Formats the timer as `54 min`.
    impl fmt::Display for T3512Value<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::timer(f, self.value(), &self.value)
        }
    }

    /// A DNN: `internet`.
    impl fmt::Display for Dnn<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.as_string() {
                Some(name) => f.write_str(&name),
                None => display::Octets(&self.value).fmt(f),
            }
        }
    }

    /// A PDU address: `IPv4 10.45.0.2`.
    impl fmt::Display for PduAddress<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match (self.ipv4(), self.ipv6_interface_id()) {
                (None, None) => display::Octets(&self.value).fmt(f),
                (ipv4, interface) => display::address(f, ipv4, interface),
            }
        }
    }

    /// A session-AMBR: `DL 100 Mbps UL 50 Mbps`.
    impl fmt::Display for SessionAmbr<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::rates(f, self.downlink_kbps(), self.uplink_kbps(), &self.value)
        }
    }

    /// An EAP message by its code: `Request`, `Success`.
    impl fmt::Display for EapMessage<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.eap_code() {
                Some(code) => write!(f, "{code:?}"),
                None => display::Hidden(self.value.len()).fmt(f),
            }
        }
    }

    /// An ABBA in hexadecimal: `0000`.
    impl fmt::Display for Abba<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::Hex(&self.value).fmt(f)
        }
    }

    /// The type of an identity as TS 24.501 names it.
    fn identity_type_name(kind: MobileIdentityType5gs) -> &'static str {
        match kind {
            MobileIdentityType5gs::NoIdentity => "no identity",
            MobileIdentityType5gs::Suci => "SUCI",
            MobileIdentityType5gs::Guti => "5G-GUTI",
            MobileIdentityType5gs::Imei => "IMEI",
            MobileIdentityType5gs::STmsi => "5G-S-TMSI",
            MobileIdentityType5gs::Imeisv => "IMEISV",
            MobileIdentityType5gs::MacAddress => "MAC address",
            MobileIdentityType5gs::Eui64 => "EUI-64",
            _ => "identity",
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

    /// Formats the active PDU sessions as `[1, 5]`.
    impl fmt::Display for PduSessionStatus<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::List(&self.active_sessions()).fmt(f)
        }
    }

    /// The PDU sessions that have uplink data: `[1]`.
    impl fmt::Display for UplinkDataStatus<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::List(&self.sessions_with_data()).fmt(f)
        }
    }

    /// The PDU sessions that are allowed over the other access: `[1]`.
    impl fmt::Display for AllowedPduSessionStatus<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::List(&self.allowed_sessions()).fmt(f)
        }
    }

    /// The PDU sessions whose user-plane resources failed to be set up: `[]`.
    impl fmt::Display for PduSessionReactivationResult<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            display::List(&self.failed_sessions()).fmt(f)
        }
    }

    /// Formats the 5GSM message in the container. If there is none, prints the
    /// length.
    impl fmt::Display for PayloadContainer<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            // A 5GSM message has no container of another message
            match self.decode_as_n1_sm_message() {
                Ok(message @ crate::nas_5gs::Message::Gsm(..)) => message.fmt(f),
                _ => display::Hidden(self.value.len()).fmt(f),
            }
        }
    }

    /// Formats the message in the container. If it does not decode, prints the
    /// length.
    impl fmt::Display for EpsNasMessageContainer<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match crate::nas_eps::Message::decode(&self.value) {
                Ok(message) => message.fmt(f),
                Err(_) => display::Hidden(self.value.len()).fmt(f),
            }
        }
    }

    /// Formats the parameters of the container. If they do not decode, prints
    /// the length.
    impl fmt::Display for ServiceLevelAaContainer<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.parameters() {
                Ok(parameters) => display::List(&parameters).fmt(f),
                Err(_) => display::Hidden(self.value.len()).fmt(f),
            }
        }
    }

    /// Formats the parameter as its tree: `{device-id: 1}`. A payload and an
    /// unknown parameter print their length.
    impl fmt::Display for ServiceLevelAaParameter {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let hidden = |octets: &[u8]| display::Hidden(octets.len());
            match self {
                Self::DeviceId(device) => write!(f, "{{device-id: {device}}}"),
                Self::ServerAddress(address) => write!(f, "{{server-address: {address}}}"),
                Self::Response(ServiceLevelAaResponse { c2ar, slar }) => {
                    write!(f, "{{response: {{c2ar: {c2ar}, slar: {slar}}}}}")
                }
                Self::PayloadType(kind) => write!(f, "{{payload-type: {kind}}}"),
                Self::Payload(payload) => write!(f, "{{payload: {}}}", hidden(payload)),
                Self::PendingIndication(pending) => write!(f, "{{pending-indication: {pending}}}"),
                Self::ServiceStatusIndication(status) => {
                    write!(f, "{{service-status-indication: {status}}}")
                }
                Self::Unknown {
                    parameter_type,
                    contents,
                } => write!(f, "{{unknown {parameter_type:#04x}: {}}}", hidden(contents)),
            }
        }
    }

    impl fmt::Display for ServiceLevelAaServerAddress {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let ip = |octets: [u8; 4]| core::net::Ipv4Addr::from(octets);
            match self {
                Self::Ipv4(ipv4) => ip(*ipv4).fmt(f),
                Self::Ipv6(ipv6) => core::net::Ipv6Addr::from(*ipv6).fmt(f),
                Self::Ipv4v6 { ipv4, ipv6 } => {
                    write!(f, "{} {}", ip(*ipv4), core::net::Ipv6Addr::from(*ipv6))
                }
                Self::Fqdn(name) => f.write_str(name),
                Self::Unknown { contents, .. } => display::Octets(contents).fmt(f),
            }
        }
    }

    /// Formats the message in the container. If it does not decode, such as a
    /// ciphered one, prints the length.
    impl fmt::Display for MessageContainer<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.decode_as_nas_message() {
                Ok(message) => message.show(f, true),
                Err(_) => display::Hidden(self.value.len()).fmt(f),
            }
        }
    }

    /// A PDU session identity of a 5GMM message: `5`.
    impl fmt::Display for PduSessionIdentity2 {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.pdu_session_id().fmt(f)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::common::{Encode, IeName};
    use oxirush_utils::identity::Algorithm;
    use oxirush_utils::identity::ProtectionScheme;

    #[test]
    fn bit_setters_extend_the_value_that_is_encoded() {
        let mut capability = GmmCapability::new(vec![0]);
        capability.set_racs(true);
        let wire = capability.encode().unwrap();
        assert_eq!(wire[0] as usize, capability.value.len());
        assert_eq!(wire[1..], capability.value[..]);
    }

    #[test]
    fn value_setters_keep_declared_length_in_sync() {
        fn encodes<T: Encode>(ie: &T) {
            ie.encode().unwrap();
        }
        let mut support = NetworkFeatureSupport::new(vec![]);
        support.set_emc(EmergencyServiceSupport::NrOnly).unwrap();
        encodes(&support);
        let mut support = NetworkFeatureSupport::new(vec![]);
        support.set_emf(EmergencyFallbackSupport::NrOnly).unwrap();
        encodes(&support);
        let mut support = NetworkFeatureSupport::new(vec![0]);
        support
            .set_restrict_ec(RestrictionOnEnhancedCoverage::Restricted)
            .unwrap();
        encodes(&support);
        let mut ambr = SessionAmbr::new(vec![]);
        ambr.set_downlink(6, 100);
        encodes(&ambr);
        let mut ambr = SessionAmbr::new(vec![]);
        ambr.set_uplink(6, 100);
        encodes(&ambr);
        let mut capability = GsmCapability::new(vec![]);
        capability
            .set_atsss_st(AtsssSteeringFunctionality::named(0x3).unwrap())
            .unwrap();
        encodes(&capability);
        let mut capability = GsmCapability::new(vec![0]);
        capability
            .set_atsss_ll(AtsssLowLayerFunctionality::named(0x1).unwrap())
            .unwrap();
        encodes(&capability);
        encodes(&AtsssContainer::new(vec![1, 2, 3]));
        encodes(&PortManagementInformationContainer::new(vec![1, 2, 3]));
        let kind = PagingRestrictionType::AllRestrictedExceptSpecifiedPduSessions;
        encodes(&PagingRestriction::from_restriction(kind, &[]).unwrap());
        encodes(&PagingRestriction::from_restriction(kind, &[1, 5]).unwrap());
        let all = PagingRestrictionType::AllRestricted;
        encodes(&PagingRestriction::from_restriction(all, &[]).unwrap());
        let mut requested = AdditionalInformationRequested::new(vec![]);
        requested.set_cipher_key_data_requested(true);
        encodes(&requested);
        let mut nid = Nid::new(vec![]);
        nid.set_assignment_mode_raw(1).unwrap();
        encodes(&nid);
        let mut truncated = Truncated5gSTmsiConfiguration::new(vec![]);
        truncated.set_set_id_length(4).unwrap();
        encodes(&truncated);
        let mut truncated = Truncated5gSTmsiConfiguration::new(vec![]);
        truncated.set_pointer_length(2).unwrap();
        encodes(&truncated);
        let mut truncated = Truncated5gSTmsiConfiguration::new(vec![]);
        truncated.set_set_id_length(4).unwrap();
        encodes(&truncated);
        assert!(truncated.set_set_id_length(11).is_err());
        assert!(truncated.set_pointer_length(7).is_err());
        let mut tnan = TnanInformation::new(vec![]);
        tnan.set_tngf_id(Some(&[1, 2])).unwrap();
        encodes(&tnan);
        tnan.set_ssid(Some(b"ssid")).unwrap();
        encodes(&tnan);
        let mut result = RegistrationResult::new(vec![]);
        result
            .set_result(RegistrationResultValue::ThreeGppAccess)
            .unwrap();
        encodes(&result);
        let mut update = UpdateType::new(vec![]);
        update.set_sms_requested(true);
        encodes(&update);
    }

    use super::*;

    #[test]
    fn test_plmn_tbcd_roundtrip() {
        // MCC=208, MNC=93 (2-digit)
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let tbcd = plmn.to_nas_octets();
        let parsed = crate::common::plmn_at(&tbcd).unwrap();
        assert_eq!(parsed.mcc(), plmn.mcc());
        assert_eq!(parsed.mnc(), plmn.mnc());
        assert_eq!(parsed.mcc(), "208");
        assert_eq!(parsed.mnc(), "93");
    }

    #[test]
    fn test_plmn_3digit_mnc() {
        // MCC=310, MNC=260
        let plmn = Plmn::from_digits([3, 1, 0], &[2, 6, 0]).unwrap();
        let tbcd = plmn.to_nas_octets();
        let parsed = crate::common::plmn_at(&tbcd).unwrap();
        assert_eq!(parsed.mcc(), "310");
        assert_eq!(parsed.mnc(), "260");
    }

    #[test]
    fn test_guti_roundtrip() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        // The AMF set ID has 10 bits and the AMF pointer 6
        let guti = Guti5g::new(plmn, 0x02, 0x40, 0x00, 0xC00002DF).unwrap();
        let identity = MobileIdentity::from_guti(guti);
        assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::Guti));
        assert_eq!(identity.as_guti(), Some(guti));
        // A receiver reads a spare bit that is set, and not the octets after
        // the identity
        let mut received = identity.value.to_vec();
        received[0] |= 0x08;
        received.push(0xff);
        assert_eq!(MobileIdentity::new(received).as_guti(), Some(guti));
    }

    #[test]
    fn test_s_tmsi_roundtrip() {
        let s_tmsi = STmsi5g::new(0x40, 0x00, 0xDEADBEEF).unwrap();
        let identity = MobileIdentity::from_s_tmsi(s_tmsi);
        assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::STmsi));
        assert_eq!(identity.as_s_tmsi(), Some(s_tmsi));
        assert_eq!(identity.tmsi(), Some(0xDEADBEEF));
    }

    #[test]
    fn test_security_algorithms() {
        let sa = SecurityAlgorithms::from_algorithms(Algorithm::Aes, Algorithm::Aes);
        assert_eq!(sa.value, 0x22);
        assert_eq!(sa.ciphering(), Ok(Algorithm::Aes));
        assert_eq!(sa.integrity(), Ok(Algorithm::Aes));
    }

    #[test]
    fn test_security_algorithms_use_four_bit_fields() {
        // TS 24.501 Figure 9.11.3.34.1 has no spare bits, and Table
        // 9.11.3.34.1 codes each algorithm on four bits: "All other values
        // are reserved". A reserved code is not a null algorithm.
        let reserved = SecurityAlgorithms::new(0x88);
        assert_eq!((reserved.ciphering_raw(), reserved.integrity_raw()), (8, 8));
        assert_eq!(reserved.ciphering(), Err(8));
        assert_eq!(reserved.integrity(), Err(8));
        assert!(!reserved.is_well_formed());
        let reserved = SecurityAlgorithms::new(0x9a);
        assert_eq!(reserved.ciphering(), Err(9));
        assert_eq!(reserved.integrity(), Err(10));
        let mut algorithms = SecurityAlgorithms::new(0x88);
        algorithms.set_ciphering(Algorithm::Aes);
        assert_eq!(algorithms.value, 0x28);
        let mut algorithms = SecurityAlgorithms::new(0x88);
        algorithms.set_integrity(Algorithm::Aes);
        assert_eq!(algorithms.value, 0x82);
    }

    #[test]
    fn test_security_algorithms_reserved_codes_roundtrip() {
        // A reserved code is read as its number, and written back as it came
        let mut sa = SecurityAlgorithms::new(0x76);
        assert_eq!((sa.ciphering(), sa.integrity()), (Err(7), Err(6)));
        sa.set_integrity(Algorithm::Aes);
        assert_eq!(sa.value, 0x72);
    }

    #[test]
    fn test_registration_type() {
        let mut rt = RegistrationType::default();
        rt.set_registration_type(RegistrationTypeValue::InitialRegistration)
            .unwrap();
        rt.set_follow_on_request(true);
        assert_eq!(rt.value, 0x09);
        assert_eq!(
            rt.registration_type(),
            RegistrationTypeValue::InitialRegistration
        );
        assert!(rt.follow_on_request());

        let standalone =
            RegistrationType::from_registration_type(RegistrationTypeValue::EmergencyRegistration)
                .unwrap();
        assert_eq!(standalone.value, 0x04);
        assert_eq!(
            standalone.registration_type(),
            RegistrationTypeValue::EmergencyRegistration
        );

        // The ngKSI is the other half of the octet (Table 8.2.6.1.1).
        let request = crate::nas_5gs::RegistrationRequest::new(
            rt,
            KeySetIdentifier::default(),
            MobileIdentity::new(vec![0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0, 0, 0x21, 0x43]),
        );
        let octets = crate::nas_5gs::Message::new_5gmm(request).encode().unwrap();
        assert_eq!(octets[3], 0x79);
    }

    #[test]
    fn test_nas_ksi() {
        let mut ksi = KeySetIdentifier::default();
        ksi.set_ksi(3).unwrap();
        ksi.set_tsc(false);
        assert_eq!(ksi.value, 0x03);
        assert_eq!(ksi.ksi(), 3);
        assert!(!ksi.tsc());
        assert!(!ksi.no_key_available());

        let mut no_key = KeySetIdentifier::default();
        no_key.set_ksi(NAS_KSI_NO_KEY_AVAILABLE).unwrap();
        assert!(no_key.no_key_available());
    }

    #[test]
    fn test_gmm_cause() {
        let cause = GmmCause::from_cause(GmmCauseValue::IllegalUe);
        assert_eq!(cause.value, 0x03);
        assert_eq!(cause.cause().effective(), GmmCauseValue::IllegalUe);
        assert_eq!(cause.description(), "Illegal UE");
    }

    #[test]
    fn test_gsm_cause() {
        let cause = GsmCause::from_cause(GsmCauseValue::RegularDeactivation);
        assert_eq!(cause.value, 0x24);
        assert_eq!(
            cause.cause().effective(),
            GsmCauseValue::RegularDeactivation
        );
        assert_eq!(
            GsmCauseValue::from_u8_for_ue(0x01),
            GsmCauseValue::RequestRejectedUnspecified
        );
        assert_eq!(
            GsmCauseValue::from_u8_for_network(0x01),
            GsmCauseValue::ProtocolErrorUnspecified
        );
        assert_eq!(GsmCauseValue::named(0x01), None);
    }

    #[test]
    fn mapped_eps_bearer_parameters_use_the_eps_grammars() {
        use crate::nas_eps::{ApnAmbrValue, EpsBitRate, TftOperation};
        // TS 24.501 §9.11.4.8 codes the parameter contents
        // as the EPS QoS, TFT, and APN-AMBR values of TS 24.301.
        let qos = MappedEpsBearerParam {
            param_id: 0x01,
            contents: vec![0x01, 0x40, 0x40, 0x40, 0x40],
        };
        assert_eq!(qos.eps_qos().unwrap().mbr_ul(), Some(EpsBitRate::Kbps(64)));
        assert_eq!(qos.apn_ambr(), None);
        let ambr = MappedEpsBearerParam {
            param_id: 0x04,
            contents: vec![0xfe, 0x01, 0x10, 0x00],
        };
        assert_eq!(
            ambr.apn_ambr().and_then(|ambr| Some(ApnAmbrValue {
                dl_kbps: ambr.downlink_kbps()?,
                ul_kbps: ambr.uplink_kbps()?,
            })),
            Some(ApnAmbrValue {
                dl_kbps: 10_200,
                ul_kbps: 1
            })
        );
        let tft = MappedEpsBearerParam {
            param_id: 0x03,
            contents: vec![0x21, 0x21, 0x01, 0x02, 0x30, 0x11],
        };
        assert_eq!(tft.tft().unwrap().operation, TftOperation::Create);
        assert!(
            MappedEpsBearerParam {
                param_id: 0x05,
                contents: vec![3, 0, 1, 3, 0, 1],
            }
            .extended_apn_ambr()
            .is_some()
        );
        assert_eq!(
            MappedEpsBearerParam {
                param_id: 0x02,
                contents: vec![0; 10],
            }
            .extended_eps_qos()
            .map(|qos| qos.mbr_unit),
            Some(0)
        );
    }

    #[test]
    fn unknown_causes_stay_visible_like_eps() {
        // The receiver fallback is explicit, as in EPS.
        let gmm = GmmCause::new(0x01);
        assert_eq!(gmm.cause().name(), None);
        assert_eq!(gmm.value, 0x01);
        assert_eq!(
            gmm.cause_received(),
            GmmCauseValue::ProtocolErrorUnspecified
        );
        assert_eq!(gmm.description(), "Unknown 5GMM cause 0x01");
        let gsm = GsmCause::new(0x01);
        assert_eq!(gsm.cause().effective().name(), None);
        assert_eq!(
            gsm.cause_for_ue(),
            GsmCauseValue::RequestRejectedUnspecified
        );
        assert_eq!(
            gsm.cause_for_network(),
            GsmCauseValue::ProtocolErrorUnspecified
        );
        assert_eq!(gsm.description(), "Unknown 5GSM cause 0x01");
        assert_eq!(
            GmmCauseValue::from_value(0x03).effective(),
            GmmCauseValue::IllegalUe
        );
    }

    #[test]
    fn test_gprs_timer3() {
        // 5 minutes = unit=OneMinute(5), value=5
        let timer = GprsTimer3::new(vec![(5 << 5) | 5]);
        assert_eq!(timer.unit(), Some(GprsTimer3Unit::OneMinute));
        assert_eq!(timer.timer_value(), Some(5));
        assert_eq!(timer.to_seconds(), Some(300));
    }

    #[test]
    fn gprs_timers_share_the_ts_24008_grammar() {
        // A zero value is a zero duration; procedures decide what it means.
        assert_eq!(GprsTimer::new(0x20).to_seconds(), Some(0));
        assert_eq!(GprsTimer2::new(vec![0x20]).to_seconds(), Some(0));
        assert_eq!(GprsTimer3::new(vec![0xa0]).to_seconds(), Some(0));
        // The 320-hour unit is defined only for T3512 among the 5GS timers.
        assert_eq!(GprsTimer3::new(vec![0xc2]).to_seconds(), None);
        assert!(!GprsTimer3::new(vec![0xc2]).is_well_formed());
        let t3512 = T3512Value::new(vec![0xc2]);
        assert!(t3512.is_well_formed());
        assert_eq!(
            t3512.value_for_ue(true),
            Some(GprsTimerValue::Seconds(2 * 1_152_000))
        );
        assert_eq!(
            t3512.value_for_ue(false),
            Some(GprsTimerValue::Seconds(2 * 3_600))
        );
        assert_eq!(
            t3512.value_for_network(),
            Some(GprsTimerValue::Seconds(2 * 3_600))
        );
        // As the other timers read it: that of a protected message
        assert_eq!(t3512.to_seconds(), Some(2 * 1_152_000));
        assert_eq!(T3512Value::new(vec![0xe5]).to_seconds(), None);
        assert_eq!(
            T3512Value::new(vec![0xa0]).value_for_ue(true),
            Some(GprsTimerValue::Deactivated)
        );
        assert_eq!(
            T3512Value::from_seconds(2 * 1_152_000).unwrap().value,
            [0xc2]
        );
        assert_eq!(T3512Value::from_seconds(3_600).unwrap().value, [0x06]);
        assert_eq!(
            GprsTimer::from_unit_value(GprsTimerUnit::Deactivated, 5)
                .unwrap()
                .value,
            0xe5
        );
        // 60 s is 30 steps of 2 s; 3600 s is 6 steps of 10 minutes.
        assert_eq!(GprsTimer2::from_seconds(60).unwrap().value, vec![0x1e]);
        assert_eq!(GprsTimer3::from_seconds(3_600).unwrap().value, vec![0x06]);
        assert!(GprsTimer2::from_seconds(90).is_err());
        assert!(
            RegistrationWaitRange::new(vec![0x20, 0x21])
                .min_timer()
                .is_some_and(|timer| timer.to_seconds() == Some(0))
        );
    }

    #[test]
    fn test_ue_security_capability() {
        // EA0=1, EA1=1, EA2=1; IA0=1, IA1=1, IA2=1
        let cap = UeSecurityCapability::from_capabilities(0xE0, 0xE0);
        assert!(cap.supports_ea(0)); // EA0
        assert!(cap.supports_ea(1)); // EA1
        assert!(cap.supports_ea(2)); // EA2
        assert!(!cap.supports_ea(3));
        assert!(cap.supports_ia(0));
        assert!(cap.supports_ia(1));
        assert!(cap.supports_ia(2));
        assert!(!cap.supports_ia(3));
    }

    #[test]
    fn test_pdu_session_status() {
        let status = PduSessionStatus::from_sessions(&[1, 5, 10]).unwrap();
        assert!(status.is_active(1));
        assert!(!status.is_active(2));
        assert!(status.is_active(5));
        assert!(status.is_active(10));
        assert!(!status.is_active(0));
        assert_eq!(status.active_sessions(), vec![1, 5, 10]);
    }

    #[test]
    fn test_snssai_parse() {
        // SST=1, SD=0x010203
        let snssai = SNssai::from_sst_sd(1, Some([0x01, 0x02, 0x03]));
        let parsed = snssai.parse().unwrap();
        assert_eq!(parsed.sst, 1);
        assert_eq!(parsed.sd, Some([0x01, 0x02, 0x03]));
        assert_eq!(parsed.mapped_sst, None);
    }

    #[test]
    fn test_dnn_roundtrip() {
        let dnn = Dnn::from_string("internet").unwrap();
        assert_eq!(dnn.as_string(), Some("internet".to_string()));

        let dnn2 = Dnn::from_string("ims.mnc093.mcc208.3gppnetwork.org").unwrap();
        assert_eq!(
            dnn2.as_string(),
            Some("ims.mnc093.mcc208.3gppnetwork.org".to_string())
        );

        // Over-long label is refused (no silent truncation).
        assert!(Dnn::from_string(&"a".repeat(64)).is_err());
        // Empty label is refused.
        assert!(Dnn::from_string("a..b").is_err());
    }

    #[test]
    fn test_bcd_imei_decode() {
        // IMEI 123456789012345: type 3 (IMEI) with the odd flag set.
        let wire = [0x1b, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54];
        let imei = MobileIdentity::new(wire);
        assert_eq!(imei.as_imei(), Some("123456789012345".parse().unwrap()));
        // A non-decimal digit or a wrong odd/even flag is
        // not an IMEI, as in EPS.
        let mut digit = wire;
        digit[3] = 0x7a;
        assert_eq!(MobileIdentity::new(digit).as_imei(), None);
        let mut even = wire;
        even[0] = 0x13;
        assert_eq!(MobileIdentity::new(even).as_imei(), None);
        // TS 24.008 codes IMEI as type 010 where TS 24.501 uses 011.
        let mut eps = wire;
        eps[0] = 0x1a;
        assert_eq!(
            crate::nas_eps::MobileIdentity::new(eps).as_imei(),
            imei.as_imei()
        );
    }

    #[test]
    fn test_deregistration_type() {
        // switch_off=1, access_type=1 (3GPP) = 0b1001
        let dt = DeRegistrationType::new(0x09);
        assert!(dt.switch_off());
        assert!(!dt.re_registration_required());
        assert_eq!(dt.access_type(), DeregistrationAccessType::ThreeGppAccess);

        // access_type=1, no switch-off = 0b0001
        let dt2 = DeRegistrationType::new(0x01);
        assert!(!dt2.switch_off());
        assert!(!dt2.re_registration_required());
        assert_eq!(dt2.access_type(), DeregistrationAccessType::ThreeGppAccess);

        let mut dt3 = DeRegistrationType::default();
        dt3.set_switch_off(true);
        dt3.set_access_type(DeregistrationAccessType::ThreeGppAccess)
            .unwrap();
        assert!(dt3.switch_off());
        assert_eq!(dt3.value, 0x09);

        let mut dt4 = DeRegistrationType::new(0x01);
        dt4.set_re_registration_required(true);
        assert!(dt4.re_registration_required());
        assert_eq!(dt4.value, 0x05);

        let mut dt5 = DeRegistrationType::default();
        dt5.set_access_type(DeregistrationAccessType::ThreeGppAccessAndNon3GppAccess)
            .unwrap();
        assert_eq!(
            dt5.access_type(),
            DeregistrationAccessType::ThreeGppAccessAndNon3GppAccess
        );
        assert_eq!(dt5.access_type_raw(), 3);
    }

    #[test]
    fn test_registration_result() {
        let result = RegistrationResult::new(vec![0x09]); // 3GPP access + SMS allowed
        assert_eq!(
            result.result().effective(),
            RegistrationResultValue::ThreeGppAccess
        );
        assert!(result.sms_allowed());
    }

    /// A CIoT user data container payload holds the contents of a TS 24.301
    /// §9.9.4.24 user data container, which is user data of up to 65535
    /// octets with no structure (§9.11.3.39); the first octet is not a CIoT
    /// small data container header.
    #[test]
    fn ciot_user_data_container_payload_is_opaque_user_data() {
        let user_data: Vec<u8> = (0..300u16).map(|i| (i as u8) | 0xE0).collect();
        let payload = PayloadContainer::from_ciot_user_data_container(&user_data);
        assert_eq!(payload.value, user_data);
        assert_eq!(payload.decode_as_ciot_user_data_container(), &user_data[..]);
    }

    #[test]
    fn test_payload_container_type() {
        let pct = PayloadContainerType::new(0x01);
        assert!(pct.is_n1_sm());
        assert_eq!(
            pct.kind().effective(),
            PayloadContainerKind::N1SmInformation
        );
    }

    #[test]
    fn test_nssai_parse_all() {
        // Two S-NSSAIs: SST=1 (1 byte) + SST=2,SD=0x010203 (4 bytes)
        let nssai = Nssai::new(vec![
            0x01, 0x01, // entry 1: len=1, SST=1
            0x04, 0x02, 0x01, 0x02, 0x03, // entry 2: len=4, SST=2, SD=010203
        ]);
        let entries = nssai.parse_all();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].sst, 1);
        assert_eq!(entries[0].sd, None);
        assert_eq!(entries[1].sst, 2);
        assert_eq!(entries[1].sd, Some([0x01, 0x02, 0x03]));
    }

    #[test]
    fn test_nssai_from_snssais_roundtrip() {
        let snssais = vec![
            SNssai::from_sst_sd(1, None),
            SNssai::from_sst_sd(2, Some([0x00, 0x00, 0x01])),
        ];
        let nssai = Nssai::from_snssais(&snssais);
        let parsed = nssai.unwrap().parse_all();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].sst, 1);
        assert_eq!(parsed[0].sd, None);
        assert_eq!(parsed[1].sst, 2);
        assert_eq!(parsed[1].sd, Some([0x00, 0x00, 0x01]));
    }

    #[test]
    fn test_tracking_area_identity() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let tai = TrackingAreaIdentity::from_plmn_tac(&plmn, 1);
        let parsed = tai.unwrap().tai().unwrap();
        assert_eq!(parsed.plmn().mcc(), "208");
        assert_eq!(parsed.plmn().mnc(), "93");
        assert_eq!(parsed.tac(), 1);

        let abnormal = TrackingAreaIdentity::new(hex::decode("ab0000000001").unwrap());
        assert_eq!(
            abnormal.receiver_value(),
            Some(ReceivedTrackingAreaIdentity::Deleted {
                raw_plmn: [0xab, 0x00, 0x00],
                tac: 1,
            })
        );
        assert!(abnormal.is_deleted());
        assert!(abnormal.tai().is_none());

        let deleted = TrackingAreaIdentity::from_deleted(&plmn);
        assert!(deleted.is_deleted());
        assert_eq!(deleted.value, hex::decode("02f839fffffe").unwrap());
        assert!(TrackingAreaIdentity::from_plmn_tac(&plmn, 0).is_err());
    }

    #[test]
    fn test_tai_list_type00() {
        // Type 00: 1 PLMN + 2 TACs
        // header: type=00, count=1 (meaning 2 elements) → 0b000_00001 = 0x01
        let plmn_tbcd = Plmn::from_digits([2, 0, 8], &[9, 3])
            .unwrap()
            .to_nas_octets();
        let mut data = vec![0x01]; // type=00, num=2
        data.extend_from_slice(&plmn_tbcd);
        data.extend_from_slice(&[0x00, 0x00, 0x01]); // TAC 1
        data.extend_from_slice(&[0x00, 0x00, 0x02]); // TAC 2
        let tai_list = TrackingAreaIdentityList::new(data);
        let entries = tai_list.entries();
        assert_eq!(entries.len(), 1);
        match &entries[0] {
            TaiListEntry::OnePlmnNonConsecutive { plmn, tacs } => {
                assert_eq!(plmn.mcc(), "208");
                assert_eq!(tacs.len(), 2);
                assert_eq!(tacs[0], 1);
                assert_eq!(tacs[1], 2);
            }
            other => panic!("unexpected entry: {other:?}"),
        }
    }

    #[test]
    fn test_allowed_pdu_session_status() {
        let status = AllowedPduSessionStatus::from_sessions(&[1, 3, 8]).unwrap();
        assert!(status.is_allowed(1));
        assert!(!status.is_allowed(2));
        assert!(status.is_allowed(3));
        assert!(status.is_allowed(8));
        assert_eq!(status.allowed_sessions(), vec![1, 3, 8]);
    }

    #[test]
    fn test_session_ambr() {
        // DL: unit=0x06 (1Mbps), value=100 → 100 Mbps = 100_000 kbps
        // UL: unit=0x06 (1Mbps), value=50  → 50 Mbps  = 50_000 kbps
        let ambr = SessionAmbr::new(vec![0x06, 0x00, 0x64, 0x06, 0x00, 0x32]);
        let parsed = ambr.parse().unwrap();
        assert_eq!(ambr.downlink_unit().effective(), SessionAmbrUnit::Mbps1);
        assert_eq!(ambr.downlink_value(), 100);
        assert_eq!(ambr.uplink_unit().effective(), SessionAmbrUnit::Mbps1);
        assert_eq!(ambr.uplink_value(), 50);
        assert_eq!(parsed.dl_kbps, 100_000);
        assert_eq!(parsed.ul_kbps, 50_000);
        assert_eq!(
            SessionAmbr::from_kbps(100_000, 50_000).map(|encoded| encoded.parse()),
            Ok(Some(parsed))
        );
        assert!(SessionAmbr::from_kbps(u64::MAX, 1).is_err());
        assert!(QosFlowBitRate::from_kbps(u64::MAX).is_err());
    }

    #[test]
    fn test_session_ambr_pbps_units() {
        let ambr = SessionAmbr::from_raw_fields(0x16, 0x0002, 0x19, 0x0001);
        assert_eq!(ambr.downlink_unit().effective(), SessionAmbrUnit::Pbps4);
        assert_eq!(ambr.downlink_kbps(), Some(8_000_000_000_000));
        assert_eq!(ambr.uplink_unit().effective(), SessionAmbrUnit::Pbps256);
        assert_eq!(ambr.uplink_kbps(), Some(256_000_000_000_000));

        // TS 24.501 §9.11.4.14: "Other values shall be interpreted as
        // multiples of 256 Pbps".
        let other = SessionAmbr::from_raw_fields(0x1a, 0x0001, 0xff, 0x0002);
        assert_eq!(other.downlink_unit().effective(), SessionAmbrUnit::Pbps256);
        assert_eq!(other.downlink_kbps(), Some(256_000_000_000_000));
        assert_eq!(other.uplink_unit().effective(), SessionAmbrUnit::Pbps256);
        assert_eq!(other.uplink_kbps(), Some(512_000_000_000_000));
        assert_eq!(SessionAmbrUnit::named(0x1a), None);
        assert_eq!(SessionAmbrUnit::named(0x19), Some(SessionAmbrUnit::Pbps256));
        let rate = QosFlowBitRate {
            unit: 0x80,
            value: 1,
        };
        assert_eq!(rate.unit_value().effective(), SessionAmbrUnit::Pbps256);
        // A sender uses the defined units only.
        assert!(N3QaiParameter::from_value(N3QaiParameterValue::GfbrUplink(rate)).is_err());
        let description = QosFlowDescription {
            qfi: 1,
            op_code: QosFlowOpCode::Create,
            e_flag: true,
            params: vec![QosFlowParameter::FiveQi(9), QosFlowParameter::GfbrUl(rate)],
        };
        assert!(QosFlowDescriptions::from_descriptions(&[description]).is_err());
    }

    #[test]
    fn test_eps_security_algorithms() {
        let sa = EpsNasSecurityAlgorithms::from_algorithms(Algorithm::Aes, Algorithm::Aes);
        assert_eq!(sa.ciphering(), Ok(Algorithm::Aes));
        assert_eq!(sa.integrity(), Ok(Algorithm::Aes));
        assert_eq!(sa.value, 0x22);
        // Spare bits 8 and 4 (TS 24.301 §9.9.3.23) are ignored on receipt
        // and reported to senders.
        let spare = EpsNasSecurityAlgorithms::new(0xaa);
        assert_eq!(spare.ciphering(), Ok(Algorithm::Aes));
        assert_eq!(spare.integrity(), Ok(Algorithm::Aes));
        assert!(!spare.is_well_formed());
        let mut algorithms = SecurityAlgorithms::new(0x11);
        algorithms.set_ciphering(Algorithm::Aes);
        assert_eq!(algorithms.value, 0x21);
    }

    #[test]
    fn test_gprs_timer() {
        // Unit=0b001 (1 min), value=10 → 600 seconds
        let timer = GprsTimer::new((0b001 << 5) | 10);
        assert_eq!(timer.unit(), Some(GprsTimerUnit::OneMinute));
        assert_eq!(timer.timer_value(), 10);
        assert_eq!(timer.to_seconds(), Some(600));

        // Deactivated
        let deactivated = GprsTimer::new(0b111 << 5);
        assert_eq!(deactivated.to_seconds(), None);
    }

    #[test]
    fn test_network_feature_support() {
        // Octet 1: IMS VoPS(1) + non-3GPP VoPS(0) + EMC=01(bits 3-4) + EMF=00 + IWK_N26(0) + MPSI(0)
        // = 0b0000_0101 = 0x05
        let nfs = NetworkFeatureSupport::new(vec![0x05]);
        assert!(nfs.ims_vops_3gpp());
        assert!(!nfs.ims_vops_n3gpp());
        assert_eq!(nfs.emc(), EmergencyServiceSupport::NrOnly);
        assert_eq!(nfs.emf(), EmergencyFallbackSupport::NotSupported);
        assert!(!nfs.iwk_n26());
        assert!(!nfs.mpsi());
    }

    #[test]
    fn test_network_feature_support_octet_2_to_4_accessors() {
        let nfs = NetworkFeatureSupport::new(vec![0x00, 0x03, 0xC3, 0x3F]);
        assert!(nfs.emcn3());
        assert!(nfs.mcsi());
        assert_eq!(
            nfs.restrict_ec(),
            RestrictionOnEnhancedCoverage::NotRestricted
        );
        assert!(!nfs.cp_ciot());
        // The N3 data bit is 0: N3 data transfer supported
        assert!(!nfs.n3_data());
        assert!(!nfs.iphc_cp_ciot());
        assert!(!nfs.up_ciot());
        assert!(nfs.lcs_5g());
        assert!(nfs.ats_ind());
        assert!(!nfs.ehc_cp_ciot());
        assert!(!nfs.ncr());
        assert!(!nfs.piv());
        assert!(!nfs.rpr());
        assert!(nfs.pr());
        assert!(nfs.un_per());
        assert!(nfs.naps());
        assert!(nfs.lcs_upp());
        assert!(nfs.supl());
        assert!(nfs.rslp());
        assert!(nfs.mlcsup());
        assert!(nfs.ef5l());
    }

    #[test]
    fn test_authn_parameter_autn() {
        let autn_bytes = vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, // SQN⊕AK
            0x80, 0x00, // AMF
            0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, // MAC-A
        ];
        let autn = AuthenticationParameterAutn::from_autn(autn_bytes.clone().try_into().unwrap());
        assert_eq!(autn.autn().map(|autn| &autn[..]), Some(&autn_bytes[..]));
        assert_eq!(
            autn.sqn_xor_ak().unwrap(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
        );
        assert_eq!(autn.amf_field().unwrap(), [0x80, 0x00]);
        assert_eq!(
            autn.mac_a().unwrap(),
            &[0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8]
        );
    }

    #[test]
    fn test_auth_failure_parameter() {
        let auts_bytes: [u8; 14] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, // SQN⊕AK*
            0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, // MAC-S
        ];
        let auts = AuthenticationFailureParameter::from_auts(auts_bytes);
        assert_eq!(
            auts.sqn_xor_aks().unwrap(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
        );
        assert_eq!(
            auts.mac_s().unwrap(),
            &[0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8]
        );
    }

    #[test]
    fn test_eap_message() {
        // EAP Success: code=3, id=1, length=4
        let eap = EapMessage::new(vec![0x03, 0x01, 0x00, 0x04]);
        assert_eq!(eap.eap_code(), Some(EapCode::Success));
        assert_eq!(eap.eap_identifier(), Some(1));
        assert_eq!(eap.value.as_slice(), &[0x03, 0x01, 0x00, 0x04]);
    }

    #[test]
    fn test_registration_wait_range() {
        let rwr = RegistrationWaitRange::from_range(10, 60).unwrap();
        assert!(rwr.is_well_formed());
        assert!(RegistrationWaitRange::from_range(61, 62).is_err());
        assert_eq!(rwr.value.len(), 2);
        assert_eq!(rwr.min_timer().unwrap().to_seconds(), Some(10));
        assert_eq!(rwr.max_timer().unwrap().to_seconds(), Some(60));
        assert_eq!(rwr.min_seconds(), Some(10));
        assert_eq!(rwr.max_seconds(), Some(60));
    }

    #[test]
    fn test_paging_restriction_reserved_and_bitmap_width() {
        let reserved = PagingRestriction::new(vec![0x00]);
        assert_eq!(reserved.restriction_type(), None);
        assert_eq!(reserved.restriction_type_raw(), Some(0));
        assert_eq!(reserved.unrestricted_psis(), None);

        let ie = PagingRestriction::new(vec![
            u8::from(PagingRestrictionType::AllRestrictedExceptSpecifiedPduSessions),
            0x01,
            0x80,
            0xFF,
        ]);
        assert_eq!(ie.unrestricted_psis(), Some(vec![15]));
    }

    #[test]
    fn eps_parity_sender_checks_cover_shared_and_corresponding_ies() {
        assert!(ReAttemptIndicator::from_flags(true, false).is_well_formed());
        assert!(!ReAttemptIndicator::new(vec![0x80]).is_well_formed());
        let mut retry = ReAttemptIndicator::new(vec![]);
        retry.set_ratc_not_allowed(true);
        assert!(retry.ratc_not_allowed());
        retry.set_eplmnc_not_allowed(true);
        assert!(retry.eplmnc_not_allowed());

        assert!(ControlPlaneOnlyIndication::control_plane_only().is_well_formed());
        assert!(ControlPlaneOnlyIndication::from_cpoi(false).is_err());
        assert!(ControlPlaneOnlyIndication::from_cpoi(true).unwrap().cpoi());

        assert!(
            AdditionalInformationRequested::from_cipher_key_data_requested(true).is_well_formed()
        );
        assert!(!AdditionalInformationRequested::new(vec![0x80]).is_well_formed());

        assert!(!PagingRestriction::new(vec![0x00]).is_well_formed());
        assert!(
            PagingRestriction::from_restriction(PagingRestrictionType::AllRestricted, &[])
                .unwrap()
                .is_well_formed()
        );
        assert!(
            PagingRestriction::from_restriction(
                PagingRestrictionType::AllRestrictedExceptSpecifiedPduSessions,
                &[1, 15]
            )
            .unwrap()
            .is_well_formed()
        );
        assert!(!PagingRestriction::new(vec![0x03, 0x01, 0x00]).is_well_formed());
    }

    #[test]
    fn test_sor_ack_includes_mac_iue() {
        let sor_mac_iue = [0xAB; 16];
        let ie = SorTransparentContainer::from_ack(true, false, true, sor_mac_iue);
        assert!(ie.sor_data_type_ack());
        assert!(ie.mssi());
        assert!(!ie.mssnpnsi());
        assert!(ie.msssnpnsils());
        assert_eq!(ie.sor_mac_iue(), Some(sor_mac_iue));
        let plmn_list = [0x02, 0xf8, 0x39, 0x00, 0x01];
        let information = SorTransparentContainer::from_information(
            true,
            SorListType::PlmnAccessTechnologyList,
            true,
            false,
            [0xCD; 16],
            0x1234,
            &plmn_list,
        )
        .unwrap();
        assert_eq!(information.sor_header(), Some(0x0e));
        assert_eq!(information.sor_mac_iausf(), Some([0xCD; 16]));
        assert_eq!(information.counter_sor(), Some(0x1234));
        assert_eq!(information.plmn_list_payload(), Some(plmn_list.as_slice()));
        assert!(information.is_well_formed_for(SorTransparentContainerDirection::NetworkToUe));
        assert!(matches!(
            information.parse(),
            Some(SorTransparentContainerContents::Information {
                list_indication: true,
                list_type: SorListType::PlmnAccessTechnologyList,
                acknowledgement_requested: true,
                additional_parameters: false,
                ..
            })
        ));
    }

    #[test]
    fn test_sor_secured_packet_of_a_short_container_is_none() {
        // REGISTRATION COMPLETE with a 17-octet SOR acknowledgement
        // (TS 24.501 §9.11.3.51: SOR header and SOR-MAC-IUE).
        let pdu = hex::decode("7e00437300110100112233445566778899aabbccddeeff").unwrap();
        let crate::nas_5gs::Message::Gmm(
            _,
            crate::nas_5gs::GmmMessage::RegistrationComplete(complete),
        ) = crate::nas_5gs::Message::decode(&pdu).unwrap()
        else {
            panic!("expected REGISTRATION COMPLETE");
        };
        let sor = complete.sor_transparent_container.unwrap();
        assert!(sor.sor_data_type_ack());
        assert_eq!(sor.secured_packet(), None);
        assert_eq!(
            SorTransparentContainer::new(vec![0x00; 3]).secured_packet(),
            None
        );
    }

    #[test]
    fn test_sor_acknowledgement_receiver_ignores_extra_octets() {
        // REGISTRATION COMPLETE with an 18-octet SOR acknowledgement: the
        // octet after SOR-MAC-IUE is ignored on receipt and reported by
        // validate().
        let pdu = hex::decode("7e00437300120100112233445566778899aabbccddeeffff").unwrap();
        let crate::nas_5gs::Message::Gmm(
            _,
            crate::nas_5gs::GmmMessage::RegistrationComplete(complete),
        ) = crate::nas_5gs::Message::decode(&pdu).unwrap()
        else {
            panic!("expected REGISTRATION COMPLETE");
        };
        let sor = complete.sor_transparent_container.unwrap();
        assert_eq!(
            sor.sor_mac_iue(),
            Some(
                hex::decode("00112233445566778899aabbccddeeff")
                    .unwrap()
                    .try_into()
                    .unwrap()
            )
        );
        assert!(!sor.is_well_formed());
    }

    #[test]
    fn test_ds_tt_mac_address() {
        let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let ie = DsTtEthernetPortMacAddress::from_mac_address(mac);
        assert_eq!(ie.mac_address().unwrap(), mac);
    }

    #[test]
    fn test_pdu_session_pair_id() {
        let ie = PduSessionPairId::from_pair_id(5);
        assert_eq!(ie.pair_id(), Some(5));
    }

    #[test]
    fn test_truncated_tmsi_config() {
        // TS 24.501 §9.11.3.70: set ID length in upper nibble, pointer length in lower.
        let ie = Truncated5gSTmsiConfiguration::new(vec![(6 << 4) | 4]);
        assert_eq!(ie.truncated_amf_set_id_length(), 6);
        assert_eq!(ie.truncated_amf_pointer_length(), 4);
        assert!(ie.is_well_formed());
        assert_eq!(
            Truncated5gSTmsiConfiguration::try_from_lengths(6, 4),
            Ok(ie)
        );
        assert!(Truncated5gSTmsiConfiguration::try_from_lengths(4, 3).is_err());
    }

    #[test]
    fn test_nid_raw_helpers() {
        let nid = Nid::from_nid_value("1a32547698ba").unwrap();
        assert_eq!(nid.assignment_mode_raw(), 0x01);
        assert_eq!(nid.nid_value(), "1a32547698ba");

        let mut nid = nid;
        nid.set_assignment_mode_raw(0x02).unwrap();
        assert_eq!(nid.assignment_mode_raw(), 0x02);
        assert_eq!(nid.value.as_slice()[0], 0xA2);
    }

    #[test]
    fn test_ue_request_type_ignores_spare_bits() {
        let ie = UeRequestType::new(vec![0x12]);
        assert_eq!(ie.request_type_raw(), 0x02);
        assert_eq!(
            ie.request_type().effective(),
            UeRequestTypeValue::RejectionOfPaging
        );
        assert!(!ie.is_well_formed());
        let ie =
            UeRequestType::from_request_type(UeRequestTypeValue::NasSignallingConnectionRelease)
                .unwrap();
        assert_eq!(ie.value.as_slice(), &[0x01]);
    }

    #[test]
    fn test_tv1_setters_keep_spare_bits() {
        // A setter writes the bits of its field and keeps the others, spare
        // ones too.
        let mut access = AccessType::new(0x0F);
        access
            .set_access_type(AccessTypeValue::Non3GppAccess)
            .unwrap();
        assert_eq!(access.value, 0x0E);

        let mut pdu = PduSessionType::new(0x0F);
        pdu.set_session_type(PduSessionTypeValue::Ethernet).unwrap();
        assert_eq!(pdu.value, 0x0D);

        let mut ssc = SscMode::new(0x0F);
        ssc.set_mode(SscModeValue::Ssc3).unwrap();
        assert_eq!(ssc.value, 0x0B);

        let mut request = RequestType::new(0x0F);
        assert_eq!(request.request_type_raw(), 0x07);
        assert_eq!(request.request_type().name(), None);
        request
            .set_request_type(RequestTypeValue::ExistingPduSession)
            .unwrap();
        assert_eq!(request.value, 0x0A);
    }

    #[test]
    fn test_request_type_reserved_code_is_raw_only() {
        assert_eq!(
            RequestTypeValue::from_value(0x00).effective(),
            RequestTypeValue::InitialRequest
        );
        assert_eq!(RequestTypeValue::from_value(0x07).effective().name(), None);
        assert_eq!(RequestTypeValue::named(0x07), None);

        let reserved = RequestType::new(0x07);
        assert_eq!(reserved.request_type().effective().name(), None);
        assert_eq!(reserved.request_type_raw(), 0x07);
    }

    #[test]
    fn test_strict_spare_bit_validators_and_fallible_builders() {
        let packet_filters = MaximumNumberOfSupportedPacketFilters::from_max_filters(1024).unwrap();
        assert_eq!(packet_filters.max_filters(), 1024);
        assert!(packet_filters.spare_bits_are_zero());
        assert!(packet_filters.validate_strict().is_ok());
        assert!(MaximumNumberOfSupportedPacketFilters::from_max_filters(16).is_err());
        assert!(MaximumNumberOfSupportedPacketFilters::from_max_filters(1025).is_err());
        assert!(
            MaximumNumberOfSupportedPacketFilters::new(vec![0x00, 0x01])
                .validate_strict()
                .is_err()
        );

        let subgroup = LpWuspsAssistanceInformation::from_paging_subgroup_id(30).unwrap();
        assert_eq!(subgroup.paging_subgroup_id(), Some(30));
        assert!(LpWuspsAssistanceInformation::from_paging_subgroup_id(31).is_err());

        let probability =
            LpWuspsAssistanceInformation::from_ue_paging_probability_information(20).unwrap();
        assert_eq!(probability.ue_paging_probability_information(), Some(20));
        assert!(LpWuspsAssistanceInformation::from_ue_paging_probability_information(21).is_err());

        let status = LpWusStatus::from_disabled(true);
        assert!(status.lp_wus_disabled());
        assert!(status.spare_bits_are_zero());
        assert!(status.validate_strict().is_ok());
        assert!(LpWusStatus::new(0x02).validate_strict().is_err());
    }

    #[test]
    fn test_ip_header_compression_configuration_from_data() {
        let ie = IpHeaderCompressionConfiguration::new(vec![0x01, 0x00, 0x02]);
        assert!(ie.profiles().p0002);
        assert_eq!(ie.max_cid(), 2);
    }

    #[test]
    fn test_timezone_roundtrip() {
        // +32 quarter-hours (UTC+8)
        let tz = TimeZone::from_quarter_hours(32).unwrap();
        assert_eq!(tz.quarter_hours(), 32);

        // -32 quarter-hours (UTC-8)
        let tz = TimeZone::from_quarter_hours(-32).unwrap();
        assert_eq!(tz.quarter_hours(), -32);

        // +8 quarter-hours (UTC+2) — this was broken before (units digit=8)
        let tz = TimeZone::from_quarter_hours(8).unwrap();
        assert_eq!(tz.quarter_hours(), 8);

        // +48 quarter-hours (UTC+12) — units digit=8
        let tz = TimeZone::from_quarter_hours(48).unwrap();
        assert_eq!(tz.quarter_hours(), 48);

        // -48 quarter-hours (UTC-12)
        let tz = TimeZone::from_quarter_hours(-48).unwrap();
        assert_eq!(tz.quarter_hours(), -48);

        // 0 quarter-hours (UTC)
        let tz = TimeZone::from_quarter_hours(0).unwrap();
        assert_eq!(tz.quarter_hours(), 0);

        // +9 quarter-hours — units digit=9
        let tz = TimeZone::from_quarter_hours(9).unwrap();
        assert_eq!(tz.quarter_hours(), 9);
        assert!(TimeZone::from_quarter_hours(80).is_err());
        assert!(TimeZone::from_quarter_hours(-128).is_err());
    }

    #[test]
    fn test_timezone_and_time_roundtrip() {
        let mut tzt = TimeZoneAndTime::default();
        tzt.set_year(26);
        tzt.set_month(4);
        tzt.set_day(6);
        tzt.set_hour(14);
        tzt.set_minute(30);
        tzt.set_second(0);
        tzt.set_timezone_quarter_hours(32).unwrap();
        assert_eq!(tzt.year(), 26);
        assert_eq!(tzt.month(), 4);
        assert_eq!(tzt.day(), 6);
        assert_eq!(tzt.hour(), 14);
        assert_eq!(tzt.minute(), 30);
        assert_eq!(tzt.second(), 0);
        assert_eq!(tzt.timezone_quarter_hours(), 32);

        // Negative timezone
        let mut tzt = TimeZoneAndTime::default();
        tzt.set_year(26);
        tzt.set_month(1);
        tzt.set_day(1);
        tzt.set_timezone_quarter_hours(-20).unwrap();
        assert_eq!(tzt.timezone_quarter_hours(), -20);
        assert!(tzt.set_timezone_quarter_hours(80).is_err());
    }

    #[test]
    fn test_imei_roundtrip() {
        let identity = MobileIdentity::from_imei("123456789012345").unwrap();
        assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::Imei));
        let decoded = identity.as_imei().unwrap();
        assert_eq!(decoded.as_str(), "123456789012345");
        assert!(MobileIdentity::from_imei("123456789012345").is_ok());
        assert!(MobileIdentity::from_imei("12345678901234").is_err());
        assert!(MobileIdentity::from_imei("12345678901234x").is_err());
        assert_eq!(
            MobileIdentity::from_imei_tac_snr("12345678901234")
                .unwrap()
                .as_imei()
                .map(|imei| imei.to_string()),
            Some("123456789012340".into())
        );
        assert!(MobileIdentity::from_imei_tac_snr("1234567890123").is_err());
    }

    #[test]
    fn test_imeisv_roundtrip() {
        let identity = MobileIdentity::from_imeisv("1234567890123456").unwrap();
        assert_eq!(
            identity.identity_type(),
            Some(MobileIdentityType5gs::Imeisv)
        );
        let decoded = identity.as_imeisv().unwrap();
        assert_eq!(decoded.as_str(), "1234567890123456");
        assert!(MobileIdentity::from_imeisv("1234567890123456").is_ok());
        assert!(MobileIdentity::from_imeisv("123456789012345").is_err());
        assert!(MobileIdentity::from_imeisv("123456789012345x").is_err());
    }

    #[test]
    fn test_suci_roundtrip() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let imsi = ImsiSuci::null(plmn, RoutingIndicator::default(), "0000000005").unwrap();
        let suci = Suci::Imsi(imsi.clone());
        let identity = MobileIdentity::from_suci(&suci).unwrap();
        assert_eq!(
            identity.value,
            hex::decode("0102f839f0ff00000000000050").unwrap()
        );
        assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::Suci));
        let Some(Suci::Imsi(parsed)) = identity.as_suci() else {
            panic!("expected IMSI-form SUCI");
        };
        assert_eq!((parsed.plmn().mcc(), parsed.plmn().mnc()), ("208", "93"));
        assert!(parsed.protection_scheme().is_null());
        assert_eq!(parsed.msin(), Some("0000000005"));
        assert_eq!(parsed, imsi);
    }

    #[test]
    fn a_suci_of_a_scheme_that_conceals_has_a_key_identifier_of_1_to_254() {
        // TS 23.003 §2.2B: the home network public key identifier "shall be
        // set to the value 0 if and only if null protection scheme is used".
        // Open5GS (157f611a5, lib/sbi/conv.c) takes 1 to 254 and the UDM of
        // free5GC (bdcc8bc, pkg/suci/suci.go) refuses below 1. A REGISTRATION
        // REQUEST whose SUCI conceals with the key 0 has a mandatory IE that
        // is syntactically incorrect (TS 24.501 §7.5.2).
        let mut pdu = hex::decode("7e00410100350102f839f0ff0100").unwrap();
        pdu.extend_from_slice(&[0x11; 32]); // ECC ephemeral public key
        pdu.extend_from_slice(&hex::decode("22334455667788990011223344").unwrap());
        assert_eq!(
            crate::nas_5gs::Message::decode(&pdu).unwrap_err(),
            Error::InvalidMandatoryIe {
                ie: IeName::of("fgs_mobile_identity"),
                fault: crate::common::IeFault::Syntax,
                reason: Some(Box::new(
                    "invalid home-network-public-key-identifier: expected 1 to 254 for a scheme \
                     that conceals, found 0"
                        .into()
                )),
            }
        );
        let mut value = pdu[6..].to_vec();
        let identity = MobileIdentity::new(value.clone());
        assert_eq!(identity.as_suci(), None);
        assert!(!identity.is_well_formed());
        // With the key 1, it is one
        value[7] = 1;
        let identity = MobileIdentity::new(value);
        let Some(Suci::Imsi(suci)) = identity.as_suci() else {
            panic!("expected IMSI-form SUCI");
        };
        assert_eq!(suci.protection_scheme(), ProtectionScheme::PROFILE_A);
        assert_eq!(suci.home_network_public_key_identifier(), 1);
        assert!(identity.is_well_formed());
        assert_eq!(
            MobileIdentity::from_suci(&Suci::Imsi(suci)).unwrap(),
            identity
        );
        // And it cannot be made with the key 0
        let output = identity.value[8..].to_vec();
        let concealed = ImsiSuci::concealed(
            Plmn::new("208", "93").unwrap(),
            RoutingIndicator::default(),
            ProtectionScheme::PROFILE_A,
            0,
            output,
        );
        assert_eq!(
            concealed.unwrap_err().member,
            "home-network-public-key-identifier"
        );
    }

    #[test]
    fn test_suci_nai_roundtrip() {
        let nai = "type1.rid678.schid0.useriduser17@example.com";
        let identity = MobileIdentity::from_suci_nai(nai).unwrap();
        assert_eq!(identity.value[0], 0x11);
        assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::Suci));
        let Some(Suci::Nai(suci)) = identity.as_suci() else {
            panic!("expected a SUCI that is a NAI");
        };
        assert_eq!(suci.supi_type(), SupiType::NetworkSpecific);
        assert_eq!(suci.to_string(), nai);
        assert_eq!(identity.suci_nai(), Some((SupiType::NetworkSpecific, nai)));
        assert_eq!(identity.plmn(), None);
        // A NAI of an IMSI has no mobile identity: that of an IMSI has its PLMN
        let imsi = "type0.rid678.schid0.userid0000000001@5gc.mnc093.mcc208.3gppnetwork.org";
        assert_eq!(
            MobileIdentity::from_suci_nai(imsi).unwrap_err().member,
            "supi-type"
        );
    }

    #[test]
    fn test_suci_supi_format_unused_values_fall_back_to_imsi() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let tbcd = plmn.to_nas_octets();
        let mut value = vec![0x41]; // SUPI format=4, type=SUCI.
        value.extend_from_slice(&tbcd);
        value.extend_from_slice(&[0xF0, 0xFF]);
        value.push(ProtectionScheme::NULL.identifier());
        value.push(0x00);
        value.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x50]);

        let identity = MobileIdentity::new(value);
        assert!(SupiType::from_nas_format(4).is_err());
        assert_eq!(identity.supi_type(), Some(SupiType::Imsi));
        match identity.as_suci().unwrap() {
            Suci::Imsi(parsed) => assert_eq!(parsed.plmn().mcc(), "208"),
            Suci::Nai(_) => panic!("unused SUPI format values shall be interpreted as IMSI"),
        }
        // A sender writes the SUPI format of an IMSI
        assert!(!identity.is_well_formed());
    }

    #[test]
    fn test_mac_address_mobile_identity_mauri() {
        let mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let mut identity = MobileIdentity::from_mac_address_with_mauri(mac, true);
        assert_eq!(identity.as_mac_address(), Some(mac));
        assert_eq!(identity.mauri(), Some(true));
        identity.set_mauri(false).unwrap();
        assert_eq!(identity.mauri(), Some(false));
    }

    #[test]
    fn test_no_identity() {
        let identity = MobileIdentity::from_no_identity();
        assert_eq!(
            identity.identity_type(),
            Some(MobileIdentityType5gs::NoIdentity)
        );
    }

    /// The realm and the username of the NAI of a SUCI follow the grammar of
    /// RFC 7542 §2.2.
    ///
    /// With the `idna` feature they must also be in normalization form C, and
    /// the realm must be one that IDNA accepts. The feature changes nothing
    /// else.
    #[test]
    fn an_nai_is_checked_by_its_grammar_and_with_idna_as_a_name() {
        let realm_is_taken = |realm: &str| {
            let nai = format!("type1.rid0.schid0.useriduser@{realm}");
            MobileIdentity::from_suci_nai(&nai).is_ok()
        };
        let username_is_taken = |username: &str| {
            let nai = format!("type1.rid0.schid0.userid{username}@example.com");
            MobileIdentity::from_suci_nai(&nai).is_ok()
        };
        for realm in [
            "example.com",
            "5gc.mnc093.mcc208.3gppnetwork.org",
            "EXAMPLE.Com",
            "a-b.c9",
            "b\u{fc}cher.example",
            "xn--bcher-kva.example",
            "B\u{dc}CHER.example", // capitals: the case of a domain name is not significant
        ] {
            assert!(realm_is_taken(realm), "{realm}");
        }
        for realm in [
            "example", "example.", ".com", "a..b", "-a.com", "a-.com", "a_b.com",
        ] {
            assert!(!realm_is_taken(realm), "{realm}");
        }
        assert!(username_is_taken("r\u{e9}seau.1"));
        assert!(!username_is_taken("a b") && !username_is_taken("a..b"));

        let as_a_name = cfg!(feature = "idna");
        for realm in [
            "bu\u{308}cher.example", // u and a combining diaeresis
            "\u{ff45}xample.com",    // a fullwidth letter
            "xn--a.example",         // no Punycode
        ] {
            assert_eq!(realm_is_taken(realm), !as_a_name, "{realm:?}");
        }
        assert_eq!(username_is_taken("re\u{301}seau"), !as_a_name);
    }

    #[test]
    fn a_suci_prints_as_the_service_based_interfaces_write_it() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let null = ImsiSuci::null(plmn, RoutingIndicator::default(), "0000000005").unwrap();
        assert_eq!(
            Suci::Imsi(null).to_string(),
            "suci-0-208-93-0-0-0-0000000005"
        );
        // The scheme is one hexadecimal digit (`SupiOrSuci` of TS 29.571)
        let scheme = ProtectionScheme::new(12).unwrap();
        let operator =
            ImsiSuci::concealed(plmn, RoutingIndicator::default(), scheme, 1, vec![0xab]).unwrap();
        assert_eq!(Suci::Imsi(operator).to_string(), "suci-0-208-93-0-c-1-ab");
    }

    #[test]
    fn test_service_type() {
        // Verify 4-bit masking works for all defined values
        assert_eq!(
            ServiceTypeValue::from_value(0x00).effective(),
            ServiceTypeValue::Signalling
        );
        assert_eq!(
            ServiceTypeValue::from_value(0x04).effective(),
            ServiceTypeValue::EmergencyServicesFallback
        );
        assert_eq!(
            ServiceTypeValue::from_value(0x06).effective(),
            ServiceTypeValue::ElevatedSignalling
        );
        assert_eq!(
            ServiceTypeValue::from_value(0x07).effective(),
            ServiceTypeValue::Signalling
        );
        assert_eq!(
            ServiceTypeValue::from_value(0x08).effective(),
            ServiceTypeValue::Signalling
        );
        assert_eq!(
            ServiceTypeValue::from_value(0x09).effective(),
            ServiceTypeValue::Data
        );
        assert_eq!(
            ServiceTypeValue::from_value(0x0A).effective(),
            ServiceTypeValue::Data
        );
        assert_eq!(
            ServiceTypeValue::from_value(0x0B).effective(),
            ServiceTypeValue::Data
        );
        assert_eq!(ServiceTypeValue::named(0x07), None);
        assert_eq!(ServiceTypeValue::named(0x08), None);
        assert_eq!(ServiceTypeValue::named(0x0B), None);
        assert_eq!(ServiceTypeValue::from_value(0x0F).effective().name(), None); // undefined
    }

    #[test]
    fn test_pdu_address_builders() {
        let addr = PduAddress::from_ipv4([10, 0, 0, 1]);
        assert_eq!(addr.session_type(), Some(PduSessionTypeValue::Ipv4));
        assert_eq!(addr.ipv4(), Some([10, 0, 0, 1]));

        let addr6 = PduAddress::from_ipv6_iid([0; 8]);
        assert_eq!(addr6.session_type(), Some(PduSessionTypeValue::Ipv6));
        assert!(addr6.ipv6_interface_id().is_some());

        let addr46 = PduAddress::from_ipv4v6([1; 8], [192, 168, 1, 1]);
        assert_eq!(addr46.session_type(), Some(PduSessionTypeValue::Ipv4v6));
        assert_eq!(addr46.ipv4(), Some([192, 168, 1, 1]));
        assert!(addr46.is_well_formed());
        assert!(addr46.receiver_syntax_is_valid());
        let short_ipv6 = PduAddress::new(vec![0x02, 0, 0, 0, 0]);
        assert!(!short_ipv6.receiver_syntax_is_valid());
        let mut extended = PduAddress::from_ipv6_iid([0; 8]);
        extended.value.push(0xAA);
        assert!(extended.receiver_syntax_is_valid());
        assert!(!extended.is_well_formed());
        let ipv4_with_lla =
            PduAddress::from_ipv4_with_smf_ipv6_link_local_address([192, 0, 2, 1], [0xFE; 16]);
        assert!(ipv4_with_lla.receiver_syntax_is_valid());
        assert!(ipv4_with_lla.is_well_formed());
        assert_eq!(ipv4_with_lla.ipv4(), Some([192, 0, 2, 1]));
        assert_eq!(
            ipv4_with_lla.smf_ipv6_link_local_address(),
            Some([0xFE; 16])
        );
        assert!(addr46.ipv6_interface_id().is_some());
    }

    #[test]
    fn test_drx_value_enum() {
        assert_eq!(
            Some(DrxValue::from_value(0x00).effective()),
            Some(DrxValue::NotSpecified)
        );
        assert_eq!(
            Some(DrxValue::from_value(0x04).effective()),
            Some(DrxValue::Cycle256)
        );
        assert_eq!(
            Some(DrxValue::from_value(0x05).effective()),
            Some(DrxValue::NotSpecified)
        );
        assert_eq!(DrxValue::named(0x05), None);
    }

    #[test]
    fn test_gprs_timer_reserved_unit() {
        // Unit=3 is reserved per TS 24.008 §10.5.7.3:
        // "All other values shall be interpreted as multiples of 1 minute"
        let timer = GprsTimer::new(0b011 << 5 | 5);
        assert_eq!(timer.unit(), Some(GprsTimerUnit::OneMinute));
        assert_eq!(timer.to_seconds(), Some(300)); // 5 minutes
    }

    #[test]
    fn test_fgmm_capability_builder() {
        let cap = GmmCapability::from_flags(true, false, false, false, false, false, false, true);
        assert!(cap.sgc());
        assert!(!cap.iphc_cp_ciot());
        assert!(cap.s1_mode());
    }

    #[test]
    fn test_network_feature_support_full() {
        let nfs = NetworkFeatureSupport::from_features(
            true,
            false,
            EmergencyServiceSupport::NotSupported,
            EmergencyFallbackSupport::NotSupported,
            false,
            false,
            true,
            true,
        )
        .unwrap();
        assert!(nfs.ims_vops_3gpp());
        assert!(nfs.mcsi());
        assert!(nfs.emcn3());
    }

    #[test]
    fn test_mobile_identity_receiver_prefix_and_checked_builders() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let guti = Guti5g::new(plmn, 1, 0x03ff, 0x3f, 1).unwrap();
        let mut raw = MobileIdentity::from_guti(guti).value;
        raw.push(0xaa);
        assert_eq!(MobileIdentity::new(raw).as_guti(), Some(guti));
        // The AMF set ID has 10 bits and the AMF pointer 6
        assert_eq!(
            Guti5g::new(plmn, 1, 0x0400, 0x3f, 1).unwrap_err().member,
            "amf-set-id"
        );
        assert_eq!(
            Guti5g::new(plmn, 1, 0x03ff, 0x40, 1).unwrap_err().member,
            "amf-pointer"
        );

        let s_tmsi = STmsi5g::new(0x03ff, 0x3f, 2).unwrap();
        let mut raw = MobileIdentity::from_s_tmsi(s_tmsi).value;
        raw.push(0xaa);
        assert_eq!(MobileIdentity::new(raw).as_s_tmsi(), Some(s_tmsi));
        assert!(STmsi5g::new(0x0400, 0x3f, 2).is_err());

        let mut mac = MobileIdentity::from_mac_address([1, 2, 3, 4, 5, 6]).value;
        mac.push(0xaa);
        assert_eq!(
            MobileIdentity::new(mac).as_mac_address(),
            Some([1, 2, 3, 4, 5, 6])
        );

        let mut eui = MobileIdentity::from_eui64([1, 2, 3, 4, 5, 6, 7, 8]).value;
        eui.push(0xaa);
        assert_eq!(
            MobileIdentity::new(eui).as_eui64(),
            Some([1, 2, 3, 4, 5, 6, 7, 8])
        );
    }

    #[test]
    fn test_suci_and_plmn_checked_construction() {
        // A reserved scheme is no scheme, and the identifier has 4 bits
        assert!(ProtectionScheme::new(3).is_err() && ProtectionScheme::new(16).is_err());
        assert_eq!(ProtectionScheme::new(0x0c).unwrap().identifier(), 0x0c);
        assert_eq!(
            Plmn::from_digits([16, 0, 8], &[9, 3])
                .unwrap_err()
                .to_string(),
            "invalid mcc: expected a digit from 0 to 9, found 0x10"
        );

        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let null = ImsiSuci::null(plmn, RoutingIndicator::default(), "1").unwrap();
        let identity = MobileIdentity::from_suci(&Suci::Imsi(null)).unwrap();
        assert_eq!(identity.value, hex::decode("0102f839f0ff0000f1").unwrap());
        // A routing indicator of five digits, an MSIN that makes more than 15
        // digits with its PLMN
        assert!(RoutingIndicator::new("12345").is_err());
        assert!(ImsiSuci::null(plmn, RoutingIndicator::default(), &"1".repeat(11)).is_err());
        // Octets that no sender writes: a routing indicator without a digit,
        // a key identifier 255, the key identifier 0 of a scheme that conceals
        for octets in [
            "0102f839ffff000021",
            "0102f839000001ff21",
            "0102f8390000010021",
        ] {
            let identity = MobileIdentity::new(hex::decode(octets).unwrap());
            assert!(!identity.is_well_formed(), "{octets}");
            assert_eq!(identity.as_suci(), None, "{octets}");
        }
        // A key identifier that is not 0 under the null scheme, a reserved
        // scheme, an MSIN that is not its digits
        for octets in [
            "0102f839000000012100",
            "0102f839f0ff030121",
            "0102f839f0ff0000aa",
        ] {
            let identity = MobileIdentity::new(hex::decode(octets).unwrap());
            assert_eq!(identity.as_suci(), None, "{octets}");
        }
        assert!(MobileIdentity::from_suci_nai("bad@@realm").is_err());
        assert_eq!(
            MobileIdentity::from_suci_nai("type1.rid0.schid0.useridexample@example..invalid")
                .unwrap_err()
                .member,
            "realm"
        );
    }

    #[test]
    fn test_nssai_and_qos_flow_checked_parsers() {
        assert!(Nssai::new(vec![0]).try_parse_all().is_none());
        assert!(Nssai::from_snssais(&[]).is_err());
        assert!(Nssai::from_snssais(&[SNssai::new(Vec::new())]).is_err());

        let malformed = QosFlowDescriptions::new(hex::decode("01204101020900").unwrap());
        assert!(malformed.try_descriptions().is_none());

        let invalid_five_qi = [QosFlowDescription {
            qfi: 1,
            op_code: QosFlowOpCode::Create,
            e_flag: true,
            params: vec![QosFlowParameter::FiveQi(0)],
        }];
        assert!(QosFlowDescriptions::from_descriptions(&invalid_five_qi).is_err());

        let invalid_ebi = [QosFlowDescription {
            qfi: 1,
            op_code: QosFlowOpCode::Create,
            e_flag: true,
            params: vec![QosFlowParameter::EpsBearerId(0)],
        }];
        assert!(QosFlowDescriptions::from_descriptions(&invalid_ebi).is_err());
    }

    #[test]
    fn test_requested_mbs_typed_wire_values() {
        let wire = hex::decode("06c0000201ef010203").unwrap();
        let ie = RequestedMbsContainer::new(wire.clone());
        assert_eq!(
            ie.try_sessions(),
            Some(vec![RequestedMbsSession {
                operation: RequestedMbsOperation::Join,
                session_id: RequestedMbsSessionId::Ipv4 {
                    source: [192, 0, 2, 1],
                    destination: [239, 1, 2, 3],
                },
            }])
        );
        assert_eq!(
            RequestedMbsContainer::try_from_sessions(&ie.sessions())
                .unwrap()
                .value,
            wire
        );

        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let records = vec![
            RequestedMbsSession {
                operation: RequestedMbsOperation::Leave,
                session_id: RequestedMbsSessionId::Tmgi(MbsTmgi {
                    service_id: [1, 2, 3],
                    plmn: Some(plmn),
                }),
            },
            RequestedMbsSession {
                operation: RequestedMbsOperation::Join,
                session_id: RequestedMbsSessionId::Ipv6 {
                    source: [0x11; 16],
                    destination: [0x22; 16],
                },
            },
        ];
        let encoded = RequestedMbsContainer::try_from_sessions(&records).unwrap();
        assert_eq!(encoded.try_sessions(), Some(records));
        assert!(encoded.is_well_formed());
    }

    #[test]
    fn test_received_mbs_typed_roundtrip_and_fallbacks() {
        let simple = ReceivedMbsContainer::new(vec![0x02, 0x00, 0x03, 1, 2, 3]);
        assert_eq!(
            simple.try_sessions(),
            Some(vec![ReceivedMbsSession {
                decision: MbsDecision::JoinAccepted,
                rejection_cause: None,
                tmgi: MbsTmgi {
                    service_id: [1, 2, 3],
                    plmn: None,
                },
                ipv4: None,
                ipv6: None,
                service_area: None,
                timer: None,
                security_keys: Vec::new(),
            }])
        );

        let fallback = ReceivedMbsContainer::new(vec![0xe7, 0xe6, 0x03, 1, 2, 3]);
        let record = &fallback.try_sessions().unwrap()[0];
        assert_eq!(record.decision, MbsDecision::NoIndication);
        assert_eq!(record.rejection_cause, None);
        assert_eq!(record.timer, None);
        assert!(!fallback.is_well_formed());

        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let records = vec![ReceivedMbsSession {
            decision: MbsDecision::JoinAccepted,
            rejection_cause: None,
            tmgi: MbsTmgi {
                service_id: [4, 5, 6],
                plmn: Some(plmn),
            },
            ipv4: Some(([192, 0, 2, 1], [239, 1, 2, 3])),
            ipv6: None,
            service_area: Some(MbsServiceArea::TaiAndNrCgi {
                tais: vec![TaiListEntry::OnePlmnNonConsecutive {
                    plmn,
                    tacs: vec![1],
                }],
                nr_cgis: vec![MbsNrCgi {
                    nr_cell_id: 0x0a_bcde_f012,
                    plmn,
                }],
            }),
            timer: Some(MbsTimer::StartTime([1, 2, 3, 4, 5, 6])),
            security_keys: vec![MbsSecurityKeySet {
                key_domain_id: [1, 2, 3],
                msk_id: [4, 5, 6, 7],
                msk: [8; 16],
                mtk_id: Some([9, 10]),
                encrypted_mtk: Some([11; 16]),
            }],
        }];
        let encoded = ReceivedMbsContainer::try_from_sessions(&records).unwrap();
        assert_eq!(encoded.try_sessions(), Some(records));
        assert!(encoded.is_well_formed());
    }

    #[test]
    fn test_ue_ds_tt_residence_time_typed_overflow() {
        let ie = UeDsTtResidenceTime::new(hex::decode("ffffffffffffff7f").unwrap());
        assert!(ie.is_overflow());
        assert_eq!(ie.correction_field(), Some(DsTtCorrectionField::OVERFLOW));
        assert_eq!(UeDsTtResidenceTime::overflow().value, ie.value);

        let field = DsTtCorrectionField::from_wire_bytes([1, 2, 3, 4, 5, 6, 7, 8]);
        let ie = UeDsTtResidenceTime::from_correction_field(field);
        assert_eq!(ie.correction_field(), Some(field));
        assert!(ie.is_well_formed());

        let mut excess = ie.value.clone();
        excess.push(9);
        assert_eq!(
            UeDsTtResidenceTime::new(excess).correction_field(),
            Some(field)
        );
    }

    #[test]
    fn test_uplink_data_status_skips_spare_psi_zero() {
        assert!(UplinkDataStatus::from_sessions(&[0, 1, 15]).is_err());
        let status = UplinkDataStatus::from_sessions(&[1, 15]).unwrap();
        assert!(!status.has_data(0));
        assert!(status.has_data(1));
        assert!(status.has_data(15));
        assert_eq!(status.sessions_with_data(), vec![1, 15]);
        assert_eq!(status.value[0] & 0x01, 0);

        let received = UplinkDataStatus::new(vec![0x01, 0x00]);
        assert!(!received.has_data(0));
    }

    #[test]
    fn test_nssai_receivers_store_the_first_entries_and_ignore_the_rest() {
        // TS 24.501 §9.11.3.37: the UE stores the first 8 S-NSSAIs of an
        // allowed NSSAI and the first 16 of a configured or pending NSSAI,
        // "and ignore[s] the remaining octets of the information element".
        let sst = |value: u8| [0x01, value];
        let mut eight: Vec<u8> = (1..=8).flat_map(sst).collect();
        eight.push(0xff);
        let nssai = Nssai::new(eight.clone());
        assert!(nssai.try_parse_all().is_none());
        assert!(nssai.receiver_syntax_is_valid());
        assert!(nssai.receiver_syntax_is_valid_for_field("allowed_nssai"));
        assert!(!nssai.receiver_syntax_is_valid_for_field("configured_nssai"));
        assert_eq!(nssai.parse_allowed().len(), 8);
        assert_eq!(nssai.parse_all().len(), 8);

        let seventeen: Vec<u8> = (1..=17).flat_map(sst).collect();
        let nssai = Nssai::new(seventeen);
        assert_eq!(nssai.parse_all().len(), 16);
        assert_eq!(nssai.parse_all()[15].sst, 16);

        let mut three: Vec<u8> = (1..=3).flat_map(sst).collect();
        three.push(0xff);
        assert!(!Nssai::new(three).receiver_syntax_is_valid());

        // §9.11.3.46: the first 8 rejected S-NSSAIs, likewise.
        let mut rejected: Vec<u8> = (1..=8).flat_map(|value| [0x10, value]).collect();
        rejected.push(0xff);
        let rejected = RejectedNssai::new(rejected);
        assert!(rejected.receiver_syntax_is_valid());
        assert!(!rejected.is_well_formed());
        assert_eq!(rejected.entries_raw().len(), 8);
    }

    #[test]
    fn test_pdu_session_reactivation_result_error_cause_skips_unusable_pairs() {
        // TS 24.501 §9.11.3.43: PDU session IDs are coded as in §9.4, where 0
        // assigns none and 16 to 255 are reserved. A receiver keeps the IE
        // and acts on the usable pairs, ignoring a trailing half pair.
        let received = PduSessionReactivationResultErrorCause::new(vec![
            0x00, 0x43, 0x07, 0x43, 0x20, 0x43, 0x08,
        ]);
        assert!(received.receiver_syntax_is_valid());
        assert_eq!(
            received.entries(),
            [(
                7,
                GmmCauseValue::InsufficientResourcesForSpecificSliceAndDnn
            )]
        );
        assert_eq!(received.entries_raw(), [(7, 0x43)]);
        assert!(!received.is_well_formed());
        assert!(
            !PduSessionReactivationResultErrorCause::new(vec![0x07]).receiver_syntax_is_valid()
        );

        // SERVICE ACCEPT keeps it rather than dropping it.
        let wire = [
            0x7e, 0x00, 0x4e, 0x72, 0x00, 0x07, 0x00, 0x43, 0x07, 0x43, 0x20, 0x43, 0x08,
        ];
        let message = crate::nas_5gs::Message::decode(&wire).unwrap();
        let crate::nas_5gs::Message::Gmm(_, crate::nas_5gs::GmmMessage::ServiceAccept(accept)) =
            &message
        else {
            panic!("expected SERVICE ACCEPT");
        };
        let cause = accept
            .pdu_session_reactivation_result_error_cause
            .as_ref()
            .expect("error cause kept");
        assert_eq!(cause.entries_raw(), [(7, 0x43)]);
        assert_eq!(message.encode().unwrap(), wire);
    }

    #[test]
    fn test_pdu_session_reactivation_result_skips_psi_zero() {
        assert!(PduSessionReactivationResult::from_failed_sessions(&[0, 8, 15]).is_err());
        let result = PduSessionReactivationResult::from_failed_sessions(&[8, 15]).unwrap();
        assert!(!result.reactivation_failed(0));
        assert!(result.reactivation_failed(8));
        assert!(result.reactivation_failed(15));
        assert_eq!(result.failed_sessions(), vec![8, 15]);
    }

    #[test]
    fn test_snssai_mapped_sst_roundtrip() {
        // SST + mapped SST (2 bytes, no SD)
        let contents = SNssaiContents {
            sst: 1,
            sd: None,
            mapped_sst: Some(2),
            mapped_sd: None,
        };
        let snssai = contents.to_snssai().unwrap();
        let parsed = snssai.parse().unwrap();
        assert_eq!(parsed.sst, 1);
        assert_eq!(parsed.sd, None);
        assert_eq!(parsed.mapped_sst, Some(2));
    }

    #[test]
    fn test_snssai_full_roundtrip() {
        // SST + SD + mapped SST + mapped SD (8 bytes)
        let contents = SNssaiContents {
            sst: 1,
            sd: Some([0x00, 0x00, 0x01]),
            mapped_sst: Some(2),
            mapped_sd: Some([0x00, 0x00, 0x02]),
        };
        let snssai = contents.to_snssai().unwrap();
        let parsed = snssai.parse().unwrap();
        assert_eq!(parsed.sst, 1);
        assert_eq!(parsed.sd, Some([0x00, 0x00, 0x01]));
        assert_eq!(parsed.mapped_sst, Some(2));
        assert_eq!(parsed.mapped_sd, Some([0x00, 0x00, 0x02]));
    }

    #[test]
    fn test_snssai_sst_sd_mapped_sst_roundtrip() {
        // SST + SD + mapped SST (5 bytes)
        let contents = SNssaiContents {
            sst: 3,
            sd: Some([0xAA, 0xBB, 0xCC]),
            mapped_sst: Some(4),
            mapped_sd: None,
        };
        let snssai = contents.to_snssai().unwrap();
        let parsed = snssai.parse().unwrap();
        assert_eq!(parsed.sst, 3);
        assert_eq!(parsed.sd, Some([0xAA, 0xBB, 0xCC]));
        assert_eq!(parsed.mapped_sst, Some(4));
        assert_eq!(parsed.mapped_sd, None);
    }

    #[test]
    fn test_tai_list_receiver_ignores_spare_bit_8() {
        // TS 24.501 Table 9.11.3.9.1: "Bit 8 of octet 1 is spare and shall
        // be coded as zero."
        let wire = hex::decode("7e0042010154078099f907000001").unwrap();
        let crate::nas_5gs::Message::Gmm(_, crate::nas_5gs::GmmMessage::RegistrationAccept(accept)) =
            crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected REGISTRATION ACCEPT");
        };
        let tai_list = accept.tai_list.unwrap();
        assert!(!tai_list.is_well_formed());
        assert_eq!(
            tai_list.entries(),
            [TaiListEntry::OnePlmnNonConsecutive {
                plmn: crate::common::plmn_at(&[0x99, 0xf9, 0x07]).unwrap(),
                tacs: vec![1],
            }]
        );
    }

    #[test]
    fn test_nsag_accepts_sixteen_s_nssais() {
        // TS 24.501 §9.11.3.87: the S-NSSAI list of an NSAG "consists of one
        // or more S-NSSAIs in the configured NSSAI", which holds up to 16;
        // the 3143-octet maximum of the IE counts 32 NSAGs of 16 S-NSSAIs.
        let mut wire = hex::decode("7e00420101 7c 0016 15 01 12".replace(' ', "")).unwrap();
        wire.extend_from_slice(&[0x01, 0x01].repeat(9));
        wire.push(0x00);
        let crate::nas_5gs::Message::Gmm(_, crate::nas_5gs::GmmMessage::RegistrationAccept(accept)) =
            crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected REGISTRATION ACCEPT");
        };
        let nsag = accept.nsag_information.unwrap();
        assert!(nsag.is_well_formed());
        assert_eq!(nsag.entries()[0].s_nssai, [0x01, 0x01].repeat(9));

        let entry = NsagInfoEntry {
            nsag_id: 1,
            s_nssai: [0x04, 0x01, 0x00, 0x00, 0x01].repeat(16),
            priority: 0,
            tai_list: vec![],
        };
        let built = NsagInformation::from_entries(core::slice::from_ref(&entry)).unwrap();
        assert_eq!(built.entries(), core::slice::from_ref(&entry));
        let mut too_many = entry;
        too_many.s_nssai.extend_from_slice(&[0x01, 0x01]);
        assert!(NsagInformation::from_entries(&[too_many]).is_err());
    }

    #[test]
    fn test_nested_tai_lists_use_the_receiver_grammar() {
        // LADN information (§9.11.3.30) and NSAG information (§9.11.3.87)
        // code their TAI lists "as the length and value part of the 5GS
        // tracking area identity list IE", whose header bit 8 is spare.
        fn accept(hex: &str) -> crate::nas_5gs::RegistrationAccept<'static> {
            let wire = hex::decode(hex.replace(' ', "")).unwrap();
            match crate::nas_5gs::Message::decode_owned(&wire).unwrap() {
                crate::nas_5gs::Message::Gmm(
                    _,
                    crate::nas_5gs::GmmMessage::RegistrationAccept(accept),
                ) => *accept,
                other => panic!("unexpected {other:?}"),
            }
        }
        let ladn = accept("7e00420101 79 0012 09 08696e7465726e6574 07 80 99f907 000001")
            .ladn_information
            .unwrap();
        assert_eq!(ladn.entries().len(), 1);
        assert!(!ladn.is_well_formed());
        let nsag = accept("7e00420101 7c 000e 0d 01 02 0101 00 07 80 99f907 000001")
            .nsag_information
            .unwrap();
        assert_eq!(nsag.entries().len(), 1);
        assert!(!nsag.is_well_formed());
    }

    #[test]
    fn test_5gmm_list_ies_ignore_spare_bits() {
        // Spare bits of TS 24.501 Table 9.11.3.75.1 ("Bit 8 of octet 3 is
        // spare"), Figure 9.11.3.38.2 (octet 6 bits 7-6, octet a bits 8-6),
        // Figure 9.11.3.18A.2 (octet q+4 bits 8-2), and Figure 9.11.3.86.2
        // (octet q+5 bits 8-5 and 2).
        fn accept(ie: &str) -> crate::nas_5gs::RegistrationAccept<'static> {
            let wire = hex::decode(format!("7e00420101{}", ie.replace(' ', ""))).unwrap();
            match crate::nas_5gs::Message::decode_owned(&wire).unwrap() {
                crate::nas_5gs::Message::Gmm(
                    _,
                    crate::nas_5gs::GmmMessage::RegistrationAccept(accept),
                ) => *accept,
                other => panic!("unexpected {other:?}"),
            }
        }
        let rejected = accept("68 03 80 10 01").extended_rejected_nssai.unwrap();
        assert_eq!(rejected.partial_lists().len(), 1);
        assert!(!rejected.is_well_formed());
        for ie in [
            "76 0008 07 01 41 04 02010101",
            "76 0009 08 01 81 04 02010101 21",
        ] {
            let definitions = accept(ie)
                .operator_defined_access_category_definitions
                .unwrap_or_else(|| panic!("{ie}: dropped"));
            assert_eq!(definitions.definitions().len(), 1, "{ie}");
            assert!(!definitions.is_well_formed(), "{ie}");
        }
        for ie in [
            "75 0009 08 99f907 02 00000001",
            "75 0009 08 99f907 10 00000001",
        ] {
            let cag = accept(ie)
                .cag_information_list
                .unwrap_or_else(|| panic!("{ie}: dropped"));
            assert_eq!(cag.entries()[0].cag_ids, [1], "{ie}");
            assert!(!cag.is_well_formed(), "{ie}");
        }
        for ie in [
            "71 000a 0008 99f907 10 00000001",
            "71 000a 0008 99f907 02 00000001",
        ] {
            let cag = accept(ie)
                .extended_cag_information_list
                .unwrap_or_else(|| panic!("{ie}: dropped"));
            assert_eq!(cag.entries()[0].cag_ids, [1], "{ie}");
            assert!(!cag.is_well_formed(), "{ie}");
        }
    }

    #[test]
    fn test_sender_checks_accept_optional_spare_octets_and_empty_ladn_information() {
        // TS 24.501 §9.11.3.57: "All bits in octet 5 to 34 are spare and
        // shall be coded as zero, if the respective octet is included".
        assert!(UplinkDataStatus::new(vec![0x20, 0x00, 0x00]).is_well_formed());
        assert!(!UplinkDataStatus::new(vec![0x20, 0x00, 0x01]).is_well_formed());
        // §9.11.3.30: "a minimum of 0 and a maximum of 8 different LADNs";
        // an empty IE deletes the LADN information (§8.2.19).
        use crate::common::Validate;
        let command = crate::nas_5gs::Message::decode(&[0x7e, 0x00, 0x54, 0x79, 0, 0]).unwrap();
        assert!(command.validate().is_empty(), "{:?}", command.validate());
    }

    #[test]
    fn test_nssrg_information_covers_sixteen_s_nssais() {
        // TS 24.501 §9.11.3.82 NOTE 2: "The NSSRG information IE shall
        // contain the complete set of S-NSSAI(s) included in the configured
        // NSSAI", which holds up to 16.
        let entries: Vec<_> = (1..=16)
            .map(|sst| NssrgInfoEntry {
                s_nssai: vec![sst],
                nssrg_values: vec![0x05],
            })
            .collect();
        let ie = NssrgInformation::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);
        assert!(ie.is_well_formed());
    }

    #[test]
    fn test_tai_list_type01() {
        // Build a type 10 TAI list with 2 individual TAIs from different PLMNs.
        let tais = vec![
            tai_of(
                Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
                [0x00, 0x00, 0x01],
            )
            .unwrap(),
            tai_of(
                Plmn::from_digits([3, 1, 0], &[2, 6, 0]).unwrap(),
                [0x00, 0x00, 0x02],
            )
            .unwrap(),
        ];
        let tai_list = TrackingAreaIdentityList::from_tais(&tais);
        let entries = tai_list.unwrap().entries();
        assert_eq!(entries.len(), 1);
        match &entries[0] {
            TaiListEntry::DifferentPlmns(parsed) => assert_eq!(parsed, &tais),
            other => panic!("unexpected entry: {other:?}"),
        }
    }

    #[test]
    fn test_tai_list_consecutive_entry() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let tai_list = TrackingAreaIdentityList::from_consecutive_tacs(&plmn, 1, 2);
        let entries = tai_list.unwrap().entries();
        assert_eq!(entries.len(), 1);
        match &entries[0] {
            TaiListEntry::OnePlmnConsecutive {
                plmn: parsed_plmn,
                first_tac,
                count,
            } => {
                assert_eq!(parsed_plmn, &plmn);
                assert_eq!(*first_tac, 1);
                assert_eq!(*count, 2);
                assert_eq!(
                    entries[0].tracking_area_identities(),
                    vec![
                        tai_of(plmn, [0x00, 0x00, 0x01]).unwrap(),
                        tai_of(plmn, [0x00, 0x00, 0x02]).unwrap(),
                    ]
                );
            }
            other => panic!("unexpected entry: {other:?}"),
        }
    }

    #[test]
    fn test_tai_list_builder_rejects_more_than_sixteen_entries() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        assert!(TrackingAreaIdentityList::from_consecutive_tacs(&plmn, 1, 20,).is_err());
        assert!(TrackingAreaIdentityList::from_consecutive_tacs(&plmn, 0xffffff, 2,).is_err());
    }

    #[test]
    fn test_tai_list_from_entries() {
        let entries = vec![TaiListEntry::OnePlmnNonConsecutive {
            plmn: Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
            tacs: vec![1, 2],
        }];
        let tai_list = TrackingAreaIdentityList::from_entries(&entries);
        let parsed = tai_list.unwrap().entries();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].tacs().len(), 2);
    }

    #[test]
    fn tai_list_distinguishes_receiver_prefix_from_sender_canonical_form() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let one = TrackingAreaIdentityList::from_plmn_tacs(&plmn, &[1]).unwrap();
        assert!(one.receiver_syntax_is_valid());
        assert!(one.is_well_formed());

        let mut truncated = one.value.clone();
        truncated[0] = 0x01;
        assert!(!TrackingAreaIdentityList::new(truncated).receiver_syntax_is_valid());

        let sixteen = [1; 16];
        let mut tolerant = TrackingAreaIdentityList::from_plmn_tacs(&plmn, &sixteen)
            .unwrap()
            .value;
        tolerant[0] = 0x1F;
        tolerant.push(0xAA);
        let tolerant = TrackingAreaIdentityList::new(tolerant);
        assert!(tolerant.receiver_syntax_is_valid());
        assert!(!tolerant.is_well_formed());
    }

    #[test]
    fn test_suci_profile_a_roundtrip() {
        // The ephemeral key of 32 octets, a ciphertext of 1 and the MAC of 8
        let output: Vec<u8> = (0..41).collect();
        let concealed = ImsiSuci::concealed(
            Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
            RoutingIndicator::default(),
            ProtectionScheme::PROFILE_A,
            1,
            output.clone(),
        )
        .unwrap();
        let identity = MobileIdentity::from_suci(&Suci::Imsi(concealed)).unwrap();
        assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::Suci));
        let Some(Suci::Imsi(parsed)) = identity.as_suci() else {
            panic!("expected IMSI-form SUCI");
        };
        assert_eq!(parsed.plmn().mcc(), "208");
        assert_eq!(parsed.protection_scheme(), ProtectionScheme::PROFILE_A);
        assert_eq!(parsed.home_network_public_key_identifier(), 1);
        assert_eq!(parsed.concealed_output(), Some(&output[..]));
    }

    #[test]
    fn test_suci_protection_scheme_reserved_and_hplmn_defined_ranges() {
        // Build a SUCI-like identity with protection scheme = 0x03 (reserved).
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let tbcd = plmn.to_nas_octets();
        let mut value = vec![0x01]; // type=SUCI
        value.extend_from_slice(&tbcd);
        value.extend_from_slice(&[0xF0, 0xFF]); // routing indicator
        value.push(0x03); // reserved protection scheme
        value.push(0x01); // key id
        value.extend_from_slice(&[0xAA, 0xBB]); // scheme output
        let identity = MobileIdentity::new(value);
        assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::Suci));
        assert!(identity.as_suci().is_none());
        assert_eq!(identity.value[6] & 0x0f, 0x03);
        assert_eq!(
            ProtectionScheme::new(identity.value[6]).unwrap_err().member,
            "protection-scheme"
        );

        let mut value = vec![0x01]; // type=SUCI
        value.extend_from_slice(&tbcd);
        value.extend_from_slice(&[0xF0, 0xFF]); // routing indicator
        value.push(0x0C); // first HPLMN-defined protection scheme
        value.push(0x01); // key id
        value.extend_from_slice(&[0xAA, 0xBB]); // scheme output
        let identity = MobileIdentity::new(value);
        let Some(Suci::Imsi(parsed)) = identity.as_suci() else {
            panic!("expected IMSI-form SUCI");
        };
        assert!(parsed.protection_scheme().is_of_the_operator());
        assert_eq!(parsed.protection_scheme().identifier(), 0x0c);
    }

    #[test]
    fn test_upu_data_sets_enforce_24501_structure() {
        let wire = hex::decode("00000000000000000000000000000000000001010003aabbcc").unwrap();
        let container = UeParametersUpdateTransparentContainer::new(wire.clone());
        let parsed = container.parse().unwrap();
        let UeParametersUpdateTransparentContainerContents::UpdateList(update) = &parsed else {
            panic!("expected update list");
        };
        assert_eq!(
            update.data_sets,
            [UeParametersUpdateDataSet::RoutingIndicatorUpdateData(vec![
                0xaa, 0xbb, 0xcc,
            ])]
        );
        assert_eq!(
            UeParametersUpdateTransparentContainer::from_parsed(&parsed)
                .unwrap()
                .value,
            wire
        );

        let base = UeParametersUpdateListContents {
            acknowledgement_requested: false,
            re_registration_requested: false,
            upu_mac_iausf: [0; 16],
            counter_upu: 1,
            data_sets: Vec::new(),
        };
        let rejected = [
            UeParametersUpdateDataSet::Unknown {
                data_set_type: 6,
                contents: vec![0xaa],
            },
            UeParametersUpdateDataSet::DefaultConfiguredNssaiUpdateData(Nssai::new(vec![0])),
            UeParametersUpdateDataSet::MeRoutingIndicatorUpdateData([0xff, 0xff]),
            UeParametersUpdateDataSet::ProtectedUeParametersUpdateHeaderInformation(
                UeParametersUpdateProtectedHeaderInformation {
                    acknowledgement_requested: false,
                    re_registration_requested: false,
                    data_type: UeParametersUpdateDataType::Acknowledgement,
                },
            ),
        ];
        for data_set in rejected {
            let contents = UeParametersUpdateTransparentContainerContents::UpdateList(
                UeParametersUpdateListContents {
                    data_sets: vec![data_set],
                    ..base.clone()
                },
            );
            assert!(UeParametersUpdateTransparentContainer::from_parsed(&contents).is_err());
        }
        let oversized = UeParametersUpdateTransparentContainerContents::UpdateList(
            UeParametersUpdateListContents {
                data_sets: vec![UeParametersUpdateDataSet::RoutingIndicatorUpdateData(vec![
                    0;
                    u16::MAX as usize
                ])],
                ..base
            },
        );
        assert!(UeParametersUpdateTransparentContainer::from_parsed(&oversized).is_err());
    }

    #[test]
    fn test_plmn_invalid_digits_returns_none() {
        // Byte with nibble > 9 (0xAB has nibbles 0xB and 0xA, both > 9)
        assert!(crate::common::plmn_at(&[0xAB, 0x00, 0x00]).is_none());
        // Valid PLMN should still work
        assert!(crate::common::plmn_at(&[0x02, 0xF8, 0x39]).is_some());
    }

    #[test]
    fn test_eap_length() {
        // EAP Success: code=3, id=1, length=4
        let eap = EapMessage::new(vec![0x03, 0x01, 0x00, 0x04]);
        assert_eq!(eap.eap_length(), Some(4));
        // Too short
        let eap_short = EapMessage::new(vec![0x03]);
        assert_eq!(eap_short.eap_length(), None);
    }

    #[test]
    fn test_gprs_timer3_keeps_the_value_of_a_deactivated_timer() {
        let timer = GprsTimer3::from_unit_value(GprsTimer3Unit::Deactivated, 15).unwrap();
        assert_eq!(timer.timer(), Some((GprsTimer3Unit::Deactivated, 15)));
        assert_eq!(timer.to_seconds(), None);
        assert_eq!(GprsTimer3::deactivated().value, [0xe0]);
        // A value of five bits
        let error = GprsTimer3::from_unit_value(GprsTimer3Unit::OneHour, 40).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid timer-value: expected 0 to 31, found 40"
        );
    }

    // ────────────────────────────────────────────────────────────────────────
    // Rel-17/18 structured parsers
    // ────────────────────────────────────────────────────────────────────────

    #[test]
    fn test_n3iwf_identifier_ipv4_roundtrip() {
        let id = N3iwfIdentifier::from_address(&N3iwfAddress::Ipv4([10, 0, 0, 1]));
        assert_eq!(id.id_type(), Some(N3iwfIdentifierType::Ipv4));
        match id.address() {
            Some(N3iwfAddress::Ipv4(ip)) => assert_eq!(ip, [10, 0, 0, 1]),
            other => panic!("expected Ipv4, got {other:?}"),
        }
    }

    #[test]
    fn test_n3iwf_identifier_ipv4v6_roundtrip() {
        let ipv4 = [192, 168, 1, 1];
        let ipv6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let id = N3iwfIdentifier::from_address(&N3iwfAddress::Ipv4v6 { ipv4, ipv6 });
        match id.address() {
            Some(N3iwfAddress::Ipv4v6 { ipv4: a, ipv6: b }) => {
                assert_eq!(a, ipv4);
                assert_eq!(b, ipv6);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn test_n3iwf_identifier_fqdn() {
        let bytes = b"\x07example\x03com\x00".to_vec();
        let id = N3iwfIdentifier::from_address(&N3iwfAddress::Fqdn(bytes.clone()));
        assert_eq!(id.id_type(), Some(N3iwfIdentifierType::Fqdn));
        match id.address() {
            Some(N3iwfAddress::Fqdn(b)) => assert_eq!(b, bytes),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn test_tnan_information_both_fields() {
        let tngf = b"tngf-id-bytes";
        let ssid = b"SSID";
        let ie = TnanInformation::from_tngf_id(tngf).unwrap();
        let mut ie = ie;
        ie.set_ssid(Some(ssid)).unwrap();
        assert!(ie.tngf_id_indicator());
        assert!(ie.ssid_indicator());
        assert_eq!(ie.tngf_id().unwrap(), tngf);
        assert_eq!(ie.ssid().unwrap(), ssid);
        assert!(ie.set_ssid(Some(&[0; 33])).is_err());
        assert!(TnanInformation::from_tngf_id(&[0; 256]).is_err());
    }

    #[test]
    fn test_tnan_information_ssid_only() {
        let ie = TnanInformation::from_ssid(b"WLAN-AP").unwrap();
        assert!(!ie.tngf_id_indicator());
        assert!(ie.ssid_indicator());
        assert_eq!(ie.tngf_id(), None);
        assert_eq!(ie.ssid().unwrap(), b"WLAN-AP");
    }

    #[test]
    fn test_extended_rejected_nssai_uses_typed_backoff_timer() {
        let timer = GprsTimer3::from_unit_value(GprsTimer3Unit::TenMinutes, 7).unwrap();
        let ie = ExtendedRejectedNssai::from_partial_lists(&[ExtendedRejectedNssaiPartialList {
            type_of_list: 1,
            back_off_timer: Some(timer.clone()),
            rejected: vec![ExtendedRejectedSNssai {
                cause: 3,
                s_nssai: vec![0x01, 0x02, 0x03, 0x04],
            }],
        }]);

        let parsed = ie.unwrap().partial_lists();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].back_off_timer.as_ref(), Some(&timer));
        assert_eq!(parsed[0].rejected[0].cause, 3);
    }

    #[test]
    fn test_operator_access_category_rejects_reserved_criterion() {
        let reserved =
            OperatorDefinedAccessCategoryDefinitions::new(vec![0x04, 0x01, 0x03, 0x01, 0x07]);
        assert!(reserved.try_definitions().is_none());

        let dnn = crate::common::encode_labels("dnn", "internet", 100).unwrap();
        let definition = OperatorAccessCategoryDefinition {
            precedence: 1,
            psac: true,
            category_number_raw: 3,
            criteria: vec![OperatorAccessCategoryCriterion::Dnns(vec![dnn])],
            standardised_category: Some(7),
        };
        let encoded = OperatorDefinedAccessCategoryDefinitions::from_definitions(
            core::slice::from_ref(&definition),
        )
        .unwrap();
        assert_eq!(encoded.definitions(), [definition]);
        assert!(
            OperatorDefinedAccessCategoryDefinitions::from_definitions(&[
                OperatorAccessCategoryDefinition {
                    precedence: 1,
                    psac: false,
                    category_number_raw: 3,
                    criteria: vec![OperatorAccessCategoryCriterion::OsApps(vec![(
                        vec![0; 15],
                        vec![],
                    )])],
                    standardised_category: None,
                },
            ])
            .is_err()
        );
    }

    #[test]
    fn test_ran_timing_sync() {
        let ie = RanTimingSynchronization::from_recreation_request(true);
        assert!(ie.recreation_request());
        let ie = RanTimingSynchronization::from_recreation_request(false);
        assert!(!ie.recreation_request());
    }

    #[test]
    fn test_non_3gpp_path_switching_information() {
        let ie = Non3GppAccessPathSwitchingIndication::from_naps(true);
        assert!(ie.naps());

        let ie = Non3GppPathSwitchingInformation::from_nsonr(true);
        assert!(ie.nsonr());
    }

    #[test]
    fn test_aun3_indication() {
        let ie = Aun3Indication::from_aun3reg(true);
        assert!(ie.aun3reg());
    }

    #[test]
    fn test_feature_authorization_indication() {
        let ie = FeatureAuthorizationIndication::from_flags(
            true,
            FeatureAuthMbsraiValue::AuthorizedAsMbsr,
        )
        .unwrap();
        assert!(ie.hpase());
        assert_eq!(ie.value, [0x06], "the HPASE bit is the bit 3");
        assert_eq!(ie.mbsrai(), FeatureAuthMbsraiValue::AuthorizedAsMbsr);
        assert_eq!(ie.mbsrai_raw(), 2);
    }

    #[test]
    fn test_aun3_device_security_key_roundtrip() {
        let key = vec![0xDE; 32];
        let ie =
            Aun3DeviceSecurityKey::from_typed(Aun3DeviceSecurityKeyType::KWagfKey, &key).unwrap();
        assert_eq!(ie.askt(), Some(Aun3DeviceSecurityKeyType::KWagfKey));
        assert_eq!(ie.key_length(), Some(32));
        assert_eq!(ie.key().unwrap(), key.as_slice());
        assert_eq!(
            Some(Aun3DeviceSecurityKeyType::from_value(2).effective()),
            Some(Aun3DeviceSecurityKeyType::MasterSessionKey)
        );
        assert_eq!(Aun3DeviceSecurityKeyType::named(2), None);
        assert!(
            Aun3DeviceSecurityKey::from_typed(
                Aun3DeviceSecurityKeyType::MasterSessionKey,
                &[0u8; 31],
            )
            .is_err()
        );
        assert!(
            Aun3DeviceSecurityKey::from_typed(
                Aun3DeviceSecurityKeyType::MasterSessionKey,
                &[0u8; 254],
            )
            .is_err()
        );
    }

    #[test]
    fn test_on_demand_nssai_roundtrip() {
        let entries = vec![
            OnDemandNssaiEntry {
                s_nssai: vec![0x01],
                slice_dereg_inactivity_timer: Some([0x00, 0x01, 0x2C]),
            },
            OnDemandNssaiEntry {
                s_nssai: vec![0x02, 0x00, 0x00, 0x01],
                slice_dereg_inactivity_timer: None,
            },
        ];
        assert!(OnDemandNssai::from_entries(&entries).is_ok());
        let ie = OnDemandNssai::from_entries(&entries);
        let parsed = ie.unwrap().entries();
        assert_eq!(parsed, entries);
        assert!(
            OnDemandNssai::from_entries(&vec![
                OnDemandNssaiEntry {
                    s_nssai: vec![0x01],
                    slice_dereg_inactivity_timer: None,
                };
                17
            ])
            .is_err()
        );
        assert!(
            OnDemandNssai::from_entries(&[OnDemandNssaiEntry {
                s_nssai: vec![0x01, 0x02, 0x03],
                slice_dereg_inactivity_timer: None,
            }])
            .is_err()
        );
        assert!(
            OnDemandNssai::new(vec![0x03, 0x01, 0x01, 0xAA])
                .entries()
                .is_empty()
        );
    }

    #[test]
    fn test_extended_5gmm_cause() {
        let ie = ExtendedGmmCause::from_satellite_nr_allowed(true);
        assert!(ie.satellite_nr_allowed());
        assert!(ie.spare_bits_are_zero());
        assert!(ie.validate_strict().is_ok());
        assert!(ExtendedGmmCause::new(vec![0x02]).validate_strict().is_err());
        assert!(
            ExtendedGmmCause::new(vec![0x00, 0x00])
                .validate_strict()
                .is_err()
        );
    }

    #[test]
    fn test_partial_nssai_roundtrip() {
        let entries = vec![
            PartialNssaiEntry {
                s_nssai: vec![0x01],
                tai_list: vec![0x00, 0x02, 0xF8, 0x39, 0x00, 0x00, 0x01],
            },
            PartialNssaiEntry {
                s_nssai: vec![0x02, 0xAA, 0xBB, 0xCC],
                tai_list: vec![],
            },
        ];
        assert!(PartialNssai::from_entries(&entries).is_ok());
        let ie = PartialNssai::from_entries(&entries);
        assert_eq!(ie.unwrap().entries(), entries);

        let plmn = crate::common::plmn_at(&[0x02, 0xF8, 0x39]).unwrap();
        let tai_list = TrackingAreaIdentityList::from_consecutive_tacs(&plmn, 1, 16);
        assert!(
            PartialNssai::from_entries(&[PartialNssaiEntry {
                s_nssai: vec![0x01],
                tai_list: tai_list.unwrap().value.to_vec(),
            }])
            .is_err()
        );
        assert!(
            PartialNssai::from_entries(&[PartialNssaiEntry {
                s_nssai: vec![0x01],
                tai_list: vec![0x00],
            }])
            .is_err()
        );
    }

    #[test]
    fn test_service_area_list_type_11_plmn_can_be_ignored() {
        // TS 24.501 Table 9.11.3.49.1: for type of list "11", "octets 2 to 4
        // containing the MCC+MNC can be ignored".
        let wire = hex::decode("7e0042010127 04 60 ffffff".replace(' ', "")).unwrap();
        let crate::nas_5gs::Message::Gmm(_, crate::nas_5gs::GmmMessage::RegistrationAccept(accept)) =
            crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected REGISTRATION ACCEPT");
        };
        assert!(accept.service_area_list.is_some());
    }

    #[test]
    fn test_service_area_list_roundtrip_preserves_wire_forms() {
        let allowed = ServiceAreaListAllowedType::Allowed;
        let non_allowed = ServiceAreaListAllowedType::NonAllowed;
        let plmn = crate::common::plmn_at(&[0x02, 0xF8, 0x39]).unwrap();
        let tais = vec![
            tai_of(plmn, [0x00, 0x00, 0x01]).unwrap(),
            tai_of(
                crate::common::plmn_at(&[0x13, 0x00, 0x62]).unwrap(),
                [0x00, 0x00, 0x02],
            )
            .unwrap(),
        ];
        let entries = vec![
            ServiceAreaListEntry::OnePlmnNonConsecutive {
                allowed,
                plmn,
                tacs: vec![1, 3],
            },
            ServiceAreaListEntry::OnePlmnConsecutive {
                allowed,
                plmn,
                first_tac: 0x1000,
                count: 3,
            },
            ServiceAreaListEntry::DifferentPlmns {
                allowed,
                tais: tais.clone(),
            },
            ServiceAreaListEntry::PlmnOnly { allowed, plmn },
        ];

        let ie = ServiceAreaList::from_entries(&entries).unwrap();
        let mut expected = entries.clone();
        if let ServiceAreaListEntry::PlmnOnly { allowed, .. } = &mut expected[3] {
            *allowed = ServiceAreaListAllowedType::Allowed;
        }
        assert_eq!(ie.entries(), expected);
        assert!(ie.receiver_syntax_is_valid());
        assert!(ie.is_well_formed());
        let allowed_one = ServiceAreaList::from_plmn_tacs(allowed, &plmn, &[1]);
        let non_allowed_one = ServiceAreaList::from_plmn_tacs(non_allowed, &plmn, &[2]);
        let mixed = ServiceAreaList::new(
            [allowed_one.unwrap().value, non_allowed_one.unwrap().value].concat(),
        );
        assert!(!mixed.receiver_syntax_is_valid());
        assert!(!mixed.is_well_formed());
        let mut truncated = ServiceAreaList::from_plmn_tacs(allowed, &plmn, &[1]).unwrap();
        truncated.value[0] = 0x01;
        assert!(!truncated.receiver_syntax_is_valid());
        let fallback = ServiceAreaList::new([vec![0xE0], plmn.to_nas_octets().to_vec()].concat());
        assert!(fallback.receiver_syntax_is_valid());
        assert!(!fallback.is_well_formed());
        assert_eq!(
            ServiceAreaList::from_plmn_tacs(allowed, &plmn, &[1])
                .unwrap()
                .entries(),
            vec![ServiceAreaListEntry::OnePlmnNonConsecutive {
                allowed,
                plmn,
                tacs: vec![1],
            }]
        );
        assert_eq!(
            ServiceAreaList::from_consecutive_tacs(allowed, &plmn, 0x1000, 2)
                .unwrap()
                .entries(),
            vec![ServiceAreaListEntry::OnePlmnConsecutive {
                allowed,
                plmn,
                first_tac: 0x1000,
                count: 2,
            }]
        );
        assert_eq!(
            ServiceAreaList::from_different_plmns(allowed, &tais)
                .unwrap()
                .entries(),
            vec![ServiceAreaListEntry::DifferentPlmns { allowed, tais }]
        );
    }

    #[test]
    fn test_alternative_nssai_roundtrip() {
        let entries = vec![AlternativeNssaiEntry {
            replaced: vec![0x01],
            alternative: vec![0x02, 0x00, 0x00, 0x42],
        }];
        assert!(AlternativeNssai::from_entries(&entries).is_ok());
        let ie = AlternativeNssai::from_entries(&entries);
        assert_eq!(ie.unwrap().entries(), entries);
        assert!(
            AlternativeNssai::from_entries(&vec![
                AlternativeNssaiEntry {
                    replaced: vec![0x01],
                    alternative: vec![0x02],
                };
                9
            ])
            .is_err()
        );
        assert!(
            AlternativeNssai::from_entries(&[AlternativeNssaiEntry {
                replaced: vec![0x01, 0x02, 0x03],
                alternative: vec![0x02],
            }])
            .is_err()
        );
    }

    #[test]
    fn test_snpn_list_roundtrip() {
        let plmn = crate::common::plmn_at(&[0x02, 0xF8, 0x39]).unwrap();
        let entry = SnpnListEntry {
            plmn,
            nid: [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB],
        };
        let ie = SnpnList::from_entries(core::slice::from_ref(&entry));
        let parsed = ie.entries();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0], entry);
    }

    #[test]
    fn test_peips_assistance_information_roundtrip() {
        let entries = vec![PeipsAssistanceInformationEntry::PagingSubgroupId(0x05)];
        let ie = PeipsAssistanceInformation::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);
        assert_eq!(ie.value.as_slice(), &[0x05]);
        assert_eq!(
            PeipsAssistanceInformation::new(vec![0x1F]).entry(),
            Some(PeipsAssistanceInformationEntry::PagingSubgroupId(0))
        );
        assert_eq!(
            PeipsAssistanceInformation::new(vec![0x3F]).entry(),
            Some(PeipsAssistanceInformationEntry::UePagingProbabilityInformation(20))
        );
    }

    #[test]
    fn test_deregistration_request_ue_originating_shares_an_octet_with_its_ngksi() {
        let msg = crate::nas_5gs::DeregistrationRequestUeOriginating::new(
            DeRegistrationType::new(0x09),
            KeySetIdentifier::from_key_set_identifier(KeySetIdentifierValue::Mapped(3)).unwrap(),
            MobileIdentity::new(vec![0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0, 0, 0x21, 0x43]),
        );
        use crate::nas_5gs::{GmmMessage, Message};
        let octets = Message::new_5gmm(msg).encode().unwrap();
        // De-registration type in bits 4 to 1, ngKSI in bits 8 to 5.
        assert_eq!(octets[3], 0xB9);
        let Message::Gmm(_, GmmMessage::DeregistrationRequestUeOriginating(decoded)) =
            Message::decode(&octets).unwrap()
        else {
            panic!("a DEREGISTRATION REQUEST");
        };
        assert_eq!(
            decoded.ngksi.key_set_identifier(),
            KeySetIdentifierValue::Mapped(3)
        );
        assert_eq!(decoded.de_registration_type.value, 0x09);
    }

    #[test]
    fn test_relay_key_request_parameters_roundtrip() {
        let p = RelayKeyRequestParametersValue {
            relay_service_code: 0x123456,
            nonce_1: [0xAA; 16],
            uit: true,
            ue_id: vec![0x01, 0x02, 0x03, 0x04],
        };
        let ie = RelayKeyRequestParameters::from_parsed(&p).unwrap();
        assert_eq!(ie.parse(), Some(p));
    }

    #[test]
    fn test_relay_key_response_parameters_roundtrip() {
        let p = RelayKeyResponseParametersValue {
            key_knr_prose: [0x55; 32],
            nonce_2: [0x77; 16],
            cp_pruk_id: vec![0x10, 0x20, 0x30],
        };
        let ie = RelayKeyResponseParameters::from_parsed(&p).unwrap();
        assert_eq!(ie.parse(), Some(p.clone()));

        // What is built is read back: a CP-PRUK ID without octets makes an
        // IE of 48 octets, which has 49 at least (§9.11.3.90) and no value.
        let empty = RelayKeyResponseParametersValue {
            cp_pruk_id: Vec::new(),
            ..p
        };
        assert_eq!(
            RelayKeyResponseParameters::from_parsed(&empty)
                .unwrap_err()
                .to_string(),
            "invalid cp-pruk-id: expected 1 to 65487 octets, found 0"
        );
    }

    #[test]
    fn test_ecn_marking_l4s_indication() {
        let qris = [0x05u8, 0x07, 0x09];
        let ie = EcnMarkingForL4sIndication::from_qri_values(&qris);
        assert_eq!(ie.qri_values(), &qris);
        let ie = EcnMarkingForL4sIndication::try_from_qri_values(&qris).unwrap();
        assert_eq!(ie.qri_values(), &qris);
        assert!(EcnMarkingForL4sIndication::try_from_qri_values(&[0]).is_err());
    }

    #[test]
    fn test_qos_flow_descriptions_typed_roundtrip() {
        let descriptions = vec![QosFlowDescription {
            qfi: 9,
            op_code: QosFlowOpCode::Create,
            e_flag: true,
            params: vec![
                QosFlowParameter::FiveQi(7),
                QosFlowParameter::GfbrUl(QosFlowBitRate {
                    unit: u8::from(SessionAmbrUnit::Mbps1),
                    value: 10,
                }),
                QosFlowParameter::AveragingWindow(32),
                QosFlowParameter::EpsBearerId(5),
            ],
        }];

        let ie = QosFlowDescriptions::from_descriptions(&descriptions);
        assert_eq!(ie.unwrap().try_descriptions(), Some(descriptions));
    }

    #[test]
    fn test_qos_flow_descriptions_reject_only_a_zero_mfbr_in_both_directions() {
        // TS 24.501 §9.11.4.12: "the sending entity shall not request 0 kbps
        // for both the maximum flow bit rate for downlink and the maximum
        // flow bit rate for uplink at the same time. Any entity receiving
        // [it] shall consider that as a syntactical error".
        fn rate(value: u16) -> QosFlowBitRate {
            QosFlowBitRate {
                unit: u8::from(SessionAmbrUnit::Mbps1),
                value,
            }
        }
        let description = |params| QosFlowDescription {
            qfi: 1,
            op_code: QosFlowOpCode::Create,
            e_flag: true,
            params,
        };
        let one_zero = description(vec![
            QosFlowParameter::FiveQi(1),
            QosFlowParameter::MfbrUl(rate(0)),
            QosFlowParameter::MfbrDl(rate(10)),
        ]);
        let ie = QosFlowDescriptions::from_descriptions(core::slice::from_ref(&one_zero)).unwrap();
        assert_eq!(ie.try_descriptions(), Some(vec![one_zero]));

        let both_zero = description(vec![
            QosFlowParameter::FiveQi(1),
            QosFlowParameter::GfbrUl(rate(0)),
            QosFlowParameter::GfbrDl(rate(0)),
            QosFlowParameter::MfbrUl(rate(0)),
            QosFlowParameter::MfbrDl(rate(0)),
        ]);
        assert!(QosFlowDescriptions::from_descriptions(&[both_zero]).is_err());
        let received = QosFlowDescriptions::new(
            hex::decode(
                "012045 010101 0203060000 0303060000 0403060000 0503060000".replace(' ', ""),
            )
            .unwrap(),
        );
        assert_eq!(received.try_descriptions(), None);
    }

    #[test]
    fn test_qos_flow_descriptions_accept_an_unassigned_qfi() {
        // TS 24.501 §6.4.2.2: "The UE shall set the QFI values to "no QoS
        // flow identifier assigned" in the Requested QoS flow descriptions
        // IE, if the QoS flow descriptions are newly created".
        let wire = hex::decode("2e0501c9790006002041010109").unwrap();
        let crate::nas_5gs::Message::Gsm(
            _,
            crate::nas_5gs::GsmMessage::PduSessionModificationRequest(request),
        ) = crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected PDU SESSION MODIFICATION REQUEST");
        };
        let descriptions = request.requested_qos_flow_descriptions.unwrap();
        assert!(descriptions.is_well_formed());
        let description = QosFlowDescription {
            qfi: 0,
            op_code: QosFlowOpCode::Create,
            e_flag: true,
            params: vec![QosFlowParameter::FiveQi(9)],
        };
        assert_eq!(
            descriptions.try_descriptions(),
            Some(vec![description.clone()])
        );
        assert_eq!(
            QosFlowDescriptions::from_descriptions(&[description])
                .unwrap()
                .value,
            descriptions.value
        );
    }

    #[test]
    fn test_qos_flow_descriptions_receiver_ignores_spare_bits() {
        // TS 24.501 Figure 9.11.4.12.2 and Table 9.11.4.12.1 spare bits: a
        // receiver ignores them and validate() reports them to the sender.
        for (hex, canonical) in [
            ("2e0501c9790006c12041010109", "012041010109"),
            ("2e0501c9790006012141010109", "012041010109"),
            ("2e0501c97900060120c1010109", "012041010109"),
            ("2e0500cb790009012042010109070151", "012042010109070150"),
        ] {
            let descriptions =
                match crate::nas_5gs::Message::decode_owned(&hex::decode(hex).unwrap()).unwrap() {
                    crate::nas_5gs::Message::Gsm(
                        _,
                        crate::nas_5gs::GsmMessage::PduSessionModificationRequest(request),
                    ) => request.requested_qos_flow_descriptions,
                    crate::nas_5gs::Message::Gsm(
                        _,
                        crate::nas_5gs::GsmMessage::PduSessionModificationCommand(command),
                    ) => command.authorized_qos_flow_descriptions,
                    other => panic!("unexpected {other:?}"),
                }
                .unwrap_or_else(|| panic!("{hex}: QoS flow descriptions dropped"));
            assert!(!descriptions.is_well_formed(), "{hex}");
            assert_eq!(
                QosFlowDescriptions::from_descriptions(
                    &descriptions.try_descriptions().unwrap_or_default()
                )
                .unwrap()
                .value,
                hex::decode(canonical).unwrap(),
                "{hex}"
            );
        }
    }

    #[test]
    fn test_maximum_number_of_supported_packet_filters_ignores_spare_bits() {
        // TS 24.501 Table 9.11.4.9.1: "Bit 5 to bit 1 of the second octet
        // are spare bits and shall be coded as zero."
        let wire = hex::decode("2e0501c1ffff558001").unwrap();
        let crate::nas_5gs::Message::Gsm(
            _,
            crate::nas_5gs::GsmMessage::PduSessionEstablishmentRequest(request),
        ) = crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected PDU SESSION ESTABLISHMENT REQUEST");
        };
        let maximum = request.maximum_number_of_supported_packet_filters.unwrap();
        assert_eq!(maximum.max_filters(), 1024);
        assert!(!maximum.is_well_formed());
    }

    #[test]
    fn test_pdu_address_ignores_spare_bits() {
        // TS 24.501 Table 9.11.4.10.1: "Bits 5 to 8 of octet 3 are spare
        // and shall be coded as zero."
        let wire = hex::decode(
            "2e0501c211000901000631310101ff0106060001060001 2905810a000001".replace(' ', ""),
        )
        .unwrap();
        let crate::nas_5gs::Message::Gsm(
            _,
            crate::nas_5gs::GsmMessage::PduSessionEstablishmentAccept(accept),
        ) = crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected PDU SESSION ESTABLISHMENT ACCEPT");
        };
        let address = accept.pdu_address.unwrap();
        assert_eq!(address.ipv4(), Some([10, 0, 0, 1]));
        assert!(!address.is_well_formed());
    }

    #[test]
    fn test_mapped_eps_bearer_contexts_ignore_spare_bits() {
        // TS 24.501 Table 9.11.4.8.1: EPS bearer identity octet "Bits 1 to 4
        // are spare", and "Bit 6 of octet 7 is spare".
        for (context, canonical) in [
            ("51000451010109", "50000451010109"),
            ("50000471010109", "50000451010109"),
        ] {
            let wire = hex::decode(format!(
                "2e0501c211000901000631310101ff010606000106000175{:04x}{context}",
                context.len() / 2
            ))
            .unwrap();
            let crate::nas_5gs::Message::Gsm(
                _,
                crate::nas_5gs::GsmMessage::PduSessionEstablishmentAccept(accept),
            ) = crate::nas_5gs::Message::decode(&wire).unwrap()
            else {
                panic!("expected PDU SESSION ESTABLISHMENT ACCEPT");
            };
            let contexts = accept
                .mapped_eps_bearer_contexts
                .unwrap_or_else(|| panic!("{context}: mapped EPS bearer contexts dropped"));
            assert!(!contexts.is_well_formed());
            assert_eq!(
                MappedEpsBearerContexts::from_contexts(&contexts.contexts().unwrap())
                    .unwrap()
                    .value,
                hex::decode(canonical).unwrap()
            );
        }
    }

    #[test]
    fn test_mbs_containers_ignore_spare_bits() {
        // TS 24.501 Table 9.11.4.30.1: "Bits 5 to 8 of octet 4 are spare";
        // Table 9.11.4.31.1: "Bits 1 to 4 of octet k+6 are spare".
        let wire = hex::decode("2e0501c97000051503aabbcc").unwrap();
        let crate::nas_5gs::Message::Gsm(
            _,
            crate::nas_5gs::GsmMessage::PduSessionModificationRequest(request),
        ) = crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected PDU SESSION MODIFICATION REQUEST");
        };
        let requested = request.requested_mbs_container.unwrap();
        assert_eq!(requested.try_sessions().unwrap().len(), 1);
        assert!(!requested.is_well_formed());

        let wire = hex::decode("2e0500cb71000f120003aabbcc08000000001102f839").unwrap();
        let crate::nas_5gs::Message::Gsm(
            _,
            crate::nas_5gs::GsmMessage::PduSessionModificationCommand(command),
        ) = crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected PDU SESSION MODIFICATION COMMAND");
        };
        let received = command.received_mbs_container.unwrap();
        assert_eq!(received.try_sessions().unwrap().len(), 1);
        assert!(!received.is_well_formed());
    }

    #[test]
    fn test_qos_rules_typed_roundtrip() {
        let rules = vec![QosRule {
            rule_id: 3,
            op_code: QosRuleOpCode::Create,
            dqr: true,
            packet_filters: vec![QosPacketFilter::Match {
                direction: QosPacketFilterDirection::Bidirectional,
                identifier: 4,
                components: vec![
                    QosPacketFilterComponent::Ipv4RemoteAddress {
                        address: [10, 0, 0, 1],
                        mask: [255, 255, 255, 255],
                    },
                    QosPacketFilterComponent::SingleLocalPort(8080),
                    QosPacketFilterComponent::CTagPcpDei {
                        pcp_present: true,
                        dei_present: true,
                        pcp: 5,
                        dei: true,
                    },
                ],
            }],
            precedence: Some(11),
            qfi: Some(7),
            segregation: Some(true),
        }];

        let ie = QosRules::from_rules(&rules).unwrap();
        assert_eq!(ie.rules(), rules);
        assert!(ie.validate_strict().is_ok());
    }

    #[test]
    fn test_qos_rules_accept_identifiers_unassigned_by_the_ue() {
        // TS 24.501 Table 9.11.4.13.1: a UE requesting new packet filters
        // sets their identifiers to 0, and QFI 0 means "no QoS flow
        // identifier assigned" (only the network shall not set it).
        let wire = hex::decode("2e0501c97a000b0000082130035013c41040").unwrap();
        let crate::nas_5gs::Message::Gsm(
            _,
            crate::nas_5gs::GsmMessage::PduSessionModificationRequest(request),
        ) = crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected PDU SESSION MODIFICATION REQUEST");
        };
        let rules = request.requested_qos_rules.unwrap();
        assert!(rules.is_well_formed());
        let parsed = rules.rules();
        assert_eq!(parsed[0].packet_filters[0].identifier(), 0);
        assert_eq!(parsed[0].qfi, Some(0));

        let two_new_filters = QosRule {
            rule_id: 0,
            op_code: QosRuleOpCode::Create,
            dqr: false,
            packet_filters: vec![
                QosPacketFilter::Match {
                    direction: QosPacketFilterDirection::Bidirectional,
                    identifier: 0,
                    components: vec![QosPacketFilterComponent::SingleRemotePort(5060)],
                },
                QosPacketFilter::Match {
                    direction: QosPacketFilterDirection::Bidirectional,
                    identifier: 0,
                    components: vec![QosPacketFilterComponent::SingleLocalPort(5060)],
                },
            ],
            precedence: Some(16),
            qfi: Some(0),
            segregation: Some(true),
        };
        let ie = QosRules::from_rules(core::slice::from_ref(&two_new_filters)).unwrap();
        assert_eq!(ie.rules(), [two_new_filters]);
    }

    #[test]
    fn test_qos_rules_modify_without_filters_may_carry_a_qfi() {
        // TS 24.501 Table 9.11.4.13.1 excludes the precedence and QFI only
        // for "delete existing QoS rule"; §6.3.2.4 uses "the QoS rule's
        // QFI" of a "modify existing QoS rule without modifying packet
        // filters" operation.
        let wire = hex::decode("2e0500cb7a0006010003c02002").unwrap();
        let crate::nas_5gs::Message::Gsm(
            _,
            crate::nas_5gs::GsmMessage::PduSessionModificationCommand(command),
        ) = crate::nas_5gs::Message::decode(&wire).unwrap()
        else {
            panic!("expected PDU SESSION MODIFICATION COMMAND");
        };
        let rules = command.authorized_qos_rules.unwrap();
        assert!(rules.is_well_formed());
        let rule = QosRule {
            rule_id: 1,
            op_code: QosRuleOpCode::ModifyNoFilters,
            dqr: false,
            packet_filters: Vec::new(),
            precedence: Some(0x20),
            qfi: Some(2),
            segregation: Some(false),
        };
        assert_eq!(rules.rules(), core::slice::from_ref(&rule));
        assert_eq!(QosRules::from_rules(&[rule]), Ok(rules));
    }

    #[test]
    fn test_qos_rules_receiver_ignores_spare_bits() {
        // TS 24.501 Figures 9.11.4.13.2 to 9.11.4.13.4 and Table
        // 9.11.4.13.1 mark these bits spare; a receiver ignores them and
        // validate() reports them to the sender.
        fn authorized_qos_rules(hex: &str) -> QosRules<'static> {
            match crate::nas_5gs::Message::decode_owned(&hex::decode(hex).unwrap()).unwrap() {
                crate::nas_5gs::Message::Gsm(
                    _,
                    crate::nas_5gs::GsmMessage::PduSessionEstablishmentAccept(accept),
                ) => accept.authorized_qos_rules,
                crate::nas_5gs::Message::Gsm(
                    _,
                    crate::nas_5gs::GsmMessage::PduSessionModificationCommand(command),
                ) => command.authorized_qos_rules.unwrap(),
                other => panic!("unexpected {other:?}"),
            }
        }
        for (hex, canonical) in [
            // Bit 8 of the QFI octet.
            (
                "2e0501c211000901000631310101ff8106060001060001",
                "01000631310101ff01",
            ),
            // Bits 8 and 7 of the packet filter direction octet.
            (
                "2e0501c211000901000631f10101ff0106060001060001",
                "01000631310101ff01",
            ),
            // Bits 8 to 5 of a packet filter identifier to delete.
            ("2e0500cb7a0005010002a1f3", "010002a103"),
            // Bits 8 to 5 of the first flow label octet.
            (
                "2e0500cb7a000c01000931310480f12345ff01",
                "01000931310480012345ff01",
            ),
            // Bits 8 to 5 of the 802.1Q C-TAG PCP/DEI octet.
            ("2e0500cb7a000a01000731310285f5ff01", "0100073131028505ff01"),
            // Bits 8 to 5 of the 802.1Q C-TAG VID.
            (
                "2e0500cb7a000b010008313103837123ff01",
                "010008313103830123ff01",
            ),
        ] {
            let rules = authorized_qos_rules(hex);
            assert!(!rules.is_well_formed(), "{hex}");
            assert_eq!(
                QosRules::from_rules(&rules.rules()).unwrap().value,
                hex::decode(canonical).unwrap(),
                "{hex}"
            );
        }
    }

    #[test]
    fn test_qos_rules_strict_semantic_validation() {
        let match_all_with_extra = vec![QosRule {
            rule_id: 1,
            op_code: QosRuleOpCode::Create,
            dqr: false,
            packet_filters: vec![QosPacketFilter::Match {
                direction: QosPacketFilterDirection::Bidirectional,
                identifier: 1,
                components: vec![
                    QosPacketFilterComponent::MatchAll,
                    QosPacketFilterComponent::SingleRemotePort(2152),
                ],
            }],
            precedence: Some(1),
            qfi: Some(1),
            segregation: Some(false),
        }];
        assert!(QosRules::from_rules(&match_all_with_extra).is_err());

        let duplicate_ids = vec![QosRule {
            rule_id: 2,
            op_code: QosRuleOpCode::Create,
            dqr: false,
            packet_filters: vec![
                QosPacketFilter::Match {
                    direction: QosPacketFilterDirection::Bidirectional,
                    identifier: 1,
                    components: vec![QosPacketFilterComponent::SingleRemotePort(2152)],
                },
                QosPacketFilter::Match {
                    direction: QosPacketFilterDirection::Bidirectional,
                    identifier: 1,
                    components: vec![QosPacketFilterComponent::SingleLocalPort(2152)],
                },
            ],
            precedence: Some(1),
            qfi: Some(1),
            segregation: Some(false),
        }];
        assert!(QosRules::from_rules(&duplicate_ids).is_err());

        let mixed_ip_families = vec![QosRule {
            rule_id: 3,
            op_code: QosRuleOpCode::Create,
            dqr: false,
            packet_filters: vec![QosPacketFilter::Match {
                direction: QosPacketFilterDirection::Bidirectional,
                identifier: 1,
                components: vec![
                    QosPacketFilterComponent::Ipv4RemoteAddress {
                        address: [192, 0, 2, 1],
                        mask: [255, 255, 255, 255],
                    },
                    QosPacketFilterComponent::Ipv6LocalAddressPrefix {
                        address: [0; 16],
                        prefix_length: 64,
                    },
                ],
            }],
            precedence: Some(1),
            qfi: Some(1),
            segregation: Some(false),
        }];
        assert!(QosRules::from_rules(&mixed_ip_families).is_err());
    }

    #[test]
    fn test_service_level_aa_container_roundtrip() {
        let parameters = vec![
            ServiceLevelAaParameter::DeviceId("sensor-1".into()),
            ServiceLevelAaParameter::ServerAddress(ServiceLevelAaServerAddress::Ipv4([1, 2, 3, 4])),
            ServiceLevelAaParameter::Response(ServiceLevelAaResponse {
                c2ar: ServiceLevelAaResponseC2AuthorizationResult::Successful,
                slar: ServiceLevelAaResponseResult::NotSuccessfulOrRevoked,
            }),
            ServiceLevelAaParameter::PayloadType(ServiceLevelAaPayloadType::Uuaa),
            ServiceLevelAaParameter::Payload(vec![0xAA, 0xBB, 0xCC]),
            ServiceLevelAaParameter::PendingIndication(true),
            ServiceLevelAaParameter::ServiceStatusIndication(false),
        ];

        let ie = ServiceLevelAaContainer::from_parameters(&parameters).unwrap();
        assert!(ie.validate_strict().is_ok());
        assert_eq!(ie.parameters().unwrap(), parameters);
    }

    #[test]
    fn test_service_level_aa_container_skips_unknown_parameters_by_format() {
        // TS 24.501 §9.11.2.10 codes the parameters as type 1, 4 or 6 IEs of
        // TS 24.007, and "The receiving entity shall ignore
        // service-level-AA parameter with ... an unknown IEI".
        for hex in ["b1100141", "710002aabb100141"] {
            let container = ServiceLevelAaContainer::new(hex::decode(hex).unwrap());
            assert_eq!(
                container.try_parameters().unwrap(),
                [ServiceLevelAaParameter::DeviceId("A".into())],
                "{hex}"
            );
            assert!(container.validate_strict().is_ok(), "{hex}");
        }
    }

    #[test]
    fn test_service_level_aa_server_address_variants() {
        let ipv6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let parameters = vec![
            ServiceLevelAaParameter::ServerAddress(ServiceLevelAaServerAddress::Ipv6(ipv6)),
            ServiceLevelAaParameter::ServerAddress(ServiceLevelAaServerAddress::Ipv4v6 {
                ipv4: [192, 0, 2, 1],
                ipv6,
            }),
            ServiceLevelAaParameter::ServerAddress(ServiceLevelAaServerAddress::Fqdn(
                "sl-aa.example".into(),
            )),
        ];

        let ie = ServiceLevelAaContainer::from_parameters(&parameters).unwrap();
        assert!(ie.validate_strict().is_ok());
        assert_eq!(ie.parameters().unwrap(), parameters);
    }

    #[test]
    fn test_service_level_aa_container_strict_validation() {
        let missing_payload = ServiceLevelAaContainer::new(vec![0x40, 0x01, 0x01]);
        assert!(missing_payload.parameters().is_ok());
        assert!(missing_payload.validate_strict().is_err());

        let pending_spare = ServiceLevelAaContainer::new(vec![0xA2]);
        assert_eq!(
            pending_spare.parameters().unwrap(),
            vec![ServiceLevelAaParameter::PendingIndication(false)]
        );
        assert!(pending_spare.validate_strict().is_err());

        let status_spare = ServiceLevelAaContainer::new(vec![0x50, 0x01, 0x02]);
        assert_eq!(
            status_spare.parameters().unwrap(),
            vec![ServiceLevelAaParameter::ServiceStatusIndication(false)]
        );
        assert!(status_spare.validate_strict().is_err());
    }

    #[test]
    fn test_service_level_aa_container_rejects_truncated_payload() {
        let ie = ServiceLevelAaContainer::new(vec![0x70, 0x00, 0x02, 0xAA]);
        assert!(ie.parameters().is_err());
    }

    #[test]
    fn test_service_level_aa_container_ignores_unknown_parameter_iei() {
        let ie = ServiceLevelAaContainer::new(vec![
            0x10, 0x08, b's', b'e', b'n', b's', b'o', b'r', b'-', b'1', 0x60, 0x03, 0x00, 0x03,
            0x84, 0x50, 0x01, 0x00,
        ]);

        assert_eq!(
            ie.parameters().unwrap(),
            vec![
                ServiceLevelAaParameter::DeviceId("sensor-1".into()),
                ServiceLevelAaParameter::ServiceStatusIndication(false),
            ]
        );
    }

    #[test]
    fn test_common_transparent_container_helpers() {
        let ksi = KeySetIdentifier::new(0x09);
        let intra = IntraN1ModeNasTransparentContainer::from_fields(
            0x11223344,
            SecurityAlgorithms::from_algorithms(Algorithm::Aes, Algorithm::Aes),
            true,
            ksi,
            0x5A,
        );
        assert_eq!(intra.message_authentication_code(), Some(0x11223344));
        assert_eq!(
            intra.security_algorithms().unwrap().ciphering(),
            Ok(Algorithm::Aes)
        );
        assert_eq!(
            intra.security_algorithms().unwrap().integrity(),
            Ok(Algorithm::Aes)
        );
        assert_eq!(intra.k_amf_change_flag(), Some(true));
        assert_eq!(intra.key_set_identifier(), Some(ksi));
        assert_eq!(intra.sequence_number(), Some(0x5A));

        let s1_to_n1 = S1ModeToN1ModeNasTransparentContainer::from_fields(
            0x55667788,
            SecurityAlgorithms::from_algorithms(Algorithm::Snow3g, Algorithm::Snow3g),
            5,
            ksi,
        )
        .unwrap();
        assert_eq!(s1_to_n1.message_authentication_code(), Some(0x55667788));
        assert_eq!(s1_to_n1.ncc(), Some(5));
        assert_eq!(s1_to_n1.key_set_identifier(), Some(ksi));
        assert!(s1_to_n1.spare_octets_are_zero());

        let n1_to_s1 = N1ModeToS1ModeNasTransparentContainer::from_sequence_number(0x9C);
        assert_eq!(n1_to_s1.sequence_number(), 0x9C);
    }

    #[test]
    fn test_late_release_raw_pass_through_helpers() {
        macro_rules! assert_raw_roundtrip {
            ($ty:ty) => {{
                let data = vec![0xAA, 0xBB, 0xCC];
                let ie = <$ty>::new(data.clone());
                assert_eq!(ie.value.as_slice(), data.as_slice(), stringify!($ty));
            }};
        }

        assert_raw_roundtrip!(AccessTechnologyUtilizationControl);
        assert_raw_roundtrip!(UeParametersUpdateTransparentContainer);
        assert_raw_roundtrip!(RelayKeyRequestParameters);
        assert_raw_roundtrip!(RelayKeyResponseParameters);
        assert_raw_roundtrip!(SnpnList);
        assert_raw_roundtrip!(N3iwfIdentifier);
        assert_raw_roundtrip!(TnanInformation);
        assert_raw_roundtrip!(RanTimingSynchronization);
        assert_raw_roundtrip!(ExtendedLadnInformation);
        assert_raw_roundtrip!(AlternativeNssai);
        assert_raw_roundtrip!(Type6IeContainer);
        assert_raw_roundtrip!(Non3GppAccessPathSwitchingIndication);
        assert_raw_roundtrip!(SNssaiLocationValidityInformation);
        assert_raw_roundtrip!(SNssaiTimeValidityInformation);
        assert_raw_roundtrip!(Non3GppPathSwitchingInformation);
        assert_raw_roundtrip!(PartialNssai);
        assert_raw_roundtrip!(Aun3Indication);
        assert_raw_roundtrip!(FeatureAuthorizationIndication);
        assert_raw_roundtrip!(Aun3DeviceSecurityKey);
        assert_raw_roundtrip!(OnDemandNssai);
        assert_raw_roundtrip!(EcsAddress);
        assert_raw_roundtrip!(N3Qai);
        assert_raw_roundtrip!(Non3GppDelayBudget);
        assert_raw_roundtrip!(UrspRuleEnforcementReports);
        assert_raw_roundtrip!(RemoteUeContextList);
        assert_raw_roundtrip!(ProtocolDescription);
        assert_raw_roundtrip!(Non3GppDeviceInformation);

        let requested = RequestedMbsContainer::new(vec![0x01, 0x02]);
        assert_eq!(requested.value.as_slice(), &[0x01, 0x02]);
        let received = ReceivedMbsContainer::new(vec![0x03, 0x04]);
        assert_eq!(received.value.as_slice(), &[0x03, 0x04]);

        let ecs = EcsAddress::new(vec![0x02, 0x03, b'a', b'p', b'p']);
        assert_eq!(ecs.address_type(), Some(EcsAddressType::Fqdn));
        assert_eq!(
            ecs.spatial_validity_type(),
            Some(EcsSpatialValidityType::None)
        );
        assert_eq!(ecs.ecs_address_bytes(), Some(b"app".as_slice()));

        let payload_info = PayloadContainerInformation::from_pru(true);
        assert!(payload_info.pru());
    }

    #[test]
    fn test_time_duration_helpers() {
        let ie = TimeDuration::from_seconds(3600).unwrap();
        assert_eq!(ie.seconds(), Some(3600));
    }

    #[test]
    fn test_ciot_small_data_container_roundtrip() {
        let control_plane = CiotSmallDataContainerContents::ControlPlaneUserData {
            downlink_data_expected:
                CiotSmallDataDownlinkDataExpected::SingleDownlinkNoFurtherUplink,
            pdu_session_id: 3,
            data: vec![0xAA, 0xBB],
        };
        let ie = CiotSmallDataContainer::from_parsed(&control_plane).unwrap();
        assert_eq!(ie.parse(), Some(control_plane));

        let lcs = CiotSmallDataContainerContents::LocationServicesMessageContainer {
            downlink_data_expected: CiotSmallDataDownlinkDataExpected::NoFurtherUplinkOrDownlink,
            additional_information: vec![0x10, 0x20],
            data: vec![0x33, 0x44],
        };
        let ie = CiotSmallDataContainer::from_parsed(&lcs).unwrap();
        assert_eq!(ie.parse(), Some(lcs));
        assert!(ie.validate_strict().is_ok());

        let reserved_dde = CiotSmallDataContainer::new(vec![0x18]);
        assert!(reserved_dde.validate_strict().is_err());

        let lcs_bad_spare = CiotSmallDataContainer::new(vec![0x41, 0x00]);
        assert!(lcs_bad_spare.validate_strict().is_err());

        let lcs_bad_length = CiotSmallDataContainer::new(vec![0x40, 0x02, 0xAA]);
        assert!(lcs_bad_length.validate_strict().is_err());
    }

    #[test]
    fn test_extended_ladn_information_roundtrip() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let entry = ExtendedLadnInformationEntry {
            dnn: Dnn::from_string("internet").unwrap(),
            s_nssai: SNssai::from_sst_sd(1, Some([0x00, 0x00, 0x01])),
            tai_list: TrackingAreaIdentityList::from_plmn_tacs(&plmn, &[1]).unwrap(),
        };

        let ie = ExtendedLadnInformation::from_entries(core::slice::from_ref(&entry)).unwrap();
        let parsed = ie.entries();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].dnn.as_string(), Some("internet".to_string()));
        assert_eq!(parsed[0].s_nssai.parse(), entry.s_nssai.parse());
        assert_eq!(parsed[0].tai_list.entries(), entry.tai_list.entries());
    }

    #[test]
    fn test_type_6_ie_container_roundtrip() {
        let ladn = ExtendedLadnInformation::from_entries(&[ExtendedLadnInformationEntry {
            dnn: Dnn::from_string("ims").unwrap(),
            s_nssai: SNssai::from_sst_sd(1, None),
            tai_list: TrackingAreaIdentityList::from_plmn_tacs(
                &Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
                &[1],
            )
            .unwrap(),
        }])
        .unwrap();

        let location_validity =
            SNssaiLocationValidityInformation::from_entries(&[SNssaiLocationValidityEntry {
                s_nssai: SNssai::from_sst_sd(1, None),
                nr_cgis: vec![SNssaiLocationValidityNrCgi {
                    nr_cell_id: [0x01, 0x02, 0x03, 0x04, 0x50],
                    plmn: Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
                }],
            }])
            .unwrap();

        let entries = vec![
            Type6IeContainerEntry::ExtendedLadnInformation(ladn.clone()),
            Type6IeContainerEntry::SNssaiLocationValidityInformation(location_validity.clone()),
        ];
        let ie = Type6IeContainer::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);
    }

    #[test]
    fn test_type_6_ie_container_ignores_unknown_and_duplicate_entries() {
        let ie = Type6IeContainer::new(vec![
            0x01, 0x00, 0x00, // known entry with empty contents
            0x10, 0x00, 0x01, 0xFF, // unknown entry ignored
            0x01, 0x00, 0x00, // duplicate ignored
        ]);

        assert_eq!(
            ie.entries(),
            vec![Type6IeContainerEntry::ExtendedLadnInformation(
                ExtendedLadnInformation::new(vec![])
            )]
        );
    }

    #[test]
    fn test_snssai_location_validity_information_roundtrip() {
        let entries = vec![SNssaiLocationValidityEntry {
            s_nssai: SNssai::from_sst_sd(1, Some([0xAA, 0xBB, 0xCC])),
            nr_cgis: vec![
                SNssaiLocationValidityNrCgi {
                    nr_cell_id: [1, 2, 3, 4, 0],
                    plmn: Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
                },
                SNssaiLocationValidityNrCgi {
                    nr_cell_id: [6, 7, 8, 9, 0],
                    plmn: Plmn::from_digits([3, 1, 0], &[2, 6, 0]).unwrap(),
                },
            ],
        }];

        let ie = SNssaiLocationValidityInformation::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);
    }

    #[test]
    fn test_snssai_time_validity_information_roundtrip() {
        let entries = vec![SNssaiTimeValidityEntry {
            s_nssai: SNssai::from_sst_sd(1, None),
            time_windows: vec![SNssaiTimeWindow {
                start_time: [0x01; 8],
                stop_time: [0x02; 8],
                recurrence_pattern: Some(SNssaiTimeWindowRecurrencePattern::EveryWeek),
                recurrence_end_time: Some([0x03; 8]),
            }],
        }];

        let ie = SNssaiTimeValidityInformation::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);
    }

    #[test]
    fn test_prose_relay_transaction_identity_helpers() {
        let assigned = ProseRelayTransactionIdentity::from_identity(
            ProseRelayTransactionIdentityValue::Assigned(42),
        )
        .unwrap();
        assert_eq!(
            assigned.identity(),
            Some(ProseRelayTransactionIdentityValue::Assigned(42))
        );

        let reserved = ProseRelayTransactionIdentity::from_identity(
            ProseRelayTransactionIdentityValue::Reserved,
        )
        .unwrap();
        assert_eq!(
            reserved.identity(),
            Some(ProseRelayTransactionIdentityValue::Reserved)
        );
    }

    // ────────────────────────────────────────────────────────────────────────
    // 5GMM/5GSM capability accessor regression
    // ────────────────────────────────────────────────────────────────────────

    #[test]
    fn test_fgmm_capability_octet_3_bit_layout() {
        // SGC at bit 7 (0x80), S1 mode at bit 0 (0x01) per TS 24.501 §9.11.3.1.
        let cap = GmmCapability::new(vec![0x80]);
        assert!(cap.sgc());
        assert!(!cap.s1_mode());

        let cap = GmmCapability::new(vec![0x01]);
        assert!(!cap.sgc());
        assert!(cap.s1_mode());
    }

    #[test]
    fn test_fgmm_capability_octet_8_bits() {
        // Octet 8 (Rust value[5]): SBTS=bit7, NSR=bit6, ..., RcMap=bit0.
        let mut cap = GmmCapability::new(vec![0u8; 6]);
        cap.set_sbts(true);
        cap.set_rcmap(true);
        assert!(cap.sbts());
        assert!(cap.rcmap());
        assert!(!cap.nsr());
        assert_eq!(cap.octet(6), 0x81);
    }

    #[test]
    fn test_fgmm_capability_accepts_rel19_max_length() {
        let mut octets = vec![0u8; 13];
        octets[0] = 0x80;
        octets[9] = 0x01;

        let cap = GmmCapability::from_octets(octets.clone()).unwrap();
        assert_eq!(cap.value.as_slice(), octets.as_slice());
        assert_eq!(cap.octet(13), 0x00);
        assert!(cap.spare_octets_are_zero());
        assert!(cap.validate_strict().is_ok());
        assert!(GmmCapability::from_octets(octets).is_ok());
    }

    #[test]
    fn test_fgmm_capability_rejects_nonzero_spare_extension_octets() {
        let mut octets = vec![0u8; 13];
        octets[10] = 0x10;

        assert!(GmmCapability::from_octets(octets.clone()).is_err());

        let cap = GmmCapability::new(octets);
        assert!(!cap.spare_octets_are_zero());
        assert!(cap.validate_strict().is_err());
    }

    #[test]
    fn test_fgsm_capability_octet_3_bits_correct() {
        // TPMIC=0x80, RQoS=0x01 per TS 24.501 §9.11.4.1.
        let no_atsss = AtsssSteeringFunctionality::named(0).unwrap();
        let cap = GsmCapability::from_flags(true, no_atsss, false, false, true).unwrap();
        assert!(cap.tpmic());
        assert!(cap.rqos());
        assert!(!cap.ept_s1());
    }

    #[test]
    fn test_fgsm_capability_typed_atsss_values() {
        let mut cap = GsmCapability::default();
        cap.set_tpmic(true);
        cap.set_atsss_st(AtsssSteeringFunctionality::MptcpAnyAndLowLayerAny)
            .unwrap();
        cap.set_atsss_ll(AtsssLowLayerFunctionality::AnySteering)
            .unwrap();
        assert!(cap.tpmic());
        assert_eq!(
            cap.atsss_st(),
            AtsssSteeringFunctionality::MptcpAnyAndLowLayerAny
        );
        assert_eq!(cap.atsss_ll(), AtsssLowLayerFunctionality::AnySteering);
    }

    #[test]
    fn test_fgsm_capability_atsss_st_codes() {
        // TS 24.501 Table 9.11.4.1.1, octet 3 bits 4 to 7: 0001 ATSSS-LL
        // with any steering mode, 0010 MPTCP with any steering mode and
        // ATSSS-LL active-standby, 0011 MPTCP and ATSSS-LL with any
        // steering mode; "All other values are reserved".
        for (octet, value) in [
            (0x00, Some(AtsssSteeringFunctionality::NotSupported)),
            (0x08, Some(AtsssSteeringFunctionality::LowLayerAnySteering)),
            (
                0x10,
                Some(AtsssSteeringFunctionality::MptcpAnyAndLowLayerActiveStandby),
            ),
            (
                0x18,
                Some(AtsssSteeringFunctionality::MptcpAnyAndLowLayerAny),
            ),
            (0x20, None),
            (0x78, None),
        ] {
            assert_eq!(
                AtsssSteeringFunctionality::named(GsmCapability::new(vec![octet]).atsss_st_raw()),
                value,
                "{octet:#04x}"
            );
            if let Some(value) = value {
                let mut capability = GsmCapability::new(vec![0]);
                capability.set_atsss_st(value).unwrap();
                assert_eq!(capability.value, [octet]);
                assert_eq!(
                    GsmCapability::from_flags(false, value, false, false, false)
                        .unwrap()
                        .value,
                    [octet]
                );
                assert!(GsmCapability::from_octets(vec![octet]).is_ok());
            }
        }
    }

    #[test]
    fn test_fgsm_capability_octet_4_bits() {
        let mut cap = GsmCapability::new(vec![0, 0]);
        cap.set_mpquic_ip(true);
        cap.set_mptcp(true);
        cap.set_atsss_ll(AtsssLowLayerFunctionality::named(2).unwrap())
            .unwrap();
        assert!(cap.mpquic_ip());
        assert!(cap.mptcp());
        assert_eq!(cap.atsss_ll_raw(), 2);
    }

    // ────────────────────────────────────────────────────────────────────────
    // New 5GMM message types
    // ────────────────────────────────────────────────────────────────────────

    #[test]
    fn test_control_plane_service_request_roundtrip() {
        use crate::nas_5gs::*;
        let standalone = ControlPlaneServiceType::from_service_type(
            ControlPlaneServiceTypeValue::EmergencyServices,
        )
        .unwrap();
        assert_eq!(standalone.value, 0x02);

        let mut service = ControlPlaneServiceType::default();
        service
            .set_service_type(ControlPlaneServiceTypeValue::MobileTerminatingRequest)
            .unwrap();
        let msg = ControlPlaneServiceRequest::new(
            service,
            KeySetIdentifier::from_key_set_identifier(KeySetIdentifierValue::Mapped(3)).unwrap(),
        );
        let mut buf = Vec::new();
        msg.encode_into(&mut buf).unwrap();
        let decoded = ControlPlaneServiceRequest::decode(&buf).unwrap();
        assert_eq!(
            decoded.control_plane_service_type.value,
            msg.control_plane_service_type.value
        );
        assert_eq!(
            decoded.control_plane_service_type.service_type(),
            ControlPlaneServiceTypeValue::MobileTerminatingRequest
        );
        assert_eq!(
            decoded.ngksi.key_set_identifier(),
            KeySetIdentifierValue::Mapped(3)
        );
        assert!(decoded.ciot_small_data_container_is_exclusive());
    }

    #[test]
    fn test_control_plane_service_request_ciot_exclusivity_helper() {
        use crate::nas_5gs::*;
        let ciot = CiotSmallDataContainer::from_parsed(&CiotSmallDataContainerContents::Sms {
            data: vec![0xAA, 0xBB],
        })
        .unwrap();
        let msg = ControlPlaneServiceRequest::new(
            ControlPlaneServiceType::default(),
            KeySetIdentifier::default(),
        )
        .with_ciot_small_data_container(ciot)
        .with_release_assistance_indication(
            ReleaseAssistanceIndication::from_ddx(DownlinkDataExpected::NoFurtherData).unwrap(),
        );
        assert!(!msg.ciot_small_data_container_is_exclusive());
    }

    #[test]
    fn test_relay_key_request_message_roundtrip() {
        use crate::nas_5gs::*;
        let params = RelayKeyRequestParametersValue {
            relay_service_code: 0xABCDEF,
            nonce_1: [0x11; 16],
            uit: false,
            ue_id: vec![0x01, 0x02],
        };
        let msg = RelayKeyRequest::new(
            ProseRelayTransactionIdentity::from_identity(
                ProseRelayTransactionIdentityValue::Assigned(0x42),
            )
            .unwrap(),
            RelayKeyRequestParameters::from_parsed(&params).unwrap(),
        );
        let mut buf = Vec::new();
        msg.encode_into(&mut buf).unwrap();
        assert_eq!(buf[0], 0x42);
        let decoded = RelayKeyRequest::decode(&buf).unwrap();
        assert_eq!(
            decoded.prose_relay_transaction_identity.identity(),
            Some(ProseRelayTransactionIdentityValue::Assigned(0x42))
        );
        assert_eq!(
            decoded.relay_key_request_parameters.parse().unwrap(),
            params
        );
    }

    #[test]
    fn test_registration_accept_unavailability_configuration_roundtrip() {
        use crate::nas_5gs::*;
        let msg = RegistrationAccept::new(RegistrationResult::new(vec![0x01]))
            .with_unavailability_configuration(UnavailabilityConfiguration::new(vec![
                0x01, 0x02, 0x03,
            ]));

        let mut buf = Vec::new();
        msg.encode_into(&mut buf).unwrap();
        let decoded = RegistrationAccept::decode(&buf).unwrap();
        assert_eq!(
            decoded.unavailability_configuration.unwrap().value,
            vec![0x01, 0x02, 0x03]
        );
    }

    #[test]
    fn test_configuration_update_command_snssai_location_validity_roundtrip() {
        use crate::nas_5gs::*;
        let location_validity =
            SNssaiLocationValidityInformation::from_entries(&[SNssaiLocationValidityEntry {
                s_nssai: SNssai::from_sst_sd(1, None),
                nr_cgis: vec![SNssaiLocationValidityNrCgi {
                    nr_cell_id: [1, 2, 3, 4, 0x50],
                    plmn: Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
                }],
            }])
            .unwrap();

        let msg = ConfigurationUpdateCommand::new()
            .with_s_nssai_location_validity_information(location_validity.clone());
        let mut buf = Vec::new();
        msg.encode_into(&mut buf).unwrap();
        let decoded = ConfigurationUpdateCommand::decode(&buf).unwrap();
        assert_eq!(
            decoded
                .s_nssai_location_validity_information
                .unwrap()
                .entries(),
            location_validity.entries()
        );
    }

    #[test]
    fn test_remote_ue_report_roundtrip() {
        use crate::nas_5gs::*;
        let mut msg = RemoteUeReport::new();
        msg = msg.with_remote_ue_context_connected(RemoteUeContextList::new(vec![
            0xaa, 0xbb, 0xcc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]));
        let mut buf = Vec::new();
        msg.encode_into(&mut buf).unwrap();
        let decoded = RemoteUeReport::decode(&buf).unwrap();
        assert_eq!(
            decoded
                .remote_ue_context_connected
                .unwrap()
                .value
                .as_slice(),
            &[0xaa, 0xbb, 0xcc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn test_n3qai_roundtrip() {
        let entries = vec![N3QaiEntry {
            qfis: vec![5, 7],
            parameters: vec![
                N3QaiParameter {
                    identifier: N3QaiParameterIdentifier::FiveQi,
                    contents: vec![9],
                },
                N3QaiParameter {
                    identifier: N3QaiParameterIdentifier::Arp,
                    contents: vec![3],
                },
            ],
        }];
        let ie = N3Qai::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);
        assert!(ie.is_well_formed());

        let mut receiver_value = ie.value.clone();
        receiver_value[3] += 1;
        receiver_value.extend_from_slice(&[0x99, 0x01, 0xaa]);
        let receiver_ie = N3Qai::new(receiver_value);
        assert_eq!(receiver_ie.entries()[0].parameters.len(), 3);
        let spec_entries = receiver_ie.entries_spec();
        assert_eq!(spec_entries.len(), 1);
        assert_eq!(spec_entries[0].parameters.len(), 2);
        assert!(!receiver_ie.is_well_formed());
        assert!(spec_entries[0].parameters.iter().all(|parameter| !matches!(
            parameter.identifier,
            N3QaiParameterIdentifier::Unknown(_)
        )));
    }

    #[test]
    fn test_n3qai_typed_parameter_wire_values() {
        let values = [
            N3QaiParameterValue::FiveQi(9),
            N3QaiParameterValue::GfbrUplink(QosFlowBitRate { unit: 1, value: 64 }),
            N3QaiParameterValue::AveragingWindow(4000),
            N3QaiParameterValue::ResourceType(N3QaiResourceType::DelayedCriticalGbr),
            N3QaiParameterValue::PriorityLevel(127),
            N3QaiParameterValue::PacketDelayBudget(1023),
            N3QaiParameterValue::PacketErrorRate {
                scalar: 9,
                exponent: 9,
            },
            N3QaiParameterValue::MaximumDataBurstVolume(4095),
            N3QaiParameterValue::MaximumPacketLossRateDownlink(1000),
            N3QaiParameterValue::Arp(15),
            N3QaiParameterValue::Periodicity(vec![0x00, 0x0f, 0x42, 0x40]),
        ];
        for value in values {
            let parameter = N3QaiParameter::from_value(value.clone()).unwrap();
            assert_eq!(parameter.value(), Some(value));
        }
        // The averaging window follows TS 24.501 Table 9.11.4.12.1: two
        // octets in milliseconds (§9.11.4.36).
        let window = N3QaiParameterValue::AveragingWindow(0xffff);
        let parameter = N3QaiParameter::from_value(window.clone()).unwrap();
        assert_eq!(parameter.contents, [0xff, 0xff]);
        assert_eq!(parameter.value(), Some(window));
        assert!(N3QaiParameter::from_value(N3QaiParameterValue::FiveQi(0)).is_err());
        assert!(N3QaiParameter::from_value(N3QaiParameterValue::PriorityLevel(128)).is_err());
        assert!(N3QaiParameter::from_value(N3QaiParameterValue::PacketDelayBudget(1024)).is_err());
        assert!(
            N3QaiParameter::from_value(N3QaiParameterValue::PacketErrorRate {
                scalar: 10,
                exponent: 1,
            })
            .is_err()
        );
        assert!(
            N3QaiParameter {
                identifier: N3QaiParameterIdentifier::FiveQi,
                contents: vec![9, 10],
            }
            .value()
            .is_none()
        );
    }

    #[test]
    fn test_non_3gpp_delay_budget_roundtrip() {
        let entries = vec![Non3GppDelayBudgetEntry {
            delay_budget: 80,
            qfis: vec![9],
            packet_filters: vec![QosPacketFilter::Match {
                direction: QosPacketFilterDirection::Bidirectional,
                identifier: 1,
                components: vec![QosPacketFilterComponent::MatchAll],
            }],
        }];
        let ie = Non3GppDelayBudget::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);
    }

    #[test]
    fn test_non_3gpp_delay_budget_entries_parse_in_linear_time() {
        // Figure 9.11.4.37.2 gives the packet filter list of an entry no
        // count or length. Octets 0x01 parse both as an entry header with
        // PFPI set and as a "match-all" packet filter, but no split of 121
        // of them is complete: the search must not be exponential.
        let start = std::time::Instant::now();
        assert!(
            Non3GppDelayBudget::new(vec![0x01; 121])
                .entries()
                .is_empty()
        );
        assert!(
            Non3GppDelayBudget::new(vec![0x01; 3001])
                .entries()
                .is_empty()
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "parsing took {:?}",
            start.elapsed()
        );

        // A packet filter list ends where the rest of the IE parses.
        let match_all = QosPacketFilter::Match {
            direction: QosPacketFilterDirection::Bidirectional,
            identifier: 1,
            components: vec![QosPacketFilterComponent::MatchAll],
        };
        let entries = vec![
            Non3GppDelayBudgetEntry {
                delay_budget: 0x0101,
                qfis: Vec::new(),
                packet_filters: vec![match_all.clone(), match_all.clone()],
            },
            Non3GppDelayBudgetEntry {
                delay_budget: 80,
                qfis: vec![9],
                packet_filters: Vec::new(),
            },
        ];
        let ie = Non3GppDelayBudget::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);
    }

    #[test]
    fn test_ursp_rule_enforcement_reports_roundtrip() {
        let reports = vec![
            UrspRuleEnforcementReport {
                connection_capability_identifiers: vec![1, 2],
            },
            UrspRuleEnforcementReport {
                connection_capability_identifiers: vec![7],
            },
        ];
        let ie = UrspRuleEnforcementReports::from_reports(&reports).unwrap();
        assert_eq!(ie.reports(), reports);
    }

    #[test]
    fn test_protocol_description_roundtrip() {
        let entries = vec![
            ProtocolDescriptionEntry::Delete { qri: 3 },
            ProtocolDescriptionEntry::Description {
                qri: 5,
                transport_protocol: ProtocolDescriptionTransportProtocol::Rtp,
                rtp_header_extension: Some((
                    ProtocolDescriptionRtpHeaderExtensionType::PduSetMarking,
                    9,
                )),
                rtp_payload_information_list: vec![
                    ProtocolDescriptionRtpPayloadInformation {
                        payload_format: ProtocolDescriptionRtpPayloadFormat::H264Avc,
                        payload_types: vec![96, 97],
                    },
                    ProtocolDescriptionRtpPayloadInformation {
                        payload_format: ProtocolDescriptionRtpPayloadFormat::H265Hevc,
                        payload_types: vec![98],
                    },
                ],
            },
        ];
        let ie = ProtocolDescription::from_entries(&entries).unwrap();
        assert_eq!(ie.entries(), entries);

        let valid =
            ProtocolDescription::from_entries(&[ProtocolDescriptionEntry::Delete { qri: 9 }])
                .unwrap();
        let mut raw = vec![0x00, 0x02, 0x01, 0x0F]; // spare transport protocol entry
        raw.extend_from_slice(valid.value.as_slice());
        let ie = ProtocolDescription::new(raw);
        assert_eq!(
            ie.entries(),
            vec![ProtocolDescriptionEntry::Delete { qri: 9 }]
        );

        // Bits 8 and 7 of octet 7 are spare (Figure 9.11.4.39.2): they are
        // ignored, and the sender check reports them.
        let mut raw = vec![0x00, 0x02, 0x05, 0xC1];
        raw.extend_from_slice(valid.value.as_slice());
        let ie = ProtocolDescription::new(raw);
        assert_eq!(
            ie.entries(),
            vec![
                ProtocolDescriptionEntry::Description {
                    qri: 5,
                    transport_protocol: ProtocolDescriptionTransportProtocol::Rtp,
                    rtp_header_extension: None,
                    rtp_payload_information_list: Vec::new(),
                },
                ProtocolDescriptionEntry::Delete { qri: 9 },
            ]
        );
        assert!(!ie.is_well_formed());
    }

    #[test]
    fn test_non_3gpp_device_information_roundtrip() {
        let suspended =
            Non3GppDeviceInformationEntry::without_connection_information(b"camera-02".to_vec());
        assert!(!suspended.has_connection_information());
        assert!(suspended.is_qos_differentiation_suspended());

        let entries = vec![
            Non3GppDeviceInformationEntry {
                device_identifier: b"printer-01".to_vec(),
                connection_information: Some(Non3GppDeviceConnectionInformation::Ipv4 {
                    ipv4_address: Some([192, 0, 2, 10]),
                    ipv4_port_ranges: vec![PortRange {
                        low: 4000,
                        high: 4010,
                    }],
                }),
            },
            suspended,
        ];
        let ie =
            Non3GppDeviceInformation::from_entries(PduSessionTypeValue::Ipv4, &entries).unwrap();
        assert_eq!(ie.pdu_session_type(), Some(PduSessionTypeValue::Ipv4));
        assert_eq!(ie.entries(), entries);
        assert!(ie.validate_strict().is_ok());

        let dirty_pdu_type_spare = Non3GppDeviceInformation::new(vec![0x81]);
        assert!(dirty_pdu_type_spare.validate_strict().is_err());

        let dirty_header_spare = Non3GppDeviceInformation::new(vec![0x01, 0x01, 0xC0]);
        assert!(dirty_header_spare.validate_strict().is_err());

        let dirty_connection_spare =
            Non3GppDeviceInformation::new(vec![0x01, 0x04, 0x01, b'a', 0x80]);
        assert!(dirty_connection_spare.validate_strict().is_err());
    }

    #[test]
    fn test_remote_ue_context_list_roundtrip() {
        let contexts = vec![RemoteUeContext {
            remote_ue_identifier: RemoteUeIdentifier::UpPrukId {
                format: RemoteUeIdFormat::BitString64,
                value: vec![1, 2, 3, 4, 5, 6, 7, 8],
            },
            protocol_information: RemoteUeProtocolInformation::Ipv4 {
                address: [10, 0, 0, 42],
                udp_port_range: Some(PortRange {
                    low: 5000,
                    high: 5005,
                }),
                tcp_port_range: Some(PortRange {
                    low: 6000,
                    high: 6008,
                }),
            },
            hplmn_id: Some(Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap()),
        }];
        let ie = RemoteUeContextList::from_contexts(&contexts).unwrap();
        assert_eq!(ie.contexts(), Some(contexts));
    }

    #[test]
    fn release_19_remaining_scalar_ie_wire_values() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();

        let drx = DrxParameters::from_drx_value(DrxValue::Cycle128).unwrap();
        assert_eq!(drx.value, [0x03]);
        assert_eq!(drx.drx_value().effective(), DrxValue::Cycle128);

        let identity = IdentityType::new(0x00);
        assert_eq!(identity.identity_type_strict(), None);
        assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::Suci));

        let security = Additional5gSecurityInformation::from_flags(true, true);
        assert_eq!(security.value, [0x03]);
        assert!(security.rinmr() && security.hdp());

        let rand = AuthenticationParameterRand::from_rand([0x5a; 16]);
        assert_eq!(rand.rand(), Some(&[0x5a; 16]));
        let res = AuthenticationResponseParameter::from_res_star([0xa5; 16]);
        assert_eq!(res.res_star(), Some(&[0xa5; 16]));

        let update = ConfigurationUpdateIndication::from_flags(true, true);
        assert_eq!(update.value, 0x03);
        assert!(update.ack() && update.red());
        let daylight =
            DaylightSavingTime::from_adjustment(DaylightSavingAdjustment::PlusOneHour).unwrap();
        assert_eq!(daylight.value, [0x01]);
        assert_eq!(
            daylight.adjustment().effective(),
            DaylightSavingAdjustment::PlusOneHour
        );

        let mico = MicoIndication::from_flags(true, true);
        assert_eq!(mico.value, 0x03);
        assert!(mico.raai() && mico.sprti());
        let ma = MaPduSessionInformation::from_info(MaPduSessionInfoValue::NetworkUpgradeAllowed)
            .unwrap();
        assert_eq!(ma.value, 0x01);
        assert_eq!(
            ma.info().effective(),
            MaPduSessionInfoValue::NetworkUpgradeAllowed
        );
        let slicing = NetworkSlicingIndication::from_flags(true, true);
        assert_eq!(slicing.value, 0x03);
        let mode = NssaiInclusionMode::from_mode(NssaiInclusionModeValue::D).unwrap();
        assert_eq!(mode.value, 0x03);
        assert_eq!(mode.mode(), NssaiInclusionModeValue::D);

        let plmn_list = PlmnList::from_plmns(&[plmn]).unwrap();
        assert_eq!(plmn_list.value, [0x02, 0xf8, 0x39]);
        assert_eq!(plmn_list.plmns(), [plmn]);
        let disaster = ListOfPlmnsToBeUsedInDisasterCondition::from_plmns(&[plmn]).unwrap();
        assert_eq!(disaster.value, [0x02, 0xf8, 0x39]);
        assert_eq!(disaster.plmns(), [plmn]);

        assert_eq!(
            ServiceTypeValue::from_value(0x0a).effective(),
            ServiceTypeValue::Data
        );
        let sms = SmsIndication::from_sai(true);
        assert_eq!(sms.value, 0x01);
        assert!(sms.sai());
        let usage = UeUsageSetting::from_data_centric(true);
        assert_eq!(usage.value, [0x01]);
        assert!(usage.data_centric());
        let status = UeStatus::from_status(true, false);
        assert_eq!(status.value, [0x02]);
        assert!(status.n1_mode_reg() && !status.s1_mode_reg());
        let n5gc = N5gcIndication::from_n5gc(true);
        assert_eq!(n5gc.value, 0x01);
        assert!(n5gc.n5gc());
        let nb_drx = NbN1ModeDrxParameters::from_drx_value(NbN1DrxValue::T1024).unwrap();
        assert_eq!(nb_drx.value, [0x07]);
        assert_eq!(nb_drx.drx_value().effective(), NbN1DrxValue::T1024);
        let config = AdditionalConfigurationIndication::from_scmr(true);
        assert_eq!(config.value, 0x01);
        assert!(config.scmr());
        let request = AdditionalRequestResult::from_paging_restriction_decision(
            PagingRestrictionDecision::PagingRestrictionIsAccepted,
        )
        .unwrap();
        assert_eq!(request.value, [0x01]);
        assert_eq!(
            request.paging_restriction_decision(),
            Some(PagingRestrictionDecision::PagingRestrictionIsAccepted)
        );
        let priority = PriorityIndicator::from_flags(true, true);
        assert_eq!(priority.value, 0x03);
        assert!(priority.access_identity_1_valid() && priority.access_identity_2_valid());

        let always_indication = AlwaysOnPduSessionIndication::from_apsi(true);
        assert_eq!(always_indication.value, 0x01);
        assert!(always_indication.apsi());
        let always_requested = AlwaysOnPduSessionRequested::from_apsr(true);
        assert_eq!(always_requested.value, 0x01);
        assert!(always_requested.apsr());
        let ssc = AllowedSscMode::from_modes(true, false, true);
        assert_eq!(ssc.value, 0x05);
        assert!(ssc.ssc1() && !ssc.ssc2() && ssc.ssc3());

        let dn = SmPduDnRequestContainer::from_str("sensor-1@example.net");
        assert_eq!(dn.as_utf8_str(), Some("sensor-1@example.net"));
        let feature = GsmNetworkFeatureSupport::from_flags(true, true);
        assert_eq!(feature.value, [0x03]);
        assert!(feature.ept_s1() && feature.naps());
        let congestion = GsmCongestionReAttemptIndicator::from_flags(true, true);
        assert_eq!(congestion.value, [0x03]);
        assert!(congestion.abo() && congestion.catbo());
        let ethernet =
            EthernetHeaderCompressionConfiguration::from_cid_length(EthHdrCompCidLen::FifteenBits)
                .unwrap();
        assert_eq!(ethernet.value, [0x02]);
        assert_eq!(
            ethernet.cid_length().effective(),
            EthHdrCompCidLen::FifteenBits
        );
        let rsn = Rsn::from_rsn(RsnValue::V2);
        assert_eq!(rsn.value, [0x01]);
        assert_eq!(rsn.rsn(), Some(RsnValue::V2));
    }

    /// Without the length of the CAG-ID list (LCI = 0), the CAG-IDs run to the
    /// end of the entry.
    ///
    /// A receiver ignores superfluous octets at the end of an entry (table
    /// 9.11.3.86.1). Octets that are too short for a CAG-ID do not affect the
    /// entry or the later ones.
    #[test]
    fn extended_cag_entries_ignore_a_partial_cag_id_at_their_end() {
        let extended = ExtendedCagInformationList::new(vec![
            0x00, 0x0a, 0x02, 0xf8, 0x39, 0x00, 0x00, 0x00, 0x00, 0x01, 0xaa, 0xbb, // 208-93
            0x00, 0x08, 0x00, 0xf1, 0x10, 0x01, 0x00, 0x00, 0x00, 0x02, // 001/01
        ]);
        let entries = extended.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].cag_ids, [1]);
        assert!(!entries[0].cag_only);
        assert_eq!(entries[1].cag_ids, [2]);
        assert!(entries[1].cag_only);
        assert!(!extended.is_well_formed());
    }

    #[test]
    fn release_19_remaining_structured_ie_wire_values() {
        let plmn = Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap();
        let dnn = Dnn::from_string("internet").unwrap().value.to_vec();

        let cag_entry = CagInformationEntry {
            plmn,
            cag_only: true,
            caili: false,
            lci: false,
            cag_ids: vec![0x1122_3344],
            cag_ids_with_info: vec![],
        };
        let cag = CagInformationList::from_entries(core::slice::from_ref(&cag_entry)).unwrap();
        assert_eq!(
            cag.value,
            [0x08, 0x02, 0xf8, 0x39, 0x01, 0x11, 0x22, 0x33, 0x44]
        );
        assert_eq!(cag.entries().as_slice(), core::slice::from_ref(&cag_entry));

        let extended_entry = CagInformationEntry {
            lci: true,
            ..cag_entry.clone()
        };
        let extended =
            ExtendedCagInformationList::from_entries(core::slice::from_ref(&extended_entry))
                .unwrap();
        assert_eq!(
            extended.value,
            [
                0x00, 0x0a, 0x02, 0xf8, 0x39, 0x05, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44
            ]
        );
        assert_eq!(extended.entries(), [extended_entry]);

        let cipher_set = CipheringDataSet {
            set_id: 0x0102,
            ciphering_key: [0x11; 16],
            c0: vec![],
            eutra_pos_sib_types: vec![0x80, 0x00],
            nr_pos_sib_types: vec![],
            validity_start_time: [0x62, 0x90, 0x62, 0x21, 0x00],
            validity_duration: 1440,
            tai_list: vec![],
        };
        let cipher = CipheringKeyData::from_data_sets(core::slice::from_ref(&cipher_set)).unwrap();
        assert_eq!(cipher.value.len(), 31);
        assert_eq!(cipher.value[0..2], [0x01, 0x02]);
        assert_eq!(cipher.value[18..23], [0x00, 0x02, 0x80, 0x00, 0x00]);
        assert_eq!(cipher.data_sets(), [cipher_set]);

        let ladn_indication = LadnIndication::from_dnn_values(core::slice::from_ref(&dnn)).unwrap();
        let mut expected_ladn_indication = vec![dnn.len() as u8];
        expected_ladn_indication.extend_from_slice(&dnn);
        assert_eq!(ladn_indication.value, expected_ladn_indication);
        assert_eq!(
            ladn_indication.dnn_values().as_slice(),
            core::slice::from_ref(&dnn)
        );

        let tai_list = vec![0x00, 0x02, 0xf8, 0x39, 0x00, 0x00, 0x01];
        let ladn_entry = LadnInfoEntry {
            dnn: dnn.clone(),
            tai_list: tai_list.clone(),
        };
        let ladn = LadnInformation::from_entries(core::slice::from_ref(&ladn_entry)).unwrap();
        assert_eq!(ladn.value[0], dnn.len() as u8);
        assert_eq!(ladn.value[1 + dnn.len()], tai_list.len() as u8);
        assert_eq!(ladn.entries(), [ladn_entry]);

        let mapped_slice = SNssai::from_sst_sd(1, Some([0x11, 0x22, 0x33]));
        let mapped = MappedNssai::from_snssais(core::slice::from_ref(&mapped_slice)).unwrap();
        assert_eq!(mapped.value, [0x04, 0x01, 0x11, 0x22, 0x33]);
        assert_eq!(mapped.parse_all().len(), 1);
        let rejected = RejectedNssai::from_entries(&[(
            RejectedNssaiCause::AuthenticationOrAuthorizationFailedOrRevoked,
            &mapped_slice,
        )])
        .unwrap();
        assert_eq!(rejected.value, [0x42, 0x01, 0x11, 0x22, 0x33]);
        assert_eq!(rejected.entries().len(), 1);

        let inner = MessageContainer::new(vec![0x7e, 0x00, 0x43]);
        assert!(inner.decode_as_nas_message().is_ok());

        let error_causes = PduSessionReactivationResultErrorCause::from_entries(&[(
            7,
            GmmCauseValue::InsufficientResourcesForSpecificSliceAndDnn,
        )])
        .unwrap();
        assert_eq!(error_causes.value, [0x07, 0x43]);
        assert_eq!(
            error_causes.entries(),
            [(
                7,
                GmmCauseValue::InsufficientResourcesForSpecificSliceAndDnn
            )]
        );

        let nssrg_entry = NssrgInfoEntry {
            s_nssai: vec![0x01],
            nssrg_values: vec![0xaa, 0xbb],
        };
        let nssrg = NssrgInformation::from_entries(core::slice::from_ref(&nssrg_entry)).unwrap();
        assert_eq!(nssrg.value, [0x04, 0x01, 0x01, 0xaa, 0xbb]);
        assert_eq!(nssrg.entries(), [nssrg_entry]);

        let nsag_entry = NsagInfoEntry {
            nsag_id: 7,
            s_nssai: vec![0x01, 0x01],
            priority: 9,
            tai_list: vec![],
        };
        let nsag = NsagInformation::from_entries(core::slice::from_ref(&nsag_entry)).unwrap();
        assert_eq!(nsag.value, [0x05, 0x07, 0x02, 0x01, 0x01, 0x09]);
        assert_eq!(nsag.entries(), [nsag_entry]);

        let mapped_context = MappedEpsBearerContext {
            eps_bearer_id: 5,
            op_code: u8::from(MappedEpsBearerOpCode::Create),
            e_flag: true,
            params: vec![MappedEpsBearerParam {
                param_id: u8::from(MappedEpsBearerParamId::ApnAmbr),
                contents: vec![0xfe, 0x01, 0x10, 0x00],
            }],
        };
        let contexts =
            MappedEpsBearerContexts::from_contexts(core::slice::from_ref(&mapped_context)).unwrap();
        assert_eq!(
            contexts.value,
            [0x50, 0x00, 0x07, 0x51, 0x04, 0x04, 0xfe, 0x01, 0x10, 0x00]
        );
        assert_eq!(contexts.contexts(), Some(vec![mapped_context]));

        assert!(MappedNssai::from_snssais(&[]).is_err());
        assert!(RejectedNssai::from_entries_raw(&[(3, &mapped_slice)]).is_err());
        assert!(
            PduSessionReactivationResultErrorCause::from_entries(&[(
                0,
                GmmCauseValue::InsufficientResourcesForSpecificSliceAndDnn,
            )])
            .is_err()
        );
        assert!(
            MappedEpsBearerContexts::new(vec![0x50, 0x00, 0x02, 0x51])
                .contexts()
                .is_none()
        );
    }
}
