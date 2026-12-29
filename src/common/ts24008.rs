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

//! The IEs of TS 24.008 that TS 24.301 and TS 24.501 refer to.
//!
//! Getters follow the rules for a receiver (TS 24.007 §11.1.4 and §11.4.2).
//! `is_well_formed()` checks the rules for a sender.

use crate::common::Direction;
use crate::common::field_table::field_row;
use crate::common::types::AuthenticationFailureParameter;
use crate::common::types::AuthenticationParameterAutn;
use crate::common::types::AuthenticationParameterRand;
use crate::common::types::DaylightSavingTime;
use crate::common::types::EmergencyNumberList;
use crate::common::types::ExtendedDrxParameters;
use crate::common::types::ExtendedProtocolConfigurationOptions;
use crate::common::types::GprsTimer2;
use crate::common::types::GprsTimer3;
use crate::common::types::ImeisvRequest;
use crate::common::types::MobileStationClassmark2;
use crate::common::types::NetworkName;
use crate::common::types::Non3GppNwProvidedPolicies;
use crate::common::types::PlmnList;
use crate::common::types::SupportedCodecList;
use crate::common::types::TimeZone;
use crate::nas_eps::types::ProtocolConfigurationOptions;
use crate::prelude::*;
use core::net::IpAddr;

// ── Authentication parameters (§10.5.3.1, §10.5.3.1.1, §10.5.3.2.2) ─────────

/// Authentication parameter RAND (TS 24.008 §10.5.3.1): a 128-bit value.
impl AuthenticationParameterRand<'_> {
    /// Returns the 16 octets of RAND, for a `Rand` of oxirush-security.
    ///
    /// A decoded IE always has 16 octets.
    pub fn rand(&self) -> Option<&[u8; 16]> {
        self.value.as_slice().try_into().ok()
    }

    /// Creates the IE from a 16-octet RAND.
    pub fn from_rand(rand: [u8; 16]) -> Self {
        Self::new(rand)
    }
}

/// Authentication parameter AUTN (TS 24.008 §10.5.3.1.1):
/// SQN ⊕ AK (6 octets) ‖ AMF (2 octets) ‖ MAC (8 octets).
impl AuthenticationParameterAutn<'_> {
    /// Returns the 16 octets of AUTN, for an `Autn` of oxirush-security, or
    /// `None` if there are fewer. It ignores more octets.
    pub fn autn(&self) -> Option<&[u8; 16]> {
        self.value.get(..16)?.try_into().ok()
    }

    /// Returns the SQN ⊕ AK (AUTN octets 1 to 6).
    pub fn sqn_xor_ak(&self) -> Option<&[u8]> {
        self.value.get(..6)
    }

    /// Returns the authentication management field (AUTN octets 7 and 8).
    pub fn amf_field(&self) -> Option<[u8; 2]> {
        self.value.get(6..8)?.try_into().ok()
    }

    /// Returns the AMF separation bit (bit 8 of AUTN octet 7, TS 33.401
    /// §6.1.1). The bit is set in a vector for E-UTRAN or 5GS.
    pub fn amf_separation_bit(&self) -> Option<bool> {
        self.value.get(6).map(|octet| octet & 0x80 != 0)
    }

    /// Returns the MAC (AUTN octets 9 to 16).
    pub fn mac_a(&self) -> Option<&[u8]> {
        self.value.get(8..16)
    }

    /// Creates the IE from a 16-octet AUTN.
    pub fn from_autn(autn: [u8; 16]) -> Self {
        Self::new(autn)
    }
}

/// Authentication failure parameter (TS 24.008 §10.5.3.2.2):
/// AUTS = SQN_MS ⊕ AK (6 octets) ‖ MAC-S (8 octets).
impl AuthenticationFailureParameter<'_> {
    /// Returns the 14 octets of AUTS, for an `Auts` of oxirush-security, or
    /// `None` if there are fewer. It ignores more octets.
    pub fn auts(&self) -> Option<&[u8; 14]> {
        self.value.get(..14)?.try_into().ok()
    }

    /// Returns the SQN_MS ⊕ AK (AUTS octets 1 to 6).
    pub fn sqn_xor_aks(&self) -> Option<&[u8]> {
        self.value.get(..6)
    }

    /// Returns the MAC-S (AUTS octets 7 to 14).
    pub fn mac_s(&self) -> Option<&[u8]> {
        self.value.get(6..14)
    }

    /// Creates the IE from a 14-octet AUTS.
    pub fn from_auts(auts: [u8; 14]) -> Self {
        Self::new(auts)
    }
}

// ── GPRS timers (§10.5.7.3, §10.5.7.4, §10.5.7.4a) ──────────────────────────

oxirush_utils::named_values! {
    /// Unit of a GPRS timer or GPRS timer 2 value (TS 24.008 §10.5.7.3).
    pub enum GprsTimerUnit "TS 24.008 §10.5.7.3" bits 8 others as 1 {
        0 TwoSeconds "two seconds" tree "two-seconds",
        1 OneMinute "one minute" tree "one-minute",
        2 SixMinutes "six minutes" tree "six-minutes",
        7 Deactivated "deactivated" tree "deactivated",
    }
}
crate::common::enums::values_readable!(GprsTimerUnit);

impl GprsTimerUnit {
    /// Returns the number of seconds of one step, or zero for a deactivated
    /// timer.
    pub fn seconds_multiplier(self) -> u64 {
        match self {
            Self::TwoSeconds => 2,
            Self::OneMinute => 60,
            Self::SixMinutes => 360,
            Self::Deactivated => 0,
            // A unit that the table does not name is read as one minute.
            Self::Other(_) => self.effective().seconds_multiplier(),
        }
    }
}

oxirush_utils::named_values! {
    /// Unit of a GPRS timer 3 value (TS 24.008 §10.5.7.4a).
    pub enum GprsTimer3Unit "TS 24.008 §10.5.7.4a" bits 3 others as 7 {
        0 TenMinutes "ten minutes" tree "ten-minutes",
        1 OneHour "one hour" tree "one-hour",
        2 TenHours "ten hours" tree "ten-hours",
        3 TwoSeconds "two seconds" tree "two-seconds",
        4 ThirtySeconds "thirty seconds" tree "thirty-seconds",
        5 OneMinute "one minute" tree "one-minute",
        6 ThreeHundredTwentyHours "three hundred twenty hours" tree "three-hundred-twenty-hours",
        7 Deactivated "deactivated" tree "deactivated",
    }
}
crate::common::enums::values_readable!(GprsTimer3Unit);

impl GprsTimer3Unit {
    /// Returns the number of seconds of one step, or zero for a deactivated
    /// timer.
    pub fn seconds_multiplier(self) -> u64 {
        match self {
            Self::TwoSeconds => 2,
            Self::ThirtySeconds => 30,
            Self::OneMinute => 60,
            Self::TenMinutes => 600,
            Self::OneHour => 3_600,
            Self::TenHours => 36_000,
            Self::ThreeHundredTwentyHours => 1_152_000,
            Self::Deactivated => 0,
            // A unit that the table does not name is read as deactivated.
            Self::Other(_) => self.effective().seconds_multiplier(),
        }
    }
}

/// Encode the duration of the member `member` as the smallest exact GPRS
/// timer octet: a unit of 2 seconds, 1 minute or 6 minutes, at most 31
/// times.
pub(crate) fn gprs_timer_octet_from_seconds(
    member: &'static str,
    seconds: u64,
) -> Result<u8, crate::common::ValueError> {
    [
        GprsTimerUnit::TwoSeconds,
        GprsTimerUnit::OneMinute,
        GprsTimerUnit::SixMinutes,
    ]
    .into_iter()
    .find_map(|unit| {
        let step = unit.seconds_multiplier();
        (seconds.is_multiple_of(step) && seconds / step <= 31)
            .then(|| (u8::from(unit)) << 5 | (seconds / step) as u8)
    })
    .ok_or_else(|| {
        let expected =
            "a multiple of 2 s up to 62 s, of 1 min up to 31 min, or of 6 min up to 186 min";
        crate::common::ValueError::value(member, seconds, expected)
    })
}

/// Encode the duration of the member `member` as the smallest exact GPRS
/// timer 3 octet, excluding the 320-hour unit: a unit of 2 or 30 seconds, 1
/// or 10 minutes, or 1 or 10 hours, at most 31 times.
pub(crate) fn gprs_timer3_octet_from_seconds(
    member: &'static str,
    seconds: u64,
) -> Result<u8, crate::common::ValueError> {
    [
        GprsTimer3Unit::TwoSeconds,
        GprsTimer3Unit::ThirtySeconds,
        GprsTimer3Unit::OneMinute,
        GprsTimer3Unit::TenMinutes,
        GprsTimer3Unit::OneHour,
        GprsTimer3Unit::TenHours,
    ]
    .into_iter()
    .find_map(|unit| {
        let step = unit.seconds_multiplier();
        (seconds.is_multiple_of(step) && seconds / step <= 31)
            .then(|| (u8::from(unit)) << 5 | (seconds / step) as u8)
    })
    .ok_or_else(|| {
        let expected = "a multiple of 2 s up to 62 s, of 30 s up to 930 s, of 1 min up to 31 min, of 10 min \
                        up to 310 min, of 1 h up to 31 h, or of 10 h up to 310 h";
        crate::common::ValueError::value(member, seconds, expected)
    })
}

/// Decoded value of a GPRS timer IE.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GprsTimerValue {
    /// The timer is deactivated.
    Deactivated,
    /// The timer runs for this number of seconds, which can be zero.
    Seconds(u64),
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum GprsTimerValue {
        Deactivated,
        Seconds(u64),
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(GprsTimerValue);

/// One-octet GPRS timer IEs (TS 24.008 §10.5.7.3) carried as V or TV.
/// `$zero_deactivated` applies TS 24.301 §5.3.5 to T3412.
macro_rules! gprs_timer_ie {
    ($name:ident, $zero_deactivated:expr) => {
        impl $name {
            /// Returns the unit. An undefined code is read as the table says.
            pub fn unit(&self) -> Option<crate::common::ts24008::GprsTimerUnit> {
                Some(crate::common::ts24008::GprsTimerUnit::from_value(self.value >> 5).effective())
            }

            /// Returns the code of the unit.
            pub fn unit_raw(&self) -> u8 {
                self.value >> 5
            }

            /// Returns the number of units, 0 to 31.
            pub fn timer_value(&self) -> u8 {
                self.value & 0x1f
            }

            /// Returns whether the timer is deactivated.
            pub fn is_deactivated(&self) -> bool {
                self.unit() == Some(crate::common::ts24008::GprsTimerUnit::Deactivated)
                    || ($zero_deactivated && self.timer_value() == 0)
            }

            /// Returns what the timer says: seconds, or that it is deactivated.
            pub fn value(&self) -> crate::common::ts24008::GprsTimerValue {
                if self.is_deactivated() {
                    return crate::common::ts24008::GprsTimerValue::Deactivated;
                }
                let unit = self
                    .unit()
                    .unwrap_or(crate::common::ts24008::GprsTimerUnit::OneMinute);
                crate::common::ts24008::GprsTimerValue::Seconds(
                    unit.seconds_multiplier() * u64::from(self.timer_value()),
                )
            }

            /// Returns the duration in seconds, or `None` when deactivated.
            pub fn to_seconds(&self) -> Option<u64> {
                match self.value() {
                    crate::common::ts24008::GprsTimerValue::Seconds(seconds) => Some(seconds),
                    crate::common::ts24008::GprsTimerValue::Deactivated => None,
                }
            }

            /// Creates the IE from a unit and a timer value of 0 to 31.
            pub fn from_unit_value(
                unit: crate::common::ts24008::GprsTimerUnit,
                value: u8,
            ) -> core::result::Result<Self, crate::common::ValueError> {
                crate::common::within("timer-value", value, 0, 31)?;
                let unit = crate::common::coded("timer-unit", unit, 3)?;
                Ok(Self::new(unit << 5 | value))
            }

            /// Creates the smallest exact encoding of a duration.
            pub fn from_seconds(
                seconds: u64,
            ) -> core::result::Result<Self, crate::common::ValueError> {
                Ok(Self::new(
                    crate::common::ts24008::gprs_timer_octet_from_seconds("seconds", seconds)?,
                ))
            }

            /// Creates a deactivated timer.
            pub fn deactivated() -> Self {
                Self::new((u8::from(crate::common::ts24008::GprsTimerUnit::Deactivated)) << 5)
            }
        }
    };
}

/// GPRS timer 2 IE (TS 24.008 §10.5.7.4).
impl GprsTimer2<'_> {
    /// Returns the unit and the value. It ignores octets after the first.
    pub fn timer(&self) -> Option<(crate::common::ts24008::GprsTimerUnit, u8)> {
        let octet = *self.value.first()?;
        Some((
            Some(crate::common::ts24008::GprsTimerUnit::from_value(octet >> 5).effective())?,
            octet & 0x1f,
        ))
    }

    /// Returns the unit. An undefined code is read as the table says.
    pub fn unit(&self) -> Option<crate::common::ts24008::GprsTimerUnit> {
        self.timer().map(|(unit, _)| unit)
    }

    /// Returns the code of the unit.
    pub fn unit_raw(&self) -> Option<u8> {
        self.value.first().map(|octet| octet >> 5)
    }

    /// Returns the number of units, 0 to 31.
    pub fn timer_value(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x1f)
    }

    /// Returns whether the timer is deactivated.
    pub fn is_deactivated(&self) -> bool {
        self.unit() == Some(crate::common::ts24008::GprsTimerUnit::Deactivated)
    }

    /// Returns the timer value, or `None` if the value octet is missing.
    pub fn value(&self) -> Option<crate::common::ts24008::GprsTimerValue> {
        let (unit, value) = self.timer()?;
        Some(
            if unit == crate::common::ts24008::GprsTimerUnit::Deactivated {
                crate::common::ts24008::GprsTimerValue::Deactivated
            } else {
                crate::common::ts24008::GprsTimerValue::Seconds(
                    unit.seconds_multiplier() * u64::from(value),
                )
            },
        )
    }

    /// Returns the duration in seconds, or `None` when deactivated or missing.
    pub fn to_seconds(&self) -> Option<u64> {
        match self.value()? {
            crate::common::ts24008::GprsTimerValue::Seconds(seconds) => Some(seconds),
            crate::common::ts24008::GprsTimerValue::Deactivated => None,
        }
    }

    /// Creates the IE from a unit and a timer value of 0 to 31.
    pub fn from_unit_value(
        unit: crate::common::ts24008::GprsTimerUnit,
        value: u8,
    ) -> core::result::Result<Self, crate::common::ValueError> {
        crate::common::within("timer-value", value, 0, 31)?;
        let unit = crate::common::coded("timer-unit", unit, 3)?;
        Ok(Self::new([unit << 5 | value]))
    }

    /// Creates the smallest exact encoding of a duration.
    pub fn from_seconds(seconds: u64) -> core::result::Result<Self, crate::common::ValueError> {
        Ok(Self::new([
            crate::common::ts24008::gprs_timer_octet_from_seconds("seconds", seconds)?,
        ]))
    }

    /// Creates a deactivated timer.
    pub fn deactivated() -> Self {
        Self::new([(u8::from(crate::common::ts24008::GprsTimerUnit::Deactivated)) << 5])
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "exactly one value octet";
    /// Returns whether a sender may send this value: exactly one value octet.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 1
    }
}

/// GPRS timer 3 IE (TS 24.008 §10.5.7.4a).
///
/// It has no unit of 320 hours. For the two timers that have this unit, use
/// [`T3412ExtendedValue`](crate::nas_eps::T3412ExtendedValue) and
/// [`T3512Value`](crate::nas_5gs::T3512Value).
impl GprsTimer3<'_> {
    /// Returns the unit and the value. It ignores octets after the first.
    pub fn timer(&self) -> Option<(crate::common::ts24008::GprsTimer3Unit, u8)> {
        let octet = *self.value.first()?;
        Some((
            crate::common::ts24008::GprsTimer3Unit::from_value(octet >> 5).effective(),
            octet & 0x1f,
        ))
    }

    /// Returns the unit.
    pub fn unit(&self) -> Option<crate::common::ts24008::GprsTimer3Unit> {
        self.timer().map(|(unit, _)| unit)
    }

    /// Returns the code of the unit.
    pub fn unit_raw(&self) -> Option<u8> {
        self.value.first().map(|octet| octet >> 5)
    }

    /// Returns the number of units, 0 to 31.
    pub fn timer_value(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x1f)
    }

    /// Returns whether the timer is deactivated.
    pub fn is_deactivated(&self) -> bool {
        self.unit() == Some(crate::common::ts24008::GprsTimer3Unit::Deactivated)
    }

    /// Returns the timer value, or `None` if the value octet is missing or has
    /// the 320-hour unit.
    pub fn value(&self) -> Option<crate::common::ts24008::GprsTimerValue> {
        let (unit, value) = self.timer()?;
        match unit {
            crate::common::ts24008::GprsTimer3Unit::Deactivated => {
                Some(crate::common::ts24008::GprsTimerValue::Deactivated)
            }
            crate::common::ts24008::GprsTimer3Unit::ThreeHundredTwentyHours => None,
            unit => Some(crate::common::ts24008::GprsTimerValue::Seconds(
                unit.seconds_multiplier() * u64::from(value),
            )),
        }
    }

    /// Returns the duration in seconds, or `None` when deactivated, missing, or
    /// using the undefined 320-hour unit.
    pub fn to_seconds(&self) -> Option<u64> {
        match self.value()? {
            crate::common::ts24008::GprsTimerValue::Seconds(seconds) => Some(seconds),
            crate::common::ts24008::GprsTimerValue::Deactivated => None,
        }
    }

    /// Creates the IE from a unit and a timer value of 0 to 31.
    pub fn from_unit_value(
        unit: crate::common::ts24008::GprsTimer3Unit,
        value: u8,
    ) -> core::result::Result<Self, crate::common::ValueError> {
        crate::common::within("timer-value", value, 0, 31)?;
        let unit = crate::common::coded("timer-unit", unit, 3)?;
        Ok(Self::new([unit << 5 | value]))
    }

    /// Creates the smallest exact encoding of a duration.
    pub fn from_seconds(seconds: u64) -> core::result::Result<Self, crate::common::ValueError> {
        Ok(Self::new([
            crate::common::ts24008::gprs_timer3_octet_from_seconds("seconds", seconds)?,
        ]))
    }

    /// Creates a deactivated timer.
    pub fn deactivated() -> Self {
        Self::new([(u8::from(crate::common::ts24008::GprsTimer3Unit::Deactivated)) << 5])
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "exactly one value octet without the 320-hour unit";
    /// Returns whether a sender may send this value: exactly one value octet
    /// without the 320-hour unit.
    pub fn is_well_formed(&self) -> bool {
        self.value.len() == 1
            && self.unit() != Some(crate::common::ts24008::GprsTimer3Unit::ThreeHundredTwentyHours)
    }
}

// ── IMEISV request (§10.5.5.10) ──────────────────────────────────────────────

oxirush_utils::named_values! {
    /// IMEISV request value (TS 24.008 §10.5.5.10, Table 10.5.143).
    pub enum ImeisvRequestValue "TS 24.008 Table 10.5.143" bits 3 others as 0x00 {
        0x00 NotRequested "not requested" tree "not-requested",
        0x01 Requested "requested" tree "requested",
    }
}
crate::common::enums::values_readable!(ImeisvRequestValue);

// IMEISV request (TS 24.008 §10.5.5.10), a type 1 IE.
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ImeisvRequest (value) "" octets 1 {
        request "REQUEST": 0 1 3 as ImeisvRequestValue,
    }
}
crate::common::field_table::table_ie!(ImeisvRequest, octet, 1..=1, receives 1, code);

impl ImeisvRequest {
    /// Returns whether the IMEISV is requested.
    pub fn is_requested(&self) -> bool {
        self.request_raw() == 1
    }

    /// Creates the IE from a flag.
    pub fn from_requested(requested: bool) -> Self {
        Self::new(u8::from(requested))
    }
}

crate::common::from_value!(ImeisvRequestValue => ImeisvRequest, 3);

// ── Non-3GPP NW provided policies (§10.5.5.37) ───────────────────────────────

// Non-3GPP NW provided policies (TS 24.008 §10.5.5.37), a type 1 IE.
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl Non3GppNwProvidedPolicies (value) "10.5.5.37" octets 1 {
        n3en "N3EN indicator": 0 1 1,
    }
}
crate::common::field_table::table_ie!(Non3GppNwProvidedPolicies, octet, 1..=1, receives 1);

impl Non3GppNwProvidedPolicies {
    /// Creates the IE from the N3EN indicator with spare bits clear.
    pub fn from_n3en(n3en: bool) -> Self {
        Self::new(u8::from(n3en))
    }
}

// ── Mobile station classmark 2 (§10.5.1.6) ───────────────────────────────────

oxirush_utils::named_values! {
    /// Revision level of a mobile station classmark (TS 24.008 §10.5.1.6).
    pub enum MsRevisionLevel "TS 24.008 §10.5.1.6" bits 2 others as 2 {
        0 GsmPhase1 "GSM phase 1" tree "gsm-phase1",
        1 GsmPhase2 "GSM phase 2" tree "gsm-phase2",
        2 R99OrLater "R99 or later" tree "r99-or-later",
    }
}
crate::common::enums::values_readable!(MsRevisionLevel);

// Mobile station classmark 2 (TS 24.008 §10.5.1.6): three value octets.
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl MobileStationClassmark2<'_> (value) "10.5.1.6" octets 3 {
        es_ind "ES-IND": 0 5 1,
        ps_capability "PS-CAPABILITY": 1 7 1,
        sm_capability "SM-CAPABILITY": 1 4 1,
        vbs "VBS": 1 3 1,
        vgcs "VGCS": 1 2 1,
        fc "FC": 1 1 1,
        cm3 "CM3": 2 8 1,
        lcsva_cap "LCSVA CAP": 2 6 1,
        ucs2 "UCS2": 2 5 1,
        solsa "SoLSA": 2 4 1,
        cmsp "CMSP": 2 3 1,
        a53 "A5/3": 2 2 1,
        a52 "A5/2": 2 1 1,
    }
}
crate::common::field_table::table_ie!(MobileStationClassmark2, octets, 3..=3, receives 0, trailing);

impl MobileStationClassmark2<'_> {
    /// Returns the revision level (octet 3, bits 7-6) with the receiver rule
    /// applied.
    pub fn revision_level(&self) -> Option<crate::common::ts24008::MsRevisionLevel> {
        Some(
            crate::common::ts24008::MsRevisionLevel::from_value((self.value.first()? >> 5) & 0x03)
                .effective(),
        )
    }

    /// Returns the code of the revision level.
    pub fn revision_level_raw(&self) -> Option<u8> {
        self.value.first().map(|octet| (octet >> 5) & 0x03)
    }

    /// Returns whether A5/1 is available (octet 3, bit 4 is 0 when available).
    pub fn a51_available(&self) -> Option<bool> {
        self.value.first().map(|octet| octet & 0x08 == 0)
    }

    /// Returns the RF power capability (octet 3, bits 3-1).
    pub fn rf_power_capability(&self) -> Option<u8> {
        self.value.first().map(|octet| octet & 0x07)
    }

    /// Returns the SS screening indicator (octet 4, bits 6-5).
    pub fn ss_screening_indicator(&self) -> Option<u8> {
        self.value.get(1).map(|octet| (octet >> 4) & 0x03)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "three octets with the spare bits clear";
    /// Returns whether a sender may send this value: three octets with the
    /// spare bits clear.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [octet3, octet4, octet5]
            if octet3 & 0x80 == 0 && octet4 & 0x80 == 0 && octet5 & 0x40 == 0)
    }
}

// ── Protocol configuration options (§10.5.6.3, §10.5.6.3A) ──────────────────

/// Writes [`PcoId`] from the table of its identifiers.
macro_rules! pco_ids {
    ($($value:literal $variant:ident $name:literal,)+) => {
        /// The identifier of a unit of the protocol configuration options: a
        /// protocol or a container (TS 24.008 Table 10.5.154).
        ///
        /// In the two directions, one identifier has two meanings. The UE asks
        /// for a value with an empty container, and the network gives the value
        /// in the container of the same identifier.
        ///
        /// `Other` compares equal to the named variant with the same number.
        #[non_exhaustive]
        #[derive(Debug, Clone, Copy)]
        pub enum PcoId {
            $(
                #[doc = concat!("`", stringify!($value), "`: ", $name, ".")]
                $variant,
            )+
            /// An identifier without a name here.
            Other(u16),
        }

        impl From<u16> for PcoId {
            fn from(identifier: u16) -> Self {
                match identifier {
                    $($value => Self::$variant,)+
                    other => Self::Other(other),
                }
            }
        }

        impl From<PcoId> for u16 {
            fn from(identifier: PcoId) -> u16 {
                match identifier {
                    $(PcoId::$variant => $value,)+
                    PcoId::Other(other) => other,
                }
            }
        }
    };
}

pco_ids! {
    0x0001 PCscfIpv6 "P-CSCF IPv6 address",
    0x0002 ImCnSubsystemSignalling "IM CN subsystem signalling flag",
    0x0003 DnsServerIpv6 "DNS server IPv6 address",
    0x0005 BearerControlMode "bearer control mode: support of network requested bearer control, and the selected mode",
    0x000a IpAddressViaNas "IP address allocation via NAS signalling",
    0x000b Ipv4AddressViaDhcpv4 "IPv4 address allocation via DHCPv4",
    0x000c PCscfIpv4 "P-CSCF IPv4 address",
    0x000d DnsServerIpv4 "DNS server IPv4 address",
    0x000e Msisdn "MSISDN",
    0x0010 Ipv4LinkMtu "IPv4 link MTU",
    0x0011 LocalAddressInTft "support of a local address in a TFT",
    0x0012 PCscfReselection "P-CSCF re-selection support",
    0x0015 NonIpLinkMtu "non-IP link MTU",
    0x0016 ApnRateControl "APN rate control",
    0x0017 PsDataOff "3GPP PS data off",
    0x001a PduSessionId "PDU session ID",
    0x001b SNssai "S-NSSAI and its PLMN",
    0x001c QosRules "QoS rules",
    0x001d SessionAmbr "session AMBR",
    0x001f QosFlowDescriptions "QoS flow descriptions",
    0x0020 EthernetFramePayloadMtu "Ethernet frame payload MTU",
    0x0021 UnstructuredLinkMtu "unstructured link MTU",
    0x0022 FgsmCause "5GSM cause",
    0x0023 LongQosRules "QoS rules with a length of two octets",
    0x0024 LongQosFlowDescriptions "QoS flow descriptions with a length of two octets",
    0x8021 Ipcp "IPCP",
    0xc021 Lcp "LCP",
    0xc023 Pap "PAP",
    0xc223 Chap "CHAP",
}

impl PartialEq for PcoId {
    fn eq(&self, other: &Self) -> bool {
        u16::from(*self) == u16::from(*other)
    }
}

impl Eq for PcoId {}

impl core::hash::Hash for PcoId {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        u16::from(*self).hash(state);
    }
}

/// A tree has the number.
#[cfg(feature = "tree")]
impl crate::common::readable::Readable for PcoId {
    const TAKES: &'static oxirush_utils::tree::Takes =
        <u16 as crate::common::readable::Readable>::TAKES;

    fn shown(&self, name: &'static str) -> oxirush_utils::tree::Value {
        u16::from(*self).shown(name)
    }

    fn read(
        value: &oxirush_utils::tree::Value,
    ) -> core::result::Result<Self, crate::common::refusal::Refusal> {
        u16::read(value).map(Self::from)
    }
}
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(PcoId);

/// A unit of the protocol configuration options: a protocol or a container (TS
/// 24.008 §10.5.6.3.1).
///
/// `Debug` prints only the length of the contents if they can hold a password
/// or if the crate does not know the identifier.
#[derive(Clone, PartialEq, Eq)]
pub struct PcoEntry {
    /// What the unit is.
    pub identifier: PcoId,
    /// The octets of the contents.
    pub contents: Vec<u8>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct PcoEntry { identifier, contents });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(secret PcoEntry);

impl core::fmt::Debug for PcoEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PcoEntry")
            .field("identifier", &self.identifier)
            .field("contents", &format_args!("{}", self.shown()))
            .finish()
    }
}

fn pco_empty_indicator(identifier: u16, direction: Direction) -> bool {
    match direction {
        Direction::Uplink => matches!(
            identifier,
            0x0001 | 0x0002 | 0x0003 | 0x0005 | 0x0007
                ..=0x0013
                    | 0x0015
                    | 0x0016
                    | 0x0018
                    | 0x0019
                    | 0x0020
                    | 0x0021
                    | 0x0023
                    | 0x0024
                    | 0x0027
                    | 0x0031
                    | 0x0032
                    | 0x0036
                    | 0x0047
                    | 0x004a
                    | 0x0050
                    | 0x0057
        ),
        Direction::Downlink => matches!(
            identifier,
            0x0002 | 0x000f | 0x0011 | 0x0013
                | 0x0017
                | 0x0018
                | 0x003a
                | 0x003e..=0x0040
                | 0x0048..=0x004a
                | 0x0057
        ),
    }
}

fn pco_reserved_container(identifier: u16, direction: Direction) -> bool {
    match direction {
        Direction::Uplink => matches!(
            identifier,
            0x0006
                | 0x001b..=0x001f
                | 0x0025..=0x0026
                | 0x0028..=0x002b
                | 0x0035
                | 0x0037..=0x0038
                | 0x003b..=0x0040
                | 0x0048..=0x0049
        ),
        Direction::Downlink => matches!(
            identifier,
            0x0006 | 0x000a
                ..=0x000b | 0x0012 | 0x001a | 0x0022 | 0x0039 | 0x0047 | 0x0050 | 0x0052 | 0x0058
        ),
    }
}

impl PcoEntry {
    /// The contents in hexadecimal, or their length if they can hold a secret.
    pub(crate) fn shown(&self) -> String {
        use crate::common::display::{Hex, Hidden};
        match u16::from(self.identifier) {
            // A service-level-AA container and an EAP message
            0x0041 | 0x0051 => Hidden(self.contents.len()).to_string(),
            // The other containers of Table 10.5.154, IPCP and LCP
            0x0001..=0x0058 | 0x8021 | 0xc021 => Hex(&self.contents).to_string(),
            // PAP, CHAP, EAP, the containers of an operator and those of a
            // later release
            _ => Hidden(self.contents.len()).to_string(),
        }
    }

    /// Returns whether a sender may send this unit (TS 24.008 §10.5.6.3). A
    /// unit with an unknown identifier is accepted.
    pub fn is_well_formed(&self, direction: Direction) -> bool {
        let length = self.contents.len();
        let identifier = u16::from(self.identifier);
        if pco_empty_indicator(identifier, direction) {
            return length == 0;
        }
        match (direction, identifier) {
            // NBIFOM mode: exactly one octet, UE- or network-initiated.
            (_, 0x0014) => matches!(self.contents.as_slice(), [0 | 1]),
            // 3GPP PS data off UE status.
            (Direction::Uplink, 0x0017) => matches!(self.contents.as_slice(), [1 | 2]),
            // PDU session identity and 5GSM cause value.
            (Direction::Uplink, 0x001a) => {
                matches!(self.contents.as_slice(), [identity] if (1..=15).contains(identity))
            }
            (Direction::Uplink, 0x0022) => length == 1,
            // DNS security support carries exactly one TLS or DTLS selector.
            (Direction::Uplink, 0x0039) => matches!(self.contents.as_slice(), [1 | 2]),
            // EAS rediscovery support is empty or one three-bit capability.
            (Direction::Uplink, 0x003a) => {
                matches!(self.contents.as_slice(), [] | [0x00..=0x07])
            }

            // Network-provided fixed-size address and MTU containers.
            (Direction::Downlink, 0x0001 | 0x0003 | 0x0007) => length == 16,
            (Direction::Downlink, 0x0008) => length == 17,
            (Direction::Downlink, 0x0009 | 0x000c | 0x000d) => length == 4,
            (Direction::Downlink, 0x0010 | 0x0015 | 0x001e | 0x0020 | 0x0021) => length == 2,
            (Direction::Downlink, 0x0004) => length == 1,
            (Direction::Downlink, 0x0005) => matches!(self.contents.as_slice(), [1 | 2]),
            (Direction::Downlink, 0x0027) => length > 0,
            // PVS IPv4 starts with the address and may append DNN/S-NSSAI.
            (Direction::Downlink, 0x0036) => length >= 4,
            (Direction::Downlink, 0x003b) => length == 8,
            (Direction::Downlink, 0x003c) => length == 32,

            // A reserved additional-parameter identifier is not valid in a
            // sender PCO. Other identifiers can still name a configuration
            // protocol whose support is implementation-dependent.
            _ if pco_reserved_container(identifier, direction) => false,
            // Unknown, operator-specific, and containers delegated to another
            // clause/protocol are kept opaque.
            _ => true,
        }
    }

    fn is_receiver_usable(&self, direction: Direction) -> bool {
        // Empty requests/indicators retain their identifier semantics when
        // the receiver ignores forbidden contents. For 003AH, excess octets
        // and spare capability bits are likewise ignored.
        let identifier = u16::from(self.identifier);
        pco_empty_indicator(identifier, direction)
            || matches!((direction, identifier), (Direction::Uplink, 0x003a))
            || self.is_well_formed(direction)
    }
}

/// Protocol configuration options value: the configuration protocol and
/// the units that follow it.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pco {
    /// The configuration protocol (octet 3, bits 3 to 1). A receiver reads
    /// every value as PPP, which is 0.
    pub configuration_protocol: u8,
    /// Protocol and container units.
    pub entries: Vec<PcoEntry>,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct Pco { configuration_protocol, entries });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(secret Pco);

impl Pco {
    /// Creates the options from their units.
    pub fn new(entries: Vec<PcoEntry>) -> Self {
        Self {
            configuration_protocol: 0,
            entries,
        }
    }

    /// Creates the options with which a UE asks for `identifiers`: an empty
    /// container for each.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::ExtendedProtocolConfigurationOptions;
    /// use oxirush_nas::Direction;
    /// use oxirush_nas::nas_5gs::{Pco, PcoId};
    ///
    /// let options = Pco::request([PcoId::DnsServerIpv4, PcoId::Ipv4LinkMtu]);
    /// let options = ExtendedProtocolConfigurationOptions::from_pco(&options, Direction::Uplink)?;
    /// assert_eq!(hex::encode(&*options.value), "80000d00001000");
    /// # Ok::<(), oxirush_nas::Error>(())
    /// ```
    pub fn request(identifiers: impl IntoIterator<Item = PcoId>) -> Self {
        let entry = |identifier| PcoEntry {
            identifier,
            contents: Vec::new(),
        };
        Self::new(identifiers.into_iter().map(entry).collect())
    }

    /// Returns the addresses of the DNS servers that the network gives.
    pub fn dns_servers(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.addresses(PcoId::DnsServerIpv4, PcoId::DnsServerIpv6)
    }

    /// Returns the addresses of the P-CSCFs that the network gives.
    pub fn p_cscf_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.addresses(PcoId::PCscfIpv4, PcoId::PCscfIpv6)
    }

    /// Returns the MTU of the IPv4 link that the network gives, in octets.
    pub fn ipv4_link_mtu(&self) -> Option<u16> {
        let contents = self.entry(PcoId::Ipv4LinkMtu)?.contents.as_slice();
        contents.try_into().ok().map(u16::from_be_bytes)
    }

    /// The addresses in the containers `ipv4` and `ipv6`, in their order.
    fn addresses(&self, ipv4: PcoId, ipv6: PcoId) -> impl Iterator<Item = IpAddr> + '_ {
        self.entries.iter().filter_map(move |entry| {
            let contents = entry.contents.as_slice();
            if entry.identifier == ipv4 {
                <[u8; 4]>::try_from(contents).ok().map(IpAddr::from)
            } else if entry.identifier == ipv6 {
                <[u8; 16]>::try_from(contents).ok().map(IpAddr::from)
            } else {
                None
            }
        })
    }
}

/// Whether a container uses a two-octet length (NOTE to Table 10.5.154).
pub(crate) fn pco_two_octet_length(identifier: u16, direction: Direction) -> bool {
    match direction {
        Direction::Uplink => matches!(identifier, 0x0041 | 0x0051 | 0x0056),
        Direction::Downlink => matches!(
            identifier,
            0x0023 | 0x0024 | 0x0030 | 0x0031 | 0x0032 | 0x0041 | 0x0051 | 0x0056
        ),
    }
}

impl Pco {
    /// The units of the octets after octet 3, or `None` if one is cut short.
    pub(crate) fn units(remaining: &[u8], direction: Direction) -> Option<Vec<PcoEntry>> {
        let mut units = Vec::new();
        Self::read_units(remaining, direction, &mut units).map(|()| units)
    }

    /// Adds the units of the octets after octet 3 to `units`, or returns `None`
    /// at one that is cut short.
    fn read_units(
        mut remaining: &[u8],
        direction: Direction,
        units: &mut Vec<PcoEntry>,
    ) -> Option<()> {
        while !remaining.is_empty() {
            let (identifier, rest) = remaining.split_first_chunk::<2>()?;
            let identifier = u16::from_be_bytes(*identifier);
            let (length, rest) = if pco_two_octet_length(identifier, direction) {
                let (length, rest) = rest.split_first_chunk::<2>()?;
                (usize::from(u16::from_be_bytes(*length)), rest)
            } else {
                let (length, rest) = rest.split_first()?;
                (usize::from(*length), rest)
            };
            if rest.len() < length {
                return None;
            }
            units.push(PcoEntry {
                identifier: identifier.into(),
                contents: rest[..length].to_vec(),
            });
            remaining = &rest[length..];
        }
        Some(())
    }

    /// The options in the octets `value` of an IE, or what is wrong with them.
    fn received(value: &[u8], direction: Direction) -> crate::common::Result<Self> {
        Self::from_bytes(value, direction).ok_or_else(|| {
            let what = "protocol configuration options";
            let Some((_, units)) = value.split_first() else {
                return crate::common::malformed(what, "at least 1 octet", value);
            };
            let mut complete = Vec::new();
            Self::read_units(units, direction, &mut complete);
            let entry = complete.len();
            crate::common::Error::DecodingError(format!(
                "invalid {what}: unit {entry} is cut short"
            ))
        })
    }

    /// Parses the options that `direction` sends.
    ///
    /// It ignores the extension bit and the spare bits, and skips a container
    /// with invalid contents. It returns `None` if a unit is cut short.
    pub fn from_bytes(value: &[u8], direction: Direction) -> Option<Self> {
        let (&first, units) = value.split_first()?;
        let mut entries = Self::units(units, direction)?;
        entries.retain(|entry| entry.is_receiver_usable(direction));
        Some(Self {
            configuration_protocol: first & 0x07,
            entries,
        })
    }

    /// Parses as [`Self::from_bytes`], also requiring the extension bit set and
    /// the spare bits clear.
    pub fn from_bytes_strict(value: &[u8], direction: Direction) -> Option<Self> {
        let (&first, units) = value.split_first()?;
        let entries = Self::units(units, direction)?;
        let valid = first & 0xf8 == 0x80 && entries.iter().all(|e| e.is_well_formed(direction));
        valid.then_some(Self {
            configuration_protocol: first & 0x07,
            entries,
        })
    }

    /// Encodes the options for `direction`. The configuration protocol must be
    /// PPP, and a sender must be allowed to send each unit.
    pub fn to_bytes(
        &self,
        direction: Direction,
    ) -> core::result::Result<Vec<u8>, crate::common::ValueError> {
        use crate::common::{ValueError, sized, within};
        within("configuration-protocol", self.configuration_protocol, 0, 0)?;
        let mut value = vec![0x80];
        for (at, entry) in self.entries.iter().enumerate() {
            let identifier = u16::from(entry.identifier);
            if !entry.is_well_formed(direction) {
                let expected = "an identifier that this direction has, with the contents that \
                                TS 24.008 Table 10.5.154 gives it";
                return Err(ValueError::value("identifier", identifier, expected).at(at));
            }
            let octets = entry.contents.len();
            value.extend_from_slice(&identifier.to_be_bytes());
            if pco_two_octet_length(identifier, direction) {
                let limit = usize::from(u16::MAX);
                sized("contents", "octets", octets, 0, limit).map_err(|error| error.at(at))?;
                value.extend_from_slice(&(octets as u16).to_be_bytes());
            } else {
                sized("contents", "octets", octets, 0, 255).map_err(|error| error.at(at))?;
                value.push(octets as u8);
            }
            value.extend_from_slice(&entry.contents);
        }
        Ok(value)
    }

    /// Returns the first unit `identifier`.
    pub fn entry(&self, identifier: PcoId) -> Option<&PcoEntry> {
        self.entries
            .iter()
            .find(|entry| entry.identifier == identifier)
    }
}

/// Protocol configuration options (TS 24.008 §10.5.6.3), at most 251 value
/// octets.
impl ProtocolConfigurationOptions<'_> {
    /// Returns the options, which `direction` sends. It skips a container with
    /// invalid contents.
    ///
    /// # Errors
    ///
    /// The IE is empty, or a unit is cut short.
    pub fn pco(&self, direction: Direction) -> crate::common::Result<Pco> {
        Pco::received(&self.value, direction)
    }

    /// Creates the IE from units, 251 octets at most.
    pub fn from_pco(
        pco: &Pco,
        direction: Direction,
    ) -> core::result::Result<Self, crate::common::ValueError> {
        let value = pco.to_bytes(direction)?;
        let member = "protocol-configuration-options";
        crate::common::sized(member, "octets", value.len(), 1, 251)?;
        Ok(Self::new(value))
    }

    /// Returns whether a sender may send this value in `direction`.
    ///
    /// It has at most 251 octets, PPP as its protocol, and complete units. A
    /// container with a length of two octets needs the extended options (table
    /// 10.5.154, NOTE 2).
    pub fn is_well_formed(&self, direction: Direction) -> bool {
        self.value.len() <= 251
            && Pco::from_bytes_strict(&self.value, direction).is_some_and(|pco| {
                pco.configuration_protocol == 0
                    && !pco.entries.iter().any(|entry| {
                        crate::common::ts24008::pco_two_octet_length(
                            entry.identifier.into(),
                            direction,
                        )
                    })
            })
    }
}

/// Extended protocol configuration options (TS 24.008 §10.5.6.3A), coded
/// as octet 3 onwards of the PCO IE.
impl ExtendedProtocolConfigurationOptions<'_> {
    /// Returns the options, which `direction` sends. It skips a container with
    /// invalid contents.
    ///
    /// # Errors
    ///
    /// The IE is empty, or a unit is cut short.
    pub fn pco(&self, direction: Direction) -> crate::common::Result<Pco> {
        Pco::received(&self.value, direction)
    }

    /// Creates the IE from units, 65535 octets at most.
    pub fn from_pco(
        pco: &Pco,
        direction: Direction,
    ) -> core::result::Result<Self, crate::common::ValueError> {
        let value = pco.to_bytes(direction)?;
        let member = "extended-protocol-configuration-options";
        crate::common::sized(member, "octets", value.len(), 1, usize::from(u16::MAX))?;
        Ok(Self::new(value))
    }

    /// Returns whether a sender may send this value in `direction`: PPP as its
    /// protocol, and complete units.
    pub fn is_well_formed(&self, direction: Direction) -> bool {
        Pco::from_bytes_strict(&self.value, direction)
            .is_some_and(|pco| pco.configuration_protocol == 0)
    }
}

// ── Network name, time zone, and emergency numbers (§10.5.3) ───────────────

oxirush_utils::named_values! {
    /// Network name coding scheme (TS 24.008 Table 10.5.94).
    pub enum NetworkNameCodingScheme "TS 24.008 Table 10.5.94" bits 3 {
        0x00 Gsm7Bit "GSM 7-bit" tree "gsm7-bit",
        0x01 Ucs2 "UCS2" tree "ucs2",
    }
}
crate::common::enums::values_readable!(NetworkNameCodingScheme);

/// Network name IE (TS 24.008 §10.5.3.5a).
impl NetworkName<'_> {
    /// Returns the coding scheme, or `None` if it is reserved.
    pub fn coding_scheme(&self) -> Option<NetworkNameCodingScheme> {
        NetworkNameCodingScheme::named(self.coding_scheme_raw() & 0x07)
    }

    /// Returns the code of the coding scheme.
    pub fn coding_scheme_raw(&self) -> u8 {
        self.value.first().map_or(0, |octet| (octet >> 4) & 0x07)
    }

    /// Returns whether the MS should add the country's initials (bit 4).
    pub fn add_ci(&self) -> bool {
        self.value.first().is_some_and(|octet| octet & 0x08 != 0)
    }

    /// Returns the number of spare bits in the last octet (bits 3 to 1). Zero
    /// carries no information.
    pub fn spare_bits(&self) -> u8 {
        self.value.first().map_or(0, |octet| octet & 0x07)
    }

    /// Returns the octets of the name.
    pub fn name_data(&self) -> &[u8] {
        self.value.get(1..).unwrap_or_default()
    }

    /// Returns the text. It drops the carriage return that fills the last octet
    /// of a GSM 7-bit text (TS 23.038 §6.1.2.3.1).
    pub fn name(&self) -> Option<String> {
        let data = self.name_data();
        match self.coding_scheme()? {
            NetworkNameCodingScheme::Gsm7Bit => {
                let septets = match self.spare_bits() {
                    0 => crate::common::gsm7::unpack_padded_septets(data),
                    spare => {
                        let bits = (data.len() * 8).checked_sub(usize::from(spare))?;
                        crate::common::gsm7::unpack_septets(data, bits / 7)?
                    }
                };
                Some(crate::common::gsm7::decode_septets(&septets))
            }
            NetworkNameCodingScheme::Ucs2 => char::decode_utf16(
                (data.as_chunks::<2>().0.iter()).map(|pair| u16::from_be_bytes(*pair)),
            )
            .collect::<core::result::Result<String, _>>()
            .ok(),
            NetworkNameCodingScheme::Other(_) => None,
        }
    }

    /// Encodes text with the GSM 7-bit default alphabet when every character is
    /// in it, otherwise as UCS2.
    ///
    /// ```
    /// use oxirush_nas::nas_5gs::NetworkName;
    ///
    /// let name = NetworkName::from_name("OxiRush").with_add_ci(true);
    /// assert_eq!(name.name().as_deref(), Some("OxiRush"));
    /// ```
    pub fn from_name(name: &str) -> Self {
        let value = match crate::common::gsm7::encode_septets(name) {
            Ok(septets) => {
                let spare = ((8 - septets.len() * 7 % 8) % 8) as u8;
                let mut value = vec![0x80 | spare];
                value.extend(crate::common::gsm7::pack_septets(&septets));
                value
            }
            Err(_) => {
                let mut value = vec![0x80 | (u8::from(NetworkNameCodingScheme::Ucs2)) << 4];
                value.extend(name.encode_utf16().flat_map(u16::to_be_bytes));
                value
            }
        };
        Self::new(value)
    }

    fn update_header(&mut self, mask: u8, bits: u8) -> &mut Self {
        if self.value.is_empty() {
            self.value.push(0x80);
        }
        self.value[0] = (self.value[0] & !mask) | (bits & mask);
        self
    }

    /// Sets the coding scheme. UCS2 also clears the number of spare bits.
    pub fn set_coding_scheme(
        &mut self,
        scheme: NetworkNameCodingScheme,
    ) -> core::result::Result<&mut Self, crate::common::ValueError> {
        let bits = crate::common::coded("coding-scheme", scheme, 3)? << 4;
        self.update_header(0x70, bits);
        if scheme == NetworkNameCodingScheme::Ucs2 {
            self.update_header(0x07, 0);
        }
        Ok(self)
    }

    /// Sets the "Add CI" flag.
    pub fn set_add_ci(&mut self, add_ci: bool) -> &mut Self {
        self.update_header(0x08, u8::from(add_ci) << 3)
    }

    /// Returns the IE with the "Add CI" flag set to `add_ci`: whether the MS adds
    /// the initials of the country to the name.
    #[must_use]
    pub fn with_add_ci(mut self, add_ci: bool) -> Self {
        self.set_add_ci(add_ci);
        self
    }

    /// Sets the number of spare bits in the last octet, 0 to 7. It must be 0
    /// with UCS2.
    pub fn set_spare_bits(
        &mut self,
        count: u8,
    ) -> core::result::Result<&mut Self, crate::common::ValueError> {
        crate::common::within("spare-bits", count, 0, 7)?;
        if count != 0 && self.coding_scheme() == Some(NetworkNameCodingScheme::Ucs2) {
            let rule = "0 with the UCS2 coding scheme";
            return Err(crate::common::ValueError::combination("spare-bits", rule));
        }
        Ok(self.update_header(0x07, count))
    }

    /// Replaces the encoded text string.
    pub fn set_name_data(&mut self, data: &[u8]) -> &mut Self {
        self.update_header(0, 0);
        self.value.truncate(1);
        self.value.extend_from_slice(data);
        self
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "an extension bit of 1 and a defined coding scheme";
    /// Returns whether a sender may send this value: the extension bit set and
    /// a defined coding scheme.
    pub fn is_well_formed(&self) -> bool {
        self.value.first().is_some_and(|octet| octet & 0x80 != 0) && self.coding_scheme().is_some()
    }
}

/// Time zone (TS 24.008 §10.5.3.8): quarter hours as two swapped BCD
/// digits, with the sign in bit 4.
impl TimeZone {
    /// Returns the raw time zone octet.
    pub fn raw(&self) -> u8 {
        self.value
    }

    /// Returns the signed offset from GMT in quarter hours.
    pub fn quarter_hours(&self) -> i8 {
        crate::common::ts24008::time_zone_quarter_hours(self.value)
    }

    /// Creates the IE from a signed offset, at most 79 quarter hours either
    /// way.
    pub fn from_quarter_hours(
        quarter_hours: i8,
    ) -> core::result::Result<Self, crate::common::ValueError> {
        crate::common::ts24008::time_zone_octet("time-zone", quarter_hours).map(Self::new)
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "the units digit is BCD";
    /// Returns whether a sender may send this value: the units digit is BCD.
    pub fn is_well_formed(&self) -> bool {
        crate::common::ts24008::time_zone_octet_is_bcd(self.value)
    }
}

/// Whether the units digit of a time zone octet (bits 8-5) is BCD; the
/// tens digit has three bits and cannot exceed 7.
pub(crate) fn time_zone_octet_is_bcd(octet: u8) -> bool {
    octet >> 4 <= 9
}

pub(crate) fn time_zone_quarter_hours(octet: u8) -> i8 {
    let magnitude = (octet & 0x07) as i8 * 10 + (octet >> 4) as i8;
    if octet & 0x08 != 0 {
        -magnitude
    } else {
        magnitude
    }
}

pub(crate) fn time_zone_octet(
    member: &'static str,
    quarter_hours: i8,
) -> Result<u8, crate::common::ValueError> {
    crate::common::within(member, quarter_hours, -79, 79)?;
    let magnitude = quarter_hours.unsigned_abs();
    Ok(((magnitude % 10) << 4) | (magnitude / 10) | if quarter_hours < 0 { 0x08 } else { 0 })
}

/// Time zone and time (TS 24.008 §10.5.3.9): year, month, day, hour,
/// minute, and second as swapped BCD digits, then the time zone.
macro_rules! time_zone_and_time_ie {
    ($name:ident) => {
        pastey::paste! {
            impl $name<'_> {
                crate::common::ts24008::time_zone_and_time_ie!(@field $name year 0 "Year within the century");
                crate::common::ts24008::time_zone_and_time_ie!(@field $name month 1 "Month");
                crate::common::ts24008::time_zone_and_time_ie!(@field $name day 2 "Day of the month");
                crate::common::ts24008::time_zone_and_time_ie!(@field $name hour 3 "Hour");
                crate::common::ts24008::time_zone_and_time_ie!(@field $name minute 4 "Minute");
                crate::common::ts24008::time_zone_and_time_ie!(@field $name second 5 "Second");

                /// Returns the time zone in signed quarter hours.
                pub fn timezone_quarter_hours(&self) -> i8 {
                    crate::common::ts24008::time_zone_quarter_hours(
                        self.value.get(6).copied().unwrap_or(0),
                    )
                }

                /// Sets the time zone, at most 79 quarter hours either way.
                pub fn set_timezone_quarter_hours(
                    &mut self,
                    quarter_hours: i8,
                ) -> core::result::Result<&mut Self, crate::common::ValueError> {
                    let member = "time-zone-quarter-hours";
                    let octet = crate::common::ts24008::time_zone_octet(member, quarter_hours)?;
                    self.value.resize(self.value.len().max(7), 0);
                    self.value[6] = octet;
                    Ok(self)
                }

                /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
                pub(crate) const SENDER_RULE: &'static str = "seven octets of BCD digits with a month of 1 to 12, a day of 1 to 31, and a time of day within range (TS 23.040 §9.2.3.11)";
                /// Returns whether a sender may send this value: seven octets
                /// that are a date, a time of day and a time zone (TS 23.040
                /// §9.2.3.11).
                pub fn is_well_formed(&self) -> bool {
                    let Ok(octets) = <[u8; 7]>::try_from(self.value.as_slice()) else {
                        return false;
                    };
                    octets[..6].iter().all(|octet| octet & 0x0f <= 9 && octet >> 4 <= 9)
                        && crate::common::ts24008::time_zone_octet_is_bcd(octets[6])
                        && (1..=12).contains(&self.month())
                        && (1..=31).contains(&self.day())
                        && self.hour() <= 23
                        && self.minute() <= 59
                        && self.second() <= 59
                }
            }
        }
    };
    (@field $name:ident $field:ident $index:literal $doc:literal) => {
        pastey::paste! {
            #[doc = concat!($doc, " (value octet ", $index, "), or 0 if missing.")]
            pub fn $field(&self) -> u8 {
                crate::common::ts24008::swapped_bcd_value(self.value.get($index).copied().unwrap_or(0))
            }

            #[doc = concat!("Sets [`Self::", stringify!($field), "`] from a value below 100.")]
            pub fn [<set_ $field>](&mut self, value: u8) -> &mut Self {
                self.value.resize(self.value.len().max(7), 0);
                self.value[$index] = crate::common::ts24008::to_swapped_bcd_value(value);
                self
            }
        }
    };
}

/// Decode two swapped BCD digits: the tens digit is in the low nibble.
pub(crate) fn swapped_bcd_value(octet: u8) -> u8 {
    (octet & 0x0f) * 10 + (octet >> 4)
}

/// Encode a value below 100 as two swapped BCD digits.
pub(crate) fn to_swapped_bcd_value(value: u8) -> u8 {
    ((value % 10) << 4) | ((value / 10) % 10)
}

oxirush_utils::named_values! {
    /// Daylight saving time adjustment (TS 24.008 Table 10.5.97a).
    pub enum DaylightSavingAdjustment "TS 24.008 Table 10.5.97a" bits 2 {
        0 NoAdjustment "no adjustment" tree "no-adjustment",
        1 PlusOneHour "plus one hour" tree "plus-one-hour",
        2 PlusTwoHours "plus two hours" tree "plus-two-hours",
    }
}
crate::common::enums::values_readable!(DaylightSavingAdjustment);

// Daylight saving time (TS 24.008 §10.5.3.12).
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl DaylightSavingTime<'_> (value) "" octets 1 {
        adjustment "ADJUSTMENT": 0 1 2 as DaylightSavingAdjustment,
    }
}
crate::common::field_table::table_ie!(DaylightSavingTime, octets, 1..=1, receives 1, name);

impl DaylightSavingTime<'_> {
    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str =
        "one octet with a defined value and spare bits clear";
    /// Returns whether a sender may send this value: one octet with a defined
    /// value and spare bits clear.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.as_slice(), [octet] if *octet <= 2)
    }
}

crate::common::from_value!(DaylightSavingAdjustment => DaylightSavingTime<'_>, 2);

/// One local emergency number (TS 24.008 §10.5.3.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyNumber {
    /// Emergency service category bits 1 to 5 (§10.5.4.33): police,
    /// ambulance, fire brigade, marine guard, and mountain rescue.
    pub categories: u8,
    /// Number digits: `0`-`9`, `*`, `#`, `a`, `b`, and `c`.
    pub digits: String,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(struct EmergencyNumber { categories, digits });
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(EmergencyNumber);

const CALLED_PARTY_DIGITS: &[u8; 15] = b"0123456789*#abc";

/// Decode number digits of TS 24.008 Table 10.5.118, first digit in the
/// low nibble. An end mark (0xF) ends the number.
pub(crate) fn decode_number_digits(octets: &[u8]) -> String {
    let mut digits = String::with_capacity(octets.len() * 2);
    for nibble in octets.iter().flat_map(|octet| [octet & 0x0f, octet >> 4]) {
        let Some(&digit) = CALLED_PARTY_DIGITS.get(usize::from(nibble)) else {
            break;
        };
        digits.push(char::from(digit));
    }
    digits
}

/// Encode the number digits of the member `member`, adding an end mark
/// after an odd count: at least one digit, each of Table 10.5.118.
pub(crate) fn encode_number_digits(
    member: &'static str,
    digits: &str,
) -> Result<Vec<u8>, crate::common::ValueError> {
    use crate::common::ValueError;
    let nibbles = digits
        .chars()
        .map(|digit| {
            let known = "the digits 0 to 9, `*`, `#`, `a`, `b` and `c`";
            (CALLED_PARTY_DIGITS.iter())
                .position(|&d| char::from(d) == digit)
                .map(|n| n as u8)
                .ok_or(ValueError::character(member, digit, known))
        })
        .collect::<Result<Vec<_>, _>>()?;
    crate::common::sized(member, "digits", nibbles.len(), 1, usize::MAX)?;
    Ok(nibbles
        .chunks(2)
        .map(|pair| pair[0] | pair.get(1).copied().unwrap_or(0x0f) << 4)
        .collect())
}

/// Whether number digits are canonical: an end mark only in the high nibble
/// of the last octet.
pub(crate) fn number_digits_are_well_formed(octets: &[u8]) -> bool {
    encode_number_digits("digits", &decode_number_digits(octets)).as_deref() == Ok(octets)
}

/// Emergency number list (TS 24.008 §10.5.3.13), 3 to 48 value octets.
impl EmergencyNumberList<'_> {
    /// Returns the emergency numbers.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn numbers(&self) -> crate::common::Result<Vec<EmergencyNumber>> {
        crate::common::whole(
            self.parsed(),
            "emergency number list",
            "complete numbers with their categories",
            &self.value,
        )
    }

    pub(crate) fn parsed(&self) -> Option<Vec<EmergencyNumber>> {
        let mut numbers = Vec::new();
        let mut remaining = self.value.as_slice();
        while let Some((&length, rest)) = remaining.split_first() {
            let entry = rest.get(..usize::from(length))?;
            let (&categories, digits) = entry.split_first()?;
            numbers.push(EmergencyNumber {
                categories: categories & 0x1f,
                digits: crate::common::ts24008::decode_number_digits(digits),
            });
            remaining = &rest[entry.len()..];
        }
        Some(numbers)
    }

    /// Creates the IE from emergency numbers. The value must have 3 to 48
    /// octets.
    pub fn from_numbers(
        numbers: &[EmergencyNumber],
    ) -> core::result::Result<Self, crate::common::ValueError> {
        use crate::common::{ValueError, sized, within};
        let mut value = Vec::new();
        for (entry, number) in numbers.iter().enumerate() {
            let entry = |error: ValueError| error.at(entry);
            let digits = crate::common::ts24008::encode_number_digits("digits", &number.digits)
                .map_err(entry)?;
            within("categories", number.categories, 0, 0x1f).map_err(entry)?;
            sized("digits", "octets", digits.len(), 1, 254).map_err(entry)?;
            value.push(digits.len() as u8 + 1);
            value.push(number.categories);
            value.extend(digits);
        }
        sized("emergency-number-list", "octets", value.len(), 3, 48)?;
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "3 to 48 octets of complete entries with spare bits clear, at least one digit, and canonical digits";
    /// Returns whether a sender may send this value: 3 to 48 octets of complete
    /// entries, each with at least one digit.
    pub fn is_well_formed(&self) -> bool {
        let mut remaining = self.value.as_slice();
        if !(3..=48).contains(&remaining.len()) {
            return false;
        }
        while let Some((&length, rest)) = remaining.split_first() {
            let Some(entry) = rest.get(..usize::from(length)) else {
                return false;
            };
            let [categories, digits @ ..] = entry else {
                return false;
            };
            if categories & 0xe0 != 0
                || !crate::common::ts24008::number_digits_are_well_formed(digits)
            {
                return false;
            }
            remaining = &rest[entry.len()..];
        }
        true
    }
}

// ── Extended DRX parameters (§10.5.5.32) and supported codecs (§10.5.4.32) ──

/// The E-UTRA mode in which the extended DRX parameters are read (TS 24.008
/// table 10.5.5.32).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EutraMode {
    /// WB-S1 or WB-N1 mode.
    Wideband,
    /// NB-S1 or NB-N1 mode.
    Narrowband,
}

#[cfg(feature = "tree")]
crate::common::readable::readable!(
    enum EutraMode {
        Wideband,
        Narrowband,
    }
);
#[cfg(feature = "tree")]
crate::common::readable::serde_by_readable!(EutraMode);

// Extended DRX parameters (TS 24.008 §10.5.5.32): Paging Time Window and
// eDRX value in octet 3, and the NR Extended Paging Time Window in octet 4.
oxirush_utils::bits! {
    over [crate::common::field_table::Row, field_row]
    impl ExtendedDrxParameters<'_> (value) "10.5.5.32" octets 1 {
        paging_time_window "Paging Time Window": 0 5 4,
        edrx_value "eDRX value": 0 1 4,
    }
}
crate::common::field_table::table_ie!(ExtendedDrxParameters, octets, 1..=1, receives 1);

impl ExtendedDrxParameters<'_> {
    /// Returns the extended Paging Time Window (octet 4), used in NR.
    pub fn extended_paging_time_window(&self) -> Option<u8> {
        self.value.get(1).copied()
    }

    /// Returns the eDRX value as a UE reads it in E-UTRA (table 10.5.5.32,
    /// NOTES 4 to 6).
    ///
    /// - Narrowband: 0 and 1 give `None`, and 4 and 6 to 8 give 2.
    /// - Wideband: 14 and 15 give 13.
    pub fn effective_eutra_edrx_value(&self, mode: EutraMode) -> Option<u8> {
        let value = self.edrx_value();
        Some(match (mode, value) {
            (EutraMode::Narrowband, 0 | 1) => return None,
            (EutraMode::Narrowband, 4 | 6..=8) => 2,
            (EutraMode::Wideband, 14 | 15) => 13,
            _ => value,
        })
    }

    /// Returns the E-UTRA eDRX cycle length in milliseconds, after
    /// [`Self::effective_eutra_edrx_value`].
    pub fn eutra_edrx_cycle_ms(&self, mode: EutraMode) -> Option<u32> {
        const CYCLES_MS: [u32; 16] = [
            5_120, 10_240, 20_480, 40_960, 61_440, 81_920, 102_400, 122_880, 143_360, 163_840,
            327_680, 655_360, 1_310_720, 2_621_440, 5_242_880, 10_485_760,
        ];
        Some(CYCLES_MS[usize::from(self.effective_eutra_edrx_value(mode)?)])
    }

    /// Returns the paging time window for E-UTRA in milliseconds. A step is
    /// 1.28 s in wideband and 2.56 s in narrowband.
    pub fn eutra_paging_time_window_ms(&self, mode: EutraMode) -> u32 {
        let step = match mode {
            EutraMode::Wideband => 1_280,
            EutraMode::Narrowband => 2_560,
        };
        (u32::from(self.paging_time_window()) + 1) * step
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "one or two octets";
    /// Returns whether a sender may send this value: one or two octets.
    pub fn is_well_formed(&self) -> bool {
        matches!(self.value.len(), 1 | 2)
    }
}

/// Supported codec list (TS 24.008 §10.5.4.32): system identifications, each
/// followed by a codec bitmap (TS 26.103).
impl SupportedCodecList<'_> {
    /// Returns the system identifications and their codec bitmaps.
    ///
    /// # Errors
    ///
    /// The octets of the IE are malformed.
    pub fn codec_bitmaps(&self) -> crate::common::Result<Vec<(u8, Vec<u8>)>> {
        crate::common::whole(
            self.parsed(),
            "supported codec list",
            "complete entries with a bitmap",
            &self.value,
        )
    }

    pub(crate) fn parsed(&self) -> Option<Vec<(u8, Vec<u8>)>> {
        let mut remaining = self.value.as_slice();
        let mut bitmaps = Vec::new();
        while let Some((&system, rest)) = remaining.split_first() {
            let (&length, rest) = rest.split_first()?;
            let bitmap = rest
                .get(..usize::from(length))
                .filter(|bitmap| !bitmap.is_empty())?;
            bitmaps.push((system, bitmap.to_vec()));
            remaining = &rest[bitmap.len()..];
        }
        Some(bitmaps)
    }

    /// Creates the IE from system identifications and codec bitmaps. A bitmap
    /// has 1 to 255 octets.
    pub fn from_codec_bitmaps(
        bitmaps: &[(u8, Vec<u8>)],
    ) -> core::result::Result<Self, crate::common::ValueError> {
        use crate::common::{counted, sized};
        counted("supported-codecs", bitmaps.len(), 1, usize::MAX)?;
        let mut value = Vec::new();
        for (entry, (system, bitmap)) in bitmaps.iter().enumerate() {
            sized("codec-bitmap", "octets", bitmap.len(), 1, 255)
                .map_err(|error| error.at(entry))?;
            value.push(*system);
            value.push(bitmap.len() as u8);
            value.extend_from_slice(bitmap);
        }
        Ok(Self::new(value))
    }

    /// The sender rule that [`Self::is_well_formed`] checks, as `check()` says it.
    pub(crate) const SENDER_RULE: &'static str = "at least one complete entry";
    /// Returns whether a sender may send this value: at least one complete
    /// entry.
    pub fn is_well_formed(&self) -> bool {
        self.parsed().is_some_and(|bitmaps| !bitmaps.is_empty())
    }
}

// ── PLMN list (§10.5.1.13) ────────────────────────────────────────────────────

// PLMN list (TS 24.008 §10.5.1.13): one to fifteen PLMN identities.
crate::common::plmn_sequence_ie!(PlmnList, 1, 15);

// ── Access point name (§10.5.6.1, TS 23.003 §9.1) ────────────────────────────

/// Access point name or DNN: labels with a length field, 100 octets at most (TS
/// 23.003 §9.1, TS 24.501 §9.11.2.1B).
macro_rules! access_point_name_ie {
    ($name:ident, $member:literal) => {
        impl $name<'_> {
            /// Decodes to a dot-separated name, or `None` unless every label
            /// follows the TS 23.003 character rules.
            pub fn as_string(&self) -> Option<String> {
                crate::common::decode_labels(&self.value)
            }

            /// Creates the IE from a name such as `internet.example`.
            ///
            /// # Errors
            ///
            /// Rejects invalid labels and reserved network identifiers
            /// (TS 23.003 §§9.1 and 9A). The encoded network identifier has
            /// at most 63 octets. The full name has at most 100.
            pub fn from_string(
                name: &str,
            ) -> core::result::Result<Self, crate::common::ValueError> {
                let value = crate::common::encode_labels($member, name, 100)?;
                Self::check_name(&value)?;
                Ok(Self::new(value))
            }

            /// Splits the label octets without checking their characters, or
            /// `None` if a length octet overruns the value.
            pub fn labels(&self) -> Option<Vec<&[u8]>> {
                let mut labels = Vec::new();
                let mut remaining = self.value.as_slice();
                while let Some((&length, rest)) = remaining.split_first() {
                    let label = rest.get(..usize::from(length))?;
                    labels.push(label);
                    remaining = &rest[label.len()..];
                }
                Some(labels)
            }

            pub(crate) fn check_name(
                value: &[u8],
            ) -> core::result::Result<(), crate::common::ValueError> {
                oxirush_utils::fields::check_apn(value)
                    .map_err(|reason| crate::common::ValueError::network_name($member, reason))
            }

            /// Returns whether the labels and network identifier follow
            /// TS 23.003 §§9.1 and 9A.
            pub fn is_well_formed(&self) -> bool {
                Self::check_name(&self.value).is_ok()
            }

            /// Returns whether a receiver accepts this value: complete labels
            /// in at most 100 octets. It does not check the characters.
            pub fn receiver_syntax_is_valid(&self) -> bool {
                crate::common::labels_are_framed(&self.value, 100)
            }
        }
    };
}

pub(crate) use {access_point_name_ie, gprs_timer_ie, time_zone_and_time_ie};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::types::{
        AuthenticationFailureParameter, AuthenticationParameterAutn, AuthenticationParameterRand,
        ImeisvRequest, MobileStationClassmark2, Non3GppNwProvidedPolicies,
    };

    #[test]
    fn authentication_parameters_split_the_ts_33_102_fields() {
        // AUTN from capture packet 34 (TS 24.301 AUTHENTICATION REQUEST).
        let autn: [u8; 16] = hex::decode("2c05040b170d80002180b9f277ae4fb4")
            .unwrap()
            .try_into()
            .unwrap();
        let eps = AuthenticationParameterAutn::from_autn(autn);
        assert_eq!(eps.sqn_xor_ak().unwrap(), &autn[..6]);
        assert_eq!(eps.amf_field(), Some([0x80, 0x00]));
        assert_eq!(eps.amf_separation_bit(), Some(true));
        assert_eq!(eps.mac_a().unwrap(), &autn[8..]);
        let mut longer = autn.to_vec();
        longer.push(0xff);
        assert_eq!(AuthenticationParameterAutn::new(longer).autn(), Some(&autn));

        let rand = AuthenticationParameterRand::from_rand([7; 16]);
        assert_eq!(rand.rand(), Some(&[7; 16]));
        assert_eq!(
            AuthenticationFailureParameter::from_auts([2; 14]).auts(),
            Some(&[2; 14])
        );
        let auts = AuthenticationFailureParameter::from_auts([1; 14]);
        assert_eq!(auts.sqn_xor_aks().unwrap(), &[1; 6]);
        assert_eq!(auts.mac_s().unwrap(), &[1; 8]);
        assert!(
            AuthenticationFailureParameter::new(vec![1; 13])
                .mac_s()
                .is_none()
        );
    }

    #[test]
    fn imeisv_request_applies_table_10_5_143_fallback() {
        for value in 2..=7 {
            assert_eq!(
                ImeisvRequest::new(value).request().effective(),
                ImeisvRequestValue::NotRequested
            );
            assert_eq!(ImeisvRequest::new(value).request().name(), None);
        }
        let request = ImeisvRequest::new(0x09);
        assert!(request.is_requested());
        let mut request = request;
        // A setter keeps the spare bit 4
        request
            .set_request(ImeisvRequestValue::NotRequested)
            .unwrap();
        assert_eq!(request.value, 0x08);
    }

    #[test]
    fn non_3gpp_policies_and_classmark_2_share_both_codecs() {
        assert!(Non3GppNwProvidedPolicies::from_n3en(true).n3en());
        assert!(!Non3GppNwProvidedPolicies::new(0x0e).n3en());
        let mut policies = Non3GppNwProvidedPolicies::new(0);
        policies.set_n3en(true);
        assert_eq!(policies.value, 1);

        // Revision level R99, A5/1 not available, RF class 3 / PS, SS 01, SM /
        // CM3, UCS2, A5/3.
        let classmark = MobileStationClassmark2::new(vec![0x5b, 0x59, 0x92]);
        assert_eq!(
            classmark.revision_level(),
            Some(MsRevisionLevel::R99OrLater)
        );
        assert_eq!(classmark.a51_available(), Some(false));
        assert_eq!(classmark.rf_power_capability(), Some(3));
        assert!(classmark.ps_capability() && classmark.sm_capability());
        assert_eq!(classmark.ss_screening_indicator(), Some(1));
        assert!(classmark.cm3() && classmark.ucs2() && classmark.a53() && !classmark.a52());
        assert!(classmark.is_well_formed());
        let reserved = MobileStationClassmark2::new(vec![0x60, 0x80, 0x40]);
        assert_eq!(reserved.revision_level(), Some(MsRevisionLevel::R99OrLater));
        assert_eq!(reserved.revision_level_raw(), Some(3));
        assert!(!reserved.is_well_formed());
    }

    #[test]
    fn pco_units_follow_direction_and_receiver_rules() {
        use crate::nas_5gs::ExtendedProtocolConfigurationOptions as FgsEpco;
        use crate::nas_eps::ProtocolConfigurationOptions;

        // 0x000D DNS server IPv4 address request, then 0x0023 (QoS rules),
        // which has a two-octet length only from the network.
        let downlink = [0x80, 0x00, 0x0d, 0x00, 0x00, 0x23, 0x00, 0x01, 0xaa];
        let pco = Pco::from_bytes(&downlink, Direction::Downlink).unwrap();
        assert!(pco.entry(PcoId::DnsServerIpv4).is_none());
        assert_eq!(pco.entry(PcoId::LongQosRules).unwrap().contents, [0xaa]);
        assert_eq!(
            pco.to_bytes(Direction::Downlink).unwrap(),
            [0x80, 0x00, 0x23, 0x00, 0x01, 0xaa]
        );
        let uplink = Pco::from_bytes(
            &[0x80, 0x00, 0x0d, 0x00, 0x00, 0x23, 0x01, 0xaa],
            Direction::Uplink,
        )
        .unwrap();
        assert!(uplink.entry(PcoId::DnsServerIpv4).is_some());
        assert_eq!(uplink.entry(PcoId::LongQosRules).unwrap().contents, [0xaa]);
        // Such a container needs ePCO (NOTE 2 to Table
        // 10.5.154); in the ePCO IE it is fine.
        let pco_ie = ProtocolConfigurationOptions::new(downlink);
        assert!(pco_ie.pco(Direction::Downlink).is_ok());
        assert!(!pco_ie.is_well_formed(Direction::Downlink));
        let epco_downlink = [0x80, 0x00, 0x23, 0x00, 0x01, 0xaa];
        assert!(FgsEpco::new(epco_downlink).is_well_formed(Direction::Downlink));

        // Spare and extension bits are ignored on receipt, and every
        // configuration protocol is read as PPP by the caller.
        let received = ProtocolConfigurationOptions::new(vec![0x7b, 0x00, 0x0d, 0x00]);
        let pco = received.pco(Direction::Uplink).unwrap();
        assert_eq!((pco.configuration_protocol, pco.entries.len()), (3, 1));
        assert!(!received.is_well_formed(Direction::Uplink));
        let nonempty_request =
            Pco::from_bytes(&[0x80, 0x00, 0x0d, 0x01, 0xaa], Direction::Uplink).unwrap();
        assert_eq!(
            nonempty_request
                .entry(PcoId::DnsServerIpv4)
                .unwrap()
                .contents,
            [0xaa]
        );
        assert!(
            Pco::from_bytes_strict(&[0x80, 0x00, 0x0d, 0x01, 0xaa], Direction::Uplink).is_none()
        );

        let epco = FgsEpco::from_pco(&pco_with_ppp(), Direction::Uplink).unwrap();
        assert!(epco.is_well_formed(Direction::Uplink));
        assert_eq!(epco.pco(Direction::Uplink), Ok(pco_with_ppp()));

        // V19.5 late-release containers have direction-specific rules.
        for entry in [
            PcoEntry {
                identifier: PcoId::Other(0x0032),
                contents: vec![],
            },
            PcoEntry {
                identifier: PcoId::Other(0x0039),
                contents: vec![1],
            },
            PcoEntry {
                identifier: PcoId::Other(0x0039),
                contents: vec![2],
            },
            PcoEntry {
                identifier: PcoId::Other(0x003a),
                contents: vec![],
            },
            PcoEntry {
                identifier: PcoId::Other(0x003a),
                contents: vec![7],
            },
        ] {
            assert!(entry.is_well_formed(Direction::Uplink), "{entry:?}");
        }
        for entry in [
            PcoEntry {
                identifier: PcoId::Other(0x0032),
                contents: vec![0],
            },
            PcoEntry {
                identifier: PcoId::Other(0x0039),
                contents: vec![],
            },
            PcoEntry {
                identifier: PcoId::Other(0x0039),
                contents: vec![3],
            },
            PcoEntry {
                identifier: PcoId::Other(0x003a),
                contents: vec![8],
            },
            PcoEntry {
                identifier: PcoId::Other(0x003a),
                contents: vec![0, 0],
            },
        ] {
            assert!(!entry.is_well_formed(Direction::Uplink), "{entry:?}");
        }
        for entry in [
            PcoEntry {
                identifier: PcoId::Other(0x0027),
                contents: vec![b'a'],
            },
            PcoEntry {
                identifier: PcoId::Other(0x0036),
                contents: vec![0; 4],
            },
            PcoEntry {
                identifier: PcoId::Other(0x0036),
                contents: vec![0; 9],
            },
            PcoEntry {
                identifier: PcoId::Other(0x003b),
                contents: vec![0; 8],
            },
            PcoEntry {
                identifier: PcoId::Other(0x003c),
                contents: vec![0; 32],
            },
        ] {
            assert!(entry.is_well_formed(Direction::Downlink), "{entry:?}");
        }
        for entry in [
            PcoEntry {
                identifier: PcoId::Other(0x0027),
                contents: vec![],
            },
            PcoEntry {
                identifier: PcoId::Other(0x0036),
                contents: vec![0; 3],
            },
            PcoEntry {
                identifier: PcoId::Other(0x003b),
                contents: vec![0; 7],
            },
            PcoEntry {
                identifier: PcoId::Other(0x003c),
                contents: vec![0; 31],
            },
        ] {
            assert!(!entry.is_well_formed(Direction::Downlink), "{entry:?}");
        }

        // Receivers use the first EAS capability octet and ignore extras,
        // while the same unit is not a conforming sender encoding.
        let eas_extra = [0x80, 0x00, 0x3a, 0x02, 0xf8, 0xaa];
        assert_eq!(
            Pco::from_bytes(&eas_extra, Direction::Uplink)
                .unwrap()
                .entry(PcoId::Other(0x003a))
                .unwrap()
                .contents,
            [0xf8, 0xaa]
        );
        assert!(Pco::from_bytes_strict(&eas_extra, Direction::Uplink).is_none());

        // Reserved container identifiers are invalid for senders, while
        // receiver parsing keeps unsupported units opaque.
        for (direction, identifier) in [
            (Direction::Uplink, 0x0006),
            (Direction::Uplink, 0x003b),
            (Direction::Downlink, 0x0039),
            (Direction::Downlink, 0x0058),
        ] {
            let entry = PcoEntry {
                identifier: PcoId::Other(identifier),
                contents: vec![],
            };
            assert!(!entry.is_well_formed(direction));
        }
        assert!(
            PcoEntry {
                identifier: PcoId::Other(0xff00),
                contents: vec![0xaa],
            }
            .is_well_formed(Direction::Uplink)
        );

        // A downlink empty indicator also survives forbidden contents.
        let downlink_indicator = [0x80, 0x00, 0x0f, 0x01, 0xaa];
        assert!(
            Pco::from_bytes(&downlink_indicator, Direction::Downlink)
                .unwrap()
                .entry(PcoId::Other(0x000f))
                .is_some()
        );
        assert!(Pco::from_bytes_strict(&downlink_indicator, Direction::Downlink).is_none());
    }

    fn pco_with_ppp() -> Pco {
        Pco {
            configuration_protocol: 0,
            entries: vec![PcoEntry {
                identifier: PcoId::Other(0x0056),
                contents: vec![0; 300],
            }],
        }
    }

    #[test]
    fn network_name_time_and_emergency_numbers_decode_in_both_protocols() {
        use crate::common::types::{
            EmergencyNumberList, ExtendedEmergencyNumberList, NetworkName, TimeZoneAndTime,
        };

        // "OxiRush": seven GSM 7-bit characters leave seven spare bits.
        let name = NetworkName::from_name("OxiRush");
        assert_eq!((name.value[0], name.value.len()), (0x87, 8));
        assert_eq!(name.name().as_deref(), Some("OxiRush"));
        assert!(name.is_well_formed());
        let ucs2 = NetworkName::from_name("Réseau 東").with_add_ci(true);
        assert_eq!(ucs2.coding_scheme(), Some(NetworkNameCodingScheme::Ucs2));
        assert!(ucs2.add_ci());
        assert_eq!(ucs2.name().as_deref(), Some("Réseau 東"));
        let mut edited = NetworkName::new(vec![]);
        edited.set_add_ci(true).set_name_data(&[0xd4]);
        assert_eq!(
            (edited.value.len(), edited.value.as_slice()),
            (2, [0x88, 0xd4].as_slice())
        );
        assert!(!NetworkName::new(vec![0x20]).is_well_formed());

        // 2026-09-26 13:45:07, UTC+2 (8 quarter hours).
        let mut time = TimeZoneAndTime::new(vec![0; 7]);
        time.set_year(26);
        time.set_month(9);
        time.set_day(26);
        time.set_hour(13);
        time.set_minute(45);
        time.set_second(7);
        time.set_timezone_quarter_hours(8).unwrap();
        assert_eq!(time.value, [0x62, 0x90, 0x62, 0x31, 0x54, 0x70, 0x80]);
        let fgs = TimeZoneAndTime::new(time.value.clone());
        assert_eq!(
            (fgs.year(), fgs.minute(), fgs.timezone_quarter_hours()),
            (26, 45, 8)
        );
        assert!(time.is_well_formed() && fgs.is_well_formed());
        // BCD digits and calendar ranges (TS 23.040
        // §9.2.3.11) are sender rules.
        for invalid in [
            [0x62, 0x31, 0x99, 0x99, 0x99, 0x99, 0xff],
            [0x62, 0x31, 0x62, 0x31, 0x54, 0x70, 0xa0],
            [0x62, 0x00, 0x62, 0x31, 0x54, 0x70, 0x80],
        ] {
            assert!(!TimeZoneAndTime::new(invalid).is_well_formed());
        }
        assert!(crate::nas_eps::TimeZone::new(0x80).is_well_formed());
        assert!(!crate::nas_eps::TimeZone::new(0xa0).is_well_formed());
        assert!(!crate::nas_5gs::TimeZone::new(0xa0).is_well_formed());

        // TS 24.008 §10.5.3.13: 112 and 911 for police (bit 1) and fire (bit 3).
        let numbers = [
            EmergencyNumber {
                categories: 0x01,
                digits: "112".into(),
            },
            EmergencyNumber {
                categories: 0x04,
                digits: "911".into(),
            },
        ];
        let list = EmergencyNumberList::from_numbers(&numbers).unwrap();
        assert_eq!(list.value, [3, 0x01, 0x11, 0xf2, 3, 0x04, 0x19, 0xf1]);
        assert!(list.is_well_formed());
        assert_eq!(list.numbers().unwrap(), numbers);
        let spare = EmergencyNumberList::new(vec![2, 0xe1, 0x21]);
        assert_eq!(spare.numbers().unwrap()[0].categories, 1);
        assert!(!spare.is_well_formed());

        let extended = [crate::common::ts24301::ExtendedEmergencyNumber {
            digits: "1234".into(),
            sub_services: "police.municipal".into(),
        }];
        let list = ExtendedEmergencyNumberList::from_numbers(true, &extended).unwrap();
        assert!(list.is_well_formed());
        assert_eq!(list.valid_only_in_plmn(), Some(true));
        assert_eq!(list.numbers().unwrap(), extended);
        assert!(!ExtendedEmergencyNumberList::new(vec![0x02, 1, 0x21, 0]).is_well_formed());
    }

    #[test]
    fn extended_drx_and_codec_lists_are_shared() {
        use crate::common::types::{ExtendedDrxParameters, SupportedCodecList};

        let mut edrx = ExtendedDrxParameters::new(vec![]);
        edrx.set_paging_time_window(3)
            .unwrap()
            .set_edrx_value(0x05)
            .unwrap();
        // A value that the bits do not hold is refused
        assert!(edrx.set_edrx_value(16).is_err());
        assert_eq!(
            (edrx.value.len(), edrx.value.as_slice()),
            (1, [0x35].as_slice())
        );
        assert_eq!(edrx.eutra_edrx_cycle_ms(EutraMode::Wideband), Some(81_920));
        assert_eq!(
            edrx.eutra_paging_time_window_ms(EutraMode::Narrowband),
            10_240
        );
        // NOTES 4 to 6 of Table 10.5.5.32.
        let short = ExtendedDrxParameters::new(vec![0x01]);
        assert_eq!(
            short.effective_eutra_edrx_value(EutraMode::Narrowband),
            None
        );
        assert_eq!(short.eutra_edrx_cycle_ms(EutraMode::Wideband), Some(10_240));
        assert_eq!(
            ExtendedDrxParameters::new(vec![0x07])
                .effective_eutra_edrx_value(EutraMode::Narrowband),
            Some(2)
        );
        assert_eq!(
            ExtendedDrxParameters::new(vec![0x0f]).eutra_edrx_cycle_ms(EutraMode::Wideband),
            Some(2_621_440)
        );
        assert_eq!(
            ExtendedDrxParameters::new(vec![0x0f, 0x12]).extended_paging_time_window(),
            Some(0x12)
        );

        let codecs =
            SupportedCodecList::from_codec_bitmaps(&[(0x04, vec![0x60, 0x04]), (0x00, vec![0x1f])])
                .unwrap();
        assert_eq!(codecs.value, [0x04, 2, 0x60, 0x04, 0x00, 1, 0x1f]);
        assert!(codecs.is_well_formed());
        let fgs = SupportedCodecList::new(codecs.value.clone());
        assert_eq!(fgs.codec_bitmaps().unwrap().len(), 2);
        assert!(!SupportedCodecList::new(vec![0x04, 3, 0x60]).is_well_formed());
    }

    /// Each code of a field decodes to the value of that code, a reserved code to none
    /// or to what a receiver takes it as.
    #[test]
    fn each_code_decodes_to_its_value() {
        for code in 0..=u8::MAX {
            let (two, three) = (code & 0x03, code & 0x07);
            assert_eq!(
                u8::from(GprsTimer3Unit::from_value(code & 0x07).effective()),
                three
            );
            assert_eq!(
                GprsTimer3Unit::named(code & 0x07).map(u8::from),
                Some(three)
            );
            assert_eq!(
                Some(ImeisvRequestValue::from_value(code & 0x07).effective()),
                Some(match three {
                    1 => ImeisvRequestValue::Requested,
                    _ => ImeisvRequestValue::NotRequested,
                })
            );
            assert_eq!(
                ImeisvRequestValue::named(code & 0x07).map(u8::from),
                (three < 2).then_some(three)
            );
            assert_eq!(
                Some(u8::from(
                    MsRevisionLevel::from_value(code & 0x03).effective()
                )),
                Some(two.min(2))
            );
            assert_eq!(
                MsRevisionLevel::named(code & 0x03).map(u8::from),
                (two < 3).then_some(two)
            );
            assert_eq!(
                DaylightSavingAdjustment::named(code & 0x03).map(u8::from),
                (two < 3).then_some(two)
            );
        }
    }

    /// Number digits are canonical with an end mark only in the high nibble of the last
    /// octet.
    #[test]
    fn number_digits_end_only_in_the_last_high_nibble() {
        assert!(number_digits_are_well_formed(&[0x21, 0xf3]));
        assert!(number_digits_are_well_formed(&[0x21, 0x43]));
        assert!(!number_digits_are_well_formed(&[0x2f, 0x43]));
        assert!(!number_digits_are_well_formed(&[0x21, 0xff]));
    }

    /// The containers of protocol configuration options whose contents TS 24.008
    /// §10.5.6.3 gives have those contents, in their direction.
    #[test]
    fn a_pco_container_has_the_contents_of_its_identifier() {
        use Direction::{Downlink, Uplink};
        let entry = |identifier, contents: &[u8]| PcoEntry {
            identifier,
            contents: contents.to_vec(),
        };
        for (direction, identifier, good, bad) in [
            (Uplink, 0x0017, &[1][..], &[3][..]),
            (Uplink, 0x001a, &[15], &[0]),
            (Uplink, 0x0022, &[7], &[7, 7]),
            (Downlink, 0x0001, &[0; 16], &[0; 4]),
            (Downlink, 0x0003, &[0; 16], &[0; 17]),
            (Downlink, 0x0007, &[0; 16], &[]),
            (Downlink, 0x0008, &[0; 17], &[0; 16]),
            (Downlink, 0x0004, &[9], &[9, 9]),
            (Downlink, 0x0005, &[2], &[3]),
        ] {
            assert!(
                entry(PcoId::from(identifier), good).is_well_formed(direction),
                "{identifier:#06x}"
            );
            assert!(
                !entry(PcoId::from(identifier), bad).is_well_formed(direction),
                "{identifier:#06x}"
            );
        }
    }
}
