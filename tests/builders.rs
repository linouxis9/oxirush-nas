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

//! A builder refuses what its IE cannot carry, and does not panic: each of
//! these calls panicked in 0.4.0.

use oxirush_nas::ValueError;
use oxirush_nas::identity::Algorithm;
use oxirush_nas::identity::Plmn;
use oxirush_nas::identity::{Guti5g, MobileIdentityType5gs, ProtectionScheme, STmsi5g, Tai5gs};
use oxirush_nas::nas_5gs::*;
use oxirush_nas::nas_eps;

#[test]
fn a_plmn_identity_has_decimal_digits() {
    assert!(Plmn::new("208", "93").is_ok());
    assert!(Plmn::new("310", "410").is_ok());
    for (mcc, mnc) in [
        ("20", "93"),
        ("2080", "93"),
        ("208", "9"),
        ("208", "9300"),
        ("2a8", "93"),
    ] {
        assert!(Plmn::new(mcc, mnc).is_err(), "{mcc}-{mnc}");
    }
    assert!(Plmn::from_digits([10, 0, 8], &[9, 3]).is_err());
    assert!(Plmn::from_digits([2, 0, 8], &[9]).is_err());
    assert!("208-93".parse::<Plmn>().is_ok());
    assert!("20893".parse::<Plmn>().is_err());
    // TS 24.008 §10.5.1.3: MCC digit 2 | MCC digit 1, MNC digit 3 | MCC
    // digit 3, MNC digit 2 | MNC digit 1.
    assert_eq!(
        Plmn::new("208", "93").unwrap().to_nas_octets(),
        [0x02, 0xf8, 0x39]
    );
    assert_eq!(
        Plmn::new("310", "410").unwrap().to_nas_octets(),
        [0x13, 0x00, 0x14]
    );
}

#[test]
fn identities_refuse_fields_that_are_out_of_range() {
    let plmn = Plmn::new("208", "93").unwrap();
    // An AMF set identifier of ten bits and an AMF pointer of six: a GUTI
    // and a 5G-S-TMSI are checked when they are made.
    let guti = Guti5g::new(plmn, 1, 0x3ff, 0x3f, 1).unwrap();
    assert_eq!(MobileIdentity::from_guti(guti).as_guti(), Some(guti));
    assert!(Guti5g::new(plmn, 1, 0x400, 0, 1).is_err());
    assert!(Guti5g::new(plmn, 1, 0, 0x40, 1).is_err());
    let s_tmsi = STmsi5g::new(0x3ff, 0x3f, 1).unwrap();
    assert_eq!(
        MobileIdentity::from_s_tmsi(s_tmsi).as_s_tmsi(),
        Some(s_tmsi)
    );
    assert!(STmsi5g::new(0x400, 0, 1).is_err());
    assert!(STmsi5g::new(0, 0x40, 1).is_err());
    // An IMEI of 15 digits and an IMEISV of 16.
    assert!(MobileIdentity::from_imei("490154203237518").is_ok());
    assert!(MobileIdentity::from_imei("49015420323751").is_err());
    assert!(MobileIdentity::from_imeisv("4901542032375181").is_ok());
    assert!(MobileIdentity::from_imeisv("49015420323751x1").is_err());
    assert!(nas_eps::EpsMobileIdentity::from_imei("490154203237518").is_ok());
    assert!(nas_eps::EpsMobileIdentity::from_imei("12345").is_err());
    assert!(ProtectionScheme::new(0x12).is_err() && ProtectionScheme::new(3).is_err());
    assert_eq!(ProtectionScheme::PROFILE_A.identifier(), 1);
}

#[test]
fn lists_refuse_counts_that_are_out_of_range() {
    let plmn = Plmn::new("208", "93").unwrap();
    assert!(Nssai::from_snssais(&[]).is_err());
    // A TAC that is reserved for a deleted TAI.
    assert!(TrackingAreaIdentity::from_plmn_tac(&plmn, 1).is_ok());
    assert!(TrackingAreaIdentity::from_plmn_tac(&plmn, 0xff_fffe).is_err());
    // One to sixteen tracking areas.
    type TaiList = TrackingAreaIdentityList<'static>;
    assert!(TaiList::from_plmn_tacs(&plmn, &[1; 16]).is_ok());
    assert!(TaiList::from_plmn_tacs(&plmn, &[]).is_err());
    assert!(TaiList::from_plmn_tacs(&plmn, &[1; 17]).is_err());
    assert!(TaiList::from_tais(&[]).is_err());
    assert!(TaiList::from_consecutive_tacs(&plmn, 1, 16).is_ok());
    assert!(TaiList::from_consecutive_tacs(&plmn, 1, 0).is_err());
    assert!(TaiList::from_consecutive_tacs(&plmn, 1, 17).is_err());
    assert!(TaiList::from_consecutive_tacs(&plmn, 0xffffff, 2).is_err());
    assert!(TaiList::from_entries(&[]).is_err());
    // What a constructor refuses is of what it was given: a list of tracking
    // areas has no entry of a list of partial lists, which the caller did
    // not write, and a list of partial lists says which of them.
    let tai = Tai5gs::new(plmn, 1).unwrap();
    let refused = |list: Result<TaiList, ValueError>| list.unwrap_err().to_string();
    assert_eq!(
        refused(TaiList::from_tais(&[tai; 17])),
        "invalid tais: expected 1 to 16 entries, found 17"
    );
    assert_eq!(
        refused(TaiList::from_plmn_tacs(&plmn, &[1; 17])),
        "invalid tacs: expected 1 to 16 entries, found 17"
    );
    assert_eq!(
        refused(TaiList::from_consecutive_tacs(&plmn, 1, 17)),
        "invalid count: expected 1 to 16, found 17"
    );
    let partial = TaiListEntry::DifferentPlmns(vec![tai; 17]);
    let one = TaiListEntry::DifferentPlmns(vec![tai]);
    assert_eq!(
        refused(TaiList::from_entries(&[one, partial])),
        "invalid tais in entry 1: expected 1 to 16 entries, found 17"
    );
    assert!(ServiceAreaList::from_entries(&[]).is_err());
    let refused = |list: Result<ServiceAreaList, ValueError>| list.unwrap_err().to_string();
    let allowed = ServiceAreaListAllowedType::Allowed;
    assert_eq!(
        refused(ServiceAreaList::from_different_plmns(allowed, &[tai; 17])),
        "invalid tais: expected 1 to 16 entries, found 17"
    );
    let allowed = ServiceAreaListAllowedType::Allowed;
    assert!(ServiceAreaList::from_plmn_tacs(allowed, &plmn, &[1; 16]).is_ok());
    assert!(ServiceAreaList::from_plmn_tacs(allowed, &plmn, &[]).is_err());
    assert!(ServiceAreaList::from_plmn_tacs(allowed, &plmn, &[1; 17]).is_err());
    assert!(ServiceAreaList::from_consecutive_tacs(allowed, &plmn, 1, 17).is_err());
    assert!(ServiceAreaList::from_different_plmns(allowed, &[]).is_err());
    // A list of every tracking area of a PLMN is an allowed one.
    let non_allowed = ServiceAreaListAllowedType::NonAllowed;
    assert!(ServiceAreaList::from_plmn_only(allowed, &plmn).is_ok());
    assert!(ServiceAreaList::from_plmn_only(non_allowed, &plmn).is_err());
}

#[test]
fn values_refuse_what_their_field_cannot_hold() {
    assert!(SessionAmbr::from_kbps(1000, 1000).is_ok());
    assert!(SessionAmbr::from_kbps(u64::MAX, 1000).is_err());
    assert!(QosFlowBitRate::from_kbps(u64::MAX).is_err());
    // The control plane only indication is sent when it is set.
    assert!(ControlPlaneOnlyIndication::from_cpoi(true).is_ok());
    assert_eq!(
        ControlPlaneOnlyIndication::from_cpoi(false)
            .unwrap_err()
            .to_string(),
        "invalid cpoi: expected true (leave the IE out for false)"
    );
    // 17 to 1024 packet filters.
    assert!(MaximumNumberOfSupportedPacketFilters::from_max_filters(17).is_ok());
    assert!(MaximumNumberOfSupportedPacketFilters::from_max_filters(16).is_err());
    assert!(MaximumNumberOfSupportedPacketFilters::from_max_filters(1025).is_err());
    assert!(GmmCapability::from_octets(vec![0]).is_ok());
    assert!(GmmCapability::from_octets(vec![]).is_err());
    assert!(GmmCapability::from_octets(vec![0; 14]).is_err());
    // A paging subgroup ID up to 7 and paging probability information up to 20.
    type Peips = PeipsAssistanceInformation<'static>;
    assert!(Peips::from_paging_subgroup_id(7).is_ok());
    assert!(Peips::from_paging_subgroup_id(8).is_err());
    assert!(Peips::from_ue_paging_probability_information(21).is_err());
    assert!(Peips::from_entries(&[]).is_err());
    type LpWusps = LpWuspsAssistanceInformation<'static>;
    assert!(LpWusps::from_paging_subgroup_id(30).is_ok());
    assert!(LpWusps::from_paging_subgroup_id(31).is_err());
    assert!(LpWusps::from_ue_paging_probability_information(21).is_err());
    // A TNGF identifier of 255 octets and an SSID of 32.
    assert!(TnanInformation::from_tngf_id(&[0; 255]).is_ok());
    assert!(TnanInformation::from_tngf_id(&[0; 256]).is_err());
    assert!(TnanInformation::from_ssid(&[0; 33]).is_err());
    let mut tnan = TnanInformation::from_ssid(b"ssid").unwrap();
    assert!(tnan.set_ssid(Some(&[0; 33])).is_err());
    assert_eq!(tnan.ssid(), Some(&b"ssid"[..]));
    // A setter that refuses leaves the IE as it was.
    let mut truncated = Truncated5gSTmsiConfiguration::new(vec![0x45]);
    assert!(truncated.set_set_id_length(11).is_err());
    assert!(truncated.set_set_id_length(0).is_err());
    assert!(truncated.set_pointer_length(7).is_err());
    assert_eq!(truncated.value, [0x45]);
    assert!(truncated.set_set_id_length(10).is_ok());
    assert_eq!(truncated.value, [0xa5]);
    let algorithms = SecurityAlgorithms::from_algorithms(Algorithm::Aes, Algorithm::Aes);
    let ksi = KeySetIdentifier::new(1);
    type S1ToN1 = S1ModeToN1ModeNasTransparentContainer<'static>;
    assert!(S1ToN1::from_fields(1, algorithms, 7, ksi).is_ok());
    assert!(S1ToN1::from_fields(1, algorithms, 8, ksi).is_err());
}

/// A setter or a constructor that takes a number wider than its field
/// refuses what the field cannot hold: each of these kept the low bits, or
/// left out an entry, without a word.
#[test]
fn nothing_keeps_the_low_bits_of_what_it_is_given() {
    use oxirush_nas::ValueError;
    fn text<T>(refused: Result<T, ValueError>) -> String {
        refused
            .err()
            .map(|error| error.to_string())
            .unwrap_or_else(|| "accepted".into())
    }

    // The GPRS timers: 40 hours were 8 hours
    let hours = GprsTimer3::from_unit_value(GprsTimer3Unit::OneHour, 31).unwrap();
    assert_eq!(hours.to_seconds(), Some(31 * 3600));
    let refused = "invalid timer-value: expected 0 to 31, found 40";
    assert_eq!(
        text(GprsTimer3::from_unit_value(GprsTimer3Unit::OneHour, 40)),
        refused
    );
    let refused = "invalid timer-value: expected 0 to 31, found 200";
    assert_eq!(
        text(GprsTimer2::from_unit_value(GprsTimerUnit::OneMinute, 200)),
        refused
    );
    assert_eq!(
        text(GprsTimer::from_unit_value(GprsTimerUnit::OneMinute, 200)),
        refused
    );
    let extended = nas_eps::T3412ExtendedValue::from_unit_value;
    let refused = "invalid timer-value: expected 0 to 31, found 33";
    assert_eq!(text(extended(GprsTimer3Unit::TenHours, 33)), refused);
    // A constructor from a unit and a value is what `timer()` reads
    let deactivated = GprsTimer3::from_unit_value(GprsTimer3Unit::Deactivated, 5).unwrap();
    assert_eq!(deactivated.timer(), Some((GprsTimer3Unit::Deactivated, 5)));

    // The key set identifiers
    let refused = "invalid ksi: expected 0 to 7, found 12";
    let mut identifier = KeySetIdentifier::new(0);
    assert_eq!(text(identifier.set_ksi(12).map(|_| ())), refused);
    assert_eq!(identifier.value, 0);
    assert_eq!(
        text(nas_eps::KeySetIdentifier::new(0).set_ksi(12).map(|_| ())),
        refused
    );

    // The fields of two bits: a value of their table that the bits do not hold is
    // refused, and nothing is written
    let mut support = NetworkFeatureSupport::new(vec![0, 0]);
    use oxirush_nas::nas_5gs::{
        EmergencyFallbackSupport, EmergencyServiceSupport, RestrictionOnEnhancedCoverage,
    };
    assert_eq!(
        (support.set_emc(EmergencyServiceSupport::Other(7)))
            .map(|_| ())
            .unwrap_err()
            .to_string(),
        "invalid EMC: expected at most 3, found 7"
    );
    assert!(support.set_emf(EmergencyFallbackSupport::Other(4)).is_err());
    assert!((support.set_restrict_ec(RestrictionOnEnhancedCoverage::Other(5))).is_err());
    assert_eq!(support.value, [0, 0]);
    let written = support
        .set_emc(EmergencyServiceSupport::NrAndEutra)
        .unwrap();
    assert_eq!(written.value, [0x0c, 0]);
    // The preferred CIoT behaviours are values of their own, reserved one
    // aside
    let mut update = UpdateType::new(vec![0x3c]);
    assert_eq!(
        (update.pnb_ciot().name(), update.eps_pnb_ciot().name()),
        (None, None)
    );
    update
        .set_pnb_ciot(PreferredCiotBehavior::UserPlane)
        .unwrap();
    update
        .set_eps_pnb_ciot(PreferredCiotBehavior::ControlPlane)
        .unwrap();
    assert_eq!(update.value, [0x18]);
    // A setter of a field of four bits refuses a value that they do not hold, and
    // writes nothing; its setter of bits writes the four bits of its value
    let mut drx = ExtendedDrxParameters::new(vec![0]);
    assert_eq!(
        drx.set_paging_time_window(20).unwrap_err().to_string(),
        "invalid Paging Time Window: expected at most 15, found 20"
    );
    assert!(drx.set_edrx_value(16).is_err());
    assert_eq!(drx.value, [0x00]);
    assert_eq!(drx.set_paging_time_window_raw(20).value, [0x40]);
    assert_eq!(drx.set_edrx_value_raw(31).value, [0x4f]);
    let set = drx.set_paging_time_window(15).unwrap();
    assert_eq!(set.set_edrx_value(15).unwrap().value, [0xff]);
    let refused = "invalid assignment-mode: expected 0 to 15, found 16";
    assert_eq!(
        text(Nid::new(vec![0; 6]).set_assignment_mode_raw(16).map(|_| ())),
        refused
    );
    let deletion = UeRadioCapabilityIdDeletionIndication::from_deletion_request_raw;
    assert_eq!(
        text(deletion(8)),
        "invalid deletion-request: expected 0 to 7, found 8"
    );
    assert_eq!(deletion(1).unwrap().value, 1);

    // The lists of PDU sessions: 16 and 200 were left out, and 0 is spare
    let refused = "invalid pdu-session-identity in entry 1: expected 1 to 15, found 16";
    assert_eq!(
        text(PduSessionStatus::from_sessions(&[5, 16, 200])),
        refused
    );
    assert_eq!(
        text(AllowedPduSessionStatus::from_sessions(&[5, 16])),
        refused
    );
    assert_eq!(text(UplinkDataStatus::from_sessions(&[5, 16])), refused);
    assert_eq!(
        text(PduSessionReactivationResult::from_failed_sessions(&[5, 16])),
        refused
    );
    let refused = "invalid pdu-session-identity in entry 0: expected 1 to 15, found 0";
    assert_eq!(text(PduSessionStatus::from_sessions(&[0])), refused);
    assert_eq!(
        PduSessionStatus::from_sessions(&[5, 15]).unwrap().value,
        [0x20, 0x80]
    );
    let with_sessions = PagingRestrictionType::AllRestrictedExceptSpecifiedPduSessions;
    let restriction = PagingRestriction::from_restriction;
    assert_eq!(
        text(restriction(with_sessions, &[5, 16])),
        "invalid pdu-session-identity in entry 1: expected 1 to 15, found 16"
    );
    assert_eq!(
        restriction(with_sessions, &[5]).unwrap().value,
        [3, 0x20, 0]
    );
    // Sessions with a type that has none were left out
    let refused = "invalid unrestricted-psis: expected no identities for a restriction type \
                   without a bitmap";
    assert_eq!(
        text(restriction(PagingRestrictionType::AllRestricted, &[5])),
        refused
    );
    let all = restriction(PagingRestrictionType::AllRestricted, &[]).unwrap();
    assert_eq!(all.value, [1]);

    // The algorithms of the capabilities: one above the last was ignored
    let mut capability = nas_eps::UeNetworkCapability::new(vec![0, 0]);
    assert_eq!(
        text(capability.set_eea(8, true).map(|_| ())),
        "invalid eea: expected 0 to 7, found 8"
    );
    // Bit 1 of the octet of the EIAs is EPS-UPIP
    assert_eq!(
        text(capability.set_eia(7, true).map(|_| ())),
        "invalid eia: expected 0 to 6, found 7"
    );
    assert_eq!(capability.value, [0, 0]);
    let mut additional = nas_eps::UeAdditionalSecurityCapability::new(vec![0; 4]);
    assert_eq!(
        text(additional.set_ea(16, true).map(|_| ())),
        "invalid 5g-ea: expected 0 to 15, found 16"
    );
    assert_eq!(
        text(additional.set_ia(16, true).map(|_| ())),
        "invalid 5g-ia: expected 0 to 15, found 16"
    );
    // Bit 8 of the octets of UIA and of GEA is spare, and was cleared
    let replayed = nas_eps::UeSecurityCapability::from_algorithms;
    assert_eq!(
        text(replayed(0xe0, 0xe0, Some((0xc0, 0xc0)), None)),
        "invalid uia: expected 0 to 127, found 192"
    );
    assert_eq!(
        text(replayed(0xe0, 0xe0, None, Some(0x80))),
        "invalid gea: expected 0 to 127, found 128"
    );
    assert_eq!(
        replayed(0xe0, 0xe0, Some((0xc0, 0x40)), None)
            .unwrap()
            .value,
        [0xe0, 0xe0, 0xc0, 0x40]
    );

    // A value that was written as another, or not at all
    let refused = "invalid type-of-identity: expected a type other than `no-identity`";
    assert_eq!(
        text(IdentityType::from_identity_type(
            MobileIdentityType5gs::NoIdentity
        )),
        refused
    );
    let mut asked = IdentityType::from_identity_type(MobileIdentityType5gs::Imei).unwrap();
    assert_eq!(
        text(
            asked
                .set_identity_type(MobileIdentityType5gs::NoIdentity)
                .map(|_| ())
        ),
        refused
    );
    assert_eq!(asked.identity_type(), Some(MobileIdentityType5gs::Imei));
    let mut imei = MobileIdentity::from_imei("356092040793011").unwrap();
    let refused = "invalid mauri: expected a MAC address (no other identity has this bit)";
    assert_eq!(text(imei.set_mauri(true).map(|_| ())), refused);
    let mut mac = MobileIdentity::from_mac_address([1, 2, 3, 4, 5, 6]);
    assert_eq!(mac.set_mauri(true).unwrap().mauri(), Some(true));
    let identity = ProseRelayTransactionIdentity::from_identity;
    let refused = "invalid assigned: expected 1 to 254, found 0";
    assert_eq!(
        text(identity(ProseRelayTransactionIdentityValue::Assigned(0))),
        refused
    );
    assert_eq!(
        identity(ProseRelayTransactionIdentityValue::Assigned(254))
            .unwrap()
            .value,
        254
    );
    let parameters = RelayKeyRequestParametersValue::new(0x0100_0000, [0; 16], false, vec![1]);
    let refused = "invalid relay-service-code: expected 0 to 16777215, found 16777216";
    assert_eq!(
        text(RelayKeyRequestParameters::from_parsed(&parameters)),
        refused
    );
    let name = NetworkName::from_name("net", false);
    assert_eq!(
        text(name.clone().set_spare_bits(8).map(|_| ())),
        "invalid spare-bits: expected 0 to 7, found 8"
    );
    let mut ucs2 = name;
    ucs2.set_coding_scheme(NetworkNameCodingScheme::Ucs2)
        .unwrap();
    let refused = "invalid spare-bits: expected 0 with the UCS2 coding scheme";
    assert_eq!(text(ucs2.set_spare_bits(3).map(|_| ())), refused);
}

/// A refusal is one error type for every constructor and setter: the member
/// by its name, the entry of the list that it is in, what it was given and
/// the limit that this breaks.
#[test]
fn a_refusal_says_the_member_what_it_was_given_and_the_limit() {
    use oxirush_nas::{ValueError, ValueFault};

    // `?` carries the refusal of any constructor.
    fn identities(mcc: &str, imei: &str) -> Result<(Plmn, MobileIdentity<'static>), ValueError> {
        Ok((Plmn::new(mcc, "93")?, MobileIdentity::from_imei(imei)?))
    }
    assert!(identities("208", "356092040793011").is_ok());

    // Digits outside their length, and a character that is no digit
    let error = identities("20", "356092040793011").unwrap_err();
    let fault = ValueFault::Length {
        given: 2,
        min: 3,
        max: 3,
        unit: "digits",
    };
    assert_eq!(
        (error.member, error.entry, error.fault),
        ("mcc", None, fault)
    );
    assert_eq!(error.to_string(), "invalid mcc: expected 3 digits, found 2");
    let error = identities("208", "35609204079301x").unwrap_err();
    let fault = ValueFault::Character {
        given: 'x',
        expected: "decimal digits",
    };
    assert_eq!((error.member, error.fault), ("imei", fault));
    assert_eq!(
        error.to_string(),
        "invalid imei: expected decimal digits, found 'x'"
    );

    // A number outside its range, in a constructor and in a setter
    let error = TimeZone::from_quarter_hours(80).unwrap_err();
    let fault = ValueFault::Range {
        given: 80,
        min: -79,
        max: 79,
    };
    assert_eq!((error.member, error.fault), ("time-zone", fault));
    assert_eq!(
        error.to_string(),
        "invalid time-zone: expected -79 to 79, found 80"
    );
    let mut identifier = nas_eps::KeySetIdentifier::new(0);
    let error =
        (identifier.set_key_set_identifier(nas_eps::KeySetIdentifierValue::Mapped(7))).unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid mapped: expected 0 to 6, found 7"
    );
    assert_eq!(identifier.value, 0);

    // Entries outside their number, and the entry that a member is in
    let plmn = Plmn::new("208", "93").unwrap();
    let error = nas_eps::PlmnList::from_plmns(&[plmn; 16]).unwrap_err();
    let fault = ValueFault::Count {
        given: 16,
        min: 1,
        max: 15,
    };
    assert_eq!((error.member, error.fault), ("plmns", fault));
    assert_eq!(
        error.to_string(),
        "invalid plmns: expected 1 to 15 entries, found 16"
    );
    let error = nas_eps::EpsBearerContextStatus::from_bearers(&[5, 16]).unwrap_err();
    assert_eq!(
        (error.member, error.entry),
        ("eps-bearer-identity", Some(1))
    );
    assert_eq!(
        error.to_string(),
        "invalid eps-bearer-identity in entry 1: expected 1 to 15, found 16"
    );

    // A value that is there twice
    let causes = [
        (5, GmmCauseValue::Congestion),
        (5, GmmCauseValue::IllegalUe),
    ];
    let error = PduSessionReactivationResultErrorCause::from_entries(&causes).unwrap_err();
    assert_eq!(error.fault, ValueFault::Repeated { given: 5 });
    assert_eq!(
        error.to_string(),
        "invalid pdu-session-identity in entry 1: expected each value once, found 5 twice"
    );

    // Members that do not go together
    let mut contents = SNssai::new(vec![1]).parse().unwrap();
    contents.mapped_sd = Some([0, 0, 1]);
    let error = contents.to_snssai().unwrap_err();
    let fault = ValueFault::Combination {
        rule: "`mapped-sst` with it",
    };
    assert_eq!((error.member, error.fault), ("mapped-sd", fault));
    assert_eq!(
        error.to_string(),
        "invalid mapped-sd: expected `mapped-sst` with it"
    );
    let error = (nas_eps::PagingRestriction::from_restriction(
        nas_eps::PagingRestrictionType::AllRestricted,
        &[5],
    ))
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid unrestricted-ebis: expected no identities for a restriction type without a \
         bitmap"
    );

    // A number that the member cannot be
    let error = GprsTimer3::from_seconds(100_000_000).unwrap_err();
    assert!(matches!(
        error.fault,
        ValueFault::Value {
            given: 100_000_000,
            ..
        }
    ));

    // An error is one of `core::error::Error`, and is copied
    let boxed: Box<dyn core::error::Error + Send + Sync> = Box::new(error);
    assert_eq!(boxed.to_string(), error.to_string());
}

/// The text of a refusal, or "accepted".
fn refusal<T>(built: Result<T, ValueError>) -> String {
    match built {
        Ok(_) => "accepted".into(),
        Err(error) => error.to_string(),
    }
}

/// A number with more bits than its field was cut to another number.
#[test]
fn a_number_that_is_wider_than_its_field_is_refused() {
    type TaiList = TrackingAreaIdentityList<'static>;
    let plmn = Plmn::new("208", "93").unwrap();
    // 0x1000005 was the TAC 5
    let refused = "invalid tac: expected a TAC of 24 bits, found 16777221";
    assert_eq!(
        refusal(TaiList::from_plmn_tacs(&plmn, &[1, 0x0100_0005])),
        refused
    );
    let allowed = ServiceAreaListAllowedType::Allowed;
    assert_eq!(
        refusal(ServiceAreaList::from_plmn_tacs(
            allowed,
            &plmn,
            &[1, 0x0100_0005]
        )),
        refused
    );
    assert!(TaiList::from_consecutive_tacs(&plmn, 0x0100_0000, 1).is_err());
    assert!(TaiList::from_plmn_tacs(&plmn, &[0x00ff_ffff]).is_ok());

    // The PDU session identity 9 was 1
    let data = |pdu_session_id| CiotSmallDataContainerContents::ControlPlaneUserData {
        downlink_data_expected: CiotSmallDataDownlinkDataExpected::NoInformationAvailable,
        pdu_session_id,
        data: vec![0x45],
    };
    assert!(CiotSmallDataContainer::from_parsed(&data(7)).is_ok());
    assert_eq!(
        refusal(CiotSmallDataContainer::from_parsed(&data(9))),
        "invalid pdu-session-id: expected 0 to 7, found 9"
    );

    // Packet filters: a PCP of three bits, a VID of twelve, a flow label of
    // twenty, an identifier of four
    use QosPacketFilterComponent as Component;
    let pcp = |pcp| Component::CTagPcpDei {
        pcp_present: true,
        dei_present: true,
        pcp,
        dei: false,
    };
    let filter = |identifier, component| QosPacketFilter::Match {
        direction: QosPacketFilterDirection::Uplink,
        identifier,
        components: vec![component],
    };
    let rules = |filter| {
        let rule = QosRule::new(1, QosRuleOpCode::Create)
            .with_packet_filters(vec![filter])
            .with_precedence(1)
            .with_qfi(1);
        QosRules::from_rules(&[rule])
    };
    let budget = |filter| {
        let entry = Non3GppDelayBudgetEntry::new(20, vec![], vec![filter]);
        Non3GppDelayBudget::from_entries(&[entry])
    };
    for (identifier, component, holds) in [
        (15, pcp(7), true),
        (1, pcp(8), false),
        (16, pcp(7), false),
        (1, Component::CTagVid(0x0fff), true),
        (1, Component::CTagVid(0x1000), false),
        (1, Component::STagVid(0x1000), false),
        (1, Component::FlowLabel([0x0f, 0xff, 0xff]), true),
        (1, Component::FlowLabel([0x10, 0, 0]), false),
    ] {
        let filter = filter(identifier, component);
        assert_eq!(rules(filter.clone()).is_ok(), holds, "{filter:?}");
        assert_eq!(budget(filter.clone()).is_ok(), holds, "{filter:?}");
    }

    // An address type of three bits
    let context = |address_type| {
        let address = nas_eps::RemoteUeAddress::Unknown {
            address_type,
            octets: vec![],
        };
        nas_eps::RemoteUeContext::new(vec![], address).to_bytes()
    };
    assert_eq!(context(7), Ok(vec![0, 7]));
    assert_eq!(
        refusal(context(9)),
        "invalid address-type: expected 0 to 7, found 9"
    );
}

/// An `Other` can hold a number that has more bits than its field.
#[test]
fn a_coded_value_that_is_wider_than_its_field_is_refused() {
    let refused = "invalid timer-unit: expected 0 to 7, found 9";
    let (unit, unit_3) = (GprsTimerUnit::Other(9), GprsTimer3Unit::Other(9));
    assert_eq!(refusal(GprsTimer::from_unit_value(unit, 1)), refused);
    assert_eq!(refusal(GprsTimer2::from_unit_value(unit, 1)), refused);
    assert_eq!(refusal(GprsTimer3::from_unit_value(unit_3, 1)), refused);
    assert_eq!(
        refusal(nas_eps::T3412ExtendedValue::from_unit_value(unit_3, 1)),
        refused
    );
    let session = RequestedMbsSessionId::Ipv4 {
        source: [192, 0, 2, 1],
        destination: [232, 0, 0, 1],
    };
    let join_or_more = RequestedMbsSession::new(RequestedMbsOperation::Other(5), session);
    assert_eq!(
        refusal(RequestedMbsContainer::try_from_sessions(&[join_or_more])),
        "invalid operation in entry 0: expected 0 to 3, found 5"
    );
    let description = QosFlowDescription::new(
        1,
        QosFlowOpCode::Other(9),
        true,
        vec![QosFlowParameter::FiveQi(9)],
    );
    assert!(QosFlowDescriptions::from_descriptions(&[description]).is_err());
    let drx = nas_eps::S1DrxValue::Other(0x16);
    assert_eq!(
        refusal(nas_eps::DrxParameter::from_fields(0, drx, false, 0)),
        "invalid s1-drx-value: expected 0 to 15, found 22"
    );

    let support = |emc: u8, emf: u8| {
        let (emc, emf) = (
            EmergencyServiceSupport::Other(emc),
            EmergencyFallbackSupport::Other(emf),
        );
        NetworkFeatureSupport::from_features(false, false, emc, emf, false, false, false, false)
    };
    assert_eq!(
        refusal(support(0x14, 0)),
        "invalid emc: expected 0 to 3, found 20"
    );
    assert_eq!(
        refusal(support(0, 0x14)),
        "invalid emf: expected 0 to 3, found 20"
    );
    let steering = AtsssSteeringFunctionality::Other(0x10);
    assert_eq!(
        refusal(GsmCapability::from_flags(
            false, steering, false, false, false
        )),
        "invalid atsss-st: expected 0 to 15, found 16"
    );
    let registration = RegistrationTypeValue::Other(9);
    assert_eq!(
        refusal(RegistrationType::from_registration_type(registration)),
        "invalid registration-type: expected 0 to 7, found 9"
    );
    // 9 would be the result 1 and the flag "SMS allowed"
    assert_eq!(
        refusal(RegistrationResult::from_result(
            RegistrationResultValue::Other(9)
        )),
        "invalid result: expected 0 to 7, found 9"
    );
    assert_eq!(
        refusal(DrxParameters::from_drx_value(DrxValue::Other(16))),
        "invalid drx-value: expected 0 to 15, found 16"
    );
    let detach = nas_eps::UeDetachKind::Other(9);
    assert_eq!(
        refusal(nas_eps::UeDetachType::from_ue_detach_kind(detach, false)),
        "invalid ue-detach-kind: expected 0 to 7, found 9"
    );
    let attach = nas_eps::AttachType::Other(9);
    assert_eq!(
        refusal(nas_eps::EpsAttachType::from_attach_type(attach)),
        "invalid attach-type: expected 0 to 7, found 9"
    );
}
