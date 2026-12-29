use oxirush_nas::Error;
use oxirush_nas::nas_5gs::{
    GmmCapability, GmmMessage, Message, Non3GppDeviceConnectionInformation,
    Non3GppDeviceInformation, Non3GppDeviceInformationEntry, PduSessionTypeValue,
};

#[test]
fn type_six_container_ignores_malformed_inner_optional_ie() {
    use oxirush_nas::nas_5gs::{Type6IeContainer, Type6IeContainerEntry};
    // TS 24.501 7.7.3.1: malformed inner optional IEs are absent. The
    // location validity IE requires at least 14 value octets (9.11.3.100).
    let container = Type6IeContainer::new(vec![0x02, 0x00, 0x00]);
    assert!(container.entries().is_empty());
    assert!(!container.is_well_formed());
    for (iei, value) in [
        (0x01, vec![1]),
        (0x02, vec![0; 14]),
        (0x03, vec![1]),
        (0x04, vec![1]),
    ] {
        let mut wire = vec![iei, 0, value.len() as u8];
        wire.extend_from_slice(&value);
        let container = Type6IeContainer::new(wire);
        assert!(container.entries().is_empty(), "IEI {iei}");
        assert!(!container.is_well_formed());
    }
    let mut wire = vec![0x02, 0, 14];
    wire.extend_from_slice(&[0; 14]);
    wire.extend_from_slice(&[0x03, 0, 0]);
    assert_eq!(Type6IeContainer::new(wire).entries().len(), 1);
    let location = [0, 12, 1, 1, 0, 1, 1, 2, 3, 4, 0x50, 2, 0xf8, 0x39];
    let mut spare = location.to_vec();
    spare[10] |= 0x0f;
    let mut wire = vec![2, 0, 14];
    wire.extend_from_slice(&spare);
    let received = Type6IeContainer::new(wire);
    assert_eq!(
        received.entries().len(),
        1,
        "receiver ignores NR CGI spare bits"
    );
    let Type6IeContainerEntry::SNssaiLocationValidityInformation(location_ie) =
        &received.entries()[0]
    else {
        panic!()
    };
    assert_eq!(
        location_ie.entries()[0].nr_cgis[0].nr_cell_id,
        [1, 2, 3, 4, 0x50]
    );
    assert_eq!(location_ie.value, spare, "raw spare bits retained");
    assert!(!received.is_well_formed(), "sender must clear spare bits");
    for (iei, entry, limit) in [
        (1, vec![2, 1, b'a', 1, 1, 7, 0, 2, 0xf8, 0x39, 0, 0, 1], 8),
        (2, location.to_vec(), 16),
        (3, vec![1, 1, 0], 7),
    ] {
        let mut contents = entry.repeat(limit);
        contents.push(0xff);
        let mut wire = vec![iei];
        wire.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        wire.extend_from_slice(&contents);
        let container = Type6IeContainer::new(wire);
        assert_eq!(
            container.entries().len(),
            usize::from(iei == 1),
            "received limit IEI {iei}"
        );
        assert!(
            !container.is_well_formed(),
            "sender disallows tail IEI {iei}"
        );
    }
    for (declared, actual) in [(300usize, 300usize), (301, 300), (301, 301), (1, 0), (1, 2)] {
        let mut body = vec![1, 1];
        body.extend_from_slice(&(declared as u16).to_be_bytes());
        for _ in 0..actual {
            body.extend_from_slice(&location[6..]);
        }
        let mut contents = (body.len() as u16).to_be_bytes().to_vec();
        contents.extend_from_slice(&body);
        let mut wire = vec![2];
        wire.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        wire.extend_from_slice(&contents);
        wire.extend_from_slice(&[3, 0, 0]);
        let entries = Type6IeContainer::new(wire).entries();
        assert_eq!(
            entries.len(),
            if declared == 300 && actual == 300 {
                2
            } else {
                1
            },
            "declared={declared}, actual={actual}"
        );
    }
    // A malformed inner IE must not prevent a later, valid IE being read.
    let valid = Type6IeContainer::new(vec![0x02, 0, 0, 0x03, 0, 0]);
    assert_eq!(
        valid.entries(),
        vec![Type6IeContainerEntry::PartiallyAllowedNssai(
            oxirush_nas::nas_5gs::PartialNssai::new(vec![])
        )]
    );
}

/// `comprehended()` refuses the first unknown IE that is encoded as "comprehension required",
/// and the answer to its error is that to the message (TS 24.501 and TS 24.301 §7.5.1).
#[test]
fn a_message_with_an_ie_to_comprehend_is_refused_with_its_iei() {
    use oxirush_nas::{Answer, Direction, nas_5gs, nas_eps};
    // The unknown IEs 0x5f, that a receiver skips, 0x0f and 0x01
    let unknown = [0x5f, 0x01, 0xaa, 0x0f, 0x01, 0xaa, 0x01, 0x00];
    let refused = Error::NotComprehended { iei: 0x0f };
    let text = "the unknown IE 0x0f is encoded as \"comprehension required\"";
    assert_eq!(refused.to_string(), text);

    let octets = [&[0x7e, 0x00, 0x44, 0x16][..], &unknown].concat();
    let message = nas_5gs::Message::decode(&octets);
    let answer = nas_5gs::Message::answer_to(&octets, &message, Direction::Downlink);
    let error = message.unwrap().comprehended().unwrap_err();
    assert_eq!(error, refused);
    let same = nas_5gs::Message::answer_to_refused(&octets, &error, Direction::Downlink);
    assert_eq!(answer, Answer::Send(same.unwrap()));

    let octets = [&[0x07, 0x44, 0x16][..], &unknown].concat();
    let message = nas_eps::Message::decode(&octets);
    let answer = nas_eps::Message::answer_to(&octets, &message, Direction::Downlink);
    let error = message.unwrap().comprehended().unwrap_err();
    assert_eq!(error, refused);
    let same = nas_eps::Message::answer_to_refused(&octets, &error, Direction::Downlink);
    assert_eq!(answer, Answer::Send(same.unwrap()));

    // Without them the message comes back
    let octets = [0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0xaa];
    let message = nas_5gs::Message::decode(&octets).unwrap();
    assert_eq!(message.clone().comprehended(), Ok(message));
}

#[test]
fn unknown_comprehension_required_ie_is_kept_and_flagged_unless_cut_short() {
    use oxirush_nas::{Severity, UnknownIes, ValidationError};
    // TS 24.501 and TS 24.301 7.5.1: the receiver answers an unknown IE
    // encoded as "comprehension required" (TS 24.007 11.2.5). The decoder
    // keeps a well-framed one, flagged, and `check()` reports it.
    let flagged = |ies: &UnknownIes, findings: Vec<ValidationError>| {
        let ies: Vec<_> = ies.iter().collect();
        matches!(ies[..], [ie] if ie.is_comprehension_required())
            && findings.iter().any(|finding| {
                finding.field == "unknown_ies" && finding.severity == Severity::Error
            })
    };
    // The IE starts after the header, at `at`
    let cut_short = |truncated: &[u8], at: usize| Error::UnknownIeCutShort {
        iei: truncated[at],
        octets: truncated.len() - at,
    };
    for (wire, truncated) in [
        (
            &[0x7e, 0x00, 0x44, 0x16, 0x0f, 0x01, 0xaa][..],
            &[0x7e, 0x00, 0x44, 0x16, 0x0f, 0x02, 0xaa][..],
        ),
        (
            &[0x7e, 0x00, 0x44, 0x16, 0x7f, 0x00, 0x01, 0xaa][..],
            &[0x7e, 0x00, 0x44, 0x16, 0x7f, 0x00][..],
        ),
    ] {
        let message = Message::decode(wire).unwrap();
        assert!(flagged(message.unknown_ies(), message.check()));
        assert_eq!(message.encode().unwrap(), wire);
        assert_eq!(
            Message::decode(truncated).unwrap_err(),
            cut_short(truncated, 4)
        );
    }
    for (wire, truncated) in [
        (
            &[0x07, 0x60, 0x02, 0x0f, 0x01, 0xaa][..],
            &[0x07, 0x60, 0x02, 0x0f, 0x02, 0xaa][..],
        ),
        (
            &[0x07, 0x60, 0x02, 0x7e, 0x00, 0x01, 0xaa][..],
            &[0x07, 0x60, 0x02, 0x7e, 0x00][..],
        ),
    ] {
        let message = oxirush_nas::nas_eps::Message::decode(wire).unwrap();
        assert!(flagged(message.unknown_ies(), message.check()));
        assert_eq!(message.encode().unwrap(), wire);
        assert_eq!(
            oxirush_nas::nas_eps::Message::decode(truncated).unwrap_err(),
            cut_short(truncated, 3)
        );
    }
    // The flag is read through a security header, and an unknown IE that is
    // not comprehension required is kept without it.
    let protected = [
        0x7e, 0x01, 0, 0, 0, 0, 0, 0x7e, 0x00, 0x44, 0x16, 0x0f, 0x01, 0xaa,
    ];
    let message = Message::decode(&protected).unwrap();
    assert!(flagged(message.unknown_ies(), message.check()));
    let message = Message::decode(&[0x7e, 0x00, 0x44, 0x16, 0x49, 0x01, 0xaa]).unwrap();
    assert!(!flagged(message.unknown_ies(), message.check()));
    assert_eq!(message.unknown_ies().len(), 1);
}

#[test]
fn configured_nssai_checks_all_sixteen_receivable_entries() {
    // TS 24.501 9.11.3.37: configured NSSAI has a sixteen-entry receive
    // limit. A truncated ninth S-NSSAI is within that limit, not spare data.
    let mut value = Vec::new();
    for _ in 0..8 {
        value.extend_from_slice(&[0x01, 0x01]);
    }
    value.push(0x04);
    let mut wire = vec![0x7e, 0x00, 0x54, 0x31, value.len() as u8];
    wire.extend_from_slice(&value);
    let Message::Gmm(_, GmmMessage::ConfigurationUpdateCommand(command)) =
        Message::decode(&wire).unwrap()
    else {
        panic!("expected CONFIGURATION UPDATE COMMAND");
    };
    assert!(command.configured_nssai.is_none());
}

#[test]
fn nssai_receive_limit_depends_on_the_message_field() {
    for (iei, limit) in [(0x15, 8), (0x31, 16)] {
        for count in [limit - 1, limit, limit + 1] {
            let mut value: Vec<_> = (1..=count).flat_map(|sst| [0x01, sst]).collect();
            value.push(0x04); // A truncated entry after `count` complete entries.
            let mut wire = vec![0x7e, 0x00, 0x54, iei, value.len() as u8];
            wire.extend_from_slice(&value);
            let Message::Gmm(_, GmmMessage::ConfigurationUpdateCommand(command)) =
                Message::decode(&wire).unwrap()
            else {
                panic!("expected CONFIGURATION UPDATE COMMAND");
            };
            let nssai = if iei == 0x15 {
                command.allowed_nssai
            } else {
                command.configured_nssai
            };
            assert_eq!(nssai.is_some(), count >= limit, "IEI {iei:02x}, {count}");
            if let Some(nssai) = nssai {
                let entries = if iei == 0x15 {
                    nssai.parse_allowed()
                } else {
                    nssai.parse_all()
                };
                assert_eq!(entries.len(), usize::from(limit));
            }
        }
    }
    for count in [8, 15, 16, 17] {
        let mut value: Vec<_> = (1..=count).flat_map(|sst| [0x01, sst]).collect();
        value.push(0x04);
        let mut wire = vec![0x7e, 0x00, 0x42, 0x01, 0x01, 0x39, value.len() as u8];
        wire.extend_from_slice(&value);
        let Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) =
            Message::decode(&wire).unwrap()
        else {
            panic!("expected REGISTRATION ACCEPT");
        };
        assert_eq!(accept.pending_nssai.is_some(), count >= 16, "{count}");
    }
}

#[test]
fn latest_5gmm_capability_accepts_assigned_octet13_bits() {
    for bit in 0..4 {
        let mut value = vec![0; 11];
        value[10] = 1 << bit;
        let capability = GmmCapability::from_octets(value).unwrap();
        assert!(capability.validate_strict().is_ok());
    }
}

#[test]
fn latest_non3gpp_device_vlan_id_uses_the_high_twelve_bits() {
    let expected = vec![Non3GppDeviceInformationEntry::new(
        vec![0xaa],
        Some(Non3GppDeviceConnectionInformation::Ethernet {
            mac_address: [1, 2, 3, 4, 5, 6],
            vlan_tag_id: Some(100),
        }),
    )];
    let wire = vec![5, 11, 1, 0xaa, 1, 1, 2, 3, 4, 5, 6, 0x06, 0x40];
    let received = Non3GppDeviceInformation::new(wire.clone());
    assert_eq!(received.entries(), expected);
    assert!(received.validate_strict().is_ok());
    let encoded =
        Non3GppDeviceInformation::from_entries(PduSessionTypeValue::Ethernet, &expected).unwrap();
    assert_eq!(encoded.value, wire);
    let mut spare = wire;
    *spare.last_mut().unwrap() |= 0x0f;
    let received = Non3GppDeviceInformation::new(spare);
    assert_eq!(received.entries(), expected);
    assert!(received.validate_strict().is_err());
    let mut invalid = expected;
    let Some(Non3GppDeviceConnectionInformation::Ethernet { vlan_tag_id, .. }) =
        &mut invalid[0].connection_information
    else {
        unreachable!();
    };
    *vlan_tag_id = Some(4096);
    assert!(
        Non3GppDeviceInformation::from_entries(PduSessionTypeValue::Ethernet, &invalid).is_err()
    );
}

/// A message can be made of thousands of IEs that its table has no place
/// for. It is kept as it came, each IE in its place, and `check()`
/// lists the first findings of each kind and counts the others.
#[test]
fn a_message_of_many_ies_that_it_has_no_place_for_is_kept_and_reported_shortly() {
    // REGISTRATION REJECT with a T3346 value, then that IE 999 times more,
    // then 1000 IEs of an IEI that the table does not have and that is
    // encoded as "comprehension required", then 5000 IEs of one octet.
    let mut wire = vec![0x7e, 0x00, 0x44, 0x16];
    (0..1000).for_each(|_| wire.extend([0x5f, 0x01, 0x21]));
    (0..1000).for_each(|_| wire.extend([0x01, 0x00]));
    wire.extend([0x90; 5000]);
    let message = oxirush_nas::nas_5gs::Message::decode(&wire).unwrap();
    assert_eq!(message.encode().unwrap(), wire);
    let kept = message.unknown_ies();
    assert_eq!(kept.len(), 999 + 1000 + 5000);
    let first = kept.get(0).unwrap();
    assert_eq!((first.iei, first.data), (0x5f, &[0x01, 0x21][..]));
    let last = kept.iter().last().unwrap();
    assert_eq!((last.iei, last.data.len()), (0x90, 0));
    assert_eq!(
        kept.iter()
            .filter(|ie| ie.is_comprehension_required())
            .count(),
        1000
    );

    let findings = message.check();
    let texts: Vec<_> = (findings.iter())
        .filter(|finding| finding.field == "unknown_ies")
        .map(|finding| finding.message.as_str())
        .collect();
    assert_eq!(texts.len(), 2 * 33, "{texts:?}");
    assert_eq!(texts[0], "IEI 0x5f was ignored as repeated");
    assert_eq!(texts[32], "967 more findings of this kind are not listed");
    assert_eq!(
        texts[33],
        "unknown IEI 0x01 is encoded as \"comprehension required\""
    );
    assert_eq!(texts[65], "968 more findings of this kind are not listed");

    // The same message of EPS: ATTACH REJECT
    let mut wire = vec![0x07, 0x44, 0x16];
    (0..1000).for_each(|_| wire.extend([0x5f, 0x01, 0x21]));
    wire.extend([0x90; 5000]);
    let message = oxirush_nas::nas_eps::Message::decode(&wire).unwrap();
    assert_eq!(message.encode().unwrap(), wire);
    assert_eq!(message.unknown_ies().len(), 999 + 5000);
    assert!(message.check().len() <= 2 * 33);
}

/// An IE of an IEI that the table of a message does not have is skipped by
/// the format that TS 24.007 §11.2.4 gives its IEI: one octet when bit 8 is
/// set; a length of two octets from 0x70 in 5GMM and 5GSM and from 0x78 in
/// EMM and ESM; a length of one octet below.
#[test]
fn an_unknown_iei_is_framed_by_the_rule_of_its_system() {
    let kept = |ies: &oxirush_nas::UnknownIes| -> Vec<(u8, Vec<u8>)> {
        ies.iter().map(|ie| (ie.iei, ie.data.to_vec())).collect()
    };
    // REGISTRATION COMPLETE, then 0x70 with a length of two octets, 0x6f
    // with a length of one, and an IE of one octet
    let wire = [
        0x7e, 0x00, 0x43, 0x70, 0x00, 0x01, 0xaa, 0x6f, 0x01, 0xbb, 0x90,
    ];
    let message = Message::decode(&wire).unwrap();
    assert_eq!(
        kept(message.unknown_ies()),
        [
            (0x70, vec![0x00, 0x01, 0xaa]),
            (0x6f, vec![0x01, 0xbb]),
            (0x90, vec![])
        ]
    );
    assert_eq!(message.encode().unwrap(), wire);
    // EMM STATUS, then 0x70 with a length of one octet, 0x78 with a length
    // of two, and an IE of one octet
    let wire = [
        0x07, 0x60, 0x16, 0x70, 0x01, 0xaa, 0x78, 0x00, 0x01, 0xbb, 0x90,
    ];
    let message = oxirush_nas::nas_eps::Message::decode(&wire).unwrap();
    assert_eq!(
        kept(message.unknown_ies()),
        [
            (0x70, vec![0x01, 0xaa]),
            (0x78, vec![0x00, 0x01, 0xbb]),
            (0x90, vec![])
        ]
    );
    assert_eq!(message.encode().unwrap(), wire);
}
