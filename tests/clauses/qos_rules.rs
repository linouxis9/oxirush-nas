//! The packet filter components of a QoS rule (TS 24.501 §9.11.4.13, Table
//! 9.11.4.13.1): a type identifier, then a value of a length that the type fixes,
//! or the (S)RTP multiplexed media identification information of figures
//! 9.11.4.13.5 and 9.11.4.13.6.

use oxirush_nas::nas_5gs::{
    Non3GppDelayBudget, Non3GppDelayBudgetEntry, QosPacketFilter,
    QosPacketFilterComponent as Component, QosPacketFilterDirection, QosRule, QosRuleOpCode,
    QosRules, QosSrtpMultiplexedMediaIdentificationInformationEntry as SrtpEntry,
};

/// The rule 1 that creates the packet filter 1 of `components`, in both
/// directions, at the precedence 255 for the QFI 1 without segregation; and the
/// octets of the IE that holds it, whose packet filter has the contents
/// `contents`.
fn rule_of(components: Vec<Component>, contents: &str) -> (QosRule, String) {
    let filter = QosPacketFilter::Match {
        direction: QosPacketFilterDirection::Bidirectional,
        identifier: 1,
        components,
    };
    let rule = QosRule::new(1, QosRuleOpCode::Create)
        .with_packet_filters(vec![filter])
        .with_precedence(255)
        .with_qfi(1)
        .with_segregation(false);
    let contents: String = contents.split_whitespace().collect();
    let length = contents.len() / 2;
    // The identifier, the length of the rule, "create new QoS rule" with one
    // packet filter (001 0 0001), the filter of both directions (11) with the
    // identifier 1 and the length of its contents, the precedence and the QFI
    let octets = format!("01{:04x}2131{length:02x}{contents}ff01", length + 5);
    (rule, octets)
}

/// The rule encodes to `octets`, and both readers of the IE give it back.
fn assert_coded(rule: QosRule, octets: &str) {
    let ie = QosRules::from_rules(std::slice::from_ref(&rule)).unwrap();
    assert_eq!(hex::encode(&ie.value), octets);
    let received = QosRules::new(hex::decode(octets).unwrap());
    assert_eq!(received.rules(), Ok(vec![rule.clone()]));
    assert_eq!(received.parse_rules(), [Ok(rule)]);
    assert!(received.validate_strict().is_ok());
}

#[test]
fn the_match_all_component_has_no_value() {
    let (rule, octets) = rule_of(vec![Component::MatchAll], "01");
    assert_coded(rule, &octets);
}

#[test]
fn the_ipv4_components_have_addresses_masks_ports_and_the_type_of_service() {
    let components = vec![
        Component::Ipv4RemoteAddress {
            address: [10, 0, 0, 1],
            mask: [255, 255, 255, 0],
        },
        Component::Ipv4LocalAddress {
            address: [192, 168, 1, 2],
            mask: [255, 255, 0, 0],
        },
        Component::ProtocolIdentifierOrNextHeader(17),
        Component::SingleLocalPort(5060),
        Component::RemotePortRange {
            low: 1000,
            high: 2000,
        },
        Component::SecurityParameterIndex(0x0102_0304),
        Component::TypeOfServiceOrTrafficClass {
            value: 0xb8,
            mask: 0xfc,
        },
    ];
    let contents = "10 0a000001 ffffff00  11 c0a80102 ffff0000  30 11  40 13c4  \
                    51 03e8 07d0  60 01020304  70 b8fc";
    let (rule, octets) = rule_of(components, contents);
    assert_coded(rule, &octets);
}

#[test]
fn the_ipv6_components_have_prefixes_ports_and_the_flow_label() {
    let mut remote = [0; 16];
    remote[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    remote[15] = 1;
    let mut local = [0; 16];
    local[..2].copy_from_slice(&[0xfe, 0x80]);
    local[15] = 2;
    let components = vec![
        Component::Ipv6RemoteAddressPrefix {
            address: remote,
            prefix_length: 64,
        },
        Component::Ipv6LocalAddressPrefix {
            address: local,
            prefix_length: 128,
        },
        Component::LocalPortRange { low: 10, high: 20 },
        Component::SingleRemotePort(443),
        // The bits 8 to 5 of the first octet are spare
        Component::FlowLabel(0xabcde),
    ];
    let contents = "21 20010db8000000000000000000000001 40  \
                    23 fe800000000000000000000000000002 80  \
                    41 000a 0014  50 01bb  80 0abcde";
    let (rule, octets) = rule_of(components, contents);
    assert_coded(rule, &octets);
}

#[test]
fn the_ethernet_components_have_addresses_tags_and_the_ethertype() {
    let components = vec![
        Component::DestinationMacAddress([0x02, 0, 0, 0, 0, 0x01]),
        Component::SourceMacAddress([0x02, 0, 0, 0, 0, 0x02]),
        Component::CTagVid(0x123),
        Component::STagVid(0x456),
        // The PCP in the bits 4 to 2, the DEI in the bit 1
        Component::CTagPcpDei {
            pcp_present: true,
            dei_present: true,
            pcp: 5,
            dei: true,
        },
        Component::STagPcpDei {
            pcp_present: true,
            dei_present: true,
            pcp: 3,
            dei: false,
        },
        Component::Ethertype(0x88f7),
    ];
    let contents = "81 020000000001  82 020000000002  83 0123  84 0456  85 0b  86 06  87 88f7";
    let (rule, octets) = rule_of(components, contents);
    assert_coded(rule, &octets);
}

#[test]
fn the_mac_address_ranges_and_the_extended_tags_say_what_they_have() {
    let components = vec![
        Component::DestinationMacAddressRange {
            low: [0x02, 0, 0, 0, 0, 0x10],
            high: [0x02, 0, 0, 0, 0, 0x1f],
        },
        Component::SourceMacAddressRange {
            low: [0x02, 0, 0, 0, 0, 0x20],
            high: [0x02, 0, 0, 0, 0, 0x2f],
        },
        // Figures 9.11.4.13.7 and 9.11.4.13.8: the PCP indicator in the bit 6
        // and the DEI indicator in the bit 5, each before a field that is
        // used only when it is set
        Component::ExtendedCTagPcpDei {
            pcp_present: true,
            dei_present: false,
            pcp: 6,
            dei: false,
        },
        Component::ExtendedSTagPcpDei {
            pcp_present: false,
            dei_present: true,
            pcp: 0,
            dei: true,
        },
    ];
    let contents = "88 020000000010 02000000001f  89 020000000020 02000000002f  8a 2c  8b 11";
    let (rule, octets) = rule_of(components, contents);
    assert_coded(rule, &octets);
}

#[test]
fn an_srtp_entry_has_the_fields_that_its_indicators_say() {
    let components = vec![
        Component::Ipv4RemoteAddress {
            address: [10, 0, 0, 1],
            mask: [255; 4],
        },
        Component::SrtpMultiplexedMediaIdentificationInformation {
            entries: vec![
                SrtpEntry::new(Some(0x1122_3344), Some(96), None, None, None),
                SrtpEntry::new(None, None, Some(b"a1".to_vec()), Some(vec![3]), Some(200)),
            ],
        },
    ];
    // Two entries, each with its length and its indicators (RPTPI, RSHEMPI,
    // MITPI, PTPI and SSRCPI from the bit 5 to the bit 1): the SSRC and the
    // payload type; the MID identification-tag with its length, the RTP SDES
    // header extension id for MID and the RTCP packet type
    let contents = "10 0a000001 ffffffff  91 02  06 03 11223344 60  06 1c 02 6131 03 c8";
    let (rule, octets) = rule_of(components, contents);
    assert_coded(rule, &octets);
}

#[test]
fn a_component_may_follow_the_srtp_information() {
    // The (S)RTP information is the one component whose value has no fixed
    // length: its number of entries and the length of each say where it ends,
    // and the clause puts it at no place of its own among the components.
    let components = vec![
        Component::Ipv4RemoteAddress {
            address: [10, 0, 0, 1],
            mask: [255; 4],
        },
        Component::SrtpMultiplexedMediaIdentificationInformation {
            entries: vec![SrtpEntry::new(Some(0x1122_3344), None, None, None, None)],
        },
        Component::ProtocolIdentifierOrNextHeader(17),
    ];
    let contents = "10 0a000001 ffffffff  91 01 05 01 11223344  30 11";
    let (rule, octets) = rule_of(components, contents);
    assert_coded(rule, &octets);
}

/// A packet filter of these components, in a rule that creates it.
fn rule_with(components: Vec<Component>) -> QosRule {
    rule_of(components, "").0
}

#[test]
fn a_packet_filter_has_components_that_go_together() {
    let v4 = Component::Ipv4RemoteAddress {
        address: [10, 0, 0, 1],
        mask: [255; 4],
    };
    let v4_local = Component::Ipv4LocalAddress {
        address: [10, 0, 0, 2],
        mask: [255; 4],
    };
    let v6 = |prefix_length| Component::Ipv6RemoteAddressPrefix {
        address: [0x20; 16],
        prefix_length,
    };
    let v6_local = |prefix_length| Component::Ipv6LocalAddressPrefix {
        address: [0x20; 16],
        prefix_length,
    };
    let mac = Component::DestinationMacAddress([2, 0, 0, 0, 0, 1]);
    let mac_range = Component::DestinationMacAddressRange {
        low: [2, 0, 0, 0, 0, 1],
        high: [2, 0, 0, 0, 0, 9],
    };
    let source_mac = Component::SourceMacAddress([2, 0, 0, 0, 0, 1]);
    let source_mac_range = Component::SourceMacAddressRange {
        low: [2, 0, 0, 0, 0, 1],
        high: [2, 0, 0, 0, 0, 9],
    };
    let tag = |pcp| Component::CTagPcpDei {
        pcp_present: true,
        dei_present: true,
        pcp,
        dei: false,
    };
    let extended_tag = Component::ExtendedCTagPcpDei {
        pcp_present: true,
        dei_present: false,
        pcp: 1,
        dei: false,
    };
    let s_tag = Component::STagPcpDei {
        pcp_present: true,
        dei_present: true,
        pcp: 1,
        dei: false,
    };
    let extended_s_tag = Component::ExtendedSTagPcpDei {
        pcp_present: false,
        dei_present: true,
        pcp: 0,
        dei: true,
    };
    let srtp = |entries| Component::SrtpMultiplexedMediaIdentificationInformation { entries };
    let ssrc = SrtpEntry::new(Some(1), None, None, None, None);

    // Each type at most once, one of each pair that the clause names, the
    // match-all type alone, and values that the clause allows
    let refused = [
        ("no component", vec![]),
        (
            "the match-all type with another",
            vec![Component::MatchAll, v4.clone()],
        ),
        (
            "the match-all type after another",
            vec![v4.clone(), Component::MatchAll],
        ),
        ("two IPv4 remote addresses", vec![v4.clone(), v4.clone()]),
        (
            "two IPv4 local addresses",
            vec![v4_local.clone(), v4_local.clone()],
        ),
        (
            "an IPv4 and an IPv6 remote address",
            vec![v4.clone(), v6(64)],
        ),
        (
            "an IPv6 and an IPv4 remote address",
            vec![v6(64), v4.clone()],
        ),
        (
            "an IPv6 remote and an IPv4 local address",
            vec![v6(64), v4_local.clone()],
        ),
        (
            "an IPv4 remote and an IPv6 local address",
            vec![v4.clone(), v6_local(64)],
        ),
        ("two IPv6 local prefixes", vec![v6_local(64), v6_local(64)]),
        ("two IPv6 remote prefixes", vec![v6(64), v6(64)]),
        ("an IPv6 remote prefix of 129 bits", vec![v6(129)]),
        ("an IPv6 local prefix of 129 bits", vec![v6_local(129)]),
        (
            "two protocols",
            vec![Component::ProtocolIdentifierOrNextHeader(6); 2],
        ),
        (
            "a single local port and a local port range",
            vec![
                Component::SingleLocalPort(1),
                Component::LocalPortRange { low: 2, high: 3 },
            ],
        ),
        (
            "a local port range down",
            vec![Component::LocalPortRange { low: 3, high: 2 }],
        ),
        (
            "a single remote port and a remote port range",
            vec![
                Component::SingleRemotePort(1),
                Component::RemotePortRange { low: 2, high: 3 },
            ],
        ),
        (
            "a remote port range down",
            vec![Component::RemotePortRange { low: 3, high: 2 }],
        ),
        (
            "two security parameter indexes",
            vec![Component::SecurityParameterIndex(1); 2],
        ),
        (
            "two types of service",
            vec![Component::TypeOfServiceOrTrafficClass { value: 1, mask: 1 }; 2],
        ),
        ("two flow labels", vec![Component::FlowLabel(0x1); 2]),
        (
            "a flow label with its spare bits",
            vec![Component::FlowLabel(0x100001)],
        ),
        (
            "a destination MAC address and a range",
            vec![mac.clone(), mac_range.clone()],
        ),
        (
            "a source MAC address and a range",
            vec![source_mac, source_mac_range],
        ),
        ("two C-TAG VIDs", vec![Component::CTagVid(1); 2]),
        ("a C-TAG VID of 13 bits", vec![Component::CTagVid(0x1000)]),
        ("two S-TAG VIDs", vec![Component::STagVid(1); 2]),
        ("an S-TAG VID of 13 bits", vec![Component::STagVid(0x1000)]),
        (
            "a C-TAG PCP/DEI and its extended form",
            vec![tag(1), extended_tag],
        ),
        (
            "an S-TAG PCP/DEI and its extended form",
            vec![s_tag, extended_s_tag],
        ),
        ("two ethertypes", vec![Component::Ethertype(0x0800); 2]),
        (
            "two (S)RTP informations",
            vec![
                v4.clone(),
                srtp(vec![ssrc.clone()]),
                srtp(vec![ssrc.clone()]),
            ],
        ),
        (
            "an (S)RTP information without entries",
            vec![v4.clone(), srtp(vec![])],
        ),
        (
            "an (S)RTP entry without a field",
            vec![
                v4.clone(),
                srtp(vec![SrtpEntry::new(None, None, None, None, None)]),
            ],
        ),
        (
            "an (S)RTP payload type of 128",
            vec![
                v4.clone(),
                srtp(vec![SrtpEntry::new(None, Some(128), None, None, None)]),
            ],
        ),
        (
            "a component of a reserved type",
            vec![Component::Unknown {
                component_type: 0x92,
                contents: vec![0],
            }],
        ),
    ];
    for (what, components) in refused {
        let refusal = QosRules::from_rules(&[rule_with(components)]);
        assert!(refusal.is_err(), "{what}");
    }

    // The bounds that the clause allows
    let allowed = [
        ("an IPv6 remote prefix of 128 bits", vec![v6(128)]),
        ("an IPv6 local prefix of 128 bits", vec![v6_local(128)]),
        (
            "a local port range of one port",
            vec![Component::LocalPortRange { low: 2, high: 2 }],
        ),
        (
            "a remote port range of one port",
            vec![Component::RemotePortRange { low: 2, high: 2 }],
        ),
        (
            "VIDs of 12 bits",
            vec![Component::CTagVid(0xfff), Component::STagVid(0xfff)],
        ),
        (
            "a flow label of 20 bits",
            vec![Component::FlowLabel(0xfffff)],
        ),
        ("a destination MAC address range alone", vec![mac_range]),
        (
            "the C-TAG and the S-TAG",
            vec![
                tag(7),
                Component::ExtendedSTagPcpDei {
                    pcp_present: true,
                    dei_present: true,
                    pcp: 7,
                    dei: true,
                },
            ],
        ),
        (
            "an (S)RTP payload type of 127",
            vec![
                v4,
                srtp(vec![SrtpEntry::new(None, Some(127), None, None, None)]),
            ],
        ),
    ];
    for (what, components) in allowed {
        let rule = rule_with(components);
        let ie = QosRules::from_rules(std::slice::from_ref(&rule));
        assert_eq!(ie.unwrap().rules(), Ok(vec![rule]), "{what}");
    }
}

/// `rules()` is an error if one of the rules is, and `parse_rules()` has the sound ones.
#[test]
fn a_rule_with_an_error_is_an_error_of_the_rules() {
    let sound = "02 0006 21 31 01 01 ff 01";
    for faulty in [
        // A rule that is created without its precedence and its QFI, and one with an octet
        // after them
        "01 0004 21 31 01 01",
        "01 0007 21 31 01 01 ff 01 00",
        // A packet filter of a reserved direction, and one identifier for two filters
        "01 0006 21 01 01 01 ff 01",
        "01 0009 22 31 01 01 31 01 01 ff 01",
    ] {
        let octets: String = [faulty, sound].concat().split_whitespace().collect();
        let received = QosRules::new(hex::decode(octets).unwrap());
        let parsed = received.parse_rules();
        assert!(
            matches!(parsed[..], [Err(_), Ok(_)]),
            "{faulty}: {parsed:?}"
        );
        let error = received.rules().unwrap_err().to_string();
        let expected = "invalid QoS rules: expected one complete rule or more, found";
        assert!(error.contains(expected), "{faulty}: {error}");
    }
}

#[test]
fn a_received_rule_has_what_its_operation_takes() {
    use oxirush_nas::nas_5gs::QosError::{SyntacticalPacketFilter, SyntacticalQosOperation};
    let parsed = |octets: &str| {
        let rules = QosRules::new(hex::decode(octets).unwrap()).parse_rules();
        assert_eq!(rules.len(), 1, "{octets}");
        rules.into_iter().next().unwrap()
    };
    let error = |octets: &str| parsed(octets).map(|_| ()).unwrap_err().error;

    // "Delete existing QoS rule" (010) has no packet filter, no precedence
    // and no QFI; "modify existing QoS rule without modifying packet filters"
    // (110) has no packet filter
    assert_eq!(error("01000241ff"), SyntacticalQosOperation);
    assert_eq!(error("01000240ff"), SyntacticalQosOperation);
    assert_eq!(error("010002c100"), SyntacticalQosOperation);
    let deleted = parsed("01000140").unwrap();
    assert_eq!(
        (deleted.op_code, deleted.precedence, deleted.qfi),
        (QosRuleOpCode::Delete, None, None)
    );
    let modified = parsed("010002c00a").unwrap();
    assert_eq!(
        (modified.op_code, modified.precedence, modified.qfi),
        (QosRuleOpCode::ModifyNoFilters, Some(10), None)
    );
    // A packet filter of two protocol components, and one of a reserved
    // direction (00)
    assert_eq!(error("01000921310430063011ff01"), SyntacticalPacketFilter);
    assert_eq!(error("01000621010101ff01"), SyntacticalPacketFilter);
}

#[test]
fn an_ethertype_other_than_ip_has_no_ip_component_and_srtp_information_has_one() {
    // "If the "Ethertype type" packet filter component is present in the
    // packet filter and the "Ethertype type" packet filter component value is
    // neither "0800H" (for IPv4) nor "86DDH" (for IPv6), no IP packet filter
    // component shall be present in the packet filter", and "The "(S)RTP
    // multiplexed media identification information type" packet filter
    // component can not be present in the packet filter with no "IP packet
    // filter component"" (Table 9.11.4.13.1)
    let srtp = Component::SrtpMultiplexedMediaIdentificationInformation {
        entries: vec![SrtpEntry::new(Some(1), None, None, None, None)],
    };
    let ip_components = [
        Component::Ipv4RemoteAddress {
            address: [10, 0, 0, 1],
            mask: [255; 4],
        },
        Component::Ipv4LocalAddress {
            address: [10, 0, 0, 1],
            mask: [255; 4],
        },
        Component::Ipv6RemoteAddressPrefix {
            address: [0x20; 16],
            prefix_length: 64,
        },
        Component::Ipv6LocalAddressPrefix {
            address: [0x20; 16],
            prefix_length: 64,
        },
        Component::ProtocolIdentifierOrNextHeader(17),
        Component::SingleLocalPort(1),
        Component::LocalPortRange { low: 1, high: 2 },
        Component::SingleRemotePort(1),
        Component::RemotePortRange { low: 1, high: 2 },
        Component::SecurityParameterIndex(1),
        Component::TypeOfServiceOrTrafficClass { value: 1, mask: 1 },
        Component::FlowLabel(0x1),
    ];
    for ip in &ip_components {
        let refused = rule_with(vec![Component::Ethertype(0x88f7), ip.clone()]);
        assert!(QosRules::from_rules(&[refused]).is_err(), "{ip:?}");
        for ethertype in [0x0800, 0x86dd] {
            let allowed = rule_with(vec![Component::Ethertype(ethertype), ip.clone()]);
            assert!(QosRules::from_rules(&[allowed]).is_ok(), "{ip:?}");
        }
        let with_srtp = rule_with(vec![ip.clone(), srtp.clone()]);
        assert!(QosRules::from_rules(&[with_srtp]).is_ok(), "{ip:?}");
    }
    let ethernet = rule_with(vec![
        Component::Ethertype(0x88f7),
        Component::DestinationMacAddress([2, 0, 0, 0, 0, 1]),
    ]);
    assert!(QosRules::from_rules(&[ethernet]).is_ok());
    for alone in [vec![srtp.clone()], vec![Component::Ethertype(0x0800), srtp]] {
        assert!(QosRules::from_rules(&[rule_with(alone)]).is_err());
    }
    // A receiver finds the error in the packet filters
    use oxirush_nas::nas_5gs::QosError::SyntacticalPacketFilter;
    for octets in [
        "01000a 21 31 05 8788f7 3011 ff01",
        "01000d 21 31 08 91 01 05 01 00000001 ff01",
    ] {
        let octets: String = octets.split_whitespace().collect();
        let rules = QosRules::new(hex::decode(&octets).unwrap()).parse_rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].as_ref().map(|_| ()).unwrap_err().error,
            SyntacticalPacketFilter
        );
    }
}

#[test]
fn an_srtp_entry_has_the_rtp_sdes_header_extension_id_that_its_indicator_says() {
    use oxirush_nas::nas_5gs::QosError::SyntacticalPacketFilter;
    // RSHEMPI in the bit 4 says that the RTP SDES header extension id for MID is
    // included (figure 9.11.4.13.6): an entry of the indicator and no octet of the
    // id is refused, by a sender and by a receiver, and one with an octet is not
    let srtp = |id: Vec<u8>| {
        let entries = vec![SrtpEntry::new(None, None, None, Some(id), Some(200))];
        vec![
            Component::Ipv4RemoteAddress {
                address: [10, 0, 0, 1],
                mask: [255; 4],
            },
            Component::SrtpMultiplexedMediaIdentificationInformation { entries },
        ]
    };
    let (rule, octets) = rule_of(srtp(vec![3]), "10 0a000001 ffffffff  91 01 03 18 03 c8");
    assert_coded(rule, &octets);
    let (rule, octets) = rule_of(srtp(vec![]), "10 0a000001 ffffffff  91 01 02 18 c8");
    assert!(QosRules::from_rules(&[rule]).is_err());
    let received = QosRules::new(hex::decode(octets).unwrap()).parse_rules();
    assert_eq!(received.len(), 1);
    assert_eq!(
        received[0].as_ref().map(|_| ()).unwrap_err().error,
        SyntacticalPacketFilter
    );
}

#[test]
fn the_operation_and_the_direction_are_their_bits() {
    // The rule operation code in bits 8 to 6 of the header octet, the direction in
    // bits 6 and 5 of the packet filter octet (Figures 9.11.4.13.3 and 9.11.4.13.4)
    use QosPacketFilterDirection as Direction;
    use QosRuleOpCode as Op;
    let operations = [
        Op::Reserved,
        Op::Create,
        Op::Delete,
        Op::ModifyAdd,
        Op::ModifyReplace,
        Op::ModifyDelete,
        Op::ModifyNoFilters,
        Op::ReservedHigh,
    ];
    let directions = [
        Direction::Reserved,
        Direction::Downlink,
        Direction::Uplink,
        Direction::Bidirectional,
    ];
    for value in 0..=u8::MAX {
        assert_eq!(
            Op::from_value(value & 0x07).effective(),
            operations[usize::from(value & 0x07)],
            "{value}"
        );
        assert_eq!(
            Direction::from_value(value & 0x03).effective(),
            directions[usize::from(value & 0x03)],
            "{value}"
        );
    }
}

#[test]
fn a_component_follows_the_type_of_service_and_the_ethertype() {
    // Each of them has a value of two octets, after which the next component starts
    let components = vec![
        Component::TypeOfServiceOrTrafficClass {
            value: 0xb8,
            mask: 0xfc,
        },
        Component::ProtocolIdentifierOrNextHeader(17),
    ];
    let (rule, octets) = rule_of(components, "70 b8fc  30 11");
    assert_coded(rule, &octets);
    let components = vec![
        Component::Ethertype(0x0800),
        Component::Ipv4RemoteAddress {
            address: [10, 0, 0, 1],
            mask: [255; 4],
        },
    ];
    let (rule, octets) = rule_of(components, "87 0800  10 0a000001 ffffffff");
    assert_coded(rule, &octets);
}

#[test]
fn the_pcp_and_the_dei_of_an_extended_tag_are_there_when_their_indicators_say() {
    // Bit 6 says that bits 4 to 2 are the PCP, bit 5 that bit 1 is the DEI; when the
    // indicator is 0, its field is spare (Figure 9.11.4.13.7)
    let extended = |pcp_present, dei_present, pcp, dei| Component::ExtendedSTagPcpDei {
        pcp_present,
        dei_present,
        pcp,
        dei,
    };
    let (rule, octets) = rule_of(vec![extended(true, false, 2, false)], "8b 24");
    assert_coded(rule, &octets);
    let components = vec![Component::ExtendedCTagPcpDei {
        pcp_present: false,
        dei_present: true,
        pcp: 0,
        dei: false,
    }];
    let (rule, octets) = rule_of(components, "8a 10");
    assert_coded(rule, &octets);
    // The spare DEI bit of a DEI that is not there is not read
    let (rule, octets) = rule_of(vec![extended(false, false, 0, false)], "8b 01");
    assert_eq!(
        QosRules::new(hex::decode(octets).unwrap()).rules(),
        Ok(vec![rule])
    );
}

#[test]
fn an_srtp_entry_ends_where_its_length_says() {
    use oxirush_nas::nas_5gs::QosError::SyntacticalPacketFilter;
    let v4 = Component::Ipv4RemoteAddress {
        address: [10, 0, 0, 1],
        mask: [255; 4],
    };
    let srtp = |entry| {
        let entries = vec![entry];
        vec![
            v4.clone(),
            Component::SrtpMultiplexedMediaIdentificationInformation { entries },
        ]
    };
    // A MID identification-tag that ends with its entry, and an RTP SDES header
    // extension id for MID that does, without the RTCP packet type
    let tag = SrtpEntry::new(None, None, Some(b"a1".to_vec()), None, None);
    let (rule, octets) = rule_of(srtp(tag), "10 0a000001 ffffffff  91 01 04 04 02 6131");
    assert_coded(rule, &octets);
    let id = SrtpEntry::new(None, None, None, Some(vec![3, 4]), None);
    let (rule, octets) = rule_of(srtp(id), "10 0a000001 ffffffff  91 01 03 08 0304");
    assert_coded(rule, &octets);
    // An entry of no octet, a MID identification-tag longer than its entry, and an
    // RTP SDES header extension id for MID of no octet before the RTCP packet type
    for contents in [
        "10 0a000001 ffffffff  91 01 00",
        "10 0a000001 ffffffff  91 01 04 04 03 6131",
        "10 0a000001 ffffffff  91 01 02 18 c8",
    ] {
        let (_, octets) = rule_of(vec![], contents);
        let received = QosRules::new(hex::decode(octets).unwrap());
        assert!(received.rules().is_err(), "{contents}");
        let parsed = received.parse_rules();
        let error = parsed[0].as_ref().map(|_| ()).unwrap_err().error;
        assert_eq!(error, SyntacticalPacketFilter, "{contents}");
    }
}

#[test]
fn a_rule_runs_to_the_end_of_its_length() {
    use oxirush_nas::nas_5gs::QosError::SyntacticalQosOperation;
    let ie = |octets: &str| {
        let octets: String = octets.split_whitespace().collect();
        QosRules::new(hex::decode(octets).unwrap())
    };
    // A rule of no octet, and rules longer than the IE: an error with the DQR bit of
    // the header octet when the rule has one
    for (octets, dqr) in [
        ("01000030", None),
        ("01000930", Some(true)),
        ("01000920", Some(false)),
    ] {
        let received = ie(octets);
        let parsed = received.parse_rules();
        assert_eq!(parsed.len(), 1, "{octets}");
        let error = parsed[0].as_ref().unwrap_err();
        assert_eq!((error.rule_id, error.dqr), (1, dqr), "{octets}");
        assert_eq!(error.error, SyntacticalQosOperation, "{octets}");
        assert!(received.rules().is_err(), "{octets}");
    }
    // A reserved operation, and a rule that deletes with more than its header
    // octet, are not rules
    for octets in ["01000100", "010001e0", "0100024001"] {
        let received = ie(octets);
        assert!(received.rules().is_err(), "{octets}");
        let error = received.parse_rules()[0]
            .as_ref()
            .map(|_| ())
            .unwrap_err()
            .error;
        assert_eq!(error, SyntacticalQosOperation, "{octets}");
    }
    let deleted = vec![
        QosRule::new(1, QosRuleOpCode::Delete),
        QosRule::new(2, QosRuleOpCode::Delete),
    ];
    assert_eq!(ie("01000140 02000140").rules(), Ok(deleted));
    // A packet filter that ends the rule, and a precedence without a QFI that does
    let filter = QosPacketFilter::Match {
        direction: QosPacketFilterDirection::Downlink,
        identifier: 1,
        components: vec![Component::ProtocolIdentifierOrNextHeader(17)],
    };
    let added = QosRule::new(1, QosRuleOpCode::ModifyAdd).with_packet_filters(vec![filter]);
    let received = ie("010005 61 11 02 3011");
    assert_eq!(received.rules(), Ok(vec![added.clone()]));
    assert_eq!(received.parse_rules(), [Ok(added.clone())]);
    let added = added.with_precedence(10);
    let received = ie("010006 61 11 02 3011 0a");
    assert_eq!(received.rules(), Ok(vec![added.clone()]));
    assert_eq!(received.parse_rules(), [Ok(added)]);
    // The strict check has the error of the rules, and no rule is one too
    for octets in ["01000100", ""] {
        let received = ie(octets);
        assert_eq!(
            received.validate_strict(),
            Err(received.rules().unwrap_err())
        );
    }
}

#[test]
fn a_sender_writes_what_the_operation_of_a_rule_takes() {
    let filter = |identifier| QosPacketFilter::Match {
        direction: QosPacketFilterDirection::Bidirectional,
        identifier,
        components: vec![Component::ProtocolIdentifierOrNextHeader(17)],
    };
    let written = |rule: QosRule| QosRules::from_rules(&[rule]).is_ok();
    // A rule that creates has a precedence and a QFI, of 63 at most, and its packet
    // filters identifiers of 15 at most
    let created = QosRule::new(1, QosRuleOpCode::Create).with_precedence(1);
    assert!(written(
        created
            .clone()
            .with_packet_filters(vec![filter(15)])
            .with_qfi(63)
    ));
    assert!(!written(
        created
            .clone()
            .with_packet_filters(vec![filter(16)])
            .with_qfi(63)
    ));
    assert!(!written(created.with_packet_filters(vec![filter(1)])));
    // A rule that leaves its packet filters has none, and one that deletes has
    // neither a precedence nor a QFI
    let unchanged = QosRule::new(1, QosRuleOpCode::ModifyNoFilters).with_precedence(1);
    assert!(written(unchanged.clone()));
    assert!(!written(unchanged.with_packet_filters(vec![filter(1)])));
    assert!(written(QosRule::new(1, QosRuleOpCode::Delete)));
    assert!(!written(
        QosRule::new(1, QosRuleOpCode::Delete).with_precedence(1)
    ));
}

#[test]
fn a_delay_budget_writes_the_components_of_its_packet_filters() {
    // The packet filter list of the non-3GPP delay budget (TS 24.501 §9.11.4.37)
    // follows figure 9.11.4.13.4 and Table 9.11.4.13.1: a component of a type that
    // the table does not name is written with its contents
    let component = Component::Unknown {
        component_type: 0xf0,
        contents: vec![0x01, 0x02],
    };
    let filter = QosPacketFilter::Match {
        direction: QosPacketFilterDirection::Uplink,
        identifier: 3,
        components: vec![component],
    };
    let entry = Non3GppDelayBudgetEntry::new(10, vec![], vec![filter]);
    let budget = Non3GppDelayBudget::from_entries(&[entry]).unwrap();
    assert!(
        budget.value.ends_with(&[0x23, 0x03, 0xf0, 0x01, 0x02]),
        "{:02x?}",
        budget.value
    );
}
