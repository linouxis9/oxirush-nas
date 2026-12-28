//! A 5GSM message in a UL or DL NAS TRANSPORT, and the protocol configuration
//! options of a PDU session.

use oxirush_nas::Direction;
use oxirush_nas::identity::{PduSessionId, Pti};
use oxirush_nas::nas_5gs::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The findings of `check()` for a 5GMM message, as text.
fn findings<'a>(message: impl Into<GmmMessage<'a>>) -> Vec<String> {
    let findings = Message::new_5gmm(message).check();
    findings.iter().map(ToString::to_string).collect()
}

fn establishment_request() -> OwnedMessage {
    let full_rate = IntegrityProtectionMaximumDataRate::default();
    let request = PduSessionEstablishmentRequest::new(full_rate);
    Message::new_5gsm(request, PduSessionId(5), Pti(1))
}

fn release_command() -> OwnedMessage {
    let command = PduSessionReleaseCommand::new(GsmCauseValue::RegularDeactivation);
    Message::new_5gsm(command, PduSessionId(5), Pti(0))
}

#[test]
fn a_transport_takes_the_session_from_its_5gsm_message() {
    let request = establishment_request();
    let transport = UlNasTransport::from_5gsm(&request)
        .unwrap()
        .with_request_type(RequestTypeValue::InitialRequest);
    let kind = transport.payload_container_type.kind();
    assert_eq!(kind, PayloadContainerKind::N1SmInformation);
    let session = transport.pdu_session_id().unwrap().pdu_session_id();
    assert_eq!(session, PduSessionId(5));
    assert_eq!(transport.decode_5gsm().unwrap(), request);
    assert_eq!(findings(transport), [""; 0]);

    let command = release_command();
    let transport = DlNasTransport::from_5gsm(&command).unwrap();
    assert_eq!(transport.decode_5gsm().unwrap(), command);
    assert_eq!(findings(transport), [""; 0]);
}

#[test]
fn a_transport_carries_only_a_5gsm_message() {
    let status = Message::new_5gmm(GmmStatus::new(GmmCauseValue::Congestion));
    let error = UlNasTransport::from_5gsm(&status).unwrap_err();
    assert_eq!(
        error.to_string(),
        "cannot encode: expected a 5GSM message, found GmmStatus"
    );

    let sms = UlNasTransport::new(
        PayloadContainerKind::Sms,
        PayloadContainer::new([0x09, 0x01]),
    );
    let error = sms.decode_5gsm().unwrap_err();
    assert_eq!(
        error.to_string(),
        "cannot decode: expected N1 SM information in the payload container, found SMS"
    );
}

#[test]
fn check_reports_a_container_that_is_no_5gsm_message() {
    let status = Message::new_5gmm(GmmStatus::new(GmmCauseValue::Congestion));
    let transport = UlNasTransport::new(
        PayloadContainerKind::N1SmInformation,
        PayloadContainer::new(status.encode().unwrap()),
    )
    .with_pdu_session_id(PduSessionId(5));
    assert_eq!(
        findings(transport),
        ["[Error] payload_container: cannot decode: expected a 5GSM message, found GmmStatus"]
    );

    // The content of another type is not a 5GSM message
    let sms = UlNasTransport::new(
        PayloadContainerKind::Sms,
        PayloadContainer::new([0x09, 0x01]),
    );
    assert_eq!(findings(sms), [""; 0]);
}

#[test]
fn check_reports_another_pdu_session() {
    let other = "[Error] pdu_session_id: expected 5, the PDU session of the 5GSM message, found 6";
    let uplink = UlNasTransport::from_5gsm(&establishment_request()).unwrap();
    assert_eq!(
        findings(uplink.with_pdu_session_id(PduSessionId(6))),
        [other]
    );

    let downlink = DlNasTransport::from_5gsm(&release_command()).unwrap();
    let downlink = downlink.with_pdu_session_id(PduSessionId(6));
    assert_eq!(findings(downlink.clone()), [other]);
    // With a cause it returns what the UE sent (§5.4.5.3.1)
    let returned = downlink.with_fgmm_cause(GmmCauseValue::PayloadWasNotForwarded);
    assert_eq!(findings(returned), [""; 0]);
}

#[test]
fn protocol_configuration_options_have_names() {
    let options = Pco::request([PcoId::DnsServerIpv4, PcoId::Ipv4LinkMtu]);
    let ids: Vec<_> = options
        .entries
        .iter()
        .map(|entry| entry.identifier)
        .collect();
    assert_eq!(ids, [PcoId::DnsServerIpv4, PcoId::Ipv4LinkMtu]);
    assert!(
        options
            .entries
            .iter()
            .all(|entry| entry.contents.is_empty())
    );

    let entry = |identifier, contents: &[u8]| PcoEntry {
        identifier,
        contents: contents.to_vec(),
    };
    let dns = [192, 0, 2, 53];
    let ipv6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53);
    let answer = Pco::new(vec![
        entry(PcoId::DnsServerIpv6, &ipv6.octets()),
        entry(PcoId::DnsServerIpv4, &dns),
        entry(PcoId::PCscfIpv4, &[192, 0, 2, 60]),
        entry(PcoId::Ipv4LinkMtu, &[0x05, 0x78]),
    ]);
    let down = Direction::Downlink;
    let ie = ExtendedProtocolConfigurationOptions::from_pco(&answer, down).unwrap();
    let read = ie.pco(down).unwrap();
    let servers: Vec<_> = read.dns_servers().collect();
    assert_eq!(servers, [IpAddr::V6(ipv6), IpAddr::V4(Ipv4Addr::from(dns))]);
    let p_cscf: Vec<_> = read.p_cscf_addresses().collect();
    assert_eq!(p_cscf, [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 60))]);
    assert_eq!(read.ipv4_link_mtu(), Some(1400));

    // Contents of another length are no address and no MTU
    let wrong = Pco::new(vec![
        entry(PcoId::DnsServerIpv4, &[192, 0, 2]),
        entry(PcoId::Ipv4LinkMtu, &[0x05]),
    ]);
    assert_eq!(wrong.dns_servers().count(), 0);
    assert_eq!(wrong.ipv4_link_mtu(), None);
}
