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

//! The initial NAS message of a UE that has a security context (TS 24.501
//! §4.4.6): its cleartext IEs alone, and the complete message ciphered in
//! its NAS message container. The vectors of `fixtures/initial-nas.tsv`
//! are computed without this crate, by the program beside them.
#![cfg(feature = "security")]

use oxirush_nas::identity::{Algorithm, PduSessionId};
use oxirush_nas::nas_5gs::*;

use oxirush_nas::nas_eps as e;
use oxirush_nas::{Direction, NasCount};

struct Vector {
    name: &'static str,
    kamf: KAmf,
    nea: Algorithm,
    count: NasCount,
    complete: Vec<u8>,
    protected: Vec<u8>,
}

fn vectors() -> impl Iterator<Item = Vector> {
    let octets = |hex: &str| hex::decode(hex).unwrap();
    include_str!("fixtures/initial-nas.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(move |line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields[2], "2", "{line}");
            Vector {
                name: fields[0],
                kamf: KAmf::from_slice(&octets(fields[1])).unwrap(),
                nea: Algorithm::try_from(fields[3].parse::<u8>().unwrap()).unwrap(),
                count: NasCount::new(fields[4].parse().unwrap()).unwrap(),
                complete: octets(fields[5]),
                protected: octets(fields[6]),
            }
        })
}

/// A context whose next uplink NAS COUNT over 3GPP access is `count`.
fn context(vector: &Vector) -> SecurityContext {
    let zero = Some(NasCount::ZERO);
    SecurityContext::restore_from_kamf(
        &vector.kamf,
        Algorithm::Aes,
        vector.nea,
        (Some(vector.count), zero),
        (zero, zero),
    )
    .unwrap()
}

/// The UE writes the octets of each vector, and the AMF reads the complete
/// message back from them, with the message as it was sent beside it.
#[test]
fn an_initial_message_is_sent_and_read_as_the_vectors_have_it() {
    let mut seen = 0;
    for vector in vectors() {
        let name = vector.name;
        let complete = Message::decode(&vector.complete).unwrap();
        let mut ue = context(&vector);
        let sent = ue
            .protect_initial(&complete, NasConnection::ThreeGpp)
            .unwrap();
        assert_eq!(hex::encode(&sent), hex::encode(&vector.protected), "{name}");
        let next = ue.nas_count(Direction::Uplink, NasConnection::ThreeGpp);
        assert_eq!(next, vector.count.next().ok(), "{name}");

        let mut amf = context(&vector);
        let verified = amf
            .unprotect(
                &vector.protected,
                Direction::Uplink,
                NasConnection::ThreeGpp,
            )
            .unwrap();
        assert_eq!(verified.message, complete, "{name}");
        assert_eq!(verified.plain, vector.complete, "{name}");
        assert_eq!(verified.count, vector.count, "{name}");
        assert_eq!(
            verified.security_header_type,
            SecurityHeaderType::IntegrityProtected
        );
        let mut buffer = vector.protected.clone();
        let mut amf = context(&vector);
        let in_place =
            amf.unprotect_in_place(&mut buffer, Direction::Uplink, NasConnection::ThreeGpp);
        let in_place = in_place.unwrap();
        assert_eq!(in_place.message, verified.message, "{name}");
        assert_eq!(in_place.sent, verified.sent, "{name}");
        assert_eq!(in_place.plain, verified.plain[..], "{name}");
        assert_eq!(in_place.count, verified.count, "{name}");
        // What was sent is the plain message under the header
        let cleartext = Message::decode(&vector.protected[7..]).unwrap();
        match name.contains("cleartext") {
            true => assert_eq!((verified.sent, &cleartext), (None, &complete), "{name}"),
            false => assert_eq!(verified.sent, Some(cleartext), "{name}"),
        }
        let mut amf = context(&vector);
        let raw = (amf.unprotect_raw(
            &vector.protected,
            Direction::Uplink,
            NasConnection::ThreeGpp,
        ))
        .unwrap();
        assert_eq!(raw.message, vector.complete, "{name}");
        match name.contains("cleartext") {
            true => assert_eq!(raw.sent, None, "{name}"),
            false => assert_eq!(raw.sent.as_deref(), Some(&vector.protected[7..]), "{name}"),
        }
        seen += 1;
    }
    assert_eq!(seen, 12);
}

/// The container of a CONTROL PLANE SERVICE REQUEST has the non-cleartext
/// IEs of the message (§4.4.6 b) 2) ii), §9.11.3.33), which the vectors
/// have and the UE sends; a receiver also reads one that has the complete
/// message, as the other three initial messages have it, which these
/// octets are (the vectors written before, 128-NEA2 and 5G-EA0).
#[test]
fn a_control_plane_service_request_is_read_with_either_container() {
    let complete =
        Message::decode_owned(&hex::decode("7e004f01847b0002a1b21205").unwrap()).unwrap();
    for (nea, protected) in [
        (2, "7e017e3979c52d7e004f0171000c0884df8034e1d3205e9db40f"),
        (0, "7e01a052893f2d7e004f0171000c7e004f01847b0002a1b21205"),
    ] {
        let vector = Vector {
            name: "control-plane-service-request, the complete message in its container",
            kamf: KAmf::from_slice(&(0x40..0x60).collect::<Vec<u8>>()).unwrap(),
            nea: Algorithm::try_from(nea).unwrap(),
            count: NasCount::new(813).unwrap(),
            complete: complete.encode().unwrap(),
            protected: hex::decode(protected).unwrap(),
        };
        let verified = context(&vector).unprotect(
            &vector.protected,
            Direction::Uplink,
            NasConnection::ThreeGpp,
        );
        let verified = verified.unwrap_or_else(|error| panic!("{}: {error}", vector.name));
        assert_eq!(verified.message, complete, "{nea}");
        let raw = (context(&vector).unprotect_raw(
            &vector.protected,
            Direction::Uplink,
            NasConnection::ThreeGpp,
        ))
        .unwrap();
        assert_eq!(raw.message, vector.complete, "{nea}");
    }
}

/// What the cleartext IEs are: every other IE of the four messages goes in
/// the container, and an IE that is cleartext stays beside it.
#[test]
fn the_cleartext_ies_are_those_of_the_clause() {
    let kamf = KAmf::new(&[7; 32]);
    let context = || {
        let (nia, nea) = (Algorithm::Aes, Algorithm::Aes);
        SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap()
    };
    let sent = |complete: &Message| {
        let sent = context()
            .protect_initial(complete, NasConnection::ThreeGpp)
            .unwrap();
        let Message::SecurityProtected(_, sent) = Message::decode_owned(&sent).unwrap() else {
            panic!("{complete:?}");
        };
        let received = context().unprotect(
            &context()
                .protect_initial(complete, NasConnection::ThreeGpp)
                .unwrap(),
            Direction::Uplink,
            NasConnection::ThreeGpp,
        );
        assert_eq!(&received.unwrap().message, complete);
        *sent
    };
    // The REGISTRATION REQUEST with every optional IE of the fixtures: the
    // UE security capability, the additional GUTI and the like stay, and
    // the 5GMM capability, the requested NSSAI and the like do not
    let fixtures = include_str!("fixtures/nas-5gs.tsv");
    let fixture = |name: &str| {
        let line = fixtures
            .lines()
            .find(|line| line.split('\t').next() == Some(name));
        hex::decode(line.unwrap().split('\t').nth(1).unwrap()).unwrap()
    };
    let Message::Gmm(header, GmmMessage::RegistrationRequest(mut request)) =
        Message::decode_owned(&fixture("RegistrationRequest-optional")).unwrap()
    else {
        panic!()
    };
    request.nas_message_container = None;
    request.nid = Some(Nid::from_nid_value("000007ed9d5b").unwrap());
    let complete = Message::Gmm(header, GmmMessage::RegistrationRequest(request.clone()));
    let Message::Gmm(_, GmmMessage::RegistrationRequest(cleartext)) = sent(&complete) else {
        panic!()
    };
    assert_eq!(
        cleartext.fgs_registration_type,
        request.fgs_registration_type
    );
    assert_eq!(cleartext.ngksi, request.ngksi);
    assert_eq!(cleartext.fgs_mobile_identity, request.fgs_mobile_identity);
    assert_eq!(
        cleartext.ue_security_capability,
        request.ue_security_capability
    );
    assert_eq!(cleartext.additional_guti, request.additional_guti);
    assert_eq!(cleartext.nid, request.nid);
    assert!(request.ue_security_capability.is_some() && request.additional_guti.is_some());
    assert!(request.fgmm_capability.is_some() && cleartext.fgmm_capability.is_none());
    assert!(request.requested_nssai.is_some() && cleartext.requested_nssai.is_none());
    assert!(request.uplink_data_status.is_some() && cleartext.uplink_data_status.is_none());
    assert!(cleartext.nas_message_container.is_some());
    // Nothing else than the cleartext IEs and the container
    let mut only = RegistrationRequest::new(
        request.fgs_registration_type,
        request.ngksi,
        request.fgs_mobile_identity.clone(),
    );
    only.ue_security_capability = request.ue_security_capability.clone();
    only.additional_guti = request.additional_guti.clone();
    only.ue_status = request.ue_status.clone();
    only.eps_nas_message_container = request.eps_nas_message_container.clone();
    only.nid = request.nid.clone();
    only.nas_message_container = cleartext.nas_message_container.clone();
    assert_eq!(*cleartext, only);

    // An IE that the message table does not have is ciphered too
    let mut octets = fixture("ServiceRequest");
    octets.extend_from_slice(&[0x39, 0x01, 0xaa]);
    let complete = Message::decode(&octets).unwrap();
    let Message::Gmm(_, GmmMessage::ServiceRequest(cleartext)) = sent(&complete) else {
        panic!()
    };
    assert!(cleartext.unknown_ies.is_empty() && cleartext.nas_message_container.is_some());

    // A CONTROL PLANE SERVICE REQUEST with a CIoT small data container and
    // another IE has a container, and the small data in it
    let small = CiotSmallDataContainer::new(vec![0x05, 0xa1, 0xb2]);
    let request = ControlPlaneServiceRequest::new(
        ControlPlaneServiceType::new(0x01),
        KeySetIdentifier::new(0),
    )
    .with_ciot_small_data_container(small)
    .with_pdu_session_status(PduSessionStatus::from_sessions(&[PduSessionId(5)]).unwrap());
    let complete = Message::new_5gmm(request);
    let Message::Gmm(_, GmmMessage::ControlPlaneServiceRequest(cleartext)) = sent(&complete) else {
        panic!()
    };
    assert!(cleartext.ciot_small_data_container.is_none());
    assert!(cleartext.pdu_session_status.is_none() && cleartext.nas_message_container.is_some());
}

/// What is no initial NAS message, or is not one to protect, is refused and
/// uses no COUNT, and a container that is not the message is refused once
/// its code is verified.
#[test]
fn what_is_no_initial_message_is_refused() {
    let kamf = KAmf::new(&[7; 32]);
    let (nia, nea) = (Algorithm::Aes, Algorithm::Aes);
    let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
    let refused = |ue: &mut SecurityContext, octets: &[u8]| {
        let message = Message::decode(octets).unwrap();
        ue.protect_initial(&message, NasConnection::ThreeGpp)
            .unwrap_err()
            .to_string()
    };
    // A REGISTRATION COMPLETE, a 5GSM message, a message that has its container
    assert_eq!(
        refused(&mut ue, &[0x7e, 0x00, 0x43]),
        "cannot encode: expected a REGISTRATION REQUEST, a DEREGISTRATION REQUEST of the UE, a \
         SERVICE REQUEST or a CONTROL PLANE SERVICE REQUEST as the initial NAS message, found \
         RegistrationComplete"
    );
    assert_eq!(
        refused(&mut ue, &[0x2e, 0x05, 0x01, 0xd4]),
        "cannot encode: expected a plain 5GMM message as the initial NAS message"
    );
    let contained = hex::decode("7e004c010007f400421122334471000d7e004c010007f4004211223344");
    assert_eq!(
        refused(&mut ue, &contained.unwrap()),
        "cannot encode: expected an initial NAS message without a NAS message container: the \
         security context adds it"
    );
    assert_eq!(
        ue.nas_count(Direction::Uplink, NasConnection::ThreeGpp),
        Some(NasCount::ZERO)
    );

    // A SERVICE REQUEST whose container has a REGISTRATION REQUEST, ciphered
    // as a UE ciphers one with the same COUNT: the code is right, and the
    // message is refused
    let registration = hex::decode("7e004101000d0102f8390000000021436587f950022000").unwrap();
    let registration = Message::decode(&registration).unwrap();
    let mut other = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
    let contained = other
        .protect_initial(&registration, NasConnection::ThreeGpp)
        .unwrap();
    let Message::SecurityProtected(_, contained) = Message::decode(&contained).unwrap() else {
        panic!()
    };
    let Message::Gmm(_, GmmMessage::RegistrationRequest(contained)) = *contained else {
        panic!()
    };
    let value = contained.nas_message_container.unwrap().value;
    let service = ServiceRequest::new(
        KeySetIdentifier::new(0x00),
        ServiceType::new(1),
        MobileIdentity::new(hex::decode("f4004211223344").unwrap()),
    )
    .with_nas_message_container(MessageContainer::new(value));
    let integrity_protected = SecurityHeaderType::IntegrityProtected;
    let sent = (ue.protect(
        &Message::new_5gmm(service),
        integrity_protected,
        Direction::Uplink,
        NasConnection::ThreeGpp,
    ))
    .unwrap();
    let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
    let error = amf
        .unprotect(&sent, Direction::Uplink, NasConnection::ThreeGpp)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "the message is authentic, but it is refused: cannot decode: expected a ServiceRequest \
         in its NAS message container, found another message"
    );
    // Its COUNT is used, and the cleartext IEs are read without the context
    assert_eq!(
        amf.nas_count(Direction::Uplink, NasConnection::ThreeGpp),
        NasCount::new(1).ok()
    );
    let Message::SecurityProtected(_, cleartext) = Message::decode(&sent).unwrap() else {
        panic!()
    };
    assert!(matches!(
        *cleartext,
        Message::Gmm(_, GmmMessage::ServiceRequest(_))
    ));

    // In the other direction and under another header a container is what it is
    let downlink = Message::decode(&[0x7e, 0x00, 0x44, 0x03]).unwrap();
    let mut amf = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
    let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
    let sent = amf
        .protect(
            &downlink,
            integrity_protected,
            Direction::Downlink,
            NasConnection::ThreeGpp,
        )
        .unwrap();
    assert_eq!(
        ue.unprotect(&sent, Direction::Downlink, NasConnection::ThreeGpp)
            .unwrap()
            .sent,
        None
    );
}

/// The EPS counterpart is the CONTROL PLANE SERVICE REQUEST under "integrity
/// protected and partially ciphered" (TS 24.301 §4.4.5): the context ciphers
/// the value of its ESM message container, and gives it back deciphered.
#[test]
fn an_eps_control_plane_service_request_is_partially_ciphered() {
    let kasme = e::KAsme::new(&[9; 32]);
    let (eia, eea) = (Algorithm::Aes, Algorithm::Aes);
    let mut ue = e::SecurityContext::from_fresh_kasme(&kasme, eia, eea).unwrap();
    let mut mme = e::SecurityContext::from_fresh_kasme(&kasme, eia, eea).unwrap();

    // ESM DATA TRANSPORT of bearer 5 with two octets of user data
    let esm = hex::decode("5200eb0002a1b2").unwrap();
    let request = e::ControlPlaneServiceRequest::new(
        e::ControlPlaneServiceType::new(0),
        e::KeySetIdentifier::new(0),
    )
    .with_esm_message_container(e::EsmMessageContainer::new(esm.clone()));
    let request = e::Message::new_emm(request);
    let partially = e::SecurityHeaderType::IntegrityProtectedAndPartiallyCipheredNasMessage;
    let sent = ue
        .protect(&request, partially, oxirush_nas::Direction::Uplink)
        .unwrap();
    // The header and the cleartext IEs are read without the key, the value is not
    assert_eq!(sent[0], 0x57);
    assert!(!sent.windows(esm.len()).any(|window| window == esm));
    let verified = mme
        .unprotect(&sent, oxirush_nas::Direction::Uplink)
        .unwrap();
    assert_eq!(verified.message, request);
    assert_eq!(verified.plain, request.encode().unwrap());
    assert_eq!(verified.security_header_type, partially);
    let e::Message::Emm(_, e::EmmMessage::ControlPlaneServiceRequest(received)) = verified.message
    else {
        panic!()
    };
    let container = received.esm_message_container.unwrap();
    assert!(matches!(
        container.decode_as_esm_message().unwrap(),
        e::Message::Esm(_, e::EsmMessage::EsmDataTransport(_))
    ));
}
