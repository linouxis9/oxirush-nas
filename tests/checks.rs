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

//! What a message is checked for: the findings of `validate()` in each system,
//! the IEs that a receiver takes or ignores, the contents of payload
//! containers, and the words of `Display`.

#[path = "checks/display.rs"]
mod display;
#[path = "checks/eps_validation.rs"]
mod eps_validation;
#[path = "checks/fgs_validation.rs"]
mod fgs_validation;
#[path = "checks/payload.rs"]
mod payload;

/// TS 23.003 §§9.1.1 and 9A. A network identifier has at most 63 encoded
/// octets, independently of the 100-octet limit for the full name.
#[test]
fn sender_checks_apn_and_dnn_without_losing_received_labels() {
    use oxirush_nas::{Validate, nas_5gs as f, nas_eps as e};
    let short = "a".repeat(62);
    let long = "a".repeat(63);
    for (name, valid) in [
        ("ims", true),
        ("internet.mnc093.mcc208.gprs", true),
        (&short, true),
        (&long, false),
        (&format!("{short}.mnc093.mcc208.gprs"), true),
        (&format!("{long}.mnc093.mcc208.gprs"), false),
        ("ims.operator.example.gprs", true),
        ("mnc093.mcc208.gprs", false),
        ("bad_label", false),
        ("-bad", false),
        ("bad-", false),
        ("RaC1.example", false),
        ("lac1", false),
        ("rnc", false),
        ("sgsn.example", false),
        ("ims.gprs", false),
        ("ims.gprs.mnc093.mcc208.gprs", false),
    ] {
        let mut labels = Vec::new();
        for label in name.split('.') {
            labels.push(label.len() as u8);
            labels.extend_from_slice(label.as_bytes());
        }
        let dnn = f::Dnn::new(labels.as_slice());
        let apn = e::AccessPointName::new(labels.as_slice());
        assert_eq!(dnn.is_well_formed(), valid, "{name}");
        assert_eq!(apn.is_well_formed(), valid, "{name}");
        assert_eq!(f::Dnn::from_string(name).is_ok(), valid, "{name}");
        assert_eq!(
            e::AccessPointName::from_string(name).is_ok(),
            valid,
            "{name}"
        );

        let payload = f::MultiplePayloadContainer::new(vec![f::MultiplePayloadEntry::new(
            f::PayloadContainerType::from_kind(f::PayloadContainerKind::N1SmInformation).unwrap(),
            vec![
                f::MultiplePayloadOptionalIe::PduSessionId(f::PduSessionIdentity2::new(1)),
                f::MultiplePayloadOptionalIe::RequestType(f::RequestType::new(1)),
                f::MultiplePayloadOptionalIe::Dnn(dnn.into_owned()),
            ],
            vec![0x2e, 1, 1, 0xc1, 0xff, 0xff],
        )]);
        let transport = f::UlNasTransport::new(
            f::PayloadContainerType::from_kind(f::PayloadContainerKind::MultiplePayloads).unwrap(),
            f::PayloadContainer::from_multiple_payload_container(&payload).unwrap(),
        );
        assert_eq!(
            !transport
                .validate()
                .iter()
                .any(|e| e.field == "payload_container"),
            valid,
            "{name}"
        );
        assert_eq!(
            transport
                .payload_container
                .decode_as_multiple_payload_container()
                .unwrap(),
            payload
        );

        let mut uplink = hex::decode("7e00670100062e0101c1ffff12018125").unwrap();
        uplink.push(labels.len() as u8);
        uplink.extend_from_slice(&labels);
        let received = f::Message::decode(&uplink).unwrap();
        assert_eq!(received.encode().unwrap(), uplink);
        assert!(received.unknown_ies().is_empty());
        let issues = received.validate();
        let problem = issues.iter().find(|e| e.field == "dnn");
        assert_eq!(problem.is_none(), valid, "{name}");
        if name == long {
            assert!(problem.unwrap().message.contains("63 encoded octets"));
            let fault = f::Dnn::from_string(name).unwrap_err().fault;
            let oxirush_nas::ValueFault::NetworkName(reason) = fault else {
                panic!("expected the violated network name rule");
            };
            assert_eq!(problem.unwrap().message, reason);
            assert_eq!(
                e::AccessPointName::from_string(name).unwrap_err().fault,
                fault
            );
        }
        if name == "bad_label" {
            assert!(problem.unwrap().message.contains("ASCII"));
        }

        let mut request = hex::decode("0201d01128").unwrap();
        request.push(labels.len() as u8);
        request.extend_from_slice(&labels);
        let received = e::Message::decode(&request).unwrap();
        assert_eq!(received.encode().unwrap(), request);
        assert!(received.unknown_ies().is_empty());
        assert_eq!(
            !received
                .validate()
                .iter()
                .any(|e| e.field == "access_point_name"),
            valid,
            "{name}"
        );
    }
}

/// TS 23.003 §§19.4.2.3 and 28.6 reserve zero and the code immediately
/// below the all-ones value. A range must not contain either code.
#[test]
fn assigned_tracking_areas_exclude_reserved_codes_in_both_systems() {
    use oxirush_nas::{
        Validate,
        identity::{Plmn, Tai5gs, TaiEps},
        nas_5gs as f, nas_eps as e,
    };
    let plmn = Plmn::new("208", "93").unwrap();
    for (code, valid) in [
        (0, false),
        (1, true),
        (0xff_fffd, true),
        (0xff_fffe, false),
        (0xff_ffff, true),
    ] {
        assert_eq!(
            f::TrackingAreaIdentityList::from_plmn_tacs(&plmn, &[code]).is_ok(),
            valid
        );
        let identity = Tai5gs::new(plmn, code).unwrap();
        assert_eq!(
            f::TrackingAreaIdentityList::from_tais(&[identity]).is_ok(),
            valid
        );
        assert_eq!(
            f::ServiceAreaList::from_different_plmns(
                f::ServiceAreaListAllowedType::Allowed,
                &[identity]
            )
            .is_ok(),
            valid
        );
        for kind in [0x00, 0x20, 0x40] {
            let mut wire = hex::decode("7e004201015407").unwrap();
            wire.push(kind);
            wire.extend_from_slice(&identity.to_nas_octets());
            let service = f::ServiceAreaList::new(&wire[7..]);
            assert!(service.receiver_syntax_is_valid());
            assert_eq!(service.is_well_formed(), valid);
            let received = f::Message::decode(&wire).unwrap();
            assert!(received.unknown_ies().is_empty());
            assert_eq!(received.encode().unwrap(), wire);
            assert_eq!(
                !received.validate().iter().any(|e| e.field == "tai_list"),
                valid
            );
        }
    }
    for (code, valid) in [
        (0, false),
        (1, true),
        (0xfffd, true),
        (0xfffe, false),
        (0xffff, true),
    ] {
        assert_eq!(
            e::TrackingAreaIdentityList::from_plmn_tacs(&plmn, &[code]).is_ok(),
            valid
        );
        let identity = TaiEps::new(plmn, code);
        assert_eq!(
            e::TrackingAreaIdentityList::from_tais(&[identity]).is_ok(),
            valid
        );
        for kind in [0x00, 0x20, 0x40] {
            let mut wire = hex::decode("0749015406").unwrap();
            wire.push(kind);
            wire.extend_from_slice(&identity.to_nas_octets());
            let received = e::Message::decode(&wire).unwrap();
            assert!(received.unknown_ies().is_empty());
            assert_eq!(received.encode().unwrap(), wire);
            assert_eq!(
                !received.validate().iter().any(|e| e.field == "tai_list"),
                valid
            );
        }
    }
    for (first, count, valid) in [
        (0xfd, 1, true),
        (0xfd, 2, false),
        (0xfd, 3, false),
        (0xff, 1, true),
        (0xff, 2, false),
    ] {
        assert_eq!(
            e::TrackingAreaIdentityList::from_consecutive_tacs(&plmn, 0xff00 | first, count)
                .is_ok(),
            valid
        );
        assert_eq!(
            f::TrackingAreaIdentityList::from_consecutive_tacs(
                &plmn,
                0xff_ff00 | u32::from(first),
                count
            )
            .is_ok(),
            valid
        );
        let header = 0x20 | (count as u8 - 1);
        let mut raw = vec![header, 0x02, 0xf8, 0x39, 0xff, first as u8];
        let eps = e::TrackingAreaIdentityList::new(raw.as_slice());
        assert!(eps.receiver_syntax_is_valid());
        assert_eq!(eps.is_well_formed(), valid);
        raw.insert(4, 0xff);
        let fgs = f::TrackingAreaIdentityList::new(raw.as_slice());
        assert!(fgs.receiver_syntax_is_valid());
        assert_eq!(fgs.is_well_formed(), valid);
        assert_eq!(f::ServiceAreaList::new(raw).is_well_formed(), valid);
    }
}
