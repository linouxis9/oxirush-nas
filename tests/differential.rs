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

//! What comparing the crate with another decoder of the same octets found:
//! each test is a message on which the two read a field differently, and
//! what the clause says of it. `tests/wireshark.rs` runs the comparison.

use oxirush_nas::nas_5gs::*;

fn message_5gs(octets: &str) -> Message<'static> {
    Message::decode_owned(&hex::decode(octets).unwrap()).unwrap()
}

/// TS 24.501 §9.11.3.1: bit 6 of octet 3 of the 5GMM capability is "N3
/// data", 0 "N3 data transfer supported" and 1 "N3 data transfer not
/// supported". `n3_data()` and the member `n3-data` are the bit as the figure
/// has it, as those of the 5GS network feature support (§9.11.3.5) are.
#[test]
fn n3_data_of_a_5gmm_capability_is_the_bit_of_the_figure() {
    // REGISTRATION REQUEST with a 5GMM capability of S1 mode, HO attach and LPP
    let request = "7e004101000d0102f8390000000021436587f9100107";
    let Message::Gmm(_, GmmMessage::RegistrationRequest(request)) = message_5gs(request) else {
        panic!("a REGISTRATION REQUEST")
    };
    let capability = request.fgmm_capability.unwrap();
    assert!(!capability.n3_data());
    let mut not_supported = capability.clone();
    not_supported.set_n3_data(true);
    assert_eq!(not_supported.value, [0x27]);
    assert!(not_supported.n3_data());
    not_supported.set_n3_data(false);
    assert_eq!(not_supported.value, [0x07]);
}

#[cfg(feature = "tree")]
#[test]
fn a_tree_names_the_n3_data_bit_as_the_figure_does() {
    for (octets, bit) in [
        ("7e004101000d0102f8390000000021436587f9100107", false),
        ("7e004101000d0102f8390000000021436587f9100127", true),
    ] {
        let tree = message_5gs(octets).to_tree();
        let flags = &tree["5gmm-capability"];
        assert_eq!(flags["n3-data"], oxirush_nas::tree!(bit), "{octets}");
        assert!(flags.get("n3-data-not-supported").is_none(), "{octets}");
    }
    // The N1 UE network capability of EPS (TS 24.301 §9.9.3.57), bit 2
    use oxirush_nas::nas_eps::*;
    for (value, bit) in [(0x00, false), (0x02, true)] {
        let capability = N1UeNetworkCapability::new(vec![value]);
        assert_eq!(capability.n3_data(), bit);
        let tree = serde_json::to_value(&capability).unwrap();
        assert_eq!(tree["n3-data"], serde_json::json!(bit), "{tree}");
        assert!(tree.get("n3-data-not-supported").is_none(), "{tree}");
    }
}

/// TS 24.501 §9.11.3.40, Table 9.11.3.40.1: payload container type 8 is
/// "CIoT user data container". A tree prints the names of the crate in
/// lower case with hyphens, and an acronym such as CIoT is one word.
#[cfg(feature = "tree")]
#[test]
fn a_ciot_user_data_container_is_named_as_one_word() {
    // CONTROL PLANE SERVICE REQUEST with a CIoT user data container
    let request = "7e004f01887b00144500001400000000400100000a0000010a0000021201";
    let tree = message_5gs(request).to_tree();
    assert_eq!(tree["payload-container-type"], oxirush_nas::tree!("ciot"));
    let edited = message_5gs(request).with_tree(tree).unwrap();
    assert_eq!(edited, message_5gs(request));
}
