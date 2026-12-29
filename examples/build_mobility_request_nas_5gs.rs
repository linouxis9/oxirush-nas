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

//! Build a mobility registration update Registration Request from scratch.
//!
//! Shows how to construct a GUTI, build the request with the UE security
//! capability, check it with `check()`, encode it, and verify the round
//! trip. The EPS counterpart is a Tracking Area Update Request.
use oxirush_nas::identity::{Algorithm, Guami, Guti5g, Plmn};
use oxirush_nas::nas_5gs::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Build a 5G-GUTI
    let plmn = Plmn::new("208", "93")?; // 2-digit MNC (93)
    let guti = Guti5g::new(Guami::new(plmn, 0x02, 0x0040, 0x00)?, 0xCAFEBABE);

    // Mobility registration updating with ngKSI 0, 5G-EA0 to 2 and 5G-IA0 to 2
    let registration_type = RegistrationTypeValue::MobilityRegistrationUpdating;
    let ngksi = KeySetIdentifierValue::Native(0);
    let algorithms = [Algorithm::Null, Algorithm::Snow3g, Algorithm::Aes];
    let capability = UeSecurityCapability::from_algorithms(&algorithms, &algorithms);
    let request = RegistrationRequest::new(registration_type, ngksi, guti)
        .with_ue_security_capability(capability);
    let msg = Message::new_5gmm(request);

    // Check it against the rules of a sender
    assert!(msg.check().is_empty(), "{:?}", msg.check());

    // Encode to wire format
    let wire_bytes = msg.encode()?;
    println!(
        "RegistrationRequest ({} bytes): {}",
        wire_bytes.len(),
        hex::encode(&wire_bytes)
    );

    // Display in Wireshark-style format
    println!("\n{msg}");

    // Verify round-trip
    let decoded = Message::decode(&wire_bytes)?;
    let re_encoded = decoded.encode()?;
    assert_eq!(wire_bytes, re_encoded, "round-trip mismatch!");
    println!("Round-trip: OK");

    Ok(())
}
