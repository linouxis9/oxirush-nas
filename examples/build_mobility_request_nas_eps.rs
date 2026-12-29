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

//! Build a Tracking Area Update Request from scratch.
//!
//! Shows how to construct a GUTI, build the request with the UE network
//! capability, check it with `check()`, encode it, and verify the round
//! trip. The 5GS counterpart is a mobility registration update Registration
//! Request.
use oxirush_nas::identity::{Algorithm, Gummei, GutiEps, Plmn};
use oxirush_nas::nas_eps::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Build an EPS GUTI with the same PLMN and TMSI as the 5GS counterpart.
    let plmn = Plmn::new("208", "93")?;
    let guti = GutiEps::new(Gummei::new(plmn, 0x0040, 0), 0xcafe_babe);

    // TA updating with KSI 0; a non-periodic update carries the UE network
    // capability, and every update carries the old GUTI type.
    let key_set = KeySetIdentifierValue::Native(0);
    let algorithms = [Algorithm::Null, Algorithm::Snow3g, Algorithm::Aes];
    let capability = UeNetworkCapability::from_algorithms(&algorithms, &algorithms);
    let request = TrackingAreaUpdateRequest::new(UpdateType::TaUpdating, key_set, guti)
        .with_ue_network_capability(capability)
        .with_old_guti_type(GutiType::from_mapped(false));
    let msg = Message::new_emm(request);

    // Check it against the rules of a sender
    assert!(msg.check().is_empty(), "{:?}", msg.check());

    // Encode to wire format
    let wire_bytes = msg.encode()?;
    println!(
        "TrackingAreaUpdateRequest ({} bytes): {}",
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
