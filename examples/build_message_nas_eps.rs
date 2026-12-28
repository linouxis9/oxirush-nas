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

//! Build an EPS NAS Attach Reject from scratch and encode it to wire format.

use oxirush_nas::nas_eps::{AttachReject, EmmCauseValue, Message};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Build an AttachReject with cause "Illegal UE"
    let reject = AttachReject::new(EmmCauseValue::IllegalUe);
    let msg = Message::new_emm(reject);

    // Encode it to wire format
    let wire_bytes = msg.encode()?;
    println!(
        "AttachReject ({} bytes): {}",
        wire_bytes.len(),
        hex::encode(&wire_bytes)
    );

    // Verify we can decode it back
    let decoded = Message::decode(&wire_bytes)?;
    println!("Decoded: {decoded}");

    Ok(())
}
