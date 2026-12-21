/*
   OxiRush
   Copyright 2026 Valentin D'Emmanuele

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

#![no_main]
//! Whatever the octets, `decode_owned` gives what `decode` then
//! `into_owned` gives: the same message, which encodes to the octets, has
//! the same tree and prints the same, or the same error; and so
//! `decode_owned_with` for `decode_with`.

use libfuzzer_sys::fuzz_target;
use oxirush_nas::nas_5gs::{Message, OwnedMessage};
use oxirush_nas::{DecodeOptions, Direction};

fuzz_target!(|octets: &[u8]| {
    let borrowed = Message::decode(octets);
    let owned = OwnedMessage::decode_owned(octets);
    match (&borrowed, &owned) {
        (Ok(borrowed), Ok(owned)) => {
            let made: OwnedMessage = borrowed.clone().into_owned();
            assert_eq!(&made, owned, "decode_owned and decode then into_owned");
            assert_eq!(borrowed, owned);
            assert_eq!(
                owned.encode().as_deref(),
                Ok(octets),
                "decode_owned encodes"
            );
            assert_eq!(made.encode().as_deref(), Ok(octets), "into_owned encodes");
            assert_eq!(borrowed.to_tree(), owned.to_tree(), "tree");
            assert_eq!(format!("{borrowed:?}"), format!("{owned:?}"), "debug");
            assert_eq!(borrowed.to_string(), owned.to_string(), "display");
        }
        (Err(borrowed), Err(owned)) => assert_eq!(format!("{borrowed:?}"), format!("{owned:?}")),
        _ => panic!(
            "decode {:?} and decode_owned {:?} disagree",
            borrowed.as_ref().map(|_| ()),
            owned.as_ref().map(|_| ())
        ),
    }
    // With options, as a receiver of either direction reads
    for direction in [Direction::Uplink, Direction::Downlink] {
        let options = DecodeOptions::STRICT
            .with_direction(direction)
            .with_out_of_sequence();
        let borrowed = Message::decode_with(octets, options).map(Message::into_owned);
        let owned = OwnedMessage::decode_owned_with(octets, options);
        assert_eq!(
            format!("{borrowed:?}"),
            format!("{owned:?}"),
            "{direction:?}"
        );
    }
});
