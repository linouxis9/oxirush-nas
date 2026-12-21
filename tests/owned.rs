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

//! A message decoded to keep (`decode_owned`) is the message decoded (`decode`) then made
//! owned (`into_owned`): on each message of the fixtures of the two systems, and on each
//! of their truncations, on which the two decoders give one message or one error.

/// The octets of each message of a fixtures file.
fn fixtures(table: &str) -> Vec<Vec<u8>> {
    (table.lines())
        .filter(|line| !line.starts_with('#'))
        .map(|line| hex::decode(line.split('\t').nth(1).unwrap()).expect("hex"))
        .collect()
}

macro_rules! agree {
    ($system:ident, $octets:expr) => {{
        use oxirush_nas::$system::{Message, OwnedMessage};
        let octets: &[u8] = $octets;
        match (Message::decode(octets), OwnedMessage::decode_owned(octets)) {
            (Ok(borrowed), Ok(owned)) => {
                let kept: OwnedMessage = borrowed.clone().into_owned();
                assert_eq!(kept, owned, "{}", hex::encode(octets));
                assert_eq!(borrowed, owned, "{}", hex::encode(octets));
                assert_eq!(owned.encode().unwrap(), octets);
            }
            (Err(borrowed), Err(owned)) => {
                assert_eq!(format!("{borrowed:?}"), format!("{owned:?}"))
            }
            (borrowed, owned) => panic!(
                "decode {:?} and decode_owned {:?} of {}",
                borrowed.map(|_| ()),
                owned.map(|_| ()),
                hex::encode(octets)
            ),
        }
    }};
}

#[test]
fn a_5gs_message_decoded_to_keep_is_the_message_decoded_then_made_owned() {
    let messages = fixtures(include_str!("fixtures/nas-5gs.tsv"));
    assert!(messages.len() > 100);
    for octets in &messages {
        for end in 0..=octets.len() {
            agree!(nas_5gs, &octets[..end]);
        }
    }
}

#[test]
fn an_eps_message_decoded_to_keep_is_the_message_decoded_then_made_owned() {
    let messages = fixtures(include_str!("fixtures/nas-eps.tsv"));
    assert!(messages.len() > 90);
    for octets in &messages {
        for end in 0..=octets.len() {
            agree!(nas_eps, &octets[..end]);
        }
    }
}

/// A message decoded with options, as a receiver of its direction reads it, is kept as
/// `decode_with` then `into_owned` reads it, on each message of the fixtures and each of
/// its truncations.
#[test]
fn a_message_decoded_with_options_to_keep_is_the_one_decoded_with_them() {
    use oxirush_nas::{DecodeOptions, Direction};
    macro_rules! agree_with {
        ($system:ident, $fixtures:literal) => {
            for octets in fixtures(include_str!($fixtures)) {
                for end in 0..=octets.len() {
                    for direction in [Direction::Uplink, Direction::Downlink] {
                        let options = DecodeOptions::STRICT
                            .with_direction(direction)
                            .with_out_of_sequence();
                        let borrowed = nas::$system::Message::decode_with(&octets[..end], options);
                        let owned =
                            nas::$system::OwnedMessage::decode_owned_with(&octets[..end], options);
                        assert_eq!(borrowed.map(|message| message.into_owned()), owned);
                    }
                }
            }
        };
    }
    use oxirush_nas as nas;
    agree_with!(nas_5gs, "fixtures/nas-5gs.tsv");
    agree_with!(nas_eps, "fixtures/nas-eps.tsv");
}

/// The payload of an EMM TRANSPORT is borrowed too, and `into_owned` copies it.
#[test]
fn an_emm_transport_borrows_its_payload() {
    use oxirush_nas::nas_eps::{Message, OwnedMessage};
    let octets = hex::decode("b701020304050506").unwrap();
    let message = Message::decode(&octets).unwrap();
    let Message::EmmTransport(transport) = &message else {
        panic!("{message:?}")
    };
    let payload = transport.protected_payload.as_ref().unwrap();
    assert!(payload.is_borrowed());
    assert_eq!(payload, &[5, 6]);
    let kept: OwnedMessage = message.into_owned();
    let Message::EmmTransport(transport) = &kept else {
        panic!("{kept:?}")
    };
    assert!(!transport.protected_payload.as_ref().unwrap().is_borrowed());
    assert_eq!(kept.encode().unwrap(), octets);
}

/// A message to keep borrows nothing: it is `Send + 'static`, and it outlives the
/// octets that it was decoded from.
#[test]
fn an_owned_message_outlives_its_octets() {
    fn keep<T: Send + 'static>(value: T) -> T {
        value
    }
    let kept = {
        let octets = hex::decode("7e00670100062e0501c1ffff120581250908696e7465726e6574").unwrap();
        let message = oxirush_nas::nas_5gs::Message::decode(&octets).unwrap();
        keep(message.into_owned())
    };
    assert_eq!(
        hex::encode(kept.encode().unwrap()),
        "7e00670100062e0501c1ffff120581250908696e7465726e6574"
    );
}

/// A boxed message is kept in its box, with `IntoOwned` in scope.
#[test]
fn a_boxed_message_is_kept_in_its_box() {
    use oxirush_nas::IntoOwned;
    use oxirush_nas::nas_5gs::{GmmMessage, Message, OwnedUlNasTransport};
    let kept: Box<OwnedUlNasTransport> = {
        let octets = hex::decode("7e00670100062e0501c1ffff120581250908696e7465726e6574").unwrap();
        let message = Message::decode(&octets).unwrap();
        let Message::Gmm(_, GmmMessage::UlNasTransport(transport)) = &message else {
            panic!("{message:?}")
        };
        transport.clone().into_owned()
    };
    assert_eq!(kept.dnn.unwrap().value, *b"\x08internet");
}
