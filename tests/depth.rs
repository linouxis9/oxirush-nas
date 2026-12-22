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

//! The deepest message that `decode` takes: containers that carry one another, up to the
//! 65,535 octets of the outermost. What a program does with a received message runs on a
//! thread with a small stack.

use oxirush_nas::{Validate, nas_5gs, nas_eps};

/// The stack of a thread that has little.
const STACK: usize = 512 * 1024;

/// The most octets of a container.
const LARGEST: usize = 65_535;

/// `message`, carried again and again by a container that starts with `header`, as deep as
/// the length of a container allows.
fn nested(header: &[u8], message: &[u8]) -> Vec<u8> {
    // The containers from the innermost to the outermost: each starts before the one that it
    // carries, so that the octets are written backwards.
    let mut backwards: Vec<u8> = message.iter().rev().copied().collect();
    while backwards.len() <= LARGEST {
        let length = (backwards.len() as u16).to_be_bytes();
        backwards.extend(length.iter().rev());
        backwards.extend(header.iter().rev());
    }
    backwards.reverse();
    backwards
}

/// Runs `work` on a thread with a small stack. A stack that overflows ends the process.
fn on_a_small_stack(work: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new().stack_size(STACK).spawn(work);
    thread.unwrap().join().unwrap();
}

/// What a program does with the message `$octets` that it received.
macro_rules! use_message {
    ($system:ident, $octets:expr) => {{
        use $system::{Message, OwnedMessage};
        let octets: Vec<u8> = $octets;
        on_a_small_stack(move || {
            let received = Message::decode(&octets);
            for direction in [
                oxirush_nas::Direction::Uplink,
                oxirush_nas::Direction::Downlink,
            ] {
                let _ = Message::answer_to(&octets, &received, direction);
            }
            let message = received.unwrap();
            assert!(!message.to_string().is_empty());
            assert!(!format!("{message:?}").is_empty());
            assert!(!format!("{message:#?}").is_empty());
            let _ = message.validate();
            let _ = (message.unknown_ies().len(), message.innermost());
            assert_eq!(message.encode().unwrap(), octets);
            let copy = message.clone();
            assert!(copy == message);
            let owned: OwnedMessage = copy.into_owned();
            assert!(owned == OwnedMessage::decode_owned(&octets).unwrap());
            drop(owned);
            #[cfg(feature = "tree")]
            {
                let tree = message.to_tree();
                assert!(!tree.to_string().is_empty());
                assert_eq!(
                    Message::from_tree(tree.clone()).unwrap().encode().unwrap(),
                    octets
                );
                assert_eq!(message.with_tree(tree).unwrap().encode().unwrap(), octets);
                assert!(!message.select("/nas/message-type").unwrap().is_empty());
                assert!(message.means_the_same(&message));
                let text = serde_json::to_string(&message).unwrap();
                assert!(serde_json::from_str::<OwnedMessage>(&text).unwrap() == message);
            }
        });
    }};
}

/// The 5GS containers that carry a 5GS message.
#[test]
fn a_5gs_message_nested_as_deep_as_it_goes_is_used_on_a_small_stack() {
    let complete = [0x7e, 0x00, 0x43];
    // DL NAS TRANSPORT, the payload container of N1 SM information
    use_message!(nas_5gs, nested(&[0x7e, 0x00, 0x68, 0x01], &complete));
    // SECURITY MODE COMPLETE, plain and integrity protected, the NAS message container
    use_message!(nas_5gs, nested(&[0x7e, 0x00, 0x5e, 0x71], &complete));
    let protected = [0x7e, 0x01, 0, 0, 0, 0, 0, 0x7e, 0x00, 0x5e, 0x71];
    use_message!(nas_5gs, nested(&protected, &complete));
    // SERVICE REQUEST: ngKSI and service type, the 5G-S-TMSI, the NAS message container
    let service = [
        0x7e, 0x00, 0x4c, 0x07, 0x00, 0x07, 0xf4, 0, 0, 0, 0, 0, 1, 0x71,
    ];
    use_message!(nas_5gs, nested(&service, &complete));
}

/// The containers of EPS messages, and the EPS message of a REGISTRATION REQUEST.
#[test]
fn an_eps_message_nested_as_deep_as_it_goes_is_used_on_a_small_stack() {
    // ATTACH COMPLETE, the ESM message container
    use_message!(nas_eps, nested(&[0x07, 0x43], &[0x07, 0x46]));
    // SECURITY MODE COMPLETE, the replayed NAS message container
    use_message!(nas_eps, nested(&[0x07, 0x5e, 0x79], &[0x07, 0x46]));
    // ATTACH REQUEST, as a peer nests it: its ESM message container has a PDN CONNECTIVITY
    // REQUEST
    let attach = hex::decode("07410108298039000000001002e0e000040201d031").unwrap();
    let mut complete = vec![0x07, 0x5e, 0x79, 0x00, attach.len() as u8];
    complete.extend(&attach);
    use_message!(nas_eps, complete);
    // REGISTRATION REQUEST with its EPS NAS message container, in the NAS message container
    // of a SECURITY MODE COMPLETE
    let mut request =
        hex::decode("7e004179000d0102f8390000000000000010022e08a020000000000000").unwrap();
    request.extend([0x70, 0x00, attach.len() as u8 + 6, 0x17, 0, 0, 0, 0, 0]);
    request.extend(&attach);
    let mut complete = vec![0x7e, 0x00, 0x5e, 0x71, 0x00, request.len() as u8];
    complete.extend(&request);
    use_message!(nas_5gs, complete);
}

/// A payload container shows a 5GSM message alone, and a NAS message container of a message
/// that a container carries shows its length.
#[test]
fn the_text_of_a_message_goes_two_messages_deep() {
    let payload = |octets: &[u8]| nas_5gs::PayloadContainer::new(octets.to_vec()).to_string();
    assert_eq!(
        payload(&[0x2e, 5, 1, 0xd4]),
        "5GSM (PSI=5, PTI=1) PduSessionReleaseComplete"
    );
    assert_eq!(payload(&[0x7e, 0x00, 0x43]), "hidden (3 octets)");
    let octets = [
        0x7e, 0x00, 0x5e, 0x71, 0, 9, 0x7e, 0x00, 0x5e, 0x71, 0, 3, 0x7e, 0x00, 0x43,
    ];
    let message = nas_5gs::Message::decode(&octets).unwrap();
    assert_eq!(
        message.to_string(),
        "5GMM SecurityModeComplete (nas-message-container: 5GMM SecurityModeComplete \
         (nas-message-container: hidden (3 octets)))"
    );
}
