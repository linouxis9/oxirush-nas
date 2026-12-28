//! Any message that decodes, changed: a receiver reads the IEs that the message has, and no
//! other, and a message in which `check()` finds no error encodes.

use crate::common::message_tree::{Scope, TreeMessage};
use crate::prelude::*;
use crate::{Encode, Severity, common::Validate, nas_5gs, nas_eps};

/// Numbers that look random, the same in each run (xorshift64*).
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % limit
    }
}

/// The IEs of the table that a message has: the name and the octets of each.
fn ies<M: TreeMessage>(message: &M) -> Vec<(&'static str, String)> {
    let mut ies = Vec::new();
    message.ies(Scope::NONE, &mut |field| {
        ies.push((field.printed, field.octets.hex()));
    });
    ies
}

/// An optional IE of a message: its name, its value, and the whole IE as it is written.
struct Ie {
    name: &'static str,
    value: Vec<u8>,
    written: Vec<u8>,
}

/// The octets of a message with its mandatory IEs alone, and its optional IEs.
fn parts<M: TreeMessage + Encode>(message: &M) -> (Vec<u8>, Vec<Ie>) {
    let (mut optional, mut all) = (Vec::new(), Vec::new());
    message.ies(Scope::NONE, &mut |field| {
        if field.optional {
            optional.push((field.printed, hex::decode(field.octets.hex()).unwrap()));
        }
    });
    let mut bare = message.clone();
    for (name, _) in &optional {
        bare.slot(name).unwrap().clear();
    }
    let start = bare.encode().unwrap();
    for (name, value) in optional {
        let mut one = bare.clone();
        one.slot(name).unwrap().set_octets(&value);
        let written = one.encode().unwrap().split_off(start.len());
        all.push(Ie {
            name,
            value,
            written,
        });
    }
    (start, all)
}

/// Checks the messages that start as those of `fixtures`, `rounds` for each.
fn check<M: TreeMessage + Encode>(
    fixtures: &str,
    rounds: usize,
    decode: impl Fn(&[u8]) -> crate::Result<M>,
) {
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    let (mut edited, mut left_out) = (0, 0);
    for line in fixtures.lines().filter(|line| !line.starts_with('#')) {
        let (name, octets) = line.split_once('\t').unwrap();
        let Ok(message) = decode(&hex::decode(octets).unwrap()) else {
            continue;
        };
        if message.any_body().is_none() {
            continue;
        }
        let (start, optional) = parts(&message);
        if optional.is_empty() {
            continue;
        }
        for _ in 0..rounds {
            // IEs of the table in any order, whole, without their value or cut short, and
            // IEs that the table does not have
            let mut octets = start.clone();
            for _ in 0..numbers.below(7) {
                let ie = &optional[numbers.below(optional.len())];
                match numbers.below(8) {
                    0 => octets.extend([ie.written[0], 0]),
                    1 => octets.extend(&ie.written[..ie.written.len() - 1]),
                    2 => octets.extend([0x6f, 1, 5]),
                    3 => octets.extend([0x4f, 5, 1]),
                    _ => octets.extend(&ie.written),
                }
            }
            let Ok(mut message) = decode(&octets) else {
                continue;
            };
            let context = || format!("{name}: {}", hex::encode(&octets));
            assert_eq!(message.encode().unwrap(), octets, "{}", context());
            assert_eq!(message.encoded_len(), octets.len(), "{}", context());
            for _ in 0..3 {
                let ie = &optional[numbers.below(optional.len())];
                let slot = message.slot(ie.name).unwrap();
                match numbers.below(2) {
                    0 => slot.clear(),
                    _ => slot.set_octets(&ie.value),
                }
                let written = message.encode().unwrap();
                let context = || format!("{}, then {}", context(), hex::encode(&written));
                assert_eq!(message.encoded_len(), written.len(), "{}", context());
                let read = decode(&written).unwrap();
                assert_eq!(ies(&read), ies(&message), "{}", context());
                // The tree writes a message that reads the same
                let tree = crate::common::message_tree::tree(&message, Scope::NONE);
                let again = crate::common::message_tree::tree(&read, Scope::NONE);
                assert_eq!(tree["unknown-ies"], again["unknown-ies"], "{}", context());
                edited += 1;
                left_out += usize::from(
                    message.any_body().unwrap().unknown_ies().len()
                        > read.any_body().unwrap().unknown_ies().len(),
                );
            }
        }
    }
    // The rounds have each case
    assert!(edited > 1_000 && left_out > 10, "{edited}, {left_out}");
}

#[test]
fn a_receiver_reads_the_ies_of_an_edited_message() {
    check(
        include_str!("../tests/fixtures/nas-5gs.tsv"),
        200,
        nas_5gs::OwnedMessage::decode_owned,
    );
    check(
        include_str!("../tests/fixtures/nas-eps.tsv"),
        200,
        nas_eps::OwnedMessage::decode_owned,
    );
}

/// Checks that a message of `fixtures` whose IEs have any octets encodes where `check()`
/// has no error.
fn validated<M: TreeMessage + Encode + Validate>(
    fixtures: &str,
    decode: impl Fn(&[u8]) -> crate::Result<M>,
) {
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    let (mut sound, mut refused) = (0, 0);
    for line in fixtures.lines().filter(|line| !line.starts_with('#')) {
        let (fixture, octets) = line.split_once('\t').unwrap();
        let Ok(message) = decode(&hex::decode(octets).unwrap()) else {
            continue;
        };
        let mut sizes = Vec::new();
        message.ies(Scope::NONE, &mut |field| {
            sizes.push((field.printed, field.octets.size()));
        });
        for (name, size) in sizes {
            for length in [0, 1, 2, 3, 6, 40, 255, 256, 65_535, 65_536] {
                // A value that is a number has the octets of its type
                if size <= 2 && length != size {
                    continue;
                }
                let mut message = message.clone();
                let octets: Vec<u8> = (0..length).map(|_| numbers.below(256) as u8).collect();
                message.slot(name).unwrap().set_octets(&octets);
                let error = |finding: &crate::ValidationError| finding.severity == Severity::Error;
                let valid = !message.check().iter().any(error);
                let encodes = message.encode().is_ok();
                assert!(encodes || !valid, "{fixture}: {name} of {length} octets");
                sound += usize::from(valid);
                refused += usize::from(!encodes);
            }
        }
    }
    assert!(sound > 100 && refused > 100, "{sound}, {refused}");
}

#[test]
fn a_message_without_an_error_encodes() {
    validated(
        include_str!("../tests/fixtures/nas-5gs.tsv"),
        nas_5gs::OwnedMessage::decode_owned,
    );
    validated(
        include_str!("../tests/fixtures/nas-eps.tsv"),
        nas_eps::OwnedMessage::decode_owned,
    );
}
