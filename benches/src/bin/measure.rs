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

//! `measure WORKLOAD INPUT ROUNDS` runs an operation on each message of a 5G
//! input ROUNDS times, and prints the time of a round.
//!
//! It is quicker than a run of criterion, to compare two builds in turns. The
//! workloads are:
//!
//! - `decode`
//! - `read`: `decode`, then `validate`, which reads each IE
//! - `decode-owned`: `decode_owned`
//! - `decode-keep`: `decode`, then `into_owned`
//! - `encode`
//! - `encode_into`: into one buffer that each round clears

use oxirush_nas::Encode as _;
use oxirush_nas::Validate as _;
use oxirush_nas::nas_5gs::Message;
use oxirush_nas_benches::octets_5gs;
use std::hint::black_box;
use std::time::Instant;

/// The time of `operation` on each message, `rounds` times, which is printed as a note.
fn time(rounds: u64, inputs: &[(Vec<u8>, Message)], mut operation: impl FnMut(&[u8], &Message)) {
    let start = Instant::now();
    for _ in 0..rounds {
        for (octets, message) in inputs {
            operation(black_box(octets), black_box(message));
        }
    }
    let round = start.elapsed().as_nanos() as f64 / rounds.max(1) as f64;
    eprintln!("{round:.0} ns a round (a note)");
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (workload, name) = (arguments[1].as_str(), arguments[2].as_str());
    let rounds = arguments[3].parse::<u64>().unwrap();
    let octets = octets_5gs(name);
    let messages: Vec<(Vec<u8>, Message)> = octets
        .iter()
        .map(|octets| (octets.clone(), Message::decode(octets).unwrap()))
        .collect();
    let mut buffer = Vec::new();
    eprint!("{workload} {name}: ");
    // The workload is chosen once, so that no round pays for the choice
    match workload {
        "decode" => time(rounds, &messages, |octets, _| {
            black_box(&Message::decode(octets).unwrap());
        }),
        "read" => time(rounds, &messages, |octets, _| {
            black_box(Message::decode(octets).unwrap().validate());
        }),
        "decode-owned" => time(rounds, &messages, |octets, _| {
            black_box(&Message::decode_owned(octets).unwrap());
        }),
        "decode-keep" => time(rounds, &messages, |octets, _| {
            black_box(&Message::decode(octets).unwrap().into_owned());
        }),
        "encode" => time(rounds, &messages, |_, message| {
            black_box(message.encode().unwrap());
        }),
        "encode_into" => time(rounds, &messages, |_, message| {
            buffer.clear();
            message.encode_into(&mut buffer).unwrap();
            black_box(&buffer);
        }),
        other => panic!("no workload {other}"),
    }
}
