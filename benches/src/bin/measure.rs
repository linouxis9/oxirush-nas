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

//! `measure WORKLOAD INPUT ROUNDS`: `decode`, `read` (`decode` then `validate`, which
//! reads each IE), `decode-owned` (`decode_owned`), `decode-keep` (`decode` then
//! `into_owned`), `encode` or `encode_into` (into one buffer that each round clears) of
//! each message of a 5GS input, ROUNDS times, and the time of a round, which is a note: a
//! program to run in turns with another build, where criterion's runs are too long.

use oxirush_nas::Encode as _;
use oxirush_nas::Validate as _;
use oxirush_nas::nas_5gs::Message;
use oxirush_nas_benches::octets_5gs;
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (workload, name) = (arguments[1].as_str(), arguments[2].as_str());
    let rounds = arguments[3].parse::<u64>().unwrap();
    let octets = octets_5gs(name);
    let messages: Vec<Message> = octets
        .iter()
        .map(|octets| Message::decode(octets).unwrap())
        .collect();
    let mut buffer = Vec::new();
    let start = Instant::now();
    let mut sum = 0;
    for _ in 0..rounds {
        for (octets, message) in octets.iter().zip(&messages) {
            sum += match workload {
                "decode" => {
                    let message = Message::decode(black_box(octets)).unwrap();
                    black_box(&message);
                    1
                }
                "read" => {
                    let message = Message::decode(black_box(octets)).unwrap();
                    black_box(message.validate()).len()
                }
                "decode-owned" => {
                    let message = Message::decode_owned(black_box(octets)).unwrap();
                    black_box(&message);
                    1
                }
                "decode-keep" => {
                    let message = Message::decode(black_box(octets)).unwrap().into_owned();
                    black_box(&message);
                    1
                }
                "encode" => black_box(black_box(message).encode().unwrap()).len(),
                "encode_into" => {
                    buffer.clear();
                    black_box(message).encode_into(&mut buffer).unwrap();
                    black_box(&buffer).len()
                }
                other => panic!("no workload {other}"),
            };
        }
    }
    let elapsed = start.elapsed();
    black_box(sum);
    eprintln!(
        "{workload} {name}: {:.0} ns a round (a note)",
        elapsed.as_nanos() as f64 / rounds.max(1) as f64
    );
}
