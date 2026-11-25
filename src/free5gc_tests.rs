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

//! The 5GS messages of a corpus as the NAS library of free5GC reads them and as this
//! crate reads them, compared IE by IE.
//!
//! The crate's reading of each message is that of the comparison with Wireshark
//! ([`super::wireshark_tests`]), with the IEI of each optional IE of its type and the
//! errors that `validate()` finds; the program of `tests/free5gc/` writes what free5GC's library reads of the same octets,
//! and `tests/free5gc/compare.py` compares the two: whether each reads the message, the
//! message type, and the value of each IE, mandatory IEs by their order and optional ones
//! by their IEI. A difference that `tests/free5gc/known.tsv` does not explain fails the
//! test. The library is that of free5GC v4.3.0's AMF, at the version of
//! `tests/free5gc/go.mod`, which `go` fetches.
//!
//! The test needs `go` and `python3`, and runs with `--ignored`:
//! `NAS_FREE5GC_CORPUS=<rows> NAS_FREE5GC_OUTPUT=<directory> cargo test --features tree
//! --lib free5gc -- --ignored`, rows as `tests/wireshark/extract.py` writes them; without
//! `NAS_FREE5GC_CORPUS`, the messages are those of `tests/wireshark/corpus.tsv`.

use crate::prelude::*;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::nas_5gs::{GmmMessageType, GsmMessageType, Message};
use serde_json::{Value, json};

/// The rows of the table of the message, in the order of the table, of a message that
/// carries a plain one, the rows of that one.
fn rows(message: &Message) -> Vec<crate::IeRow> {
    match message {
        Message::Gmm(_, body) => GmmMessageType::ies(body.message_type()),
        Message::Gsm(header, _) => GsmMessageType::ies(header.message_type),
        Message::SecurityProtected(_, inner) => rows(inner),
        Message::Opaque(_) => Vec::new(),
    }
}

/// What the crate reads of the octets of a 5GS message, as the comparison with Wireshark
/// writes it, with the optional IEs of its table by their IEIs and its mandatory IEs in
/// their order.
fn reading(octets: &[u8]) -> Value {
    let mut entry = super::wireshark_tests::reading("5gs", octets);
    let message = Message::decode(octets).ok().or_else(|| {
        Message::decode_lenient(octets, crate::DecodeOptions::STRICT)
            .ok()
            .map(|(message, _)| message)
    });
    if let Some(message) = message {
        let rows = rows(&message);
        let optional: serde_json::Map<String, Value> = rows
            .iter()
            .filter(|row| !row.mandatory)
            .map(|row| {
                let ieis: Vec<String> = row.iei.iter().map(|iei| format!("{iei:02x}")).collect();
                (row.name.to_string(), json!(ieis))
            })
            .collect();
        let mandatory: Vec<&str> = rows
            .iter()
            .filter(|row| row.mandatory)
            .map(|row| row.name)
            .collect();
        entry["optional"] = Value::Object(optional);
        entry["mandatory"] = json!(mandatory);
        // What a receiver of TS 24.501 diagnoses in the message
        let errors: Vec<String> = crate::Validate::validate(&message)
            .iter()
            .filter(|finding| finding.severity == crate::Severity::Error)
            .map(ToString::to_string)
            .collect();
        entry["validate"] = json!(errors);
    }
    entry
}

/// The output of `command`, which must succeed.
fn output(command: &mut Command) -> Vec<u8> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("{command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
#[ignore = "needs go, which fetches free5GC's NAS library, and python3"]
fn free5gc_reads_the_messages_as_the_crate_does() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/free5gc");
    let corpus = std::env::var_os("NAS_FREE5GC_CORPUS")
        .map_or_else(|| here.join("../wireshark/corpus.tsv"), PathBuf::from);
    let out = std::env::var_os("NAS_FREE5GC_OUTPUT").map_or_else(
        || {
            let program = std::env::current_exe().expect("the test program");
            program.parent().expect("its directory").join("free5gc")
        },
        PathBuf::from,
    );
    std::fs::create_dir_all(&out).expect("the output directory");

    let rows = std::fs::read_to_string(&corpus).expect("the corpus");
    let mut lines = String::new();
    for row in rows
        .lines()
        .filter(|row| !row.is_empty() && !row.starts_with('#'))
    {
        let columns: Vec<&str> = row.split('\t').collect();
        if columns[0] != "5gs" {
            continue;
        }
        let octets = hex::decode(columns[columns.len() - 1])
            .unwrap_or_else(|error| panic!("{row}: {error}"));
        writeln!(lines, "{}", reading(&octets)).expect("a line");
    }
    let readings = out.join("crate.jsonl");
    std::fs::write(&readings, lines).expect("the crate's readings");

    // The library at the version of go.mod, its IEIs, and what it reads
    let module: Value = serde_json::from_slice(&output(
        Command::new("go")
            .args(["mod", "download", "-json", "github.com/free5gc/nas"])
            .current_dir(&here),
    ))
    .expect("the module as JSON");
    let ieis = out.join("ieis.tsv");
    output(
        Command::new("python3")
            .arg("-I")
            .arg(here.join("ieis.py"))
            .arg(module["Dir"].as_str().expect("the directory of the module"))
            .arg(&ieis),
    );
    let free5gc = output(
        Command::new("go")
            .args(["run", "."])
            .arg(&ieis)
            .arg(&corpus)
            .current_dir(&here),
    );
    let theirs = out.join("free5gc.jsonl");
    std::fs::write(&theirs, free5gc).expect("free5GC's readings");

    let status = Command::new("python3")
        .arg("-I")
        .arg(here.join("compare.py"))
        .arg("--crate")
        .arg(&readings)
        .arg("--free5gc")
        .arg(&theirs)
        .arg("--known")
        .arg(here.join("known.tsv"))
        .arg("--output")
        .arg(&out)
        .arg("--ieis")
        .arg(&ieis)
        .stdin(Stdio::null())
        .status()
        .expect("python3 runs");
    assert!(
        status.success(),
        "free5GC and the crate differ: {}",
        out.display()
    );
}
