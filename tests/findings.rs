//! How many findings `check()` has for one fault.
#![cfg(feature = "tree")]

use oxirush_nas::{ValidationError, nas_5gs, nas_eps, tree};
use std::collections::BTreeMap;

/// The findings of each message of `$fixtures` with other octets in one of its
/// IEs, by the message and the IE.
macro_rules! findings_of_each_ie {
    ($system:ident, $fixtures:literal) => {{
        let mut found = Vec::new();
        let lines = include_str!($fixtures).lines();
        for line in lines.filter(|line| !line.starts_with('#')) {
            let (name, octets) = line.split_once('\t').unwrap();
            let octets = hex::decode(octets).unwrap();
            let message = $system::Message::decode(&octets).unwrap();
            let sent: Vec<_> = message.check().iter().map(ToString::to_string).collect();
            let ies = message.to_tree();
            for (ie, _) in ies.as_object().unwrap() {
                for octets in ["", "00", "01", "07", "08", "0f", "10", "77", "80", "ff", "0000", "ffff", "00000000", "ffffffffffff"] {
                    let mut tree = ies.clone();
                    tree[&ie[..]] = tree!({ "octets": octets });
                    let Ok(message) = message.with_tree(tree) else {
                        continue;
                    };
                    let mut findings = message.check();
                    findings.retain(|finding| !sent.contains(&finding.to_string()));
                    found.push((format!("{name}/{ie}={octets}"), findings));
                }
            }
        }
        found
    }};
}

/// The fields with more than one finding.
fn repeated(findings: &[ValidationError]) -> Vec<Vec<&ValidationError>> {
    let mut fields = BTreeMap::<_, Vec<_>>::new();
    for finding in findings {
        fields.entry(finding.field).or_default().push(finding);
    }
    let fields = fields.into_values();
    fields.filter(|findings| findings.len() > 1).collect()
}

#[test]
fn a_fault_of_an_ie_has_one_finding() {
    let mut found = findings_of_each_ie!(nas_5gs, "fixtures/nas-5gs.tsv");
    found.extend(findings_of_each_ie!(nas_eps, "fixtures/nas-eps.tsv"));
    assert!(found.iter().any(|(_, findings)| !findings.is_empty()));
    let repeated: Vec<_> = found
        .iter()
        .flat_map(|(case, findings)| {
            repeated(findings)
                .into_iter()
                .map(move |field| (case, field))
        })
        .collect();
    assert!(repeated.is_empty(), "{repeated:#?}");
}
