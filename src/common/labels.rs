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

//! Length-prefixed network name labels used by 5GS DNN and EPS APN IEs.

use crate::common::{ValueError, sized};
use crate::prelude::*;

fn valid_label(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label.first().is_some_and(u8::is_ascii_alphanumeric)
        && label.last().is_some_and(u8::is_ascii_alphanumeric)
        && label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

/// Decode length-prefixed labels as a dot-separated name.
pub(crate) fn decode_labels(value: &[u8]) -> Option<String> {
    decode_labels_with_maximum(value, 100)
}

/// Decode length-prefixed labels with a caller-supplied encoded-length limit.
pub(crate) fn decode_labels_with_maximum(value: &[u8], maximum_length: usize) -> Option<String> {
    if !labels_are_valid(value, maximum_length) {
        return None;
    }
    let mut result = String::with_capacity(value.len());
    let mut remaining = value;
    while let Some((label, rest)) = split_label(remaining) {
        if !result.is_empty() {
            result.push('.');
        }
        result.push_str(core::str::from_utf8(label).ok()?);
        remaining = rest;
    }
    Some(result)
}

/// The first label of 1 to 63 octets, and what follows it.
fn split_label(value: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&length, rest) = value.split_first()?;
    if !(1..=63).contains(&length) {
        return None;
    }
    rest.split_at_checked(usize::from(length))
}

/// Whether `value` is framed labels, each of which `label_is_valid` takes.
fn labels_are(value: &[u8], maximum_length: usize, label_is_valid: fn(&[u8]) -> bool) -> bool {
    if value.is_empty() || value.len() > maximum_length {
        return false;
    }
    let mut remaining = value;
    while !remaining.is_empty() {
        let Some((label, rest)) = split_label(remaining) else {
            return false;
        };
        if !label_is_valid(label) {
            return false;
        }
        remaining = rest;
    }
    true
}

/// Whether `value` is a name that a sender may write: framed labels within
/// `maximum_length` octets, with the character rules of TS 23.003 §9.1.
pub(crate) fn labels_are_valid(value: &[u8], maximum_length: usize) -> bool {
    labels_are(value, maximum_length, valid_label)
}

/// Whether `value` is length-prefixed labels of 1 to 63 octets that fill it
/// exactly, within `maximum_length` octets. The TS 23.003 §9.1 character
/// rules, which bind a sender, are not checked: a receiver takes the labels as
/// framed.
pub(crate) fn labels_are_framed(value: &[u8], maximum_length: usize) -> bool {
    labels_are(value, maximum_length, |_| true)
}

/// Encode the dot-separated name of the member `member` into labels of at
/// most 63 octets each, `maximum_length` octets in all. A label is letters,
/// digits and hyphens, and starts and ends with a letter or a digit.
pub(crate) fn encode_labels(
    member: &'static str,
    name: &str,
    maximum_length: usize,
) -> Result<Vec<u8>, ValueError> {
    let mut value = Vec::new();
    for label in name.split('.') {
        let bytes = label.as_bytes();
        sized(member, "octets in a label", bytes.len(), 1, 63)?;
        let wrong = (label.chars()).find(|c| !(c.is_ascii_alphanumeric() || *c == '-'));
        if let Some(wrong) = wrong {
            return Err(ValueError::character(
                member,
                wrong,
                "letters, digits and hyphens",
            ));
        }
        if !valid_label(bytes) {
            let rule = "has labels that start and end with a letter or a digit";
            return Err(ValueError::combination(member, rule));
        }
        value.push(bytes.len() as u8);
        value.extend_from_slice(bytes);
    }
    sized(member, "octets", value.len(), 1, maximum_length)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_follow_apn_and_dnn_name_syntax() {
        let value = encode_labels("dnn", "ims.mnc093.mcc208.3gppnetwork.org", 100).unwrap();
        assert_eq!(
            decode_labels(&value).as_deref(),
            Some("ims.mnc093.mcc208.3gppnetwork.org")
        );
        for name in ["a_b", "-ims", "ims-", "été", "a..b"] {
            assert!(encode_labels("dnn", name, 100).is_err(), "{name}");
        }
        assert!(decode_labels(&[3, b'a', b'_', b'b']).is_none());
    }

    /// Labels fill at most the length that their IE has, each of 1 to 63 octets.
    #[test]
    fn labels_are_at_most_as_long_as_their_ie() {
        let label = |length: usize| [&[length as u8][..], &vec![b'a'; length]].concat();
        let abc = label(3);
        assert_eq!(decode_labels_with_maximum(&abc, 4).as_deref(), Some("aaa"));
        assert_eq!(decode_labels_with_maximum(&abc, 3), None);
        assert_eq!(decode_labels_with_maximum(&abc, 2), None);
        assert_eq!(decode_labels_with_maximum(&[], 4), None);
        assert_eq!(
            decode_labels_with_maximum(&label(63), 64).map(|name| name.len()),
            Some(63)
        );
        assert_eq!(decode_labels_with_maximum(&label(64), 65), None);
        assert!(labels_are_framed(&abc, 4));
        assert!(!labels_are_framed(&abc, 3));
        assert!(!labels_are_framed(&abc, 2));
        assert!(!labels_are_framed(&[], 4));
    }
}
