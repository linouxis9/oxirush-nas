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

//! Shared wire format, message macros, and validation interfaces for 5GS and EPS NAS.

mod answer;
mod codec;
pub(crate) mod display;
pub(crate) mod enums;
pub(crate) mod field_table;
#[cfg(all(test, feature = "tree"))]
mod field_table_tests;
#[cfg(feature = "tree")]
pub(crate) mod forms;
pub(crate) mod gsm7;
mod identity;
mod ie_macros;
mod labels;
mod message_macros;
#[cfg(feature = "tree")]
pub(crate) mod message_tree;
pub(crate) mod names;
mod plmn;
#[cfg(feature = "tree")]
pub(crate) mod readable;
#[cfg(feature = "tree")]
pub(crate) mod refusal;
#[cfg(feature = "security")]
mod security;
pub(crate) mod timers;
pub(crate) mod ts24008;
pub(crate) mod ts24301;
pub(crate) mod ts24501;
pub(crate) mod types;
mod unknown_ie;
mod validate;
mod value;

pub use answer::Answer;
pub use codec::{
    Decode, DecodeOptions, Encode, Error, IeFault, IeName, MAX_IE_VALUE_LENGTH, Result,
};
pub(crate) use codec::{
    Faults, Keeping, Reader, Reading, Writer, decode_boxed, decode_keeping, too_short, trailing,
    wide_half_octet,
};
pub(crate) use identity::{of_type, receiver_identity};
#[cfg(all(test, feature = "tree"))]
pub(crate) use ie_macros::IeFormat;
#[allow(unused_imports)]
pub(crate) use ie_macros::nas_ie_flags;
pub(crate) use ie_macros::{
    Encodes, nas_ie_lv, nas_ie_lve, nas_ie_struct, nas_ie_v, nas_ie_v_fixed, nas_ie_v_u16, no_flag,
};
pub(crate) use labels::{
    decode_labels, decode_labels_with_maximum, encode_labels, labels_are_framed, labels_are_valid,
};
pub use message_macros::Missing;
pub(crate) use message_macros::{
    AnyBody, IeiIndex, IeiTable, OptionalPart, SenderFindings, body_methods, decode_mandatory_ie,
    decode_optional_ies, iei_index, ignored_ies, invalid_ie, missing, nas_message,
    nas_message_empty, nas_message_impl_default, nas_messages,
};
pub use oxirush_utils::fields::Octets;
pub use oxirush_utils::identity::Direction;
pub use plmn::Plmn;
pub(crate) use plmn::{TaiParts, plmn_at, plmn_sequence_ie};
#[cfg(feature = "security")]
pub(crate) use security::{Core, Keys, NextCount, System, short_header};
#[cfg(feature = "security")]
pub use security::{MAX_REPLAY_WINDOW, replayed_count};
pub(crate) use unknown_ie::{
    IeOrder, IgnoredIe, NO_UNKNOWN_IES, Placed, generic_ie_length, table_iei,
};
pub use unknown_ie::{IgnoredIeReason, UnknownIe, UnknownIes, UnknownIesIter};
pub(crate) use validate::{
    Bounded, IeRules, ReceiverSyntaxCheck, has_finding, ie_rules, joined, octet_range, other_value,
    refused, with_optional_ie_checks,
};
pub use validate::{Severity, ValidationError};
pub(crate) use validate::{Validate, check_method};
pub use value::{ValueError, ValueFault};
pub(crate) use value::{
    algorithm, algorithm_octet, coded, counted, from_value, has_algorithm, identity_bit,
    identity_bits, malformed, marked, sized, whole, within, within_usize,
};
