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

//! The tree of a message: its JSON form, and the paths of its values.
//!
//! This page needs the `tree` feature.
//!
//! ```rust
//! use oxirush_nas::nas_5gs::Message;
//!
//! // 5GMM STATUS, cause #22
//! let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
//! assert_eq!(
//!     status.to_tree().to_string(),
//!     r#"{"message-type":"5gmm-status","5gmm-cause":"congestion"}"#
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! - [`to_tree()`] returns the tree of a message.
//! - [`from_tree()`] builds a message from a tree.
//! - [`with_tree()`] edits a message. An IE that you did not edit keeps its
//!   octets.
//! - [`select`], [`set`], [`insert`] and [`remove`] accept text or a parsed
//!   [`tree::Path`]. Parse a path once to use it on several messages.
//!
//! 4G has the same methods on [`nas_eps::Message`](crate::nas_eps::Message). A
//! message implements `Serialize` and `Deserialize` with its tree.
//!
//! **A tree contains keys**, such as RES\* and the ciphering keys of
//! positioning. Do not write it to a log. `Display` and `Debug` hide the keys.
//!
//! # Examples
//!
//! The
//! [README](https://github.com/linouxis9/oxirush-nas#edit-a-message-as-json)
//! edits a message as JSON and by path.
//!
//! ## Build a message
//!
//! ```rust
//! use oxirush_nas::nas_5gs::Message;
//! use oxirush_nas::tree;
//!
//! // A REGISTRATION REJECT by the name of its type and of its IEs
//! let reject = Message::from_tree(tree!({
//!     "message-type": "registration-reject",
//!     "5gmm-cause": "congestion",
//!     "t3346-value": 600,
//! }))?;
//! assert_eq!(hex::encode(reject.encode()?), "7e0044165f012a");
//!
//! // A 5GSM message writes the fields of its header that its type does not decide
//! let complete = Message::from_tree(tree!({
//!     "message-type": "pdu-session-release-complete",
//!     "pdu-session-identity": 5,
//!     "procedure-transaction-identity": 1,
//! }))?;
//! assert_eq!(hex::encode(complete.encode()?), "2e0501d4");
//!
//! // A mandatory IE that is left out is an error
//! let tree = tree!({"message-type": "registration-reject"});
//! assert_eq!(
//!     Message::from_tree(tree).unwrap_err().to_string(),
//!     "cannot encode: missing member at /nas/5gmm-cause"
//! );
//!
//! // A value that its IE cannot carry says the member and the limit
//! let tree = tree!({"message-type": "service-accept", "pdu-session-status": [5, 16]});
//! assert_eq!(
//!     Message::from_tree(tree).unwrap_err().to_string(),
//!     "cannot encode: invalid pdu-session-identity: expected 1 to 15, found 16 at \
//!      /nas/pdu-session-status/1"
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Send any octets
//!
//! Write `{"octets": "2a2b"}` in place of the value of an IE. The crate
//! computes the length.
//!
//! ```rust
//! use oxirush_nas::nas_5gs::Message;
//! use oxirush_nas::tree;
//!
//! // REGISTRATION REJECT: cause #22 and a T3346 value of ten minutes
//! let bytes = hex::decode("7e0044165f012a")?;
//! let reject = Message::decode(&bytes)?;
//!
//! // A T3346 value of two octets, where the specification has one
//! let mut tree = reject.to_tree();
//! tree["t3346-value"] = tree!({"octets": "2a2b"});
//! let edited = reject.with_tree(tree)?;
//! assert_eq!(hex::encode(edited.encode()?), "7e0044165f022a2b");
//!
//! // The 5GMM cause has no length: it is one octet
//! let mut tree = reject.to_tree();
//! tree["5gmm-cause"] = tree!({"octets": "ffff"});
//! assert_eq!(
//!     reject.with_tree(tree).unwrap_err().to_string(),
//!     r#"cannot encode: expected one octet, found "ffff" at /nas/5gmm-cause/octets"#
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Read the message in a container
//!
//! ```rust
//! use oxirush_nas::nas_eps::Message;
//! use oxirush_nas::tree;
//!
//! // ATTACH REQUEST with a PDN CONNECTIVITY REQUEST in its ESM message container
//! let bytes = hex::decode("07410108298039000000001002e0e000040201d031")?;
//! let attach = Message::decode(&bytes)?;
//! assert_eq!(
//!     attach.to_tree()["esm-message-container"],
//!     tree!({
//!         "eps-bearer-identity": 0,
//!         "procedure-transaction-identity": 1,
//!         "message-type": "pdn-connectivity-request",
//!         "request-type": "initial",
//!         "pdn-type": "ipv4v6",
//!     })
//! );
//!
//! // The value of the container is the tree of its message
//! let mut tree = attach.to_tree();
//! tree["esm-message-container"]["pdn-type"] = tree!("ipv6");
//! let edited = attach.with_tree(tree)?;
//! assert_eq!(
//!     hex::encode(edited.encode()?),
//!     "07410108298039000000001002e0e000040201d021"
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A payload container with several payloads is a list:
//!
//! ```rust
//! use oxirush_nas::nas_5gs::Message;
//! use oxirush_nas::tree;
//!
//! // UL NAS TRANSPORT with one entry: a PDU SESSION ESTABLISHMENT REQUEST of
//! // PDU session 5
//! let bytes = hex::decode("7e00670f000e01000b111201052e0501c1ffff91")?;
//! let transport = Message::decode(&bytes)?;
//! assert_eq!(
//!     transport.to_tree()["payload-container"],
//!     tree!({"entries": [{
//!         "payload-container-type": "n1-sm-information",
//!         "optional-ies": [{"pdu-session-id": 5}],
//!         "contents": {
//!             "pdu-session-identity": 5,
//!             "procedure-transaction-identity": 1,
//!             "message-type": "pdu-session-establishment-request",
//!             "integrity-protection-maximum-data-rate": {"ul": "full-rate", "dl": "full-rate"},
//!             "pdu-session-type": "ipv4",
//!         },
//!     }]})
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Convert one IE
//!
//! An IE type implements [`tree::Tree`]. Its octets are the value of the IE,
//! without the IEI and the length. Some IEs of NGAP and S1AP carry a NAS IE in
//! this form.
//!
//! ```rust
//! use oxirush_nas::nas_5gs::{MessageContainer, S1ModeToN1ModeNasTransparentContainer};
//! use oxirush_nas::tree;
//! use oxirush_nas::tree::Tree;
//!
//! // The NASC of an NGAP HANDOVER REQUEST from EPS
//! let octets = hex::decode("0102030422290000")?;
//! let nasc = S1ModeToN1ModeNasTransparentContainer::new(octets);
//! assert_eq!(
//!     nasc.to_tree(),
//!     tree!({
//!         "message-authentication-code": 16909060,
//!         "selected-nas-security-algorithms": {"ciphering": "nea2", "integrity": "nia2"},
//!         "ncc": 2,
//!         "ngksi": {"mapped": 1},
//!     })
//! );
//!
//! // The container that its tree writes, with another NCC
//! let mut fields = nasc.to_tree();
//! fields["ncc"] = tree!(3);
//! let written: S1ModeToN1ModeNasTransparentContainer = tree::from_value(&fields)?;
//! assert_eq!(hex::encode(&written.value), "0102030422390000");
//!
//! // A container of a message is the tree of its message
//! let container = MessageContainer::new(vec![0x7e, 0x00, 0x64, 0x16]);
//! assert_eq!(
//!     container.to_tree(),
//!     tree!({"message-type": "5gmm-status", "5gmm-cause": "congestion"})
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Read the protocol configuration options
//!
//! ```rust
//! use oxirush_nas::nas_eps::Message;
//! use oxirush_nas::tree;
//!
//! // PDN CONNECTIVITY REQUEST with a request for the address of a DNS
//! // server, and the packet of PAP with its credentials in a container
//! let request = Message::from_tree(tree!({
//!     "message-type": "pdn-connectivity-request",
//!     "eps-bearer-identity": 0,
//!     "procedure-transaction-identity": 1,
//!     "pdn-type": "ipv4",
//!     "request-type": "initial",
//!     "protocol-configuration-options": [
//!         {"container": {"identifier": 0xc023, "contents": "01010010047573657206736563726574"}},
//!         "dns-server-ipv4-address-request",
//!     ],
//! }))?;
//! assert_eq!(
//!     hex::encode(request.encode()?),
//!     "0201d011271780c0231001010010047573657206736563726574000d00"
//! );
//!
//! // The network answers in an ACTIVATE DEFAULT EPS BEARER CONTEXT REQUEST
//! let bytes = hex::decode(
//!     "5201c101090908696e7465726e657405010a000001271080c023050201000500000d0408080808"
//! )?;
//! let answer = Message::decode(&bytes)?;
//! assert_eq!(
//!     answer.to_tree()["protocol-configuration-options"],
//!     tree!([
//!         {"container": {"identifier": 49187, "contents": "0201000500"}},
//!         {"dns-server-ipv4-address": "8.8.8.8"},
//!     ])
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Edit a list
//!
//! ```rust
//! use oxirush_nas::{nas_5gs::Message, paths, tree};
//!
//! // REGISTRATION ACCEPT with an extended emergency number list: 112
//! let bytes = hex::decode("7e004201017a0005000211f200")?;
//! let accept = Message::decode(&bytes)?;
//! let mut tree = accept.to_tree();
//! assert_eq!(
//!     tree["extended-emergency-number-list"],
//!     tree!({"valid-only-in-plmn": false, "numbers": [{"digits": "112", "sub-services": ""}]})
//! );
//!
//! // A number of the police is added at the end of the list
//! let police = tree!({"digits": "17", "sub-services": "police"});
//! let numbers = "/nas/extended-emergency-number-list/numbers/-";
//! paths::insert(&mut tree, numbers, police)?;
//! let edited = accept.with_tree(tree)?;
//! assert_eq!(
//!     hex::encode(edited.encode()?),
//!     "7e004201017a000e000211f200017106f0373b3d2e03"
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Edit a protected message
//!
//! A tree contains the MAC, but does not compute it. Edit the plain message and
//! protect it with a `SecurityContext` (feature `security`), or
//! write the new MAC.
//!
//! ```rust
//! use oxirush_nas::nas_5gs::Message;
//! use oxirush_nas::tree;
//!
//! // 5GMM STATUS under an integrity protected header
//! let bytes = hex::decode("7e01e73b901b007e006416")?;
//! let protected = Message::decode(&bytes)?;
//! assert_eq!(
//!     protected.to_tree(),
//!     tree!({
//!         "security-header": {
//!             "security-header-type": "integrity-protected",
//!             "message-authentication-code": 3879440411u32,
//!             "sequence-number": 0,
//!         },
//!         "message-type": "5gmm-status",
//!         "5gmm-cause": "congestion",
//!     })
//! );
//!
//! // An edit that leaves the old MAC in the security header is refused
//! let mut tree = protected.to_tree();
//! tree["5gmm-cause"] = tree!("illegal-ue");
//! assert_eq!(
//!     protected.with_tree(tree.clone()).unwrap_err().to_string(),
//!     "cannot encode: expected the code of the edited message (or an edit of the plain \
//!      message), found the code of the message before the edit at \
//!      /nas/security-header/message-authentication-code"
//! );
//!
//! // The tree writes the code of the edited message
//! tree["security-header"]["message-authentication-code"] = tree!("0x01020304");
//! let edited = protected.with_tree(tree)?;
//! assert_eq!(hex::encode(edited.encode()?), "7e0101020304007e006403");
//!
//! // A message that is ciphered has its octets
//! let bytes = hex::decode("7e024b708bc300026ff75c")?;
//! let ciphered = Message::decode(&bytes)?;
//! assert_eq!(ciphered.to_tree()["ciphered-message"], tree!({"octets": "026ff75c"}));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## List every value of a message
//!
//! ```rust
//! use oxirush_nas::{nas_5gs::Message, paths, tree};
//!
//! // REGISTRATION ACCEPT with a 5G-GUTI and an allowed NSSAI
//! let bytes = hex::decode("7e0042010177000bf202f8390100421122334415020101")?;
//! let accept = Message::decode(&bytes)?;
//! let tree = accept.to_tree();
//!
//! // Each value with the path that selects it
//! let all: Vec<String> = (paths::paths(&tree).into_iter())
//!     .map(|(path, value)| format!("{path} = {value}"))
//!     .collect();
//! assert_eq!(
//!     all,
//!     [
//!         r#"/nas/message-type = "registration-accept""#,
//!         r#"/nas/5gs-registration-result/result = "3gpp-access""#,
//!         "/nas/5gs-registration-result/sms-allowed = false",
//!         "/nas/5gs-registration-result/nssaa-performed = false",
//!         "/nas/5gs-registration-result/emergency-registered = false",
//!         "/nas/5gs-registration-result/disaster-roaming = false",
//!         r#"/nas/5g-guti/guti/plmn = "208-93""#,
//!         "/nas/5g-guti/guti/amf-region-id = 1",
//!         "/nas/5g-guti/guti/amf-set-id = 1",
//!         "/nas/5g-guti/guti/amf-pointer = 2",
//!         "/nas/5g-guti/guti/tmsi = 287454020",
//!         "/nas/allowed-nssai/0/sst = 1",
//!     ]
//! );
//!
//! // A coded value by its name and an identity by its parts
//! let select = |path| paths::select(&tree, path);
//! assert_eq!(select("/nas/message-type")?, [&tree!("registration-accept")]);
//! assert_eq!(select("/nas/5gs-registration-result/result")?, [&tree!("3gpp-access")]);
//! assert_eq!(select("/nas/5g-guti/guti/tmsi")?, [&tree!(0x1122_3344)]);
//!
//! // A name in any case, and `*` for each entry of a list
//! assert_eq!(select("/NAS/Allowed NSSAI/*/SST")?, [&tree!(1)]);
//!
//! // An optional IE that the message does not have selects nothing
//! assert!(select("/nas/t3512-value")?.is_empty());
//!
//! // A name that the message cannot have is an error
//! assert!(paths::select(&tree, "/nas/t3512").is_err());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Paths
//!
//! A path is a JSON pointer. It starts with `/nas`, then the name of an IE or
//! of a field of the header:
//!
//! ```text
//! /nas/message-type = "registration-accept"
//! /nas/5g-guti/guti/plmn = "208-93"
//! /nas/allowed-nssai/0/sst = 1
//! /nas/t3346-value/octets = "2a2b"
//! ```
//!
//! | Segment | Selects |
//! |---------|---------|
//! | A name | An IE, a field of the header or a member of a value |
//! | A number | An entry of a list, from 0 |
//! | `*` | Every entry or member |
//! | `-` | The end of a list, for [`insert`] and [`set`] |
//! | `octets` after an IE | The octets of the IE, in hexadecimal |
//!
//! Names match without regard to case, spaces and hyphens: `/NAS/5GMM cause` is
//! `/nas/5gmm-cause`.
//!
//! An optional IE that the message does not have selects nothing. A name that
//! the message cannot have is an error, so you notice a typing mistake.
//!
//! The path of a message inside a container goes through the name of the
//! container: `/nas/esm-message-container/pdn-type`.
//!
//! `select()` of a [5G message](crate::nas_5gs::Message::select) or of a [4G
//! message](crate::nas_eps::Message::select) returns the `octets` of every IE.
//! The functions of this module return them only if the tree contains them.
//!
//! # Rules
//!
//! **Names.** An IE has the name of its specification, in lower case and with
//! hyphens, such as `5gs-registration-result`.
//!
//! **Values.** A coded value is a name or a number. You can also write a number
//! as `"0x16"`, except in `message-type` and `security-header-type`. An IE
//! whose value would not encode to the same octets has the form `{"octets":
//! "…"}`.
//!
//! **Header.** A tree leaves out what the message type decides, such as the
//! protocol discriminator.
//!
//! **Order.** `to_tree()` keeps the order of the message table. You can write
//! the members in any order.
//!
//! **Unknown IEs.** `unknown-ies` contains unknown, repeated, malformed and
//! out-of-sequence IEs. Write each IE in hexadecimal, starting with its IEI.
//! Separate entries with a space.
//!
//! Replacing this member puts the raw IEs after the named ones. A tree can
//! write a truncated final IE. It rejects entries that would set a named
//! field or change IE boundaries.
//!
//! **Errors.** `from_tree()` and `with_tree()` refuse:
//!
//! - a name that the message or the value does not have,
//! - a value that the IE cannot hold,
//! - a mandatory IE that is missing,
//! - octets of the wrong length for a fixed-length IE.
//!
//! `with_tree()` rejects an edit that changes the protected octets and keeps
//! the original MAC. These octets include the sequence number. The same rule
//! applies to EPS SERVICE REQUEST and EMM TRANSPORT.
//!
//! `from_tree()` has no original message to compare. Both methods copy the
//! supplied MAC without verifying it. Protect the plain message before sending.
//! Use `check()` to check the sender rules.
//!
//! **Octets.** `with_tree()` changes only the octets of the IEs that you
//! edited. A message from `from_tree()` can differ from the original in three
//! ways, with the same meaning ([`means_the_same()`]):
//!
//! - Its optional IEs are in the order of the message table, and its unknown
//!   IEs are at the end.
//! - A timer or a bit rate can have another unit.
//! - Zero octets at the end of a capability, and the partial lists of a 4G
//!   tracking area identity list, can differ.
//!
//! **4G SERVICE REQUEST.** This message has no message type and no IEs (TS
//! 24.301 §8.2.25). Its tree has the members `ksi-and-sequence-number` and
//! `message-authentication-code`.
//!
//! # Values
//!
//! | Value | In the tree |
//! |-------|-------------|
//! | Cause, type, mode, result, algorithm | Its name, such as `"congestion"` or `"nea2"`. Its number if it has no name |
//! | PLMN identity | `"208-93"` |
//! | IMSI, IMEI, IMEISV, MSIN, routing indicator | A string of digits |
//! | TMSI, TAC, LAC, AMF identifiers, SST, QFI, PDU session identity, EPS bearer identity | A number |
//! | Timer | The number of seconds, or `"deactivated"` |
//! | DNN, APN, network name | Text |
//! | IP address | `"10.0.0.1"`, `"fe80::1"` |
//! | Flag | `true` or `false` |
//! | Container of a NAS message | The tree of the message |
//! | Protocol configuration options | A [list of units](#units-of-the-protocol-configuration-options) |
//! | EAP message | Its `code` and `identifier`, such as `{"code": "failure", "identifier": 1}`. A request or a response also has its `type`, such as `"eap-aka-prime"`, and the octets after it as `contents`. `{"octets": "…"}` if the header is wrong |
//! | SD, MAC address, EUI-64, key, interface identifier, other octets | Hexadecimal |
//!
//! # IE types without a value
//!
//! These types have only the form `{"octets": "…"}`:
//!
//! | Contents | Types |
//! |----------|-------|
//! | Authentication and key octets | RAND, AUTN, AUTS, RES, ABBA, nonces, HashMME |
//! | Data of another protocol | SMS, LPP and user data containers, ATSSS and port management containers, additional information |
//! | Values that the crate does not build | ECS address, classmark 3, the QoS of A/Gb and Iu mode, LCS client identity, coarse location of the UE |
//! | Other | Non-3GPP device information, negotiated LLC SAPI, spare half octet |
//!
//! # Units of the protocol configuration options
//!
//! The protocol configuration options are a list of units (TS 24.008
//! §10.5.6.3). The same identifier has two meanings, one in a message of the UE
//! and one in a message of the network:
//!
//! | Identifier | From the UE | From the network |
//! |------------|-------------|------------------|
//! | 0001H | `"p-cscf-ipv6-address-request"` | `{"p-cscf-ipv6-address": "2001:db8::1"}` |
//! | 0002H | `"im-cn-subsystem-signalling-flag"` | the same |
//! | 0003H | `"dns-server-ipv6-address-request"` | `{"dns-server-ipv6-address": "2001:db8::53"}` |
//! | 0005H | `"ms-support-of-network-requested-bearer-control"` | `{"selected-bearer-control-mode": "ms-only"}`, or `"ms-nw"` |
//! | 000AH | `"ip-address-allocation-via-nas-signalling"` | |
//! | 000BH | `"ipv4-address-allocation-via-dhcpv4"` | |
//! | 000CH | `"p-cscf-ipv4-address-request"` | `{"p-cscf-ipv4-address": "10.0.0.2"}` |
//! | 000DH | `"dns-server-ipv4-address-request"` | `{"dns-server-ipv4-address": "8.8.8.8"}` |
//! | 000EH | `"msisdn-request"` | |
//! | 0010H | `"ipv4-link-mtu-request"` | `{"ipv4-link-mtu": 1400}` |
//! | 0011H | `"ms-support-of-local-address-in-tft"` | `"network-support-of-local-address-in-tft"` |
//! | 0012H | `"p-cscf-reselection-support"` | |
//! | 0015H | `"non-ip-link-mtu-request"` | `{"non-ip-link-mtu": 1358}` |
//! | 001AH | `{"pdu-session-id": 5}` | |
//! | 001BH | | `{"s-nssai": {"sst": 1, "sd": "010203", "plmn": "208-93"}}` |
//! | 001CH | | `{"qos-rules": […]}` |
//! | 001DH | | `{"session-ambr": {"dl-kbps": 100000, "ul-kbps": 50000}}` |
//! | 001FH | | `{"qos-flow-descriptions": […]}` |
//! | 0022H | `{"5gsm-cause": "insufficient-resources"}` | |
//!
//! Any other unit is `{"container": {"identifier": 65280, "contents": "01"}}`.
//! This includes the packets of LCP, PAP, CHAP and IPCP.
//!
//! A unit whose contents would not encode to the same octets is a `container`
//! too. If the crate cannot build the whole value again, such as with a
//! protocol other than PPP, the options have the form `{"octets": "…"}`.
//!
//! [`to_tree()`]: crate::nas_5gs::Message::to_tree
//! [`means_the_same()`]: crate::nas_5gs::Message::means_the_same
//! [`from_tree()`]: crate::nas_5gs::Message::from_tree
//! [`with_tree()`]: crate::nas_5gs::Message::with_tree

use crate::common::readable::unknown;
use crate::prelude::*;
use alloc::rc::Rc;
use oxirush_utils::tree::Value;
use oxirush_utils::tree::{
    self, Absent, Edit, Error, ErrorKind, Family, Key, Next, Place, Root, Step, Takes,
};

/// The name after an IE that selects its octets.
const OCTETS: &str = "octets";

/// What a path knows about a place in a tree.
#[derive(Clone, Default)]
enum Shape {
    /// The tree of a message, with its `message-type` if it has a name.
    Message(Option<String>),
    /// The value of an IE or of a field of the header. The next name is a
    /// member of the value, or `octets`. `message` is the type of the message
    /// in a container, and `at` is the path of the IE.
    Ie {
        message: Option<String>,
        at: Option<Rc<str>>,
    },
    /// The octets of an IE that the tree has as a value. `at` is the path of
    /// the IE.
    Octets(Option<Rc<str>>),
    /// Any other value.
    #[default]
    Value,
}

/// The `message-type` that `tree` writes by name, if it is the tree of a message.
fn kind_of(tree: &Value) -> Option<String> {
    let kind = tree::member(tree.as_object()?, "message-type")?.1;
    Some(kind.as_str()?.to_owned())
}

/// The rules for the paths of a NAS message, as a [`tree::Family`].
#[derive(Default)]
struct Trees {
    /// Whether the paths are those of a message, which has the octets of each
    /// IE.
    message: bool,
}

impl Trees {
    /// What `octets` after the IE at `at` selects, if the tree has no such
    /// member there.
    fn octets<'v>(
        &self,
        place: &Place<'v, Shape>,
        at: &Option<Rc<str>>,
        next: &mut Next<'v, Shape>,
    ) -> Result<(), Error> {
        let there = place.value().is_some_and(|value| !value.is_null());
        match next.edit() {
            // The IE is written by its octets, in the place of its value.
            Some(Edit::Set) if next.is_last() => next.stay(place, Shape::Octets(None)),
            // An IE that the message does not have has no octets.
            None if !there => {}
            // A message has the octets of each IE.
            None if self.message => next.absent(OCTETS, Shape::Octets(at.clone())),
            _ => {
                let reason = "the tree has the value of this IE and not its `octets`: select them \
                              in the message";
                return Err(Error::new(ErrorKind::NoSuchMember, "", reason));
            }
        }
        Ok(())
    }
}

impl Family for Trees {
    type Shape = Shape;

    fn root(&self) -> Root<'_> {
        Root::new("nas", &[], true)
    }

    fn start(&self, tree: &Value, _rooted: bool) -> Shape {
        Shape::Message(kind_of(tree))
    }

    fn step<'v>(
        &self,
        place: &Place<'v, Shape>,
        segment: &str,
        next: &mut Next<'v, Shape>,
    ) -> Result<Step<Shape>, Error> {
        let Shape::Ie { at, .. } = place.shape() else {
            return Ok(Step::Plain);
        };
        // A member of the value that has the name is that member.
        let members = place.value().and_then(Value::as_object);
        let has = |name: &str| members.is_some_and(|members| tree::member(members, name).is_some());
        if !tree::same_name(segment, OCTETS) || has(OCTETS) {
            return Ok(Step::Plain);
        }
        self.octets(place, at, next)?;
        Ok(Step::Taken)
    }

    fn member(&self, shape: &Shape, name: &str, value: Option<&Value>) -> Shape {
        // The members of a message, and of the message in a container, are its IEs.
        let held = match shape {
            Shape::Message(_) => None,
            Shape::Ie {
                message: Some(_),
                at,
            } => at.as_deref(),
            _ => return Shape::Value,
        };
        let at = self.message.then(|| {
            let held = held.unwrap_or("/nas");
            Rc::from(format!("{held}/{}", tree::escape(name)))
        });
        Shape::Ie {
            message: value.and_then(kind_of),
            at,
        }
    }

    fn absent(&self, shape: &Shape, name: &str) -> Absent<Shape> {
        let (Shape::Message(Some(kind))
        | Shape::Ie {
            message: Some(kind),
            ..
        }) = shape
        else {
            return Absent::Unknown;
        };
        match can_have(kind, name) {
            true => Absent::Optional(self.member(shape, name, None)),
            false => Absent::Refused(Error::new(
                ErrorKind::NoSuchMember,
                "",
                format!("a message `{kind}` has no IE `{name}`"),
            )),
        }
    }

    fn edited(&self, tree: &mut Value, at: &[Key], shape: &Shape, edit: Edit) {
        // The octets that are set take the place of the value of the IE.
        if !matches!((shape, edit), (Shape::Octets(_), Edit::Set)) {
            return;
        }
        let mut place = Some(tree);
        for key in at {
            place = match (key, place) {
                (Key::Name(name), Some(Value::Object(members))) => members.get_mut(name.as_str()),
                _ => None,
            };
        }
        if let Some(place) = place {
            let octets = core::mem::take(place);
            *place = oxirush_utils::tree!({ "octets": octets });
        }
    }
}

/// Whether a message of the type `kind` can have the IE `name`. An unknown
/// `kind` can have every IE.
fn can_have(kind: &str, name: &str) -> bool {
    use crate::{nas_5gs, nas_eps};
    // The IEs of a type of message, from its name.
    type FieldsNamed = fn(&str) -> Option<&'static [&'static str]>;
    // The protocols have types of the same name, with other IEs.
    let of_the_type: [(&[&str], FieldsNamed); 4] = [
        (
            &nas_5gs::message_tree::GMM_HEADER,
            nas_5gs::GmmMessage::fields_named,
        ),
        (
            &nas_5gs::message_tree::GSM_HEADER,
            nas_5gs::GsmMessage::fields_named,
        ),
        (
            &nas_eps::message_tree::EMM_HEADER,
            nas_eps::EmmMessage::fields_named,
        ),
        (
            &nas_eps::message_tree::ESM_HEADER,
            nas_eps::EsmMessage::fields_named,
        ),
    ];
    let mut typed = false;
    for (header, fields_named) in of_the_type {
        let Some(ies) = fields_named(kind) else {
            continue;
        };
        if tree::named(header, name).is_some() || tree::named(ies, name).is_some() {
            return true;
        }
        typed = true;
    }
    !typed
}

/// Returns the values at `path` in the tree of a message.
///
/// An optional IE that the message does not have selects nothing.
///
/// # Errors
///
/// The errors of [`tree::select_in`]. A name that the message cannot have is
/// one of them.
///
/// ```
/// use oxirush_nas::{nas_5gs::Message, paths, tree};
///
/// // REGISTRATION ACCEPT with a 5G-GUTI and an allowed NSSAI
/// let octets = hex::decode("7e0042010177000bf202f8390100421122334415020101")?;
/// let tree = Message::decode(&octets)?.to_tree();
/// assert_eq!(paths::select(&tree, "/nas/5g-guti/guti/plmn")?, [&tree!("208-93")]);
/// let slices = tree::Path::new("/NAS/Allowed NSSAI/*/SST")?;
/// assert_eq!(paths::select(&tree, &slices)?, [&tree!(1)]);
///
/// // An IE that the message does not have selects nothing, and one that it cannot have is an error
/// assert!(paths::select(&tree, "/nas/t3512-value")?.is_empty());
/// assert!(paths::select(&tree, "/nas/t3512").is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn select<'a>(
    tree: &'a Value,
    path: &(impl tree::AsPath + ?Sized),
) -> Result<Vec<&'a Value>, Error> {
    tree::select_in(&Trees::default(), tree, path)
}

/// The messages of a system that have one name, for `check_path`: the fields of
/// the header, and the rows of the table of the message.
pub(crate) type Tables = Vec<(&'static [&'static str], &'static [crate::IeRow])>;

/// What the values at `path` take in a message `message`, which has `tables`.
///
/// It is empty for the path of the message itself.
pub(crate) fn selectable(
    tables: &Tables,
    message: &str,
    path: &str,
) -> Result<Vec<&'static Takes>, Error> {
    let refused =
        |kind, part: &str, reason: String| Err(Error::new(kind, path, reason).with_member(part));
    if tables.is_empty() {
        let reason = format!("there is no message `{message}`");
        return refused(ErrorKind::NoSuchMember, message, reason);
    }
    let parts = tree::segments(path)?;
    let mut parts = parts.iter().map(String::as_str).peekable();
    parts.next_if(|part| tree::same_name(part, "nas"));
    let Some(ie) = parts.next() else {
        return Ok(Vec::new());
    };
    let named = |name: &str| ie == "*" || tree::same_name(name, ie);
    let mut places: Vec<&'static Takes> = Vec::new();
    for (header, rows) in tables {
        // A field of the header has no members
        let fields = header.iter().filter(|name| named(name));
        places.extend(fields.map(|_| &Takes::Text));
        places.extend((rows.iter().filter(|row| named(row.name))).map(|row| row.takes));
    }
    if places.is_empty() {
        let reason = format!("a message `{message}` has no IE `{ie}`");
        return refused(ErrorKind::NoSuchMember, ie, reason);
    }
    // A message has the octets of each IE
    let octets = |part: &&str| tree::same_name(part, OCTETS);
    if places.iter().all(|place| place.member(OCTETS).is_none()) && parts.next_if(octets).is_some()
    {
        places = vec![&Takes::Octets(None)];
    }
    for part in parts {
        let mut inside = Vec::new();
        for place in &places {
            below(place, part, &mut inside);
        }
        if inside.is_empty() {
            let names: Vec<_> = places.iter().flat_map(|place| place.names()).collect();
            return match names.is_empty() || places.iter().any(|place| is_list(place)) {
                true => {
                    let reason = format!("this value has no member {part:?}");
                    refused(ErrorKind::Scalar, part, reason)
                }
                false => {
                    let reason = unknown(part, &names, "member").reason().to_string();
                    refused(ErrorKind::NoSuchMember, part, reason)
                }
            };
        }
        places = inside;
    }
    Ok(places)
}

/// Adds what `part` selects in a value that takes `takes` to `inside`.
fn below(takes: &'static Takes, part: &str, inside: &mut Vec<&'static Takes>) {
    match takes {
        // The type of the message in a container is not known
        Takes::Message => inside.push(takes),
        Takes::OneOf(forms) => forms.iter().for_each(|form| below(form, part, inside)),
        Takes::List(entry) if part == "*" || part == "-" || tree::position(part).is_some() => {
            inside.push(entry);
        }
        Takes::Members(_, members) => {
            let named = |name: &str| part == "*" || tree::same_name(name, part);
            let members = members.iter().filter(|(name, _)| named(name));
            inside.extend(members.map(|(_, takes)| *takes));
        }
        _ => {}
    }
}

fn is_list(takes: &Takes) -> bool {
    match takes {
        Takes::List(_) => true,
        Takes::OneOf(forms) => forms.iter().any(|form| is_list(form)),
        _ => false,
    }
}

/// The names that a value can have which takes one of `places`, if they are the
/// same for each.
pub(crate) fn enumerated(places: &[&'static Takes]) -> Option<&'static [&'static str]> {
    fn names_of(place: &Takes) -> Option<&'static [&'static str]> {
        match place {
            Takes::Named(names) => Some(names),
            Takes::OneOf(forms) => forms.iter().find_map(|form| names_of(form)),
            _ => None,
        }
    }
    let mut names = places.iter().map(|place| names_of(place));
    let first = names.next()??;
    names.all(|other| other == Some(first)).then_some(first)
}

/// Returns every value of the tree of a message, with its path.
///
/// It lists numbers, strings, booleans, empty objects and lists of plain
/// values. It skips `null`.
pub fn paths(tree: &Value) -> Vec<(String, Value)> {
    tree::paths_in(&Trees::default(), tree)
        .into_iter()
        .map(|(path, value)| (path, value.clone()))
        .collect()
}

/// Sets the value at `path` in the tree of a message. It adds an optional IE
/// that the message does not have.
///
/// A path that ends at `octets` replaces the value of an IE with octets.
/// A final `-` appends to a list. Read the new entry by its numeric index.
///
/// # Errors
///
/// The errors of [`tree::set_in`]. The tree is then unchanged.
///
/// ```
/// use oxirush_nas::{nas_5gs::Message, paths, tree};
///
/// // 5GMM STATUS, cause #22 "congestion"
/// let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16])?;
/// let mut tree = status.to_tree();
/// paths::set(&mut tree, "/nas/5gmm-cause", tree!("illegal-ue"))?;
/// let edited = status.with_tree(tree)?;
/// assert_eq!(edited.encode()?, [0x7e, 0x00, 0x64, 0x03]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn set(
    tree: &mut Value,
    path: &(impl tree::AsPath + ?Sized),
    value: impl Into<Value>,
) -> Result<(), Error> {
    tree::set_in(&Trees::default(), tree, path, value)
}

/// Removes the value at `path` from the tree of a message.
///
/// # Errors
///
/// Returns [`ErrorKind::NothingSelected`] if the path selects nothing.
/// See [`tree::remove_in`] for the other errors. The tree is unchanged on error.
pub fn remove(tree: &mut Value, path: &(impl tree::AsPath + ?Sized)) -> Result<(), Error> {
    tree::remove_in(&Trees::default(), tree, path)
}

/// Inserts `value` into a list of the tree of a message.
///
/// It goes before the entry whose index ends the path. `-` is the end of the
/// list.
///
/// # Errors
///
/// The errors of [`tree::insert_in`]. The tree is then unchanged.
pub fn insert(
    tree: &mut Value,
    path: &(impl tree::AsPath + ?Sized),
    value: impl Into<Value>,
) -> Result<(), Error> {
    tree::insert_in(&Trees::default(), tree, path, value)
}

/// The values at `path` in the tree of a message, also the octets of an IE that
/// the tree has as a value. `ie_octets` returns those octets by the path of the
/// IE.
pub(crate) fn of_message(
    tree: &Value,
    path: &tree::Path,
    ie_octets: impl Fn(&str) -> Result<Option<Value>, Error>,
) -> Result<Vec<Value>, Error> {
    let places = tree::places_in(&Trees { message: true }, tree, path)?;
    let path = path.as_str();
    let mut selected = Vec::new();
    for place in places {
        match (place.value(), place.shape()) {
            (None, Shape::Octets(Some(ie))) => {
                let octets = ie_octets(ie)
                    .map_err(|error| Error::new(error.kind(), path, error.reason()))?;
                selected.extend(octets);
            }
            (Some(value), _) if !value.is_null() => selected.push(value.clone()),
            _ => {}
        }
    }
    Ok(selected)
}
