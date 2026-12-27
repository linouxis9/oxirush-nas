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

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(unsafe_code)]
#![deny(missing_docs)]

//! The NAS messages of 5G and 4G: decode, build, check, encode and protect
//! them, or edit them as JSON.
//!
//! NAS is the protocol between a phone (UE) and the core network. The
//! messages are those of 3GPP TS 24.501 (5G) and TS 24.301 (4G), Release 19.
//!
//! The wire examples use `hex` 0.4. The first example needs no optional NAS
//! features. With `tree`, `Display` shows names for fields that it otherwise
//! prints as octets.
//!
//! ```rust
//! use oxirush_nas::Validate;
//! use oxirush_nas::identity::MobileIdentityType5gs;
//! use oxirush_nas::nas_5gs::*;
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Decode a REGISTRATION REQUEST
//!     let bytes = hex::decode("7e004179000d0102f8390000000000000010022e08a020000000000000")?;
//!     let msg = Message::decode(&bytes)?;
//!     # #[cfg(feature = "tree")]
//!     # assert_eq!(
//!     #     msg.to_string(),
//!     #     "5GMM RegistrationRequest (5gs-registration-type: {registration-type: \
//!     #      initial-registration, follow-on-request: true}, ngksi: no key, 5gs-mobile-identity: \
//!     #      suci-0-208-93-0000-0-0-0000000120, ue-security-capability: EA0 EA2 / IA2)"
//!     # );
//!
//!     // Read its IEs through typed accessors
//!     let Message::Gmm(_, GmmMessage::RegistrationRequest(reg)) = &msg else {
//!         return Err("expected a registration request".into());
//!     };
//!     let kind = reg.fgs_registration_type.registration_type();
//!     assert_eq!(kind, RegistrationTypeValue::InitialRegistration);
//!
//!     let identity = &reg.fgs_mobile_identity;
//!     assert_eq!(identity.identity_type(), Some(MobileIdentityType5gs::Suci));
//!
//!     // The PLMN identity names the network: a country code and a network code
//!     let plmn = identity.plmn().ok_or("no PLMN")?;
//!     assert_eq!((plmn.mcc(), plmn.mnc()), ("208", "93"));
//!
//!     // Check it, and encode it again
//!     assert!(msg.validate().is_empty());
//!     assert_eq!(bytes, msg.encode()?);
//!
//!     // Build the answer: REGISTRATION REJECT, cause #22, T3346 of ten minutes.
//!     // `new()` takes the mandatory IEs, `with_*()` adds the others
//!     let cause = GmmCause::from_cause(GmmCauseValue::Congestion);
//!     let t3346 = GprsTimer2::from_seconds(600)?;
//!     let reject = RegistrationReject::new(cause).with_t3346_value(t3346);
//!     let answer = Message::new_5gmm(reject);
//!     assert_eq!(
//!         answer.to_string(),
//!         "5GMM RegistrationReject (5gmm-cause: #22 (Congestion), t3346-value: 10 min)"
//!     );
//!
//!     // Encode it
//!     assert_eq!(hex::encode(answer.encode()?), "7e0044165f012a");
//!     Ok(())
//! }
//! ```
//!
//! The [README](https://github.com/linouxis9/oxirush-nas#readme) explains the
//! terms of NAS, and has an example of each task.
//!
//! # Modules
//!
//! | Module | Contents | Feature |
//! |--------|----------|---------|
//! | [`nas_5gs`] | The 5GMM and 5GSM messages of 5G: registration, authentication, PDU sessions | none |
//! | [`nas_eps`] | The EMM and ESM messages of 4G: attach, authentication, PDN connections and bearers | none |
//! | [`identity`] | PLMN, IMSI, SUCI, GUTI and the other identities | none |
//! | [`paths`] | Messages as JSON trees, and paths to their values | `tree` |
//! | [`tree`](mod@tree) | The type of a JSON tree, and the macro [`tree!`](macro@tree) | `tree` |
//!
//! The two modules have the same shape. The names follow the system:
//! `Message::new_5gmm` in 5G is `Message::new_emm` in 4G. A 5G message starts with
//! `7e` or `2e`. The first octet of a 4G message ends with `7` or `2`.
//!
//! # Messages and their IEs
//!
//! The fields of a message are its information elements (IEs). A message struct
//! has a field for each IE. An IE struct has the octets of its value in `value`,
//! and methods that read and write their meaning.
//!
//! ```rust
//! use oxirush_nas::identity::{Guti5g, Plmn};
//! use oxirush_nas::nas_5gs::*;
//!
//! // A 5G-GUTI, two tracking areas of one PLMN and two S-NSSAIs
//! let plmn = Plmn::new("208", "93").unwrap();
//! let guti = Guti5g::new(plmn, 0xca, 0x3fe, 0, 0x1122_3344).unwrap();
//! let tacs = [1, 2];
//! let slices = [SNssai::from_sst_sd(1, None), SNssai::from_sst_sd(1, Some([1, 2, 3]))];
//!
//! // REGISTRATION ACCEPT with them
//! let result = RegistrationResult::from_result(RegistrationResultValue::ThreeGppAccess);
//! let accept = RegistrationAccept::new(result)
//!     .with_fg_guti(MobileIdentity::from_guti(guti))
//!     .with_tai_list(TrackingAreaIdentityList::from_plmn_tacs(&plmn, &tacs).unwrap())
//!     .with_allowed_nssai(Nssai::from_snssais(&slices).unwrap());
//! let accept = Message::new_5gmm(accept);
//! let octets = accept.encode().unwrap();
//! assert_eq!(
//!     hex::encode(&octets),
//!     "7e0042010177000bf202f839caff8011223344540a0102f839000001000002150701010401010203"
//! );
//! # #[cfg(feature = "tree")]
//! # assert_eq!(
//! #     accept.to_string(),
//! #     "5GMM RegistrationAccept (5gs-registration-result: {result: 3gpp-access, sms-allowed: \
//! #      false, nssaa-performed: false, emergency-registered: false, disaster-roaming: false}, \
//! #      5g-guti: 5g-guti-20893caff8011223344, tai-list: [208-93-000001, 208-93-000002], \
//! #      allowed-nssai: [1, 1/010203])"
//! # );
//!
//! // The other end reads them
//! let Message::Gmm(_, GmmMessage::RegistrationAccept(read)) =
//!     Message::decode(&octets).unwrap()
//! else {
//!     unreachable!()
//! };
//! assert_eq!(read.fg_guti.unwrap().as_guti(), Some(guti));
//! assert_eq!(read.tai_list.unwrap().entries()[0].tacs(), tacs);
//! let slices = read.allowed_nssai.unwrap().parse_allowed();
//! assert_eq!((slices[1].sst, slices[1].sd), (1, Some([1, 2, 3])));
//! ```
//!
//! A getter returns the code that was received, and `Other` for a code without a
//! name. The specification gives some of these codes a meaning for the receiver:
//! `effective()` returns it. A few getters return this meaning at once. Where
//! there is a second getter that ends in `_raw`, it returns the code.
//!
//! A constructor or a setter returns a [`ValueError`] if the IE cannot hold the
//! value. A setter that returns an error does not change the IE. A constructor
//! that cannot return an error keeps only the bits of an `Other` code that fit
//! into the field.
//!
//! # Security
//!
//! With the feature `security`, a [`nas_5gs::SecurityContext`] or
//! [`nas_eps::SecurityContext`] holds the keys, the algorithms and the NAS COUNTs
//! of one UE. Functions of a context take the integrity algorithm first, then
//! the ciphering algorithm.
//!
//! ```rust
//! # #[cfg(feature = "security")] {
//! use oxirush_nas::identity::Algorithm;
//! use oxirush_nas::nas_5gs::{KAmf, Message, NasConnection, SecurityHeaderType, SecurityContext};
//! use oxirush_nas::Direction;
//!
//! // The two ends of a link have the same KAMF, the key that the UE and
//! // the network share after authentication, and the same algorithms
//! let kamf = KAmf::new(&[0x11; 32]);
//! let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
//! let mut network = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
//! let mut ue = SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
//!
//! // The network ciphers the 5GMM STATUS and then computes the MAC
//! // over the sequence number and ciphertext.
//! let status = Message::decode(&[0x7e, 0x00, 0x64, 0x16]).unwrap();
//! let header_type = SecurityHeaderType::IntegrityProtectedAndCiphered;
//! let (downlink, access) = (Direction::Downlink, NasConnection::ThreeGpp);
//! let octets = network.protect(&status, header_type, downlink, access).unwrap();
//! assert_eq!(octets.len(), 7 + 4);
//!
//! // The UE checks the MAC, deciphers and decodes
//! let received = ue.unprotect(&octets, downlink, access).map(|verified| verified.message);
//! assert!(Message::answer_to(&octets, &received, downlink).is_none());
//! assert_eq!(received.unwrap(), status);
//! # }
//! ```
//!
//! # JSON
//!
//! With the feature `tree`, a message converts to a JSON tree and back. The names
//! are those of the specification.
//!
//! ```rust
//! # #[cfg(feature = "tree")] {
//! use oxirush_nas::nas_5gs::Message;
//! use oxirush_nas::tree;
//!
//! let octets = hex::decode("7e0044165f012a").unwrap();
//! let reject = Message::decode(&octets).unwrap();
//! let tree = tree!({
//!     "message-type": "registration-reject",
//!     "5gmm-cause": "congestion",
//!     "t3346-value": 600,
//! });
//! assert_eq!(reject.to_tree(), tree);
//! assert_eq!(Message::from_tree(tree).unwrap(), reject);
//! # }
//! ```
//!
//! See [`paths`] for the rules of the tree and for edits by path.
//!
//! # Errors
//!
//! [`nas_5gs::Message::answer_to`] and [`nas_eps::Message::answer_to`] return
//! a candidate plain answer to an error. Pass the receiving direction and the
//! original result, including any decoding error. Protect the reply when required.
//!
//! The answer depends on the procedure. For example, when a mandatory IE is
//! missing, a UE answers as follows (TS 24.501 and TS 24.301 §7.5.3).
//!
//! | Received | Answer |
//! |----------|--------|
//! | DEACTIVATE EPS BEARER CONTEXT REQUEST | DEACTIVATE EPS BEARER CONTEXT ACCEPT |
//! | PDU SESSION ESTABLISHMENT ACCEPT | PDU SESSION RELEASE REQUEST |
//! | PDU SESSION RELEASE COMMAND | PDU SESSION RELEASE COMPLETE |
//!
//! Both methods also check direction, header identities and conditional IEs.
//! A network can have a choice of responses. The caller handles procedure state.
//!
//! With `tree`, [`Error::Tree`] identifies the error kind, path and member.
//! Report the kind and path. A tree or the original octets can contain secrets.
//!
//! # What decoding accepts
//!
//! | Received | Result |
//! |----------|--------|
//! | Spare bits that are set, or octets after the end of a value | Ignored |
//! | An unknown IE | Skipped |
//! | An unknown IE that the receiver must understand ("comprehension required") | Skipped. `validate()` reports it. It is an error if the message ends inside the IE |
//! | An IE that is there twice | The first one counts |
//! | An optional IE that is malformed or out of sequence | The message is read as if the IE was absent |
//! | A malformed mandatory IE | An error. `decode_lenient` can recover the message when the IE is complete |
//! | The message ends before a mandatory IE | `read_incomplete` (feature `tree`) can return a partial tree and the missing names |
//! | The message ends inside a mandatory IE | Keep the decoding error. `read_incomplete` returns `None` |
//! | A DETACH REQUEST in 4G | Both directions use one message type. `decode` guesses the direction from the contents. Give the direction to [`nas_eps::Message::decode_with`] |
//!
//! `unknown_ies()` borrows the skipped IEs. `ignored_ies()` also gives the reason
//! for each skipped IE. An unchanged message encodes to the original octets.
//!
//! # Limits
//!
//! - The crate runs no procedure, no timer and no transport.
//!   [`nas_5gs::TIMERS`] and [`nas_eps::TIMERS`] have the timer values.
//! - `validate()` checks one message. It does not know which messages came before.
//! - `encode()` accepts values that the specification does not allow, so that a
//!   test tool can send them. `validate()` reports them.
//! - Persist security state securely. Restore the same algorithms and next COUNTs
//!   for each access and direction. A context restored with null integrity needs
//!   fresh authentication before selecting a non-null integrity algorithm.
//! - Some IE types have only octets in a tree ([list][ie types without a value]).
//!
//! # Specification versions
//!
//! The messages follow TS 24.501 V19.8.0 and TS 24.301 V19.8.0. Two IEs of 5G
//! follow Release 20 (TS 24.501 V20.1.0) instead:
//!
//! | IE | This crate | Release 19 |
//! |----|------------|------------|
//! | VLAN ID of [`nas_5gs::Non3GppDeviceConnectionInformation::Ethernet`] (§9.11.4.41) | 12 bits, then 4 spare bits: VLAN 100 is `0640` | 16 bits: VLAN 100 is `0064`, which this crate reads as VLAN 6 |
//! | Bits 2 and 3 of octet 13 of the 5GMM capability (§9.11.3.1) | [`nas_5gs::GmmCapability::nssaa_epc`] and [`nas_5gs::GmmCapability::aiot_ue_reader`] | Spare, sent as 0 |
//!
//! # Features
//!
//! For `no_std`, disable the default `std` feature with `default-features = false`
//! and provide an allocator. Both `security` and `idna` work in this configuration.
//!
//! - `security` adds `SecurityContext` and depends on oxirush-security.
//! - `tree` adds JSON trees, paths and serde. It enables `std` even if you
//!   disabled the default features.
//! - `idna` checks internationalized names in a SUCI.
//!
//! Use the re-exported [`identity`] and [`tree`](mod@tree) modules to share
//! types with the codec. If you also depend directly on oxirush-utils, use
//! the same Git source and revision.
//!
//! # Related crates
//!
//! - [oxirush-ngap](https://docs.rs/oxirush-ngap) carries 5G NAS between a gNB and an AMF.
//! - [oxirush-s1ap](https://docs.rs/oxirush-s1ap) carries 4G NAS between an eNB and an MME.
//! - [oxirush-security](https://docs.rs/oxirush-security) provides authentication and key derivation.
//!
//! [`nas_5gs::SecurityContext`]: crate::nas_5gs::SecurityContext
//! [`nas_eps::SecurityContext`]: crate::nas_eps::SecurityContext
//! [`paths`]: crate::paths
//! [ie types without a value]: crate::paths#ie-types-without-a-value
// What the features `security` and `tree` have is a link where the build
// has them: the links are checked in the build of every feature, which
// docs.rs makes.
#![cfg_attr(
    not(all(feature = "security", feature = "tree")),
    allow(rustdoc::broken_intra_doc_links)
)]

#[macro_use]
extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

/// What the prelude of the standard library has of `alloc`, for the modules
/// of the crate: it is built without `std`.
mod prelude {
    pub(crate) use alloc::borrow::ToOwned;
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
}

mod common;
#[cfg(all(test, feature = "tree"))]
mod dictionary_tests;
#[cfg(all(test, feature = "tree"))]
mod edit_tests;
#[cfg(all(test, feature = "tree"))]
mod free5gc_tests;
#[cfg(all(test, feature = "tree"))]
mod message_tree_tests;
pub mod nas_5gs;
pub mod nas_eps;
#[cfg(feature = "tree")]
pub mod paths;
#[cfg(all(test, feature = "tree"))]
mod wireshark_tests;

/// The examples of the README, which the documentation tests compile and run.
#[cfg(all(doctest, feature = "tree", feature = "security"))]
#[doc = include_str!("../README.md")]
struct Readme;

// What the two systems share. What belongs to one of them is in its module:
// `nas_5gs::SecurityContext` and `nas_eps::SecurityContext`.
pub use common::{
    Decode, DecodeOptions, Direction, Encode, Error, IeFault, IeName, IgnoredIeReason,
    MAX_IE_VALUE_LENGTH, Octets, Result, Severity, UnknownIe, UnknownIes, UnknownIesIter, Validate,
    ValidationError, ValueError, ValueFault,
};
#[cfg(feature = "security")]
pub use common::{MAX_REPLAY_WINDOW, replayed_count};
/// A `SecurityContext` keeps the NAS COUNTs of a UE. You need this type to save and
/// to restore them.
#[cfg(feature = "security")]
pub use oxirush_security::NasCount;
#[cfg(feature = "security")]
pub use oxirush_security::SecurityError;
// How a decoded value keeps its octets: borrowed or copied
pub use oxirush_utils::fields::{Borrowing, Copying, IntoOwned, MakeOctets, OwnedOctets};
pub use oxirush_utils::identity;
/// To read or edit a message by path, use the functions of [`paths`]. Their paths
/// start with `/nas`.
#[cfg(feature = "tree")]
pub use oxirush_utils::tree;

#[cfg(feature = "tree")]
pub use common::message_tree::{IeRow, Incomplete};
#[cfg(feature = "tree")]
pub use common::refusal::{Refusal as TreeError, TreeErrorKind};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nas_5gs::*;

    // Test container recursive decode
    #[test]
    fn test_container_decode() {
        // SecurityModeComplete with NAS message container containing a RegistrationRequest
        let payload = hex::decode(
            "7e005e7700091511000000000000007100207e004109000d0199f9070000000000000010021001072e08a020000000000000",
        )
        .unwrap();
        let msg = Message::decode(&payload).unwrap();
        if let Message::Gmm(_, GmmMessage::SecurityModeComplete(smc)) = &msg {
            if let Some(ref container) = smc.nas_message_container {
                let inner = container.decode_as_nas_message().unwrap();
                // The container holds a RegistrationRequest
                if let Message::Gmm(hdr, _) = &inner {
                    assert_eq!(hdr.message_type, GmmMessageType::RegistrationRequest);
                } else {
                    panic!("Expected 5GMM message inside container");
                }
            } else {
                panic!("Expected NAS message container in SecurityModeComplete");
            }
        } else {
            panic!("Expected SecurityModeComplete");
        }
    }

    // ── Negative / robustness tests ──────────────────────────────────────

    #[test]
    fn test_empty_buffer() {
        assert!(Message::decode(&[]).is_err());
    }

    #[test]
    fn test_single_byte() {
        assert!(Message::decode(&[0x7e]).is_err());
    }

    #[test]
    fn test_two_bytes_5gmm() {
        // EPD + SHT but no message type
        assert!(Message::decode(&[0x7e, 0x00]).is_err());
    }

    #[test]
    fn test_unknown_epd() {
        assert!(Message::decode(&[0xFF, 0x00, 0x41]).is_err());
    }

    #[test]
    fn test_truncated_security_header() {
        // Security-protected (SHT=0x01) but not enough bytes for MAC+SN
        assert!(Message::decode(&[0x7e, 0x01, 0x00]).is_err());
    }

    #[test]
    fn test_truncated_unknown_tlv_ie() {
        // RegistrationRequest with unknown TLV IE that claims more data than available.
        // IEI 0x36 is currently unallocated in RegistrationRequest.
        let mut payload =
            hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000").unwrap();
        payload.extend_from_slice(&[0x36, 0xFF]); // Unknown IEI 0x36, length=255 but no data
        // Unknown non-comprehension-required IEs are ignored under §7.6.1;
        // with no recoverable boundary, their remaining octets are retained.
        let message = Message::decode(&payload).unwrap();
        assert_eq!(message.encode().unwrap(), payload);
    }

    #[test]
    fn test_reserved_5gmm_security_header_type_is_rejected() {
        // EPD=5GMM, spare half octet = 0, reserved SHT = 0x05.
        assert!(Message::decode(&[0x7e, 0x05, 0x41]).is_err());
    }

    #[test]
    fn test_nested_security_protected_message_is_rejected() {
        let inner_plain = Message::new_5gmm(messages::RegistrationComplete::new());
        let nested =
            Message::protect(inner_plain, SecurityHeaderType::IntegrityProtected, 0, 0).unwrap();

        assert!(Message::protect(nested, SecurityHeaderType::IntegrityProtected, 0, 1).is_err());
    }

    #[test]
    fn test_unknown_iei_tv1_skip() {
        // RegistrationRequest with unknown TV-1 IEI (0xE0, bit 8=1)
        let mut payload =
            hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000").unwrap();
        payload.push(0xE7); // Unknown TV-1 IEI — preserved (1 byte)
        let msg = Message::decode(&payload).unwrap();
        // Should still parse as RegistrationRequest
        if let Message::Gmm(_, GmmMessage::RegistrationRequest(ref reg)) = msg {
            assert_eq!(reg.unknown_ies.len(), 1);
            assert_eq!(reg.unknown_ies.get(0).unwrap().iei, 0xE7);
        } else {
            panic!("Expected RegistrationRequest");
        }
        // Round-trip preserves unknown IEs
        let re_encoded = msg.encode().unwrap();
        assert_eq!(payload, re_encoded);
    }

    #[test]
    fn test_unknown_iei_tlve_skip() {
        // RegistrationRequest with unknown TLV-E IEI (0x7D, bits 7-5 = "111")
        let mut payload =
            hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000").unwrap();
        payload.extend_from_slice(&[0x7D, 0x00, 0x02, 0xAA, 0xBB]); // TLV-E: IEI + len(2) + 2 bytes
        let msg = Message::decode(&payload).unwrap();
        if let Message::Gmm(_, GmmMessage::RegistrationRequest(ref reg)) = msg {
            assert_eq!(reg.unknown_ies.len(), 1);
            assert_eq!(reg.unknown_ies.get(0).unwrap().iei, 0x7D);
            assert_eq!(
                reg.unknown_ies.get(0).unwrap().data,
                [0x00, 0x02, 0xAA, 0xBB]
            );
        } else {
            panic!("Expected RegistrationRequest");
        }
        // Round-trip preserves unknown IEs
        let re_encoded = msg.encode().unwrap();
        assert_eq!(payload, re_encoded);
    }

    #[test]
    fn test_unknown_iei_tlv_skip() {
        // RegistrationRequest with unknown TLV IEI (0x36, bits 7-5 != "111")
        let mut payload =
            hex::decode("7e004179000d0199f9070000000000000010022e08a020000000000000").unwrap();
        payload.extend_from_slice(&[0x36, 0x03, 0x01, 0x02, 0x03]); // TLV: IEI + len(3) + 3 bytes
        let msg = Message::decode(&payload).unwrap();
        if let Message::Gmm(_, GmmMessage::RegistrationRequest(ref reg)) = msg {
            assert_eq!(reg.unknown_ies.len(), 1);
            assert_eq!(reg.unknown_ies.get(0).unwrap().iei, 0x36);
            assert_eq!(
                reg.unknown_ies.get(0).unwrap().data,
                [0x03, 0x01, 0x02, 0x03]
            );
        } else {
            panic!("Expected RegistrationRequest");
        }
        // Round-trip preserves unknown IEs
        let re_encoded = msg.encode().unwrap();
        assert_eq!(payload, re_encoded);
    }

    #[test]
    fn test_registration_reject_accepts_legacy_forbidden_tai_ieis() {
        let mut encoded = Message::new_5gmm(
            messages::RegistrationReject::new(GmmCause::from_cause(GmmCauseValue::IllegalUe))
                    .with_forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming(
                        TrackingAreaIdentityList::new(vec![0x00, 0x02, 0xf8, 0x39, 0, 0, 1]),
                    )
                    .with_forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service(
                        TrackingAreaIdentityList::new(vec![0x00, 0x02, 0xf8, 0x39, 0, 0, 2]),
                    ),
        ).encode()
        .unwrap();
        let first_iei = encoded.iter().position(|&b| b == 0x1D).unwrap();
        let second_iei = encoded.iter().position(|&b| b == 0x1E).unwrap();
        encoded[first_iei] = 0x3B;
        encoded[second_iei] = 0x3C;

        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::Gmm(_, GmmMessage::RegistrationReject(message)) => {
                assert!(
                    message
                        .forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming
                        .is_some()
                );
                assert!(message
                    .forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service
                    .is_some());
            }
            _ => panic!("expected RegistrationReject"),
        }
    }

    #[test]
    fn test_deregistration_request_ue_terminated_accepts_legacy_forbidden_tai_ieis() {
        let mut encoded = Message::new_5gmm(
            messages::DeregistrationRequestUeTerminated::new(DeRegistrationType::new(0x09))
                    .with_forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming(
                        TrackingAreaIdentityList::new(vec![0x00, 0x02, 0xf8, 0x39, 0, 0, 1]),
                    )
                    .with_forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service(
                        TrackingAreaIdentityList::new(vec![0x00, 0x02, 0xf8, 0x39, 0, 0, 2]),
                    ),
        ).encode()
        .unwrap();
        let first_iei = encoded.iter().position(|&b| b == 0x1D).unwrap();
        let second_iei = encoded.iter().position(|&b| b == 0x1E).unwrap();
        encoded[first_iei] = 0x3B;
        encoded[second_iei] = 0x3C;

        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::Gmm(_, GmmMessage::DeregistrationRequestUeTerminated(message)) => {
                assert!(
                    message
                        .forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming
                        .is_some()
                );
                assert!(message
                    .forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service
                    .is_some());
            }
            _ => panic!("expected DeregistrationRequestUeTerminated"),
        }
    }

    #[test]
    fn test_service_reject_accepts_legacy_forbidden_tai_ieis() {
        let mut encoded = Message::new_5gmm(
            messages::ServiceReject::new(GmmCause::from_cause(GmmCauseValue::IllegalUe))
                    .with_forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming(
                        TrackingAreaIdentityList::new(vec![0x00, 0x02, 0xf8, 0x39, 0, 0, 1]),
                    )
                    .with_forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service(
                        TrackingAreaIdentityList::new(vec![0x00, 0x02, 0xf8, 0x39, 0, 0, 2]),
                    ),
        ).encode()
        .unwrap();
        let first_iei = encoded.iter().position(|&b| b == 0x1D).unwrap();
        let second_iei = encoded.iter().position(|&b| b == 0x1E).unwrap();
        encoded[first_iei] = 0x3B;
        encoded[second_iei] = 0x3C;

        let decoded = Message::decode(&encoded).unwrap();
        match decoded {
            Message::Gmm(_, GmmMessage::ServiceReject(message)) => {
                assert!(
                    message
                        .forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_roaming
                        .is_some()
                );
                assert!(message
                    .forbidden_tais_for_the_list_of_fgs_forbidden_tracking_areas_for_regional_provision_of_service
                    .is_some());
            }
            _ => panic!("expected ServiceReject"),
        }
    }

    #[test]
    fn test_5gsm_header_too_short() {
        // 5GSM EPD but truncated header
        assert!(Message::decode(&[0x2e, 0x01, 0x00]).is_err());
    }

    #[test]
    fn test_encode_decode_identity_request() {
        // Build an IdentityRequest for SUCI
        let msg = Message::new_5gmm(messages::IdentityRequest::new(
            IdentityType::from_identity_type(MobileIdentityType5gs::Suci).unwrap(),
        ));
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        let re_encoded = decoded.encode().unwrap();
        assert_eq!(encoded, re_encoded);
    }

    #[test]
    fn test_encode_decode_registration_reject() {
        let msg = Message::new_5gmm(messages::RegistrationReject::new(GmmCause::from_cause(
            GmmCauseValue::IllegalUe,
        )));
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        let re_encoded = decoded.encode().unwrap();
        assert_eq!(encoded, re_encoded);
    }

    #[test]
    fn test_encode_decode_auth_failure() {
        let msg = Message::new_5gmm(
            messages::AuthenticationFailure::new(GmmCause::from_cause(GmmCauseValue::SynchFailure))
                .with_authentication_failure_parameter(AuthenticationFailureParameter::new(
                    vec![0x01; 14],
                )),
        );
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        let re_encoded = decoded.encode().unwrap();
        assert_eq!(encoded, re_encoded);
    }

    #[test]
    fn test_encode_decode_deregistration() {
        let msg = Message::new_5gmm(messages::DeregistrationRequestUeOriginating::new(
            DeRegistrationType::new(0x09), // switch_off=1, 3GPP access
            KeySetIdentifier::new(0),
            MobileIdentity::from_guti(
                Guti5g::new(
                    Plmn::from_digits([2, 0, 8], &[9, 3]).unwrap(),
                    0x02,
                    0x40,
                    0x00,
                    0xDEADBEEF,
                )
                .unwrap(),
            ),
        ));
        let encoded = msg.encode().unwrap();
        let decoded = Message::decode(&encoded).unwrap();
        let re_encoded = decoded.encode().unwrap();
        assert_eq!(encoded, re_encoded);
    }

    #[test]
    fn test_message_protect_rejects_plain_5gsm_inner_message() {
        let inner = Message::new_5gsm(
            messages::PduSessionEstablishmentRequest::new(
                IntegrityProtectionMaximumDataRate::from_rates(
                    MaxDataRate::FullRate,
                    MaxDataRate::FullRate,
                ),
            ),
            1,
            1,
        );

        assert!(Message::protect(inner, SecurityHeaderType::IntegrityProtected, 0, 0).is_err());
    }

    #[test]
    fn test_security_protected_plain_5gsm_is_reported_by_validation() {
        let inner = Message::new_5gsm(
            messages::PduSessionEstablishmentRequest::new(
                IntegrityProtectionMaximumDataRate::from_rates(
                    MaxDataRate::FullRate,
                    MaxDataRate::FullRate,
                ),
            ),
            1,
            1,
        )
        .encode()
        .unwrap();

        let mut protected = vec![0x7E, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
        protected.extend_from_slice(&inner);

        let message = Message::decode(&protected).unwrap();
        assert!(
            message
                .validate()
                .iter()
                .any(|finding| finding.field == "plain_fgs_nas_message")
        );
        assert_eq!(message.encode().unwrap(), protected);
    }

    #[test]
    fn test_message_protect_rejects_invalid_new_context_sht_for_non_security_mode_command() {
        let inner = Message::new_5gmm(messages::RegistrationComplete::new());

        assert!(
            Message::protect(
                inner,
                SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext,
                0,
                0,
            )
            .is_err()
        );
    }

    #[test]
    fn test_message_protect_rejects_invalid_ciphered_new_context_sht_for_non_security_mode_complete()
     {
        let inner = Message::new_5gmm(messages::RegistrationComplete::new());

        assert!(
            Message::protect(
                inner,
                SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext,
                0,
                0,
            )
            .is_err()
        );
    }
}
