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

//! The NAS messages of 4G (EPS), and their IEs, from 3GPP TS 24.301.
//!
//! EMM messages manage the UE: attach, authentication, security. ESM messages
//! manage its PDN connections and bearers. [`nas_5gs`](crate::nas_5gs) has the
//! same functions for 5G.
//!
//! This example uses `hex` 0.4 and needs no optional NAS features.
//!
//! ```rust
//! use oxirush_nas::Validate;
//! use oxirush_nas::nas_eps::*;
//!
//! // Decode an ATTACH REQUEST with an IMSI and a PDN CONNECTIVITY REQUEST
//! let bytes = hex::decode("07410108298039000000001002e0e000040201d031").unwrap();
//! let msg = Message::decode(&bytes).unwrap();
//! # #[cfg(feature = "tree")]
//! # assert_eq!(
//! #     msg.to_string(),
//! #     "EMM AttachRequest (eps-attach-type: eps-attach, nas-key-set-identifier: 0, \
//! #      eps-mobile-identity: imsi-208930000000001, ue-network-capability: EEA0 EEA1 EEA2 / \
//! #      EIA0 EIA1 EIA2, esm-message-container: ESM (EBI=0, PTI=1) PdnConnectivityRequest \
//! #      (request-type: initial, pdn-type: ipv4v6))"
//! # );
//! assert!(msg.validate().is_empty());
//!
//! // Read its IEs, and the ESM message in its container
//! if let Message::Emm(_, EmmMessage::AttachRequest(request)) = &msg {
//!     let imsi = request.eps_mobile_identity.as_imsi().unwrap();
//!     assert_eq!(imsi.as_str(), "208930000000001");
//!     assert!(request.ue_network_capability.supports_eea(2));
//!
//!     let esm = request.esm_message_container.decode_as_esm_message().unwrap();
//!     assert!(matches!(&esm, Message::Esm(_, EsmMessage::PdnConnectivityRequest(_))));
//!     # #[cfg(feature = "tree")]
//!     # assert_eq!(
//!     #     esm.to_string(),
//!     #     "ESM (EBI=0, PTI=1) PdnConnectivityRequest (request-type: initial, pdn-type: ipv4v6)"
//!     # );
//! }
//!
//! // It encodes to the octets that were decoded
//! assert_eq!(bytes, msg.encode().unwrap());
//!
//! // Build an ATTACH REJECT, cause #3, and encode it
//! let cause = EmmCause::from_cause(EmmCauseValue::IllegalUe);
//! let reject = AttachReject::new(cause);
//! let answer = Message::new_emm(reject);
//! assert_eq!(answer.encode().unwrap(), [0x07, 0x44, 0x03]);
//! ```
//!
//! # Attach a UE
//!
//! Enable `security` and `tree` for this example.
//! The network authenticates the UE and starts NAS security. The UE accepts
//! the default bearer in ATTACH COMPLETE. The keys come from
//! [oxirush-security](https://docs.rs/oxirush-security).
//!
//! ```rust
//! # #[cfg(all(feature = "security", feature = "tree"))] {
//! use oxirush_nas::Direction;
//! use oxirush_nas::identity::{Algorithm, Plmn};
//! use oxirush_nas::nas_eps::*;
//! use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
//! use oxirush_security::nas_eps::derive_kasme;
//! use oxirush_security::Rand;
//!
//! let k = K::from_slice(&hex::decode("465b5ce8b199b49faa5f0a2ee238a6bc")?)?;
//! let opc = Opc::from_slice(&hex::decode("cd63cb71954a9f4e48a5994e37a02baf")?)?;
//! let subscriber = Milenage::new(&k, &opc);
//!
//! // ATTACH REQUEST, plain, with an IMSI
//! let octets = hex::decode("07410108298039000000001002e0e000040201d031")?;
//! let attach = Message::decode(&octets)?;
//! assert_eq!(
//!     attach.to_string(),
//!     "EMM AttachRequest (eps-attach-type: eps-attach, nas-key-set-identifier: 0, \
//!      eps-mobile-identity: imsi-208930000000001, ue-network-capability: EEA0 EEA1 EEA2 / \
//!      EIA0 EIA1 EIA2, esm-message-container: ESM (EBI=0, PTI=1) PdnConnectivityRequest \
//!      (request-type: initial, pdn-type: ipv4v6))"
//! );
//! let Message::Emm(_, EmmMessage::AttachRequest(request)) = &attach else {
//!     unreachable!()
//! };
//!
//! // AUTHENTICATION REQUEST, then the RES of the USIM against XRES
//! let rand = Rand::from_slice(&hex::decode("23553cbe9637a89d218ae64dae47bf35")?)?;
//! let amf = Amf::new(&[0xb9, 0xb9]);
//! let vector = subscriber.authentication_vector(&rand, &Sqn::try_from(32)?, &amf);
//! let ksi = KeySetIdentifier::from_key_set_identifier(KeySetIdentifierValue::Native(0))?;
//! let challenge = AuthenticationRequest::new(
//!     ksi,
//!     AuthenticationParameterRand::from_rand(*rand.as_octets()),
//!     AuthenticationParameterAutn::from_autn(*vector.autn().as_octets()),
//! );
//! assert_eq!(
//!     Message::new_emm(challenge).to_string(),
//!     "EMM AuthenticationRequest (nas-key-set-identifier-asme: 0, \
//!      authentication-parameter-rand: 23553cbe9637a89d218ae64dae47bf35, \
//!      authentication-parameter-autn: aa689c648350b9b9a4a8043ac07aa7e0)"
//! );
//! let usim = subscriber.check_autn(&rand, vector.autn())?;
//! assert!(vector.xres().accepts(usim.res()));
//!
//! // KASME, from the CK, the IK and the AUTN of the vector and the serving network
//! let kasme = derive_kasme(vector.ck(), vector.ik(), Plmn::new("208", "93")?, vector.autn());
//! let (eia, eea) = (Algorithm::Aes, Algorithm::Snow3g);
//! let mut mme_context = SecurityContext::from_fresh_kasme(&kasme, eia, eea)?;
//! let mut ue_context = SecurityContext::from_fresh_kasme(&kasme, eia, eea)?;
//!
//! // SECURITY MODE COMMAND replays the algorithms of the UE network capability
//! let capability =
//!     UeSecurityCapability::from_ue_network_capability(&request.ue_network_capability);
//! let algorithms = mme_context.selected_algorithms();
//! let command = Message::new_emm(SecurityModeCommand::new(algorithms, ksi, capability));
//! let header = SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext;
//! let sent = mme_context.protect(&command, header, Direction::Downlink)?;
//! assert_eq!(
//!     ue_context.unprotect(&sent, Direction::Downlink)?.message.to_string(),
//!     "EMM SecurityModeCommand (selected-nas-security-algorithms: EEA1 EIA2, \
//!      nas-key-set-identifier: 0, replayed-ue-security-capabilities: EEA0 EEA1 EEA2 / \
//!      EIA0 EIA1 EIA2)"
//! );
//!
//! // SECURITY MODE COMPLETE, then the ATTACH ACCEPT with the default bearer
//! let complete = Message::new_emm(SecurityModeComplete::new());
//! let header = SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext;
//! let sent = ue_context.protect(&complete, header, Direction::Uplink)?;
//! assert_eq!(mme_context.unprotect(&sent, Direction::Uplink)?.message, complete);
//! let accept = "07420121060002f839000100155201c101090908696e7465726e657405010a000001";
//! let accept = hex::decode(accept)?;
//! let accept = Message::decode(&accept)?;
//! let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
//! let sent = mme_context.protect(&accept, header, Direction::Downlink)?;
//! assert_eq!(
//!     ue_context.unprotect(&sent, Direction::Downlink)?.message.to_string(),
//!     "EMM AttachAccept (eps-attach-result: eps-only, t3412-value: 1 min, tai-list: \
//!      [208-93-0001], esm-message-container: ESM (EBI=5, PTI=1) \
//!      ActivateDefaultEpsBearerContextRequest (eps-qos: QCI 9, access-point-name: internet, \
//!      pdn-address: IPv4 10.0.0.1))"
//! );
//!
//! // The UE acknowledges bearer 5 without a PTI. It keeps its uplink COUNT.
//! let (bearer_id, pti) = (5, 0);
//! let bearer = ActivateDefaultEpsBearerContextAccept::new();
//! let answer = Message::new_esm(bearer, bearer_id, pti);
//! let container = EsmMessageContainer::from_esm_message(&answer)?;
//! let complete = Message::new_emm(AttachComplete::new(container));
//! let sent = ue_context.protect(&complete, header, Direction::Uplink)?;
//! let verified = mme_context.unprotect(&sent, Direction::Uplink)?;
//! assert_eq!(verified.count.get(), 1);
//! assert_eq!(verified.message, complete);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub(crate) mod ie;
#[cfg(feature = "tree")]
pub(crate) mod message_tree;
pub(crate) mod message_types;
pub(crate) mod messages;
#[cfg(feature = "security")]
pub(crate) mod security;
pub(crate) mod timers;
pub(crate) mod types;
pub(crate) mod validate;

#[cfg(feature = "tree")]
pub use crate::common::message_tree::Incomplete;
pub use ie::*;
pub use message_types::*;
pub use messages::*;
#[cfg(feature = "security")]
pub use oxirush_security::nas_eps::{KAsme, KNasEnc, KNasInt, Nh, ReEstablishmentNasMac};
#[cfg(feature = "security")]
pub use security::{SecurityContext, Verified};
pub use timers::*;
pub use types::*;
