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

//! EPS NAS codec per 3GPP TS 24.301.
//!
//! The messages, their IEs and the values of those, with the same interface
//! as [`crate::nas_5gs`]. Definitions follow the chapter 8 and 9 tables of
//! TS 24.301. What both systems share is at the [root of the crate](crate).
//!
//! # Example
//!
//! ```rust
//! use oxirush_nas::Validate;
//! use oxirush_nas::nas_eps::*;
//!
//! // Decode an ATTACH REQUEST with an IMSI and a PDN CONNECTIVITY REQUEST
//! let bytes = hex::decode("07410108298039000000001002e0e000040201d031").unwrap();
//! let msg = Message::decode(&bytes).unwrap();
//! # #[cfg(feature = "tree")]
//! assert_eq!(
//!     msg.to_string(),
//!     "EMM AttachRequest (eps-attach-type: eps-attach, nas-key-set-identifier: 0, \
//!      eps-mobile-identity: imsi-208930000000001, ue-network-capability: EEA0 EEA1 EEA2 / \
//!      EIA0 EIA1 EIA2, esm-message-container: ESM (EBI=0, PTI=1) PdnConnectivityRequest \
//!      (request-type: initial, pdn-type: ipv4v6))"
//! );
//! assert!(msg.validate().is_empty());
//!
//! // Read its IEs, and the ESM message in its container
//! if let Message::Emm(_, EmmMessage::AttachRequest(request)) = &msg {
//!     let imsi = request.eps_mobile_identity.as_imsi().unwrap();
//!     assert_eq!(imsi.as_str(), "208930000000001");
//!     assert!(request.ue_network_capability.supports_eea(2));
//!
//!     let esm = request.esm_message_container.decode_as_esm_message().unwrap();
//!     # #[cfg(feature = "tree")]
//!     assert_eq!(
//!         esm.to_string(),
//!         "ESM (EBI=0, PTI=1) PdnConnectivityRequest (request-type: initial, pdn-type: ipv4v6)"
//!     );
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
