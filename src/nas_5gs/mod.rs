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

//! The NAS messages of 5G (5GS), and their IEs, from 3GPP TS 24.501.
//!
//! 5GMM messages manage the UE: registration, authentication, security. 5GSM
//! messages manage its PDU sessions. [`nas_eps`](crate::nas_eps) has the same
//! functions for 4G.
//!
//! The [root of the crate](crate) has examples that decode, build and protect
//! messages.
//!
//! # Message types and their tables
//!
//! A message type lists the IEs of its message, the messages that it answers and
//! the timers that it starts.
//!
//! ```rust
//! # #[cfg(feature = "tree")] {
//! use oxirush_nas::nas_5gs::*;
//!
//! // The IEs of a REGISTRATION REJECT: the mandatory one, then the optional
//! // ones with their IEIs
//! let rows: Vec<String> = (GmmMessageType::RegistrationReject.ies().iter())
//!     .map(|row| format!("{} {:02x?} {}", row.name, row.iei, row.mandatory))
//!     .collect();
//! assert_eq!(rows.len(), 16);
//! let first = ["5gmm-cause [] true", "t3346-value [5f] false", "t3502-value [16] false"];
//! assert_eq!(rows[..3], first);
//!
//! // The IEs that a SERVICE REQUEST sends in clear, outside its container
//! let cleartext = GmmMessageType::ServiceRequest.cleartext_ies();
//! assert_eq!(cleartext, Some(&["ngksi", "service-type", "5g-s-tmsi"][..]));
//!
//! // A REGISTRATION COMPLETE answers the ACCEPT, which answers the REQUEST
//! let accept = GmmMessageType::RegistrationAccept;
//! assert_eq!(GmmMessageType::RegistrationComplete.answers(), [accept]);
//! assert_eq!(accept.answers(), [GmmMessageType::RegistrationRequest]);
//!
//! // The REQUEST starts T3510 in the UE, and T3519 when it has a fresh SUCI
//! let timers = GmmMessageType::RegistrationRequest.timers(TimerSide::Ue);
//! let values: Vec<_> = timers.iter().map(|timer| (timer.name, timer.seconds)).collect();
//! assert_eq!(values, [("T3510", Some(15)), ("T3519", Some(60))]);
//!
//! // The SERVICE REQUEST of 4G has no message type: its struct has the timers
//! let timers = oxirush_nas::nas_eps::ServiceRequest::timers(TimerSide::Ue);
//! let t3417 = timers.first().ok_or("no timer")?;
//! assert_eq!((t3417.name, t3417.seconds), ("T3417", Some(5)));
//! assert!(oxirush_nas::nas_eps::EmmMessageType::ServiceAccept.answers_service_request());
//!
//! // A receiver reads the undefined registration type 0 as an initial registration
//! let mut kind = RegistrationType::default();
//! kind.set_registration_type(RegistrationTypeValue::Other(0))?;
//! let initial = RegistrationTypeValue::InitialRegistration;
//! assert_eq!(kind.registration_type().effective(), initial);
//!
//! // 8 does not fit in the three bits of the field
//! let refused = kind.set_registration_type(RegistrationTypeValue::Other(8)).unwrap_err();
//! assert_eq!(
//!     refused.to_string(),
//!     "5GS registration type value: 8 is more than 7, the most that its bits hold"
//! );
//! assert_eq!(kind.value, 0x00);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub(crate) mod ie;
#[cfg(feature = "tree")]
pub(crate) mod message_tree;
pub(crate) mod message_types;
pub(crate) mod messages;
pub(crate) mod payload;
pub(crate) mod timers;
pub(crate) mod types;
pub(crate) mod validate;

#[cfg(feature = "security")]
pub(crate) mod security;

pub use ie::*;
pub use message_types::*;
pub use messages::*;
pub use payload::*;
pub use timers::*;
pub use types::*;

#[cfg(feature = "tree")]
pub use crate::common::message_tree::Incomplete;
#[cfg(feature = "security")]
pub use oxirush_security::nas_5gs::{KAmf, KNasEnc, KNasInt, NasConnection};
#[cfg(feature = "security")]
pub use security::{SecurityContext, Verified};
