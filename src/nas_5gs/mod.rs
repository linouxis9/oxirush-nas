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
//! The [README](https://github.com/linouxis9/oxirush-nas#register-a-ue) registers
//! a UE, from its REGISTRATION REQUEST to the REGISTRATION ACCEPT.
//!
//! [`GmmMessageType`] and [`GsmMessageType`] list the IEs of a message, the
//! messages that it answers and the timers that it starts.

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
#[cfg(feature = "tree")]
pub use message_tree::{check_path, enumerated_at};
#[cfg(feature = "security")]
pub use oxirush_security::nas_5gs::{KAmf, KNasEnc, KNasInt, NasConnection};
#[cfg(feature = "security")]
pub use security::{SecurityContext, Verified};
