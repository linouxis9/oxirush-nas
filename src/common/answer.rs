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

//! What a receiver does with a message that it received.

/// What a receiver does with a message (TS 24.501 and TS 24.301 clause 7).
///
/// `nas_5gs::Message::answer_to` and `nas_eps::Message::answer_to` return it.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer<M> {
    /// The message has no error of clause 7: process it.
    NoError,
    /// The receiver ignores the message.
    Ignore,
    /// The receiver sends this plain message.
    Send(M),
}

impl<M> Answer<M> {
    /// Returns the message to send, if there is one.
    pub fn into_message(self) -> Option<M> {
        match self {
            Self::Send(message) => Some(message),
            Self::NoError | Self::Ignore => None,
        }
    }
}
