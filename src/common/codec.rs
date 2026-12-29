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

//! Shared NAS codec traits, errors, and wire helpers.

use crate::common::Direction;
use crate::common::display::Hidden;
use crate::common::names::printed;
use crate::prelude::*;
use core::fmt;
use oxirush_utils::fields::{Borrowing, MakeOctets};
use oxirush_utils::identity::{PduSessionId, Pti};

/// Why a message or an IE does not decode, encode or verify.
///
/// Chapter 7 of TS 24.501 and TS 24.301 says what a receiver does with a faulty
/// message. `Message::answer_to` returns its answer.
///
/// ```
/// use oxirush_nas::Error;
/// use oxirush_nas::nas_5gs::Message;
///
/// // A message too short to have a message type, which a receiver ignores
/// let error = Message::decode(&[0x7e, 0x00]).unwrap_err();
/// assert!(matches!(error, Error::MessageTooShort));
///
/// // A REGISTRATION REQUEST whose 5G-GUTI is one octet short: cause #96
/// let octets = hex::decode("7e004179000af202f839cafe001122332e02a020")?;
/// let error = Message::decode(&octets).unwrap_err();
/// assert!(matches!(error, Error::InvalidMandatoryIe { .. }));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum Error {
    /// The octets end inside a value. This is the error of an IE that is
    /// decoded alone.
    BufferTooShort,

    /// The message type does not exist. A receiver answers with a STATUS
    /// message and cause #97 (§7.4).
    UnknownMessageType(u8),

    /// The message or the tree cannot be encoded. The text says why.
    EncodingError(String),

    /// A NAS tree or a path operation failed. The error gives the kind,
    /// path and reason.
    #[cfg(feature = "tree")]
    Tree(oxirush_utils::tree::Error),

    /// The octets are not what was expected. The text says why.
    DecodingError(String),

    /// The message does not have the optional IE that you asked for, as in
    /// `reject.eap_message()?`.
    Missing(crate::Missing),

    /// The message is another one than the one that you asked for, as in
    /// `message.body::<RegistrationReject>()?`.
    WrongMessage(Box<crate::WrongMessage>),

    /// The message ends inside its header. A receiver ignores it (§7.2).
    MessageTooShort,

    /// The first octet is not that of a message of this system. A receiver
    /// ignores the message.
    ///
    /// A 5G message starts with `7e` or `2e`. The first octet of a 4G message
    /// ends with `7` or `2`.
    UnknownProtocolDiscriminator(u8),

    /// The security header type is reserved (table 9.3.1).
    ReservedSecurityHeaderType(u8),

    /// The type of a 5GSM or ESM message does not exist. A receiver answers
    /// with a STATUS message, cause #97 (§7.4).
    UnknownSessionMessageType {
        /// The PDU session identity or the EPS bearer identity.
        identity: u8,
        /// The procedure transaction identity.
        pti: Pti,
        /// The message type.
        message_type: u8,
    },

    /// The PDU session identity of a 5GSM message is above 15 (TS 24.501
    /// §7.3.2).
    ///
    /// A network rejects a request to modify or release this session with cause
    /// #43. It ignores any other message, and so does a UE.
    ReservedPduSessionIdentity {
        /// The PDU session identity.
        identity: PduSessionId,
        /// The procedure transaction identity.
        pti: Pti,
        /// The message type.
        message_type: u8,
    },

    /// A mandatory IE is missing or malformed. A receiver answers with cause
    /// #96 (§7.5).
    InvalidMandatoryIe {
        /// The IE and its message.
        ie: &'static IeName,
        /// What is wrong with the IE.
        fault: IeFault,
        /// More about a value that is malformed, if there is more to say.
        reason: Option<Box<String>>,
    },

    /// The message ends inside an unknown IE that the receiver must understand.
    /// A receiver answers with cause #96 (§7.5.1 and §7.6.1).
    UnknownIeCutShort {
        /// The IEI of the IE.
        iei: u8,
        /// The number of octets from the IEI to the end of the message.
        octets: usize,
    },

    /// The message has an unknown IE that the receiver must understand. A
    /// receiver answers with cause #96 (§7.5.1).
    ///
    /// `Message::decode` accepts the message. `Message::comprehended` returns
    /// this error.
    NotComprehended {
        /// The IEI of the IE.
        iei: u8,
    },

    /// Every NAS COUNT of this direction was used. The context needs new keys
    /// (§4.4.3.5).
    ///
    /// For a received message, it can also mean that the sequence number needs
    /// a COUNT above the last one. The MAC was not checked.
    ///
    /// Reselecting algorithms can also fail if a COUNT may have wrapped
    /// under null integrity. Authenticate again to get fresh keys.
    NasCountExhausted,

    /// The MAC is right, but the message does not decode or is not allowed. Its
    /// NAS COUNT was used.
    ///
    /// `Message::answer_to_refused` returns the answer.
    AuthenticMessageRefused {
        /// What is wrong with the message.
        error: Box<Error>,
        /// The plain octets of the message. `Debug` prints only their length,
        /// because they can contain a password.
        plain: Box<[u8]>,
    },

    /// The security context does not do this. The text says why, such as
    /// ciphering without integrity, or a header type that protects nothing.
    SecurityRefused(String),

    /// The MAC is wrong, or the message is a replay. The security context did
    /// not change.
    ///
    /// A receiver still processes some messages in this case, such as an ATTACH
    /// REQUEST (§4.4.4.3). Read them with `Message::decode`.
    IntegrityCheckFailed,
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut tuple =
            |name: &str, value: &dyn fmt::Debug| f.debug_tuple(name).field(value).finish();
        match self {
            Self::BufferTooShort => f.write_str("BufferTooShort"),
            Self::UnknownMessageType(kind) => tuple("UnknownMessageType", kind),
            Self::EncodingError(why) => tuple("EncodingError", why),
            #[cfg(feature = "tree")]
            Self::Tree(error) => tuple("Tree", error),
            Self::DecodingError(why) => tuple("DecodingError", why),
            Self::Missing(missing) => tuple("Missing", missing),
            Self::WrongMessage(wrong) => tuple("WrongMessage", wrong),
            Self::MessageTooShort => f.write_str("MessageTooShort"),
            Self::UnknownProtocolDiscriminator(octet) => {
                tuple("UnknownProtocolDiscriminator", octet)
            }
            Self::ReservedSecurityHeaderType(kind) => tuple("ReservedSecurityHeaderType", kind),
            Self::UnknownSessionMessageType {
                identity,
                pti,
                message_type,
            } => (f.debug_struct("UnknownSessionMessageType"))
                .field("identity", identity)
                .field("pti", pti)
                .field("message_type", message_type)
                .finish(),
            Self::ReservedPduSessionIdentity {
                identity,
                pti,
                message_type,
            } => (f.debug_struct("ReservedPduSessionIdentity"))
                .field("identity", identity)
                .field("pti", pti)
                .field("message_type", message_type)
                .finish(),
            Self::InvalidMandatoryIe { ie, fault, reason } => (f
                .debug_struct("InvalidMandatoryIe"))
            .field("ie", ie)
            .field("fault", fault)
            .field("reason", reason)
            .finish(),
            Self::UnknownIeCutShort { iei, octets } => (f.debug_struct("UnknownIeCutShort"))
                .field("iei", iei)
                .field("octets", octets)
                .finish(),
            Self::NotComprehended { iei } => (f.debug_struct("NotComprehended"))
                .field("iei", iei)
                .finish(),
            Self::NasCountExhausted => f.write_str("NasCountExhausted"),
            Self::AuthenticMessageRefused { error, plain } => (f
                .debug_struct("AuthenticMessageRefused"))
            .field("error", error)
            .field("plain", &Hidden(plain.len()))
            .finish(),
            Self::SecurityRefused(why) => tuple("SecurityRefused", why),
            Self::IntegrityCheckFailed => f.write_str("IntegrityCheckFailed"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("the octets end inside the value"),
            Self::UnknownMessageType(kind) => write!(f, "unknown message type {kind:#04x}"),
            Self::EncodingError(why) => write!(f, "cannot encode: {why}"),
            #[cfg(feature = "tree")]
            Self::Tree(error) => write!(f, "cannot encode: {error}"),
            Self::DecodingError(why) => write!(f, "cannot decode: {why}"),
            Self::Missing(missing) => write!(f, "{missing}"),
            Self::WrongMessage(wrong) => write!(f, "{wrong}"),
            Self::MessageTooShort => f.write_str("the octets end inside the header of the message"),
            Self::UnknownProtocolDiscriminator(octet) => {
                f.write_str(&unknown_protocol_discriminator(*octet))
            }
            Self::ReservedSecurityHeaderType(kind) => {
                write!(f, "reserved security header type {kind}")
            }
            Self::UnknownSessionMessageType {
                identity,
                pti,
                message_type,
            } => write!(
                f,
                "unknown session management message type {message_type:#04x} (identity \
                 {identity}, PTI {pti})"
            ),
            Self::ReservedPduSessionIdentity {
                identity,
                pti,
                message_type,
            } => write!(
                f,
                "reserved PDU session identity {identity} (PTI {pti}, message type \
                 {message_type:#04x})"
            ),
            Self::InvalidMandatoryIe { ie, fault, reason } => {
                write!(f, "mandatory IE `{ie}` of {} {fault}", ie.message)?;
                match reason {
                    Some(reason) => write!(f, ": {reason}"),
                    None => Ok(()),
                }
            }
            Self::UnknownIeCutShort { iei, octets } => write!(
                f,
                "the unknown IE {iei:#04x}, encoded as \"comprehension required\", is cut \
                 short: the message ends {octets} octet{} after its start",
                if *octets == 1 { "" } else { "s" }
            ),
            Self::NotComprehended { iei } => write!(
                f,
                "the unknown IE {iei:#04x} is encoded as \"comprehension required\""
            ),
            Self::NasCountExhausted => {
                f.write_str("no NAS COUNT that is certainly unused is left for these keys")
            }
            Self::AuthenticMessageRefused { error, .. } => {
                write!(f, "the message is authentic, but it is refused: {error}")
            }
            Self::SecurityRefused(why) => f.write_str(why),
            Self::IntegrityCheckFailed => f.write_str(
                "the message authentication code does not match: the message was changed or \
                     repeated, or the key, the algorithms or the direction differ",
            ),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::AuthenticMessageRefused { error, .. } => Some(&**error),
            #[cfg(feature = "tree")]
            Self::Tree(error) => Some(error),
            _ => None,
        }
    }
}

/// `?` converts the error of a constructor, so that a function that builds and
/// encodes a message needs one error type.
///
/// ```
/// use oxirush_nas::nas_5gs::*;
/// use oxirush_nas::Error;
///
/// fn reject(t3346: u64) -> Result<Vec<u8>, Error> {
///     let mut reject = RegistrationReject::new(GmmCause::from(GmmCauseValue::Congestion));
///     reject.set_t3346_value(GprsTimer2::from_seconds(t3346)?);
///     Message::new_5gmm(reject).encode()
/// }
/// assert_eq!(reject(600)?, [0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2a]);
/// assert_eq!(
///     reject(601).unwrap_err().to_string(),
///     "cannot encode: invalid seconds: expected a multiple of 2 s up to 62 s, of 1 min up to \
///      31 min, or of 6 min up to 186 min, found 601"
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
impl From<crate::common::ValueError> for Error {
    fn from(error: crate::common::ValueError) -> Self {
        Self::EncodingError(error.to_string())
    }
}

impl From<crate::Missing> for Error {
    fn from(missing: crate::Missing) -> Self {
        Self::Missing(missing)
    }
}

impl From<crate::WrongMessage> for Error {
    fn from(wrong: crate::WrongMessage) -> Self {
        Self::WrongMessage(Box::new(wrong))
    }
}

/// `?` converts the error of a path too, so that a function that edits the tree
/// of a message needs one error type.
///
/// ```
/// use oxirush_nas::{Error, nas_5gs::Message, paths, tree, tree::Value};
///
/// fn with_cause(message: &[u8], cause: Value) -> Result<Vec<u8>, Error> {
///     let message = Message::decode(message)?;
///     let mut tree = message.to_tree();
///     paths::set(&mut tree, "/nas/5gmm-cause", cause)?;
///     message.with_tree(tree)?.encode()
/// }
/// // 5GMM STATUS, cause #22 "congestion"
/// let status = [0x7e, 0x00, 0x64, 0x16];
/// assert_eq!(with_cause(&status, tree!("illegal-ue"))?, [0x7e, 0x00, 0x64, 0x03]);
/// # Ok::<(), Error>(())
/// ```
#[cfg(feature = "tree")]
impl From<oxirush_utils::tree::Error> for Error {
    fn from(error: oxirush_utils::tree::Error) -> Self {
        Self::Tree(error)
    }
}

/// An IE of a message, in an error.
///
/// It prints as the specification writes it, such as `5gs-mobile-identity`.
///
/// ```
/// use oxirush_nas::IeName;
///
/// let ie = IeName { message: "RegistrationRequest", field: "fgs_mobile_identity" };
/// assert_eq!(ie.to_string(), "5gs-mobile-identity");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IeName {
    /// The name of the message struct, such as `RegistrationRequest`.
    pub message: &'static str,
    /// The field of the message struct, such as `fgs_mobile_identity`.
    pub field: &'static str,
}

impl fmt::Display for IeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&printed(self.field))
    }
}

/// What is wrong with a mandatory IE.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IeFault {
    /// The message ends before the IE.
    Missing,
    /// The message ends inside the IE.
    Truncated,
    /// The IE is shorter than the message allows.
    TooShort,
    /// The value of the IE is malformed.
    Syntax,
}

impl fmt::Display for IeFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "is missing: the message ends before it",
            Self::Truncated => "is cut short: the message ends inside it",
            Self::TooShort => "is shorter than its message allows",
            Self::Syntax => "has a malformed value",
        })
    }
}

/// The error of a message whose IE `ie`, of half an octet, has the value `value`.
#[cold]
pub(crate) fn wide_half_octet(value: u8, ie: &str) -> Error {
    Error::EncodingError(format!(
        "expected at most 0x0f, found {value:#04x} at /nas/{ie}"
    ))
}

/// The text of [`Error::UnknownProtocolDiscriminator`]. It names the other
/// decoder for an octet that starts a message of the other system.
fn unknown_protocol_discriminator(octet: u8) -> String {
    let (message, module) = match (octet, octet & 0x0f) {
        (0x7e, _) => ("a 5GMM", "nas_5gs"),
        (0x2e, _) => ("a 5GSM", "nas_5gs"),
        (_, 7) => ("an EMM", "nas_eps"),
        (_, 2) => ("an ESM", "nas_eps"),
        _ => return format!("unknown protocol discriminator {octet:#04x}"),
    };
    format!(
        "unknown protocol discriminator {octet:#04x}, which starts {message} message: decode it \
         with `{module}`"
    )
}

/// A [`Result`](core::result::Result) with the [`Error`] of this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a message or an IE.
///
/// A message is its header and its IEs. An IE is its value, after its length if
/// it has one. The message writes the IEI before an optional IE.
///
/// ```
/// use oxirush_nas::{Decode, Encode};
/// use oxirush_nas::nas_5gs::Dnn;
///
/// // A DNN without its IEI: its length indicator, then its labels
/// let dnn = Dnn::from_string("internet")?;
/// let octets = dnn.encode()?;
/// assert_eq!(hex::encode(&octets), "0908696e7465726e6574");
/// assert_eq!(Dnn::decode(&octets)?, dnn);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait Encode {
    /// Appends the encoding to `out`.
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()>;

    /// Returns the length of the encoding.
    fn encoded_len(&self) -> usize;

    /// Returns the capacity that [`encode`](Self::encode) reserves.
    ///
    /// It is [`encoded_len`](Self::encoded_len), or an estimate that is faster
    /// to compute.
    fn encoded_capacity(&self) -> usize {
        self.encoded_len()
    }

    /// Returns the encoding.
    fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.encoded_capacity());
        self.encode_into(&mut out)?;
        Ok(out)
    }
}

/// Decodes a message or an IE.
///
/// The value borrows the octets that it was decoded from. Call
/// [`into_owned()`](crate::IntoOwned::into_owned) to keep it.
///
/// ```
/// use oxirush_nas::Decode;
/// use oxirush_nas::nas_5gs::Dnn;
///
/// // A DNN at the front of more octets: decode_from leaves them, decode refuses them
/// let octets = hex::decode("0908696e7465726e6574ff")?;
/// let mut input = &octets[..];
/// let dnn = Dnn::decode_from(&mut input)?;
/// assert_eq!(dnn.as_string().as_deref(), Some("internet"));
/// assert_eq!(input, [0xff]);
/// assert!(Dnn::decode(&octets).is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait Decode<'a>: Sized {
    /// Decodes a value from the start of `input`, and moves `input` past it.
    ///
    /// `M` says whether the value borrows its octets ([`Borrowing`]) or copies
    /// them ([`Copying`](crate::Copying)).
    fn decode_from_with<'i, M: MakeOctets<'i, 'a>>(input: &mut &'i [u8]) -> Result<Self>;

    /// Decodes a value from the start of `input`, and moves `input` past it.
    fn decode_from(input: &mut &'a [u8]) -> Result<Self> {
        Self::decode_from_with::<Borrowing>(input)
    }

    /// Decodes `octets`. Octets after the end of the value are an error.
    fn decode(mut octets: &'a [u8]) -> Result<Self> {
        let value = Self::decode_from(&mut octets)?;
        match octets.len() {
            0 => Ok(value),
            more => Err(trailing(more)),
        }
    }

    /// [`Self::decode_from_with`] that keeps a malformed mandatory IE, and adds
    /// its error to `faults`.
    fn decode_lenient_from_with<'i, M: MakeOctets<'i, 'a>>(
        input: &mut &'i [u8],
        faults: &mut Vec<Error>,
    ) -> Result<Self> {
        let _ = faults;
        Self::decode_from_with::<M>(input)
    }

    /// [`Self::decode_lenient_from_with`] that borrows the octets.
    fn decode_lenient_from(input: &mut &'a [u8], faults: &mut Vec<Error>) -> Result<Self> {
        Self::decode_lenient_from_with::<Borrowing>(input, faults)
    }
}

/// How to read a message: its direction, and what to accept from a sender that
/// does not follow the specification.
///
/// [`nas_5gs::Message::decode_with`](crate::nas_5gs::Message::decode_with) and
/// [`nas_eps::Message::decode_with`](crate::nas_eps::Message::decode_with) take
/// it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecodeOptions {
    /// Accepts an optional IE that is out of sequence. By default, a receiver
    /// ignores it (§7.6.2). `check()` reports it in both cases.
    pub out_of_sequence: bool,
    /// The direction of the message. Only a DETACH REQUEST of 4G needs it: the
    /// UE and the network send this message with the same type. With `None`,
    /// the decoder guesses the direction from the contents.
    pub direction: Option<Direction>,
}

impl DecodeOptions {
    /// The rules of the specification, as [`Decode::decode`] applies them.
    pub const STRICT: Self = Self {
        out_of_sequence: false,
        direction: None,
    };

    /// Accepts optional IEs that are out of sequence.
    pub const fn with_out_of_sequence(self) -> Self {
        Self {
            out_of_sequence: true,
            ..self
        }
    }

    /// Sets the direction of the message.
    pub const fn with_direction(self, direction: Direction) -> Self {
        Self {
            direction: Some(direction),
            ..self
        }
    }
}

/// How a decoder reads a message: its options, and what it does with a
/// malformed mandatory IE. With a list of faults, it keeps the IE and adds the
/// error to the list. Without one, it refuses the message.
pub(crate) struct Reading<'b> {
    pub(crate) faults: Option<&'b mut Vec<Error>>,
    pub(crate) options: DecodeOptions,
}

impl<'b> Reading<'b> {
    /// A strict reading, by the specifications.
    pub(crate) fn strict() -> Self {
        Self::with(DecodeOptions::STRICT)
    }

    /// A reading by `options`, without a list of faults.
    pub(crate) fn with(options: DecodeOptions) -> Self {
        Self {
            faults: None,
            options,
        }
    }

    /// A reading by `options` that keeps the faults of the mandatory IEs in
    /// `faults`.
    pub(crate) fn keeping(faults: &'b mut Vec<Error>, options: DecodeOptions) -> Self {
        Self {
            faults: Some(faults),
            options,
        }
    }
}

/// The [`Reading`] that a decoder is given.
pub(crate) type Faults<'a, 'b> = &'a mut Reading<'b>;

/// A message, which is read by a [`Reading`] in two parts. The optional IEs
/// are read into the message where it is, so that a large message is moved
/// once.
pub(crate) trait Keeping<'a>: Sized {
    /// Read the mandatory IEs from the front of `buffer` by `faults`, with
    /// each value of octets made by `M`: the message without an optional IE.
    fn decode_mandatory_ies<'i, M: MakeOctets<'i, 'a>>(
        buffer: &mut &'i [u8],
        faults: Faults<'_, '_>,
    ) -> Result<Self>;

    /// Read the optional IEs, which are the rest of `buffer`.
    fn decode_optional_ies<'i, M: MakeOctets<'i, 'a>>(
        &mut self,
        buffer: &mut &'i [u8],
        options: DecodeOptions,
    ) -> Result<()>;
}

/// Decode the message `T` from the front of `buffer` by the reading
/// `faults`: strictly or keeping its faults, with the options of a receiver.
pub(crate) fn decode_keeping<'i, 'a, T: Keeping<'a>, M: MakeOctets<'i, 'a>>(
    buffer: &mut &'i [u8],
    faults: Faults<'_, '_>,
) -> Result<T> {
    let mut message = T::decode_mandatory_ies::<M>(buffer, faults)?;
    if !buffer.is_empty() {
        message.decode_optional_ies::<M>(buffer, faults.options)?;
    }
    Ok(message)
}

/// Decode as [`decode_keeping`] does, into a box.
pub(crate) fn decode_boxed<'i, 'a, T: Keeping<'a>, M: MakeOctets<'i, 'a>>(
    buffer: &mut &'i [u8],
    faults: Faults<'_, '_>,
) -> Result<Box<T>> {
    let mut message = Box::new(T::decode_mandatory_ies::<M>(buffer, faults)?);
    if !buffer.is_empty() {
        message.decode_optional_ies::<M>(buffer, faults.options)?;
    }
    Ok(message)
}

/// [`Error::BufferTooShort`], for `ok_or_else`: `ok_or` would make and drop an
/// error on every call.
pub(crate) fn too_short() -> Error {
    Error::BufferTooShort
}

/// The error for `count` octets after what was decoded.
pub(crate) fn trailing(count: usize) -> Error {
    let plural = if count == 1 { "" } else { "s" };
    Error::DecodingError(format!("{count} octet{plural} after the end"))
}

/// The largest length of the value of an IE, in octets.
pub const MAX_IE_VALUE_LENGTH: usize = 65535;

/// Reading from the front of octets.
///
/// The methods that return a value panic if there are too few octets. Check
/// `remaining()` first, or use [`Reader::take`].
pub(crate) trait Reader<'a> {
    /// How many octets are left.
    fn remaining(&self) -> usize;

    /// Whether any octet is left.
    fn has_remaining(&self) -> bool {
        self.remaining() > 0
    }

    /// The next `count` octets, or [`Error::BufferTooShort`].
    fn take(&mut self, count: usize) -> Result<&'a [u8]>;

    /// Skip `count` octets.
    fn advance(&mut self, count: usize);

    /// The next `count` octets.
    fn split_to(&mut self, count: usize) -> &'a [u8];

    /// The next octet.
    fn get_u8(&mut self) -> u8;

    /// The next two octets, as a number.
    fn get_u16(&mut self) -> u16;

    /// The next four octets, as a number.
    fn get_u32(&mut self) -> u32;
}

impl<'a> Reader<'a> for &'a [u8] {
    fn remaining(&self) -> usize {
        self.len()
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self
            .split_at_checked(count)
            .ok_or_else(crate::common::too_short)?;
        *self = rest;
        Ok(taken)
    }

    fn advance(&mut self, count: usize) {
        *self = &self[count..];
    }

    fn split_to(&mut self, count: usize) -> &'a [u8] {
        let (taken, rest) = self.split_at(count);
        *self = rest;
        taken
    }

    fn get_u8(&mut self) -> u8 {
        let octet = self[0];
        *self = &self[1..];
        octet
    }

    fn get_u16(&mut self) -> u16 {
        let octets = self.split_to(2);
        u16::from_be_bytes([octets[0], octets[1]])
    }

    fn get_u32(&mut self) -> u32 {
        let octets = self.split_to(4);
        u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]])
    }
}

/// Writing at the end of octets.
pub(crate) trait Writer {
    /// Add an octet.
    fn put_u8(&mut self, octet: u8);

    /// Add a number of two octets.
    fn put_u16(&mut self, number: u16);

    /// Add a number of four octets.
    fn put_u32(&mut self, number: u32);

    /// Add octets.
    fn put_slice(&mut self, octets: &[u8]);
}

impl Writer for Vec<u8> {
    fn put_u8(&mut self, octet: u8) {
        self.push(octet);
    }

    fn put_u16(&mut self, number: u16) {
        self.extend_from_slice(&number.to_be_bytes());
    }

    fn put_u32(&mut self, number: u32) {
        self.extend_from_slice(&number.to_be_bytes());
    }

    fn put_slice(&mut self, octets: &[u8]) {
        self.extend_from_slice(octets);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each option of a reading is set by its own method, and keeps the others.
    #[test]
    fn the_options_of_a_reading_are_set_one_by_one() {
        let options = DecodeOptions::STRICT.with_direction(Direction::Downlink);
        assert_eq!(
            (options.out_of_sequence, options.direction),
            (false, Some(Direction::Downlink))
        );
        let options = options.with_out_of_sequence();
        assert_eq!(
            (options.out_of_sequence, options.direction),
            (true, Some(Direction::Downlink))
        );
        assert_eq!(DecodeOptions::STRICT, DecodeOptions::default());
    }
}
