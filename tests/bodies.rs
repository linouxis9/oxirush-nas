//! A message is read by the type of its body, in both systems.

use oxirush_nas::identity::{EpsBearerId, PduSessionId, Pti};
use std::fmt::Debug;

use oxirush_nas::nas_5gs::{self, GmmMessageType, GsmMessageType};
use oxirush_nas::nas_eps::{self, EmmMessageType, EsmMessageType};
use oxirush_nas::{DecodeOptions, Direction, IgnoredIeReason, MessageBody, WrongMessage};

/// `own` has the body `B` and `other` has not. `B` has the message type `kind`.
fn check<B: MessageBody + Debug>(
    own: Result<&B, WrongMessage>,
    other: Result<&B, WrongMessage>,
    kind: B::MessageType,
) {
    assert_eq!(B::MESSAGE_TYPE, kind);
    assert!(own.is_ok(), "{own:?}");
    assert_eq!(other.unwrap_err().expected, B::NAME);
}

#[test]
fn a_body_of_5gs_is_found_in_its_message_alone() {
    let complete = nas_5gs::Message::new_5gmm(nas_5gs::RegistrationComplete::new());
    let release = nas_5gs::Message::new_5gsm(
        nas_5gs::PduSessionReleaseRequest::new(),
        PduSessionId(5),
        Pti(1),
    );
    let kind = GmmMessageType::RegistrationComplete;
    check::<nas_5gs::RegistrationComplete>(complete.body(), release.body(), kind);
    let kind = GsmMessageType::PduSessionReleaseRequest;
    check::<nas_5gs::PduSessionReleaseRequest>(release.body(), complete.body(), kind);
}

#[test]
fn a_body_of_eps_is_found_in_its_message_alone() {
    let answer = nas_eps::Message::new_esm(
        nas_eps::EsmInformationResponse::new(),
        EpsBearerId(0),
        Pti(1),
    );
    let complete = nas_eps::Message::new_emm(nas_eps::SecurityModeComplete::new());
    let kind = EsmMessageType::EsmInformationResponse;
    check::<nas_eps::EsmInformationResponse>(answer.body(), complete.body(), kind);
    let kind = EmmMessageType::SecurityModeComplete;
    check::<nas_eps::SecurityModeComplete>(complete.body(), answer.body(), kind);
}

/// The two DETACH REQUEST messages have one message type, so a body is told
/// from the other by its struct.
#[test]
fn bodies_with_one_message_type_are_told_apart() {
    let decode = |octets: &'static [u8], direction| {
        let options = DecodeOptions::STRICT.with_direction(direction);
        nas_eps::Message::decode_with(octets, options).unwrap()
    };
    // EPS detach with the IMSI 208930000000001, and re-attach required
    let of_ue = decode(
        &[0x07, 0x45, 0x01, 0x08, 0x29, 0x80, 0x39, 0, 0, 0, 0, 0x10],
        Direction::Uplink,
    );
    let of_network = decode(&[0x07, 0x45, 0x01], Direction::Downlink);
    let kind = EmmMessageType::DetachRequest;
    check::<nas_eps::DetachRequestUeOriginating>(of_ue.body(), of_network.body(), kind);
    check::<nas_eps::DetachRequestUeTerminated>(of_network.body(), of_ue.body(), kind);
}

/// A body under a security header is not returned: nothing says that its MAC is right.
#[test]
fn a_protected_message_is_no_body() {
    use nas_5gs::{Message, RegistrationComplete};
    let mut message = Message::decode(&[0x7e, 0x01, 0, 0, 0, 0, 0, 0x7e, 0x00, 0x43]).unwrap();
    let error = message.body::<RegistrationComplete>().unwrap_err();
    let expected = "expected RegistrationComplete, found a protected message";
    assert_eq!(error.to_string(), expected);
    assert_eq!(message.body_mut::<RegistrationComplete>(), Err(error));
    assert!(message.innermost().body::<RegistrationComplete>().is_ok());
    let ciphered = Message::decode(&[0x7e, 0x02, 0, 0, 0, 0, 0, 1, 2, 3]).unwrap();
    let error = ciphered
        .innermost()
        .body::<RegistrationComplete>()
        .unwrap_err();
    assert_eq!(error.found, Some("a ciphered message"));
}

/// The error of an optional IE says whether the IE is absent or was ignored.
#[test]
fn an_optional_ie_is_read_by_its_name() {
    use nas_5gs::{GmmCauseValue, Message, RegistrationReject};
    // REGISTRATION REJECT with a T3346 value of 600 s
    let octets = [0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2a];
    let mut message = Message::decode(&octets).unwrap();
    let reject = message.body::<RegistrationReject>().unwrap();
    assert_eq!(
        reject.t3346_value().unwrap().value(),
        Some(nas_5gs::GprsTimerValue::Seconds(600))
    );
    let error = reject.eap_message().unwrap_err();
    assert_eq!((error.ie.field, error.ignored), ("eap_message", None));
    assert_eq!(
        error.to_string(),
        "missing eap-message in RegistrationReject"
    );

    let reject = message.body_mut::<RegistrationReject>().unwrap();
    reject.set_fgmm_cause(GmmCauseValue::PlmnNotAllowed);
    reject.clear_t3346_value();
    assert_eq!(message.encode().unwrap(), [0x7e, 0x00, 0x44, 0x0b]);

    // The same IE without a value, and an IE after one that follows it in the table
    let malformed = Message::decode(&[0x7e, 0x00, 0x44, 0x16, 0x5f, 0x00]).unwrap();
    let reject = malformed.body::<RegistrationReject>().unwrap();
    let error = reject.t3346_value().unwrap_err();
    assert_eq!(error.ignored, Some(IgnoredIeReason::Malformed));
    let expected = "malformed t3346-value in RegistrationReject";
    assert_eq!(error.to_string(), expected);
    assert_eq!(oxirush_nas::Error::from(error).to_string(), expected);
}
