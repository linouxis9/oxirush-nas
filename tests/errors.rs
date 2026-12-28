//! What an error says to someone who has the octets and not the
//! specification open.
#[cfg(feature = "security")]
use oxirush_nas::identity::Algorithm;
use oxirush_nas::identity::Pti;
use oxirush_nas::{Decode, Direction, Error, IeFault, IeName};
use oxirush_nas::{nas_5gs as f, nas_eps as e};

fn text<T: std::fmt::Debug>(result: Result<T, Error>) -> String {
    result.unwrap_err().to_string()
}

#[test]
fn a_message_of_the_other_system_names_the_decoder_that_reads_it() {
    // REGISTRATION COMPLETE of 5GS, given to the decoder of EPS
    let error = e::Message::decode(&[0x7e, 0x00, 0x43]).unwrap_err();
    assert_eq!(error, Error::UnknownProtocolDiscriminator(0x7e));
    assert_eq!(
        error.to_string(),
        "unknown protocol discriminator 0x7e, which starts a 5GMM message: decode it with \
         `nas_5gs`"
    );

    // PDU SESSION RELEASE COMPLETE of 5GS
    assert_eq!(
        text(e::Message::decode(&[0x2e, 0x05, 0x01, 0xd4])),
        "unknown protocol discriminator 0x2e, which starts a 5GSM message: decode it with \
         `nas_5gs`"
    );

    // ATTACH COMPLETE of EPS, plain and in a security header, given to the
    // decoder of 5GS
    for first in [0x07, 0x27] {
        assert_eq!(
            text(f::Message::decode(&[first, 0x43, 0x00, 0x00])),
            format!(
                "unknown protocol discriminator {first:#04x}, which starts an EMM message: decode \
                 it with `nas_eps`"
            )
        );
    }

    // An ESM message, with its EPS bearer identity in the first octet
    assert_eq!(
        text(f::Message::decode(&[0x52, 0x01, 0xd0, 0x11])),
        "unknown protocol discriminator 0x52, which starts an ESM message: decode it with \
         `nas_eps`"
    );

    // Neither
    assert_eq!(
        text(e::Message::decode(&[0x05, 0x41])),
        "unknown protocol discriminator 0x05"
    );
}

#[test]
fn a_mandatory_ie_says_whether_it_is_missing_cut_short_or_wrong() {
    // REGISTRATION REQUEST that ends after its header
    let error = f::Message::decode(&[0x7e, 0x00, 0x41]).unwrap_err();
    assert_eq!(
        error,
        Error::InvalidMandatoryIe {
            ie: &IeName {
                message: "RegistrationRequest",
                field: "fgs_registration_type"
            },
            fault: IeFault::Missing,
            reason: None,
        }
    );
    assert_eq!(
        error.to_string(),
        "mandatory IE `5gs-registration-type` of RegistrationRequest is missing: the message ends before it"
    );

    // The mobile identity says 13 octets and the message has two of them
    assert_eq!(
        text(f::Message::decode(&[
            0x7e, 0x00, 0x41, 0x79, 0x00, 0x0d, 0x01, 0x99
        ])),
        "mandatory IE `5gs-mobile-identity` of RegistrationRequest is cut short: the message ends inside it"
    );

    // AUTHENTICATION RESPONSE of EPS whose parameter has three octets:
    // Table 8.2.8.1 has four or more
    assert_eq!(
        text(e::Message::decode(&[0x07, 0x53, 0x03, 0, 0, 0])),
        "mandatory IE `authentication-response-parameter` of AuthenticationResponse is shorter than its message allows"
    );

    // A 5GS mobile identity whose type of identity is reserved
    assert_eq!(
        text(f::Message::decode(&[0x7e, 0x00, 0x5c, 0x00, 0x01, 0x07])),
        "mandatory IE `mobile-identity` of IdentityResponse has a malformed value: invalid eui-64: expected at \
         least 9 octets, found 1"
    );

    // An unknown IE that is "comprehension required" (IEI 0x0f), cut short
    assert_eq!(
        text(f::Message::decode(&[
            0x7e, 0x00, 0x44, 0x16, 0x0f, 0x05, 0xaa
        ])),
        "the unknown IE 0x0f, encoded as \"comprehension required\", is cut short: the \
         message ends 3 octets after its start"
    );
}

#[test]
fn the_other_errors_say_what_was_read() {
    assert_eq!(
        text(f::Message::decode(&[])),
        "the octets end inside the header of the message"
    );
    assert_eq!(
        text(f::Message::decode(&[0x7e, 0x00, 0x01])),
        "unknown message type 0x01"
    );
    // An IE alone: a cause is one octet
    assert_eq!(
        text(f::GmmCause::decode(&[0x16, 0x00])),
        "cannot decode: 1 octet after the end"
    );
    assert_eq!(
        text(f::Message::decode(&[0x7e, 0x05, 0x43])),
        "reserved security header type 5"
    );
    assert_eq!(
        text(f::Message::decode(&[0x2e, 0x05, 0x01, 0x01])),
        "unknown session management message type 0x01 (identity 5, PTI 1)"
    );
    assert_eq!(
        text(f::Message::decode(&[0x2e, 0x10, 0x01, 0xd4])),
        "reserved PDU session identity 16 (PTI 1, message type 0xd4)"
    );
    // An IE alone: the octets of an NSSAI that says four octets and has two
    assert_eq!(
        text(f::Nssai::decode(&[0x04, 0x01, 0x01])),
        "the octets end inside the value"
    );
}

/// What a first program gets wrong, and what the error says to write.
#[test]
fn a_mistake_says_what_to_write_instead() {
    // One octet after a 5GMM STATUS: an IE 0x00, comprehension required
    assert_eq!(
        text(f::Message::decode(&[0x7e, 0x00, 0x64, 0x16, 0x00])),
        "the unknown IE 0x00, encoded as \"comprehension required\", is cut short: the message \
         ends 1 octet after its start"
    );
    #[cfg(feature = "tree")]
    {
        use oxirush_nas::tree;
        let five_gs = |tree| text(f::Message::from_tree(tree));
        let eps = |tree| text(e::Message::from_tree(tree));
        // An IE by a name that the message does not have: the IEs of the
        // message, or the nearest of them
        assert_eq!(
            five_gs(tree!({"message-type": "5gmm-status", "5gmm-cause": 22, "t3346": 60})),
            "cannot encode: unknown IE \"t3346\", expected one of `5gmm-cause` at /nas"
        );
        assert_eq!(
            five_gs(tree!({
                "message-type": "registration-reject", "5gmm-cause": 22, "t3346": 60
            })),
            "cannot encode: unknown IE \"t3346\", expected one of 16, such as `t3346-value` at /nas"
        );
        // A cause by its number in a text, as the specifications write it
        assert_eq!(
            five_gs(tree!({"message-type": "5gmm-status", "5gmm-cause": "#22"})),
            "cannot encode: expected a number without quotes, as 22, found \"#22\" at \
             /nas/5gmm-cause"
        );
        // A message of the other system, and a misspelt one
        assert_eq!(
            five_gs(tree!({"message-type": "attach-reject", "emm-cause": "illegal-ue"})),
            "cannot encode: unknown 5GS message \"attach-reject\" (it is an EPS message: use \
             `nas_eps`) at /nas/message-type"
        );
        assert_eq!(
            eps(tree!({"message-type": "registration-reject", "5gmm-cause": 22})),
            "cannot encode: unknown EPS message \"registration-reject\" (it is a 5GS message: use \
             `nas_5gs`) at /nas/message-type"
        );
        // A name near none: the first names, and how many more
        let far = eps(tree!({"message-type": "qqq", "emm-cause": "illegal-ue"}));
        assert!(
            far.starts_with("cannot encode: unknown message \"qqq\", expected one of ")
                && far.ends_with(" and 51 more at /nas/message-type"),
            "{far}"
        );
        assert_eq!(
            eps(tree!({"message-type": "atach-reject", "emm-cause": "illegal-ue"})),
            "cannot encode: unknown message \"atach-reject\", expected one of 59, such as \
             `attach-reject` at /nas/message-type"
        );
    }
}

/// An error is no larger than a `String` and a tag: the result of every
/// decode carries one.
#[test]
fn an_error_is_four_words() {
    assert!(std::mem::size_of::<Error>() <= 4 * std::mem::size_of::<usize>());
    // The two that a security context has for what a caller acts on
    let exhausted = Error::NasCountExhausted;
    assert_eq!(
        exhausted.to_string(),
        "no NAS COUNT that is certainly unused is left for these keys"
    );
    let refused = Error::AuthenticMessageRefused {
        error: Box::new(Error::UnknownMessageType(0xff)),
        plain: [0x7e, 0x00, 0xff].into(),
    };
    assert_eq!(
        refused.to_string(),
        "the message is authentic, but it is refused: unknown message type 0xff"
    );
    let inside = std::error::Error::source(&refused).map(|inside| inside.to_string());
    assert_eq!(inside.as_deref(), Some("unknown message type 0xff"));
}

/// The REGISTRATION REQUEST of the review: its SUCI is a network specific
/// identifier whose realm has one label, `operator`.
const REALM_OF_ONE_LABEL: &str = "7e004179002a1174797065312e7269643637382e7363686964302e7573\
                                  6572696475736572313740\
                                  6f70657261746f72";

/// Why the realm of a NAI of one label is no realm, in the words of
/// oxirush-utils.
const REALM: &str = "invalid realm: expected at least two labels, such as example.com";

/// A mandatory IE that has its octets and is not one of its type refuses
/// the message, and `decode_lenient` gives the message with the refusal:
/// the receiver reads what it rejects (TS 24.501 and TS 24.301 §7.5.1).
#[test]
fn a_message_with_a_faulty_mandatory_ie_is_read_with_its_fault() {
    let octets = hex::decode(REALM_OF_ONE_LABEL).unwrap();
    let fault = Error::InvalidMandatoryIe {
        ie: &IeName {
            message: "RegistrationRequest",
            field: "fgs_mobile_identity",
        },
        fault: IeFault::Syntax,
        reason: Some(Box::new(REALM.into())),
    };
    assert_eq!(f::Message::decode(&octets).unwrap_err(), fault);
    let (message, faults) =
        f::Message::decode_lenient(&octets, oxirush_nas::DecodeOptions::STRICT).unwrap();
    assert_eq!(faults, vec![fault.clone()]);
    // The IEs that are sound, and the octets of the one that is not
    let f::Message::Gmm(_, f::GmmMessage::RegistrationRequest(request)) = &message else {
        panic!("{message:?}");
    };
    assert_eq!(request.fgs_registration_type.value, 0x09);
    assert!(request.ngksi.no_key_available());
    assert_eq!(
        hex::encode(&request.fgs_mobile_identity.value),
        REALM_OF_ONE_LABEL[12..]
    );
    // The message is the one that was received: it encodes to its octets
    assert_eq!(message.encode().unwrap(), octets);

    // Through `Decode`, for a message struct alone
    let mut faults = Vec::new();
    let mut body = &octets[3..];
    let request = f::RegistrationRequest::decode_lenient_from(&mut body, &mut faults).unwrap();
    assert_eq!((faults, body.len()), (vec![fault.clone()], 0));
    assert_eq!(request.fgs_registration_type.value, 0x09);

    // Under a security header, as an AMF receives it after `unprotect`
    let protected = [&[0x7e, 0x01, 1, 2, 3, 4, 0][..], &octets].concat();
    assert_eq!(f::Message::decode(&protected).unwrap_err(), fault);
    let (message, faults) =
        f::Message::decode_lenient(&protected, oxirush_nas::DecodeOptions::STRICT).unwrap();
    assert_eq!(faults, [fault]);
    assert_eq!(message.encode().unwrap(), protected);
}

/// A message that `decode` reads has no fault, and is that message; what
/// has no message to give is the error of `decode`.
#[test]
fn a_lenient_decode_is_the_decode_of_a_sound_message_and_its_errors() {
    for line in include_str!("fixtures/nas-5gs.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let (name, hex) = line.split_once('\t').unwrap();
        let octets = hex::decode(hex).unwrap();
        let (message, faults) =
            f::Message::decode_lenient(&octets, oxirush_nas::DecodeOptions::STRICT).unwrap();
        assert_eq!(faults, [], "{name}");
        assert_eq!(message, f::Message::decode(&octets).unwrap(), "{name}");
    }
    for line in include_str!("fixtures/nas-eps.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let (name, hex) = line.split_once('\t').unwrap();
        let octets = hex::decode(hex).unwrap();
        let direction = match name.starts_with("DetachRequestUeTerminated") {
            true => oxirush_nas::Direction::Downlink,
            false => oxirush_nas::Direction::Uplink,
        };
        let (message, faults) = e::Message::decode_lenient(
            &octets,
            oxirush_nas::DecodeOptions::STRICT.with_direction(direction),
        )
        .unwrap();
        assert_eq!(faults, [], "{name}");
        let strict = e::Message::decode_with(
            &octets,
            oxirush_nas::DecodeOptions::STRICT.with_direction(direction),
        )
        .unwrap();
        assert_eq!(message, strict, "{name}");
    }

    // A mandatory IE that is missing or cut short leaves no message
    for octets in [
        &[0x7e, 0x00, 0x41][..],
        &[0x7e, 0x00, 0x41, 0x79, 0x00, 0x0d, 0x01, 0x99],
        &[],
        &[0x7e, 0x00, 0x01],
        // REGISTRATION COMPLETE and an octet after it... which is an IE that is cut short
        &[0x7e, 0x05, 0x43],
    ] {
        assert_eq!(
            f::Message::decode_lenient(octets, oxirush_nas::DecodeOptions::STRICT).unwrap_err(),
            f::Message::decode(octets).unwrap_err(),
            "{octets:02x?}"
        );
    }
    for octets in [&[0x07, 0x41][..], &[0x07, 0x53, 0x03, 0, 0], &[0x05, 0x41]] {
        assert_eq!(
            e::Message::decode_lenient(octets, oxirush_nas::DecodeOptions::STRICT).unwrap_err(),
            e::Message::decode(octets).unwrap_err(),
            "{octets:02x?}"
        );
    }
}

/// Each mandatory IE that is refused is in the list, in the order of the
/// message, with the reason that `decode` gives the first of them.
#[test]
fn each_faulty_mandatory_ie_is_listed() {
    // AUTHENTICATION RESPONSE of EPS whose parameter has three octets:
    // Table 8.2.8.1 has four or more
    let octets = [0x07, 0x53, 0x03, 1, 2, 3];
    let short = Error::InvalidMandatoryIe {
        ie: &IeName {
            message: "AuthenticationResponse",
            field: "authentication_response_parameter",
        },
        fault: IeFault::TooShort,
        reason: None,
    };
    assert_eq!(e::Message::decode(&octets).unwrap_err(), short);
    let (message, faults) =
        e::Message::decode_lenient(&octets, oxirush_nas::DecodeOptions::STRICT).unwrap();
    assert_eq!(faults, [short]);
    let e::Message::Emm(_, e::EmmMessage::AuthenticationResponse(response)) = &message else {
        panic!("{message:?}");
    };
    assert_eq!(
        response.authentication_response_parameter.value[..],
        [1, 2, 3]
    );
    assert_eq!(message.encode().unwrap(), octets);

    // IDENTITY RESPONSE of 5GS whose identity has a reserved type
    let octets = [0x7e, 0x00, 0x5c, 0x00, 0x01, 0x07];
    let (message, faults) =
        f::Message::decode_lenient(&octets, oxirush_nas::DecodeOptions::STRICT).unwrap();
    assert_eq!(
        faults,
        [Error::InvalidMandatoryIe {
            ie: &IeName {
                message: "IdentityResponse",
                field: "mobile_identity"
            },
            fault: IeFault::Syntax,
            reason: Some(Box::new(
                "invalid eui-64: expected at least 9 octets, found 1".into()
            )),
        }]
    );
    assert_eq!(message.encode().unwrap(), octets);

    // DETACH REQUEST of EPS from the network, whose direction the caller
    // says: its detach type is reserved
    let octets = [0x07, 0x45, 0x07];
    let strict = e::Message::decode_with(
        &octets,
        oxirush_nas::DecodeOptions::STRICT.with_direction(oxirush_nas::Direction::Downlink),
    );
    let lenient = e::Message::decode_lenient(
        &octets,
        oxirush_nas::DecodeOptions::STRICT.with_direction(oxirush_nas::Direction::Downlink),
    );
    match strict {
        // The type is one that a receiver takes: nothing to list
        Ok(message) => assert_eq!(lenient.unwrap(), (message, vec![])),
        Err(fault) => {
            let (message, faults) = lenient.unwrap();
            assert_eq!(faults, [fault]);
            assert_eq!(message.encode().unwrap(), octets);
        }
    }
}

/// The answer of clause 7 to octets that `decode` refuses, for each of its
/// rows, by the octets of the answer.
#[test]
fn a_refused_message_has_the_answer_of_clause_7() {
    use oxirush_nas::Direction::{Downlink, Uplink};
    let fgs = |octets: &[u8], direction| {
        let error = f::Message::decode(octets).unwrap_err();
        let answer = f::Message::answer_to_refused(octets, &error, direction);
        answer.map(|answer| hex::encode(answer.encode().unwrap()))
    };
    let answered = |answer: &str| Some(answer.to_owned());
    // §7.2.1: too short to have a message type
    assert_eq!(fgs(&[0x7e, 0x00], Uplink), None);
    // §7.4: 5GMM STATUS and 5GSM STATUS, cause #97
    assert_eq!(fgs(&[0x7e, 0x00, 0x01], Uplink), answered("7e006461"));
    assert_eq!(
        fgs(&[0x2e, 0x05, 0x01, 0x01], Downlink),
        answered("2e0501d661")
    );
    // §7.5.1: 5GMM STATUS, cause #96, for a REGISTRATION REQUEST that ends
    // after its header and for one whose identity is cut short
    assert_eq!(fgs(&[0x7e, 0x00, 0x41], Uplink), answered("7e006460"));
    let cut = [0x7e, 0x00, 0x41, 0x79, 0x00, 0x0d, 0x01, 0x99];
    assert_eq!(fgs(&cut, Uplink), answered("7e006460"));
    // §7.5.3, to a network: the reject of the three requests
    for (request, reject) in [(0xc1, "c3"), (0xc9, "ca"), (0xd1, "d2")] {
        let octets = [0x2e, 0x05, 0x01, request, 0x59];
        match f::Message::decode(&octets) {
            // A request without a mandatory IE decodes: nothing to answer
            Ok(_) => continue,
            Err(_) => assert_eq!(
                fgs(&octets, Uplink),
                answered(&format!("2e0501{reject}60")),
                "{request:#x}"
            ),
        }
    }
    assert_eq!(
        fgs(&[0x2e, 0x05, 0x01, 0xc1], Uplink),
        answered("2e0501c360")
    );
    // to a UE: PDU SESSION RELEASE REQUEST for an ESTABLISHMENT ACCEPT, and
    // 5GSM STATUS for a message that §7.5.3 does not name
    assert_eq!(
        fgs(&[0x2e, 0x05, 0x01, 0xc2], Downlink),
        answered("2e0501d15960")
    );
    assert_eq!(
        fgs(&[0x2e, 0x05, 0x01, 0xc3], Downlink),
        answered("2e0501d660")
    );
    // §7.3.2: a reserved PDU session identity, from a UE and to a UE
    assert_eq!(
        fgs(&[0x2e, 0x10, 0x01, 0xc9], Uplink),
        answered("2e1001ca2b")
    );
    assert_eq!(
        fgs(&[0x2e, 0x10, 0x01, 0xd1], Uplink),
        answered("2e1001d22b")
    );
    assert_eq!(fgs(&[0x2e, 0x10, 0x01, 0xc1], Uplink), None);
    assert_eq!(fgs(&[0x2e, 0x10, 0x01, 0xc9], Downlink), None);
    // An error that is not of received octets has no answer
    let exhausted = Error::NasCountExhausted;
    assert!(f::Message::answer_to_refused(&[0x7e, 0x00, 0x43], &exhausted, Uplink).is_none());
    // Under an integrity header, and for the refusal of an authentic message
    let protected = [0x7e, 0x01, 1, 2, 3, 4, 0, 0x7e, 0x00, 0x41];
    assert_eq!(fgs(&protected, Uplink), answered("7e006460"));
    let refused = Error::AuthenticMessageRefused {
        error: Box::new(Error::UnknownMessageType(1)),
        plain: [0x7e, 0x00, 0x01].into(),
    };
    let answer = f::Message::answer_to_refused(&protected, &refused, Uplink);
    assert_eq!(answer.unwrap().encode().unwrap(), [0x7e, 0x00, 0x64, 0x61]);

    let eps = |octets: &[u8], direction| {
        let error = e::Message::decode_with(
            octets,
            oxirush_nas::DecodeOptions::STRICT.with_direction(direction),
        )
        .unwrap_err();
        let answer = e::Message::answer_to_refused(octets, &error, direction);
        answer.map(|answer| hex::encode(answer.encode().unwrap()))
    };
    // EMM STATUS with #97 and with #96, ESM STATUS with #97
    assert_eq!(eps(&[0x07, 0x01], Uplink), answered("076061"));
    assert_eq!(eps(&[0x07, 0x41], Uplink), answered("076060"));
    assert_eq!(eps(&[0x52, 0x01, 0x01], Downlink), answered("5201e861"));
    // §7.5.3, to a network: PDN CONNECTIVITY REJECT; to a UE: the reject of
    // an ACTIVATE DEFAULT EPS BEARER CONTEXT REQUEST and the accept of a
    // DEACTIVATE EPS BEARER CONTEXT REQUEST
    assert_eq!(eps(&[0x02, 0x01, 0xd0], Uplink), answered("0201d160"));
    assert_eq!(eps(&[0x52, 0x01, 0xc1], Downlink), answered("5200c360"));
    assert_eq!(eps(&[0x52, 0x01, 0xcd], Downlink), answered("5200ce"));
    assert_eq!(eps(&[0x07], Uplink), None);
}

/// A known optional IE that comes out of the order of its table is ignored
/// by decode (§7.6.2) and taken with the option of a receiver that reads as
/// other implementations do; `check()` reports it either way, and the
/// message is encoded as it came.
#[test]
fn an_ie_out_of_sequence_is_taken_with_the_option() {
    use oxirush_nas::{DecodeOptions, Direction::Uplink};
    let options = DecodeOptions::STRICT.with_out_of_sequence();
    let findings = |findings: Vec<oxirush_nas::ValidationError>| {
        let findings = findings.into_iter().map(|finding| finding.message);
        findings.collect::<Vec<_>>()
    };
    // UL NAS TRANSPORT whose PDU session ID comes after its MA PDU session
    // information
    let octets = hex::decode("7e00670100082e0101c1ffff9181a11201").unwrap();
    let strict = f::Message::decode(&octets).unwrap();
    let taken = f::Message::decode_with(&octets, options).unwrap();
    assert!(
        findings(strict.check()).contains(&"IEI 0x12 was ignored as out of sequence".to_owned())
    );
    assert!(
        findings(taken.check())
            .contains(&"IEI 0x12 is not in the order of the message table".to_owned())
    );
    assert_eq!(taken.encode().unwrap(), octets);
    assert_ne!(strict, taken);
    // Without the option, decode_with is decode
    assert_eq!(
        f::Message::decode_with(&octets, DecodeOptions::STRICT).unwrap(),
        strict
    );

    // ATTACH REQUEST whose last visited registered TAI comes after its DRX
    // parameter
    let octets =
        hex::decode("07410108298039000000001002e0e000040201d0315c0a005202f8390001").unwrap();
    let taken = e::Message::decode_with(&octets, options.with_direction(Uplink)).unwrap();
    let e::Message::Emm(_, e::EmmMessage::AttachRequest(attach)) = &taken else {
        panic!("{taken:?}")
    };
    assert!(attach.last_visited_registered_tai.is_some() && attach.drx_parameter.is_some());
    assert_eq!(taken.encode().unwrap(), octets);
}

/// The text of a message says which IEs a receiver ignored, and why.
#[test]
fn the_text_of_a_message_has_the_ies_that_a_receiver_ignored() {
    let fgs = |octets: &str| {
        let octets = hex::decode(octets).unwrap();
        f::Message::decode(&octets).unwrap().to_string()
    };
    // REGISTRATION REJECT with a T3346 value of no octet, a T3502 value that comes twice and
    // the T3346 value again
    assert_eq!(
        fgs("7e0044165f0016012a16012a5f012a"),
        "5GMM RegistrationReject (5gmm-cause: #22 (Congestion), t3502-value: 10 min, \
         ignored: [0x5f malformed, 0x16 repeated, 0x5f repeated])"
    );
    // REGISTRATION COMPLETE, whose table has one IE
    assert_eq!(
        fgs("7e00436a0100"),
        "5GMM RegistrationComplete (ignored: [0x6a unknown])"
    );
    assert_eq!(
        fgs(&format!("7e0043{}", "6a0100".repeat(1000))),
        "5GMM RegistrationComplete (ignored: [0x6a unknown, 0x6a unknown, 0x6a unknown, \
         997 more])"
    );
    let octets = hex::decode("0746c5").unwrap();
    assert_eq!(
        e::Message::decode(&octets).unwrap().to_string(),
        "EMM DetachAccept (ignored: [0xc5 unknown])"
    );
}

/// A finding of `check()` on an IE says the sender rule that the IE
/// breaks, where it said that the IE had an invalid value or structure.
#[test]
fn a_finding_on_an_ie_says_the_rule_that_it_breaks() {
    let rule = |findings: Vec<oxirush_nas::ValidationError>, field: &str| {
        let finding = findings.into_iter().find(|finding| finding.field == field);
        finding.map(|finding| finding.message).unwrap_or_default()
    };
    // REGISTRATION REQUEST with a 5G-GUTI whose spare bits are 0000, which
    // a receiver reads and a sender sets to 1111
    let request = f::Message::decode_owned(
        &hex::decode("7e004179000b0202f839cafe00112233442e02a020").unwrap(),
    )
    .unwrap();
    let message = rule(request.check(), "fgs_mobile_identity");
    assert!(
        message.starts_with("expected an identity as TS 24.501 §9.11.3.4 codes it"),
        "{message}"
    );
    // ATTACH REQUEST with a DRX parameter whose split PG cycle code is 99
    let octets = hex::decode("07410108298039000000001002e0e000040201d0315c6300").unwrap();
    let attach = e::Message::decode_with(
        &octets,
        oxirush_nas::DecodeOptions::STRICT.with_direction(oxirush_nas::Direction::Uplink),
    )
    .unwrap();
    let message = rule(attach.check(), "drx_parameter");
    assert_eq!(
        message,
        "expected two octets: a split PG cycle code of at most 98, and an S1 mode DRX value of 0 \
         or 6 to 9 (TS 24.008 §10.5.5.6)"
    );
}

/// One call answers a received message whatever was wrong with it: an
/// error of decode, or an unknown IE encoded as "comprehension required"
/// in a message that decoded (TS 24.501 and TS 24.301 §7.6.1, TS 24.007
/// §11.2.5), which has the answer of a faulty mandatory IE.
#[test]
fn a_received_message_is_answered_whatever_was_wrong() {
    use oxirush_nas::Direction::{Downlink, Uplink};
    let fgs = |octets: &str, direction| {
        let octets = hex::decode(octets).unwrap();
        let received = f::Message::decode(&octets);
        let answer = f::Message::answer_to(&octets, &received, direction).into_message();
        answer.map(|answer| hex::encode(answer.encode().unwrap()))
    };
    // REGISTRATION COMPLETE with an unknown IE 0x03, comprehension required
    assert_eq!(fgs("7e0043030100", Uplink).as_deref(), Some("7e006460"));
    // The same under an integrity header, which decode reads unverified
    assert_eq!(
        fgs("7e01000000000a7e0043030100", Uplink).as_deref(),
        Some("7e006460")
    );
    // PDU SESSION ESTABLISHMENT REQUEST with one: the reject of §7.5.3
    assert_eq!(
        fgs("2e0501c1ffff0f0100", Uplink).as_deref(),
        Some("2e0501c360")
    );
    // An unknown IE that is not marked so is ignored, and a sound message
    // is not answered
    assert_eq!(fgs("7e00436a0100", Uplink), None);
    assert_eq!(fgs("7e0043", Uplink), None);
    // An error has the answer of answer_to_refused
    assert_eq!(fgs("7e0001", Downlink).as_deref(), Some("7e006461"));

    let eps = |octets: &str| {
        let octets = hex::decode(octets).unwrap();
        let received = e::Message::decode_with(
            &octets,
            oxirush_nas::DecodeOptions::STRICT.with_direction(Uplink),
        );
        let answer = e::Message::answer_to(&octets, &received, Uplink).into_message();
        answer.map(|answer| hex::encode(answer.encode().unwrap()))
    };
    // ATTACH COMPLETE with an unknown IE 0x05, comprehension required, and
    // one 0x6a that is not
    assert_eq!(eps("074300035201c2050100").as_deref(), Some("076060"));
    assert_eq!(eps("074300035201c26a0100"), None);
    // PDN CONNECTIVITY REQUEST with one: PDN CONNECTIVITY REJECT #96
    assert_eq!(eps("0201d031050100").as_deref(), Some("0201d160"));
    assert_eq!(eps("0701").as_deref(), Some("076061"));
}

/// A message type of the other direction is an unknown type to its receiver
/// (TS 24.501 and TS 24.301 §7.4), before any fault of its IEs (§7.1).
#[test]
fn a_type_of_the_other_direction_is_answered_as_an_unknown_type() {
    use oxirush_nas::Direction::{Downlink, Uplink};
    let fgs = |octets: &str, direction| {
        let octets = hex::decode(octets).unwrap();
        let received = f::Message::decode(&octets);
        let answer = f::Message::answer_to(&octets, &received, direction).into_message();
        answer.map(|answer| hex::encode(answer.encode().unwrap()))
    };
    // REGISTRATION COMPLETE; REGISTRATION REQUEST without its IEs
    assert_eq!(fgs("7e0043", Uplink), None);
    assert_eq!(fgs("7e0043", Downlink).as_deref(), Some("7e006461"));
    assert_eq!(fgs("7e0041", Uplink).as_deref(), Some("7e006460"));
    assert_eq!(fgs("7e0041", Downlink).as_deref(), Some("7e006461"));
    // REGISTRATION COMPLETE with an unknown IE of comprehension required,
    // and the same under an integrity header
    assert_eq!(fgs("7e0043030100", Downlink).as_deref(), Some("7e006461"));
    let protected = "7e01000000000a7e0043030100";
    assert_eq!(fgs(protected, Downlink).as_deref(), Some("7e006461"));
    // PDU SESSION RELEASE COMPLETE, and an ESTABLISHMENT REQUEST that lacks
    // its mandatory IE
    assert_eq!(fgs("2e0501d4", Uplink), None);
    assert_eq!(fgs("2e0501d4", Downlink).as_deref(), Some("2e0501d661"));
    assert_eq!(fgs("2e0501c1", Downlink).as_deref(), Some("2e0501d661"));
    // 5GMM STATUS goes both ways
    assert_eq!(fgs("7e006461", Uplink), None);
    assert_eq!(fgs("7e006461", Downlink), None);

    let eps = |octets: &str, direction| {
        let octets = hex::decode(octets).unwrap();
        let options = oxirush_nas::DecodeOptions::STRICT.with_direction(direction);
        let received = e::Message::decode_with(&octets, options);
        let answer = e::Message::answer_to(&octets, &received, direction).into_message();
        answer.map(|answer| hex::encode(answer.encode().unwrap()))
    };
    // ATTACH REJECT, whole and without its cause
    assert_eq!(eps("074403", Downlink), None);
    assert_eq!(eps("074403", Uplink).as_deref(), Some("076061"));
    assert_eq!(eps("0744", Downlink).as_deref(), Some("076060"));
    assert_eq!(eps("0744", Uplink).as_deref(), Some("076061"));
    // DETACH ACCEPT goes both ways
    assert_eq!(eps("0746", Uplink), None);
    assert_eq!(eps("0746", Downlink), None);
    // DEACTIVATE EPS BEARER CONTEXT ACCEPT
    assert_eq!(eps("5201ce", Uplink), None);
    assert_eq!(eps("5201ce", Downlink).as_deref(), Some("5201e861"));
}

/// The PTI and the PDU session identity of a 5GSM header come before the type and the IEs
/// of the message (TS 24.501 §7.1 and §7.3): the cases that the header decides.
#[test]
fn a_5gsm_header_at_fault_is_answered_first() {
    use oxirush_nas::Direction::{Downlink as Ue, Uplink as Network};
    for (clause, receiver, octets, answer) in [
        // A request of the UE without a PTI: 5GSM STATUS #81. The first ends before its
        // mandatory IE, and the last has a reserved PDU session identity as well.
        ("7.3.1 c", Network, "2e0500c1", "2e0500d651"),
        ("7.3.1 c", Network, "2e0500c1ffff", "2e0500d651"),
        ("7.3.1 c", Network, "2e0500c9", "2e0500d651"),
        ("7.3.1 c", Network, "2e0500d1", "2e0500d651"),
        ("7.3.1 c", Network, "2e2000d1", "2e2000d651"),
        // PDU SESSION and SERVICE-LEVEL AUTHENTICATION COMPLETE with a PTI, and without one
        ("7.3.1 b", Network, "2e0501c6000402010004", "2e0501d651"),
        ("7.3.1 b", Network, "2e0501d9000120", "2e0501d651"),
        ("7.3.1", Network, "2e0500c6000402010004", ""),
        // A reserved PTI: ignored, whatever the type and the identity
        ("7.3.1 d", Network, "2e05ffc1", ""),
        ("7.3.1 d", Network, "2e20ffc9", ""),
        ("7.3.1 d", Network, "2e05ff01", ""),
        ("7.3.1 f", Ue, "2e05ffc2", ""),
        ("7.3.1 f", Ue, "2e05ff01", ""),
        // PDU SESSION AUTHENTICATION COMMAND with a PTI
        ("7.3.1 d", Ue, "2e0501c5000401010004", "2e0501d651"),
        ("7.3.1", Ue, "2e0500c5000401010004", ""),
        // PDU SESSION ESTABLISHMENT ACCEPT and REJECT without a PTI
        ("7.3.1 e", Ue, "2e0500c2", ""),
        ("7.3.1 e", Ue, "2e0500c3", ""),
        // No PDU session identity, and a reserved one
        ("7.3.2 a", Network, "2e0001c9", "2e0001ca2b"),
        ("7.3.2 a", Network, "2e1001c9", "2e1001ca2b"),
        ("7.3.2 b", Network, "2e0001d1", "2e0001d22b"),
        ("7.3.2 b", Network, "2eff01d1", "2eff01d22b"),
        ("7.3.2 d", Network, "2e1001c1", ""),
        ("7.3.2 d", Network, "2e100101", ""),
        ("7.3.2 a", Ue, "2e0001d3", ""),
        ("7.3.2 a", Ue, "2e0001ff", ""),
        ("7.3.2 a", Ue, "2e1001ff", ""),
        // An identity of 0 is no fault of the other messages to a network
        ("7.4", Network, "2e000101", "2e0001d661"),
        ("7.5.3", Network, "2e0001c1", "2e0001c360"),
    ] {
        let octets = hex::decode(octets).unwrap();
        let received = f::Message::decode(&octets);
        let answered = f::Message::answer_to(&octets, &received, receiver).into_message();
        let answered = answered.map(|answered| hex::encode(answered.encode().unwrap()));
        let answered = answered.unwrap_or_default();
        assert_eq!(answered, answer, "{} ({clause})", hex::encode(&octets));
    }
}

/// The PTI and the EPS bearer identity of an ESM header, as
/// [`a_5gsm_header_at_fault_is_answered_first`] (TS 24.301 §7.1 and §7.3). The reject of a
/// transaction has no EPS bearer identity, and the answer to a request of an EPS bearer
/// context no PTI (§6.3.2).
#[test]
fn an_esm_header_at_fault_is_answered_first() {
    use oxirush_nas::Direction::{Downlink as Ue, Uplink as Network};
    for (clause, receiver, octets, answer) in [
        // The four requests of a UE, without a PTI and with a reserved one
        ("7.3.1 a", Network, "0200d011", "0200d151"),
        ("7.3.1 a", Network, "02ffd011", "02ffd151"),
        ("7.3.1 a", Network, "5200d0", "0200d151"),
        ("7.3.1 b", Network, "0200d206", "0200d351"),
        ("7.3.1 c", Network, "0200d4", "0200d551"),
        ("7.3.1 d", Network, "02ffd6", "02ffd751"),
        // ESM INFORMATION RESPONSE
        ("7.3.1 e", Network, "0200da", ""),
        ("7.3.1 e", Network, "02ffda", ""),
        // A reserved PTI in another message
        ("7.3.1 f", Network, "52ffce", ""),
        ("7.3.1 f", Network, "52ff01", ""),
        ("7.3.1 a", Ue, "0200d11b", ""),
        ("7.3.1 a", Ue, "02ffd1", ""),
        ("7.3.1 d", Ue, "0200d7", ""),
        ("7.3.1 e", Ue, "0200d9", ""),
        ("7.3.1 e", Ue, "02ffd9", ""),
        // NOTIFICATION
        ("7.3.1 f", Ue, "52ffdb0101", "52ffe851"),
        ("7.3.1 h", Ue, "5200c1", "5200c351"),
        ("7.3.1 h", Ue, "52ffc1", "5200c351"),
        ("7.3.1 j", Ue, "52ffc5", "5200c751"),
        ("7.3.1 l", Ue, "52ffc9", "5200cb51"),
        ("7.3.1 m", Ue, "52ffcd24", "52ffe82f"),
        ("7.3.1 n", Ue, "52ff01", ""),
        // An EPS bearer identity in a message of a transaction
        ("7.3.2 a", Network, "5201d011", "0201d12b"),
        ("7.3.2 b", Network, "5201d206", "0201d32b"),
        ("7.3.2 c", Network, "5201d4", "0201d52b"),
        ("7.3.2 d", Network, "5201d6", "0201d72b"),
        ("7.3.2 e", Network, "5201da", ""),
        ("7.3.2 a", Ue, "5201d1", ""),
        ("7.3.2 b", Ue, "5201d3", ""),
        // No EPS bearer identity in a message that has one
        ("7.3.2 f", Ue, "0200db0101", "0200e82b"),
        ("7.3.2 h", Ue, "0200c5", "0200c72b"),
        ("7.3.2 i", Ue, "0200c9", "0200cb2b"),
        ("7.3.2 j", Ue, "0200cd24", "0200ce"),
        ("7.3.2 l", Ue, "020101", ""),
        // The state decides: whether PTI 1 is in use
        ("7.3.1 m", Ue, "0201cd24", ""),
        ("7.3.1 e", Ue, "5201d9", ""),
        // No fault of the header
        ("7.4", Network, "020101", "0201e861"),
        ("7.4", Ue, "520101", "5201e861"),
        ("7.5.3", Network, "0201d0", "0201d160"),
        ("7.5.3", Ue, "0201d1", "0201e860"),
        ("7.5.3", Ue, "5201c1", "5200c360"),
        ("7.5.3", Ue, "5201cd", "5200ce"),
    ] {
        let octets = hex::decode(octets).unwrap();
        let received = e::Message::decode(&octets);
        let answered = e::Message::answer_to(&octets, &received, receiver).into_message();
        let answered = answered.map(|answered| hex::encode(answered.encode().unwrap()));
        let answered = answered.unwrap_or_default();
        assert_eq!(answered, answer, "{} ({clause})", hex::encode(&octets));
    }
}

/// A message that answers another goes in the other direction.
#[test]
fn a_message_type_and_those_that_it_answers_have_opposite_directions() {
    use e::{EmmMessageType, EsmMessageType};
    use f::{GmmMessageType, GsmMessageType};
    use oxirush_nas::Direction::{Downlink, Uplink};
    macro_rules! check {
        ($kind:ident) => {
            for kind in (0..=255).map($kind::from) {
                let known = !matches!(kind, $kind::Unknown(_));
                let ways = [Uplink, Downlink].map(|direction| kind.is_defined_in(direction));
                assert_eq!(ways.contains(&true), known, "{kind}");
                for answered in kind.answers() {
                    for (there, back) in [(Uplink, Downlink), (Downlink, Uplink)] {
                        assert_eq!(
                            kind.is_defined_in(there),
                            answered.is_defined_in(back),
                            "{kind} answers {answered}"
                        );
                    }
                }
            }
        };
    }
    check!(GmmMessageType);
    check!(GsmMessageType);
    check!(EmmMessageType);
    check!(EsmMessageType);
}

/// A message without a conditional IE that is due, or with one that its other
/// IEs exclude, has cause #100 (TS 24.501 and TS 24.301 §7.7.2).
#[test]
fn a_conditional_ie_error_is_answered_with_its_cause() {
    use oxirush_nas::Direction::{Downlink, Uplink};
    let fgs = |octets: &str, direction| {
        let octets = hex::decode(octets).unwrap();
        let received = f::Message::decode(&octets);
        assert!(received.is_ok(), "{received:?}");
        let answer = f::Message::answer_to(&octets, &received, direction).into_message();
        answer.map(|answer| hex::encode(answer.encode().unwrap()))
    };
    // A NAS TRANSPORT of N1 SM information, with and without its PDU session
    // ID, and one of an SMS
    for (transport, direction) in [("7e0067", Uplink), ("7e0068", Downlink)] {
        let session = format!("{transport}0100042e0501d6");
        assert_eq!(fgs(&session, direction).as_deref(), Some("7e006464"));
        assert_eq!(fgs(&format!("{session}1205"), direction), None);
        let sms = format!("{transport}020003090100");
        assert_eq!(fgs(&sms, direction), None);
        // An optional PDU session ID is no error: no condition excludes it
        assert_eq!(fgs(&format!("{sms}1205"), direction), None);
    }
    // The unknown IE of comprehension required comes first
    let both = "7e00680100042e0501d6030100";
    assert_eq!(fgs(both, Downlink).as_deref(), Some("7e006460"));

    let eps = |octets: &str, direction| {
        let octets = hex::decode(octets).unwrap();
        let received = e::Message::decode(&octets);
        assert!(received.is_ok(), "{received:?}");
        let answer = e::Message::answer_to(&octets, &received, direction).into_message();
        answer.map(|answer| hex::encode(answer.encode().unwrap()))
    };
    // SERVICE REJECT #39, without and with its T3442 value, and one of
    // another cause
    assert_eq!(eps("074e27", Downlink).as_deref(), Some("076064"));
    assert_eq!(eps("074e275b21", Downlink), None);
    assert_eq!(eps("074e09", Downlink), None);
    assert_eq!(eps("074e095b21", Downlink), None);
    // EXTENDED SERVICE REQUEST with a CSFB response: mobile terminating, and
    // mobile originating
    assert_eq!(eps("074c0105f412345678b1", Uplink), None);
    assert_eq!(
        eps("074c0005f412345678b1", Uplink).as_deref(),
        Some("076064")
    );
}

/// A message whose code verifies and whose plain message is refused is
/// answered as the plain message would be, ciphered or not (TS 24.501 and
/// TS 24.301 §7.4, §7.5, and §7.5.3 for 5GSM): the refusal has the plain
/// octets, which a receiver logs and answers.
#[cfg(feature = "security")]
#[test]
fn an_authentic_message_that_is_refused_is_answered_from_its_plain_octets() {
    use oxirush_nas::Direction::Uplink;
    let (nia, nea) = (Algorithm::Aes, Algorithm::Aes);
    let kamf = f::KAmf::new(&[0x11; 32]);
    let fresh = || f::SecurityContext::from_fresh_kamf(&kamf, nia, nea).unwrap();
    let (mut ue, mut amf) = (fresh(), fresh());
    for (inner, answer) in [
        // An unknown 5GMM message type: 5GMM STATUS #97
        ("7e0001", "7e006461"),
        // A REGISTRATION REQUEST cut short, an IDENTITY RESPONSE without its
        // identity: 5GMM STATUS #96
        ("7e00417900030102", "7e006460"),
        ("7e005c", "7e006460"),
        // An AUTHENTICATION REQUEST without its ABBA, which no UE sends:
        // 5GMM STATUS #97
        ("7e005600", "7e006461"),
        // A PDU SESSION ESTABLISHMENT REQUEST without its integrity
        // protection maximum data rate: the reject with #96 (§7.5.3)
        ("2e0501c1", "2e0501c360"),
    ] {
        for header in [
            f::SecurityHeaderType::IntegrityProtectedAndCiphered,
            f::SecurityHeaderType::IntegrityProtected,
        ] {
            let plain = hex::decode(inner).unwrap();
            let sent = ue
                .protect_opaque_payload(plain.clone(), header, Uplink, f::NasConnection::ThreeGpp)
                .unwrap();
            let error = amf
                .unprotect(&sent, Uplink, f::NasConnection::ThreeGpp)
                .unwrap_err();
            let Error::AuthenticMessageRefused { plain: refused, .. } = &error else {
                panic!("{error:?}");
            };
            assert_eq!(**refused, plain, "{inner} {header:?}");
            let answered = f::Message::answer_to_refused(&sent, &error, Uplink);
            let answered = answered.map(|answer| hex::encode(answer.encode().unwrap()));
            assert_eq!(answered.as_deref(), Some(answer), "{inner} {header:?}");
        }
    }
    let (eia, eea) = (Algorithm::Aes, Algorithm::Aes);
    let kasme = e::KAsme::new(&[0x22; 32]);
    let fresh = || e::SecurityContext::from_fresh_kasme(&kasme, eia, eea).unwrap();
    let (mut ue, mut mme) = (fresh(), fresh());
    for (inner, answer) in [
        // An unknown EMM message type: EMM STATUS #97; an ATTACH REQUEST
        // cut short: EMM STATUS #96
        ("0701", "076061"),
        ("07417108", "076060"),
    ] {
        for header in [
            e::SecurityHeaderType::IntegrityProtectedAndCiphered,
            e::SecurityHeaderType::IntegrityProtected,
        ] {
            let plain = hex::decode(inner).unwrap();
            let sent = ue
                .protect_opaque_payload(plain.clone(), header, Uplink)
                .unwrap();
            let error = mme.unprotect(&sent, Uplink).unwrap_err();
            let Error::AuthenticMessageRefused { plain: refused, .. } = &error else {
                panic!("{error:?}");
            };
            assert_eq!(**refused, plain, "{inner} {header:?}");
            let answered = e::Message::answer_to_refused(&sent, &error, Uplink);
            let answered = answered.map(|answer| hex::encode(answer.encode().unwrap()));
            assert_eq!(answered.as_deref(), Some(answer), "{inner} {header:?}");
        }
    }
}

/// A message whose code verifies and whose type is not defined in the direction that it came
/// in has the answer of the plain message (§7.4), after the check of its header (§7.3).
#[cfg(feature = "security")]
#[test]
fn an_authentic_message_of_the_other_direction_is_answered() {
    use oxirush_nas::Direction::Downlink;
    let (integrity, ciphering) = (Algorithm::Aes, Algorithm::Aes);
    let kamf = f::KAmf::new(&[0x11; 32]);
    let fresh = || f::SecurityContext::from_fresh_kamf(&kamf, integrity, ciphering).unwrap();
    let (mut amf, mut ue) = (fresh(), fresh());
    // REGISTRATION COMPLETE; REGISTRATION ACCEPT, which is of the direction
    for (inner, answer) in [("7e0043", Some("7e006461")), ("7e00420101", None)] {
        let header = f::SecurityHeaderType::IntegrityProtectedAndCiphered;
        let access = f::NasConnection::ThreeGpp;
        let octets = hex::decode(inner).unwrap();
        let sent = amf.protect_opaque_payload(octets, header, Downlink, access);
        let sent = sent.unwrap();
        let received = ue.unprotect(&sent, Downlink, access);
        let received = received.map(|verified| verified.message);
        assert_eq!(received.is_ok(), answer.is_none(), "{inner}");
        let answered = f::Message::answer_to(&sent, &received, Downlink).into_message();
        let answered = answered.map(|answer| hex::encode(answer.encode().unwrap()));
        assert_eq!(answered.as_deref(), answer, "{inner}");
    }
    let kasme = e::KAsme::new(&[0x22; 32]);
    let fresh = || e::SecurityContext::from_fresh_kasme(&kasme, integrity, ciphering).unwrap();
    let (mut mme, mut ue) = (fresh(), fresh());
    for (inner, answer) in [
        // ATTACH COMPLETE; PDN DISCONNECT REQUEST; the same without an EPS bearer
        // identity, and an ESM INFORMATION REQUEST without a PTI, which a UE ignores
        ("074300035201c2", Some("076061")),
        ("5201d206", Some("5201e861")),
        ("0201d206", None),
        ("0200d9", None),
        // The DETACH REQUEST of the network
        ("074501", None),
    ] {
        let header = e::SecurityHeaderType::IntegrityProtectedAndCiphered;
        let octets = hex::decode(inner).unwrap();
        let sent = mme
            .protect_opaque_payload(octets, header, Downlink)
            .unwrap();
        let received = ue
            .unprotect(&sent, Downlink)
            .map(|verified| verified.message);
        let answered = e::Message::answer_to(&sent, &received, Downlink).into_message();
        let answered = answered.map(|answer| hex::encode(answer.encode().unwrap()));
        assert_eq!(answered.as_deref(), answer, "{inner}");
    }
}

/// A receiver processes a message without an error, and ignores one whose error has no
/// answer.
#[test]
fn a_message_without_an_error_is_not_ignored() {
    use oxirush_nas::{Answer, Direction::Downlink};
    let fgs = |octets: &[u8]| f::Message::answer_to(octets, &f::Message::decode(octets), Downlink);
    assert_eq!(fgs(&[0x7e, 0, 0x54]), Answer::NoError);
    // Too short; a reserved PTI; a 5GSM message without a PDU session identity
    assert_eq!(fgs(&[0x7e, 0]), Answer::Ignore);
    assert_eq!(fgs(&[0x2e, 1, 0xff, 0xd3]), Answer::Ignore);
    assert_eq!(fgs(&[0x2e, 0, 1, 0xd3]), Answer::Ignore);
    let eps = |octets: &[u8]| e::Message::answer_to(octets, &e::Message::decode(octets), Downlink);
    assert_eq!(eps(&[0x07, 0x54]), Answer::NoError);
    assert_eq!(eps(&[0x07]), Answer::Ignore);
    // An ESM INFORMATION REQUEST without a PTI
    assert_eq!(eps(&[0x02, 0, 0xd9]), Answer::Ignore);
}

/// The fixtures have a sound message of each type of both systems.
#[test]
fn a_sound_message_of_each_type_has_no_error() {
    use oxirush_nas::Direction::{Downlink, Uplink};
    use oxirush_nas::{Answer, DecodeOptions};
    let fixtures = [
        include_str!("fixtures/nas-5gs.tsv"),
        include_str!("fixtures/nas-eps.tsv"),
    ];
    let lines = fixtures.iter().flat_map(|fixture| fixture.lines());
    for line in lines.filter(|line| !line.starts_with('#')) {
        let (name, octets) = line.split_once('\t').unwrap();
        let octets = hex::decode(octets).unwrap();
        let is_defined_in = |direction| match octets[0] {
            0x7e => f::GmmMessageType::from(octets[2]).is_defined_in(direction),
            0x2e => f::GsmMessageType::from(octets[3]).is_defined_in(direction),
            // The two forms of the DETACH REQUEST have one message type
            0x07 if name.starts_with("DetachRequestUeOriginating") => direction == Uplink,
            0x07 if name.starts_with("DetachRequestUeTerminated") => direction == Downlink,
            0x07 => e::EmmMessageType::from(octets[1]).is_defined_in(direction),
            _ => e::EsmMessageType::from(octets[2]).is_defined_in(direction),
        };
        for direction in [Uplink, Downlink]
            .into_iter()
            .filter(|way| is_defined_in(*way))
        {
            let options = DecodeOptions::STRICT.with_direction(direction);
            if matches!(octets[0], 0x7e | 0x2e) {
                let received = f::Message::decode_with(&octets, options);
                let answer = f::Message::answer_to(&octets, &received, direction);
                assert_eq!(answer, Answer::NoError, "{name}, {direction:?}");
            } else {
                let received = e::Message::decode_with(&octets, options);
                let answer = e::Message::answer_to(&octets, &received, direction);
                assert_eq!(answer, Answer::NoError, "{name}, {direction:?}");
            }
        }
    }
}

/// The third octet of a protected message is a part of its MAC, not a message type.
#[test]
fn a_protected_message_inside_another_has_no_answer() {
    let error = |plain: &[u8]| Error::AuthenticMessageRefused {
        error: Box::new(Error::DecodingError("a protected message".into())),
        plain: plain.into(),
    };
    let twice = [0x7e, 2, 1, 2, 3, 4, 0, 0x7e, 0, 0x43];
    let answer = f::Message::answer_to_refused(&twice, &error(&twice), Direction::Uplink);
    assert_eq!(answer, None);
    let twice = [0x27, 1, 2, 3, 4, 0, 0x07, 0x43];
    let answer = e::Message::answer_to_refused(&twice, &error(&twice), Direction::Uplink);
    assert_eq!(answer, None);
}

/// The typed constructor of a registration result.
#[test]
fn a_registration_result_is_built_from_its_value() {
    let result = f::RegistrationResult::from(f::RegistrationResultValue::Non3GppAccess);
    assert_eq!(result.value, [0x02]);
    assert_eq!(
        result.result().effective(),
        f::RegistrationResultValue::Non3GppAccess
    );
    assert!(result.is_well_formed());
}

/// An error names an IE once, by the name of its table in `Display` and by its
/// field in `Debug`, and says why a value is not one of its type in the words
/// of oxirush-utils.
#[test]
fn an_ie_has_one_name_and_its_value_the_reason_it_is_refused() {
    // REGISTRATION REQUEST whose 5G-GUTI is one octet short
    let octets = hex::decode("7e004179000af202f839cafe001122332e02a020").unwrap();
    let error = f::Message::decode(&octets).unwrap_err();
    assert_eq!(
        error.to_string(),
        "mandatory IE `5gs-mobile-identity` of RegistrationRequest has a malformed value: invalid 5g-guti: \
         expected 11 octets, found 10"
    );
    assert_eq!(
        format!("{error:?}"),
        "InvalidMandatoryIe { ie: IeName { message: \"RegistrationRequest\", field: \
         \"fgs_mobile_identity\" }, fault: Syntax, reason: Some(\"invalid 5g-guti: expected 11 octets, found 10\") }"
    );
    let Error::InvalidMandatoryIe { ie, .. } = error else {
        unreachable!()
    };
    assert_eq!(ie.field, "fgs_mobile_identity");

    // ATTACH REQUEST of EPS whose GUTI is one octet short
    let octets = hex::decode("0741710af602f8390001021122332e02e0e000040201d031").unwrap();
    assert_eq!(
        e::Message::decode(&octets).unwrap_err().to_string(),
        "mandatory IE `eps-mobile-identity` of AttachRequest has a malformed value: invalid guti: \
         expected 11 octets, found 10"
    );
}

/// A number out of the range of its member, and octets of another length, in
/// the words of the crate.
#[cfg(feature = "tree")]
#[test]
fn a_tree_out_of_range_is_refused_in_the_words_of_the_crate() {
    use oxirush_nas::tree;
    let command = tree!({
        "message-type": "configuration-update-command",
        "allowed-nssai": [{"sst": 300}],
    });
    let refused = f::Message::from_tree(command).unwrap_err().to_string();
    assert!(
        refused.ends_with("expected a number from 0 to 255, found 300 at /nas/allowed-nssai/0/sst"),
        "{refused}"
    );
    let reject = f::Message::decode_owned(&hex::decode("7e0044165f012a").unwrap()).unwrap();
    let mut edit = reject.to_tree();
    edit["5gmm-cause"] = tree!({"octets": "ffff"});
    assert_eq!(
        reject.with_tree(edit).unwrap_err().to_string(),
        "cannot encode: expected one octet, found \"ffff\" at /nas/5gmm-cause/octets"
    );
}

/// A security context refuses NIA0 with another algorithm than NEA0 in its
/// own words: nothing is encoded.
#[cfg(feature = "security")]
#[test]
fn a_security_context_refuses_what_it_does_not_do() {
    let kamf = f::KAmf::new(&[0x11; 32]);
    let (nia0, nea2) = (Algorithm::Null, Algorithm::Aes);
    let error = f::SecurityContext::from_fresh_kamf(&kamf, nia0, nea2).unwrap_err();
    assert!(matches!(error, Error::SecurityRefused(_)));
    assert_eq!(
        error.to_string(),
        "invalid algorithms: expected NEA0 with NIA0, found NEA2"
    );
    let kasme = e::KAsme::new(&[0x11; 32]);
    let (eia0, eea2) = (Algorithm::Null, Algorithm::Aes);
    let error = e::SecurityContext::from_fresh_kasme(&kasme, eia0, eea2).unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid algorithms: expected EEA0 with EIA0, found EEA2"
    );
}

/// A mandatory IE that is shorter than its table has it is refused for its
/// length alone, with no other reason: its type has no grammar to say one.
#[test]
fn a_mandatory_ie_too_short_for_its_table_has_no_other_reason() {
    // EPS AUTHENTICATION RESPONSE whose RES has three octets, where Table
    // 8.2.8.1 of TS 24.301 has four at least
    let refusal = Error::InvalidMandatoryIe {
        ie: &IeName {
            message: "AuthenticationResponse",
            field: "authentication_response_parameter",
        },
        fault: IeFault::TooShort,
        reason: None,
    };
    let octets = [0x07, 0x53, 0x03, 0xa1, 0xa2, 0xa3];
    assert_eq!(e::Message::decode(&octets), Err(refusal));
}

/// The answer to octets borrows nothing of them, nor of the message that was read: a
/// receiver reuses its buffer before it sends the answer, and gives the answer to the
/// task that sends.
#[test]
fn an_answer_outlives_the_octets_that_it_answers() {
    use oxirush_nas::Direction::Uplink;
    fn fgs(octets: &[u8]) -> Option<f::OwnedMessage> {
        f::Message::answer_to(octets, &f::Message::decode(octets), Uplink).into_message()
    }
    fn eps(octets: &[u8]) -> Option<e::OwnedMessage> {
        e::Message::answer_to(octets, &e::Message::decode(octets), Uplink).into_message()
    }
    // An UL NAS TRANSPORT that ends early, and a REGISTRATION COMPLETE with an unknown IE
    // of comprehension required
    for octets in [
        &[0x7e, 0x00, 0x67, 0x05][..],
        &[0x7e, 0x00, 0x43, 0x03, 0x01, 0x00],
    ] {
        let mut buffer = octets.to_vec();
        let received = f::Message::decode(&buffer);
        let answer = f::Message::answer_to(&buffer, &received, Uplink)
            .into_message()
            .unwrap();
        buffer.clear();
        assert_eq!(answer.encode().unwrap(), [0x7e, 0x00, 0x64, 0x60]);
        assert_eq!(fgs(octets), Some(answer));
    }
    let answer = std::thread::spawn(|| eps(&[0x07, 0x43])).join().unwrap();
    assert_eq!(answer.unwrap().encode().unwrap(), [0x07, 0x60, 0x60]);
    let refused = f::Message::decode(&[0x7e, 0x00, 0x01]).unwrap_err();
    let answer = {
        let octets = vec![0x7e, 0x00, 0x01];
        f::Message::answer_to_refused(&octets, &refused, Uplink)
    };
    assert_eq!(answer.unwrap().encode().unwrap(), [0x7e, 0x00, 0x64, 0x61]);
}

/// Static PTI rules apply to the header. A receiver can ignore an invalid
/// transaction identity even when a sender must never use it (TS 24.501 §7.3.1).
#[test]
fn the_5gsm_sender_checks_the_pti_of_each_procedure() {
    use oxirush_nas::Direction;
    for line in include_str!("fixtures/nas-5gs.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let (name, encoded) = line.split_once('\t').unwrap();
        let mut wire = hex::decode(encoded).unwrap();
        if wire[0] != 0x2e {
            continue;
        }
        let kind = f::GsmMessageType::from(wire[3]);
        let direction = if kind.is_defined_in(Direction::Downlink) {
            Direction::Downlink
        } else {
            Direction::Uplink
        };
        let mut sent = f::Message::decode_owned(&wire).unwrap();
        for pti in [0, 1, 254, 255] {
            // The decoder refuses 255. A sender can still construct this header.
            let f::Message::Gsm(header, _) = &mut sent else {
                unreachable!()
            };
            header.procedure_transaction_identity = Pti(pti);
            let findings = sent.check();
            wire[2] = pti;
            let decoded = f::Message::decode(&wire);
            assert_eq!(decoded.is_err(), pti == 255, "{name}, PTI {pti}");
            let refused = findings
                .iter()
                .any(|e| e.field == "procedure_transaction_identity");
            let authentication = matches!(wire[3], 0xc5..=0xc7 | 0xd8 | 0xd9);
            let assigned = matches!(
                wire[3],
                0xc1..=0xc3 | 0xc9 | 0xca | 0xd1 | 0xd2 | 0xda | 0xdb
            );
            assert_eq!(
                refused,
                pti == 255 || assigned && pti == 0 || authentication && pti != 0,
                "{name}, PTI {pti}"
            );
            let reply = f::Message::answer_to(&wire, &decoded, direction).into_message();
            if authentication && matches!(pti, 1..=254) {
                assert_eq!(
                    reply.unwrap().encode().unwrap(),
                    [0x2e, wire[1], pti, 0xd6, 81]
                );
            } else if pti == 255 || pti == 0 && matches!(wire[3], 0xc2 | 0xc3 | 0xca | 0xd2) {
                assert!(reply.is_none(), "{name}, PTI {pti}");
            }
        }
    }
}

/// TS 24.301 §7.3.1 h), j), l). Default bearer activation takes the PTI
/// from the PDN connectivity request. A network-initiated activation of a
/// dedicated bearer or a modification can have an unassigned PTI.
#[test]
fn the_esm_sender_checks_the_pti_of_bearer_requests() {
    use oxirush_nas::Direction;
    for encoded in [
        "5201c101090908696e7465726e657405010a000001",
        "6201c5050109062131ff023011",
        "5201c9",
    ] {
        let mut wire = hex::decode(encoded).unwrap();
        for pti in [0, 1, 254, 255] {
            wire[1] = pti;
            let decoded = e::Message::decode(&wire);
            let findings = decoded.as_ref().unwrap().check();
            let refused = findings
                .iter()
                .any(|e| e.field == "procedure_transaction_identity");
            assert_eq!(
                refused,
                pti == 255 || pti == 0 && wire[2] == 0xc1,
                "{encoded}, PTI {pti}"
            );
            let reply = e::Message::answer_to(&wire, &decoded, Direction::Downlink).into_message();
            if refused {
                assert_eq!(
                    reply.unwrap().encode().unwrap(),
                    [wire[0], 0, wire[2] + 2, 81]
                );
            } else {
                assert!(reply.is_none(), "{encoded}, PTI {pti}");
            }
        }
    }
}

/// A reserved identity in a required 5GMM IE is a conditional IE error.
/// The reserved identity rule for the 5GSM header does not apply here.
#[test]
fn the_first_required_conditional_ie_must_be_syntactically_correct() {
    use oxirush_nas::Direction::Downlink;
    for (wire, expected) in [
        ("7e0068080001aa", "7e006464"),
        ("7e0068080001aa12", "7e006464"),
        ("7e0068080001aa1210", "7e006464"),
        ("7e0068080001aa12ff1205", "7e006464"),
        ("7e0068080001aa12051210", ""),
        ("7e0068080001aa120512", ""),
        ("7e0068080001aa120f", ""),
        ("7e00680100042e0501d61210", "7e006464"),
        ("7e0068080001aa1210030100", "7e006460"),
        // TS 24.007 §11.4.1 allows ignoring an unnecessary IE.
        ("7e00680200030901001210", ""),
        ("7e006802000309010012", ""),
    ] {
        let wire = hex::decode(wire).unwrap();
        let received = f::Message::decode(&wire);
        assert_eq!(received.as_ref().unwrap().encode().unwrap(), wire);
        let reply = f::Message::answer_to(&wire, &received, Downlink).into_message();
        assert_eq!(
            reply
                .map(|reply| hex::encode(reply.encode().unwrap()))
                .unwrap_or_default(),
            expected,
            "{}",
            hex::encode(wire)
        );
    }
    for (wire, expected) in [
        ("074e275b", "076064"),
        ("074e275b215b", ""),
        ("074e095b", ""),
    ] {
        let wire = hex::decode(wire).unwrap();
        let received = e::Message::decode(&wire);
        assert_eq!(received.as_ref().unwrap().encode().unwrap(), wire);
        let reply = e::Message::answer_to(&wire, &received, Downlink).into_message();
        assert_eq!(
            reply
                .map(|reply| hex::encode(reply.encode().unwrap()))
                .unwrap_or_default(),
            expected,
            "{}",
            hex::encode(wire)
        );
    }
}

#[test]
fn eap_shape_and_carrier_are_checked_without_losing_the_octets() {
    for (wire, accepted) in [
        ("2e0100c5000401010004", false),
        ("2e0100c500050101000501", true),
        ("2e0100c500050201000501", false),
        ("2e0100c5000403010004", false),
        ("2e0100c6000402010004", false),
        ("2e0100c600050201000501", true),
        ("2e0100c600050101000501", false),
        ("2e0100c77800050301000500", false),
        ("2e0100c77800050401000500", false),
        ("2e0100c778000403010004", true),
        ("2e0100c778000404010004", false),
    ] {
        let wire = hex::decode(wire).unwrap();
        let message = f::Message::decode(&wire).unwrap();
        let findings = message.check();
        let error = findings.iter().any(|e| e.field == "eap_message");
        assert_eq!(!error, accepted, "{}", hex::encode(&wire));
        assert_eq!(message.encode().unwrap(), wire);
    }
    // An extension code has its own payload rules.
    for code in [5, 6, 42] {
        assert!(
            f::EapMessage::new(vec![code, 1, 0, 5, 0])
                .validate_strict()
                .is_ok()
        );
    }
}

/// A network may report a syntax error in a required or permitted
/// conditional IE (§7.7.2). UL NAS TRANSPORT has its own routing rule.
#[test]
fn conditional_uplink_syntax_respects_the_message_procedure() {
    use oxirush_nas::Direction::Uplink;
    for (wire, expected) in [
        ("7e004f01887b0001aa1210", "7e006464"),
        ("7e004f01887b0001aa12051210", ""),
        ("7e0067080001aa1210", ""),
    ] {
        let wire = hex::decode(wire).unwrap();
        let received = f::Message::decode(&wire);
        let reply = f::Message::answer_to(&wire, &received, Uplink).into_message();
        assert!(received.is_ok());
        assert_eq!(
            reply
                .map(|reply| hex::encode(reply.encode().unwrap()))
                .unwrap_or_default(),
            expected
        );
    }
    for (response, expected) in [
        ("b2", "076064"),
        ("b7b1", "076064"),
        ("b1b2", ""),
        ("b8", ""),
        ("b9", ""),
    ] {
        let wire = hex::decode(format!("074c0105f412345678{response}")).unwrap();
        let received = e::Message::decode(&wire);
        let reply = e::Message::answer_to(&wire, &received, Uplink).into_message();
        assert!(received.is_ok());
        assert_eq!(
            reply
                .map(|reply| hex::encode(reply.encode().unwrap()))
                .unwrap_or_default(),
            expected
        );
    }
}

#[cfg(feature = "tree")]
#[test]
fn the_5g_guti_tree_rejects_each_misspelled_member() {
    use oxirush_nas::tree;
    let accept = f::Message::decode(&[0x7e, 0, 0x42, 1, 1]).unwrap();
    let rows = f::GmmMessageType::RegistrationAccept.ies();
    let identity = rows.iter().find(|row| row.name == "5g-guti").unwrap().takes;
    for (member, value) in [
        ("tmsy", tree!({"guti": {"tmsy": null}})),
        ("sucy", tree!({"sucy": null})),
        ("valeu", tree!({"valeu": null})),
    ] {
        let mut tree = accept.to_tree();
        tree["5g-guti"] = value;
        let parent = if member == "tmsy" {
            identity.member("guti").unwrap()
        } else {
            identity
        };
        assert!(parent.member(member).is_none());
        for error in [
            f::Message::from_tree(tree.clone()).unwrap_err(),
            accept.with_tree(tree).unwrap_err(),
        ] {
            let Error::Tree(detail) = error else {
                panic!("expected a tree diagnostic")
            };
            let (kind, path, named) = if member == "tmsy" {
                (
                    oxirush_nas::tree::ErrorKind::NoSuchMember,
                    "/nas/5g-guti/guti",
                    Some(member),
                )
            } else {
                (oxirush_nas::tree::ErrorKind::Value, "/nas/5g-guti", None)
            };
            assert_eq!(detail.kind(), kind);
            assert_eq!(detail.at(), path);
            assert_eq!(detail.member(), named);
        }
    }
    for path in [
        &["suci"][..],
        &["suci", "imsi", "msin"][..],
        &["imei"][..],
        &["guti", "tmsi"][..],
    ] {
        assert!(
            path.iter()
                .try_fold(identity, |field, name| field.member(name))
                .is_some(),
            "{path:?}"
        );
    }
}

#[cfg(feature = "tree")]
#[test]
fn the_5gmm_cause_is_a_scalar_without_a_name_member() {
    use oxirush_nas::tree;
    let rows = f::GmmMessageType::FiveGmmStatus.ies();
    let cause = rows
        .iter()
        .find(|row| row.name == "5gmm-cause")
        .unwrap()
        .takes;
    assert!(!cause.is_object());
    assert!(cause.member("name").is_none());
    let status = f::Message::decode(&[0x7e, 0x00, 0x64, 0x16]).unwrap();
    let error = status.select("/nas/5gmm-cause/name").unwrap_err();
    assert_eq!(error.kind(), tree::ErrorKind::Scalar);
    let mut invalid = status.to_tree();
    invalid["5gmm-cause"] = tree!({"name": "congestion"});
    assert!(status.with_tree(invalid).is_err());
}

#[cfg(feature = "tree")]
#[test]
fn parsed_paths_work_on_both_short_eps_message_forms() {
    use oxirush_nas::tree;
    for (wire, path, expected) in [
        (
            "c725abcd",
            "/nas/ksi-and-sequence-number/sequence-number",
            tree!(5),
        ),
        (
            "c725abcd",
            "/nas/message-authentication-code/octets",
            tree!("abcd"),
        ),
        (
            "b7aabbccdd051234",
            "/nas/security-header/sequence-number",
            tree!(5),
        ),
        (
            "b7aabbccdd051234",
            "/nas/ciphered-message/octets",
            tree!("1234"),
        ),
    ] {
        let wire = hex::decode(wire).unwrap();
        let message = e::Message::decode(&wire).unwrap();
        let parsed = tree::Path::new(path).unwrap();
        let expected = [expected];
        assert_eq!(message.select(path).unwrap(), expected);
        assert_eq!(message.select_at(&parsed).unwrap(), expected);
        assert_eq!(
            message
                .select_at(&tree::Path::new("/nas").unwrap())
                .unwrap(),
            [message.to_tree()]
        );
    }
}

#[cfg(feature = "tree")]
#[test]
fn tree_diagnostics_distinguish_fields_and_values_without_parsing_text() {
    use oxirush_nas::{paths, tree, tree::ErrorKind::*};
    for (tree, kind, member, path) in [
        (
            tree!({"message-type":"5gmm-status"}),
            MissingMember,
            Some("5gmm-cause"),
            "/nas/5gmm-cause",
        ),
        (
            tree!({"message-type":"5gsm-status"}),
            MissingMember,
            Some("pdu-session-identity"),
            "/nas/pdu-session-identity",
        ),
        (
            tree!({"message-type":"5gmm-status", "cause":3}),
            NoSuchMember,
            Some("cause"),
            "/nas",
        ),
        (
            tree!({"message-type":"5gmm-status", "5gmm-cause":3, "5GMM Cause":3}),
            Value,
            Some("5gmm-cause"),
            "/nas",
        ),
        (
            tree!({"message-type":"5gmm-status", "5gmm-cause":"congestio"}),
            Value,
            None,
            "/nas/5gmm-cause",
        ),
        (
            tree!({"message-type":"registration-accept", "5gs-registration-result":{"result":1}, "5g-guti":{"guti":{}}}),
            MissingMember,
            Some("plmn"),
            "/nas/5g-guti/guti/plmn",
        ),
    ] {
        let Error::Tree(detail) = f::Message::from_tree(tree).unwrap_err() else {
            panic!("expected a tree diagnostic");
        };
        assert_eq!(detail.kind(), kind);
        assert_eq!(detail.member(), member);
        assert_eq!(detail.at(), path);
        assert_eq!(detail.to_string(), format!("{} at {path}", detail.reason()));
    }

    let Error::Tree(detail) =
        e::Message::from_tree(tree!({"message-type":"attach-reject"})).unwrap_err()
    else {
        panic!("expected an EPS tree diagnostic");
    };
    assert_eq!(detail.kind(), MissingMember);
    assert_eq!(detail.member(), Some("emm-cause"));

    let mut invalid = tree!({"message-type":"5gmm-status"});
    let error = paths::set(&mut invalid, "/nas/no-such-ie", tree!(1)).unwrap_err();
    let Error::Tree(detail) = Error::from(error) else {
        panic!("expected a path diagnostic")
    };
    assert_eq!(detail.kind(), NoSuchMember);
    assert_eq!(detail.at(), "/nas/no-such-ie");
}

#[cfg(feature = "tree")]
#[test]
fn structured_diagnostics_never_expose_unknown_sensitive_names() {
    use oxirush_nas::tree;
    let marker = "unexpected-sensitive-value";
    let mut packet = tree!({"code": "failure", "identifier": 5});
    packet[marker] = tree!(true);
    let form = tree!({"message-type": "authentication-reject", "eap-message": packet});
    let error = f::Message::from_tree(form).unwrap_err();
    assert!(!format!("{error} {error:?}").contains(marker));
    let Error::Tree(detail) = error else {
        panic!("expected a tree diagnostic")
    };
    assert!(detail.member().is_none());
    assert_eq!(detail.at(), "/nas/eap-message");
}

#[cfg(feature = "tree")]
#[test]
fn the_expected_shape_is_part_of_a_tree_diagnostic() {
    use oxirush_nas::{tree, tree::ErrorKind};
    for (field, kind) in [
        ("5gs-registration-result", ErrorKind::Value),
        ("allowed-nssai", ErrorKind::NotAList),
        ("5g-guti", ErrorKind::Value),
    ] {
        let mut tree =
            tree!({"message-type":"registration-accept", "5gs-registration-result":{"result":1}});
        tree[field] = tree!(7);
        let Error::Tree(error) = f::Message::from_tree(tree).unwrap_err() else {
            panic!("expected a tree diagnostic")
        };
        assert_eq!(error.kind(), kind, "{field}: {error}");
        assert_eq!(error.at(), format!("/nas/{field}"));
    }
}

#[cfg(feature = "tree")]
#[test]
fn the_direction_selects_the_eps_detach_request_and_its_diagnostic() {
    use oxirush_nas::{Direction::*, tree, tree::ErrorKind};
    for (wire, own, other) in [
        ("074511082980391032547698", Uplink, Downlink),
        ("074501", Downlink, Uplink),
    ] {
        let wire = hex::decode(wire).unwrap();
        let options = oxirush_nas::DecodeOptions::STRICT.with_direction(own);
        let tree = e::Message::decode_owned_with(&wire, options)
            .unwrap()
            .to_tree();
        let message = e::Message::from_tree_with_direction(tree.clone(), own).unwrap();
        assert_eq!(message.encode().unwrap(), wire);
        assert!(e::Message::from_tree_with_direction(tree, other).is_err());
    }
    let partial = tree!({"message-type":"detach-request","detach-type":{"network-detach-kind":"reattach-required"}});
    let Error::Tree(error) =
        e::Message::from_tree_with_direction(partial.clone(), Uplink).unwrap_err()
    else {
        panic!("expected a tree diagnostic")
    };
    assert!(
        matches!(
            error.kind(),
            ErrorKind::NoSuchMember | ErrorKind::MissingMember
        ),
        "{error}"
    );
    assert!(error.member().is_some());
    assert_eq!(
        e::Message::from_tree(partial).unwrap().encode().unwrap(),
        [7, 0x45, 1]
    );
}

/// A PCO can contain sensitive values. A required field name comes from
/// the codec and is safe to report even when the value itself is hidden.
#[cfg(feature = "tree")]
#[test]
fn a_missing_pco_member_is_a_schema_name_even_in_a_sensitive_ie() {
    use oxirush_nas::{tree, tree::ErrorKind};
    let wire = hex::decode("5201c101090908696e7465726e657405010a000001").unwrap();
    let message = e::Message::decode(&wire).unwrap();
    for field in [
        "protocol-configuration-options",
        "extended-protocol-configuration-options",
    ] {
        let mut written = message.to_tree();
        written[field] = tree!([{"s-nssai": {"sst": 1}}]);
        let Error::Tree(error) = e::Message::from_tree(written.clone()).unwrap_err() else {
            panic!("expected a tree diagnostic")
        };
        assert_eq!(error.kind(), ErrorKind::MissingMember);
        assert_eq!(error.member(), Some("plmn"));
        assert_eq!(error.at(), format!("/nas/{field}/0/s-nssai/plmn"));

        let marker = "unexpected-sensitive-value";
        written[field][0]["s-nssai"][marker] = tree!(true);
        let Error::Tree(error) = e::Message::from_tree(written).unwrap_err() else {
            panic!("expected a tree diagnostic")
        };
        assert_eq!(error.kind(), ErrorKind::NoSuchMember);
        assert!(error.member().is_none());
        assert!(!format!("{error} {error:?}").contains(marker));
    }
}

/// A routing failure returns the uplink message and its session identity
/// (TS 24.501 §§7.3.2 c), 5.4.5.3.2 and 5.4.5.3.3 g) 6)).
#[test]
fn the_network_can_return_an_unforwarded_uplink_with_its_original_identity() {
    use oxirush_nas::Direction::Downlink;
    for id in [16, 255, 0, 1, 15] {
        let wire = [
            0x7e, 0, 0x68, 1, 0, 6, 0x2e, id, 1, 0xc1, 0xff, 0xff, 0x12, id, 0x58, 90,
        ];
        let received = f::Message::decode(&wire);
        let message = received.as_ref().unwrap();
        assert_eq!(message.encode().unwrap(), wire);
        assert!(
            f::Message::answer_to(&wire, &received, Downlink)
                .into_message()
                .is_none(),
            "ID {id}"
        );
        let findings = message.check();
        assert!(findings.is_empty(), "ID {id}: {findings:?}");
        #[cfg(feature = "tree")]
        {
            assert_eq!(
                message.select("/nas/pdu-session-id").unwrap(),
                [oxirush_nas::tree!(id)]
            );
            assert_eq!(
                message.select("/nas/payload-container/octets").unwrap(),
                [oxirush_nas::tree::octets(&wire[6..12])]
            );
        }
    }

    // The ID is that of the UL NAS TRANSPORT. The payload is returned as it was
    // received: its own ID can differ, and it can be malformed or CIoT data.
    for wire in [
        "7e00680100062e0101c1ffff1210585a", // another ID in the payload
        "7e00680100032e10011210585a",       // incomplete 5GSM header
        "7e00680100067e1001c1ffff1210585a", // another discriminator
        "7e00680800062e1001c1ffff1210585a", // CIoT data
    ] {
        let octets = hex::decode(wire).unwrap();
        let received = f::Message::decode(&octets);
        let findings = received.as_ref().unwrap().check();
        assert!(findings.is_empty(), "{wire}: {findings:?}");
        let reply = f::Message::answer_to(&octets, &received, Downlink).into_message();
        assert!(reply.is_none(), "{wire}");
    }

    // Other conditional errors still require STATUS cause 100.
    for wire in [
        "7e00680100062e1001c1ffff585a",     // no outer ID
        "7e00680100062e1001c1ffff1210",     // no cause
        "7e00680100062e1001c1ffff1210585b", // another cause
    ] {
        let octets = hex::decode(wire).unwrap();
        let received = f::Message::decode(&octets);
        let message = received.as_ref().unwrap();
        assert_eq!(message.encode().unwrap(), octets);
        assert!(
            message.check().iter().any(|e| e.field == "pdu_session_id"),
            "{wire}"
        );
        let reply = f::Message::answer_to(&octets, &received, Downlink)
            .into_message()
            .expect(wire);
        assert_eq!(reply.encode().unwrap(), [0x7e, 0, 0x64, 100], "{wire}");
    }
}
