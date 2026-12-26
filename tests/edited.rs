//! A received message that is changed and encoded again: its receiver reads the IEs that it
//! has, and no other. A message keeps the IEs that decode ignored, and writes them again.

use oxirush_nas::nas_5gs::{self, GmmMessage, GprsTimer2, RegistrationAccept, T3512Value};
use oxirush_nas::nas_eps::{self, EmmMessage, TrackingAreaUpdateReject};
use oxirush_nas::{Encode, Validate};

/// A REGISTRATION ACCEPT with `edit` applied, and that its receiver reads.
fn edited_5gs(octets: &str, edit: impl Fn(&mut RegistrationAccept<'_>)) -> String {
    let octets = hex::decode(octets).unwrap();
    let mut message = nas_5gs::Message::decode(&octets).unwrap();
    assert_eq!(message.encode().unwrap(), octets);
    let nas_5gs::Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) = &mut message else {
        panic!("{message:?}");
    };
    edit(accept);
    let written = message.encode().unwrap();
    assert_eq!(message.encoded_len(), written.len());
    let nas_5gs::Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) = &message else {
        unreachable!()
    };
    let received = nas_5gs::Message::decode(&written).unwrap();
    let nas_5gs::Message::Gmm(_, GmmMessage::RegistrationAccept(received)) = received else {
        unreachable!()
    };
    assert_eq!(received.t3512_value, accept.t3512_value);
    assert_eq!(received.t3502_value, accept.t3502_value);
    hex::encode(&written[5..])
}

/// A TRACKING AREA UPDATE REJECT with the T3346 value `value`, and that its receiver reads.
fn edited_eps(octets: &str, value: Option<GprsTimer2<'static>>) -> String {
    let octets = hex::decode(octets).unwrap();
    let mut message = nas_eps::Message::decode(&octets).unwrap();
    assert_eq!(message.encode().unwrap(), octets);
    fn reject<'m, 'a>(
        message: &'m mut nas_eps::Message<'a>,
    ) -> &'m mut TrackingAreaUpdateReject<'a> {
        match message {
            nas_eps::Message::Emm(_, EmmMessage::TrackingAreaUpdateReject(reject)) => reject,
            message => panic!("{message:?}"),
        }
    }
    reject(&mut message).t3346_value = value.clone();
    let written = message.encode().unwrap();
    assert_eq!(message.encoded_len(), written.len());
    let mut received = nas_eps::Message::decode(&written).unwrap();
    assert_eq!(reject(&mut received).t3346_value, value);
    hex::encode(&written[3..])
}

/// An IE that is added comes before a kept IE that would have a receiver ignore it (§7.6.2 and
/// §7.6.3), and before one that is cut short at the end of the message, which takes all that
/// follows it.
#[test]
fn an_ie_that_is_added_is_read() {
    // The T3512 value, IEI 5E, comes before the T3502 value, IEI 16
    let t3512 = |accept: &mut RegistrationAccept<'_>| {
        accept.t3512_value = Some(T3512Value::new(vec![0x94]));
    };
    let t3502 = |accept: &mut RegistrationAccept<'_>| {
        accept.t3502_value = Some(GprsTimer2::new(vec![0x2a]));
    };
    for (kept, written) in [
        // Malformed: the same IE, and one of a later place
        ("5e00", "5e01945e00"),
        ("1600", "5e01941600"),
        // The IE is there already
        ("5e01215e0122", "5e01945e0122"),
        // Cut short: an IE that the table has, and one that it does not have. An IE of no
        // place that is whole stays where it was, and one of a later place comes after.
        ("160501", "5e0194160501"),
        ("4f0501", "5e01944f0501"),
        ("6f01054f0501", "6f01055e01944f0501"),
        ("6a01004f0501", "5e01946a01004f0501"),
    ] {
        assert_eq!(
            edited_5gs(&format!("7e00420101{kept}"), t3512),
            written,
            "{kept}"
        );
    }
    assert_eq!(edited_5gs("7e004201015e0501", t3502), "16012a5e0501");
    assert_eq!(edited_5gs("7e004201015e0194", t3502), "5e019416012a");
    assert_eq!(
        edited_5gs("7e004201015e01945e00", t3502),
        "5e019416012a5e00"
    );

    let value = || Some(GprsTimer2::new(vec![0x2a]));
    assert_eq!(edited_eps("074b165f00", value()), "5f012a5f00");
    assert_eq!(edited_eps("074b165f0121", value()), "5f012a");
}

/// A repetition goes with the IE that it repeats, and an IE that was out of sequence with the
/// one that came before it: a receiver would read them in its place.
#[test]
fn an_ie_that_is_taken_out_is_not_read_again() {
    let without_t3512 = |accept: &mut RegistrationAccept<'_>| accept.t3512_value = None;
    let without_t3502 = |accept: &mut RegistrationAccept<'_>| accept.t3502_value = None;
    assert_eq!(edited_5gs("7e004201015e01215e0122", without_t3512), "");
    assert_eq!(edited_5gs("7e0042010116012a5e0121", without_t3502), "");
    // Also a repetition that is malformed. Another IE keeps its place.
    assert_eq!(
        edited_5gs("7e004201015e01215e012216012a", without_t3512),
        "16012a"
    );
    assert_eq!(edited_5gs("7e004201015e01215e00", without_t3512), "");
    assert_eq!(edited_eps("074b165f01215f0122", None), "");

    // An IE that is taken out and set again
    let set_again = |accept: &mut RegistrationAccept<'_>| {
        accept.t3512_value = None;
        accept.t3512_value = Some(T3512Value::new(vec![0x94]));
    };
    assert_eq!(
        edited_5gs("7e004201015e01215e0122", set_again),
        "5e01945e0122"
    );

    // Nothing is left of the repetition in what the message says of itself
    let octets = hex::decode("7e004201015e01215e0122").unwrap();
    let mut message = nas_5gs::Message::decode(&octets).unwrap();
    assert!(!message.validate().is_empty());
    let nas_5gs::Message::Gmm(_, GmmMessage::RegistrationAccept(accept)) = &mut message else {
        panic!("{message:?}");
    };
    accept.t3512_value = None;
    assert!(message.validate().is_empty());
    #[cfg(feature = "tree")]
    {
        let tree = message.to_tree();
        assert!(tree.get("unknown-ies").is_none(), "{tree}");
        let mut message = nas_5gs::Message::decode(&octets).unwrap();
        message.set_ie("t3512-value", None).unwrap();
        assert!(message.unknown_ies().is_empty());
        assert_eq!(message.encode().unwrap(), octets[..5]);
    }
}

/// An ATTACH REJECT with unknown IEs and an IE 20 that is out of sequence with its IE 21,
/// which the fuzz target `edit_eps` found: the IE 20 goes with the IE 21 alone, and each
/// unknown IE stays.
#[cfg(feature = "tree")]
#[test]
fn an_ignored_ie_goes_only_with_the_ie_that_it_followed() {
    use oxirush_nas::tree;
    let octets = hex::decode("0744380000160113210100010020").unwrap();
    let message = nas_eps::Message::decode(&octets).unwrap();
    assert_eq!(message.to_tree()["unknown-ies"], tree!("0000 0100 20"));
    let parameters = "s-and-f-satellite-operation-parameters";
    for (name, value, written) in [
        (parameters, None, "07443800001601130100"),
        // Another value of the IE 21, another IE changed, removed and added
        (
            parameters,
            Some(tree!({"octets": "04"})),
            "0744380000160113210104010020",
        ),
        (
            "emm-cause",
            Some(tree!("congestion")),
            "0744160000160113210100010020",
        ),
        ("t3402-value", None, "0744380000210100010020"),
        (
            "t3346-value",
            Some(tree!({"octets": "2a"})),
            "07443800005f012a160113210100010020",
        ),
    ] {
        let mut tree = message.to_tree();
        let ies = tree.as_object_mut().unwrap();
        match value.clone() {
            Some(value) => ies.insert(name, value),
            None => ies.shift_remove(name),
        };
        let edited = message.with_tree(tree).unwrap();
        assert_eq!(hex::encode(edited.encode().unwrap()), written, "{name}");
        let mut set = message.clone();
        set.set_ie(name, value).unwrap();
        assert_eq!(set, edited, "{name}");
    }
}

/// A raw entry that has a place in the table cannot bypass sender validation.
#[test]
fn sender_reports_a_known_iei_in_the_raw_list() {
    let mut reject = TrackingAreaUpdateReject::new(nas_eps::EmmCause::new(22));
    reject.unknown_ies.push(0x5f, &[1, 0x22]);
    let message = nas_eps::Message::new_emm(reject);
    assert!(
        message
            .validate()
            .iter()
            .any(|error| error.field == "unknown_ies")
    );
    assert_eq!(hex::encode(message.encode().unwrap()), "074b165f0122");

    let mut reject = nas_5gs::RegistrationReject::new(nas_5gs::GmmCause::new(22));
    reject.unknown_ies.push(0x5f, &[1, 0x22]);
    let message = nas_5gs::Message::new_5gmm(reject);
    assert!(
        message
            .validate()
            .iter()
            .any(|error| error.field == "unknown_ies")
    );
    assert_eq!(hex::encode(message.encode().unwrap()), "7e0044165f0122");
}

#[cfg(feature = "tree")]
#[test]
fn a_rebuilt_tree_keeps_ignored_fields_and_their_order() {
    use oxirush_nas::tree;
    macro_rules! check {
        ($system:ident, $prefix:literal, $later:literal, $name:literal) => {{
            let input = hex::decode(concat!($prefix, $later, "6a01055f01225f01235f")).unwrap();
            let received = $system::Message::decode(&input).unwrap();
            let mut rebuilt = $system::Message::from_tree(received.to_tree()).unwrap();
            let findings = rebuilt.validate();
            assert!(
                findings
                    .iter()
                    .any(|error| error.message.contains("out of sequence"))
            );
            assert!(
                findings
                    .iter()
                    .any(|error| error.message.contains("repeated"))
            );
            assert_eq!(
                rebuilt.to_tree()["unknown-ies"],
                tree!("6a0105 5f0122 5f0123 5f")
            );
            rebuilt.set_ie($name, None).unwrap();
            assert_eq!(
                hex::encode(rebuilt.encode().unwrap()),
                concat!($prefix, "6a0105")
            );

            let mut raw = rebuilt.to_tree();
            for entry in ["5f0122", "6a01055f0122"] {
                raw["unknown-ies"] = tree!(entry);
                for error in [
                    $system::Message::from_tree(raw.clone()).unwrap_err(),
                    rebuilt.with_tree(raw.clone()).unwrap_err(),
                ] {
                    assert!(error.to_string().ends_with(" at /nas/unknown-ies"));
                }
            }
            // A malformed timer cannot make a later timer effective.
            raw["unknown-ies"] = tree!("5f00 5f0122 6a05");
            let edited = rebuilt.with_tree(raw).unwrap();
            let wire = edited.encode().unwrap();
            assert_eq!(hex::encode(&wire), concat!($prefix, "5f005f01226a05"));
            let decoded = $system::Message::decode(&wire).unwrap();
            assert!(decoded.to_tree().get("t3346-value").is_none());
            assert_eq!(decoded.to_tree(), edited.to_tree());
        }};
    }
    check!(nas_5gs, "7e004416", "160121", "t3502-value");
    check!(nas_eps, "074b16", "a1", "extended-emm-cause");
}

#[cfg(feature = "tree")]
#[test]
fn replacing_raw_ies_preserves_the_iei_of_an_earlier_release() {
    use oxirush_nas::tree;
    let input = hex::decode("7e0044163b070002f839000001").unwrap();
    let mut message = nas_5gs::Message::decode(&input).unwrap();
    assert!(message.unknown_ies().is_empty());
    assert!(
        message
            .validate()
            .iter()
            .any(|error| error.field == "optional_ies")
    );
    message
        .set_ie("unknown-ies", Some(tree!("6a0105")))
        .unwrap();
    assert_eq!(
        hex::encode(message.encode().unwrap()),
        "7e0044163b070002f8390000016a0105"
    );
    message.set_ie("unknown-ies", None).unwrap();
    assert_eq!(message.encode().unwrap(), input);
}

#[test]
fn raw_ie_reasons_follow_wire_order_in_both_systems() {
    use oxirush_nas::IgnoredIeReason::{Malformed, OutOfSequence, Repeated};
    let wire = hex::decode("7e01aabbccdd057e0044161601216a01055f01225f01233a").unwrap();
    let message = nas_5gs::Message::decode(&wire).unwrap();
    let reasons: Vec<_> = message
        .ignored_ies()
        .map(|(ie, why)| (ie.iei, why))
        .collect();
    assert_eq!(
        reasons,
        [
            (0x6a, None),
            (0x5f, Some(OutOfSequence)),
            (0x5f, Some(Repeated)),
            (0x3a, Some(Malformed))
        ]
    );

    let wire = hex::decode("17aabbccdd05074b16a16a01055f01225f01231c").unwrap();
    let message = nas_eps::Message::decode(&wire).unwrap();
    let reasons: Vec<_> = message
        .ignored_ies()
        .map(|(ie, why)| (ie.iei, why))
        .collect();
    assert_eq!(
        reasons,
        [
            (0x6a, None),
            (0x5f, Some(OutOfSequence)),
            (0x5f, Some(Repeated)),
            (0x1c, Some(Malformed))
        ]
    );
}

/// A test can put a cut-short comprehension-required IE last. An ordinary
/// receiver still refuses it with the original error.
#[cfg(feature = "tree")]
#[test]
fn a_tree_can_write_a_truncated_unknown_ie_last() {
    use oxirush_nas::{Error, tree};
    for (name, prefix) in [
        ("registration-complete", "7e0043"),
        ("detach-accept", "0746"),
    ] {
        let tree = tree!({"message-type": name, "unknown-ies": "6a0105 0102aa"});
        let expected = hex::decode(format!("{prefix}6a01050102aa")).unwrap();
        let error = Error::UnknownIeCutShort { iei: 1, octets: 3 };
        if prefix == "7e0043" {
            let message = nas_5gs::Message::from_tree(tree).unwrap();
            assert_eq!(message.encode().unwrap(), expected);
            assert!(!message.validate().is_empty());
            assert_eq!(nas_5gs::Message::decode(&expected), Err(error));
        } else {
            let message = nas_eps::Message::from_tree(tree).unwrap();
            assert_eq!(message.encode().unwrap(), expected);
            assert!(!message.validate().is_empty());
            assert_eq!(nas_eps::Message::decode(&expected), Err(error));
        }
    }
}
