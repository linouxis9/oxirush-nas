//! No text for a log shows a password, a key or the answer to a challenge:
//! `Debug`, `Display`, the findings of `check()` and the errors. The tree
//! does, because a file writes the message from it.
#![cfg(feature = "tree")]

use oxirush_nas::nas_5gs::{self, *};
use oxirush_nas::nas_eps::{self, ProtocolConfigurationOptions};
use oxirush_nas::tree as value;
use oxirush_nas::tree::{self, Tree, Value};

/// The password "s3c" in hexadecimal, as every message below has it.
const PASSWORD: &str = "733363";

/// `text`, which must not have the password in any form.
fn hides(what: &str, text: &str) {
    for form in ["s3c", PASSWORD, "115, 51, 99", "73, 33, 63", "0x73"] {
        assert!(!text.contains(form), "{what}: {text}");
    }
}

/// `octets` after a length of one octet.
fn lv(octets: &str) -> String {
    format!("{:02x}{octets}", octets.len() / 2)
}

/// `octets` after a length of two octets.
fn lve(octets: &str) -> String {
    format!("{:04x}{octets}", octets.len() / 2)
}

/// Protocol configuration options with a PAP Authenticate-Request (RFC 1334)
/// that has no peer identity and the password.
fn options() -> String {
    format!("80c02309010100090003{PASSWORD}")
}

/// 5GS messages with the password, and the IEs that have it.
fn nas_5gs_messages() -> Vec<(String, &'static [&'static str])> {
    let options = lve(&options());
    let establishment = format!("2e0101c1ffff7b{options}");
    let attach = attach_request();
    let registration = format!("7e004179000d0102f839f0ff0000000000001070{}", lve(&attach));
    vec![
        (
            establishment.clone(),
            &["extended-protocol-configuration-options"],
        ),
        (
            format!("2e0101c1ffff72{}", lve(&format!("700003{PASSWORD}"))),
            &["service-level-aa-container"],
        ),
        // An EAP response, then an EAP code that is reserved
        (
            format!("2e0101c6{}", lve(&format!("0201000b32010000{PASSWORD}"))),
            &["eap-message"],
        ),
        (
            format!("2e0101c6{}", lve(&format!("ff010007{PASSWORD}"))),
            &["eap-message"],
        ),
        // RES*, then a RES* of a wrong length, which is an unknown IE
        (
            format!("7e00572d10{PASSWORD}{}", "00".repeat(13)),
            &["authentication-response-parameter"],
        ),
        (format!("7e00572d05{PASSWORD}0000"), &["unknown-ies"]),
        // A payload container, one that does not decode, and one of several
        // payloads
        (
            format!("7e006701{}1201", lve(&establishment)),
            &[
                "payload-container",
                "payload-container/extended-protocol-configuration-options",
            ],
        ),
        (
            format!("7e006701{}1201", lve(&format!("2e0101ff{PASSWORD}"))),
            &["payload-container"],
        ),
        (
            format!(
                "7e00670f{}",
                lve(&format!("01{}", lve(&format!("01{establishment}"))))
            ),
            &["payload-container"],
        ),
        (
            registration.clone(),
            &["eps-nas-message-container/esm-message-container/protocol-configuration-options"],
        ),
        (
            format!("7e005e71{}", lve(&registration)),
            &["nas-message-container"],
        ),
        // The octets under a security header: the null algorithm ciphers
        // nothing
        (
            format!("7e02aabbccdd01{establishment}"),
            &["ciphered-message"],
        ),
    ]
}

/// An ATTACH REQUEST with the password in the options of its PDN CONNECTIVITY
/// REQUEST.
fn attach_request() -> String {
    let connectivity = format!("0201d01127{}", lv(&options()));
    format!("0741720bf602f839cafe001122332e02a020{}", lve(&connectivity))
}

/// EPS messages with the password, and the IEs that have it.
fn nas_eps_messages() -> Vec<(String, &'static [&'static str])> {
    vec![
        (
            attach_request(),
            &[
                "esm-message-container",
                "esm-message-container/protocol-configuration-options",
            ],
        ),
        (
            format!(
                "0741720bf602f839cafe001122332e02a020{}",
                lve(&format!("0201ff{PASSWORD}"))
            ),
            &["esm-message-container"],
        ),
        (
            format!("0201da27{}", lv(&options())),
            &["protocol-configuration-options"],
        ),
        (
            format!("075304{PASSWORD}00"),
            &["authentication-response-parameter"],
        ),
        (
            format!("075e79{}", lve(&attach_request())),
            &["replayed-nas-message-container"],
        ),
        (
            format!("27aabbccdd01{}", attach_request()),
            &["ciphered-message"],
        ),
    ]
}

/// What a file can write by mistake where a secret is.
fn mistakes() -> Vec<Value> {
    let odd = "7333636";
    vec![
        value!("s3c"),
        value!(odd),
        value!(PASSWORD),
        value!({ odd: 1 }),
        value!([odd]),
        value!([[odd]]),
        value!({"s3c": 1}),
        value!(["s3c"]),
        value!([{"s3c": odd}]),
        value!([115, 51, 99]),
        value!({ "octets": odd }),
        value!({"octets": "s3c"}),
        value!({"octets": {"value": odd}}),
        value!([{ odd: 1 }]),
        value!([{ "container": odd }]),
        value!([{"container": {"identifier": 49187, "contents": odd}}]),
        value!([{"container": {"identifier": 49187, "contents": ["s3c"]}}]),
        value!([{"container": {"identifier": 49187, "contents": {"value": "s3c"}}}]),
        value!([{"container": {"identifier": "s3c", "contents": "01"}}]),
        value!([{"container": {"identifier": 49187, "s3c": "01"}}]),
        value!([{"container": {"identifier": 49187, "contents": PASSWORD.repeat(100)}}]),
        value!([{"dns-server-ipv4-address-request": PASSWORD}]),
        value!([{"dns-server-ipv4-address": "s3c"}]),
        value!([{ "payload": odd }]),
        value!([{"payload": PASSWORD.repeat(30_000)}]),
        value!([{"unknown": {"parameter-type": "s3c", "contents": odd}}]),
        value!([{"device-id": ["s3c"]}]),
    ]
}

/// The error of each mistake in `tree` at `place`, and at each value below it.
/// A container has the tree of a message, whose other members are no secret:
/// its mistakes are the values that are no object.
fn errors(tree: &Value, place: &str, read: impl Fn(Value) -> Option<String>) -> usize {
    fn places(value: &Value, at: String, places_of: &mut Vec<String>) {
        match value {
            Value::Object(members) => (members.iter())
                .for_each(|(name, value)| places(value, format!("{at}/{name}"), places_of)),
            Value::Array(items) => (items.iter().enumerate())
                .for_each(|(index, value)| places(value, format!("{at}/{index}"), places_of)),
            _ => {}
        }
        places_of.push(at);
    }
    let mut below = Vec::new();
    let message = place.ends_with("container") && !place.starts_with("service-level-aa");
    let place = format!("/{place}");
    for secret in tree::select(tree, &place).unwrap() {
        places(secret, place.clone(), &mut below);
    }
    let mut count = 0;
    if message {
        below = vec![place];
    }
    for place in below {
        for mistake in mistakes() {
            if message && mistake.is_object() && mistake.get("octets").is_none() {
                continue;
            }
            let mut changed = tree.clone();
            tree::set(&mut changed, &place, mistake.clone()).unwrap();
            if let Some(error) = read(changed) {
                count += 1;
                hides(&format!("{place} = {mistake}"), &error);
            }
        }
    }
    count
}

macro_rules! check {
    ($system:ident, $messages:expr) => {
        for (octets, secrets) in $messages {
            let octets = hex::decode(octets).unwrap();
            let message = $system::Message::decode(&octets).unwrap();
            hides("Debug", &format!("{message:?}"));
            hides("Debug", &format!("{message:#?}"));
            hides("Display", &message.to_string());
            hides("validate", &format!("{:?}", message.check()));
            let tree = message.to_tree();
            assert!(tree.to_string().contains(PASSWORD), "{tree}");
            for place in secrets {
                let refused = errors(&tree, place, |tree| {
                    let error = $system::Message::from_tree(tree).err()?;
                    Some(format!("{error:?} {error}"))
                });
                assert!(refused > 5, "{place}: {refused} errors");
            }
        }
    };
}

#[test]
fn no_text_of_a_message_shows_a_password() {
    check!(nas_5gs, nas_5gs_messages());
    check!(nas_eps, nas_eps_messages());
}

/// A value that is decoded from an IE prints as the IE does, and an error that
/// refuses its tree does too.
#[test]
fn no_text_of_a_decoded_value_shows_a_password() {
    let password = hex::decode(PASSWORD).unwrap();
    let pap = PcoEntry {
        identifier: PcoId::Pap,
        contents: password.clone(),
    };
    assert_eq!(
        format!("{pap:?}"),
        "PcoEntry { identifier: Pap, contents: hidden (3 octets) }"
    );
    let dns = PcoEntry {
        identifier: PcoId::DnsServerIpv4,
        contents: vec![192, 0, 2, 1],
    };
    assert_eq!(
        format!("{dns:?}"),
        "PcoEntry { identifier: DnsServerIpv4, contents: c0000201 }"
    );
    let payload = ServiceLevelAaParameter::Payload(password);
    assert_eq!(format!("{payload:?}"), "Payload(hidden (3 octets))");

    refuses::<PcoEntry>();
    refuses::<Pco>();
    refuses::<ServiceLevelAaParameter>();
    refuses::<MultiplePayloadEntry>();
    refuses::<ExtendedProtocolConfigurationOptions>();
    refuses::<ProtocolConfigurationOptions>();
    refuses::<ServiceLevelAaContainer>();
    refuses::<EapMessage>();
    refuses::<AuthenticationResponseParameter>();
}

/// The errors of a `T` that is read from a tree of its own.
fn refuses<T: Tree>() {
    let mut count = 0;
    for mistake in mistakes() {
        for tree in [
            mistake.clone(),
            value!({"identifier": 49187, "contents": mistake.clone()}),
            value!({ "entries": mistake }),
        ] {
            if let Err(error) = tree::from_value::<T>(&tree) {
                count += 1;
                hides(
                    &format!("{} = {tree}", T::NAME),
                    &format!("{error:?} {error}"),
                );
            }
        }
    }
    assert!(count > 10, "{}: {count} errors", T::NAME);
}

/// The plain octets that a security context gives, of a message that it
/// accepts and of one that it refuses.
#[cfg(feature = "security")]
#[test]
fn no_text_of_an_authentic_message_shows_a_password() {
    use oxirush_nas::Direction::Uplink;
    use oxirush_nas::identity::Algorithm;

    let accepted = format!(
        "7e006701{}1201",
        lve(&format!("2e0101c1ffff7b{}", lve(&options())))
    );
    let refused = format!("7e0001{PASSWORD}");
    let header = nas_5gs::SecurityHeaderType::IntegrityProtectedAndCiphered;
    let access = nas_5gs::NasConnection::ThreeGpp;
    let context = || {
        let kamf = nas_5gs::KAmf::new(&[0x11; 32]);
        nas_5gs::SecurityContext::from_fresh_kamf(&kamf, Algorithm::Aes, Algorithm::Aes).unwrap()
    };
    let (mut ue, mut amf, mut raw) = (context(), context(), context());
    let mut send = |octets: &str| {
        let octets = hex::decode(octets).unwrap();
        ue.protect_opaque_payload(octets, header, Uplink, access)
            .unwrap()
    };
    let sent = send(&accepted);
    let verified = amf.unprotect(&sent, Uplink, access).unwrap();
    hides("Verified", &format!("{verified:?}"));
    assert!(format!("{verified:?}").ends_with(&format!(
        "sent: None, plain: hidden ({} octets) }}",
        accepted.len() / 2
    )));
    let verified = raw.unprotect_raw(&sent, Uplink, access).unwrap();
    hides("Verified", &format!("{verified:?}"));
    let error = amf.unprotect(&send(&refused), Uplink, access).unwrap_err();
    hides("Error", &format!("{error:?} {error}"));

    let refused = format!("0701{PASSWORD}");
    let header = nas_eps::SecurityHeaderType::IntegrityProtected;
    let context = || {
        let kasme = nas_eps::KAsme::new(&[0x22; 32]);
        nas_eps::SecurityContext::from_fresh_kasme(&kasme, Algorithm::Aes, Algorithm::Aes).unwrap()
    };
    let (mut ue, mut mme, mut raw) = (context(), context(), context());
    let mut send = |octets: &str| {
        let octets = hex::decode(octets).unwrap();
        ue.protect_opaque_payload(octets, header, Uplink).unwrap()
    };
    let sent = send(&attach_request());
    let verified = mme.unprotect(&sent, Uplink).unwrap();
    hides("Verified", &format!("{verified:?}"));
    let verified = raw.unprotect_raw(&sent, Uplink).unwrap();
    hides("Verified", &format!("{verified:?}"));
    let error = mme.unprotect(&send(&refused), Uplink).unwrap_err();
    hides("Error", &format!("{error:?} {error}"));
}
