//! Messages that end before a mandatory IE. The mandatory IEs of a message
//! come first, in the order of its table and without an IEI (TS 24.007
//! §11.2), so a mandatory IE is missing where the message ends before it, and
//! a receiver reads the rest to refuse it (TS 24.501 and TS 24.301 §7.5.1).
//! Each message of the fixtures is cut after each of its octets, and
//! `read_incomplete` reads the cuts that `decode` refuses with
//! `IeFault::Missing`, and no other.

use oxirush_nas::nas_5gs::{GmmMessageType as Gmm, GsmMessageType as Gsm};
use oxirush_nas::nas_eps::{EmmMessageType as Emm, EsmMessageType as Esm};
use oxirush_nas::tree::Value;
use oxirush_nas::{DecodeOptions, Direction, Error, IeFault, IeName, IeRow, Result, nas_5gs};
use oxirush_nas::{nas_eps, tree};

/// The messages of a file of fixtures: the name of each, its octets, and the
/// options of its direction.
fn fixtures(text: &'static str) -> Vec<(&'static str, Vec<u8>, DecodeOptions)> {
    let lines = text
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty());
    lines
        .map(|line| {
            let (name, octets) = line.split_once('\t').unwrap();
            let direction = match name.starts_with("DetachRequestUeTerminated") {
                true => Direction::Downlink,
                false => Direction::Uplink,
            };
            let options = DecodeOptions::STRICT.with_direction(direction);
            (name, hex::decode(octets).unwrap(), options)
        })
        .collect()
}

/// A message as `decode_lenient` reads it, with the faults of its IEs.
type Lenient<M> = Result<(M, Vec<Error>)>;

/// The type of a plain message, the length of its header and the rows of its
/// table; `None` for a message under a security header.
type Plain = Option<(String, usize, Vec<IeRow>)>;

/// The functions of a system that a cut is read by.
struct System<M> {
    decode: fn(&[u8], DecodeOptions) -> Result<M>,
    decode_lenient: fn(&[u8], DecodeOptions) -> Lenient<M>,
    read_incomplete: fn(&[u8], DecodeOptions) -> Option<oxirush_nas::nas_5gs::Incomplete>,
    to_tree: fn(&M) -> Value,
    from_tree: fn(Value) -> Result<M>,
    plain: fn(&M) -> Plain,
}

/// What the cuts of the fixtures read.
#[derive(Default)]
struct Counts {
    /// The message types that a cut of was read.
    read: Vec<String>,
    /// The cuts that end inside an IE.
    inside: usize,
}

impl<M: core::fmt::Debug> System<M> {
    /// Cut each fixture of `text` after each octet from its message type on,
    /// and check what each cut gives.
    fn check(&self, text: &'static str, counts: &mut Counts) {
        for (name, octets, options) in fixtures(text) {
            let whole = (self.decode)(&octets, options).unwrap();
            let Some((kind, header, rows)) = (self.plain)(&whole) else {
                continue;
            };
            assert!(
                (self.read_incomplete)(&octets, options).is_none(),
                "{name} whole"
            );
            let tree = (self.to_tree)(&whole);
            let object = tree.as_object().unwrap();
            // The mandatory IEs of the message, in their order: the rows of a
            // DETACH REQUEST of EPS are those of both of its messages
            let mandatory: Vec<&str> = (rows.iter())
                .filter(|row| row.mandatory && object.contains_key(row.name))
                .map(|row| row.name)
                .collect();
            let mut after_its_type = false;
            for cut in header..octets.len() {
                let part = &octets[..cut];
                let read = (self.read_incomplete)(part, options);
                let refusal = match (self.decode)(part, options) {
                    // A message whose optional part is cut off
                    Ok(_) => {
                        assert!(read.is_none(), "{name} cut at {cut}");
                        continue;
                    }
                    Err(refusal) => refusal,
                };
                let Error::InvalidMandatoryIe {
                    ie,
                    fault: IeFault::Missing,
                    ..
                } = refusal
                else {
                    assert!(read.is_none(), "{name} cut at {cut}: {refusal}");
                    if let Error::InvalidMandatoryIe {
                        fault: IeFault::Truncated,
                        ..
                    } = refusal
                    {
                        counts.inside += 1;
                    }
                    continue;
                };
                let read = read.unwrap_or_else(|| panic!("{name} cut at {cut}"));

                // The IEs after the cut, all of them
                let first = mandatory.iter().position(|name| *name == ie.to_string());
                let missing: Vec<String> = read.missing.iter().map(ToString::to_string).collect();
                assert_eq!(missing, mandatory[first.unwrap()..], "{name} cut at {cut}");

                // The tree of the whole message, less those IEs and less the
                // optional ones
                let mut expected = tree.clone();
                let members = expected.as_object_mut().unwrap();
                for row in rows.iter().filter(|row| !row.mandatory) {
                    members.shift_remove(row.name);
                }
                members.shift_remove("unknown-ies");
                for ie in &missing {
                    members.shift_remove(ie);
                }
                assert_eq!(read.tree, expected, "{name} cut at {cut}");
                assert!((self.from_tree)(read.tree).is_err(), "{name} cut at {cut}");

                // decode_lenient refuses it as decode does
                let lenient = (self.decode_lenient)(part, options).unwrap_err();
                assert_eq!(lenient, refusal, "{name} cut at {cut}");
                if cut == header {
                    assert_eq!(missing, mandatory, "{name} after its type");
                    after_its_type = true;
                }
                counts.read.push(kind.clone());
            }
            // A message that has a mandatory IE is read where it ends after
            // its type
            assert_eq!(after_its_type, !mandatory.is_empty(), "{name}");
        }
    }
}

const FIVE_GS: System<nas_5gs::Message> = System {
    decode: nas_5gs::Message::decode_with,
    decode_lenient: nas_5gs::Message::decode_lenient,
    read_incomplete: nas_5gs::Message::read_incomplete,
    to_tree: nas_5gs::Message::to_tree,
    from_tree: nas_5gs::Message::from_tree,
    plain: |message| match message {
        nas_5gs::Message::Gmm(_, body) => {
            let kind = body.message_type();
            Some((format!("{kind:?}"), 3, kind.ies()))
        }
        nas_5gs::Message::Gsm(_, body) => {
            let kind = body.message_type();
            Some((format!("{kind:?}"), 4, kind.ies()))
        }
        _ => None,
    },
};

const EPS: System<nas_eps::Message> = System {
    decode: nas_eps::Message::decode_with,
    decode_lenient: nas_eps::Message::decode_lenient,
    read_incomplete: nas_eps::Message::read_incomplete,
    to_tree: nas_eps::Message::to_tree,
    from_tree: nas_eps::Message::from_tree,
    plain: |message| match message {
        nas_eps::Message::Emm(_, body) => {
            let kind = body.message_type();
            Some((format!("{kind:?}"), 2, kind.ies()))
        }
        nas_eps::Message::Esm(_, body) => {
            let kind = body.message_type();
            Some((format!("{kind:?}"), 3, kind.ies()))
        }
        _ => None,
    },
};

/// Every message type of a protocol whose table has a mandatory IE.
fn with_mandatory_ies<T: core::fmt::Debug + From<u8>>(ies: fn(&T) -> Vec<IeRow>) -> Vec<String> {
    (0..=u8::MAX)
        .map(T::from)
        .filter(|kind| ies(kind).iter().any(|row| row.mandatory))
        .map(|kind| format!("{kind:?}"))
        .collect()
}

#[test]
fn each_5gs_message_is_read_where_it_ends_before_a_mandatory_ie() {
    let mut counts = Counts::default();
    FIVE_GS.check(include_str!("../fixtures/nas-5gs.tsv"), &mut counts);
    assert!(counts.inside > 0);
    for kind in with_mandatory_ies::<Gmm>(|kind| kind.ies())
        .into_iter()
        .chain(with_mandatory_ies::<Gsm>(|kind| kind.ies()))
    {
        assert!(counts.read.contains(&kind), "{kind} is cut");
    }
}

#[test]
fn each_eps_message_is_read_where_it_ends_before_a_mandatory_ie() {
    let mut counts = Counts::default();
    EPS.check(include_str!("../fixtures/nas-eps.tsv"), &mut counts);
    assert!(counts.inside > 0);
    for kind in with_mandatory_ies::<Emm>(|kind| kind.ies())
        .into_iter()
        .chain(with_mandatory_ies::<Esm>(|kind| kind.ies()))
    {
        assert!(counts.read.contains(&kind), "{kind} is cut");
    }
}

#[test]
fn a_message_that_ends_inside_its_header_is_not_read() {
    let strict = DecodeOptions::STRICT;
    // 5GMM without its message type; 5GSM without its PTI, then without its type
    for octets in [&[0x7e, 0x00][..], &[0x2e, 0x05], &[0x2e, 0x05, 0x01]] {
        assert!(nas_5gs::Message::read_incomplete(octets, strict).is_none());
    }
    // EMM without its message type; ESM without its PTI, then without its type
    for octets in [&[0x07][..], &[0x52], &[0x52, 0x01]] {
        assert!(nas_eps::Message::read_incomplete(octets, strict).is_none());
    }
    assert!(nas_5gs::Message::read_incomplete(&[], strict).is_none());
    assert!(nas_eps::Message::read_incomplete(&[], strict).is_none());
}

#[test]
fn a_message_of_an_unknown_type_is_not_read() {
    let strict = DecodeOptions::STRICT;
    assert!(nas_5gs::Message::read_incomplete(&[0x7e, 0x00, 0x01], strict).is_none());
    assert!(nas_5gs::Message::read_incomplete(&[0x2e, 0x05, 0x01, 0x01], strict).is_none());
    assert!(nas_eps::Message::read_incomplete(&[0x07, 0x01], strict).is_none());
    assert!(nas_eps::Message::read_incomplete(&[0x52, 0x01, 0x01], strict).is_none());
}

/// The octets of a message under a security header are not those of a
/// plain message: a security context verifies them first.
#[test]
fn a_message_under_a_security_header_is_not_read() {
    let strict = DecodeOptions::STRICT;
    // An AUTHENTICATION REQUEST that ends after its type, integrity protected
    let octets = [0x7e, 0x01, 0, 0, 0, 0, 0, 0x7e, 0x00, 0x56];
    assert!(matches!(
        nas_5gs::Message::decode(&octets),
        Err(Error::InvalidMandatoryIe {
            fault: IeFault::Missing,
            ..
        })
    ));
    assert!(nas_5gs::Message::read_incomplete(&octets, strict).is_none());
    assert!(nas_5gs::Message::read_incomplete(&octets[7..], strict).is_some());

    // An EPS SERVICE REQUEST has a header of its own, and no IE
    assert!(nas_eps::Message::read_incomplete(&[0xc7, 0x00, 0x00], strict).is_none());
}

#[test]
fn an_eps_detach_request_is_the_one_of_its_direction() {
    let strict = DecodeOptions::STRICT;
    let uplink = strict.with_direction(Direction::Uplink);
    let downlink = strict.with_direction(Direction::Downlink);
    let names = |read: oxirush_nas::nas_eps::Incomplete| -> Vec<String> {
        read.missing.iter().map(ToString::to_string).collect()
    };

    // It ends after its type: the network's where the options give no
    // direction, as decode reads it
    let octets = [0x07, 0x45];
    let read = nas_eps::Message::read_incomplete(&octets, strict).unwrap();
    assert_eq!(read.tree, tree!({"message-type": "detach-request"}));
    assert_eq!(read.missing, [IeName::of("detach_type")]);
    let read = nas_eps::Message::read_incomplete(&octets, downlink).unwrap();
    assert_eq!(names(read), ["detach-type"]);
    let read = nas_eps::Message::read_incomplete(&octets, uplink).unwrap();
    assert_eq!(
        names(read),
        [
            "detach-type",
            "nas-key-set-identifier",
            "eps-mobile-identity"
        ]
    );

    // It has a detach type: a whole DETACH REQUEST of the network, and one of
    // the UE without its identity
    let octets = [0x07, 0x45, 0x01];
    assert!(nas_eps::Message::read_incomplete(&octets, strict).is_none());
    assert!(nas_eps::Message::read_incomplete(&octets, downlink).is_none());
    let read = nas_eps::Message::read_incomplete(&octets, uplink).unwrap();
    assert_eq!(names(read), ["eps-mobile-identity"]);
}
