# oxirush-nas

[![Crates.io](https://img.shields.io/crates/v/oxirush-nas.svg)](https://crates.io/crates/oxirush-nas)
[![Documentation](https://docs.rs/oxirush-nas/badge.svg)](https://docs.rs/oxirush-nas)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The NAS messages of 5G and 4G in Rust. Decode, build, check, encode and protect
them, or edit them as JSON.

NAS is the protocol between a phone and the core network. The phone uses it to
register, to authenticate and to open data sessions. 3GPP defines it in
TS 24.501 (5G) and TS 24.301 (4G).

The example uses `hex` 0.4 and the default NAS features.
See [Installation](#installation).

```rust
use oxirush_nas::nas_5gs::*;
use oxirush_nas::Validate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Decode a REGISTRATION REQUEST
    let bytes = hex::decode("7e004179000d0102f8390000000000000010022e08a020000000000000")?;
    let msg = Message::decode(&bytes)?;

    // Read its IEs through typed accessors
    let Message::Gmm(_, GmmMessage::RegistrationRequest(reg)) = &msg else {
        return Err("expected a registration request".into());
    };
    let kind = reg.fgs_registration_type.registration_type();
    let plmn = reg.fgs_mobile_identity.plmn().ok_or("no PLMN")?;
    assert_eq!(kind, RegistrationTypeValue::InitialRegistration);
    assert_eq!((plmn.mcc(), plmn.mnc()), ("208", "93"));

    // `validate()` finds nothing wrong, and it encodes back to the same octets
    assert!(msg.validate().is_empty());
    assert_eq!(msg.encode()?, bytes);

    // The answer, a REGISTRATION REJECT with cause #22 and T3346 of ten minutes:
    // `new()` takes the mandatory IEs, and `with_*()` adds the others
    let cause = GmmCause::from_cause(GmmCauseValue::Congestion);
    let t3346 = GprsTimer2::from_seconds(600)?;
    let answer = Message::new_5gmm(RegistrationReject::new(cause).with_t3346_value(t3346));
    assert_eq!(
        answer.to_string(),
        "5GMM RegistrationReject (5gmm-cause: #22 (Congestion), t3346-value: 10 min)"
    );
    assert_eq!(hex::encode(answer.encode()?), "7e0044165f012a");
    Ok(())
}
```

- The codec covers TS 24.501 and TS 24.301 Release 19, with [two exceptions](#limits).
- Decoding borrows the input buffer and copies skipped IEs. See
  [how to reuse the buffer](#receive-messages-into-one-buffer).
- `validate()` checks sender rules. `answer_to()` returns a candidate reply to a faulty message.
- The `security` feature adds integrity protection, ciphering, counters and replay protection.
- The `tree` feature lets you inspect and edit messages by JSON path.
- `no_std` with an allocator, and no `unsafe`.

## Terms

| Term | Meaning |
|------|---------|
| 5GS, EPS | The 5G system and the 4G system |
| UE | The phone, or any other device with a subscription |
| AMF, MME | The node of the core network that receives NAS messages, in 5G and in 4G |
| 5GMM, EMM | The messages about the UE itself: registration, authentication, security. EMM is the 4G name |
| 5GSM, ESM | The messages about its data sessions. ESM is the 4G name |
| IE | An information element: one field of a message. An IE is mandatory or optional |
| IEI | The octet before an optional IE that says which IE it is |
| PTI | A number that links the answer to a session request with that request |
| SUPI, SUCI | The permanent identity of a subscriber, and the form that the UE sends over the radio |
| 5G-GUTI | A temporary identity that the network gives to the UE |
| NAS COUNT | The number of a protected message. Each direction has its own |
| MAC | The code that proves that a message was not changed |

## Installation

Version 0.9 is in development. These two public Git revisions work together.

```toml
[dependencies]
oxirush-nas = { git = "https://github.com/linouxis9/oxirush-nas", rev = "b07b3e6f01d6b3f4fddf19a790f7e2b7399c4b53", features = ["security", "tree"] }
# The registration example also uses oxirush-security directly.
oxirush-security = { git = "https://github.com/linouxis9/oxirush-security", rev = "10b1b276af88b826e1a52ded2c43a43c624a9489" }
hex = "0.4"
```

For a decoder alone, keep just the `oxirush-nas` dependency and omit its
`features` list. Run `cargo test --all-features --doc` in the checkout
containing this README to exercise every example. The Git revision above
predates `ignored_ies()` and `TreeError`. For matching local documentation,
run `cargo doc --all-features --no-deps --open`.

| Feature | Adds | Needs |
|---------|------|-------|
| `std` (default) | CPU feature detection for SNOW 3G and ZUC when `security` is enabled | The standard library |
| `security` | `SecurityContext`, which protects and unprotects messages | `oxirush-security` |
| `tree` | JSON trees, paths, and `Serialize` and `Deserialize` | `std` |
| `idna` | Checks of internationalized names in a SUCI | `oxirush-utils/idna` |

For `no_std`, set `default-features = false` and provide an allocator.
You can enable `security` and `idna` in that build. The `tree` feature enables
`std` even with the defaults disabled. The minimum Rust version is 1.88.

### Shared identities and trees

Use the `identity` module that this crate re-exports. The following example
needs only `oxirush-nas`.

```rust
use oxirush_nas::identity::{Guti5g, Plmn};
use oxirush_nas::nas_5gs::MobileIdentity;

fn main() -> Result<(), oxirush_nas::identity::Error> {
    let plmn = Plmn::new("208", "93")?;
    let guti = Guti5g::new(plmn, 1, 1, 2, 0x1122_3344)?;
    assert_eq!(MobileIdentity::from_guti(guti).as_guti(), Some(guti));
    Ok(())
}
```

With `tree`, use `oxirush_nas::tree::Value` and `oxirush_nas::paths`.
If you also depend directly on `oxirush-utils`, copy its `git` and `rev`
from this crate's `Cargo.toml`. Omitting `rev` can create a second copy with
distinct Rust types even at the same commit. Check with `cargo tree -d`.

## Which function to use

The modules `nas_5gs` and `nas_eps` have the same shape. The names follow the system:
`new_5gmm` in 5G is `new_emm` in 4G.

| To | Use |
|----|-----|
| Know whether a received message is protected | `is_security_protected` |
| Read a message while its buffer lives | `Message::decode` |
| Read a message and keep it | `OwnedMessage::decode_owned` |
| Inspect a malformed mandatory IE | `Message::decode_lenient` returns the message and its faults when possible |
| Read a message that ends before a mandatory IE | `Message::read_incomplete` returns a partial tree and the missing names with `tree` |
| Diagnose a message that ends inside a mandatory IE | Keep the decoding error. `read_incomplete` returns `None` |
| Decode a 4G DETACH REQUEST | Give `Message::decode_with` the direction. Both directions use the same type code |
| Verify and decipher a message | `SecurityContext::unprotect` |
| The same, inside the received buffer | `SecurityContext::unprotect_in_place` |
| Build a 5GMM or 5GSM message | `Message::new_5gmm`, `Message::new_5gsm` |
| Build an EMM or ESM message | `Message::new_emm`, `Message::new_esm` |
| Send a message | `Message::encode`, `SecurityContext::protect` |

For a 4G attach, see [`nas_eps`](https://github.com/linouxis9/oxirush-nas/blob/b07b3e6f01d6b3f4fddf19a790f7e2b7399c4b53/src/nas_eps/mod.rs).

## Register a UE

The network reads the SUCI, authenticates the UE and starts NAS security.
The UE acknowledges its new temporary identity with REGISTRATION COMPLETE.
The example uses the authentication and key derivation functions of
[oxirush-security](https://github.com/linouxis9/oxirush-security).

```rust
use oxirush_nas::Direction;
use oxirush_nas::identity::{Algorithm, Guti5g, Plmn, Suci, Supi};
use oxirush_nas::nas_5gs::*;
use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
use oxirush_security::nas_5gs::{ResStar, derive_kamf, derive_kausf, derive_kseaf};
use oxirush_security::Rand;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The subscriber of TS 35.208 test set 1, in the UDM and in the USIM
    let k = K::from_slice(&hex::decode("465b5ce8b199b49faa5f0a2ee238a6bc")?)?;
    let opc = Opc::from_slice(&hex::decode("cd63cb71954a9f4e48a5994e37a02baf")?)?;
    let subscriber = Milenage::new(&k, &opc);
    let sn_name = b"5G:mnc093.mcc208.3gppnetwork.org";

    // REGISTRATION REQUEST, plain. Its SUCI has the null scheme: the SUPI is in it
    let received = hex::decode("7e004179000d0102f8390000000000000010022e08e060000000000000")?;
    let registration = Message::decode(&received)?;
    let Message::Gmm(_, GmmMessage::RegistrationRequest(request)) = &registration else {
        unreachable!()
    };
    let Some(Suci::Imsi(suci)) = request.fgs_mobile_identity.as_suci() else { unreachable!() };
    let supi = Supi::from(suci.imsi().ok_or("an MSIN that is concealed")?);
    assert_eq!(supi.to_string(), "imsi-208930000000120");

    // AUTHENTICATION REQUEST: a challenge of MILENAGE, under ngKSI 0
    let rand = Rand::from_slice(&hex::decode("23553cbe9637a89d218ae64dae47bf35")?)?;
    let (sqn, amf) = (Sqn::try_from(0xff9b_b4d0_b607)?, Amf::new(&[0xb9, 0xb9]));
    let vector = subscriber.authentication_vector(&rand, &sqn, &amf);
    let ngksi = KeySetIdentifier::from_key_set_identifier(KeySetIdentifierValue::Native(0))?;
    let challenge = AuthenticationRequest::new(ngksi, Abba::new(vec![0, 0]))
        .with_authentication_parameter_rand(AuthenticationParameterRand::from_rand(
            *rand.as_octets(),
        ))
        .with_authentication_parameter_autn(AuthenticationParameterAutn::from_autn(
            *vector.autn().as_octets(),
        ));
    assert_eq!(
        Message::new_5gmm(challenge).to_string(),
        "5GMM AuthenticationRequest (ngksi: 0, abba: 0000, authentication-parameter-rand: \
         23553cbe9637a89d218ae64dae47bf35, authentication-parameter-autn: \
         55f328b43577b9b94a9ffac354dfafb3)"
    );

    // The USIM checks the AUTN and answers with RES*
    let usim = subscriber.check_autn(&rand, vector.autn())?;
    let res_star = *usim.res_star(sn_name)?.as_octets();
    let parameter = AuthenticationResponseParameter::from_res_star(res_star);
    let response = AuthenticationResponse::new().with_authentication_response_parameter(parameter);
    let sent = Message::new_5gmm(response).encode()?;

    // The AMF compares RES* with XRES*, then derives KAMF from the SUPI and the ABBA
    let Message::Gmm(_, GmmMessage::AuthenticationResponse(response)) =
        Message::decode(&sent)?
    else {
        unreachable!()
    };
    let parameter = response.authentication_response_parameter.ok_or("no RES*")?;
    let res_star = ResStar::new(parameter.res_star().ok_or("no RES* of 16 octets")?);
    assert!(vector.xres_star(sn_name)?.accepts(&res_star));
    let k_ausf = derive_kausf(vector.ck(), vector.ik(), sn_name, vector.autn())?;
    let k_seaf = derive_kseaf(&k_ausf, sn_name)?;
    let k_amf = derive_kamf(&k_seaf, supi.identity(), &[0, 0])?;

    // The UE derives the same KAMF. Each side keeps a context: the NAS keys,
    // the algorithms and the NAS COUNTs of each access, here 3GPP access.
    // A UE reads the algorithms in the command below: see `SecurityContext::unprotect`
    let (nia, nea) = (Algorithm::Aes, Algorithm::Snow3g);
    let mut amf_context = SecurityContext::from_fresh_kamf(&k_amf, nia, nea)?;
    let mut ue_context = SecurityContext::from_fresh_kamf(&k_amf, nia, nea)?;
    let access = NasConnection::ThreeGpp;

    // SECURITY MODE COMMAND replays the UE security capability. It is integrity
    // protected with the new context, and not ciphered
    let capability = request.ue_security_capability.clone().ok_or("no UE security capability")?;
    let algorithms = amf_context.selected_algorithms();
    let command = Message::new_5gmm(SecurityModeCommand::new(algorithms, ngksi, capability));
    let header = SecurityHeaderType::IntegrityProtectedWithNewFiveGNasSecurityContext;
    let sent = amf_context.protect(&command, header, Direction::Downlink, access)?;
    assert_eq!(
        ue_context.unprotect(&sent, Direction::Downlink, access)?.message.to_string(),
        "5GMM SecurityModeCommand (selected-nas-security-algorithms: NEA1 NIA2, ngksi: 0, \
         replayed-ue-security-capabilities: EA0 EA1 EA2 / IA1 IA2)"
    );

    // SECURITY MODE COMPLETE, integrity protected and ciphered, has the whole
    // REGISTRATION REQUEST in its NAS message container
    let container = MessageContainer::from_nas_message(&registration)?;
    let complete = SecurityModeComplete::new().with_nas_message_container(container);
    let header = SecurityHeaderType::IntegrityProtectedAndCipheredWithNewFiveGNasSecurityContext;
    let complete = Message::new_5gmm(complete);
    let sent = ue_context.protect(&complete, header, Direction::Uplink, access)?;
    let verified = amf_context.unprotect(&sent, Direction::Uplink, access)?;
    assert_eq!(verified.message, complete);
    assert_eq!(verified.count.get(), 0);

    // REGISTRATION ACCEPT: a 5G-GUTI, two tracking areas and a slice, ciphered
    let plmn = Plmn::new("208", "93")?;
    let guti = Guti5g::new(plmn, 0xca, 0x3fe, 0, 0x1122_3344)?;
    let result = RegistrationResult::from_result(RegistrationResultValue::ThreeGppAccess)?;
    let accept = RegistrationAccept::new(result)
        .with_fg_guti(MobileIdentity::from_guti(guti))
        .with_tai_list(TrackingAreaIdentityList::from_plmn_tacs(&plmn, &[1, 2])?)
        .with_allowed_nssai(Nssai::from_snssais(&[SNssai::from_sst_sd(1, None)])?);
    let accept = Message::new_5gmm(accept);
    let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    let sent = amf_context.protect(&accept, header, Direction::Downlink, access)?;
    assert_eq!(
        ue_context.unprotect(&sent, Direction::Downlink, access)?.message.to_string(),
        "5GMM RegistrationAccept (5gs-registration-result: {result: 3gpp-access, sms-allowed: \
         false, nssaa-performed: false, emergency-registered: false, disaster-roaming: false}, \
         5g-guti: 5g-guti-20893caff8011223344, tai-list: [208-93-000001, 208-93-000002], \
         allowed-nssai: [1])"
    );
    assert_eq!(
        hex::encode(&sent),
        "7e0217010338012ed64856d29ce0de8c3c71ea777b7dbe13f5a3e5323eecaa5c2f23f26a3e8182625524"
    );

    // The UE acknowledges the new 5G-GUTI under the same security context.
    let complete = Message::new_5gmm(RegistrationComplete::new());
    let sent = ue_context.protect(&complete, header, Direction::Uplink, access)?;
    let verified = amf_context.unprotect(&sent, Direction::Uplink, access)?;
    assert_eq!(verified.message, complete);
    assert_eq!(verified.count.get(), 1);
    Ok(())
}
```

## Change a decoded message

Each message is a struct with a public field for each IE. An optional IE is an
`Option`.

| Method | Does |
|--------|------|
| `new()` | Creates the message from its mandatory IEs |
| `with_<ie>()` | Returns the message with this IE |
| `set_<ie>()` | Sets the IE in place |
| `clear_<ie>()` | Removes an optional IE |

A Rust name cannot start with a digit. A field writes `5gs`, `5gmm`, `5gsm` and `5g` as
`fgs`, `fgmm`, `fgsm` and `fg`. A type leaves out the 5: `GmmCause`, `GsmCause`.

```rust
use oxirush_nas::nas_5gs::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // REGISTRATION REJECT: cause #22 and a T3346 value of ten minutes
    let octets = hex::decode("7e0044165f012a")?;
    let mut msg = Message::decode(&octets)?;

    if let Message::Gmm(_, GmmMessage::RegistrationReject(reject)) = &mut msg {
        // Read a mandatory IE, an optional IE that is there and one that is not
        assert_eq!(reject.fgmm_cause.cause(), GmmCauseValue::Congestion);
        let t3346 = reject.t3346_value.as_ref().map(GprsTimer2::to_seconds);
        assert_eq!(t3346, Some(Some(600)));
        assert!(reject.t3502_value.is_none());

        // Another cause, T3346 taken out and T3502 added
        reject.fgmm_cause = GmmCause::from_cause(GmmCauseValue::IllegalUe);
        reject.clear_t3346_value();
        reject.set_t3502_value(GprsTimer2::from_seconds(720)?);
    }

    assert_eq!(
        msg.to_string(),
        "5GMM RegistrationReject (5gmm-cause: #3 (Illegal UE), t3502-value: 12 min)"
    );
    assert_eq!(hex::encode(msg.encode()?), "7e00440316012c");
    Ok(())
}
```

## Send a session message

The UE puts a 5GSM request inside UL NAS TRANSPORT. Check both layers.
The example shows the plain message before the UE protects it.

```rust
use oxirush_nas::nas_5gs::*;
use oxirush_nas::Validate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // PDU SESSION ESTABLISHMENT REQUEST for PDU session 5, with PTI 1
    let full = MaxDataRate::FullRate;
    let rate = IntegrityProtectionMaximumDataRate::from_rates(full, full);
    let (session_id, pti) = (5, 1);
    let request = Message::new_5gsm(PduSessionEstablishmentRequest::new(rate), session_id, pti);
    assert!(request.validate().is_empty());

    // UL NAS TRANSPORT has it in its payload container
    let transport = UlNasTransport::new(
        PayloadContainerType::from_kind(PayloadContainerKind::N1SmInformation)?,
        PayloadContainer::from_n1_sm_message(&request)?,
    )
    .with_pdu_session_id(PduSessionIdentity2::from_pdu_session_id(session_id))
    .with_request_type(RequestType::from_request_type(RequestTypeValue::InitialRequest)?)
    .with_dnn(Dnn::from_string("internet")?);
    let transport = Message::new_5gmm(transport);
    assert!(transport.validate().is_empty());
    let octets = transport.encode()?;
    assert_eq!(
        hex::encode(&octets),
        "7e00670100062e0501c1ffff120581250908696e7465726e6574"
    );

    // The AMF reads what it routes the container by, and the SMF the message
    let Message::Gmm(_, GmmMessage::UlNasTransport(transport)) =
        Message::decode(&octets)?
    else {
        unreachable!()
    };
    let kind = transport.payload_container_type.kind();
    assert_eq!(kind, PayloadContainerKind::N1SmInformation);
    assert_eq!(transport.pdu_session_id.map(|id| id.pdu_session_id()), Some(5));
    assert_eq!(transport.payload_container.decode_as_n1_sm_message()?, request);
    Ok(())
}
```

## Receive messages into one buffer

A message borrows the buffer that it was decoded from. Call `into_owned()` to
keep the message after the buffer is reused, or decode it with
`OwnedMessage::decode_owned`. An `OwnedMessage` can go to another thread.

```rust
use oxirush_nas::nas_5gs::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Two NAS PDUs that arrive one after the other into one buffer: a
    // REGISTRATION REJECT, cause #22, and a 5GMM STATUS, cause #22
    let arriving: [&[u8]; 2] = [&[0x7e, 0x00, 0x44, 0x16], &[0x7e, 0x00, 0x64, 0x16]];
    let mut buffer = Vec::with_capacity(1500);
    let mut kept: Vec<OwnedMessage> = Vec::new();
    for pdu in arriving {
        buffer.clear();
        buffer.extend_from_slice(pdu);
        // Read in place: the message borrows the buffer
        let message = Message::decode(&buffer)?;
        if let Message::Gmm(_, GmmMessage::RegistrationReject(reject)) = &message {
            let congestion = GmmCause::from_cause(GmmCauseValue::Congestion);
            assert_eq!(reject.fgmm_cause, congestion);
        }
        // Keep it after the next PDU overwrites the buffer
        kept.push(message.into_owned());
    }
    assert_eq!(kept[1].encode()?, [0x7e, 0x00, 0x64, 0x16]);

    // A message to keep, decoded in one pass, goes to another thread
    let status = OwnedMessage::decode_owned(&[0x7e, 0x00, 0x64, 0x16])?;
    let printed = std::thread::spawn(move || status.to_string()).join().unwrap();
    assert_eq!(printed, "5GMM GmmStatus (5gmm-cause: #22 (Congestion))");
    Ok(())
}
```

## Check a message

`validate()` lists what is wrong with a message, built or decoded. A message
keeps the IEs that a receiver ignores, and encodes them again.

```rust
use oxirush_nas::nas_5gs::Message;
use oxirush_nas::Validate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // REGISTRATION REJECT whose T3346 value is there twice, then an unknown IE
    // that the receiver must understand ("comprehension required")
    let bytes = hex::decode("7e0044165f012a5f012a0400")?;
    let msg = Message::decode(&bytes)?;
    assert_eq!(
        msg.to_string(),
        "5GMM RegistrationReject (5gmm-cause: #22 (Congestion), t3346-value: 10 min, \
         ignored: [0x5f repeated, 0x04 unknown])"
    );

    // What `validate()` finds
    let findings: Vec<String> = msg.validate().iter().map(ToString::to_string).collect();
    assert_eq!(
        findings,
        [
            "[Error] unknown_ies: IEI 0x5f was ignored as repeated",
            "[Error] unknown_ies: unknown IEI 0x04 is encoded as \"comprehension required\"",
        ]
    );

    assert_eq!(msg.unknown_ies().len(), 2);
    assert_eq!(bytes, msg.encode()?);
    Ok(())
}
```

### Inspect ignored IEs and tree errors in this checkout

The following example uses the checkout containing this README and the
`tree` feature. Read the ignored IE and its reason from `ignored_ies()`.
For a rejected tree, `Error::Tree` gives the kind, path and member.

```rust
use oxirush_nas::{Error, IgnoredIeReason, TreeErrorKind, nas_5gs::Message, tree};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = hex::decode("7e0044165f012a5f012a0400")?;
    let msg = Message::decode(&bytes)?;
    let mut skipped = msg.ignored_ies();
    let (first, reason) = skipped.next().unwrap();
    assert_eq!(first.iei, 0x5f);
    assert_eq!(reason, Some(IgnoredIeReason::Repeated));
    let (other, reason) = skipped.next().unwrap();
    assert!(other.is_comprehension_required());
    assert_eq!(reason, None);
    assert!(skipped.next().is_none());

    let bad = tree!({"message-type": "5gmm-status"});
    let Error::Tree(error) = Message::from_tree(bad).unwrap_err() else {
        return Err("expected a tree error".into());
    };
    assert_eq!(error.kind(), TreeErrorKind::MissingIe);
    assert_eq!(error.path(), "/nas");
    assert_eq!(error.member(), Some("5gmm-cause"));
    Ok(())
}
```

## Answer a faulty message

`answer_to()` returns what chapter 7 of the specification has a receiver do: process
the message, ignore it, or send a plain answer. Your program protects the answer and
sends it.

```rust
use oxirush_nas::nas_5gs::*;
use oxirush_nas::{Answer, Direction};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // REGISTRATION REQUEST whose 5G-GUTI is one octet short
    let octets = hex::decode("7e004179000af202f839cafe001122332e02a020")?;
    let received = Message::decode(&octets);
    let error = received.clone().err().ok_or("the message decodes")?;
    assert_eq!(
        error.to_string(),
        "mandatory IE `5gs-mobile-identity` has a malformed value: invalid 5g-guti: \
         expected 11 octets, found 10"
    );

    // A possible plain reply from the network is 5GMM STATUS with cause #96.
    let answer = Message::answer_to(&octets, &received, Direction::Uplink);
    let answer = answer.into_message().ok_or("no answer")?;
    assert_eq!(
        answer.to_string(),
        "5GMM GmmStatus (5gmm-cause: #96 (Invalid mandatory information))"
    );
    assert_eq!(answer.encode()?, [0x7e, 0x00, 0x64, 0x60]);

    // Inspect the malformed IE locally. Report the IE name and fault in logs.
    let (message, faults) = Message::decode_lenient(&octets, oxirush_nas::DecodeOptions::STRICT)?;
    assert_eq!(faults.first(), Some(&error));
    assert_eq!(
        message.to_string(),
        "5GMM RegistrationRequest (5gs-registration-type: {registration-type: \
         initial-registration, follow-on-request: true}, ngksi: no key, \
         5gs-mobile-identity: 5G-GUTI (f202f839cafe00112233), \
         ue-security-capability: EA0 EA2 / IA2)"
    );

    // A receiver ignores a message that is too short
    let short = [0x7e, 0x00];
    let received = Message::decode(&short);
    let answer = Message::answer_to(&short, &received, Direction::Uplink);
    assert_eq!(answer, Answer::Ignore);
    Ok(())
}
```

## Edit a message as JSON

`to_tree()` returns a message as a JSON tree, with the names of the
specification. `with_tree()` returns the edited message. An IE that you did not
change keeps its octets.

Keep trees and raw bytes out of logs. They can contain keys or passwords.
This checkout also provides [structured errors](#inspect-ignored-ies-and-tree-errors-in-this-checkout)
for rejected edits.

```rust
use oxirush_nas::nas_5gs::Message;
use oxirush_nas::tree;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // REGISTRATION REJECT: cause #22 and a T3346 value of ten minutes
    let octets = hex::decode("7e0044165f012a")?;
    let reject = Message::decode(&octets)?;
    let tree = tree!({
        "message-type": "registration-reject",
        "5gmm-cause": "congestion",
        "t3346-value": 600,
    });
    assert_eq!(reject.to_tree(), tree);

    // An IE is changed by its value, one comes in by its octets, and one goes out
    let mut tree = reject.to_tree();
    tree["5gmm-cause"] = tree!("illegal-ue");
    tree["t3502-value"] = tree!({"octets": "2c"});
    tree.as_object_mut().unwrap().shift_remove("t3346-value");
    let edited = reject.with_tree(tree)?;
    let tree = tree!({
        "message-type": "registration-reject",
        "5gmm-cause": "illegal-ue",
        "t3502-value": 720,
    });
    assert_eq!(edited.to_tree(), tree);

    // A message written from its tree
    let status = tree!({"message-type": "5gmm-status", "5gmm-cause": "congestion"});
    let status = Message::from_tree(status)?;
    assert_eq!(status.encode()?, [0x7e, 0x00, 0x64, 0x16]);
    Ok(())
}
```

[The page of `paths`](https://docs.rs/oxirush-nas/latest/oxirush_nas/paths/index.html)
has the rules of the tree and more examples.

## Edit a message by path

A path starts with `/nas`. The next name is an IE, and the names after it are
those of its value.

```rust
use oxirush_nas::{nas_5gs::Message, paths, tree};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // REGISTRATION ACCEPT with a 5G-GUTI and an allowed NSSAI
    let bytes = hex::decode("7e0042010177000bf202f8390100421122334415020101")?;
    let accept = Message::decode(&bytes)?;
    let mut tree = accept.to_tree();

    // A value by its path, and each entry of a list with `*`
    assert_eq!(paths::select(&tree, "/nas/5g-guti/guti/plmn")?, [&tree!("208-93")]);
    assert_eq!(paths::select(&tree, "/NAS/Allowed NSSAI/*/SST")?, [&tree!(1)]);

    // A value is set at its path, an optional IE added by its value, and an
    // entry put at the end of a list (`-`)
    paths::set(&mut tree, "/nas/5g-guti/guti/tmsi", tree!("0xdeadbeef"))?;
    paths::set(&mut tree, "/nas/t3512-value", tree!(3600))?;
    paths::insert(&mut tree, "/nas/allowed-nssai/-", tree!({"sst": 2}))?;
    let edited = accept.with_tree(tree)?;
    assert_eq!(
        hex::encode(edited.encode()?),
        "7e0042010177000bf202f839010042deadbeef1504010101025e0106"
    );

    // The octets of an IE, as the message has them
    assert_eq!(accept.select("/nas/5g-guti/octets")?, [tree!("f202f83901004211223344")]);

    // A name that the message does not have is an error, and so is `value`
    // after an IE, which the tree does not have
    let error = |path| paths::select(&accept.to_tree(), path).map(|_| ()).unwrap_err().to_string();
    assert_eq!(
        error("/nas/t3512"),
        "a message `registration-accept` has no IE `t3512` at /nas/t3512"
    );
    assert_eq!(
        error("/nas/5g-guti/value/guti/tmsi"),
        "expected a path of the names of the tree (write `/nas/5g-guti/guti/tmsi`) \
         at /nas/5g-guti/value/guti/tmsi"
    );
    Ok(())
}
```

`paths::paths` lists each value of a tree with its path.

## Limits

- The crate runs no procedure, no timer and no transport. You keep the
  `SecurityContext` of each UE.
- `validate()` checks one message. It does not know which messages came before.
- `encode()` checks only that a value fits into its IE, so that a test tool can
  send a wrong message. Call `validate()` first.
- 11 IE types of 5GS and 19 of EPS have only octets in a tree
  ([list](https://docs.rs/oxirush-nas/latest/oxirush_nas/paths/index.html#ie-types-without-a-value)).
- The VLAN ID and bits 2 and 3 of 5GMM capability octet 13 use Release 20
  ([details](https://docs.rs/oxirush-nas#specification-versions)).
- With Rust 1.88 and Cargo's resolver 2, run `cargo update -p aes --precise 0.9.2`:
  `aes` 0.9.3 needs Rust 1.89.

## Performance

These per-message medians come from ten alternating runs of version 0.8 (commit `626037a`)
on one Intel Xeon E5-2680 v4 core. All compared decoders accepted the selected inputs.
The encoders produced identical octets for their selected inputs.

| Operation | 5GS | EPS |
|-----------|-----|-----|
| Decode | 224.6 ns over 87 messages | 196.1 ns over 95 messages |
| Encode | 75.5 ns over 72 messages | 74.5 ns over 82 messages |

A separate test decoded one 1,500-octet DL NAS TRANSPORT. The borrowed decoder took
104 ns, the owned decoder 172 ns and the earlier copying decoder 198 ns.
See [benchmarks](benches/README.md) for the builds, inputs and commands.

## Tests

```sh
cargo test --all-features
```

The tests decode and encode at least one message of each type, and 170 messages
that Open5GS, free5GC and PacketRusher sent in a lab. The examples of this page run
as tests. The folder [`examples/`](examples) has more programs, such as
`cargo run --example decode_message_nas_5gs`.

[CONTRIBUTING.md](CONTRIBUTING.md) has the other tests and the fuzz targets.
[SECURITY.md](SECURITY.md) says how to report a vulnerability.

## Related crates

- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap) carries 5G NAS between a gNB and an AMF.
- [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap) carries 4G NAS between an eNB and an MME.
- [oxirush-security](https://github.com/linouxis9/oxirush-security) provides authentication and key derivation.

## License

Copyright 2025-2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).
