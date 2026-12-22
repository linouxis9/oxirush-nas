# oxirush-nas

[![Crates.io](https://img.shields.io/crates/v/oxirush-nas.svg)](https://crates.io/crates/oxirush-nas)
[![Documentation](https://docs.rs/oxirush-nas/badge.svg)](https://docs.rs/oxirush-nas)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Decode, build, check, encode and protect the NAS messages of 5GS and EPS in
Rust, and edit them as JSON (3GPP TS 24.501 and TS 24.301, Release 19).

```rust
use oxirush_nas::nas_5gs::*;
use oxirush_nas::Validate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Decode a REGISTRATION REQUEST
    let bytes = hex::decode("7e004179000d0102f8390000000000000010022e08a020000000000000")?;
    let msg = Message::decode(&bytes)?;
    assert_eq!(
        msg.to_string(),
        "5GMM RegistrationRequest (5gs-registration-type: {registration-type: \
         initial-registration, follow-on-request: true}, ngksi: no key, 5gs-mobile-identity: \
         suci-0-208-93-0000-0-0-0000000120, ue-security-capability: EA0 EA2 / IA2)"
    );

    // Read its IEs through typed accessors
    if let Message::Gmm(_, GmmMessage::RegistrationRequest(reg)) = &msg {
        let kind = reg.fgs_registration_type.registration_type();
        let plmn = reg.fgs_mobile_identity.plmn().ok_or("no PLMN")?;
        assert_eq!(kind, RegistrationTypeValue::InitialRegistration);
        assert_eq!((plmn.mcc(), plmn.mnc()), ("208", "93"));
    }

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

## Installation

Version 0.9 is not released yet. Until then, take it from Git:

```toml
[dependencies]
oxirush-nas = { git = "https://github.com/linouxis9/oxirush-nas", features = ["security", "tree"] }
# For the examples of this page
oxirush-security = { git = "https://github.com/linouxis9/oxirush-security", rev = "d3c3fed8414dfac9acb6780748cf259867c66820" }
hex = "0.4"
```

| Feature | Adds | Needs |
|---------|------|-------|
| `security` | `SecurityContext`, which protects and unprotects messages | `oxirush-security` |
| `tree` | A message as a JSON tree, its paths, and serde through the tree | `std` (default) |
| `idna` | The NAI of a SUCI checked as an internationalized name | The Unicode tables of `idna` |

Without default features the crate is `no_std` with `alloc`. With `tree`, a
tree is an `oxirush_utils::tree::Value`, so oxirush-utils and serde_json are
public dependencies. The minimum supported Rust version is 1.88.

## Register a UE, from its REGISTRATION REQUEST to the ACCEPT

The AMF's side of a 5G registration: it reads the SUCI, runs 5G AKA, starts
NAS security and accepts the UE. The keys come from
[oxirush-security](https://github.com/linouxis9/oxirush-security), which the
program depends on too. The UE's side is a line or two at each step.

```rust
use oxirush_nas::identity::Algorithm;
use oxirush_nas::nas_5gs::*;
use oxirush_nas::Direction;
use oxirush_nas::identity::{Guti5g, Plmn, Suci, Supi};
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
    let received = hex::decode("7e004179000d0102f8390000000000000010022e08a020000000000000")?;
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
    // the algorithms and the NAS COUNTs of each access, here 3GPP access
    let (nia, nea) = (Algorithm::Aes, Algorithm::Aes);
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
        "5GMM SecurityModeCommand (selected-nas-security-algorithms: NEA2 NIA2, ngksi: 0, \
         replayed-ue-security-capabilities: EA0 EA2 / IA2)"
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
    let result = RegistrationResult::from_result(RegistrationResultValue::ThreeGppAccess);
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
        "7e02818e2ede0169e2dfa47cf0a4a5ff3e8b5143585d5033635f8eebad491ccf140fb7eaa8bbe3b0d8e5"
    );
    Ok(())
}
```

The same in EPS, shorter: the MME derives KASME from the vector, and the
messages have their EPS types.

```rust
use oxirush_nas::identity::Algorithm;
use oxirush_nas::nas_eps::*;
use oxirush_nas::Direction;
use oxirush_nas::identity::Plmn;
use oxirush_security::milenage::{Amf, K, Milenage, Opc, Sqn};
use oxirush_security::nas_eps::derive_kasme;
use oxirush_security::Rand;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k = K::from_slice(&hex::decode("465b5ce8b199b49faa5f0a2ee238a6bc")?)?;
    let opc = Opc::from_slice(&hex::decode("cd63cb71954a9f4e48a5994e37a02baf")?)?;
    let subscriber = Milenage::new(&k, &opc);

    // ATTACH REQUEST, plain, with an IMSI
    let octets = hex::decode("07410108298039000000001002e0e000040201d031")?;
    let attach = Message::decode(&octets)?;
    assert_eq!(
        attach.to_string(),
        "EMM AttachRequest (eps-attach-type: eps-attach, nas-key-set-identifier: 0, \
         eps-mobile-identity: imsi-208930000000001, ue-network-capability: EEA0 EEA1 EEA2 / \
         EIA0 EIA1 EIA2, esm-message-container: ESM (EBI=0, PTI=1) PdnConnectivityRequest \
         (request-type: initial, pdn-type: ipv4v6))"
    );
    let Message::Emm(_, EmmMessage::AttachRequest(request)) = &attach else {
        unreachable!()
    };

    // AUTHENTICATION REQUEST, then the RES of the USIM against XRES
    let rand = Rand::from_slice(&hex::decode("23553cbe9637a89d218ae64dae47bf35")?)?;
    let amf = Amf::new(&[0xb9, 0xb9]);
    let vector = subscriber.authentication_vector(&rand, &Sqn::try_from(32)?, &amf);
    let ksi = KeySetIdentifier::from_key_set_identifier(KeySetIdentifierValue::Native(0))?;
    let challenge = AuthenticationRequest::new(
        ksi,
        AuthenticationParameterRand::from_rand(*rand.as_octets()),
        AuthenticationParameterAutn::from_autn(*vector.autn().as_octets()),
    );
    assert_eq!(
        Message::new_emm(challenge).to_string(),
        "EMM AuthenticationRequest (nas-key-set-identifier-asme: 0, \
         authentication-parameter-rand: 23553cbe9637a89d218ae64dae47bf35, \
         authentication-parameter-autn: aa689c648350b9b9a4a8043ac07aa7e0)"
    );
    let usim = subscriber.check_autn(&rand, vector.autn())?;
    assert!(vector.xres().accepts(usim.res()));

    // KASME, from the CK, the IK and the AUTN of the vector and the serving network
    let kasme = derive_kasme(vector.ck(), vector.ik(), Plmn::new("208", "93")?, vector.autn());
    let (eia, eea) = (Algorithm::Aes, Algorithm::Aes);
    let mut mme_context = SecurityContext::from_fresh_kasme(&kasme, eia, eea)?;
    let mut ue_context = SecurityContext::from_fresh_kasme(&kasme, eia, eea)?;

    // SECURITY MODE COMMAND replays the algorithms of the UE network capability
    let capability =
        UeSecurityCapability::from_ue_network_capability(&request.ue_network_capability);
    let algorithms = mme_context.selected_algorithms();
    let command = Message::new_emm(SecurityModeCommand::new(algorithms, ksi, capability));
    let header = SecurityHeaderType::IntegrityProtectedWithNewEpsSecurityContext;
    let sent = mme_context.protect(&command, header, Direction::Downlink)?;
    assert_eq!(
        ue_context.unprotect(&sent, Direction::Downlink)?.message.to_string(),
        "EMM SecurityModeCommand (selected-nas-security-algorithms: EEA2 EIA2, \
         nas-key-set-identifier: 0, replayed-ue-security-capabilities: EEA0 EEA1 EEA2 / \
         EIA0 EIA1 EIA2)"
    );

    // SECURITY MODE COMPLETE, then the ATTACH ACCEPT with the default bearer
    let complete = Message::new_emm(SecurityModeComplete::new());
    let header = SecurityHeaderType::IntegrityProtectedAndCipheredWithNewEpsSecurityContext;
    let sent = ue_context.protect(&complete, header, Direction::Uplink)?;
    assert_eq!(mme_context.unprotect(&sent, Direction::Uplink)?.message, complete);
    let accept = "07420121060002f839000100155201c101090908696e7465726e657405010a000001";
    let accept = hex::decode(accept)?;
    let accept = Message::decode(&accept)?;
    let header = SecurityHeaderType::IntegrityProtectedAndCiphered;
    let sent = mme_context.protect(&accept, header, Direction::Downlink)?;
    assert_eq!(
        ue_context.unprotect(&sent, Direction::Downlink)?.message.to_string(),
        "EMM AttachAccept (eps-attach-result: eps-only, t3412-value: 1 min, tai-list: \
         [208-93-0001], esm-message-container: ESM (EBI=5, PTI=1) \
         ActivateDefaultEpsBearerContextRequest (eps-qos: QCI 9, access-point-name: internet, \
         pdn-address: IPv4 10.0.0.1))"
    );
    Ok(())
}
```

## Change a decoded message

A message has a public field for each IE. `new()` takes the mandatory IEs.
For each IE, `set_<ie>()` changes it in place and `with_<ie>()` returns the
message with it. An optional IE is an `Option`, and `clear_<ie>()` removes it.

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

## Read a message's IE table and an IE's fields

The IEs of each message come from its table, and the fields of an IE from
the figure of its clause. A setter refuses a value that the bits of its
field cannot hold, and writes nothing. A message type also gives the message
types that it answers, by the clauses of its procedure, and the timers that
its sending starts, by the tables of clause 10.

```rust
use oxirush_nas::nas_5gs::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The IEs of a REGISTRATION REJECT: the mandatory one, then the optional
    // ones with their IEIs
    let rows: Vec<String> = (GmmMessageType::RegistrationReject.ies().iter())
        .map(|row| format!("{} {:02x?} {}", row.name, row.iei, row.mandatory))
        .collect();
    assert_eq!(rows.len(), 16);
    let first = ["5gmm-cause [] true", "t3346-value [5f] false", "t3502-value [16] false"];
    assert_eq!(rows[..3], first);

    // The IEs that a SERVICE REQUEST sends in clear, outside its container
    let cleartext = GmmMessageType::ServiceRequest.cleartext_ies();
    assert_eq!(cleartext, Some(&["ngksi", "service-type", "5g-s-tmsi"][..]));

    // A REGISTRATION COMPLETE answers the ACCEPT, which answers the REQUEST
    let accept = GmmMessageType::RegistrationAccept;
    assert_eq!(GmmMessageType::RegistrationComplete.answers(), [accept]);
    assert_eq!(accept.answers(), [GmmMessageType::RegistrationRequest]);

    // The REQUEST starts T3510 in the UE, and T3519 when it has a fresh SUCI
    let timers = GmmMessageType::RegistrationRequest.timers(TimerSide::Ue);
    let values: Vec<_> = timers.iter().map(|timer| (timer.name, timer.seconds)).collect();
    assert_eq!(values, [("T3510", Some(15)), ("T3519", Some(60))]);

    // The EPS SERVICE REQUEST has no message type: its struct gives its timers,
    // and a SERVICE ACCEPT says that it answers one
    let timers = oxirush_nas::nas_eps::ServiceRequest::timers(TimerSide::Ue);
    let t3417 = timers.first().ok_or("no timer")?;
    assert_eq!((t3417.name, t3417.seconds), ("T3417", Some(5)));
    assert!(oxirush_nas::nas_eps::EmmMessageType::ServiceAccept.answers_service_request());

    // A field as the IE has it. `effective()` is how a receiver reads a value
    // that the table does not name: 0 is read as an initial registration
    let mut kind = RegistrationType::default();
    kind.set_registration_type(RegistrationTypeValue::Other(0))?;
    let initial = RegistrationTypeValue::InitialRegistration;
    assert_eq!(kind.registration_type().effective(), initial);

    // 8 does not fit in the three bits of the field
    let refused = kind.set_registration_type(RegistrationTypeValue::Other(8)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid 5GS registration type value: expected at most 7, found 8"
    );
    assert_eq!(kind.value, 0x00);
    Ok(())
}
```

## Carry a 5GSM message in UL NAS TRANSPORT

A 5GSM message travels inside a 5GMM one: UL NAS TRANSPORT carries it in its
payload container, and the AMF routes it by the PDU session identity.

```rust
use oxirush_nas::nas_5gs::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // PDU SESSION ESTABLISHMENT REQUEST for PDU session 5, with PTI 1
    let rate = IntegrityProtectionMaximumDataRate::new(0xffff);
    let request = Message::new_5gsm(PduSessionEstablishmentRequest::new(rate), 5, 1);

    // UL NAS TRANSPORT has it in its payload container
    let transport = UlNasTransport::new(
        PayloadContainerType::from_kind(PayloadContainerKind::N1SmInformation),
        PayloadContainer::from_n1_sm_message(&request)?,
    )
    .with_pdu_session_id(PduSessionIdentity2::from_pdu_session_id(5))
    .with_request_type(RequestType::from_request_type(RequestTypeValue::InitialRequest))
    .with_dnn(Dnn::from_string("internet")?);
    let octets = Message::new_5gmm(transport).encode()?;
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

`Message::decode` borrows the octets of each IE from the buffer that it reads. It
copies those of the IEs that it does not read alone, which `unknown_ies()` keeps. `into_owned()` copies them for a message that you keep
after the buffer is reused: an `OwnedMessage` is `Send + 'static`, and octets of
up to 22 are kept in place. A part of a message is kept with
`part.clone().into_owned()`: the clone copies no octets. `OwnedMessage::decode_owned` decodes a message to
keep in one pass, copying each value as it reads it. A message that a container
carries borrows the container, and a security context gives an `OwnedMessage`,
since it decodes the octets that it deciphers.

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

## Validate a message, and answer a faulty one

`validate()` lists what is wrong with one message, built or decoded. A
message keeps the IEs it did not expect, and encodes them again as they came.

```rust
use oxirush_nas::nas_5gs::Message;
use oxirush_nas::Validate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // REGISTRATION REJECT whose T3346 value is there twice, then an unknown IE
    // that is encoded as "comprehension required"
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
            "[Error] unknown_ies: Unknown IEI 0x04 is encoded as comprehension required",
        ]
    );

    // Both are kept as they came, and go out again
    assert_eq!(msg.unknown_ies().len(), 2);
    assert!(msg.unknown_ies().get(1).is_some_and(|ie| ie.is_comprehension_required()));
    assert_eq!(bytes, msg.encode()?);
    Ok(())
}
```

`answer_to()` gives the answer that clause 7 of TS 24.501 asks for to a faulty
message.
`decode_lenient()` gives the message all the same, with its faults.

```rust
use oxirush_nas::nas_5gs::*;
use oxirush_nas::Direction;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // REGISTRATION REQUEST whose 5G-GUTI is one octet short
    let octets = hex::decode("7e004179000af202f839cafe001122332e02a020")?;
    let received = Message::decode(&octets);
    let error = received.clone().err().ok_or("the message decodes")?;
    assert_eq!(
        error.to_string(),
        "mandatory IE `5gs-mobile-identity` has a value that is syntactically incorrect: \
         invalid 5g-guti: expected 11 octets, found 10"
    );

    // What a network answers: 5GMM STATUS with cause #96
    let answer = Message::answer_to(&octets, &received, Direction::Uplink).ok_or("no answer")?;
    assert_eq!(
        answer.to_string(),
        "5GMM GmmStatus (5gmm-cause: #96 (Invalid mandatory information))"
    );
    assert_eq!(answer.encode()?, [0x7e, 0x00, 0x64, 0x60]);

    // What the message has, to log it or to treat it all the same
    let (message, faults) = Message::decode_lenient(&octets, oxirush_nas::DecodeOptions::STRICT)?;
    assert_eq!(faults.first(), Some(&error));
    assert_eq!(
        message.to_string(),
        "5GMM RegistrationRequest (5gs-registration-type: {registration-type: \
         initial-registration, follow-on-request: true}, ngksi: no key, 5gs-mobile-identity: \
         5G-GUTI \
         (f202f839cafe00112233), ue-security-capability: EA0 EA2 / IA2)"
    );

    // A message that is too short is ignored: no answer
    let short = [0x7e, 0x00];
    let received = Message::decode(&short);
    assert!(Message::answer_to(&short, &received, Direction::Uplink).is_none());
    Ok(())
}
```

`read_incomplete()` reads a message that ends before a mandatory IE, which
`decode_lenient()` cannot give: the tree of what it has, and the IEs that it
lacks.

```rust
use oxirush_nas::nas_5gs::Message;
use oxirush_nas::{DecodeOptions, Direction, IeName, tree};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // REGISTRATION ACCEPT that ends before its 5GS registration result
    let octets = [0x7e, 0x00, 0x42];
    let read = Message::read_incomplete(&octets, DecodeOptions::STRICT).ok_or("not read")?;
    assert_eq!(read.tree, tree!({"message-type": "registration-accept"}));
    assert_eq!(read.missing, [IeName::of("fgs_registration_result")]);
    assert_eq!(read.missing[0].to_string(), "5gs-registration-result");

    // What the UE answers: 5GMM STATUS with cause #96
    let received = Message::decode(&octets);
    let answer = Message::answer_to(&octets, &received, Direction::Downlink).ok_or("no answer")?;
    assert_eq!(
        answer.to_string(),
        "5GMM GmmStatus (5gmm-cause: #96 (Invalid mandatory information))"
    );
    Ok(())
}
```

## Edit a message as JSON

With the `tree` feature, a message is a tree: its message type and the value
of each IE by its name. You print a message with it, write one from it, and
edit one.

`with_tree()` encodes the IEs that you changed and keeps the octets of the
others. An IE written `{"octets": "…"}` is sent as those octets.
`Serialize` and `Deserialize` go through the tree, in any serde format.

Do not log a tree. It has the passwords and the keys of the message, such as
RES\* or the password of PAP in the protocol configuration options. `Display`
and `Debug` print only their length.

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

[The `paths` module](https://docs.rs/oxirush-nas/latest/oxirush_nas/paths/index.html)
has the rules of the tree and more examples, one IE alone among them.

## Read and edit by path

A path starts at `/nas`, then names an IE, in any case, and the members of its
value, as the tree names them; `octets` after an IE is its octets.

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
        "`t3512` is no IE of a message `registration-accept` at /nas/t3512"
    );
    assert_eq!(
        error("/nas/5g-guti/value/guti/tmsi"),
        "a path is the tree's names joined: write `/nas/5g-guti/guti/tmsi` \
         at /nas/5g-guti/value/guti/tmsi"
    );
    Ok(())
}
```

`paths::paths` gives each value of a tree with the path that selects it.

## Limits

- It runs no procedure, timer or transport. Its only state is a security
  context, which the caller keeps.
- `validate()` checks one message: it does not know which procedure the
  message belongs to.
- `encode()` writes any value that a type can hold, so a test tool can send
  an invalid message.
- 11 5GS and 19 EPS IE types have octets and no value in JSON
  ([which](https://docs.rs/oxirush-nas/latest/oxirush_nas/paths/index.html#ie-types-that-have-a-value)).
- Two items follow Release 20 and differ from V19.8.0 on the wire
  ([which](https://docs.rs/oxirush-nas#specification-versions)).
- Under Cargo's resolver 2, `aes` 0.9.3 needs Rust 1.89: keep 0.9.2 with
  `cargo update -p aes --precise 0.9.2`.

## Performance

| Operation, on the plain messages of the fixtures | This crate | packet-dissector 0.6.1 | free5GC nas v1.2.3 | Open5GS v2.8.0 |
|---|---|---|---|---|
| Decode a 5GS message | 225 ns | 1.1× slower | 3.9× slower | 14× slower |
| Decode an EPS message | 196 ns | about the same | | 10× slower |
| Encode a 5GS message | 75.5 ns | | 4.5× slower | 44× slower |
| Encode an EPS message | 74.5 ns | | | 44× slower |

Medians of ten rounds in turns on one core of an Intel Xeon E5-2680 v4 (a
KVM guest, Linux 7.0, Rust 1.100.0), at 626037a on 2026-11-15. A cell of
another implementation says how much slower it is than this crate: "about
the same" when the medians are within 10 % or the ten times overlap.
free5GC has no EPS, and packet-dissector only decodes. `to_tree` of a 5GS message takes 5.1 µs,
`from_tree` 9.9 µs, and `protect` and `unprotect` 589 and 817 ns.
These are times of 0.8, whose `decode` copied the octets. On the same machine at 1fee9e3,
a DL NAS TRANSPORT of 1,500 octets decodes in 104 ns, in place of 198 ns, with one
allocation of 152 octets, and in 172 ns to keep (`decode_owned`).
[`benches/README.md`](benches/README.md) has every figure, the allocations,
pycrate, the method and the commands.

## Tests and fuzzing

```sh
cargo test --all-features
```

Each example of this page checks what it gives with `assert_eq!`, and runs
as a documentation test. `tests/fixtures` has at least one message of each
5GMM, 5GSM, EMM and ESM type, and 170 messages that Open5GS, free5GC and
PacketRusher sent in a lab. Each one decodes, validates and encodes back to
its octets, also through its tree. A test searches the memory of its own
process for the keys of a dropped security context.
[The documentation](https://docs.rs/oxirush-nas) has what the crate covers,
the rules of the receiver and the sender, and the versions of the
specifications.

[CONTRIBUTING.md](CONTRIBUTING.md) has the fuzz targets, the test of key
wiping and how to contribute. [SECURITY.md](SECURITY.md) says how to report a
vulnerability.

## The OxiRush family

- [oxirush-utils](https://github.com/linouxis9/oxirush-utils): the 3GPP identities, the JSON tree with its paths, and the fields and tables that the codecs are laid out on.
- [oxirush-aper](https://github.com/linouxis9/oxirush-aper): aligned PER, the runtime of the NGAP and S1AP codecs.
- [oxirush-nas](https://github.com/linouxis9/oxirush-nas): the NAS messages of 5GS and EPS.
- [oxirush-security](https://github.com/linouxis9/oxirush-security): NAS security, AKA and the derivation of keys.
- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap): NGAP, between a gNB and an AMF.
- [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap): S1AP, between an eNB and an MME.
- [oxirush-gtp-u](https://github.com/linouxis9/oxirush-gtp-u): GTP-U tunnels, with a user-plane test peer.
- [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp): PFCP, between the control plane and the user plane.
- [oxirush-sctp](https://github.com/linouxis9/oxirush-sctp): SCTP sockets, which carry NGAP and S1AP.

## License

Copyright 2025-2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).
