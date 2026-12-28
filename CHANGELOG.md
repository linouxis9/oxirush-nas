# Changelog

## 0.9.0 - unreleased

A decoded message now borrows the received octets, so decoding copies less. See
[Migration from 0.8](#migration-from-08).

### Security

- A restored NIA0 or EIA0 context now refuses a non-null integrity algorithm. Saved
  COUNTs cannot establish whether a counter wrapped. Authenticate the UE again.

- `to_string()` of a received 5G message could overflow the stack and stop the process, in
  0.5.0 to 0.8.0. The message contains thousands of messages inside each other. 13 kilobytes
  were enough in 0.5.0 and 28 kilobytes in 0.8.0, on a thread with a stack of 2 MiB. The sender
  needs no keys. Upgrade if you log received messages.
- `Debug` (0.1.1 to 0.8.0) and `Display` (0.6.0 to 0.8.0) printed the PAP password in the
  protocol configuration options. They now print the length of a unit that can have a
  password: `0xc023: hidden (9 octets)`. If you
  logged messages with one of these versions, look for passwords in the log.
- `Debug` also prints only the length of octets that can be a whole message, such as
  `Message::Opaque`, `Verified::plain` and a payload container. It does the same for the
  payload of a service-level-AA container.
- An error for a tree showed the value of an IE that can have a password or a key, in 0.5.0
  to 0.8.0. It no longer does.

### Added

- `ValueFault::NetworkName` gives the APN or DNN rule that a builder rejected.

- EPS `Message::from_tree_with_direction` selects one form of DETACH REQUEST
  and reports only the errors in that direction.

- `Message::encode_into()` encodes at the end of a buffer.
- `Message::ignored_ies()` pairs each skipped IE with its reason in wire order.

- `OwnedMessage::decode_owned()` and `decode_owned_with()`: decode a message to keep.
- `into_owned()` on every message and IE that borrows, and an alias for each such type:
  `OwnedMessage`, `OwnedRegistrationRequest`, `OwnedDnn`. They are `Send + 'static`.
- `unprotect_in_place()` of a `SecurityContext`: deciphers in the buffer of the received
  message, without an allocation for the octets.
- `selected_algorithms()` of a `SecurityContext`: the algorithms as the IE of a SECURITY
  MODE COMMAND.
- `read_incomplete()` and `write_incomplete()` of a `Message`, with the feature `tree`: read
  and write a message that ends before a mandatory IE.
- `paths::select`, `set`, `insert` and `remove` accept a borrowed `tree::Path`
  as well as text.
- `select_at()` of a `Message`: selects with a parsed `tree::Path`, and builds only the tree
  of the IE that the path names.
- `set_ie()` of a `Message`: sets one IE from its tree. The other IEs keep their octets.
- `present_ies()` of `GmmMessage`, `GsmMessage`, `EmmMessage` and `EsmMessage`: the names of
  the IEs that a message has.
- PCO and extended PCO expose `ethernet-frame-payload-mtu-request` in the
  uplink and `ethernet-frame-payload-mtu` in octets in the downlink.
- The tree of an EAP message has the `code`, `identifier`, `type` and `contents` of the EAP
  packet, not only its octets. `eap_type()` of an `EapMessage` returns the type.
- `answers()` of a message type: the requests that it answers. For a SERVICE REQUEST of 4G,
  use `EmmMessageType::answers_service_request()`.
- `is_defined_in()` of a message type: whether it exists in a direction.
- `From<tree::Error>` for `Error`: `?` converts the error of `paths::set()` too.
- `TIMERS` of `nas_5gs` and `nas_eps`: the timers of the specification, with their values.
  `timers()` of a message type gives those that start when the message is sent.

### Changed

- **Breaking:** `Error::Tree` holds a `tree::Error`, with `kind()`, `at()`, `member()` and
  `reason()`. The path functions return the same type.
- **Breaking:** `check()` replaces `validate()`. It is a method of `Message` and of each
  message, and needs no `use oxirush_nas::Validate`.
- **Breaking:** `answer_to()` returns an `Answer`: `NoError`, `Ignore` or `Send(message)`. It
  returned `None` for the first two. Write `.into_message()` for the message alone.
- **Breaking:** a constructor that takes a code of fewer than 8 bits returns a `Result`, such as
  `RegistrationType::from_registration_type`, `ServiceType::from_service_type` and
  `PduSessionType::from_session_type`. It returns a `ValueError` for a code that is too large.
  It cut such a code, or wrote it into the next field.
- **Breaking:** `Direction` is the type of oxirush-utils. A value needs no conversion for
  oxirush-security.
- **Breaking:** an EPS packet filter has the names of a 5GS one:
  `ProtocolIdentifierOrNextHeader` and `TypeOfServiceOrTrafficClass`. A flow label of a QoS
  rule is a `u32`.
- **Breaking:** a path with `/value` after an IE has the error of an unknown name. Write
  `/nas/5g-guti/guti/tmsi`.
- **Breaking:** messages, and IEs that hold octets, have a lifetime: `Message<'a>`,
  `RegistrationRequest<'a>`, `Dnn<'a>`. Use the `Owned` alias in your own structs.
- **Breaking:** `X::new(&slice)` and `Octets::from(&slice)` borrow the slice. They copied it
  before. Write `X::new(slice.to_vec())` to copy.
- **Breaking:** `unprotect()` returns a `Verified<OwnedMessage>`, and `answer_to_refused()`
  an `Option<OwnedMessage>`.
- **Breaking:** `Message::Opaque` and the fields of `EmmTransport` hold `Octets`, not a
  `Vec<u8>`. Write `vec.into()`, and `octets.into_vec()` for the other way.
- **Breaking:** `Octets` is the type of oxirush-utils 0.6. `Octets::new()` is now
  `Octets::EMPTY`. `Debug` prints hexadecimal: `value: 08696e`, not `value: [8, 105, 110]`.
- **Breaking:** the values that getters return hold `Owned` IEs, such as the `OwnedDnn` of an
  `ExtendedLadnInformationEntry`.
- **Breaking:** the trait `Decode` has a lifetime, and the method to implement is
  `decode_from_with`. The trait `Encode` has a new method, `encoded_len()`.
- **Breaking:** `unprotect_raw()` returns the plain octets in `message`. `plain` is `()`.
- **Breaking:** the crate needs oxirush-utils 0.6 and oxirush-security 0.6. If you also use
  one of them, update it together: types of different versions do not mix.
- **Breaking:** `protect_re_establishment()` returns a `ReEstablishmentNasMac`, with the
  fields `ul_nas_mac` and `dl_nas_mac`. It returned a pair of numbers.
- **Breaking:** the EPS `DetachType` is now two types, `UeDetachType` and `NetworkDetachType`,
  because the bits have different meanings in the two directions. A tree has only
  `ue-detach-kind` and `switch-off`, or only `network-detach-kind`.
- **Breaking:** the tree of a TFT parameter has the name of its type (TS 24.008 Table
  10.5.162): `{"packet-filter-identifiers": [1]}`, `{"flow-identifier": {"media-component": 1,
  "ip-flow": 2}}` or `{"authorization-token": "a1b2"}`. It had `identifier` and `contents`,
  which `from_tree()` still reads, and which any other parameter keeps.
- A tree can leave out every flag that is not set. `from_tree()` refused a tree without some
  of them, such as the `segregation` of a QoS rule and the `e-flag` of a QoS flow description.
- The texts of most errors are new: `invalid mcc: expected 3 digits, found 2`. If your tests
  compare them, compare the fields of the error instead.
- The error of a tree ends with the path of the value:
  `expected 3 octets, found "0102" at /nas/allowed-nssai/0/sd`.
- `unprotect()` returns `Error::DecodingError` for a message that ends inside its security
  header, and `Error::UnknownProtocolDiscriminator` for a message of the other system. They
  were `Error::BufferTooShort` and `Error::DecodingError`.
- `answer_to()` and `answer_to_refused()` check the identities in the header of a session
  message first (§7.3). They answer with cause #81, #43 or #47, or not at all, where they
  gave another cause.
- They give cause #97 for a message of the other direction, and `answer_to()` gives cause
  #100 for a message with a conditional IE error.
- The answers to an ESM message have the identities of TS 24.301 §6.3.2: the REJECT of a
  request of the UE has the EPS bearer identity 0, and the answer to a request of the network
  has the PTI 0.
- `Display` and `name()` of an enum of codes write the words of the specification: `UPP-CMI
  container`, `64 Mbps`, `non-3GPP access`. The names in a tree are the same as before.
- `Display` of a message ends with the IEs that the decoder ignored:
  `ignored: [0x5f repeated, 0x04 unknown]`.
- `Display` of a payload container shows only a 5GSM message. A NAS message container inside
  another container shows its length.
- `decode()`, `encode()` and `from_tree()` run fewer instructions:
  [figures](benches/README.md#instructions).
- `decode()`, `encode()` and `protect()` allocate once for most messages.

### Fixed

- A DL NAS TRANSPORT with cause #90 returns an uplink payload that was not forwarded. Its
  payload can have any PDU session identity, and any octets.
- `answer_to_refused()` read an octet of the MAC as a message type, for a protected 5G
  message inside another.
- `unprotect()` said that a SERVICE REQUEST of 4 octets was too short. It names
  `unprotect_service_request()`.

- `select_at()` handles EPS SERVICE REQUEST and EMM TRANSPORT. Selecting a top-level
  IE's octets no longer builds the tree of its value or converts the result twice.

- `check()` checks the EAP packet shape and the codes allowed in its NAS message.
  Malformed packets remain available as octets for inspection.

- `answer_to()` reports cause #100 for a reserved conditional PDU session ID in
  DL NAS TRANSPORT and CONTROL PLANE SERVICE REQUEST, or a reserved EPS CSFB response.

- Tracking area and service area list builders and sender checks reject reserved
  TACs, including codes inside a consecutive range. Received lists keep their octets.

- APN and DNN builders and sender checks reject reserved network identifiers and
  enforce their 63-octet encoded limit. Decoding still accepts complete labels.

- `check()` checks the PTI of 5GSM authentication, replies to UE requests,
  remote UE reports and EPS default bearer activation.

- A repeated IE stays ignored after a tree or JSON round trip. Deleting a timer also
  removes repetitions that would otherwise become effective.
- `check()` reports known IEIs appended through `unknown_ies`. A tree rejects raw
  entries that would set a named field or change the IE boundaries.

- Tree edits no longer reuse the MAC after changing the sequence number or any protected
  octets, including ignored IEs, EPS SERVICE REQUEST and EMM TRANSPORT.
- Removing `unknown-ies` from a tree now removes the raw IEs from the edited message.

- `with_tree()` rejects two spellings of the same member, even if one value is unchanged.
  `from_tree()` and `with_tree()` reject duplicate security headers.
- An unknown IE error lists each valid name once, including newly added IEs.

- An optional IE that was added to a received message could be written after an IE that the
  receiver ignores or that is cut short. The receiver then ignored the new IE too.
- An IE that was removed from a received message came back if the message contained it twice:
  `encode()` wrote the second one.
- `answer_to_refused()` gave no answer to a protected message of the other direction.
- `rules()` of the QoS rules returned rules that a UE refuses, such as a new rule without a
  precedence. It now returns the rules that `parse_rules()` accepts.
- `check()` accepted a PDU session identity of 0 or above 15 in a NAS TRANSPORT.
- `check()` accepted the forbidden TAIs of a REGISTRATION REJECT under the IEI 3B of an
  earlier version of the specification.
- With a replay window, `unprotect()` could accept a message again. This needed a context that
  used NIA0 or EIA0 for a time, and then took its earlier algorithms again.
- `TrackingAreaIdentityList::from_plmn_tacs()` cut a TAC of more than 24 bits to another TAC.
  It now returns a `ValueError`. Other constructors cut a PDU session identity, a PCP or a
  VLAN identifier in the same way, or an `Other` code that is larger than its field.
- `TABLE` of 33 enums was empty, such as that of `PayloadContainerKind`. `TABLE` now names the
  document too: `TS 24.501 Table 9.11.3.40.1`.
- `reselect_algorithms()` gave the earlier keys back after a NAS COUNT that started again from
  zero with NIA0 or EIA0. It now returns `Error::NasCountExhausted`.

### Migration from 0.8

| 0.8 | 0.9 |
|-----|-----|
| `Message::decode(&octets)?`, kept after `octets` | `OwnedMessage::decode_owned(&octets)?` |
| `Message::decode(&hex::decode(text)?)?` | `let octets = hex::decode(text)?;`, then `Message::decode(&octets)?` |
| `Message`, `RegistrationRequest`, `Dnn` in a struct or a return type | `OwnedMessage`, `OwnedRegistrationRequest`, `OwnedDnn`, or the type with a lifetime |
| `async fn f(request: &RegistrationRequest)` | `async fn f(request: &RegistrationRequest<'_>)` |
| `impl X`, `impl Trait for X` | `impl X<'_>`, `impl Trait for X<'_>` |
| `request.dnn.clone()`, kept | `request.dnn.clone().map(Dnn::into_owned)` |
| `Box<RegistrationRequest>`, kept | `use oxirush_nas::IntoOwned;`, then `request.into_owned()` |
| `X::new(&slice)`, kept after `slice` | `X::new(slice.to_vec())` |
| `Message::Opaque(vec)`, `data_container: Some(vec)` | `Message::Opaque(vec.into())`, `data_container: Some(vec.into())` |
| `Octets::new()` | `Octets::EMPTY` |
| `message.validate()` | `message.check()` |
| `Message::answer_to(..)` | `Message::answer_to(..).into_message()` |
| `RegistrationType::from_registration_type(..)` | `RegistrationType::from_registration_type(..)?` |
| `tree["tft"]["parameters"][0]["contents"]`, `"01"` | `tree["tft"]["parameters"][0]["packet-filter-identifiers"]`, `[1]` |
| `context.unprotect_raw(&octets, ..)?.plain` | `context.unprotect_raw(&octets, ..)?.message` |
| `DetachType::from_ue_detach_kind(..)`, `DetachType::from_network_detach_kind(..)` | `UeDetachType::from_ue_detach_kind(..)`, `NetworkDetachType::from_network_detach_kind(..)` |
| `fn f<T: Decode>(octets: &[u8]) -> T` | `fn f<'a, T: Decode<'a>>(octets: &'a [u8]) -> T` |
| `impl Decode for X { fn decode_from(buffer: &mut &[u8]) }` | `impl<'a> Decode<'a> for X { fn decode_from_with<'i, M: MakeOctets<'i, 'a>>(buffer: &mut &'i [u8]) }`. Create octets with `M::octets(slice)` |
| `impl Encode for X` | Add `fn encoded_len(&self) -> usize` |

## 0.8.0 - 2026-11-16

The accessors of most IEs are written from the tables of the specification. Many have new
names or types: see [Migration from 0.7](#migration-from-07).

### Added

- `protect_into()` of a `SecurityContext`: protects a message into a buffer that you reuse.
- `set_nas_count()` of a `SecurityContext`: sets a NAS COUNT and keeps the keys.
- `replayed_count()`: the NAS COUNT of a replayed message.
- `ies()` of a message type: the rows of the message table, as `IeRow`.
- `cleartext_ies()` of `GmmMessageType`: the IEs that an initial message has in cleartext.
- `select_in()` of a `Message`: selects in a tree that you already have.
- `spare_bits_are_zero()` of the IEs with flags.
- The tree of a payload container with multiple payloads has its `entries`.

### Changed

- **Breaking:** the getter of a coded field returns the value of the IE, not an `Option`.
  `effective()` gives the value as a receiver reads it, and `name()` is `None` for a value
  that the table does not have. The `_strict` getters are gone, but for
  `identity_type_strict()` and `key_sequence_number_strict()`.
- **Breaking:** the setter of a field of several bits returns an error for a value that does
  not fit. The setters of flags return `&mut Self`.
- **Breaking:** the enums of values have `Other(u8)`, `from_value()`, `named()`, `value()`,
  `name()` and `effective()`. `received()` and `description()` are gone, and `TryFrom<u8>` never
  fails.
- **Breaking:** `n3_data()` and `hpase()` return the bit as the specification defines it:
  `true` means that N3 data transfer is not supported, and that high priority access UEs are
  not exempt. The tree has the names `n3-data` and `hpase`.
- `validate()` reports spare bits that are set in a registration type and in a 5GMM
  capability.
- The functions for trees are 5 to 15 times as fast, and allocate a fifth or less.
- `protect()` allocates and copies once less.

### Removed

- **Breaking:** the messages of the UE policy delivery service (TS 24.501 Annex D). A UE
  policy container is its octets.
- **Breaking:** the names `lcp`, `pap`, `chap` and `ipcp` in the tree of the protocol
  configuration options. Such a unit is a `container` with its identifier and its octets.
- **Breaking:** the aliases `from_abo()`, `from_ept_s1()`, `descriptions()`, `is_active()`,
  `active_sessions()` and `from_sessions()`.

### Fixed

- `validate()` reported the access type "3GPP access and non-3GPP access" of a
  DEREGISTRATION REQUEST as invalid.
- `validate()` reported the wrong length of an IE twice.
- A finding printed `18446744073709551615` for a length without a limit.

### Migration from 0.7

| 0.7 | 0.8 |
|-----|-----|
| `ie.set_field(value)` of a field of several bits | `ie.set_field(value)?` |
| `set_paging_time_window(value)?`, `set_edrx_value(value)?` | `set_paging_time_window(value)`, `set_edrx_value(value)` |
| `if let Some(value) = ie.field()` of a coded field | `let value = ie.field();`, or `ie.field().effective()` as a receiver reads it |
| `ie.field_strict()` | `ie.field()`, with `.name()` to find an unknown value |
| `Value::try_from(code)?` | `Value::named(code)` |
| `Value::received(code)` | `Value::from_value(code).effective()` |
| `value.description()` | `value.name()` |
| `result_value()`, `set_result_value()` | `result()`, `result_raw()`, `set_result()` |
| `deregistration_access_type()` | `access_type()` |
| `is_active()`, `is_switch_off()` of a de-registration or detach type | `active()`, `switch_off()` |
| `emc_value()`, `emf_value()`, `restrict_ec_value()` | `emc()`, `emf()`, `restrict_ec()` |
| `atsss_st_value()`, `atsss_ll_value()` | `atsss_st()`, `atsss_ll()` |
| `n3_data_transfer_supported()` of the 4G N1 UE network capability | `!n3_data()` |
| `n3_data_not_supported()`, `high_priority_access_not_exempt()` | `n3_data()`, `hpase()` |
| `PduSessionTypeValue::sbi_str()` giving a `&str` | `sbi_str()`, an `Option<&str>` |
| `IpHdrCompAdditionalSetupType::Other` | `IpHdrCompAdditionalSetupType::OtherProfile` |
| `UpdsEnvelope`, `UpdsMessage`, `decode_as_ue_policy_message()` | The octets of the payload container |
| `UpdsMultiplePayloadContainer`, `UpdsEventNotification*` | `MultiplePayloadContainer`, `EventNotification*` |
| `{"pap": "0101"}` in a tree | `{"container": {"identifier": 49187, "contents": "0101"}}` |
| `GsmCongestionReAttemptIndicator::from_abo(abo)`, `GsmNetworkFeatureSupport::from_ept_s1(ept_s1)` | `from_flags(abo, false)`, `from_flags(ept_s1, false)` |
| `QosFlowDescriptions::descriptions()` | `try_descriptions().unwrap_or_default()` |
| `PduSessionReactivationResult::is_active`, `active_sessions`, `from_sessions` | `reactivation_failed`, `failed_sessions`, `from_failed_sessions` |

## 0.7.1 - 2026-11-09

### Added

- `plain` of a `Verified`: the plain octets of the message.

## 0.7.0 - 2026-11-09

### Added

- `select()` of a `Message`: the values at a path. `octets` after the name of an IE gives its
  octets.
- `innermost()` of a `Message`: the message inside the security header.
- `to_tree()` of a single IE, and `tree::from_value` to read it.
- The NAS transparent containers of a handover have a tree of their fields.

### Changed

- The error for `/value` after the name of an IE in a path gives the path to write.
- `octets` after the name of an IE sets the IE by its octets.

### Removed

- **Breaking:** `ie_octets()`. Use `select()` with `octets` after the name of the IE.

### Fixed

- An ATTACH REQUEST in the EPS NAS message container of a 5G message had the octets of its ESM
  message in its tree, not the message.

### Migration from 0.6

| 0.6 | 0.7 |
|-----|-----|
| `message.ie_octets("/nas/5g-guti")?` | `message.select("/nas/5g-guti/octets")?`, in hexadecimal |

## 0.6.0 - 2026-11-08

Each item has one path and one name. See [Migration from 0.5](#migration-from-05).

### Added

- The NAS transparent containers of a handover between 5G and 4G on a `SecurityContext`, such
  as `n1_to_s1_container()` (TS 24.501 §4.4.2.2 and §4.4.2.4).
- `set_replay_window()` of a `SecurityContext`: accepts messages that arrive out of order,
  each once.
- Names for the units of the protocol configuration options that move a PDU session to a PDN
  connection, such as `pdu-session-id` and `qos-rules`.
- `validate()` reports an unknown IE with a wrong length, and an ATTACH ACCEPT or a TRACKING
  AREA UPDATE ACCEPT whose MS identity is not a TMSI or an IMSI.

### Changed

- **Breaking:** the submodules of `nas_5gs` and `nas_eps` are private. What both systems share
  is at the crate root, and the identities are in `identity`.
- **Breaking:** the types have no prefix `Nas` and no `FG`. An enum with the name of its IE has
  the suffix `Value`.
- **Breaking:** the feature `serde` is now `tree`, and needs `std`.
- **Breaking:** a message has one JSON form, its tree: `to_tree()`, `with_tree()` and
  `from_tree()`. The module `paths` replaces `view`.
- **Breaking:** the methods of a 5G `SecurityContext` take the `NasConnection`.
- **Breaking:** the algorithms are `identity::Algorithm`, and a SUCI is `identity::Suci`.
- **Breaking:** an IE has setters (`set_x()`), and no longer `with_x()`. A message has both.
- `Display` of a message has every IE by its name. An IE with a key shows only its length.
- The crate no longer depends on `thiserror` and `hex`.

### Fixed

- `n3_data()` of the 5GMM capability returned the bit, not the capability. The bit is
  `n3_data_not_supported()`.
- A CONTROL PLANE SERVICE REQUEST with a short ESM message container was refused.
- `ServiceAreaList::from_entries` accepted a TAC that overflows.
- `RemoteUeContextList::from_contexts` did not write the HPLMN ID, and
  `ServiceLevelAaContainer::from_parameters` wrote a wrong length.
- A packet filter with a component after the (S)RTP information was not decoded, and
  `from_rules` accepted components that the specification does not allow together.
- The PLMN list, the SOR-CMCI rules and the SOR-SNPN-SI-LS entries of a SOR transparent
  container were read with wrong lengths.
- 5GMM cause #10 is "Implicitly de-registered", and payload container type 8 is `ciot`.

### Migration from 0.5

| 0.5 | 0.6 |
|-----|-----|
| `nas_5gs::ie::X`, `messages::X`, `types::X`, `common::X` | `nas_5gs::X`, or `X` at the crate root |
| `nas_5gs::Guti`, `STmsi`, `Tai`, `Plmn` | `identity::Guti5g`, `STmsi5g`, `Tai5gs`, `Plmn` |
| `NasRegistrationRequest`, `NasFGsMobileIdentity`, `NasFGmmCause` | `RegistrationRequest`, `MobileIdentity`, `GmmCause` |
| `Nas5gsMessage`, `NasEpsMessage`, `NasError` | `nas_5gs::Message`, `nas_eps::Message`, `Error` |
| `GmmCause`, `RegistrationType`, as enums | `GmmCauseValue`, `RegistrationTypeValue` |
| `CipheringAlgorithm::NEA2`, `IntegrityAlgorithm::EIA2` | `identity::Algorithm::Aes` |
| `X::from_u8(code)`, `x.as_u8()` | `X::received(code)`, `u8::from(x)` |
| `X::from_u8_strict(code)` | `X::try_from(code)` |
| `features = ["serde"]` | `features = ["tree"]` |
| `to_view()`, `with_view(view)`, `from_view(view)` | `to_tree()`, `with_tree(tree)`, `from_tree(tree)` |
| `view::select(&view, "/nas/5g-guti/value/guti")` | `paths::select(&tree, "/nas/5g-guti/guti")` |
| `view::select(&view, "/nas/5g-guti/octets")` | `message.ie_octets("/nas/5g-guti")` |
| `kind.view_names()` | `kind.names()` |
| `ie.with_x(value)` | `ie.set_x(value)` |
| `cause.cause_raw()` | `cause.value` |
| `protect(&message, kind, direction)`, `protect_for_access(..)` | `protect(&message, kind, direction, NasConnection::ThreeGpp)` |
| `unprotect(octets, direction)`, `unprotect_raw(..)`, `protect_initial(&message)` | The same, with the `NasConnection` last |
| `protect_bytes(octets, ..)` | `protect(&Message::decode(&octets)?, ..)` |
| `decode_with_direction(octets, direction)` | `decode_with(octets, DecodeOptions::STRICT.with_direction(direction))` |
| `decode_lenient(octets)` | `decode_lenient(octets, DecodeOptions::STRICT)` |

## 0.5.0 - 2026-10-24

It is not compatible with 0.4.0.

- `set_<ie>()` and `with_<ie>()` of each IE of a message, whose fields are public.
- `decode_lenient()`, `answer_to()` and `validate()`.
- Trees of the messages, with paths.
- The security contexts of 5G and 4G.
- The IEs of TS 24.501 V19 and V20, with their values.

## 0.4.0 - 2026-09-27

It is not compatible with 0.2.0.

- The NAS messages of 4G (TS 24.301).
