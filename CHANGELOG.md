# Changelog

All notable changes to `oxirush-nas` are recorded here.

## 0.9.0 - unreleased

### Security

- `to_string()` of a received 5GS message no longer overflows the stack. The message in a
  payload container or a NAS message container can carry another one, thousands deep, and
  the text had each of them. The overflow stops the process, and the sender needs no
  security context. On the 2 MiB stack of a thread, a message of 13 kilobytes is enough
  for a release build of 0.5.0, and one of 28 kilobytes for 0.8.0; a debug build stops at
  less than half of that. It concerns 0.5.0 to 0.8.0: a program that writes received
  messages to its log should upgrade. The text of a payload container now has the message
  that it carries only where that is a 5GSM message, and a NAS message container of a
  message that is itself carried is its length: `hidden (13 octets)`.
- `Debug` and `Display` print no password and no answer to a challenge, only the length:
  `hidden (13 octets)`. This is what they print of:
  - the protocol configuration options, which can hold the password of PAP. A `PcoEntry`
    still shows the contents of an identifier that has no secret, such as a DNS server
    address.
  - the payload of a service-level-AA container.
  - octets that can be a whole message: a payload container, a NAS message container, the
    contents of a `MultiplePayloadEntry`, `Message::Opaque`, `Verified::plain` and the
    `plain` of `Error::AuthenticMessageRefused`. `Display` still prints the message that a
    container carries.

  `Debug` prints the passwords in 0.1.1 to 0.8.0, and `Display` in 0.6.0 to 0.8.0. If one of
  these versions wrote messages to a log, look for passwords in that log.
- An error for a tree does not show what the tree has in an IE that can hold a password or
  a key, or in `{"octets": …}`. In 0.5.0 to 0.8.0 it shows the value:
  `"7333636" is not octets in hexadecimal`.

### Added

- `is_defined_in()` of each message type (`GmmMessageType`, `GsmMessageType`,
  `EmmMessageType`, `EsmMessageType`): whether the type is defined in a direction.
- `write_incomplete()` of `nas_5gs::Message` and `nas_eps::Message`, with the `tree`
  feature: the octets of a plain message that ends before a mandatory IE, from a tree
  that leaves out that IE and each mandatory IE after it, and has no optional IE. It
  writes back the tree that `read_incomplete()` reads. A tree that writes an IE after
  the first mandatory IE that it lacks, that has every mandatory IE, that would end
  inside the octet of two half octets, or that is under a security header is refused.
- `select_at()` of `nas_5gs::Message` and `nas_eps::Message`, with the `tree` feature:
  `select()` of a path read once (`tree::Path`), which builds the tree of the header
  and of the IE that the path names alone. It selects what `select()` selects, and
  reports the same errors.
- `set_ie()` of the same messages: the message with one IE as a value of its tree writes
  it, or without the IE, as `with_tree()` writes the whole tree with that member. The
  other IEs keep their octets.
- `present_ies()` of each message enum (`GmmMessage`, `GsmMessage`, `EmmMessage`,
  `EsmMessage`), with the `tree` feature: the IEs that a message has, by the names
  that its tree prints, in the order of its table. A receiver tells by it an IE
  that it does not expect without building the tree of the message.
- The tests compare the crate with the NAS library of free5GC, v1.3.0 of free5GC
  v4.3.0's AMF, IE by IE, on the 5GS messages of the fixtures and the corpora of the
  fuzz targets, each week (the workflow `free5gc`, CONTRIBUTING.md).
- `answers()` of each message type (`GmmMessageType`, `GsmMessageType`,
  `EmmMessageType`, `EsmMessageType`): the message types that a message of
  the type answers, as the clauses of its procedure make it the reply. A
  REGISTRATION COMPLETE answers the REGISTRATION ACCEPT, which answers the
  REGISTRATION REQUEST. A message that starts a procedure, and a STATUS
  message, answer none. The documentation of each has its table, with the
  clause of each pair.
- The timers of mobility and session management, as data: `TIMERS` of
  `nas_5gs` and of `nas_eps` has every row of tables 10.2.1, 10.2.2, 10.3.1
  and 10.3.2 of TS 24.501 and of TS 24.301, each a `Timer` with its name,
  its side (`TimerSide::Ue` or `TimerSide::Network`), its value in seconds,
  whether that value is a default, the values of the cases that the row
  names (`TimerCase`: WB-N1/CE mode, a satellite NG-RAN cell, a case of a
  clause) and its table. `timers()` of each message type gives the timers of
  a side that the sending of a message of the type starts, by the column
  "cause of start": T3510 and T3519 for a REGISTRATION REQUEST of the UE.
- `ServiceRequest::timers()` and `EmmMessageType::answers_service_request()`
  of `nas_eps`, for the EPS SERVICE REQUEST, which has no message type:
  the timers that its sending starts (T3417 of the UE), and whether a
  message type answers it (SERVICE ACCEPT and SERVICE REJECT).
- `read_incomplete()` of the 5GS and of the EPS `Message`, with the feature
  `tree`: what a receiver reads of a plain message that ends before a
  mandatory IE, which `decode` refuses with `IeFault::Missing` and
  `decode_lenient` cannot give. `Incomplete`, at the crate root, has the tree
  of the message as far as it reads, its header, its type and the mandatory
  IEs before its end, and the mandatory IEs that it lacks, by the names of its
  table. It is `None` for any other octets, a message that ends inside an IE
  among them.
- `selected_algorithms()` of the 5GS and of the EPS `SecurityContext`: its algorithms as the
  `SecurityAlgorithms` of the SECURITY MODE COMMAND that takes it into use.
- `unprotect_in_place()` of the 5GS and of the EPS `SecurityContext`: `unprotect()` in the
  buffer of the received message, which it deciphers in place. The message borrows its octets
  from there, and `plain` is these octets.

### Changed

- `answer_to()` and `answer_to_refused()` give cause #97 for a message whose type is not
  defined in the direction that it came in. `answer_to()` gives cause #100 for a message
  with a conditional IE error: a missing PDU session ID or T3442 value, or a CSFB response
  that is not due.
- Breaking: a decoded message borrows the octets of its IEs from the buffer that it is
  decoded from. It copies those of the IEs that it does not read alone, an unknown,
  repeated or misplaced one, which `unknown_ies` keeps. `Message`, `GmmMessage`, `GsmMessage`,
  `EmmMessage`, `EsmMessage`, each message and each IE that holds octets have a
  lifetime: `Message<'a>`, `RegistrationRequest<'a>`, `Dnn<'a>`. `into_owned()` gives
  the same value of `'static`, which each such type names by an alias, `OwnedMessage`,
  `OwnedRegistrationRequest`, `OwnedDnn`: it is `Send + 'static`. An IE whose value is
  one or two octets has no lifetime, as before. `OwnedMessage::decode_owned()` and
  `decode_owned_with()` decode a message to keep in one pass, each octet value copied as
  it is read. A message that a container carries (`decode_as_n1_sm_message()`,
  `decode_as_nas_message()`) borrows the container.
- Against f7e81bd, the last commit before the borrowed decode, medians of ten rounds on one
  core (`benches/README.md`): `decode` takes 104 ns for a DL NAS TRANSPORT of 1,500 octets
  in place of 198 ns, 310 ns for a REGISTRATION REQUEST in place of 352 ns, and 197 ns for
  a message of the 5GS fixtures in place of 230 ns. The 1,500 octets take one allocation of
  152 octets in place of two of 1,646. `decode_owned()` allocates what the `decode` of
  f7e81bd did, and takes about as long, but for a protected DL NAS TRANSPORT of 292 octets:
  196 ns in place of 180 ns. `encode_into()` of a SECURITY MODE COMMAND takes 67 ns in place
  of 62 ns. Since oxirush-utils 25c07d4, whose octets keep room to grow, `encode_into()`
  of a REGISTRATION REQUEST takes 68 ns, in place of 58 ns at f7e81bd.
- Breaking: `answer_to()` and `answer_to_refused()` of the 5GS and of the EPS `Message`
  give an `Option<OwnedMessage>`: the answer borrows neither the octets nor the message
  that it answers, so that a receiver reuses its buffer before it sends the answer.
- Breaking: the octets that a message holds itself are `Octets<'a>` in place of `Vec<u8>`:
  those of `Message::Opaque`, in both systems, and the `data_container` and the
  `protected_payload` of an `EmmTransport<'a>`, whose `set_data_container()` takes
  either.
- Breaking: `Octets` is the octets of oxirush-utils 0.6: borrowed, or owned, in place up
  to 22 octets as before. `Octets::new()` is gone: `Octets::EMPTY` is the empty value, and
  the default. Its `Debug`, and so that of every IE and message, is hexadecimal: `value:
  08696e` where it was `value: [8, 105, 110]`, and `[]` for no octet. `Octets::from(&slice)` and `X::new(&slice)` borrow the slice,
  where they copied it; so do the constructors that take a slice or another IE
  (`AuthenticationResponseParameter::from_res()` and `from_res_star_bytes()`,
  `from_ciot_user_data_container()`, `from_sor_transparent_container()`,
  `from_ue_parameters_update_container()`, `from_service_level_aa_container()`,
  `EcnMarkingForL4sIndication::from_qri_values()` and `try_from_qri_values()`,
  `SmPduDnRequestContainer::from_str()`). A constructor that computes its octets
  (`from_seconds()`, `from_p_tmsi_signature()`) gives an IE that borrows nothing.
- Breaking: `Decode` has the lifetime of the octets that it reads: `T: Decode<'a>`. A
  type implements `decode_from_with<'i, M: MakeOctets<'i, 'a>>`, whose `M` borrows the
  octets or copies them, and `decode_from()` and `decode()` are its borrowing form.
  `Borrowing`, `Copying`, `MakeOctets`, `IntoOwned` and `OwnedOctets` are re-exported
  from oxirush-utils at the crate root.
- Breaking: what a security context deciphers is decoded to keep: `unprotect()` of the
  5GS and of the EPS `SecurityContext` gives a `Verified<OwnedMessage>`, and
  `s1_to_n1_container()` an `OwnedS1ModeToN1ModeNasTransparentContainer`.
- Breaking: a value that a getter parses out of an IE holds the IEs that it builds as
  owned ones: an `ExtendedLadnInformationEntry` has an `OwnedDnn`, an `OwnedSNssai` and
  an `OwnedTrackingAreaIdentityList`, the optional IEs of a multiple payload entry
  (`MultiplePayloadOptionalIe`) and the update data sets of a UE parameters update
  container hold `Owned` IEs, and `SNssaiContents::to_snssai()` gives an `OwnedSNssai`.
  `tai_list_value()` of a ciphering data set borrows the set.
- Breaking: `Encode` has `encoded_len()`, the number of octets that `encode_into()`
  appends, which an implementation of the trait writes, and `encoded_capacity()`, a
  bound that costs less to find, which defaults to `encoded_len()`. `encode()` and
  `protect()` reserve `encoded_capacity()`: a message counts each optional IE of at most
  257 octets at its longest, present or not, up to 128 octets in all, and reads the
  others. A message of more than 64 octets took two allocations or more; one now takes
  one, unless its short optional IEs take more than 128 octets, as in a REGISTRATION
  ACCEPT with many, which takes two. A message of the 5GS fixtures reserves 63 octets
  on average, for 19 that it writes. A loop that encodes messages of many kinds in turn
  takes more time: 10 % more on the 57 kinds of the 5GS fixtures. Each message runs a
  second function of its kind, `encoded_capacity()`, and the code of so many kinds does
  not stay in the instruction cache. A message encoded again and again takes at most
  9 ns more, and one of more than 64 octets takes less.
- A receiver checks a SUCI of an IMSI without an allocation, with
  `check_nas_octets_tolerant` of oxirush-utils 0.6: the decode of an initial
  REGISTRATION REQUEST allocates once, in place of three times.
- Breaking: the crate needs oxirush-utils 0.6 and oxirush-security 0.6. A program that uses
  one of them too updates it together with this crate: types of two versions do not mix.
  Their changelogs have what changes for it.
- Breaking: `protect_re_establishment()` returns a `ReEstablishmentNasMac`, whose fields are
  `ul_nas_mac` and `dl_nas_mac`, in place of a pair of numbers.
- `oxirush-nas = { git = "https://github.com/linouxis9/oxirush-nas" }` resolves: the two
  crates are dependencies from Git until they are on crates.io.
- A context made from keys clears the stack and the registers after its keys
  are in their place with `wiped` of oxirush-security, rather than with a
  clearing of the stack of its own, which left the registers.
- `validate()` allocates nothing for most messages that have no finding: it encodes a
  message only for a rule about its octets or for a finding. A SECURITY MODE COMMAND takes
  400 instructions in place of 1,697, and a REGISTRATION REQUEST with a 5G-GUTI 816 in
  place of 3,004.
- `decode()` reads the mandatory IEs of a message, then puts the optional ones where the
  message stays: they were copied there with the whole message. A REGISTRATION REQUEST with
  a 5G-GUTI takes 1,296 instructions in place of 1,574, and `encode_into()` of a
  SECURITY MODE COMMAND 331 in place of 503.
- `from_tree()` finds the members of a tree by their first and last letter, and takes 7 to
  26 % fewer instructions.
- A constructor of an IE that has up to 22 octets allocates nothing
  (`SessionAmbr::from_kbps()`, `UeSecurityCapability::from_capabilities()`), and a bit rate
  finds its unit with fewer divisions.
- A path that names an IE that a message does not have is read without lists of
  names: whether the type of the message can have the IE is told from the tables of
  its type, which `select()`, `select_in()` and `select_at()` asked by building and
  joining the lists of the names of every type of that name.
- `answer_to()` and `answer_to_refused()` look at the identities in the header of a 5GSM or
  ESM message first (TS 24.501 and TS 24.301 §7.3), where the header alone decides: a
  reserved PTI, a PTI or a PDU session identity that the type of the message must have or
  must not have. They answer with the cause #81, #43 or #47 that the clause gives, or not at
  all, where they gave cause #96 or #97 or no answer. The tables of `answer_to()` have each
  case, and those that need the state of the receiver, which stay with the caller. A
  receiver that checks these identities itself before the call sees no change.
- `answer_to_refused()` for an ESM message gives the REJECT of a UE's request the EPS bearer
  identity 0, and the answer to a request of an EPS bearer context the PTI 0 (TS 24.301
  §6.3.2). It copied both from the message.
- Breaking: `unprotect_raw()` gives the plain octets once, as the `message` of a
  `Verified<Vec<u8>, ()>`. Its `plain` was a copy of them: write `message` in its place.
  `Verified<M, P = Vec<u8>>` has a second parameter, the type of `plain`, and
  `Verified<OwnedMessage>` is what it was.
- Breaking: the EPS `DetachType` is two types, since its bits do not mean the same from the
  UE and from the network: `UeDetachType` of `DetachRequestUeOriginating`, and
  `NetworkDetachType` of `DetachRequestUeTerminated`. The tree of each has only its own
  members, where it had `ue-detach-kind` and `network-detach-kind` for the same bits.
- The text of a message ends with the IEs that a receiver ignores, by their IEI:
  `ignored: [0x5f repeated, 0x04 unknown]`. A list of more than four has the first three and
  the number of the others.

### Fixed

- An optional IE that is added to a received message is read by its receiver. A message
  keeps the IEs that `decode()` ignored, and `encode()` could write the new IE after a
  malformed IE of the same place or of a later one, or after an IE cut short at the end of
  the message: a receiver ignores it there, or takes it for a part of the other IE. It now
  comes before them. A message that nothing changed still encodes to the octets that it was
  decoded from.
- An IE that is taken out of a received message is gone from it. A message keeps a
  repetition of an IE, and `encode()` wrote it without the first one: a receiver read the
  repetition in its place. `encode()`, `encoded_len()`, `validate()` and the trees now
  leave it out, as they do an IE that was out of sequence with one that the message no
  longer has.
- `answer_to_refused()` gives cause #97 for a protected message whose type is not defined in
  the direction that it came in (TS 24.501 and TS 24.301 §7.4), as `answer_to()` does for a
  plain one. It gave no answer to the `Error::AuthenticMessageRefused` that `unprotect()`
  returns for it.
- `protect()` and `unprotect()` tell the direction of a message by `is_defined_in()` of its
  type, which `answer_to()` reads: the two can no longer differ.
- `rules()` of the QoS rules gives the rules that `parse_rules()` gives without an error. It
  read the octets by itself, and gave rules that a UE refuses: one to create without its
  precedence and QFI, or one with two packet filters of the same identifier. Use
  `parse_rules()` to see such a rule, with its error.
- `validate()` reports a PDU session identity of an UL or DL NAS TRANSPORT that is not from 1
  to 15: 0 is no identity, and 16 to 255 are reserved (TS 24.007 §11.2.3.1b).
  `is_well_formed()` of `PduSessionIdentity2` tells it.
- `validate()` reports an IE that a message has under an IEI of an earlier version of the
  specification, which a receiver reads and a sender does not send: IEI 3B for the forbidden
  TAIs of a REGISTRATION REJECT, whose IEI is 1D. `encode()` writes the IEI that the message
  was received with.

### Migration from 0.8

| 0.8 | 0.9 |
|-----|-----|
| `let message = Message::decode(&octets)?;`, kept after `octets` | `OwnedMessage::decode_owned(&octets)?`, or `Message::decode(&octets)?.into_owned()` |
| `Message::decode(&hex::decode(text)?)?`, the buffer a temporary | `let octets = hex::decode(text)?;` then `Message::decode(&octets)?` |
| a field or a return of type `Message`, `RegistrationRequest`, `Dnn` | `OwnedMessage`, `OwnedRegistrationRequest`, `OwnedDnn`, or `Message<'a>` of octets `&'a [u8]` |
| `async fn f(request: &RegistrationRequest)` | `async fn f(request: &RegistrationRequest<'_>)`: the lifetime is written in an `async fn` and in an `impl`, and may be left out in another function |
| `Some(request.clone())` of a `Box<RegistrationRequest>`, kept | `use oxirush_nas::IntoOwned;` then `Some(request.clone().into_owned())`, a `Box<OwnedRegistrationRequest>`; without the trait, `into_owned()` is that of the message, which leaves its box |
| `Message::Opaque(octets)` of a `Vec<u8>`, `EmmTransport { data_container: Some(octets), .. }` | `Message::Opaque(octets.into())`, `Some(octets.into())`; `into_vec()` gives the `Vec<u8>` back |
| `Octets::new()` | `Octets::EMPTY`, or `Octets::default()` |
| `impl X { .. }`, `impl Trait for X` of a type that holds octets | `impl X<'_> { .. }`, `impl Trait for X<'_>` |
| `fn f<T: Decode>(octets: &[u8]) -> T` | `fn f<'a, T: Decode<'a>>(octets: &'a [u8]) -> T` |
| `impl Decode for X { fn decode_from(buffer: &mut &[u8]) }` | `impl<'a> Decode<'a> for X { fn decode_from_with<'i, M: MakeOctets<'i, 'a>>(buffer: &mut &'i [u8]) }`, the octets made by `M::octets(slice)` |
| `X::new(&slice)`, kept after `slice` | `X::new(slice.to_vec())`, or `X::new(&slice).into_owned()` |
| `context.unprotect(&octets, direction)?.message`, a `Message` | an `OwnedMessage` |
| a part of a received message, kept: `request.dnn.clone()` | `request.dnn.clone().map(Dnn::into_owned)`: the clone copies no octets |
| `context.unprotect_raw(&octets, direction)?.plain` | `context.unprotect_raw(&octets, direction)?.message` |
| `DetachType::from_ue_detach_kind(kind, switch_off)`, `DetachType::from_network_detach_kind(kind)` | `UeDetachType::from_ue_detach_kind(kind, switch_off)`, `NetworkDetachType::from_network_detach_kind(kind)` |

## 0.8.0 - 2026-11-16

The fields of most IEs come from the tables of their figures, with the macros of
oxirush-utils 0.3: a value that the table does not name is kept as `Other`, a setter of
a field of several bits refuses a value that its bits cannot hold, and the getters
return what the IE has. The trees are five to fifteen times as fast. Many accessors are
renamed or change their types: the table at the end of the section has the migration.

### Added

- `cleartext_ies()` of `GmmMessageType`: the cleartext IEs of an initial NAS
  message of the type, by the names of its tree (TS 24.501 §4.4.6).
- `replayed_count()`: the NAS COUNT that a received message of a sequence
  number replays, the highest of the 256 below the receiver's next one that
  ends with it (TS 24.501 and TS 24.301 §4.4.3.2).
- `ies()` of each message type (`GmmMessageType`, `GsmMessageType`,
  `EmmMessageType`, `EsmMessageType`) gives the rows of the table of its
  message, `IeRow`: the name of each IE as the tree prints it, its IEI, whether
  it is mandatory, its length in the message, and what its value takes in the
  tree, as a `tree::Takes` of oxirush-utils: the names of a coded value, the
  seconds of a timer or `deactivated`, the entries of a list, the members of a
  value written by them, the tree of a carried message.
- `select_in()` of the 5GS and of the EPS `Message` selects in a tree of the
  message that the caller built already, as `select()` does in the one that
  it builds: several selections build the tree once.
- `set_nas_count()` of the 5GS and of the EPS `SecurityContext` sets the next
  COUNT of a direction and keeps the keys, where `restore_from_kamf()` and
  `restore_from_kasme()` derive them again.
- `protect_into()` of the 5GS and of the EPS `SecurityContext` appends the
  protected message to a buffer, which allocates nothing once a buffer that
  is used again is long enough: the message is encoded in its place and
  ciphered there. With AES, a REGISTRATION ACCEPT of 247 octets is protected
  in 420 ns, where `protect()` took 522 ns.
- A payload container of the type "multiple payloads" (TS 24.501
  §9.11.3.39) in a UL or DL NAS TRANSPORT has the tree of its `entries`,
  where it had its octets alone: the `payload-container-type` of each
  entry, its `optional-ies` where it has some, and its `contents`, which
  are the tree of its 5GSM message for an entry of N1 SM information and
  its `octets` otherwise. The tree writes the container, and an edit of
  the message of an entry edits that message. Octets that are no such
  container are shown by their octets.

### Changed

- Breaking: The member `n3-data` of the N1 UE network capability of EPS (TS 24.301
  §9.9.3.57), which was `n3-data-not-supported`, is the "N3 data" bit as its
  figure has it: `n3_data()` and `set_n3_data()` read and write it, and
  `n3_data_transfer_supported()`, its negation, goes.
- Breaking: The 5GS network feature support and the feature authorization indication
  come from their tables. The member `n3-data` of the 5GS network feature
  support and of the 5GMM capability, and `hpase` of the feature authorization
  indication, are the bit as its figure has it: `n3_data()` is true where the
  bit says "N3 data transfer not supported", and `hpase()` where it says "high
  priority access UEs are not exempt". The 5GMM capability's member was
  `n3-data-not-supported`; `n3_data_not_supported()`,
  `high_priority_access_not_exempt()` and
  `from_high_priority_access_not_exempt()` go, and `from_flags()` of both takes
  the bit. The two-bit fields of the 5GS network feature support are typed:
  `emc()`, `emf()` and `restrict_ec()` return their values, `_raw` their bits,
  where `emc_value()` and the others go.
- Breaking: The setter of a field of more than one bit that a table writes refuses a
  value that the bits of the field do not hold, and writes nothing: it returns
  `Result<&mut Self, OutOfRange>` ("Paging Time Window: 20 is more than 15, the
  most that its bits hold"). The setter of bits (`_raw`) writes those of the
  value that the field has, as before.
- The tree of a message holds the names of its members and of the variants
  of its values without copying them, with oxirush-utils 0.3.
- Breaking: The EMM and ESM causes come from their tables: `cause()` returns the value
  of the octet, not an `Option` (`name()` says whether the table names it).
- Breaking: The extended DRX parameters come from their table:
  `set_paging_time_window()` and `set_edrx_value()` return `&mut Self` and
  write the four bits of their value, where they refused a value over 15.
- Breaking: Thirty IEs of one coded value (the 5GMM and 5GSM causes, the service,
  PDU session, SSC mode, access, payload container, request, attach, update
  and PDN types, the DRX values and the others) come from tables. Their getters
  return the value as the IE has it, not an `Option` (`name()` says whether the
  table names it, `effective()` reads it as a receiver does); the `_strict`
  getters go; setters keep the bits that they do not write.
- Breaking: The EPS additional update type, voice domain preference and UE's usage
  setting, T3412 extended value, DRX parameter, UE radio capability ID request
  and the truncated 5G-S-TMSI configuration come from tables. Their getters
  return the field as the IE has it, not an `Option`, and a reserved value is
  shown in a tree by its number.
- Twenty-eight indications of one to four flags of TS 24.501 and TS 24.301
  (MICO indication, network slicing indication, priority indicator, extended
  EMM cause, and the others) come from tables: each flag has a setter that
  returns `&mut Self`, and each type `spare_bits_are_zero()`. A tree that edits
  one of them keeps the bits that it does not write.
- Breaking: The 5GS de-registration type, registration result, update type and control
  plane service type, and the EPS update type, control plane service type and
  detach type come from the tables of their figures. `result()`,
  `result_raw()` and `set_result()` replace the `result_value` accessors;
  `DeRegistrationType::access_type()` is the `DeregistrationAccessType`
  (`deregistration_access_type()` goes); `active()` and `switch_off()` replace
  `is_active()` and `is_switch_off()`; the `_strict` getters go; getters of
  coded fields return the value as the IE has it. A tree that writes a number
  too wide for its field is refused with the width of the field.
- Breaking: The 5GSM capability, the EPS network feature support and the N1 UE network
  capability come from the tables of their figures. `GsmCapability::atsss_st()`
  and `atsss_ll()` return the typed values (the bits are `atsss_st_raw()` and
  `atsss_ll_raw()`; the `_value` accessors go); `cs_lcs()` and `pnb_ciot()`
  return the value, not an `Option`; setters return `&mut Self` and keep the
  bits that they do not write.
- Thirteen IE types of flags alone (5GMM capability, UE status, the
  re-attempt indicators, non-3GPP NW provided policies, mobile station
  classmark 2, access technology utilization control, MS network capability,
  device properties, WLAN offload acceptability, network policy, MS network
  feature support, the EPS additional information requested) come from the
  tables of their figures: their setters return `&mut Self`, and each has
  `spare_bits_are_zero()`. `validate()` reports spare bits set in a 5GMM
  capability.
- Breaking: Every table of values (102, of TS 24.501, TS 24.301 and TS 24.008) is a
  table of `named_values!` of oxirush-utils, as `RegistrationTypeValue` is:
  `Other(u8)`, `from_value()`, `named()`, `value()`, `name()`, `tree_name()`
  and `effective()`. `TryFrom<u8>` never fails (`named()` reads a code
  strictly), `received()` goes (`from_value(code).effective()`),
  `description()` is `name()`, and `u8::from(value)` is the code of a value.
  The getters that returned an `Option` of the value as a receiver reads it
  return the value that the IE has (`downlink_unit()`, `uplink_unit()`,
  `unit_value()`, `mode()`, `session_type()`, `request_type()`,
  `result_value()`, `service_type()`, `pdn_type()`, `update_type()`).
  `PduSessionTypeValue::sbi_str()` returns an `Option`; an access type gives
  its `NasConnection` by `TryFrom`. `IpHdrCompAdditionalSetupType::Other` is
  `OtherProfile`. The trees do not change.
- Breaking: The accessors of the 5GS registration type (§9.11.3.7) come from the table
  of its figure, and so does its tree: `set_registration_type()` and
  `set_follow_on_request()` return `&mut Self`; `registration_type_raw()`,
  `set_registration_type_raw()` and `spare_bits_are_zero()` are new;
  `validate()` reports spare bits that are set; its tree takes a number up to
  7. The tree is decided from the masks of the fields, without writing the IE
  back.
- Breaking: `RegistrationTypeValue` is a table of `named_values!` of oxirush-utils:
  it has `Other(u8)` for a value that the table does not name, `from_value()`,
  `value()`, `name()` (the words of the table), `tree_name()` and
  `effective()`, the value as a network reads it. `received()` goes, and
  `TryFrom<u8>` is that of `From<u8>`, which never fails.
  `RegistrationType::registration_type()` returns the `RegistrationTypeValue`
  that the IE has, where it returned an `Option` of the value as a network
  reads it: `effective()` reads it so.
- `protect()` is written on `protect_into()`, and has one allocation and
  one copy of the message fewer: 476 ns for that REGISTRATION ACCEPT, three
  allocations where it had four.

- `to_tree()`, `from_tree()`, `with_tree()`, `select()` and `means_the_same()`
  of a 5GS and of an EPS message are five to fifteen times as fast, with a
  fifth of the allocations or fewer: for a REGISTRATION ACCEPT, to_tree
  18.6 to 2.8 us, from_tree 51.7 to 5.8 us and with_tree 77 to 5.0 us. A
  tree is made straight from the IEs of the message, and written into the
  message itself, without the readable form of the whole message or a view
  under the tree; whether an IE shows its value is decided on typed values.
  The trees, the messages that they write and the errors are the same, but
  for the message of a container: an edit of its tree edits it as
  `with_tree` edits a message.
- Two errors no longer name the view that a tree stood under: a tree
  without a `message-type` is refused with "a message is written from a tree
  whose `message-type` names it", and a tree that gives an EMM TRANSPORT
  another security header with "an EMM TRANSPORT has the security header type
  `security-header-for-the-emm-transport-message`, and a message under
  another one is written with `from_tree`".
- The examples of the README and of the documentation show what they give
  with `assert_eq!`, which the documentation tests check, and the package of
  `readme/`, which compared what each printed with the text under it, goes.

### Removed

- Breaking: the UE policy delivery service of TS 24.501 Annex D: its six messages,
  `UpdsEnvelope`, `UpdsMessage`, their IEs and their `validate()`, and
  `decode_as_ue_policy_message()` and `from_ue_policy_message()` of
  `PayloadContainer`. A payload container of the type "UE policy container"
  is its octets, which `Display` shows as such. The contents of the payload
  container types "event notification" and "multiple payloads" stay, named
  without `Upds`: `EventNotificationContainer`, `EventNotificationIndicator`,
  `EventNotificationIndicatorType`, `MultiplePayloadContainer` and
  `MultiplePayloadEntry`. The fuzz target `upds` goes with them.
- Breaking: the packets of the configuration protocols in the protocol
  configuration options: a unit of LCP, PAP, CHAP or IPCP (C021H, C023H, C223H, 8021H) is
  a `container` of its identifier and its octets in a tree, as any unit
  without a name: `{"container": {"identifier": 49187, "contents": "0101"}}`
  where a tree had `{"pap": "0101"}`. A tree that names `lcp`, `pap`, `chap`
  or `ipcp` is refused.
- Breaking: the aliases of the 5GS IEs kept for callers of earlier versions:
  `GsmCongestionReAttemptIndicator::from_abo(abo)`, which is
  `from_flags(abo, false)`; `GsmNetworkFeatureSupport::from_ept_s1(ept_s1)`,
  which is `from_flags(ept_s1, false)`; `QosFlowDescriptions::descriptions()`,
  which is `try_descriptions().unwrap_or_default()`; and the deprecated
  `is_active`, `active_sessions` and `from_sessions` of
  `PduSessionReactivationResult`, which are `reactivation_failed`,
  `failed_sessions` and `from_failed_sessions`.

### Fixed

- `validate()` of a DEREGISTRATION REQUEST no longer reports the access type
  11 of its de-registration type (§9.11.3.20), 3GPP access and non-3GPP
  access, as invalid.
- `validate()` of a 5GS message says once each of the lengths of the ABBA,
  RAND, AUTN, AUTS, the UE security capability, the replayed one and the
  session AMBR, which the message structs said a second time in words of
  their own ("ABBA must be at least 2 bytes"). The `validate()` of a 5GS
  message struct starts from the rules of the IEs of its fields, as an EPS
  one does, so the struct alone has those findings too.
- `validate()` says the length of an IE once. A value that the clause of
  its IE finds too short or too long had a second finding from the table of
  its message, the same range with the octets of the IEI and of the length:
  the table says the length only of an IE that its clause has not faulted.
- No finding prints `usize::MAX` for a length without an upper limit: "a
  value of at least 2 octets" and "message-table length is under 3", where
  the two read "2 to 18446744073709551615 octets" and
  "outside 3..=18446744073709551615".

### Migration from 0.7

| 0.7 | 0.8 |
|-----|-----|
| `ie.set_field(value)` of a field of several bits, `RegistrationType::set_registration_type(value)` | `ie.set_field(value)?`: it returns `Result<&mut Self, OutOfRange>` |
| `set_paging_time_window(value)?`, `set_edrx_value(value)?` | `set_paging_time_window(value)`, `set_edrx_value(value)`: they write the four bits of the value |
| `if let Some(value) = ie.field()` of a coded value, `field_strict()` | `ie.field()`, the value that the IE has; `.effective()` reads it as a receiver does, `.name()` says whether the table names it |
| `EmmCause::cause()`, `EsmCause::cause()` giving an `Option` | `cause()`, the value of the octet |
| `Value::try_from(code)?`, `Value::received(code)` | `Value::named(code)` reads a code strictly, `Value::from_value(code).effective()` as a receiver does |
| `value.description()` | `value.name()` |
| `RegistrationType::registration_type()` read as a network reads it | `registration_type().effective()` |
| `result_value()`, `set_result_value()` | `result()`, `result_raw()`, `set_result()` |
| `DeRegistrationType::deregistration_access_type()` | `access_type()` |
| `is_active()`, `is_switch_off()` of a de-registration or detach type | `active()`, `switch_off()` |
| `emc_value()`, `emf_value()`, `restrict_ec_value()` | `emc()`, `emf()`, `restrict_ec()`, and `_raw()` for the bits |
| `atsss_st_value()`, `atsss_ll_value()` | `atsss_st()`, `atsss_ll()`, and `_raw()` for the bits |
| `n3_data_transfer_supported()` of the EPS N1 UE network capability | `!n3_data()` |
| `n3_data_not_supported()` of the 5GMM capability, `high_priority_access_not_exempt()` | `n3_data()`, `hpase()` |
| `PduSessionTypeValue::sbi_str()` giving a `&str` | `sbi_str()`, an `Option<&str>` |
| `IpHdrCompAdditionalSetupType::Other` | `IpHdrCompAdditionalSetupType::OtherProfile` |
| `UpdsEnvelope`, `UpdsMessage`, `decode_as_ue_policy_message()` | the octets of the payload container |
| `UpdsMultiplePayloadContainer`, `UpdsEventNotification*` | `MultiplePayloadContainer`, `MultiplePayloadEntry`, `EventNotification*` |
| `{"pap": "0101"}` in the tree of the protocol configuration options | `{"container": {"identifier": 49187, "contents": "0101"}}` |
| `GsmCongestionReAttemptIndicator::from_abo(abo)`, `GsmNetworkFeatureSupport::from_ept_s1(ept_s1)` | `from_flags(abo, false)`, `from_flags(ept_s1, false)` |
| `QosFlowDescriptions::descriptions()` | `try_descriptions().unwrap_or_default()` |
| `PduSessionReactivationResult::is_active`, `active_sessions`, `from_sessions` | `reactivation_failed`, `failed_sessions`, `from_failed_sessions` |

## 0.7.1 - 2026-11-09

### Added

- `plain` of a 5GS and of an EPS `Verified`: the plain octets that its
  message was read from, deciphered, which `unprotect_raw` gives as its
  message. A receiver that decodes a message with `unprotect` has its octets
  too, from the one NAS COUNT that the message takes.

## 0.7.0 - 2026-11-09

A path is the names of the tree joined: `value` after the name of an IE is
refused, with the path to write, and `octets` after it is the octets of the IE,
which `select()` of a message gives. It is not source compatible with 0.6.0:
`ie_octets()` is `select()`, and the table below has the paths.

### Added

- `innermost()` of a 5GS and of an EPS `Message`: the message inside its
  security envelopes, the plain message of an integrity protected one and
  the ciphertext of a ciphered one.
- `select()` of a 5GS and of an EPS `Message`: the values at a path of its
  tree, and the octets of each IE as the message has them, which `octets`
  after the name of the IE selects in hexadecimal, `/nas/5g-guti/octets`,
  also where the tree has the value of the IE.
- The intra N1 mode and the S1 mode to N1 mode NAS transparent containers
  (TS 24.501 §9.11.2.6 and §9.11.2.9), the NASC of an NGAP HANDOVER REQUEST,
  have a tree of their fields, which had their octets alone:
  `message-authentication-code`, `selected-nas-security-algorithms` and
  `ngksi` as a SECURITY MODE COMMAND names them, and `k-amf-change-flag` and
  `sequence-number`, or `ncc`. One with a spare bit set, or of another
  length, is shown by its octets.
- One IE alone as a tree, as an NGAP or S1AP IE carries the value of a NAS
  IE: `to_tree()` of an IE type, which is a `tree::Tree`, is the tree that a
  message shows of the IE, and `tree::from_value` writes the IE back from it
  or from `{"octets": "…"}` (`paths`, "One IE alone"). A container of a
  message alone, its serde form, and the `Display` of an EPS NAS message
  container in a message, are the tree of the message, as the tree of a
  message has it: they were a form of their own, with the fields that a tree
  leaves out, or the octets.

### Changed

- A path is the names of the tree joined: after the name of an IE or of a
  field of the header, the next name is a member of its value. `value` there,
  which no tree has, is refused by `select`, `set`, `remove` and `insert` of
  `paths`, and by `select()` of a message, with the path that the names of the
  tree write, without it and without each such `value` after another IE:
  ``a path is the tree's names joined: write `/nas/5g-guti/guti/tmsi`, at
  /nas/5g-guti/value/guti/tmsi``. It was refused as a member that the value
  has not, and selected nothing where the message does not have the IE.
- `octets` after the name of an IE is its octets: `set` writes the IE by them,
  in the place of its value, and adds an optional IE so; it added `octets`
  beside the members of the value, which `with_tree()` refused. A path that
  selects the octets of an IE that the tree has by its value is refused, with
  why: the message has them, and its `select()` gives them.
- oxirush-utils 0.2.2, whose `Next::index` says where a segment is in the path,
  for the path that the refusal of `value` writes.

### Removed

- `ie_octets()` of a message, which is `select()` with `octets` after the name
  of the IE: `message.ie_octets("/nas/5g-guti")` gives `Some(octets)`, and
  `message.select("/nas/5g-guti/octets")` gives them in hexadecimal.

### Fixed

- The message of the ESM message container of an ATTACH REQUEST in the EPS
  NAS message container of a 5GS message is its tree, as in the ATTACH
  REQUEST alone: it had its octets, and a tree that wrote it was refused as
  no 5GS message.

### Migration from 0.6

| 0.6 | 0.7 |
|-----|-----|
| `paths::select(&tree, "/nas/5g-guti/value/guti")`, refused | `paths::select(&tree, "/nas/5g-guti/guti")` |
| `message.ie_octets("/nas/5g-guti")?`, `Some(vec![0xf2, ..])` | `message.select("/nas/5g-guti/octets")?`, `[tree!("f2..")]` |
| `tree["5g-guti"] = tree!({"octets": "f2.."})` | the same, or `paths::set(&mut tree, "/nas/5g-guti/octets", tree!("f2.."))` |

## 0.6.0 - 2026-11-08

A lighter crate: each item has one path and one name, a message has one
JSON form, its tree, and each thing is written once. It is not source
compatible with 0.5.0; the table below has the changes that a caller makes.

### Changed

- oxirush-utils 0.2 and oxirush-security 0.4. The algorithms of a security
  context and of the IEs are `identity::Algorithm` (`Null`, `Snow3g`, `Aes`,
  `Zuc`), and a SUCI is `identity::Suci`.
- Each item has one path. The submodules of `nas_5gs` and `nas_eps` are
  private and their items are `nas_5gs::X` and `nas_eps::X`; what both
  systems share is at the root (`Error`, `Decode`, `Encode`, `Direction`,
  `Validate`, `DecodeOptions`...); the identities are in `identity` alone.
- A type is named by its specification, without the prefix `Nas` and the
  spelling `FG`: `nas_5gs::RegistrationRequest`, `nas_5gs::MobileIdentity`,
  `GmmCause`, `nas_5gs::Message`, `Error`. An enum of values whose name its IE
  has takes `Value`: `GmmCauseValue`, `RegistrationTypeValue`.
- An enum of codes reads with `TryFrom<u8>` (`Err` with the code) and as a
  receiver with `received()`, and writes with `u8::from`; a message type is
  `From<u8>`, with `Unknown(code)`.
- The feature `serde` is `tree`, and takes `std`; the codec, `validate()` and
  the security contexts stay `no_std`.
- A message has one JSON form, its tree. `with_tree()` writes the message
  that an edited tree says and keeps the octets of every IE that it leaves
  as it was; the module `paths` reads and edits a tree by path, without
  `/value`; `ie_octets()` gives the octets that an IE came with;
  `names()` of a message type lists the members of its tree.
- The names of a tree are printed when the crate is compiled. A name is read
  as itself, written alike, or by its letters and digits; a name spelt as
  the identifier of the source is not (`fgs_mobile_identity`).
- An IE is changed by its setters (`set_x()`); a message keeps its builders.
- A 5GS security context has one method of each kind, which takes the
  `NasConnection` of its access: `protect`, `protect_initial`,
  `protect_opaque_payload`, `unprotect`, `unprotect_raw`.
- A message is decoded with `decode()`, `decode_with(octets, options)` or
  `decode_lenient(octets, options)`, in both systems; the direction that
  tells the two EPS DETACH REQUESTs apart is one of the `DecodeOptions`.
- `Display` of a message is written from its table: its name, then each IE
  that it has, by the name of its tree and as its type shows it, or else as
  its tree on one line (its octets without the feature `tree`). An IE that
  holds a key shows its length alone, the key of an AUN3 device too, whose
  `Debug` now hides it as well.
- `Error` writes its own text; `thiserror` is no dependency, and `hex` one of
  the tests alone. `validate()` takes the rules of each IE type from one table.
- The README blocks are checked by the package of `readme/`.

### Added

- The NAS transparent containers of a handover between 5GS and EPS (TS
  24.501 §4.4.2.2, §4.4.2.4) on the 5GS security context:
  `n1_to_s1_container`, `verify_n1_to_s1_container`, `s1_to_n1_container`
  and `verify_s1_to_n1_container`.
- The names of the units of the protocol configuration options that carry a
  PDU session in a PDN connection (TS 24.008 Table 10.5.154): `pdu-session-id`,
  `5gsm-cause`, `s-nssai`, `qos-rules`, `session-ambr` and
  `qos-flow-descriptions`.
- A replay window: `set_replay_window(size)` lets a security context take a
  message whose NAS COUNT is below the highest that it accepted, once (TS
  24.501 and TS 24.301 §4.4.3.1), up to `MAX_REPLAY_WINDOW` (64).
- `validate()` reports an unknown IE whose octets are not one IE of the
  format of its IEI (TS 24.007 §11.2.4), and holds the MS identity of an
  ATTACH ACCEPT and a TRACKING AREA UPDATE ACCEPT to a TMSI or the IMSI.
- Ten fuzz targets, which CI runs for a minute each at each commit.

### Fixed

- The N3 data flag of the 5GMM capability is `n3_data_not_supported` as
  sent, and `n3_data()` is the capability (TS 24.501 §9.11.3.1).
- Payload container type 8 prints as `ciot`, not `cio-t`.
- A CONTROL PLANE SERVICE REQUEST is read with an ESM message container of
  no octet to two (TS 24.301 §7.5.2).
- `ServiceAreaList::from_entries` refuses a first TAC that would overflow;
  `RemoteUeContextList::from_contexts` writes the HPLMN ID that Table
  9.11.4.29.2 asks for; `ServiceLevelAaContainer::from_parameters` writes the
  length of a parameter as its IEI has it.
- A packet filter of a QoS rule decodes a component after (S)RTP multiplexed
  media identification information; `from_rules` refuses the components
  that Table 9.11.4.13.1 does not allow with an ethertype, and an RTP SDES
  header extension id that is said to be there and is not.
- The SOR transparent container reads its PLMN list, SOR-CMCI rules and
  SOR-SNPN-SI-LS entries with the lengths of TS 24.501 §9.11.3.51.
- 5GMM cause #10 is "Implicitly de-registered".

### Migration from 0.5

| 0.5 | 0.6 |
|-----|-----|
| `oxirush_nas::nas_5gs::ie::X`, `messages::X`, `types::X`, `common::X` | `oxirush_nas::nas_5gs::X`, `oxirush_nas::X` |
| `nas_5gs::Guti`, `STmsi`, `Tai`, `oxirush_nas::Plmn` | `identity::Guti5g`, `STmsi5g`, `Tai5gs`, `identity::Plmn` |
| `NasRegistrationRequest`, `NasFGsMobileIdentity`, `NasFGmmCause` | `RegistrationRequest`, `nas_5gs::MobileIdentity`, `GmmCause` |
| `Nas5gsMessage`, `NasEpsMessage`, `NasError` | `nas_5gs::Message`, `nas_eps::Message`, `Error` |
| `GmmCause` (the enum), `RegistrationType` (the enum) | `GmmCauseValue`, `RegistrationTypeValue` |
| `CipheringAlgorithm::NEA2`, `IntegrityAlgorithm::EIA2` | `identity::Algorithm::Aes` |
| `X::from_u8(c)`, `from_u8_strict(c)`; `x.as_u8()` | `X::try_from(c)`, or `X::received(c)` as a receiver; `u8::from(x)` |
| `features = ["serde"]` | `features = ["tree"]` |
| `to_view()`, `with_view(view)`, `from_view(view)` | `to_tree()`, `with_tree(tree)`, `from_tree(tree)` |
| `view::select(&view, "/nas/5g-guti/value/guti")`, `set`, `insert` | `paths::select(&tree, "/nas/5g-guti/guti")`, `set`, `insert` |
| `view::select(&view, "/nas/5g-guti/octets")` | `message.ie_octets("/nas/5g-guti")` |
| `kind.view_names()` | `kind.names()` |
| `ie.with_x(v)` on an IE | `let mut ie = ..; ie.set_x(v);` |
| `cause.cause_raw()` | `cause.value` |
| `ctx.protect(&m, sht, dir)`, `protect_for_access(.., conn)` | `ctx.protect(&m, sht, dir, NasConnection::ThreeGpp)` |
| `ctx.unprotect(data, dir)`, `unprotect_raw`, `protect_initial(&m)` | the same with the `NasConnection` last |
| `ctx.protect_bytes(octets, sht, dir)` | `ctx.protect(&Message::decode(&octets)?, sht, dir, ..)` |
| `nas_eps::Message::decode_with_direction(octets, dir)` | `decode_with(octets, DecodeOptions::STRICT.with_direction(dir))` |
| `decode_lenient(octets)` | `decode_lenient(octets, DecodeOptions::STRICT)` |
| `5GMM RegistrationReject (cause=#22 (Congestion), T3346=10 min)` | `5GMM RegistrationReject (5gmm-cause: #22 (Congestion), t3346-value: 10 min)`: every IE, by the name of its tree |

## 0.5.0 - 2026-10-24

The receivers closer to TS 24.501 and TS 24.301 V19.8.0: each IE of a
message has `set_<ie>` and `with_<ie>`, and its field is public; a message
is read leniently with `decode_lenient`, answered by `answer_to` (clause 7),
and checked by `validate()` against the rules of a sender and of a receiver;
the views and trees of the messages, with paths; the security contexts of
both systems, with the keys of oxirush-security, the NAS COUNTs and the
initial NAS messages (TS 24.501 §4.4.6); the IEs of TS 24.501 V19 and V20 by
type, with their values. It was not source compatible with 0.4.0.

## 0.4.0 - 2026-09-27

The EPS NAS codec (TS 24.301), and the IEs that 5GS and EPS share in one
type. It was not source compatible with 0.2.0.
