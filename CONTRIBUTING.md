# Contributing to oxirush-nas

## Pull requests

Add a test for what you change. Sign off your commits with `git commit -s`: this
means that you agree to the
[Developer Certificate of Origin](https://developercertificate.org/).

## Tests

```sh
cargo test --all-features
cargo test --no-default-features --features security
cargo test --release --features security --test key_wiping
```

`key_wiping` searches the memory of its process for the keys of a dropped
`SecurityContext`. It needs an optimized build.

| File | Tests |
|------|-------|
| `tests/encoded_messages.rs` | A message of every type |
| `tests/captured.rs` | 170 messages that Open5GS, free5GC and PacketRusher sent |
| `tests/clauses.rs`, `tests/eps_ies.rs` | The values of the IEs, against the clauses |
| `tests/checks.rs` | `validate()`, and the IEs that a receiver ignores |
| `tests/edited.rs` | Received messages that are changed and encoded again |
| `tests/trees.rs` | The JSON tree of each fixture |
| `tests/depth.rs` | Containers inside each other, on a small stack |
| `tests/secrets.rs`, `tests/keys.rs` | No password and no key in `Debug`, `Display` and the errors |

The messages are in `tests/fixtures/`.

## Comparison with Wireshark

```sh
cargo test --features tree wireshark
```

The test compares each field with what `tshark` reads. It is skipped if `tshark` or
Python 3 is missing. `tests/wireshark/known.tsv` explains each known difference, and any
other fails the test. CI runs it every day with tshark 4.6.4.

## Comparison with free5GC

```sh
cargo test --release --features tree --lib free5gc -- --ignored
```

The test compares each IE with what the NAS library of free5GC reads, in the version
that `tests/free5gc/go.mod` names. It needs `go` and `python3`. free5GC has no 4G
messages. `tests/free5gc/known.tsv` explains each known difference. CI runs it every
week.

`tests/wireshark/extract.py` makes a larger corpus for both tests, such as one from
fuzzing:

```sh
python3 -I tests/wireshark/extract.py --tsv auto tests/wireshark/corpus.tsv \
    --raw 5gs fuzz/corpus/decode_5gs --output target/messages.tsv
NAS_FREE5GC_CORPUS=$PWD/target/messages.tsv \
    cargo test --release --features tree --lib free5gc -- --ignored
```

## Fuzzing

```sh
./fuzz/seed.sh
cargo +nightly fuzz run decode_5gs -- -max_total_time=60 -max_len=512 -dict=fuzz/nas-5gs.dict
```

`seed.sh` writes the first inputs from the fixtures. Each target exists for `5gs` and
`eps`:

| Target | Tests |
|--------|-------|
| `decode_5gs` | Decoding, and encoding to the same octets |
| `owned_5gs` | `decode_owned`, against `decode` and `into_owned` |
| `tree_5gs` | The tree of a decoded message, and a message with one IE changed |
| `edit_5gs` | Edits of the tree of a fixture |
| `build_5gs` | Messages that are written from a tree |
| `paths_5gs` | Paths in the tree of a fixture |
| `security_5gs` | Protected messages that are repeated, reordered, changed or cut short |

CI runs each target for a minute on every push, and for longer on most days.

## Types that can grow

A struct or an enum is `#[non_exhaustive]` if a later release of the specification can add to
it. Examples are an entry of a list, and an octet of flags with spare bits. Its `new(..)` takes
the members of today. A new member gets a default there, so adding one is not a breaking change.

A type is not `#[non_exhaustive]` if its clause leaves no room for more. Examples are the header
of a message, and an identifier with its contents.

## Benchmarks

See [`benches/README.md`](benches/README.md).
