# Contributing to oxirush-nas

## Tests

```sh
cargo test --all-features
cargo test --no-default-features --features security
cargo test --release --features security --test key_wiping
```

`key_wiping` searches the memory of its own process for the keys of a
dropped security context, in an optimized build. `examples/` has six
programs, each for 5GS and for EPS, such as
`cargo run --example decode_message_nas_5gs`.

## free5GC beside the crate

`src/free5gc_tests.rs` writes what the crate reads of each 5GS message of a
corpus, the program of `tests/free5gc/` writes what the NAS library of free5GC
reads of the same octets, and `tests/free5gc/compare.py` compares the two:
whether each reads the message, the message type, and the value of each IE, the
mandatory IEs by their order and the optional ones by their IEI. The library is
github.com/free5gc/nas v1.3.0, that of the AMF of free5GC v4.3.0, which
`tests/free5gc/go.mod` pins; it has no EPS. Each difference is a row of
`tests/free5gc/known.tsv`, with its clause and whether it is free5GC's, both's,
or a part of TS 24.501 that free5GC does not implement; one without a row fails
the test. A panic of the library is caught, and counted as a refusal. The
workflow `free5gc` runs it each week on the messages of the comparison with
Wireshark and the corpora of the fuzz targets decode_5gs and tree_5gs:

```sh
python3 -I tests/wireshark/extract.py --tsv auto tests/wireshark/corpus.tsv \
    --tsv 5gs tests/fixtures/nas-5gs.tsv --raw 5gs fuzz/corpus/decode_5gs --output /tmp/messages.tsv
NAS_FREE5GC_CORPUS=/tmp/messages.tsv NAS_FREE5GC_OUTPUT=/tmp/free5gc \
    cargo test --release --features tree --lib free5gc -- --ignored
```

On 23227 messages here, the fixtures and the corpora of 15 minutes of fuzzing,
59 of them ciphered, the 42 rows of `known.tsv` explain every difference. Those
of free5GC: it refuses a message for an IEI that it does not know and that is
not "comprehension required" (§7.6.1), and for an optional IE that it finds
incorrect (§7.7.1); it reads the maximum number of supported packet filters from
three bits of one octet (§9.11.4.9); and it writes back a list of TAIs with a
PLMN before each TAC, and an IMEI that ends in 0 as one of 14 digits. The others
are IEs and messages of TS 24.501 V19.8.0 that free5GC v1.3.0 has not
implemented, spare bits that it writes as zero, and messages that the crate
refuses by the clause.

## Fuzzing

```sh
./fuzz/seed.sh
cargo +nightly fuzz run decode_5gs -- -max_total_time=60 -max_len=512 -dict=fuzz/nas-5gs.dict
```

`fuzz/` has fourteen [cargo-fuzz](https://crates.io/crates/cargo-fuzz) targets,
seven for each system: they decode, edit and build messages, take any path of
their trees, and protect them, and they compare `decode_owned` with `decode`
then `into_owned`. `seed.sh` writes their seeds from the
fixtures and the lab captures. CI runs each for a minute at a push, an hour
each day but Tuesday and Sunday, and four hours on Tuesday.

## Benchmarks

[`benches/README.md`](benches/README.md) has the figures and the commands.

## Pull requests

A pull request comes with a test for what it changes. Sign off your commits
(`git commit -s`): by contributing you agree to the [Developer Certificate
of Origin](https://developercertificate.org/). [SECURITY.md](SECURITY.md)
says how to report a vulnerability.
