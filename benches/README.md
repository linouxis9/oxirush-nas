# Benchmarks of oxirush-nas

## Run them

```sh
cd benches
cargo bench --bench codec                          # times, with criterion
cargo bench --bench allocations                    # allocations of one call
cargo bench --bench heap -- decode/5gs-fixtures    # where they are made
cargo bench --features security --bench codec -- protect
```

Pass an operation or input name to select benchmarks.

```sh
cargo bench --bench codec -- decode/5gs-fixtures
cargo bench --bench codec -- select-octets
cargo bench --bench codec -- delete-t3346-encode
cargo bench --bench codec -- 5gs-eap
```

`select-octets` reads a payload from 64- and 1,500-octet messages in each system.
`delete-t3346-encode` removes a repeated timer and encodes the result, preserving an
unrelated IE. Path parsing and cloning take place before timing.

`measure` runs one operation on one input, to compare two builds in turns:

```sh
cargo build --release
taskset -c 1 target/release/measure decode registration-request 1000000
```

## Compared with other implementations

Version 0.8 of this crate, commit 626037a, on 2026-11-15:

| Operation | | ns | Lowest and highest | Cycles | Instructions | Allocations | Octets allocated | Peak memory | Against this crate |
|---|---|---|---|---|---|---|---|---|---|
| decode, 5GS, 87 messages | oxirush-nas | 224.6 | 220.1 to 232.5 | 635 | 1,119 | 1.2 | 254 | 3.8 MiB |  |
| | free5GC nas v1.2.3 | 864.1 | 856 to 913.5 | 2,449 | 5,862 | 16.36 | 412 | 9.9 MiB | 3.9× slower |
| | Open5GS v2.8.0 | 3,032 | 3,017 to 3,400 | 8,680 | 25,746 | 0 | 0 | 5.8 MiB | 14× slower |
| | packet-dissector 0.6.1 | 247.4 | 237.8 to 264.7 | 730 | 1,497 | 0 | 0 | 3.0 MiB | 1.1× slower |
| | pycrate 0.8.1 | 593,425 | 582,432 to 612,816 | 1,702,105 | 2,737,596 |  |  | 51.9 MiB | 2,600× slower |
| decode, EPS, 95 messages | oxirush-nas | 196.1 | 193.2 to 200.2 | 563 | 904 | 1.06 | 195 | 3.7 MiB |  |
| | Open5GS v2.8.0 | 1,952 | 1,931 to 2,067 | 5,570 | 16,518 | 0 | 0 | 5.8 MiB | 10× slower |
| | packet-dissector 0.6.1 | 186.2 | 182.8 to 204.7 | 542 | 1,174 | 0 | 0 | 3.0 MiB | about the same |
| | pycrate 0.8.1 | 388,264 | 382,271 to 437,564 | 1,105,962 | 1,812,202 |  |  | 49.6 MiB | 2,000× slower |
| encode, 5GS, 72 messages | oxirush-nas | 75.5 | 74.6 to 77.9 | 214 | 464 | 1.01 | 66 | 3.9 MiB |  |
| | free5GC nas v1.2.3 | 337.4 | 335.1 to 347.3 | 951 | 2,344 | 7.83 | 120 | 9.9 MiB | 4.5× slower |
| | Open5GS v2.8.0 | 3,353 | 3,300 to 3,458 | 9,547 | 19,956 | 1 | 32,960 | 5.4 MiB | 44× slower |
| | pycrate 0.8.1 | 49,388 | 47,893 to 51,445 | 140,657 | 301,440 |  |  | 35.5 MiB | 650× slower |
| encode, EPS, 82 messages | oxirush-nas | 74.5 | 73.2 to 77.2 | 214 | 466 | 1 | 64 | 3.7 MiB |  |
| | Open5GS v2.8.0 | 3,245 | 3,184 to 3,287 | 9,420 | 19,304 | 1 | 32,960 | 5.4 MiB | 44× slower |
| | pycrate 0.8.1 | 44,920 | 43,943 to 45,943 | 126,391 | 274,514 |  |  | 35.3 MiB | 600× slower |

- All implementations run on the same messages: those that each of them decodes. For encoding, these
  are the messages that each of them encodes to the same octets.
- Cycles and instructions are per message, from `perf stat` in user mode. The peak memory is that of
  the whole program.
- "About the same" means that the medians differ by 10 % at most, or that the ranges overlap.
- packet-dissector only decodes. Open5GS decodes from a packet buffer that is made for each message.
  Python does not count allocations.

To run every row on core 3:

```sh
benches/compare/compare.sh 3
```

The script downloads each implementation in a fixed version, and builds the NAS libraries of Open5GS.
`ROUNDS` sets the number of rounds. If `perf` needs root, set `PERF="sudo -n perf"`.

## This crate alone

Version 0.8, commit 626037a, on 2026-11-15. A message of the 5G fixtures, which has 19 octets on
average:

| Operation | Time |
|-----------|------|
| `decode` | 235 ns |
| `encode` | 97 ns |
| `validate` | 616 ns |
| `to_tree` | 5.1 µs |
| `from_tree` | 9.9 µs |
| `with_tree` | 7.3 µs |
| `protect` (128-NIA2, 128-NEA2) | 589 ns |
| `unprotect` (128-NIA2, 128-NEA2) | 817 ns |

These times are not those of the comparison above, which leaves out some messages.

## With and without copies

Version 0.8 copied the octets of the IEs. Version 0.9 borrows them. These are the times of a DL NAS
TRANSPORT of 1,500 octets, on 2026-12-21:

| Version | `decode` | Allocations | Octets allocated |
|---|---|---|---|
| With copies, as in 0.8 | 198 ns | 2 | 1,646 |
| Without copies, as in 0.9 | 104 ns | 1 | 152 |

`OwnedMessage::decode_owned` still copies the octets, in 172 ns.

## Instructions

These are the instructions of one call in version 0.9, compared with version 0.8.0:

| Operation | Fewer instructions |
|---|---|
| `decode` | 18 to 37 % |
| `encode` | 18 to 67 % |
| `validate` | 57 to 85 % |
| `from_tree` | 8 to 37 % |

They were counted one by one, in release builds for x86-64 with Rust 1.100, on 13 messages:

- 5G: REGISTRATION REQUEST with a SUCI and one with a 5G-GUTI, REGISTRATION ACCEPT and COMPLETE,
  AUTHENTICATION REQUEST and RESPONSE, SECURITY MODE COMMAND, SERVICE ACCEPT, 5GMM STATUS, UL and
  DL NAS TRANSPORT.
- 4G: ATTACH REQUEST and ATTACH ACCEPT.

## How they were measured

- One core of an Intel Xeon E5-2680 v4 (2.4 GHz), in a KVM guest with Linux 7.0.
- Rust 1.100, Go 1.27.4, Python 3.14 and GCC 15.2.
- Each time is the median of ten runs. The implementations or builds ran in turns.
- The runs of one row differ by up to 15 %. A new build of the same code can also change a time by
  15 %, so ignore smaller differences.

## Profile a benchmark

```sh
cd benches
cargo bench --bench codec -- --profile-time 10 decode/5gs-fixtures
go tool pprof -top target/criterion/decode/5gs-fixtures/profile/profile.pb
```

Set `PROFILE=flamegraph` to write `flamegraph.svg` instead.
