# Benchmarks of oxirush-nas

## Run them

```sh
cd benches
cargo bench --bench codec                          # times, with criterion
cargo bench --bench allocations                    # allocations of one call
cargo bench --bench heap -- decode/5gs-fixtures    # where they are made
cargo bench --features security --bench codec -- protect
```

Add part of a name to run fewer benchmarks: `cargo bench --bench codec -- decode/5gs-fixtures`.

`measure` runs one operation on one input, to compare two builds in turns:

```sh
cargo build --release
taskset -c 1 target/release/measure decode registration-request 1000000
```

## Compared with other implementations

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

- Each implementation runs on the messages that it decodes. For encoding, it runs on those that it
  encodes to the same octets.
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

A message of the 5G fixtures, which has 19 octets on average:

| Operation | Time | Allocations |
|-----------|------|-------------|
| `decode` | 235 ns | 1.2 |
| `encode` | 97 ns | 1.0 |
| `validate` | 616 ns | 3.2 |
| `to_tree` | 5.1 µs | 28 |
| `from_tree` | 9.9 µs | 31 |
| `with_tree` | 7.3 µs | 29 |
| `protect`, `unprotect` (128-NIA2, 128-NEA2) | 589 ns, 817 ns | 1.0, 2.3 |

These times are not those of the comparison above, which leaves out some messages.

## With and without copies

At f7e81bd, `decode` copies the octets of the IEs. From 1fee9e3 it borrows them, and `decode-owned` is
the operation that compares with the old `decode`.

A cell has the time, the allocations, and the allocated octets in parentheses. An input has its size in
octets. `decode-keep` is `decode`, then `into_owned`. `read` is `decode`, then `validate`.

| Input | At | `decode` | `decode-owned` | `decode-keep` | `read` | `encode` | `encode_into` |
|---|---|---|---|---|---|---|---|
| REGISTRATION REQUEST, 29 | f7e81bd | 352 ns, 1 (1,000) | | | 857 ns, 4 (1,171) | 86 ns, 1 (147) | 58 ns, 0 |
| | 1fee9e3 | 310 ns, 1 (1,000) | 344 ns, 1 (1,000) | 509 ns, 2 (2,000) | 820 ns, 4 (1,171) | 84 ns, 1 (147) | 62 ns, 0 |
| SECURITY MODE COMMAND, 20 | f7e81bd | 222 ns, 1 (200) | | | 490 ns, 3 (355) | 83 ns, 1 (147) | 62 ns, 0 |
| | 1fee9e3 | 170 ns, 1 (200) | 226 ns, 1 (200) | 270 ns, 2 (400) | 452 ns, 3 (355) | 86 ns, 1 (147) | 67 ns, 0 |
| Protected DL NAS TRANSPORT, 292 | f7e81bd | 180 ns, 3 (461) | | | 564 ns, 7 (1,341) | 81 ns, 1 (300) | 74 ns, 0 |
| | 1fee9e3 | 152 ns, 2 (184) | 196 ns, 3 (461) | 231 ns, 5 (645) | 595 ns, 6 (1,064) | 63 ns, 1 (300) | 52 ns, 0 |
| DL NAS TRANSPORT, 285 | f7e81bd | 158 ns, 2 (429) | | | 440 ns, 5 (1,009) | 58 ns, 1 (293) | 39 ns, 0 |
| | 1fee9e3 | 120 ns, 1 (152) | 148 ns, 2 (429) | 180 ns, 3 (581) | 421 ns, 4 (732) | 55 ns, 1 (293) | 40 ns, 0 |
| DL NAS TRANSPORT, 1,500 | f7e81bd | 198 ns, 2 (1,646) | | | 566 ns, 5 (4,660) | 122 ns, 1 (1,510) | 56 ns, 0 |
| | 1fee9e3 | 104 ns, 1 (152) | 172 ns, 2 (1,646) | 201 ns, 3 (1,798) | 501 ns, 4 (3,166) | 122 ns, 1 (1,510) | 47 ns, 0 |
| A message of the 5GS fixtures, 19 on average | f7e81bd | 230 ns, 1.08 (250) | | | 1,177 ns, 4.10 (377) | 101 ns, 1.00 (63) | 65 ns, 0 |
| | 1fee9e3 | 197 ns, 1.02 (248) | 228 ns, 1.08 (250) | 379 ns, 2.08 (498) | 1,176 ns, 4.04 (374) | 102 ns, 1.00 (63) | 66 ns, 0 |

- `decode` is faster for every input. For the DL NAS TRANSPORT of 285 octets, one of the ten times
  overlaps.
- `decode-owned` is faster for 1,500 octets, and 16 ns slower for the protected DL NAS TRANSPORT.
- `encode_into` is 5 ns slower for the SECURITY MODE COMMAND, although it runs fewer instructions.
- Since oxirush-utils 25c07d4, `encode_into` of a REGISTRATION REQUEST takes 68 ns, not 62 ns.

## How they were measured

- One core of an Intel Xeon E5-2680 v4 (2.4 GHz), in a KVM guest with Linux 7.0.
- Rust 1.100, Go 1.27.4, Python 3.14 and GCC 15.2.
- Each time is the median of ten runs. The implementations or builds ran in turns.
- The comparison and the times of this crate alone: commit 626037a, on 2026-11-15. The times with and
  without copies: on 2026-12-21.
- The runs of one row differ by up to 15 %, and by up to 60 % for 9 of the 60 cells of the last table. A new
  build of the same code can also change a time by 15 %, so ignore smaller differences.

## Profile a benchmark

```sh
cd benches
cargo bench --bench codec -- --profile-time 10 decode/5gs-fixtures
go tool pprof -top target/criterion/decode/5gs-fixtures/profile/profile.pb
```

Set `PROFILE=flamegraph` to write `flamegraph.svg` instead.
