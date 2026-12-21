# Benchmarks of oxirush-nas

A package of its own, which the published crate does not have. It measures
the codec, the JSON forms and NAS security on the messages of the fixtures,
with criterion; [`src/lib.rs`](src/lib.rs) has the commands of the
profilers.

```sh
cargo bench
cargo build --release && taskset -c 1 target/release/measure decode registration-request 1000000
```

`measure` times `decode`, `read` (`decode`, then `validate`, which reads each IE),
`decode-owned` (`OwnedMessage::decode_owned`), `decode-keep` (`decode`, then
`into_owned()`), `encode` or `encode_into` of each message of a 5GS input, ROUNDS times:
a program to run in turns with another build, where criterion's runs are too long.

## The crate alone

On core 2 of an Intel Xeon E5-2680 v4 (Broadwell, 2.4 GHz; a KVM guest bound
to NUMA node 0; Linux 7.0, Rust 1.100.0), at 626037a on 2026-11-15, for a
message of the 5GS fixtures (19 octets on average): the median of ten runs
of `codec` (with the feature `security`), which were within 13 % of each
other, and the allocations of `allocations`. These are criterion's times
over every message of the 5GS fixtures; [the comparison](#against-other-implementations),
whose figures the README shows, times the plain messages that each
implementation reads or writes back, with a harness of its own, so its
`decode` and `encode` differ from these.

| Operation | Time | Allocations |
|-----------|------|-------------|
| `decode` | 235 ns | 1.2 |
| `encode` | 97 ns | 1.0 |
| `validate` | 616 ns | 3.2 |
| `to_tree` | 5.1 µs | 28 |
| `from_tree` | 9.9 µs | 31 |
| `with_tree` | 7.3 µs | 29 |
| `protect`, `unprotect` (128-NIA2, 128-NEA2) | 589 ns, 817 ns | 1.0, 2.3 |

## The borrowed decode

A message that borrows the octets of its IEs, at 1fee9e3, against f7e81bd, the last commit
at which `decode` copied them, both with the `measure` of b601a93: 2026-12-21, Rust
1.100.0, on core 2 of the machine above, with nothing else running on it. Each cell ran
once a round, for about a third of a second, in turns with the others, ten rounds: a time
is the median of the ten. The ten times of 51 of the 60 cells were within 15 % of each
other, and those of the others within 60 %. The allocations are exact. A cell is the time,
then the allocations and, in parentheses, the octets that they ask for. An input is given
with its octets.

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

The `decode` of f7e81bd gives a message to keep, so `decode-owned` compares with it. Below,
faster and slower are said of times whose ranges do not overlap:

- `decode` is faster for every input but the DL NAS TRANSPORT of 285 octets, one of whose
  ten times, 163 ns, overlaps.
- `decode-owned` is faster for the 1,500 octets. It is slower in each round for the
  protected DL NAS TRANSPORT, by 16 ns, though the ranges touch.
- `read` is faster for the SECURITY MODE COMMAND and for the 1,500 octets.
- `encode` is faster for the two DL NAS TRANSPORT of a session, and `encode_into` for the
  protected one and for the 1,500 octets.
- `encode_into` is slower for the SECURITY MODE COMMAND, by 5 ns, though it runs nine
  instructions fewer. The cause is not known; the layout of the code may be it.

Then oxirush-utils 25c07d4 gave its octets room to grow. Another ten rounds in turns, the
same day on the same core, compared 1fee9e3 with 4862b13, which has it, for `decode`,
`decode-owned` and `encode_into`. `encode_into` of a REGISTRATION REQUEST takes 68 ns in
place of 62 ns, and a message of the fixtures 69 ns in place of 64 ns; the other medians
of `encode_into` differ by 2 ns at most, those of `decode` by 4 ns and those of
`decode-owned` by 6 ns. An encoded REGISTRATION REQUEST runs 10 instructions more, 617 in
place of 607 with the loop of `measure`: too few for 6 ns, so most of it may be the layout
of the code.

## Against other implementations

The plain messages of the fixtures that each implementation decodes, and
for encoding those that each writes back to the same octets, on core 3 of
the same machine (Go 1.27.4, Python 3.14, GCC 15.2), at 626037a on
2026-11-15. Each implementation ran once a round, in turns, ten rounds: a
time is the median of the ten, beside the lowest and the highest. Cycles
and instructions are per message, the median of those of `perf stat` in
user mode, and peak memory is that of the whole program. The last column
says how much slower the other implementation is, by the ratio of the
medians: "about the same" when the medians are within 10 % or the ten times
overlap, since the layout of the code alone moves a time by 7 to 15 %
between two builds. packet-dissector reads a message into
fields and writes none. Open5GS decodes from a packet buffer made for each
message. Python counts no allocations.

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

`benches/compare/compare.sh 3` runs every row on core 3, ten rounds
(`ROUNDS` sets them). It fetches each
implementation at the version that it pins, and builds Open5GS's NAS
libraries; perf may need `PERF="sudo -n perf"`.
