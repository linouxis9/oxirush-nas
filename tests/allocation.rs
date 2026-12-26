/*
   OxiRush
   Copyright 2026 Valentin D'Emmanuele

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

//! What a decode takes of the heap, counted by an allocator of this test alone: a message
//! decoded in place takes the box of its message and none of the octets of its IEs, a
//! message to keep takes them once, and `into_owned()` of a message decoded in place
//! takes what `decode_owned` takes.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use oxirush_nas::nas_5gs::{GmmMessage, Message, OwnedMessage};

struct Counting;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: the allocations are the system's; the count is of this thread alone.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.with(|allocated| allocated.set(allocated.get() + layout.size()));
        // SAFETY: as the caller of alloc has it.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: as the caller of dealloc has it.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATED.with(|allocated| allocated.set(allocated.get() + size));
        // SAFETY: as the caller of realloc has it.
        unsafe { System.realloc(pointer, layout, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// What `f` allocates on this thread.
fn allocated<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let before = ALLOCATED.with(Cell::get);
    let value = f();
    (ALLOCATED.with(Cell::get) - before, value)
}

/// A DL NAS TRANSPORT whose payload container has 1,500 octets.
fn transport() -> Vec<u8> {
    let mut octets = vec![0x7e, 0x00, 0x68, 0x02, 0x05, 0xdc];
    octets.extend((0..1500).map(|at| at as u8));
    octets
}

/// The payload container of a DL NAS TRANSPORT.
fn payload<'m>(message: &'m Message<'_>) -> &'m oxirush_nas::Octets<'m> {
    let Message::Gmm(_, GmmMessage::DlNasTransport(transport)) = message else {
        panic!("{message:?}")
    };
    &transport.payload_container.value
}

#[test]
fn a_message_decoded_in_place_takes_none_of_its_octets() {
    let octets = transport();
    let (taken, message) = allocated(|| Message::decode(&octets).unwrap());
    assert!(payload(&message).is_borrowed());
    // The box of the DL NAS TRANSPORT, and its list of unknown IEs, which is empty
    assert!(taken < 200, "{taken}");
}

#[test]
fn a_message_to_keep_takes_its_octets_once() {
    let octets = transport();
    let (taken, kept) = allocated(|| OwnedMessage::decode_owned(&octets).unwrap());
    assert!(!payload(&kept).is_borrowed());
    assert!((1500..1700).contains(&taken), "{taken}");
    // A message decoded in place, then made owned, takes that again: `into_owned()`
    // boxes the message anew, with its octets
    let message = Message::decode(&octets).unwrap();
    let (copied, kept_after) = allocated(|| message.into_owned());
    assert_eq!(copied, taken);
    assert_eq!(kept_after, kept);
}

/// An UL NAS TRANSPORT that asks for a session of a DNN whose IE has `length` octets.
fn of_dnn(length: usize) -> Vec<u8> {
    let mut octets = vec![0x7e, 0x00, 0x67, 0x01, 0x00, 0x01, 0x2e];
    octets.extend([0x12, 0x05, 0x25, length as u8, length as u8 - 1]);
    octets.extend(vec![b'a'; length - 1]);
    octets
}

#[test]
fn octets_of_up_to_22_are_kept_in_place() {
    let (short, long) = (of_dnn(22), of_dnn(23));
    let (borrowed, _) = allocated(|| Message::decode(&short).unwrap());
    let (kept, _) = allocated(|| OwnedMessage::decode_owned(&short).unwrap());
    assert_eq!(kept, borrowed);
    let (kept, _) = allocated(|| OwnedMessage::decode_owned(&long).unwrap());
    assert_eq!(kept, borrowed + 23);
}

/// The IEs that a message has no place for are copied, two octets for one of one octet: a
/// list of slices of them would take 16 octets each, and more while it grows.
#[test]
fn a_message_of_thousands_of_unknown_ies_takes_little_more_than_its_octets() {
    let mut octets = vec![0x7e, 0x00, 0x43];
    octets.resize(20_000, 0x85);
    let (taken, message) = allocated(|| Message::decode(&octets).unwrap());
    assert_eq!(message.unknown_ies().len(), 19_997);
    let (extra, count) = allocated(|| message.ignored_ies().count());
    assert_eq!((extra, count), (0, 19_997));
    assert!(taken < 16 * octets.len(), "{taken}");
}

/// A pre-parsed path to an IE's octets allocates the result text and the
/// vector containing that one value.
#[cfg(feature = "tree")]
#[test]
fn raw_selection_allocates_the_output_once_in_both_systems() {
    use oxirush_nas::{nas_eps, tree};
    let packet = transport();
    let message = Message::decode(&packet).unwrap();
    let path = tree::Path::new("/nas/payload-container/octets").unwrap();
    let (fgs_bytes, selected) = allocated(|| message.select_at(&path).unwrap());
    assert_eq!(selected, [tree::octets(&packet[6..])]);

    let mut packet = vec![0x52, 0x00, 0xeb, 0x05, 0xdc];
    packet.extend((0..1500).map(|at| at as u8));
    let message = nas_eps::Message::decode(&packet).unwrap();
    let path = tree::Path::new("/nas/user-data-container/octets").unwrap();
    let (eps_bytes, selected) = allocated(|| message.select_at(&path).unwrap());
    assert_eq!(selected, [tree::octets(&packet[5..])]);

    let limit = 2 * 1500 + core::mem::size_of::<tree::Value>();
    assert!(
        fgs_bytes <= limit && eps_bytes <= limit,
        "5GS {fgs_bytes}, EPS {eps_bytes}, limit {limit}"
    );
}
