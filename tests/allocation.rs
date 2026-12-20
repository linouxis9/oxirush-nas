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

#[test]
fn octets_of_up_to_22_are_kept_in_place() {
    // A 5GMM STATUS, whose cause is one octet, and a REGISTRATION REJECT with a T3346
    // value: no IE of more than 22 octets
    for octets in [
        &[0x7e, 0x00, 0x64, 0x16][..],
        &[0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2a],
    ] {
        let (in_place, _) = allocated(|| Message::decode(octets).unwrap());
        let (kept, _) = allocated(|| OwnedMessage::decode_owned(octets).unwrap());
        assert_eq!(in_place, kept, "{octets:02x?}");
    }
}
