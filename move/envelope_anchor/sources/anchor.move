// Envelope v1 Sui binding: chain anchors (spec sec. 7.5).
module envelope_anchor::anchor;

use sui::clock::Clock;
use sui::event;

/// The root is not 32 bytes.
const ERootLength: u64 = 0;
/// The batch is empty.
const EZeroCount: u64 = 1;

/// Emitted once per anchored batch. `root` is the 32-byte counted root of the batch
/// (spec sec. 3.5), `count` its number of identifiers.
public struct Anchored has copy, drop {
    root: vector<u8>,
    count: u64,
    timestamp_ms: u64,
    sender: address,
}

/// Anchor a batch root. Anyone may call it: an anchor proves existence by a time,
/// never authority.
public fun anchor(root: vector<u8>, count: u64, clock: &Clock, ctx: &TxContext) {
    assert!(root.length() == 32, ERootLength);
    assert!(count >= 1, EZeroCount);
    event::emit(Anchored { root, count, timestamp_ms: clock.timestamp_ms(), sender: ctx.sender() });
}
