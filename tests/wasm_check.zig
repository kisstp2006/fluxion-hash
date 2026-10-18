// SPDX-License-Identifier: CC0-1.0
//! What `zig build test` builds for wasm32-freestanding and never runs: the
//! library as a browser build has it, with no C library under it, so that a
//! call into the C that has nothing to link against there fails the suite.
const hash = @import("fluxion_hash");

export fn check(bytes: [*]const u8, len: usize) u64 {
    const data = bytes[0..len];
    var stream = hash.Xx64.init();
    stream.update(data);
    return hash.hashBytes(data) ^ hash.checksum(data) ^ hash.Crc32c.hash(data) ^ hash.Fnv1a64.hash(data) ^
        hash.Murmur3.hash(data) ^ hash.hashValue(.{ len, @as(u32, 3) }) ^ stream.final();
}
