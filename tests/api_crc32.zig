// SPDX-License-Identifier: CC0-1.0
const std = @import("std");
const testing = std.testing;
const z = @import("fluxion_hash");
const Ieee = z.crc32.Ieee;
const Castagnoli = z.crc32.Castagnoli;
const Crc32 = z.crc32.Crc32;
const hash = z.crc32.hash;
test "check values" {
    // "123456789" is the string every CRC catalogue publishes a value for.
    try testing.expectEqual(@as(u32, 0xCBF43926), Ieee.hash("123456789"));
    try testing.expectEqual(@as(u32, 0xE3069283), Castagnoli.hash("123456789"));
    try testing.expectEqual(@as(u32, 0x2D3DD0AE), Crc32(.koopman).hash("123456789"));

    try testing.expectEqual(@as(u32, 0xE8B7BE43), Ieee.hash("a"));
    try testing.expectEqual(@as(u32, 0x352441C2), Ieee.hash("abc"));
    try testing.expectEqual(@as(u32, 0x9AEC45D4), Ieee.hash("fluxion"));
    try testing.expectEqual(@as(u32, 0xCE0C5114), Ieee.hash("the quick brown fox jumps over the lazy dog"));
    try testing.expectEqual(@as(u32, 0xD97132AC), Castagnoli.hash("fluxion"));

    // The empty message. Both conditionings cancel, which is why it is zero
    // and why a zero checksum says nothing about whether anything arrived.
    try testing.expectEqual(@as(u32, 0), Ieee.hash(""));
    try testing.expectEqual(@as(u32, 0), Castagnoli.hash(""));

    var all: [256]u8 = undefined;
    for (&all, 0..) |*byte, i| byte.* = @intCast(i);
    try testing.expectEqual(@as(u32, 0x29058C73), Ieee.hash(&all));
    try testing.expectEqual(@as(u32, 0x9C44184B), Castagnoli.hash(&all));
}

test "the shorthand is the IEEE one" {
    try testing.expectEqual(Ieee.hash("fluxion"), hash("fluxion"));
}

test "where the input is split makes no difference" {
    const text = "the quick brown fox jumps over the lazy dog";
    for (0..text.len + 1) |cut| {
        var crc: Ieee = .init();
        crc.update(text[0..cut]);
        crc.update(text[cut..]);
        try testing.expectEqual(Ieee.hash(text), crc.final());
    }
}

test "a checksum can be put down and picked up again" {
    const text = "the quick brown fox jumps over the lazy dog";

    var first: Ieee = .init();
    first.update(text[0..10]);
    const stored = first.final(); // written to a file, sent over a wire

    var second: Ieee = .initFrom(stored);
    second.update(text[10..]);
    try testing.expectEqual(Ieee.hash(text), second.final());

    // And reading the digest did not end the first one either.
    first.update(text[10..]);
    try testing.expectEqual(Ieee.hash(text), first.final());
}

test "combine is exact" {
    var prng: std.Random.DefaultPrng = .init(0xC0FFEE);
    const random = prng.random();

    var buf: [2048]u8 = undefined;
    random.bytes(&buf);

    for (0..500) |_| {
        const len = random.uintAtMost(usize, buf.len);
        const message = buf[0..len];
        const cut = random.uintAtMost(usize, len);
        const head = message[0..cut];
        const tail = message[cut..];

        try testing.expectEqual(
            Ieee.hash(message),
            Ieee.combine(Ieee.hash(head), Ieee.hash(tail), tail.len),
        );
        try testing.expectEqual(
            Castagnoli.hash(message),
            Castagnoli.combine(Castagnoli.hash(head), Castagnoli.hash(tail), tail.len),
        );
    }
}

test "combine over many pieces" {
    const pieces = [_][]const u8{ "the quick ", "brown fox ", "jumps over ", "the lazy dog" };

    var joined = Ieee.hash(pieces[0]);
    for (pieces[1..]) |piece| joined = Ieee.combine(joined, Ieee.hash(piece), piece.len);
    try testing.expectEqual(Ieee.hash("the quick brown fox jumps over the lazy dog"), joined);

    // Nothing appended is nothing changed.
    try testing.expectEqual(joined, Ieee.combine(joined, Ieee.hash(""), 0));
}

test "one flipped bit changes the checksum" {
    // The whole point of a CRC. Every single-bit error in a message this short
    // lands on a different checksum.
    var message = "fluxion hash".*;
    const clean = Ieee.hash(&message);

    var seen: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer seen.deinit(testing.allocator);
    try seen.put(testing.allocator, clean, {});

    for (0..message.len) |byte| {
        for (0..8) |bit| {
            message[byte] ^= @as(u8, 1) << @intCast(bit);
            const damaged = Ieee.hash(&message);
            message[byte] ^= @as(u8, 1) << @intCast(bit);

            try testing.expect(!seen.contains(damaged));
            try seen.put(testing.allocator, damaged, {});
        }
    }
}

test "the polynomial is the whole difference" {
    // Same input, three polynomials, three unrelated answers.
    const text = "fluxion";
    try testing.expect(Ieee.hash(text) != Castagnoli.hash(text));
    try testing.expect(Ieee.hash(text) != Crc32(.koopman).hash(text));

    // A polynomial that is not in the enum is spelled out instead; this one
    // happens to be the IEEE polynomial written by hand.
    const Custom = Crc32(@fromBackingInt(0xEDB88320));
    try testing.expectEqual(Ieee.hash(text), Custom.hash(text));
}
