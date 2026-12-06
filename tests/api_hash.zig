// SPDX-License-Identifier: CC0-1.0
const std = @import("std");
const testing = std.testing;
const z = @import("fluxion_hash");
const Fnv1a32 = z.Fnv1a32;
const Fnv1a64 = z.Fnv1a64;
const Murmur3 = z.Murmur3;
const Xx64 = z.Xx64;
const Stream = z.Stream;
const hashValue = z.hash.hashValue;
test "known digests" {
    // Frozen. These are the published values for each algorithm, and they are
    // what a reader of a file written by this library will compute.
    try testing.expectEqual(@as(u32, 0x811C9DC5), Fnv1a32.hash(""));
    try testing.expectEqual(@as(u32, 0xE40C292C), Fnv1a32.hash("a"));
    try testing.expectEqual(@as(u32, 0x1A47E90B), Fnv1a32.hash("abc"));
    try testing.expectEqual(@as(u32, 0xBB86B11C), Fnv1a32.hash("123456789"));

    try testing.expectEqual(@as(u64, 0xCBF29CE484222325), Fnv1a64.hash(""));
    try testing.expectEqual(@as(u64, 0xAF63DC4C8601EC8C), Fnv1a64.hash("a"));
    try testing.expectEqual(@as(u64, 0xE71FA2190541574B), Fnv1a64.hash("abc"));
    try testing.expectEqual(@as(u64, 0x2DCBCCE86FCE9934), Fnv1a64.hash("message digest"));

    try testing.expectEqual(@as(u32, 0x00000000), Murmur3.hash(""));
    try testing.expectEqual(@as(u32, 0x3C2569B2), Murmur3.hash("a"));
    try testing.expectEqual(@as(u32, 0xB3DD93FA), Murmur3.hash("abc"));
    try testing.expectEqual(@as(u32, 0xB4FEF382), Murmur3.hash("123456789"));
    try testing.expectEqual(@as(u32, 0xA6BC0EC0), Murmur3.hashSeed(0x1234, "fluxion"));

    try testing.expectEqual(@as(u64, 0xEF46DB3751D8E999), Xx64.hash(""));
    try testing.expectEqual(@as(u64, 0xD24EC4F1A98C6E5B), Xx64.hash("a"));
    try testing.expectEqual(@as(u64, 0x44BC2CF5AD770999), Xx64.hash("abc"));
    try testing.expectEqual(@as(u64, 0x8CB841DB40E6AE83), Xx64.hash("123456789"));
    try testing.expectEqual(@as(u64, 0x7695D4A839645C48), Xx64.hashSeed(0xDEADBEEF, "fluxion"));

    // Longer than one 32-byte round, so xxHash64 uses all four lanes.
    const long = "0123456789012345678901234567890123456789012345678901234567890123456789";
    try testing.expectEqual(@as(u64, 0x4916A0F3F0E1C781), Xx64.hash(long));
    try testing.expectEqual(@as(u32, 0x4EEA03A8), Murmur3.hash(long));
}

test "every byte value" {
    var all: [256]u8 = undefined;
    for (&all, 0..) |*byte, i| byte.* = @intCast(i);

    try testing.expectEqual(@as(u64, 0x4242DC5249C33625), Fnv1a64.hash(&all));
    try testing.expectEqual(@as(u32, 0xE40A0E56), Murmur3.hash(&all));
    try testing.expectEqual(@as(u64, 0x1FACBE8406CD904B), Xx64.hash(&all));
}

test "where the input is split makes no difference" {
    var prng: std.Random.DefaultPrng = .init(0xF10D);
    const random = prng.random();

    var buf: [512]u8 = undefined;
    random.bytes(&buf);

    for (0..200) |_| {
        const len = random.uintAtMost(usize, buf.len);
        const input = buf[0..len];

        var fnv: Fnv1a64 = .init();
        var murmur: Murmur3 = .init();
        var xx: Xx64 = .init();

        var rest = input;
        while (rest.len != 0) {
            const take = @min(rest.len, random.uintLessThan(usize, 40) + 1);
            fnv.update(rest[0..take]);
            murmur.update(rest[0..take]);
            xx.update(rest[0..take]);
            rest = rest[take..];
        }

        try testing.expectEqual(Fnv1a64.hash(input), fnv.final());
        try testing.expectEqual(Murmur3.hash(input), murmur.final());
        try testing.expectEqual(Xx64.hash(input), xx.final());
    }
}

test "final does not end the hash" {
    var xx: Xx64 = .init();
    xx.update("fluxion");
    try testing.expectEqual(Xx64.hash("fluxion"), xx.final());

    // Reading the digest changed nothing, so the next one covers both halves.
    xx.update(" hash");
    try testing.expectEqual(Xx64.hash("fluxion hash"), xx.final());
}

test "seeds" {
    try testing.expectEqual(Murmur3.hash("fluxion"), Murmur3.hashSeed(0, "fluxion"));
    try testing.expectEqual(Xx64.hash("fluxion"), Xx64.hashSeed(0, "fluxion"));
    try testing.expect(Xx64.hash("fluxion") != Xx64.hashSeed(1, "fluxion"));
    try testing.expect(Murmur3.hash("fluxion") != Murmur3.hashSeed(1, "fluxion"));

    // FNV has no seed of its own: seeding it means starting the state
    // somewhere other than the offset basis.
    try testing.expectEqual(Fnv1a32.hash("fluxion"), Fnv1a32.hashSeed(0x811C9DC5, "fluxion"));
    try testing.expect(Fnv1a32.hash("fluxion") != Fnv1a32.hashSeed(0, "fluxion"));
}

test "an empty hasher is the starting state" {
    var fnv: Fnv1a32 = .init();
    try testing.expectEqual(@as(u32, 0x811C9DC5), fnv.final());
    var murmur: Murmur3 = .initSeed(7);
    try testing.expectEqual(Murmur3.hashSeed(7, ""), murmur.final());
    var xx: Xx64 = .init();
    try testing.expectEqual(Xx64.hash(""), xx.final());
}

test "values go in at their declared width, little end first" {
    // Three bytes for a u24, not four, and no padding anywhere near it.
    try testing.expectEqual(
        Xx64.hash(&[_]u8{ 0x01, 0x02, 0x03 }),
        hashValue(Xx64, @as(u24, 0x030201), .{}),
    );
    // A tuple of bytes is its bytes.
    try testing.expectEqual(
        Xx64.hash(&[_]u8{ 1, 2 }),
        hashValue(Xx64, .{ @as(u8, 1), @as(u8, 2) }, .{}),
    );
    // A negative number is its twos complement, at the same width.
    try testing.expectEqual(
        Xx64.hash(&[_]u8{ 0xFF, 0xFF }),
        hashValue(Xx64, @as(i16, -1), .{}),
    );
}

test "padding is not hashed" {
    const Padded = struct { flag: u8, count: u32 };

    var one: Padded = undefined;
    @memset(std.mem.asBytes(&one), 0xAA);
    one.flag = 1;
    one.count = 2;

    var two: Padded = undefined;
    @memset(std.mem.asBytes(&two), 0x55);
    two.flag = 1;
    two.count = 2;

    // Byte for byte these differ; field by field they do not.
    try testing.expect(!std.mem.eql(u8, std.mem.asBytes(&one), std.mem.asBytes(&two)));
    try testing.expectEqual(hashValue(Xx64, one, .{}), hashValue(Xx64, two, .{}));
}

test "values of every shape" {
    const Colour = enum { red, green, blue };
    const Shape = union(enum) { dot, line: u32, text: []const u8 };
    const Flags = packed struct { visible: bool, locked: bool, level: u6 };

    try testing.expect(hashValue(Xx64, Colour.red, .{}) != hashValue(Xx64, Colour.blue, .{}));
    try testing.expect(hashValue(Xx64, Shape.dot, .{}) != hashValue(Xx64, Shape{ .line = 0 }, .{}));
    try testing.expectEqual(
        hashValue(Xx64, Shape{ .text = "hi" }, .{}),
        hashValue(Xx64, Shape{ .text = "hi" }, .{}),
    );
    try testing.expect(
        hashValue(Xx64, Flags{ .visible = true, .locked = false, .level = 3 }, .{}) !=
            hashValue(Xx64, Flags{ .visible = true, .locked = true, .level = 3 }, .{}),
    );

    // An optional carries a tag, so absent and zero are different things.
    try testing.expect(hashValue(Xx64, @as(?u32, null), .{}) != hashValue(Xx64, @as(?u32, 0), .{}));

    // Arrays, vectors and error sets all have an answer.
    try testing.expectEqual(
        hashValue(Xx64, [3]u16{ 1, 2, 3 }, .{}),
        hashValue(Xx64, @Vector(3, u16){ 1, 2, 3 }, .{}),
    );
    const Error = error{ Full, Empty };
    try testing.expect(hashValue(Xx64, Error.Full, .{}) != hashValue(Xx64, Error.Empty, .{}));
}

test "slices carry their length" {
    // Otherwise these two would be the same three bytes in a row.
    const split: []const []const u8 = &.{ "ab", "c" };
    const other: []const []const u8 = &.{ "a", "bc" };
    try testing.expect(hashValue(Xx64, split, .{}) != hashValue(Xx64, other, .{}));
}

test "following a pointer, or not" {
    const text = "fluxion";
    var copy: [7]u8 = undefined;
    @memcpy(&copy, text);
    const same_bytes: []const u8 = &copy;

    // Same content, different address.
    try testing.expectEqual(
        hashValue(Xx64, @as([]const u8, text), .{}),
        hashValue(Xx64, same_bytes, .{}),
    );
    try testing.expect(hashValue(Xx64, @as([]const u8, text), .{ .follow = .address }) !=
        hashValue(Xx64, same_bytes, .{ .follow = .address }));
}

test "Stream hashes what is written through it" {
    var stream: Stream(Xx64) = .init(.init());
    const w = stream.writer();

    try w.writeAll("fluxion");
    try w.writeByte(' ');
    try w.print("{d}", .{42});
    try testing.expectEqual(Xx64.hash("fluxion 42"), stream.final());

    // The repeated-pattern path of the writer goes through the same hasher.
    var splat: Stream(Fnv1a64) = .init(.init());
    try splat.writer().splatByteAll('.', 5);
    try testing.expectEqual(Fnv1a64.hash("....."), splat.final());

    // Seeded, and read part way through.
    var seeded: Stream(Xx64) = .init(.initSeed(9));
    try seeded.writer().writeAll("half");
    try testing.expectEqual(Xx64.hashSeed(9, "half"), seeded.final());
    try seeded.writer().writeAll(" and half");
    try testing.expectEqual(Xx64.hashSeed(9, "half and half"), seeded.final());
}

test "one-shot hashes match the streaming state at every length" {
    var bytes: [300]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x0a11_1e57);
    prng.random().bytes(&bytes);
    inline for (.{ Fnv1a32, Fnv1a64, Murmur3, Xx64 }) |T| {
        for (0..bytes.len + 1) |n| {
            const input = bytes[0..n];
            var s: T = .init();
            s.update(input[0 .. n / 3]);
            s.update(input[n / 3 ..]);
            try testing.expectEqual(s.final(), T.hash(input));
            inline for (.{ 0, 1, 0x9E3779B9 }) |seed| {
                var seeded: T = .initSeed(seed);
                for (input) |byte| seeded.update(&.{byte});
                try testing.expectEqual(seeded.final(), T.hashSeed(seed, input));
            }
        }
    }
}

test "value hashing gathers bytes without changing the digest" {
    // Long enough on both sides of the gathering buffer: a field that fits,
    // one that overflows it, and one longer than it.
    var long: [700]u8 = undefined;
    for (&long, 0..) |*b, i| b.* = @truncate(i *% 7);
    const Record = struct { a: u32, name: []const u8, b: ?u16, tail: []const u8, c: i64 };
    const record: Record = .{ .a = 0xA1B2C3D4, .name = long[0..200], .b = 0x55AA, .tail = &long, .c = -3 };
    var expected: Xx64 = .init();
    expected.update(&.{ 0xD4, 0xC3, 0xB2, 0xA1 });
    expected.update(std.mem.asBytes(&std.mem.nativeToLittle(usize, 200)));
    expected.update(long[0..200]);
    expected.update(&.{ 1, 0xAA, 0x55 });
    expected.update(std.mem.asBytes(&std.mem.nativeToLittle(usize, long.len)));
    expected.update(&long);
    expected.update(std.mem.asBytes(&std.mem.nativeToLittle(i64, -3)));
    try testing.expectEqual(expected.final(), hashValue(Xx64, record, .{}));
}
