// SPDX-License-Identifier: CC0-1.0
const std = @import("std");
const testing = std.testing;
const z = @import("fluxion_hash");
const Xx64 = z.Xx64;
const Crc32 = z.Crc32;
const combine = z.combine;
const hashBytes = z.hashBytes;
const hashValue = z.hashValue;
const checksum = z.checksum;
test "the pieces compose" {
    // A tiny index: three blobs, each with a content hash, and one checksum
    // over the lot.
    const blobs = [_][]const u8{ "the quick brown fox ", "jumps over ", "the lazy dog" };

    var ordered: combine.Combiner = .init();
    var any_order: combine.Unordered = .init();
    var whole: Crc32 = .init();
    for (blobs) |blob| {
        ordered.add(hashBytes(blob));
        any_order.add(hashBytes(blob));
        whole.update(blob);
    }

    // The checksum of the three joined, without joining them: each piece was
    // checksummed on its own, and the pieces were put together afterwards.
    var joined = checksum(blobs[0]);
    for (blobs[1..]) |blob| joined = Crc32.combine(joined, checksum(blob), blob.len);
    try testing.expectEqual(whole.final(), joined);
    try testing.expectEqual(checksum("the quick brown fox jumps over the lazy dog"), joined);

    // Reversed, the ordered combination moves and the unordered one does not.
    var backwards: combine.Combiner = .init();
    var backwards_any: combine.Unordered = .init();
    var i = blobs.len;
    while (i > 0) {
        i -= 1;
        backwards.add(hashBytes(blobs[i]));
        backwards_any.add(hashBytes(blobs[i]));
    }
    try testing.expect(ordered.final() != backwards.final());
    try testing.expectEqual(any_order.final(), backwards_any.final());
}

test "a record, hashed by value and by hand" {
    const Record = struct {
        name: []const u8,
        version: u16,
        tags: []const []const u8,
    };
    const record: Record = .{ .name = "fluxion", .version = 2, .tags = &.{ "zig", "hash" } };

    // Whole value at once, fields walked for you.
    const direct = hashValue(record);

    // Or field by field, which is what `hashValue` does underneath - and what
    // you would write by hand to leave a field out of the hash.
    const by_hand = combine.all(&.{
        hashBytes(record.name),
        record.version,
        combine.all(&.{ hashBytes(record.tags[0]), hashBytes(record.tags[1]) }),
    });

    // Two different constructions, so two different numbers; what matters is
    // that each is stable and that a change in any field moves it.
    try testing.expect(direct != by_hand);

    var changed = record;
    changed.version = 3;
    try testing.expect(hashValue(changed) != direct);
}

test "shorthands" {
    try testing.expectEqual(Xx64.hash("fluxion"), hashBytes("fluxion"));
    try testing.expectEqual(Crc32.hash("fluxion"), checksum("fluxion"));
    try testing.expectEqual(@as(u32, 0x9AEC45D4), checksum("fluxion"));
    try testing.expectEqual(hashValue(@as(u32, 7)), hashValue(@as(u32, 7)));
}
