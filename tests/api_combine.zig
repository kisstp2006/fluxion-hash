// SPDX-License-Identifier: CC0-1.0
const std = @import("std");
const testing = std.testing;
const z = @import("fluxion_hash");
const empty = z.combine.empty;
const step = z.combine.step;
const pair = z.combine.pair;
const all = z.combine.all;
const unordered = z.combine.unordered;
const Combiner = z.combine.Combiner;
const Unordered = z.combine.Unordered;
test "order matters, and does not" {
    const a: u64 = 0x1111111111111111;
    const b: u64 = 0x2222222222222222;
    const c: u64 = 0x3333333333333333;

    try testing.expect(pair(a, b) != pair(b, a));
    try testing.expect(all(&.{ a, b, c }) != all(&.{ c, b, a }));

    try testing.expectEqual(unordered(&.{ a, b, c }), unordered(&.{ c, a, b }));
    try testing.expectEqual(unordered(&.{ a, b, c }), unordered(&.{ b, c, a }));

    // Even so, the two are not the same function.
    try testing.expect(all(&.{ a, b, c }) != unordered(&.{ a, b, c }));
}

test "the empty combination, and the one-value one" {
    try testing.expectEqual(empty, all(&.{}));
    try testing.expectEqual(step(empty, 7), all(&.{7}));
    try testing.expectEqual(all(&.{ 1, 2 }), pair(1, 2));

    // A hash of nothing should not be zero: zero is what uninitialised memory
    // and a forgotten call both look like.
    try testing.expect(all(&.{}) != 0);
    try testing.expect(unordered(&.{}) != 0);

    // An empty set and a set holding one zero are different sets.
    try testing.expect(unordered(&.{}) != unordered(&.{0}));
}

test "Combiner walks in step with all" {
    const values = [_]u64{ 5, 0, 0xFFFF_FFFF_FFFF_FFFF, 1 << 63, 42 };

    var c: Combiner = .init();
    c.addAll(&values);
    try testing.expectEqual(all(&values), c.final());

    // Reading it does not end it, and adding in pieces is adding.
    var piecewise: Combiner = .init();
    piecewise.add(values[0]);
    _ = piecewise.final();
    piecewise.addAll(values[1..]);
    try testing.expectEqual(all(&values), piecewise.final());

    // A seed moves everything.
    var seeded: Combiner = .initSeed(1);
    seeded.addAll(&values);
    try testing.expect(seeded.final() != all(&values));
}

test "Unordered takes values back out" {
    const values = [_]u64{ 11, 22, 33, 44 };

    var set: Unordered = .init();
    set.addAll(&values);
    const four = set.final();

    set.add(55);
    try testing.expect(set.final() != four);
    set.remove(55);
    try testing.expectEqual(four, set.final());

    // Removing something that was never there is allowed, and putting it back
    // restores the state - which is what makes an incremental index possible.
    set.remove(99);
    try testing.expect(set.final() != four);
    set.add(99);
    try testing.expectEqual(four, set.final());

    // It is a multiset: twice is not once.
    try testing.expect(unordered(&.{ 1, 1 }) != unordered(&.{1}));
}

test "weak inputs still come out spread" {
    // The case that catches naive combining: small integers, in order. If the
    // combination leaked its inputs, these would cluster.
    var seen: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen.deinit(testing.allocator);

    for (0..256) |i| {
        for (0..256) |j| {
            const combined = pair(i, j);
            try testing.expect(!seen.contains(combined));
            try seen.put(testing.allocator, combined, {});
        }
    }
    try testing.expectEqual(@as(usize, 256 * 256), seen.count());
}

test "a changed value changes the whole result" {
    var prng: std.Random.DefaultPrng = .init(0xCAFE);
    const random = prng.random();

    var total: usize = 0;
    const rounds = 256;
    for (0..rounds) |_| {
        const a = random.int(u64);
        const b = random.int(u64);
        const base = pair(a, b);
        for (0..64) |bit| {
            total += @popCount(base ^ pair(a, b ^ (@as(u64, 1) << @intCast(bit))));
        }
    }

    // 32 of 64 is the ideal. A combination that merely added or xored its
    // inputs would score one.
    const average = @as(f64, @floatFromInt(total)) / (rounds * 64);
    try testing.expect(average > 30.0 and average < 34.0);
}

test "frozen" {
    // The construction is part of the format the moment anything stores a
    // combined hash. These pin it.
    try testing.expectEqual(@as(u64, 0x9E3779B97F4A7C15), empty);
    try testing.expectEqual(@as(u64, 0xB18793696892B468), pair(1, 2));
    try testing.expectEqual(@as(u64, 0x1D3C257254114B29), all(&.{ 1, 2, 3 }));
    try testing.expectEqual(@as(u64, 0x31463BA4ACD51A67), unordered(&.{ 1, 2, 3 }));
}
