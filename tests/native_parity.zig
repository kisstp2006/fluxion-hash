// SPDX-License-Identifier: CC0-1.0
const std = @import("std");
const z = @import("fluxion_hash");
const c = @cImport({
    @cInclude("fluxion_hash.h");
});
const fixtures = @embedFile("fixtures/legacy_hashes.bin");
const value_fixtures = @embedFile("fixtures/legacy_values.bin");
const seeds = [_]u64{ 0, 42, std.math.maxInt(u64) };
const types = .{ z.Fnv1a32, z.Fnv1a64, z.Murmur3, z.Xx64 };
const crc_types = .{ z.Crc32, z.Crc32c, z.crc32.Crc32(.koopman), z.crc32.Crc32(@enumFromInt(0xA833982B)) };
fn data() [1025]u8 {
    var result: [1025]u8 = undefined;
    for (&result, 0..) |*b, i| b.* = @truncate(i * 37 + (i >> 3) + 19);
    return result;
}
fn expected(length: usize, seed: usize, algorithm: usize) u64 {
    const offset = 8 + (length * 3 + seed) * 76 + 12 + algorithm * 8;
    return std.mem.readInt(u64, fixtures[offset..][0..8], .little);
}

test "all native algorithms match frozen original Zig vectors at every length and seed" {
    const bytes = data();
    try std.testing.expectEqualStrings("FXHV", fixtures[0..4]);
    for (0..1025) |length| {
        for (seeds, 0..) |seed, si| {
            inline for (types, 0..) |T, algorithm| {
                const typed: T.Digest = @truncate(seed);
                try std.testing.expectEqual(expected(length, si, algorithm), @as(u64, T.hashSeed(typed, bytes[0..length])));
                var state: T = .initSeed(typed);
                var offset: usize = 0;
                while (offset < length) {
                    const n = @min(length - offset, 1 + (offset * 7 + length) % 39);
                    state.update(bytes[offset..][0..n]);
                    _ = state.final();
                    state.update(&.{});
                    offset += n;
                }
                try std.testing.expectEqual(expected(length, si, algorithm), @as(u64, state.final()));
            }
            inline for (crc_types, 0..) |T, algorithm| {
                try std.testing.expectEqual(expected(length, si, algorithm + 4), @as(u64, T.hash(bytes[0..length])));
            }
        }
    }
}

test "compiler evaluation matches independent frozen vectors across every block boundary" {
    @setEvalBranchQuota(5_000_000);
    const bytes = comptime data();
    inline for (.{ 0, 1, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 255, 256, 257, 1024 }) |length| {
        inline for (seeds, 0..) |seed, si| {
            inline for (types, 0..) |T, algorithm| {
                const digest = comptime T.hashSeed(@truncate(seed), bytes[0..length]);
                try std.testing.expectEqual(expected(length, si, algorithm), @as(u64, digest));
                var partial = comptime blk: {
                    var h: T = .initSeed(@truncate(seed));
                    h.update(bytes[0 .. length / 2]);
                    break :blk h;
                };
                partial.update(bytes[length / 2 .. length]);
                try std.testing.expectEqual(expected(length, si, algorithm), @as(u64, partial.final()));
            }
            inline for (crc_types, 0..) |T, algorithm| {
                const digest = comptime T.hash(bytes[0..length]);
                try std.testing.expectEqual(expected(length, si, algorithm + 4), @as(u64, digest));
            }
        }
    }
}

fn valueCase(index: u32, seed: u64) u64 {
    const Tag = enum(u8) { small, text };
    const Tagged = union(Tag) { small: u16, text: []const u8 };
    return switch (index) {
        0 => hv(seed, .{ .name = @as([]const u8, "engine"), .n = @as(u16, 42), .optional = @as(?f32, 1.5) }),
        1 => hv(seed, .{ @as(i8, -5), @as(u16, 0x1234), @as(i64, std.math.minInt(i64)), @as(f32, -0.0), true }),
        2 => hv(seed, @as([]const []const u8, &.{ "ab", "c" })),
        3 => hv(seed, @as([]const []const u8, &.{ "a", "bc" })),
        4 => hv(seed, @as(?u16, null)),
        5 => hv(seed, @as(?u16, 42)),
        6 => hv(seed, [_]u16{ 1, 2, 65535 }),
        7 => hv(seed, @as([]const u16, &.{ 1, 2, 65535 })),
        8 => hv(seed, @as(Tagged, .{ .text = "hello" })),
        9 => hv(seed, @as(packed struct(u13) { a: u3, b: i7, c: u3 }, .{ .a = 5, .b = -1, .c = 3 })),
        10 => hv(seed, @as(i128, -1234567890123456789)),
        11 => hv(seed, @as(u128, 0xFFEEDDCCBBAA99887766554433221100)),
        12 => hv(seed, [_]?i16{ -2, null, 3 }),
        13 => hv(seed, @as(i7, -1)),
        14 => hv(seed, @as(f64, @bitCast(@as(u64, 0x7FF8000000000123)))),
        15 => z.hash.hashValueSeed(z.Xx64, seed, @as(*const u8, @ptrFromInt(0x1234)), .{ .follow = .address }),
        else => unreachable,
    };
}
fn hv(seed: u64, value: anytype) u64 {
    return z.hash.hashValueSeed(z.Xx64, seed, value, .{});
}
test "native-backed Zig generic values preserve every frozen original value encoding" {
    if (@sizeOf(usize) != 8) return error.SkipZigTest;
    try std.testing.expectEqualStrings("FXVV", value_fixtures[0..4]);
    for (0..16) |index| {
        for (seeds, 0..) |seed, si| {
            const offset = 8 + (index * 3 + si) * 20 + 12;
            try std.testing.expectEqual(std.mem.readInt(u64, value_fixtures[offset..][0..8], .little), valueCase(@intCast(index), seed));
        }
    }
}

test "custom CRC compiler combination agrees with native for large lengths" {
    @setEvalBranchQuota(1_000_000);
    inline for (.{ z.crc32.Polynomial.ieee, z.crc32.Polynomial.castagnoli, z.crc32.Polynomial.koopman, @as(z.crc32.Polynomial, @enumFromInt(0xA833982B)) }) |polynomial| {
        const T = z.crc32.Crc32(polynomial);
        inline for (.{ 0, 1, 31, 256, 0xFFFF_FFFF }) |length| {
            const compile_time = comptime T.combine(0x12345678, 0x87654321, length);
            try std.testing.expectEqual(compile_time, c.fx_hash_crc_combine(0x12345678, 0x87654321, length, @intFromEnum(polynomial)));
        }
        if (@sizeOf(usize) == 8) {
            const compile_time = comptime T.combine(0x12345678, 0x87654321, 0x1_0000_0001);
            try std.testing.expectEqual(compile_time, c.fx_hash_crc_combine(0x12345678, 0x87654321, 0x1_0000_0001, @intFromEnum(polynomial)));
        }
    }
}
