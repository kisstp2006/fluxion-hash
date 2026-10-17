// SPDX-License-Identifier: CC0-1.0
const std = @import("std");
const z = @import("fluxion_hash");
const c = @cImport({
    @cInclude("fluxion_hash.h");
});
const expectEqual = std.testing.expectEqual;

test "C agrees with Zig for every algorithm, length, seed and streaming boundary" {
    var rng: std.Random.DefaultPrng = .init(0xF10C2026);
    var storage: [1026]u8 = undefined;
    rng.random().bytes(&storage);
    // Start at an unaligned address, and include empty and full block tails.
    for (0..1025) |len| {
        const bytes = storage[1..][0..len];
        try expectEqual(z.Fnv1a32.hash(bytes), c.fx_hash_fnv1a32(bytes.ptr, len));
        try expectEqual(z.Fnv1a64.hash(bytes), c.fx_hash_fnv1a64(bytes.ptr, len));
        try expectEqual(z.Crc32.hash(bytes), c.fx_hash_crc32(bytes.ptr, len));
        try expectEqual(z.Crc32c.hash(bytes), c.fx_hash_crc32c(bytes.ptr, len));
        inline for (.{ @as(u64, 0), @as(u64, 42), std.math.maxInt(u64) }) |seed| {
            const seed32: u32 = @truncate(seed);
            try expectEqual(z.Murmur3.hashSeed(seed32, bytes), c.fx_hash_murmur3(bytes.ptr, len, seed32));
            try expectEqual(z.Xx64.hashSeed(seed, bytes), c.fx_hash_xx64(bytes.ptr, len, seed));
            inline for (.{ z.Fnv1a32, z.Fnv1a64, z.Murmur3, z.Xx64 }, .{ c.FX_HASH_FNV1A32, c.FX_HASH_FNV1A64, c.FX_HASH_MURMUR3, c.FX_HASH_XX64 }) |T, algorithm| {
                var state: c.fx_hash_state = undefined;
                const typed_seed: T.Digest = @truncate(seed);
                try expectEqual(@as(c_int, 0), c.fx_hash_init_seed(&state, algorithm, typed_seed));
                var offset: usize = 0;
                while (offset < len) {
                    const take = @min(len - offset, 1 + (offset * 7 + len) % 39);
                    c.fx_hash_update(&state, bytes.ptr + offset, take);
                    _ = c.fx_hash_final(&state);
                    c.fx_hash_update(&state, null, 0);
                    offset += take;
                }
                try expectEqual(@as(u64, T.hashSeed(typed_seed, bytes)), c.fx_hash_final(&state));
            }
        }
    }
}

test "custom CRCs, resumption and combination agree, including lengths beyond 32 bits" {
    const bytes = "a native port must keep old files readable";
    inline for (.{ z.crc32.Polynomial.ieee, z.crc32.Polynomial.castagnoli, z.crc32.Polynomial.koopman, @as(z.crc32.Polynomial, @enumFromInt(0xA833982B)) }) |polynomial| {
        const T = z.crc32.Crc32(polynomial);
        const p = @intFromEnum(polynomial);
        for (0..bytes.len + 1) |cut| {
            const a = T.hash(bytes[0..cut]);
            const b = T.hash(bytes[cut..]);
            try expectEqual(T.hash(bytes), c.fx_hash_crc(bytes, bytes.len, p));
            try expectEqual(T.hash(bytes), c.fx_hash_crc_combine(a, b, bytes.len - cut, p));
            var state: c.fx_hash_state = undefined;
            c.fx_hash_crc_init_from(&state, p, a);
            c.fx_hash_update(&state, bytes.ptr + cut, bytes.len - cut);
            try expectEqual(@as(u64, T.hash(bytes)), c.fx_hash_final(&state));
        }
        for ([_]u64{ 0, 1, 31, 256, 0xFFFF_FFFF, 0x1_0000_0001, 0xFFFF_FFFF_FFFF_FFFF }) |length| {
            if (length > std.math.maxInt(usize)) continue;
            try expectEqual(T.combine(0x12345678, 0x87654321, @intCast(length)), c.fx_hash_crc_combine(0x12345678, 0x87654321, length, p));
        }
    }
}

test "ordered and mutable unordered combinations preserve Zig results" {
    var rng: std.Random.DefaultPrng = .init(0xC0B1);
    var values: [128]u64 = undefined;
    for (&values) |*v| v.* = rng.random().int(u64);
    for (0..values.len + 1) |len| {
        const input = values[0..len];
        try expectEqual(z.combine.all(input), c.fx_hash_combine_all(input.ptr, len));
        try expectEqual(z.combine.unordered(input), c.fx_hash_combine_unordered(input.ptr, len));
        var cs: c.fx_hash_unordered = undefined;
        var zs: z.combine.Unordered = .init();
        c.fx_hash_unordered_init(&cs);
        for (input) |v| {
            c.fx_hash_unordered_add(&cs, v);
            zs.add(v);
        }
        for (input) |v| {
            c.fx_hash_unordered_remove(&cs, v);
            zs.remove(v);
            try expectEqual(zs.final(), c.fx_hash_unordered_final(&cs));
        }
    }
}
