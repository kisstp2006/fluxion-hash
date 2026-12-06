// SPDX-License-Identifier: CC0-1.0
//! Zig compatibility adapter for the C implementation. Compiler evaluation
//! uses the native state format; runtime algorithms are implemented in C.
const std = @import("std");
const ct = @import("comptime.zig");
const value_api = @import("values.zig");
const c = @import("c");

fn Hasher(comptime D: type, comptime algorithm: c.fx_hash_algorithm) type {
    return struct {
        const Self = @This();
        pub const Digest = D;
        state: c.fx_hash_state,

        pub fn init() Self {
            if (@inComptime()) return .{ .state = ct.init(c.fx_hash_state, algorithm, if (algorithm == c.FX_HASH_FNV1A32) 0x811C9DC5 else if (algorithm == c.FX_HASH_FNV1A64) 0xCBF29CE484222325 else 0) };
            var s: Self = undefined;
            _ = c.fx_hash_init(&s.state, algorithm);
            return s;
        }
        pub fn initSeed(seed: Digest) Self {
            if (@inComptime()) return .{ .state = ct.init(c.fx_hash_state, algorithm, seed) };
            var s: Self = undefined;
            _ = c.fx_hash_init_seed(&s.state, algorithm, seed);
            return s;
        }
        pub fn update(self: *Self, bytes: []const u8) void {
            if (@inComptime()) {
                ct.update(&self.state, bytes);
            } else c.fx_hash_update(&self.state, bytes.ptr, bytes.len);
        }
        pub fn final(self: Self) Digest {
            if (@inComptime()) return @truncate(ct.final(self.state));
            return @truncate(c.fx_hash_final(&self.state));
        }
        pub fn hash(bytes: []const u8) Digest {
            if (@inComptime()) {
                var s: Self = .init();
                s.update(bytes);
                return s.final();
            }
            return switch (algorithm) {
                c.FX_HASH_FNV1A32 => one_shot.fx_hash_fnv1a32(bytes.ptr, bytes.len),
                c.FX_HASH_FNV1A64 => one_shot.fx_hash_fnv1a64(bytes.ptr, bytes.len),
                c.FX_HASH_MURMUR3 => one_shot.fx_hash_murmur3(bytes.ptr, bytes.len, 0),
                c.FX_HASH_XX64 => one_shot.fx_hash_xx64(bytes.ptr, bytes.len, 0),
                else => comptime unreachable,
            };
        }
        pub fn hashSeed(seed: Digest, bytes: []const u8) Digest {
            if (@inComptime()) {
                var s: Self = .initSeed(seed);
                s.update(bytes);
                return s.final();
            }
            return switch (algorithm) {
                c.FX_HASH_FNV1A32 => one_shot.fx_hash_fnv1a32_seed(bytes.ptr, bytes.len, seed),
                c.FX_HASH_FNV1A64 => one_shot.fx_hash_fnv1a64_seed(bytes.ptr, bytes.len, seed),
                c.FX_HASH_MURMUR3 => one_shot.fx_hash_murmur3(bytes.ptr, bytes.len, seed),
                c.FX_HASH_XX64 => one_shot.fx_hash_xx64(bytes.ptr, bytes.len, seed),
                else => comptime unreachable,
            };
        }
    };
}

/// The stateless one-shot hashes. The header defines them inline, and an
/// optimised build calls that translated copy of xxHash64 and FNV-1a, which
/// inlines into the caller (a short key saves the call). A debug build would
/// run that copy unoptimised, so it calls the C library's exported copy, which
/// is built optimised whatever the mode; so does MurmurHash3 in every mode,
/// whose translated loop runs slower than the C on long input.
const one_shot = if (@import("builtin").mode == .debug) exported else struct {
    const fx_hash_fnv1a32 = c.fx_hash_fnv1a32;
    const fx_hash_fnv1a64 = c.fx_hash_fnv1a64;
    const fx_hash_fnv1a32_seed = c.fx_hash_fnv1a32_seed;
    const fx_hash_fnv1a64_seed = c.fx_hash_fnv1a64_seed;
    const fx_hash_murmur3 = exported.fx_hash_murmur3;
    const fx_hash_xx64 = c.fx_hash_xx64;
};
const exported = struct {
    extern fn fx_hash_fnv1a32(bytes: ?*const anyopaque, length: usize) u32;
    extern fn fx_hash_fnv1a64(bytes: ?*const anyopaque, length: usize) u64;
    extern fn fx_hash_fnv1a32_seed(bytes: ?*const anyopaque, length: usize, basis: u32) u32;
    extern fn fx_hash_fnv1a64_seed(bytes: ?*const anyopaque, length: usize, basis: u64) u64;
    extern fn fx_hash_murmur3(bytes: ?*const anyopaque, length: usize, seed: u32) u32;
    extern fn fx_hash_xx64(bytes: ?*const anyopaque, length: usize, seed: u64) u64;
};

pub const hash = struct {
    pub const Fnv1a32 = Hasher(u32, c.FX_HASH_FNV1A32);
    pub const Fnv1a64 = Hasher(u64, c.FX_HASH_FNV1A64);
    pub const Murmur3 = Hasher(u32, c.FX_HASH_MURMUR3);
    pub const Xx64 = Hasher(u64, c.FX_HASH_XX64);
    // These describe Zig values and writers, not the hashing algorithm.
    pub const Follow = value_api.Follow;
    pub const ValueOptions = value_api.ValueOptions;
    pub const updateValue = value_api.updateValue;
    pub const hashValue = value_api.hashValue;
    pub const hashValueSeed = value_api.hashValueSeed;
    pub const Stream = value_api.Stream;
};
pub const crc32 = struct {
    pub const Polynomial = enum(u32) { ieee = 0xEDB88320, castagnoli = 0x82F63B78, koopman = 0xEB31D82E, _ };
    pub fn Crc32(comptime polynomial: Polynomial) type {
        return struct {
            const Self = @This();
            pub const Digest = u32;
            state: c.fx_hash_state,
            pub fn init() Self {
                return initFrom(0);
            }
            pub fn initFrom(digest: u32) Self {
                var s = std.mem.zeroes(c.fx_hash_state);
                s.algorithm = 8;
                s.seed = @backingInt(polynomial);
                s.lanes[0] = ~digest;
                return .{ .state = s };
            }
            pub fn update(self: *Self, bytes: []const u8) void {
                if (@inComptime()) {
                    ct.update(&self.state, bytes);
                } else c.fx_hash_update(&self.state, bytes.ptr, bytes.len);
            }
            pub fn final(self: Self) u32 {
                return ~@as(u32, @truncate(self.state.lanes[0]));
            }
            pub fn hash(bytes: []const u8) u32 {
                if (@inComptime()) {
                    var s: Self = .init();
                    s.update(bytes);
                    return s.final();
                }
                return c.fx_hash_crc(bytes.ptr, bytes.len, @backingInt(polynomial));
            }
            pub fn combine(a: u32, b: u32, length: usize) u32 {
                if (@inComptime()) return ct.crcCombine(a, b, length, @backingInt(polynomial));
                return c.fx_hash_crc_combine(a, b, length, @backingInt(polynomial));
            }
        };
    }
    pub const Ieee = @This().Crc32(.ieee);
    pub const Castagnoli = @This().Crc32(.castagnoli);
    pub fn hash(bytes: []const u8) u32 {
        return Ieee.hash(bytes);
    }
};

pub const combine = struct {
    pub const empty: u64 = ct.golden;
    pub fn step(state: u64, value: u64) u64 {
        if (@inComptime()) return ct.step(state, value);
        return c.fx_hash_combine_step(state, value);
    }
    pub fn pair(a: u64, b: u64) u64 {
        return step(step(empty, a), b);
    }
    pub fn all(values: []const u64) u64 {
        if (@inComptime()) {
            var state = empty;
            for (values) |v| state = ct.step(state, v);
            return state;
        }
        return c.fx_hash_combine_all(values.ptr, values.len);
    }
    pub const Combiner = struct {
        state: u64,
        pub fn init() Combiner {
            return .{ .state = empty };
        }
        pub fn initSeed(seed: u64) Combiner {
            return .{ .state = seed };
        }
        pub fn add(self: *Combiner, v: u64) void {
            self.state = step(self.state, v);
        }
        pub fn addAll(self: *Combiner, values: []const u64) void {
            for (values) |v| self.add(v);
        }
        pub fn final(self: Combiner) u64 {
            return self.state;
        }
    };
    pub const Unordered = struct {
        total: u64 = 0,
        count: u64 = 0,
        pub fn init() Unordered {
            return .{};
        }
        pub fn add(self: *Unordered, v: u64) void {
            if (@inComptime()) {
                self.total +%= ct.mix64(v);
                self.count +%= 1;
            } else {
                var value: c.fx_hash_unordered = .{ .total = self.total, .count = self.count };
                c.fx_hash_unordered_add(&value, v);
                self.* = .{ .total = value.total, .count = value.count };
            }
        }
        pub fn addAll(self: *Unordered, values: []const u64) void {
            for (values) |v| self.add(v);
        }
        pub fn remove(self: *Unordered, v: u64) void {
            if (@inComptime()) {
                self.total -%= ct.mix64(v);
                self.count -%= 1;
            } else {
                var value: c.fx_hash_unordered = .{ .total = self.total, .count = self.count };
                c.fx_hash_unordered_remove(&value, v);
                self.* = .{ .total = value.total, .count = value.count };
            }
        }
        pub fn final(self: Unordered) u64 {
            if (@inComptime()) return ct.mix64(empty ^ self.total ^ (self.count *% empty));
            const value: c.fx_hash_unordered = .{ .total = self.total, .count = self.count };
            return c.fx_hash_unordered_final(&value);
        }
    };
    pub fn unordered(values: []const u64) u64 {
        var s: Unordered = .init();
        s.addAll(values);
        return s.final();
    }
};
pub const Fnv1a32 = hash.Fnv1a32;
pub const Fnv1a64 = hash.Fnv1a64;
pub const Murmur3 = hash.Murmur3;
pub const Xx64 = hash.Xx64;
pub const Crc32 = crc32.Ieee;
pub const Crc32c = crc32.Castagnoli;
pub const Stream = hash.Stream;
pub const Default = Xx64;
pub fn hashBytes(bytes: []const u8) u64 {
    return Default.hash(bytes);
}
pub fn hashValue(value: anytype) u64 {
    return hash.hashValue(Default, value, .{});
}
pub fn checksum(bytes: []const u8) u32 {
    return Crc32.hash(bytes);
}

test "comptime initialization can continue in the native implementation" {
    inline for (.{ Fnv1a32, Fnv1a64, Murmur3, Xx64, Crc32, Crc32c }) |T| {
        var s = comptime blk: {
            var h: T = .init();
            h.update("fluxion");
            break :blk h;
        };
        s.update(" hash");
        try std.testing.expectEqual(T.hash("fluxion hash"), s.final());
        const compile_time = comptime T.hash("fluxion hash");
        try std.testing.expectEqual(compile_time, s.final());
    }
}
test "Zig engine value hashing and writer APIs use the native hash" {
    const Record = struct { name: []const u8, n: u16, optional: ?f32 };
    const value: Record = .{ .name = "engine", .n = 42, .optional = 1.5 };
    try std.testing.expectEqual(if (@sizeOf(usize) == 8) @as(u64, 0x79B78EB3BFD62A5F) else comptime hashValue(value), hashValue(value));
    var stream: Stream(Xx64) = .init(.init());
    try stream.writer().print("{s}:{d}", .{ "engine", @as(u32, 42) });
    try std.testing.expectEqual(comptime hashBytes("engine:42"), stream.final());
    const compiled = comptime combine.unordered(&.{ 1, 2, 3 });
    try std.testing.expectEqual(compiled, combine.unordered(&.{ 3, 2, 1 }));
}

test "seeded long comptime state crosses native block boundaries" {
    const prefix = "0123456789012345678901234567890123456789012345678901234567890123456789";
    inline for (.{ Fnv1a32, Fnv1a64, Murmur3, Xx64 }) |T| {
        var s = comptime blk: {
            var h: T = .initSeed(0x1234);
            h.update(prefix[0..3]);
            h.update(prefix[3..]);
            break :blk h;
        };
        s.update("runtime");
        try std.testing.expectEqual(T.hashSeed(0x1234, prefix ++ "runtime"), s.final());
    }
}
