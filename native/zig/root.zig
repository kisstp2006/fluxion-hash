// SPDX-License-Identifier: CC0-1.0
//! Source-compatible Zig facade over the C port. Compile-time evaluation keeps
//! using the reference implementation: an external C function cannot run in
//! Zig's compiler. The stored state always has the native layout, so a value
//! initialized at comptime can continue hashing at runtime.
const std = @import("std");
const ref = @import("fluxion_hash_reference");
const c = @cImport({
    @cInclude("fluxion_hash.h");
});

fn Hasher(comptime T: type, comptime algorithm: c.fx_hash_algorithm) type {
    return struct {
        const Self = @This();
        pub const Digest = T.Digest;
        state: c.fx_hash_state,

        fn fromReference(value: T) Self {
            var s = std.mem.zeroes(c.fx_hash_state);
            s.algorithm = algorithm;
            switch (algorithm) {
                c.FX_HASH_FNV1A32, c.FX_HASH_FNV1A64 => s.lanes[0] = value.state,
                c.FX_HASH_MURMUR3 => {
                    s.lanes[0] = value.state;
                    s.total = value.total;
                    s.buffered = @intCast(value.tail_len);
                    @memcpy(s.buffer[0..value.tail_len], value.tail[0..value.tail_len]);
                },
                c.FX_HASH_XX64 => {
                    s.lanes = value.acc;
                    s.seed = value.seed;
                    s.total = value.total;
                    s.buffered = @intCast(value.buf_len);
                    @memcpy(s.buffer[0..value.buf_len], value.buf[0..value.buf_len]);
                },
                else => unreachable,
            }
            return .{ .state = s };
        }
        fn toReference(self: Self) T {
            return switch (algorithm) {
                c.FX_HASH_FNV1A32, c.FX_HASH_FNV1A64 => .{ .state = @truncate(self.state.lanes[0]) },
                c.FX_HASH_MURMUR3 => .{
                    .state = @truncate(self.state.lanes[0]),
                    .total = @truncate(self.state.total),
                    .tail_len = self.state.buffered,
                    .tail = self.state.buffer[0..4].*,
                },
                c.FX_HASH_XX64 => .{
                    .acc = self.state.lanes,
                    .seed = self.state.seed,
                    .total = @truncate(self.state.total),
                    .buf_len = self.state.buffered,
                    .buf = self.state.buffer,
                },
                else => unreachable,
            };
        }
        pub fn init() Self {
            if (@inComptime()) return fromReference(T.init());
            var s: Self = undefined;
            _ = c.fx_hash_init(&s.state, algorithm);
            return s;
        }
        pub fn initSeed(seed: Digest) Self {
            if (@inComptime()) return fromReference(T.initSeed(seed));
            var s: Self = undefined;
            _ = c.fx_hash_init_seed(&s.state, algorithm, seed);
            return s;
        }
        pub fn update(self: *Self, bytes: []const u8) void {
            if (@inComptime()) {
                var value = self.toReference();
                value.update(bytes);
                self.* = fromReference(value);
            } else c.fx_hash_update(&self.state, bytes.ptr, bytes.len);
        }
        pub fn final(self: Self) Digest {
            if (@inComptime()) return self.toReference().final();
            return @truncate(c.fx_hash_final(&self.state));
        }
        pub fn hash(bytes: []const u8) Digest {
            var s: Self = .init();
            s.update(bytes);
            return s.final();
        }
        pub fn hashSeed(seed: Digest, bytes: []const u8) Digest {
            var s: Self = .initSeed(seed);
            s.update(bytes);
            return s.final();
        }
    };
}

pub const hash = struct {
    pub const Fnv1a32 = Hasher(ref.Fnv1a32, c.FX_HASH_FNV1A32);
    pub const Fnv1a64 = Hasher(ref.Fnv1a64, c.FX_HASH_FNV1A64);
    pub const Murmur3 = Hasher(ref.Murmur3, c.FX_HASH_MURMUR3);
    pub const Xx64 = Hasher(ref.Xx64, c.FX_HASH_XX64);
    // These describe Zig values and writers, not the hashing algorithm.
    pub const Follow = ref.hash.Follow;
    pub const ValueOptions = ref.hash.ValueOptions;
    pub const updateValue = ref.hash.updateValue;
    pub const hashValue = ref.hash.hashValue;
    pub const hashValueSeed = ref.hash.hashValueSeed;
    pub const Stream = ref.hash.Stream;
};
pub const crc32 = struct {
    pub const Polynomial = ref.crc32.Polynomial;
    pub fn Crc32(comptime polynomial: Polynomial) type {
        return struct {
            const Self = @This();
            const Reference = ref.crc32.Crc32(polynomial);
            pub const Digest = u32;
            state: c.fx_hash_state,
            pub fn init() Self {
                return initFrom(0);
            }
            pub fn initFrom(digest: u32) Self {
                var s = std.mem.zeroes(c.fx_hash_state);
                s.algorithm = 8;
                s.seed = @intFromEnum(polynomial);
                s.lanes[0] = ~digest;
                return .{ .state = s };
            }
            pub fn update(self: *Self, bytes: []const u8) void {
                if (@inComptime()) {
                    var value: Reference = .{ .state = @truncate(self.state.lanes[0]) };
                    value.update(bytes);
                    self.state.lanes[0] = value.state;
                } else c.fx_hash_update(&self.state, bytes.ptr, bytes.len);
            }
            pub fn final(self: Self) u32 {
                return ~@as(u32, @truncate(self.state.lanes[0]));
            }
            pub fn hash(bytes: []const u8) u32 {
                var s: Self = .init();
                s.update(bytes);
                return s.final();
            }
            pub fn combine(a: u32, b: u32, length: usize) u32 {
                if (@inComptime()) return Reference.combine(a, b, length);
                return c.fx_hash_crc_combine(a, b, length, @intFromEnum(polynomial));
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
    pub const empty: u64 = ref.combine.empty;
    pub fn step(state: u64, value: u64) u64 {
        if (@inComptime()) return ref.combine.step(state, value);
        return c.fx_hash_combine_step(state, value);
    }
    pub fn pair(a: u64, b: u64) u64 {
        return step(step(empty, a), b);
    }
    pub fn all(values: []const u64) u64 {
        if (@inComptime()) return ref.combine.all(values);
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
                var value: ref.combine.Unordered = .{ .total = self.total, .count = self.count };
                value.add(v);
                self.* = .{ .total = value.total, .count = value.count };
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
                var value: ref.combine.Unordered = .{ .total = self.total, .count = self.count };
                value.remove(v);
                self.* = .{ .total = value.total, .count = value.count };
            } else {
                var value: c.fx_hash_unordered = .{ .total = self.total, .count = self.count };
                c.fx_hash_unordered_remove(&value, v);
                self.* = .{ .total = value.total, .count = value.count };
            }
        }
        pub fn final(self: Unordered) u64 {
            if (@inComptime()) return (ref.combine.Unordered{ .total = self.total, .count = self.count }).final();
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
    try std.testing.expectEqual(ref.hashValue(value), hashValue(value));
    var stream: Stream(Xx64) = .init(.init());
    try stream.writer().print("{s}:{d}", .{ "engine", @as(u32, 42) });
    try std.testing.expectEqual(ref.hashBytes("engine:42"), stream.final());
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
