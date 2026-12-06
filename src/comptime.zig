// SPDX-License-Identifier: CC0-1.0
// Compiler-only evaluation of the C state format. Runtime hashing uses C.
const std = @import("std");
const p1: u64 = 0x9E3779B185EBCA87;
const p2: u64 = 0xC2B2AE3D27D4EB4F;
const p3: u64 = 0x165667B19E3779F9;
const p4: u64 = 0x85EBCA77C2B2AE63;
const p5: u64 = 0x27D4EB2F165667C5;
pub const golden: u64 = 0x9E3779B97F4A7C15;
fn rot32(x: u32, n: u5) u32 {
    return std.math.rotl(u32, x, n);
}
fn rot64(x: u64, n: u6) u64 {
    return std.math.rotl(u64, x, n);
}
fn word32(bytes: []const u8) u32 {
    return std.mem.readInt(u32, bytes[0..4], .little);
}
fn word64(bytes: []const u8) u64 {
    return std.mem.readInt(u64, bytes[0..8], .little);
}
fn mix32(value: u32) u32 {
    var h = value;
    h = (h ^ (h >> 16)) *% 0x85EBCA6B;
    h = (h ^ (h >> 13)) *% 0xC2B2AE35;
    return h ^ (h >> 16);
}
pub fn mix64(value: u64) u64 {
    var h = value;
    h = (h ^ (h >> 33)) *% 0xFF51AFD7ED558CCD;
    h = (h ^ (h >> 33)) *% 0xC4CEB9FE1A85EC53;
    return h ^ (h >> 33);
}
fn murmur(value: u32) u32 {
    return rot32(value *% 0xCC9E2D51, 15) *% 0x1B873593;
}
fn lane(acc: u64, input: u64) u64 {
    return rot64(acc +% input *% p2, 31) *% p1;
}
pub fn init(comptime State: type, algorithm: u32, seed: u64) State {
    var s = std.mem.zeroes(State);
    s.algorithm = algorithm;
    s.seed = seed;
    switch (algorithm) {
        1, 3 => s.lanes[0] = @as(u32, @truncate(seed)),
        2 => s.lanes[0] = seed,
        4 => s.lanes = .{ seed +% p1 +% p2, seed +% p2, seed, seed -% p1 },
        else => unreachable,
    }
    return s;
}
fn block(s: anytype, bytes: []const u8) void {
    if (s.algorithm == 3) {
        const h = @as(u32, @truncate(s.lanes[0])) ^ murmur(word32(bytes));
        s.lanes[0] = rot32(h, 13) *% 5 +% 0xE6546B64;
    } else {
        for (&s.lanes, 0..) |*acc, i| acc.* = lane(acc.*, word64(bytes[i * 8 ..]));
    }
}
pub fn update(s: anytype, bytes: []const u8) void {
    s.total +%= bytes.len;
    switch (s.algorithm) {
        1 => {
            var h: u32 = @truncate(s.lanes[0]);
            for (bytes) |b| h = (h ^ b) *% 0x01000193;
            s.lanes[0] = h;
        },
        2 => for (bytes) |b| {
            s.lanes[0] = (s.lanes[0] ^ b) *% 0x100000001B3;
        },
        3, 4 => {
            const size: usize = if (s.algorithm == 3) 4 else 32;
            var rest = bytes;
            if (s.buffered != 0) {
                const n = @min(size - s.buffered, rest.len);
                @memcpy(s.buffer[s.buffered..][0..n], rest[0..n]);
                s.buffered += @intCast(n);
                rest = rest[n..];
                if (s.buffered != size) return;
                block(s, &s.buffer);
                s.buffered = 0;
            }
            while (rest.len >= size) : (rest = rest[size..]) block(s, rest);
            @memcpy(s.buffer[0..rest.len], rest);
            s.buffered = @intCast(rest.len);
        },
        8 => {
            var h: u32 = @truncate(s.lanes[0]);
            for (bytes) |b| {
                h ^= b;
                for (0..8) |_| h = (h >> 1) ^ (if (h & 1 != 0) @as(u32, @truncate(s.seed)) else 0);
            }
            s.lanes[0] = h;
        },
        else => unreachable,
    }
}
pub fn final(s: anytype) u64 {
    switch (s.algorithm) {
        1, 2 => return s.lanes[0],
        3 => {
            var tail: u32 = 0;
            for (s.buffer[0..s.buffered], 0..) |b, i| tail |= @as(u32, b) << @intCast(i * 8);
            const h = @as(u32, @truncate(s.lanes[0])) ^ (if (s.buffered != 0) murmur(tail) else 0);
            return mix32(h ^ @as(u32, @truncate(s.total)));
        },
        4 => {
            var h = s.seed +% p5;
            if (s.total >= 32) {
                h = rot64(s.lanes[0], 1) +% rot64(s.lanes[1], 7) +% rot64(s.lanes[2], 12) +% rot64(s.lanes[3], 18);
                for (s.lanes) |v| h = (h ^ lane(0, v)) *% p1 +% p4;
            }
            h +%= s.total;
            var rest: []const u8 = s.buffer[0..s.buffered];
            while (rest.len >= 8) : (rest = rest[8..]) h = rot64(h ^ lane(0, word64(rest)), 27) *% p1 +% p4;
            if (rest.len >= 4) {
                h = rot64(h ^ @as(u64, word32(rest)) *% p1, 23) *% p2 +% p3;
                rest = rest[4..];
            }
            for (rest) |b| h = rot64(h ^ @as(u64, b) *% p5, 11) *% p1;
            h = (h ^ (h >> 33)) *% p2;
            h = (h ^ (h >> 29)) *% p3;
            return h ^ (h >> 32);
        },
        8 => return ~@as(u32, @truncate(s.lanes[0])),
        else => unreachable,
    }
}
pub fn step(state: u64, value: u64) u64 {
    return mix64(state *% golden ^ mix64(value));
}
fn apply(matrix: *const [32]u32, vector: u32) u32 {
    var v = vector;
    var result: u32 = 0;
    var i: usize = 0;
    while (v != 0) : ({
        v >>= 1;
        i += 1;
    }) if (v & 1 != 0) {
        result ^= matrix[i];
    };
    return result;
}
fn square(out: *[32]u32, matrix: *const [32]u32) void {
    for (out, matrix) |*dest, v| dest.* = apply(matrix, v);
}
pub fn crcCombine(first: u32, second: u32, length: usize, polynomial: u32) u32 {
    if (length == 0) return first;
    var odd: [32]u32 = undefined;
    var even: [32]u32 = undefined;
    odd[0] = polynomial;
    for (odd[1..], 0..) |*v, i| v.* = @as(u32, 1) << @intCast(i);
    square(&even, &odd);
    square(&odd, &even);
    var a = first;
    var n = length;
    while (true) {
        square(&even, &odd);
        if (n & 1 != 0) a = apply(&even, a);
        n >>= 1;
        if (n == 0) break;
        square(&odd, &even);
        if (n & 1 != 0) a = apply(&odd, a);
        n >>= 1;
        if (n == 0) break;
    }
    return a ^ second;
}
