// SPDX-License-Identifier: CC0-1.0
const std = @import("std");
const fx_meta = @import("fx_meta.zig");
pub const Follow = enum { address, contents };
pub const ValueOptions = struct { follow: Follow = .contents };

// Zig's type traversal is adapter code. Every runtime byte goes to C through
// hasher.update; the encoding remains independent of struct padding and endian.
// The bytes of one value are gathered here first and handed over in pieces of
// up to `gather_size` bytes: every algorithm hashes a byte stream, so where the
// pieces are cut changes nothing, and a struct costs one call instead of one
// per field.
pub fn updateValue(hasher: anytype, value: anytype, comptime options: ValueOptions) void {
    var gathered: Gather(@TypeOf(hasher)) = .{ .hasher = hasher };
    walk(&gathered, value, options);
    gathered.flush();
}

const gather_size = 256;

fn Gather(comptime Hasher: type) type {
    return struct {
        hasher: Hasher,
        len: usize = 0,
        buffer: [gather_size]u8 = undefined,

        fn update(self: *@This(), bytes: []const u8) void {
            if (bytes.len > gather_size - self.len) {
                self.flush();
                if (bytes.len >= gather_size) return self.hasher.update(bytes);
            }
            @memcpy(self.buffer[self.len..][0..bytes.len], bytes);
            self.len += bytes.len;
        }
        fn flush(self: *@This()) void {
            if (self.len == 0) return;
            self.hasher.update(self.buffer[0..self.len]);
            self.len = 0;
        }
    };
}

fn walk(hasher: anytype, value: anytype, comptime options: ValueOptions) void {
    const T = @TypeOf(value);
    switch (@typeInfo(T)) {
        .void, .null, .undefined => {},
        .bool => walk(hasher, @intFromBool(value), options),
        .comptime_int => walk(hasher, @as(i128, value), options),
        .comptime_float => walk(hasher, @as(f64, value), options),
        .int => |info| {
            if (info.bits == 0) return;
            const U = @Int(.unsigned, info.bits);
            const bytes = (info.bits + 7) / 8;
            const Wide = @Int(.unsigned, bytes * 8);
            var buffer: [bytes]u8 = undefined;
            std.mem.writeInt(Wide, &buffer, @as(U, @bitCast(value)), .little);
            hasher.update(&buffer);
        },
        .float => |info| walk(hasher, @as(@Int(.unsigned, info.bits), @bitCast(value)), options),
        .@"enum" => walk(hasher, @backingInt(value), options),
        .error_set => walk(hasher, @intFromError(value), options),
        .error_union => if (value) |v| {
            walk(hasher, true, options);
            walk(hasher, v, options);
        } else |err| {
            walk(hasher, false, options);
            walk(hasher, err, options);
        },
        .optional => if (value) |v| {
            walk(hasher, true, options);
            walk(hasher, v, options);
        } else walk(hasher, false, options),
        .array => for (value) |v| walk(hasher, v, options),
        .vector => |info| {
            inline for (0..info.len) |i| walk(hasher, value[i], options);
        },
        .@"struct" => |info| {
            if (info.backing_integer) |B| walk(hasher, @as(B, @bitCast(value)), options) else inline for (fx_meta.structFields(info)) |field| walk(hasher, @field(value, field.name), options);
        },
        .@"union" => |info| {
            const Tag = info.tag_type orelse @compileError("hashing an untagged union requires choosing its active value");
            walk(hasher, @as(Tag, value), options);
            switch (value) {
                inline else => |v| walk(hasher, v, options),
            }
        },
        .pointer => |info| switch (info.size) {
            .one => if (options.follow == .address) walk(hasher, @intFromPtr(value), options) else walk(hasher, value.*, options),
            .slice => {
                if (options.follow == .address) walk(hasher, @intFromPtr(value.ptr), options);
                walk(hasher, value.len, options);
                if (options.follow == .contents) {
                    if (info.child == u8) hasher.update(value) else for (value) |v| walk(hasher, v, options);
                }
            },
            .many, .c => if (options.follow == .address) walk(hasher, @intFromPtr(value), options) else @compileError("slice a many-item pointer before hashing its contents"),
        },
        else => @compileError("unsupported hash value type " ++ @typeName(T)),
    }
}
pub fn hashValue(comptime Algorithm: type, value: anytype, comptime options: ValueOptions) Algorithm.Digest {
    var h: Algorithm = .init();
    updateValue(&h, value, options);
    return h.final();
}
pub fn hashValueSeed(comptime Algorithm: type, seed: Algorithm.Digest, value: anytype, comptime options: ValueOptions) Algorithm.Digest {
    var h: Algorithm = .initSeed(seed);
    updateValue(&h, value, options);
    return h.final();
}
pub fn Stream(comptime Hasher: type) type {
    return struct {
        const Self = @This();
        pub const Digest = Hasher.Digest;
        hasher: Hasher,
        io_writer: std.Io.Writer,
        pub fn init(hasher: Hasher) Self {
            return .{ .hasher = hasher, .io_writer = .{ .buffer = &.{}, .vtable = &.{ .drain = drain } } };
        }
        pub fn writer(self: *Self) *std.Io.Writer {
            return &self.io_writer;
        }
        pub fn final(self: *const Self) Digest {
            return self.hasher.final();
        }
        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const self: *Self = @alignCast(@fieldParentPtr("io_writer", w));
            self.hasher.update(w.buffer[0..w.end]);
            w.end = 0;
            if (data.len == 0) return 0;
            var consumed: usize = 0;
            for (data[0 .. data.len - 1]) |bytes| {
                self.hasher.update(bytes);
                consumed += bytes.len;
            }
            const last = data[data.len - 1];
            for (0..splat) |_| self.hasher.update(last);
            return consumed + last.len * splat;
        }
    };
}
