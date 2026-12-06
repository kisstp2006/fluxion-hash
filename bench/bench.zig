// SPDX-License-Identifier: CC0-1.0

//! Hashing and checksumming, timed, on bytes made here from a fixed seed.
//!
//!   zig build bench                          timings, printed
//!   zig build bench -- --out hash.json       and written as fluxion-bench-v1
//!   zig build bench -- --only crc            only the cases whose name has "crc"
//!   zig build bench -- --rounds 15           more rounds (default 9, --quick 5)
//!
//! What is timed is what an engine asks of it: short keys for hash tables and
//! interned names (a batch of 4096 per operation), a 4 KiB block (a small
//! asset or a network packet) and 1 MiB (a texture or a pack file being
//! checked), every hasher and both checksums; then whole-value hashing,
//! joining checksums and combining hashes.

const std = @import("std");
const builtin = @import("builtin");
const hashing = @import("fluxion_hash");

const Allocator = std.mem.Allocator;
const Io = std.Io;

const lib_name = "hash";

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    var bench = try Bench.fromArgs(init, lib_name);

    var prng = std.Random.DefaultPrng.init(0x5eed_4a54);
    const random = prng.random();

    // Short keys of 8 to 32 bytes, as names and paths in a table are.
    const key_count = 4096;
    const keys = try arena.alloc([]const u8, key_count);
    var key_bytes: u64 = 0;
    for (keys) |*key| {
        const length = random.intRangeAtMost(usize, 8, 32);
        const bytes = try arena.alloc(u8, length);
        fillText(random, bytes);
        key.* = bytes;
        key_bytes += length;
    }
    const block_4k = try arena.alloc(u8, 4 * 1024);
    random.bytes(block_4k);
    const block_1m = try arena.alloc(u8, 1024 * 1024);
    random.bytes(block_1m);

    const hashers = .{
        .{ "xx64", hashing.Xx64 },
        .{ "fnv1a32", hashing.Fnv1a32 },
        .{ "fnv1a64", hashing.Fnv1a64 },
        .{ "murmur3", hashing.Murmur3 },
        .{ "crc32", hashing.Crc32 },
        .{ "crc32c", hashing.Crc32c },
    };
    inline for (hashers) |entry| {
        const name = entry[0];
        const Hasher = entry[1];
        try bench.run(name ++ "-keys-8to32-x4096", .{ .bytes = key_bytes, .items = key_count }, keys, struct {
            fn operation(batch: []const []const u8) void {
                for (batch) |key| std.mem.doNotOptimizeAway(Hasher.hash(key));
            }
        }.operation);
        try bench.run(name ++ "-4k", .{ .bytes = block_4k.len }, block_4k, struct {
            fn operation(bytes: []const u8) void {
                std.mem.doNotOptimizeAway(Hasher.hash(bytes));
            }
        }.operation);
        try bench.run(name ++ "-1m", .{ .bytes = block_1m.len }, block_1m, struct {
            fn operation(bytes: []const u8) void {
                std.mem.doNotOptimizeAway(Hasher.hash(bytes));
            }
        }.operation);
    }

    // Streaming in 64-byte pieces, as bytes arrive from a reader.
    try bench.run("xx64-stream-64b-pieces-1m", .{ .bytes = block_1m.len }, block_1m, struct {
        fn operation(bytes: []const u8) void {
            var hasher: hashing.Xx64 = .init();
            var offset: usize = 0;
            while (offset < bytes.len) : (offset += 64) hasher.update(bytes[offset..][0..64]);
            std.mem.doNotOptimizeAway(hasher.final());
        }
    }.operation);

    // Whole values, walked field by field: an asset record.
    const Asset = struct {
        name: []const u8,
        kind: enum { mesh, texture, sound },
        size: u32,
        scale: f32,
        tags: []const []const u8,
        parent: ?u64,
    };
    const asset_count = 1024;
    const assets = try arena.alloc(Asset, asset_count);
    for (assets, 0..) |*asset, index| {
        const tags = try arena.alloc([]const u8, random.intRangeAtMost(usize, 0, 4));
        for (tags) |*tag| tag.* = keys[random.uintLessThan(usize, key_count)];
        asset.* = .{
            .name = keys[index],
            .kind = random.enumValue(@TypeOf(asset.kind)),
            .size = random.int(u32),
            .scale = random.float(f32),
            .tags = tags,
            .parent = if (random.boolean()) random.int(u64) else null,
        };
    }
    try bench.run("hash-value-asset-x1024", .{ .items = asset_count }, assets, struct {
        fn operation(batch: []const Asset) void {
            for (batch) |asset| std.mem.doNotOptimizeAway(hashing.hashValue(asset));
        }
    }.operation);

    // Checksums of 64 pieces joined into the checksum of the whole.
    const piece_count = 64;
    const piece_digests = try arena.alloc(u32, piece_count);
    const piece_length = block_1m.len / piece_count;
    for (piece_digests, 0..) |*digest, index| digest.* = hashing.checksum(block_1m[index * piece_length ..][0..piece_length]);
    const JoinInput = struct { digests: []const u32, piece_length: usize };
    try bench.run("crc32-combine-x64", .{ .items = piece_count }, JoinInput{ .digests = piece_digests, .piece_length = piece_length }, struct {
        fn operation(input: JoinInput) void {
            var joined = input.digests[0];
            for (input.digests[1..]) |digest| joined = hashing.Crc32.combine(joined, digest, input.piece_length);
            std.mem.doNotOptimizeAway(joined);
        }
    }.operation);

    // Combining many 64-bit hashes, in order and regardless of order.
    const value_count = 4096;
    const values = try arena.alloc(u64, value_count);
    for (values) |*value| value.* = random.int(u64);
    try bench.run("combine-all-x4096", .{ .items = value_count }, values, struct {
        fn operation(input: []const u64) void {
            std.mem.doNotOptimizeAway(hashing.combine.all(input));
        }
    }.operation);
    try bench.run("combine-unordered-add-remove-x4096", .{ .items = value_count }, values, struct {
        fn operation(input: []const u64) void {
            var members: hashing.combine.Unordered = .init();
            for (input) |value| members.add(value);
            for (input[0 .. input.len / 2]) |value| members.remove(value);
            std.mem.doNotOptimizeAway(members.final());
        }
    }.operation);

    try bench.finish();
}

fn fillText(random: std.Random, bytes: []u8) void {
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_/.";
    for (bytes) |*byte| byte.* = alphabet[random.uintLessThan(usize, alphabet.len)];
}

// -------------------------------------------------------------------------
// The timing harness: the same in every Fluxion library's bench.
// -------------------------------------------------------------------------

/// How much one operation does, for the throughput figures.
const Work = struct {
    /// Bytes read or written per operation; gives GB/s when non-zero.
    bytes: u64 = 0,
    /// Things done per operation (keys hashed, vectors transformed); gives
    /// ns per item and items a second when more than one.
    items: u64 = 1,
    /// Further figures of the case's own, written into `extra` as they are.
    extra: []const Extra = &.{},
};

const Extra = struct { key: []const u8, value: f64 };

const Result = struct {
    case: []const u8,
    ns_median: f64,
    ns_p95: f64,
    iters: u64,
    work: Work,
};

const Bench = struct {
    lib: []const u8,
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    rounds: usize,
    only: ?[]const u8,
    out_path: ?[]const u8,
    stdout: Io.File.Writer,
    stdout_buffer: [4096]u8,
    results: std.ArrayList(Result),

    const max_rounds = 64;
    const round_target_ns: u64 = 30 * std.time.ns_per_ms;

    fn fromArgs(init: std.process.Init, lib: []const u8) !*Bench {
        const arena = init.arena.allocator();
        const args = try init.minimal.args.toSlice(arena);
        const bench = try arena.create(Bench);
        bench.* = .{
            .lib = lib,
            .gpa = init.gpa,
            .arena = arena,
            .io = init.io,
            .rounds = 9,
            .only = null,
            .out_path = null,
            .stdout = undefined,
            .stdout_buffer = undefined,
            .results = .empty,
        };
        bench.stdout = .init(.stdout(), init.io, &bench.stdout_buffer);
        var index: usize = 1;
        while (index < args.len) : (index += 1) {
            const argument = args[index];
            const value = if (index + 1 < args.len) args[index + 1] else "";
            if (std.mem.eql(u8, argument, "--out")) {
                bench.out_path = value;
                index += 1;
            } else if (std.mem.eql(u8, argument, "--only")) {
                bench.only = value;
                index += 1;
            } else if (std.mem.eql(u8, argument, "--rounds")) {
                bench.rounds = std.math.clamp(try std.fmt.parseInt(usize, value, 10), 1, max_rounds);
                index += 1;
            } else if (std.mem.eql(u8, argument, "--quick")) {
                bench.rounds = 5;
            } else {
                std.debug.print("unknown argument: {s}\n", .{argument});
                return error.BadArgument;
            }
        }
        try bench.writer().print("{s:<44}{s:>12}{s:>12}{s:>9}{s:>12}\n", .{ "case", "median", "p95", "spread", "throughput" });
        return bench;
    }

    fn writer(bench: *Bench) *Io.Writer {
        return &bench.stdout.interface;
    }

    fn nanosSince(bench: *Bench, start: Io.Timestamp) u64 {
        const elapsed = start.durationTo(Io.Timestamp.now(bench.io, .awake));
        return @intCast(@max(elapsed.nanoseconds, 0));
    }

    /// Times `operation(context)`: each round repeats it until the round
    /// takes at least 30 ms, and the result is the time of one operation.
    fn run(bench: *Bench, name: []const u8, work: Work, context: anytype, comptime operation: anytype) !void {
        if (bench.only) |filter| if (std.mem.indexOf(u8, name, filter) == null) return;

        // Warm up, then double the repetitions until a batch is long enough
        // to time, and scale that up to a round.
        var repetitions: u64 = 1;
        while (true) {
            const start = Io.Timestamp.now(bench.io, .awake);
            for (0..repetitions) |_| try call(operation, context);
            const elapsed = bench.nanosSince(start);
            if (elapsed >= round_target_ns / 16) {
                repetitions = @max(1, (repetitions * round_target_ns + elapsed - 1) / elapsed);
                break;
            }
            repetitions *= 2;
        }

        var samples: [max_rounds]f64 = undefined;
        for (samples[0..bench.rounds]) |*sample| {
            const start = Io.Timestamp.now(bench.io, .awake);
            for (0..repetitions) |_| try call(operation, context);
            sample.* = @as(f64, @floatFromInt(bench.nanosSince(start))) / @as(f64, @floatFromInt(repetitions));
        }
        const sorted = samples[0..bench.rounds];
        std.mem.sort(f64, sorted, {}, std.sort.asc(f64));
        const p95_index = @min(sorted.len - 1, (sorted.len * 95 + 99) / 100 - 1);
        // A floor of a picosecond keeps the rates finite.
        const result: Result = .{
            .case = name,
            .ns_median = @max(sorted[sorted.len / 2], 1e-3),
            .ns_p95 = @max(sorted[p95_index], 1e-3),
            .iters = repetitions * bench.rounds,
            .work = work,
        };
        try bench.results.append(bench.arena, result);
        try bench.print(result);
    }

    /// Adds figures measured after the fact (how fragmented a heap ended up)
    /// to the case just run; nothing when `--only` skipped it.
    fn annotateLast(bench: *Bench, name: []const u8, extra: []const Extra) !void {
        if (bench.results.items.len == 0) return;
        const last = &bench.results.items[bench.results.items.len - 1];
        if (!std.mem.eql(u8, last.case, name)) return;
        const joined = try bench.arena.alloc(Extra, last.work.extra.len + extra.len);
        @memcpy(joined[0..last.work.extra.len], last.work.extra);
        @memcpy(joined[last.work.extra.len..], extra);
        last.work.extra = joined;
        for (extra) |figure| try bench.writer().print("{s:<44}{s} = {d:.4}\n", .{ "", figure.key, figure.value });
        try bench.writer().flush();
    }

    fn call(comptime operation: anytype, context: anytype) !void {
        const ReturnType = @typeInfo(@TypeOf(operation)).@"fn".return_type.?;
        if (@typeInfo(ReturnType) == .error_union) {
            try operation(context);
        } else {
            operation(context);
        }
    }

    fn print(bench: *Bench, result: Result) !void {
        const out = bench.writer();
        try out.print("{s:<44}{d:>9.3} us{d:>9.3} us{d:>8.1}%", .{
            result.case, result.ns_median / 1e3, result.ns_p95 / 1e3, spreadPercent(result),
        });
        if (result.work.bytes > 0) {
            try out.print("{d:>8.2} GB/s", .{gigabytesPerSecond(result)});
        } else if (result.work.items > 1) {
            try out.print("{d:>8.2} ns/item", .{result.ns_median / @as(f64, @floatFromInt(result.work.items))});
        } else {
            try out.print("{d:>8.2} Mop/s", .{1e3 / result.ns_median});
        }
        try out.writeAll("\n");
        try out.flush();
    }

    fn spreadPercent(result: Result) f64 {
        return if (result.ns_median > 0) 100 * (result.ns_p95 - result.ns_median) / result.ns_median else 0;
    }

    fn gigabytesPerSecond(result: Result) f64 {
        return @as(f64, @floatFromInt(result.work.bytes)) / result.ns_median;
    }

    fn finish(bench: *Bench) !void {
        defer bench.writer().flush() catch {};
        const path = bench.out_path orelse return;
        var json: Io.Writer.Allocating = .init(bench.gpa);
        defer json.deinit();
        const w = &json.writer;
        try w.print("{{\"schema\": \"fluxion-bench-v1\", \"lib\": \"{s}\", \"machine\": {{\"cpu\": \"{s}\", \"arch\": \"{s}\", \"os\": \"{s}\"}}, \"optimize\": \"{s}\", \"rounds\": {d},\n \"results\": [\n", .{
            bench.lib, builtin.cpu.model.name, @tagName(builtin.cpu.arch), @tagName(builtin.os.tag), @tagName(builtin.mode), bench.rounds,
        });
        for (bench.results.items, 0..) |result, index| {
            const items: f64 = @floatFromInt(result.work.items);
            try w.print("  {{\"lib\": \"{s}\", \"case\": \"{s}\", \"better\": \"lower\", \"ns_median\": {d}, \"ns_p95\": {d}, \"bytes\": {d}, \"iters\": {d}, \"extra\": {{\"spread_pct\": {d:.2}, \"ns_per_op\": {d:.3}, \"ops_per_s\": {d:.1}", .{
                bench.lib,                                         result.case,
                @as(u64, @intFromFloat(@round(result.ns_median))), @as(u64, @intFromFloat(@round(result.ns_p95))),
                result.work.bytes,                                 result.iters,
                spreadPercent(result),                             result.ns_median,
                1e9 / result.ns_median,
            });
            if (result.work.bytes > 0) try w.print(", \"gb_per_s\": {d:.3}", .{gigabytesPerSecond(result)});
            if (result.work.items > 1) try w.print(", \"items\": {d}, \"ns_per_item\": {d:.3}, \"items_per_s\": {d:.1}", .{
                result.work.items, result.ns_median / items, 1e9 * items / result.ns_median,
            });
            for (result.work.extra) |extra| try w.print(", \"{s}\": {d:.4}", .{ extra.key, extra.value });
            try w.print("}}}}{s}\n", .{if (index + 1 < bench.results.items.len) "," else ""});
        }
        try w.writeAll(" ]}\n");
        try Io.Dir.cwd().writeFile(bench.io, .{ .sub_path = path, .data = json.written() });
        try bench.writer().print("wrote {s}\n", .{path});
    }
};
