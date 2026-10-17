// SPDX-License-Identifier: CC0-1.0

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("fluxion_hash", .{
        .root_source_file = b.path("native/zig/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addIncludePath(b.path("include"));
    mod.addCSourceFile(.{ .file = b.path("native/fluxion_hash.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    b.modules.put(b.allocator, b.dupe("fluxion_hash_native"), mod) catch @panic("out of memory");
    _ = b.option(bool, "native-hash", "Compatibility option; the C implementation is always used");
    const test_step = b.step("test", "Run native and Zig API regression tests");
    const static = addNativePort(b, target, optimize, mod, test_step);
    const adapter_tests = b.addTest(.{ .name = "hash-zig-adapter-tests", .root_module = mod });
    const adapter_step = b.step("test-zig-adapter", "Run the native-backed Zig API compatibility tests");
    adapter_step.dependOn(&b.addRunArtifact(adapter_tests).step);
    test_step.dependOn(adapter_step);

    const example_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    example_mod.addIncludePath(b.path("include"));
    example_mod.addCSourceFile(.{ .file = b.path("examples/demo.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    example_mod.linkLibrary(static);
    const example = b.addExecutable(.{ .name = "fluxion-hash-demo", .root_module = example_mod });
    b.installArtifact(example);
    b.step("example", "Run the C API example").dependOn(&b.addRunArtifact(example).step);

    // zig build docs -> zig-out/docs
    const docs_lib = b.addLibrary(.{
        .name = "fluxion-hash",
        .root_module = mod,
    });
    const install_docs = b.addInstallDirectory(.{
        .source_dir = docs_lib.getEmittedDocs(),
        .install_dir = .prefix,
        .install_subdir = "docs",
    });
    const docs_step = b.step("docs", "Generate API documentation into zig-out/docs");
    docs_step.dependOn(&install_docs.step);
}

fn cModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, shared: bool) *std.Build.Module {
    const m = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true, .pic = true });
    m.addIncludePath(b.path("include"));
    m.addCSourceFile(.{
        .file = b.path("native/fluxion_hash.c"),
        .flags = if (shared)
            &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-DFX_HASH_SHARED", "-DFX_HASH_BUILD" }
        else
            &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" },
    });
    return m;
}

fn addNativePort(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, api: *std.Build.Module, all_tests: *std.Build.Step) *std.Build.Step.Compile {
    // These artifacts contain C only. Zig is the build system and compiler
    // driver; neither the Zig implementation nor its runtime is linked in.
    const shared = b.addLibrary(.{
        .name = "fluxion_hash",
        .linkage = .dynamic,
        .root_module = cModule(b, target, optimize, true),
    });
    shared.installHeader(b.path("include/fluxion_hash.h"), "fluxion_hash.h");
    shared.installHeader(b.path("include/fluxion_hash.hpp"), "fluxion_hash.hpp");
    const static = b.addLibrary(.{
        .name = "fluxion_hash_static",
        .linkage = .static,
        .root_module = cModule(b, target, optimize, false),
    });
    const install_shared = b.addInstallArtifact(shared, .{});
    const install_static = b.addInstallArtifact(static, .{});
    const native = b.step("native", "Build and install the C library (shared and static) and C/C++ headers");
    native.dependOn(&install_shared.step);
    native.dependOn(&install_static.step);
    // Keep artifacts directly on the install step so dep.artifact() can find
    // them when another Zig build links this package's C implementation.
    b.getInstallStep().dependOn(&install_shared.step);
    b.getInstallStep().dependOn(&install_static.step);

    const native_tests = b.step("test-native", "Run C, C++ and Zig differential tests for the native port");
    all_tests.dependOn(native_tests);
    const bins = b.step("test-native-bin", "Compile native test executables without running them");
    for ([_][]const u8{ "native_c.c", "native_cpp.cpp" }, 0..) |file, i| {
        const m = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .link_libcpp = i == 1,
        });
        m.addIncludePath(b.path("include"));
        m.addCSourceFile(.{
            .file = b.path(b.fmt("tests/{s}", .{file})),
            .flags = if (i == 0) &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } else &.{ "-std=c++20", "-Wall", "-Wextra", "-Werror" },
        });
        m.linkLibrary(static);
        const exe = b.addExecutable(.{ .name = if (i == 0) "hash-c-tests" else "hash-cpp-tests", .root_module = m });
        native_tests.dependOn(&b.addRunArtifact(exe).step);
        bins.dependOn(&b.addInstallArtifact(exe, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);
    }
    const parity = b.createModule(.{
        .root_source_file = b.path("tests/native_parity.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "fluxion_hash", .module = api }},
    });
    parity.addIncludePath(b.path("include"));
    const parity_tests = b.addTest(.{ .name = "hash-parity-tests", .root_module = parity });
    native_tests.dependOn(&b.addRunArtifact(parity_tests).step);
    bins.dependOn(&b.addInstallArtifact(parity_tests, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);

    const regressions = b.createModule(.{
        .root_source_file = b.path("tests/zig_api.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fluxion_hash", .module = api }},
    });
    const api_tests = b.addTest(.{ .name = "hash-api-tests", .root_module = regressions });
    all_tests.dependOn(&b.addRunArtifact(api_tests).step);
    bins.dependOn(&b.addInstallArtifact(api_tests, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);
    const dotnet = b.option([]const u8, "dotnet", "Path to the .NET SDK executable") orelse "dotnet";
    const managed = b.addSystemCommand(&.{ dotnet, "run", "--project" });
    managed.addFileArg(b.path("managed/Fluxion.Hash.Tests/Fluxion.Hash.Tests.csproj"));
    managed.addArgs(&.{ "--configuration", "Release" });
    const native_dir = b.getInstallPath(if (target.result.os.tag == .windows) .bin else .lib, "");
    managed.addArg(b.fmt("--property:FluxionHashNativeDir={s}", .{native_dir}));
    managed.step.dependOn(&install_shared.step);
    b.step("test-managed", "Build the native library and run the C# integration tests (.NET 10)").dependOn(&managed.step);
    return static;
}
