// SPDX-License-Identifier: CC0-1.0

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // The importable module. Consumers do:
    //   const hashing = @import("fluxion_hash");
    const reference = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const native_zig = b.addModule("fluxion_hash_native", .{
        .root_source_file = b.path("native/zig/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "fluxion_hash_reference", .module = reference }},
    });
    native_zig.addIncludePath(b.path("include"));
    native_zig.addCSourceFile(.{ .file = b.path("native/fluxion_hash.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    const use_native = b.option(bool, "native-hash", "Use the C port through the compatible Zig API") orelse false;
    const mod = if (use_native) native_zig else reference;
    b.modules.put(b.allocator, b.dupe("fluxion_hash"), mod) catch @panic("out of memory");

    // zig build test
    const tests = b.addTest(.{
        .name = "fluxion-hash-tests",
        .root_module = reference,
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run the library test suite");
    test_step.dependOn(&run_tests.step);
    addNativePort(b, target, optimize, reference, test_step);
    const adapter_tests = b.addTest(.{ .name = "hash-zig-adapter-tests", .root_module = native_zig });
    const adapter_step = b.step("test-zig-adapter", "Run the native-backed Zig API compatibility tests");
    adapter_step.dependOn(&b.addRunArtifact(adapter_tests).step);
    test_step.dependOn(adapter_step);

    // zig build example
    const example_mod = b.createModule(.{
        .root_source_file = b.path("examples/demo.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fluxion_hash", .module = mod }},
    });
    const example = b.addExecutable(.{
        .name = "fluxion-hash-demo",
        .root_module = example_mod,
    });
    b.installArtifact(example);

    const run_example = b.addRunArtifact(example);
    run_example.step.dependOn(b.getInstallStep());
    const example_step = b.step("example", "Build and run the demo program");
    example_step.dependOn(&run_example.step);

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

fn addNativePort(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, reference: *std.Build.Module, all_tests: *std.Build.Step) void {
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
        .imports = &.{.{ .name = "fluxion_hash", .module = reference }},
    });
    parity.addIncludePath(b.path("include"));
    parity.linkLibrary(static);
    const parity_tests = b.addTest(.{ .name = "hash-parity-tests", .root_module = parity });
    native_tests.dependOn(&b.addRunArtifact(parity_tests).step);
    bins.dependOn(&b.addInstallArtifact(parity_tests, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);

    const dotnet = b.option([]const u8, "dotnet", "Path to the .NET SDK executable") orelse "dotnet";
    const managed = b.addSystemCommand(&.{ dotnet, "run", "--project" });
    managed.addFileArg(b.path("managed/Fluxion.Hash.Tests/Fluxion.Hash.Tests.csproj"));
    managed.addArgs(&.{ "--configuration", "Release" });
    const native_dir = b.getInstallPath(if (target.result.os.tag == .windows) .bin else .lib, "");
    managed.addArg(b.fmt("--property:FluxionHashNativeDir={s}", .{native_dir}));
    managed.step.dependOn(&install_shared.step);
    b.step("test-managed", "Build the native library and run the C# integration tests (.NET 10)").dependOn(&managed.step);
}
