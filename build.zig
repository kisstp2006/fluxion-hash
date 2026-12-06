// SPDX-License-Identifier: CC0-1.0

const std = @import("std");
const Platform = @import("Tools/platform.zig").Platform;

pub fn build(b: *std.Build) void {
    const target = Platform.target(b);
    const platform = Platform.init(b, target);
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("fluxion_hash", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = target.result.os.tag != .freestanding,
    });
    mod.addIncludePath(b.path("Code/Foundation/Hashing"));
    useFoundation(b, mod);
    // What the C takes from the C library where there is none: wasm32-freestanding.
    if (target.result.os.tag == .freestanding) mod.addIncludePath(b.dependency("fluxion_foundation", .{}).path("Code/Foundation/Basics/freestanding"));
    mod.addCSourceFile(.{ .file = b.path("Code/Foundation/Hashing/Implementation/fluxion_hash.c"), .flags = coreFlags(optimize, false) });
    mod.addImport("c", cApi(b, target, optimize));
    b.modules.put(b.allocator, b.graph.dupeString("fluxion_hash_native"), mod) catch @panic("out of memory");
    _ = b.option(bool, "native-hash", "Compatibility option; the C implementation is always used");
    const test_step = b.step("test", "Run native and Zig API regression tests");
    const static = addNativePort(b, target, optimize, mod, test_step, platform);
    const adapter_tests = b.addTest(.{ .name = "hash-zig-adapter-tests", .root_module = mod });
    platform.apply(b, adapter_tests, false);
    b.step("test-zig-bin", "Compile the Zig adapter tests without running").dependOn(&b.addInstallArtifact(adapter_tests, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);
    const adapter_step = b.step("test-zig-adapter", "Run the native-backed Zig API compatibility tests");
    adapter_step.dependOn(&b.addRunArtifact(adapter_tests).step);
    test_step.dependOn(adapter_step);

    const example_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    example_mod.addIncludePath(b.path("Code/Foundation/Hashing"));
    useFoundation(b, example_mod);
    example_mod.addCSourceFile(.{ .file = b.path("Data/Samples/demo.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    example_mod.linkLibrary(static);
    const example = b.addExecutable(.{ .name = "fluxion-hash-demo", .root_module = example_mod });
    platform.apply(b, example, false);
    if (!target.result.cpu.arch.isWasm()) b.installArtifact(example);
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

    // zig build bench [-- --out hash.json]: every hasher and checksum timed on
    // bytes made from a fixed seed. Always optimised, the C core included: a
    // debug build's timings say nothing.
    const bench_optimize: std.lang.Optimize = if (optimize == .debug) .fast else optimize;
    const bench_lib = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = bench_optimize,
        .link_libc = target.result.os.tag != .freestanding,
    });
    bench_lib.addIncludePath(b.path("Code/Foundation/Hashing"));
    useFoundation(b, bench_lib);
    bench_lib.addCSourceFile(.{ .file = b.path("Code/Foundation/Hashing/Implementation/fluxion_hash.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    bench_lib.addImport("c", cApi(b, target, bench_optimize));
    const bench = b.addExecutable(.{ .name = "fluxion-hash-bench", .root_module = b.createModule(.{
        .root_source_file = b.path("Tools/Bench/bench.zig"),
        .target = target,
        .optimize = bench_optimize,
        .imports = &.{.{ .name = "fluxion_hash", .module = bench_lib }},
    }) });
    platform.apply(b, bench, false);
    const run_bench = b.addRunArtifact(bench);
    run_bench.addPassthruArgs();
    b.step("bench", "Time hashing and checksumming").dependOn(&run_bench.step);

    // The library as a browser build has it - wasm32-freestanding, no C
    // library under it - built, linked and never run: see tests/wasm_check.zig.
    const wasm = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .freestanding });
    const wasm_mod = b.createModule(.{ .root_source_file = b.path("src/root.zig"), .target = wasm, .optimize = .small });
    wasm_mod.addIncludePath(b.path("Code/Foundation/Hashing"));
    useFoundation(b, wasm_mod);
    wasm_mod.addIncludePath(b.dependency("fluxion_foundation", .{}).path("Code/Foundation/Basics/freestanding"));
    wasm_mod.addCSourceFile(.{ .file = b.path("Code/Foundation/Hashing/Implementation/fluxion_hash.c"), .flags = coreFlags(optimize, false) });
    wasm_mod.addImport("c", cApi(b, wasm, .small));
    const wasm_check = b.addExecutable(.{ .name = "fluxion-hash-wasm-check", .root_module = b.createModule(.{
        .root_source_file = b.path("tests/wasm_check.zig"),
        .target = wasm,
        .optimize = .small,
        .imports = &.{.{ .name = "fluxion_hash", .module = wasm_mod }},
    }) });
    wasm_check.entry = .disabled;
    wasm_check.rdynamic = true;
    _ = wasm_check.getEmittedBin();
    test_step.dependOn(&wasm_check.step);
}

/// The C core's compiler flags. A debug build still gets the core optimised:
/// the engine runs debug builds in the editor, and the hashes at -O0 are an
/// order of magnitude slower. Zig puts these flags after its own -O0, so -O2
/// wins; debug info and the sanitizer stay as the mode has them.
fn coreFlags(optimize: std.lang.Optimize, shared: bool) []const []const u8 {
    const debug = optimize == .debug;
    if (shared) return if (debug)
        &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-DFX_HASH_SHARED", "-DFX_HASH_BUILD", "-O2" }
    else
        &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-DFX_HASH_SHARED", "-DFX_HASH_BUILD" };
    return if (debug) &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2" } else &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" };
}

/// The library's C API as Zig sees it: its header translated, which is what
/// `@cImport` of it was before Zig took that builtin away.
fn cApi(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    const freestanding = target.result.os.tag == .freestanding;
    const translate = b.addTranslateC(.{
        .root_source_file = b.path("Code/Foundation/Hashing/fluxion_hash.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = !freestanding,
    });
    translate.addIncludePath(b.path("Code/Foundation/Hashing"));
    useFoundation(b, translate);
    if (freestanding) translate.addIncludePath(b.dependency("fluxion_foundation", .{}).path("Code/Foundation/Basics/freestanding"));
    return translate.createModule();
}

/// The C core on its own. The static library needs nothing from the C library
/// but memcpy and its kin, which the program it is linked into supplies, so it
/// is built without one: a consumer's C library settings (the Android NDK's
/// libc file) do not reach a dependency's own library, and with no C library
/// to find there is nothing for them to miss.
fn cModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, shared: bool) *std.Build.Module {
    const libc = shared or target.result.cpu.arch.isWasm();
    // A debug build's sanitizer traps rather than calling its runtime, which
    // only Zig's linker supplies (a C3 or C program links this one).
    const m = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = libc, .pic = true, .sanitize_c = if (!libc and optimize == .debug) .trap else null });
    m.addIncludePath(b.path("Code/Foundation/Hashing"));
    useFoundation(b, m);
    if (!libc) m.addIncludePath(b.dependency("fluxion_foundation", .{}).path("Code/Foundation/Basics/freestanding"));
    m.addCSourceFile(.{
        .file = b.path("Code/Foundation/Hashing/Implementation/fluxion_hash.c"),
        .flags = coreFlags(optimize, shared),
    });
    return m;
}

fn addNativePort(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, api: *std.Build.Module, all_tests: *std.Build.Step, platform: Platform) *std.Build.Step.Compile {
    // These artifacts contain C only. Zig is the build system and compiler
    // driver; neither the Zig implementation nor its runtime is linked in.
    const wasm = target.result.cpu.arch.isWasm();
    const static = b.addLibrary(.{ .name = "fluxion_hash_static", .linkage = .static, .root_module = cModule(b, target, optimize, false) });
    platform.apply(b, static, false);
    const shared = if (wasm) b.addExecutable(.{ .name = "fluxion_hash", .root_module = cModule(b, target, optimize, false) }) else b.addLibrary(.{ .name = "fluxion_hash", .linkage = .dynamic, .root_module = cModule(b, target, optimize, true) });
    if (wasm) {
        shared.entry = .disabled;
        shared.export_memory = true;
        shared.root_module.addCSourceFile(.{ .file = b.path("Code/Foundation/Hashing/Platform/Web/web.c"), .flags = &.{"-std=c11"} });
        var symbols: std.ArrayList([]const u8) = .empty;
        var lines = std.mem.splitScalar(u8, @embedFile("Code/Foundation/Hashing/fluxion_hash.h"), '\n');
        while (lines.next()) |line| {
            if (std.mem.find(u8, line, " fx_hash_")) |start| {
                if (std.mem.findScalarPos(u8, line, start, '(')) |end| symbols.append(b.allocator, line[start + 1 .. end]) catch @panic("out of memory");
            }
        }
        symbols.appendSlice(b.allocator, &.{ "fx_hash_web_alloc", "fx_hash_web_free" }) catch @panic("out of memory");
        shared.root_module.export_symbol_names = symbols.toOwnedSlice(b.allocator) catch @panic("out of memory");
    }
    platform.apply(b, shared, false);
    shared.installHeader(b.path("Code/Foundation/Hashing/fluxion_hash.h"), "fluxion_hash.h");
    shared.installHeader(b.dependency("fluxion_foundation", .{}).path("Code/Foundation/Basics/fluxion_basics.h"), "fluxion_basics.h");
    shared.installHeader(b.path("Code/Foundation/Hashing/fluxion_hash.hpp"), "fluxion_hash.hpp");
    const install_shared = b.addInstallArtifact(shared, .{});
    const install_static = b.addInstallArtifact(static, .{});
    const native = b.step("native", "Build native libraries or WebAssembly module and archive");
    native.dependOn(&install_shared.step);
    native.dependOn(&install_static.step);
    @import("Tools/platform.zig").installRuntime(b, shared, native);
    b.getInstallStep().dependOn(&install_shared.step);
    b.getInstallStep().dependOn(&install_static.step);
    if (wasm) {
        const js = b.addInstallFile(b.path("web/fluxion_hash.mjs"), "web/fluxion_hash.mjs");
        native.dependOn(&js.step);
        b.getInstallStep().dependOn(&js.step);
    }
    const native_tests = b.step("test-native", "Run C, C++ and Zig differential tests for the native port");
    all_tests.dependOn(native_tests);
    const bins = b.step("test-native-bin", "Compile native test executables without running them");
    for ([_][]const u8{ "native_c.c", "native_cpp.cpp" }, 0..) |file, i| {
        if (wasm and i == 1) continue;
        const m = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .link_libcpp = i == 1,
        });
        m.addIncludePath(b.path("Code/Foundation/Hashing"));
        useFoundation(b, m);
        m.addCSourceFile(.{
            .file = b.path(b.fmt("UnitTests/FoundationTest/Hashing/{s}", .{file})),
            .flags = if (i == 0) &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } else &.{ "-std=c++20", "-Wall", "-Wextra", "-Werror" },
        });
        m.linkLibrary(static);
        const exe = b.addExecutable(.{ .name = if (i == 0) "hash-c-tests" else "hash-cpp-tests", .root_module = m });
        platform.apply(b, exe, i == 1);
        native_tests.dependOn(&b.addRunArtifact(exe).step);
        bins.dependOn(&b.addInstallArtifact(exe, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);
    }
    const parity = b.createModule(.{
        .root_source_file = b.path("tests/native_parity.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "fluxion_hash", .module = api },
            // The one the library has: a second translation of the same header
            // would be a second module with the same file in it.
            .{ .name = "c", .module = api.import_table.get("c").? },
        },
    });
    parity.addIncludePath(b.path("Code/Foundation/Hashing"));
    useFoundation(b, parity);
    // The frozen digests, embedded by file name.
    for ([_][]const u8{ "legacy_hashes.bin", "legacy_values.bin" }) |name| parity.addAnonymousImport(name, .{ .root_source_file = b.path(b.fmt("Data/UnitTests/Hashing/{s}", .{name})) });
    const parity_tests = b.addTest(.{ .name = "hash-parity-tests", .root_module = parity });
    platform.apply(b, parity_tests, false);
    native_tests.dependOn(&b.addRunArtifact(parity_tests).step);
    bins.dependOn(&b.addInstallArtifact(parity_tests, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);

    const regressions = b.createModule(.{
        .root_source_file = b.path("tests/zig_api.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fluxion_hash", .module = api }},
    });
    const api_tests = b.addTest(.{ .name = "hash-api-tests", .root_module = regressions });
    platform.apply(b, api_tests, false);
    all_tests.dependOn(&b.addRunArtifact(api_tests).step);
    bins.dependOn(&b.addInstallArtifact(api_tests, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);
    const dotnet = b.option([]const u8, "dotnet", "Path to the .NET SDK executable") orelse "dotnet";
    const python = b.option([]const u8, "python", "Python executable for browser compiler discovery") orelse "python3";
    const emcc = b.option([]const u8, "emcc", "Emscripten compiler (defaults to PATH or the .NET wasm-tools workload)");
    const browser = b.addSystemCommand(&.{python});
    browser.addFileArg2(b.path("Tools/build_browser.py"), .{});
    browser.addArgs(&.{ "--dotnet", dotnet });
    if (emcc) |path| browser.addArgs(&.{ "--emcc", path });
    browser.addArg("--source");
    browser.addFileArg2(b.path("Code/Foundation/Hashing/Implementation/fluxion_hash.c"), .{});
    browser.addArg("--include");
    browser.addDirectoryArg2(b.path("Code/Foundation/Hashing"), .{});
    browser.addArg("--include");
    browser.addDirectoryArg2(b.dependency("fluxion_foundation", .{}).path("Code/Foundation/Basics"), .{});
    browser.addArg("--output");
    browser.addFileInput(b.path("Code/Foundation/Hashing/fluxion_hash.h"));
    browser.addFileInput(b.path("Code/Foundation/Hashing/Implementation/crc_tables.inc"));
    const browser_object = browser.addOutputFileArg2("fluxion_hash.o", .{});
    b.step("browser-native", "Build the C object for .NET browser-wasm with Emscripten, driven by Zig").dependOn(&b.addInstallFile(browser_object, "browser-wasm/fluxion_hash.o").step);
    const cpp = b.addSystemCommand(&.{python});
    cpp.addFileArg2(b.path("Tools/build_browser.py"), .{});
    cpp.addArgs(&.{ "--dotnet", dotnet });
    if (emcc) |path| cpp.addArgs(&.{ "--emcc", path });
    cpp.addArg("--source");
    cpp.addFileArg2(b.path("Code/Foundation/Hashing/Implementation/fluxion_hash.c"), .{});
    cpp.addArg("--include");
    cpp.addDirectoryArg2(b.path("Code/Foundation/Hashing"), .{});
    cpp.addArg("--include");
    cpp.addDirectoryArg2(b.dependency("fluxion_foundation", .{}).path("Code/Foundation/Basics"), .{});
    cpp.addArg("--include");
    cpp.addDirectoryArg2(b.dependency("fluxion_foundation", .{}).path("Code/Foundation/Testing"), .{});
    cpp.addArg("--cpp-test");
    cpp.addFileArg2(b.path("UnitTests/FoundationTest/Hashing/native_cpp.cpp"), .{});
    cpp.addArg("--output");
    cpp.addFileInput(b.path("Code/Foundation/Hashing/fluxion_hash.h"));
    cpp.addFileInput(b.path("Code/Foundation/Hashing/fluxion_hash.hpp"));
    cpp.addFileInput(b.path("Code/Foundation/Hashing/Implementation/crc_tables.inc"));
    const cpp_js = cpp.addOutputFileArg2("hash-cpp-web.mjs", .{});
    const node = b.option([]const u8, "node", "Node executable for WebAssembly tests") orelse "node";
    const cpp_run = b.addSystemCommand(&.{node});
    cpp_run.addFileArg2(b.path("UnitTests/FoundationTest/Hashing/run_cpp_web.mjs"), .{});
    cpp_run.addFileArg2(cpp_js, .{});
    b.step("test-browser-cpp", "Run C++ WebAssembly tests in Node").dependOn(&cpp_run.step);
    const web_test = b.step("test-web", "Run the standalone browser-compatible WebAssembly API tests");
    if (wasm) {
        const run = b.addSystemCommand(&.{node});
        run.addFileArg2(b.path("UnitTests/FoundationTest/Hashing/web.mjs"), .{});
        run.addFileArg2(shared.getEmittedBin(), .{});
        web_test.dependOn(&run.step);
    } else web_test.dependOn(&b.addFail("test-web requires -Dtarget=wasm32-wasi").step);

    const web_bins = b.step("test-browser-bin", "Build C++ tests for a browser or Node WebAssembly runtime");
    web_bins.dependOn(&b.addInstallFile(cpp_js, "test/hash-cpp-web.mjs").step);
    web_bins.dependOn(&b.addInstallFile(cpp_js.dirname().path(b, "hash-cpp-web.wasm"), "test/hash-cpp-web.wasm").step);
    const managed = b.addSystemCommand(&.{ dotnet, "run", "--project" });
    managed.addFileArg2(b.path("UnitTests/FoundationTest/Hashing/Fluxion.Hash.Tests/Fluxion.Hash.Tests.csproj"), .{});
    managed.addArgs(&.{ "--configuration", "Release" });
    managed.addDirectoryArg2(.{ .relative = .{ .base = if (target.result.os.tag == .windows) .install_bin else .install_lib } }, .{ .prefix = "--property:FluxionHashNativeDir=", .make_absolute = true });
    managed.step.dependOn(&install_shared.step);
    b.step("test-managed", "Build the native library and run the C# integration tests (.NET 10)").dependOn(&managed.step);

    // zig build test-c3: the C3 module's tests, linked against the static
    // library. c3c is looked for on PATH unless -Dc3c says where.
    const c3c = b.option([]const u8, "c3c", "Path to the C3 compiler (c3c)") orelse "c3c";
    const c3 = b.addSystemCommand(&.{ c3c, "compile-test", "--test-quiet" });
    c3.addFileArg2(b.path("Code/Foundation/Hashing/C3/fluxion_hash.c3"), .{ .make_absolute = true });
    c3.addFileArg2(b.path("UnitTests/FoundationTest/Hashing/hash_test.c3"), .{ .make_absolute = true });
    c3.addArg("-l");
    c3.addFileArg2(static.getEmittedBin(), .{ .make_absolute = true });
    c3.addArg("--obj-out");
    _ = c3.addOutputDirectoryArg2("c3-obj", .{ .make_absolute = true });
    c3.addArg("-o");
    _ = c3.addOutputFileArg2("fluxion-hash-c3-tests", .{ .make_absolute = true });
    // c3c leaves a build/ directory wherever it runs; somewhere that is not
    // the source tree.
    const c3_scratch = b.addWriteFiles();
    _ = c3_scratch.add("README", "c3c working directory");
    c3.setCwd(c3_scratch.getDirectory());
    b.step("test-c3", "Build the static library and run the C3 module's tests against it").dependOn(&c3.step);
    return static;
}

/// The Fluxion Foundation's headers: fluxion_basics.h, which the C header
/// includes, and fluxion_test.h, which the C tests do.
fn useFoundation(b: *std.Build, m: anytype) void {
    const foundation = b.dependency("fluxion_foundation", .{});
    m.addIncludePath(foundation.path("Code/Foundation/Basics"));
    m.addIncludePath(foundation.path("Code/Foundation/Testing"));
}
