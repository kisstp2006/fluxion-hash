#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Test the real Zig engine against its pins and then the C hash port.

Only a temporary engine snapshot is changed. The source checkout, existing
work, branches and pinned dependencies are never rewritten. The native run
replaces hash module imports in the engine's build graph, retaining every
other pinned dependency and its Zig source. No window or GPU is needed.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

INJECTION = r'''
fn portHashOverride(b: *std.Build, root: *std.Build.Module) void {
    var visited: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    var replacements: std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module) = .empty;
    portHashWalk(b, root, &visited, &replacements);
    if (replacements.count() == 0) @panic("No engine hash modules were replaced; compatibility was not tested");
    std.debug.print("Native hash override: {d} pinned module(s) replaced\n", .{replacements.count()});
}
fn portHashWalk(b: *std.Build, m: *std.Build.Module, visited: *std.AutoHashMapUnmanaged(*std.Build.Module, void), replacements: *std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module)) void {
    const slot = visited.getOrPut(b.allocator, m) catch @panic("out of memory");
    if (slot.found_existing) return;
    const names = b.allocator.dupe([]const u8, m.import_table.keys()) catch @panic("out of memory");
    const children = b.allocator.dupe(*std.Build.Module, m.import_table.values()) catch @panic("out of memory");
    for (names, children) |name, child| {
        if (std.mem.eql(u8, name, "fluxion_hash")) {
            const replacement = replacements.getOrPut(b.allocator, child) catch @panic("out of memory");
            if (!replacement.found_existing) {
                const reference = b.createModule(.{
                    .root_source_file = .{ .cwd_relative = "@HASH@/src/root.zig" },
                    .target = child.resolved_target, .optimize = child.optimize,
                });
                const native = b.createModule(.{
                    .root_source_file = .{ .cwd_relative = "@HASH@/native/zig/root.zig" },
                    .target = child.resolved_target, .optimize = child.optimize, .link_libc = true,
                    .imports = &.{.{ .name = "fluxion_hash_reference", .module = reference }},
                });
                native.addIncludePath(.{ .cwd_relative = "@HASH@/include" });
                native.addCSourceFile(.{
                    .file = .{ .cwd_relative = "@HASH@/native/fluxion_hash.c" },
                    .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" },
                });
                replacement.value_ptr.* = native;
            }
            m.addImport(name, replacement.value_ptr.*);
        } else portHashWalk(b, child, visited, replacements);
    }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', type=Path, default=Path(__file__).resolve().parents[3] / 'fluxion-engine')
    parser.add_argument('--zig', default='zig')
    parser.add_argument('--mode', choices=['both', 'native', 'reference'], default='both')
    parser.add_argument('--optimize', choices=['Debug', 'ReleaseSafe', 'ReleaseFast', 'ReleaseSmall'], default='Debug')
    args = parser.parse_args()
    engine = args.engine.resolve()
    if not (engine / 'build.zig').is_file():
        parser.error(f'No Zig engine at {engine}')
    hash_root = Path(__file__).resolve().parents[1]
    escaped = str(hash_root).replace('\\', '\\\\').replace('"', '\\"')
    with tempfile.TemporaryDirectory(prefix='fluxion-zig-engine-compat-') as temporary:
        snapshot = Path(temporary) / 'engine'
        shutil.copytree(engine, snapshot, ignore=shutil.ignore_patterns('.git', '.zig-cache', 'zig-cache', 'zig-out', 'zig-pkg'))
        command = [args.zig, 'build', 'test-core', f'-Doptimize={args.optimize}', '--summary', 'all']
        if args.mode in ('both', 'reference'):
            print('Testing engine snapshot with its original pinned Zig hash...', flush=True)
            subprocess.run(command, cwd=snapshot, check=True)
        if args.mode in ('both', 'native'):
            build = snapshot / 'build.zig'
            source = build.read_text()
            anchor = '    const mod = e.mod;'
            if source.count(anchor) != 1:
                raise SystemExit('Engine build layout changed; refusing an ambiguous injection.')
            source = source.replace(anchor, '    portHashOverride(b, e.mod);\n' + anchor, 1)
            build.write_text(source + INJECTION.replace('@HASH@', escaped))
            print('Testing the same Zig engine with the native C hash and Zig facade...', flush=True)
            subprocess.run(command, cwd=snapshot, check=True)
        print('Engine compatibility checks passed. Original checkout was not changed.', flush=True)


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        print('Engine check failed in the stage shown above. Later stages were not run; the original checkout was not changed.', file=sys.stderr)
        sys.exit(error.returncode)
