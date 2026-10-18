// SPDX-License-Identifier: CC0-1.0
using System.Buffers.Binary;
namespace Fluxion.Hash.Tests;

internal static class Fixture
{
    private static readonly byte[] Bytes = Load();
    // Embedded rather than read from beside the program: a browser build has no file beside it.
    private static byte[] Load()
    {
        using var stream = typeof(Fixture).Assembly.GetManifestResourceStream("legacy_values.bin")!;
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }
    internal static readonly ulong[] Seeds = [0, 42, ulong.MaxValue];
    internal static ulong Expected(int index, int seed)
    {
        if (!Bytes.AsSpan(0, 4).SequenceEqual("FXVV"u8) || BinaryPrimitives.ReadUInt32LittleEndian(Bytes.AsSpan(4)) != IntPtr.Size)
            throw new Exception("Legacy value fixture pointer width does not match this process.");
        return BinaryPrimitives.ReadUInt64LittleEndian(Bytes.AsSpan(8 + (index * 3 + seed) * 20 + 12));
    }
    // The vectors were recorded by a 64-bit process, and a value's hash
    // takes in the width of its pointers and lengths: a 32-bit process - a
    // browser's - hashes the same value differently, as the Zig parity test
    // says when it skips them.
    internal static bool Applies => BinaryPrimitives.ReadUInt32LittleEndian(Bytes.AsSpan(4)) == IntPtr.Size;
    internal static void Check<T>(int index, T value)
    {
        if (!Applies) return;
        for (int seed = 0; seed < Seeds.Length; ++seed)
        {
            ulong actual = Hash.ValueSeed(Seeds[seed], value);
            if (actual != Expected(index, seed)) throw new Exception($"Legacy value {index}, seed {seed}: {actual:X16} != {Expected(index, seed):X16}");
        }
    }
}
internal readonly struct Record
{
    internal readonly string Name;
    internal readonly ushort Number;
    internal readonly float? Optional;
    internal Record(string name, ushort number, float? optional) { Name = name; Number = number; Optional = optional; }
}
internal readonly struct Tagged
{
    internal readonly byte Tag;
    internal readonly string Value;
    internal Tagged(byte tag, string value) { Tag = tag; Value = value; }
}
internal sealed class Cycle { internal Cycle? Next; }
