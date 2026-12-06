// SPDX-License-Identifier: CC0-1.0
using System.Buffers.Binary;
namespace Fluxion.Hash.Tests;

internal static class Fixture
{
    private static readonly byte[] Bytes = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "legacy_values.bin"));
    internal static readonly ulong[] Seeds = [0, 42, ulong.MaxValue];
    internal static ulong Expected(int index, int seed)
    {
        if (!Bytes.AsSpan(0, 4).SequenceEqual("FXVV"u8) || BinaryPrimitives.ReadUInt32LittleEndian(Bytes.AsSpan(4)) != IntPtr.Size)
            throw new Exception("Legacy value fixture pointer width does not match this process.");
        return BinaryPrimitives.ReadUInt64LittleEndian(Bytes.AsSpan(8 + (index * 3 + seed) * 20 + 12));
    }
    internal static void Check<T>(int index, T value)
    {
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
