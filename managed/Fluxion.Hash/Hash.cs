// SPDX-License-Identifier: CC0-1.0
namespace Fluxion.Hash;

public enum Algorithm
{
    Fnv1a32 = 1, Fnv1a64, Murmur3, Xx64, Crc32, Crc32c, Crc32Koopman
}

/// <summary>Hash raw bytes. Text encoding and field serialization belong to the caller.</summary>
public static unsafe class Hash
{
    public const uint IeeePolynomial = 0xEDB88320;
    public const uint CastagnoliPolynomial = 0x82F63B78;
    public const uint KoopmanPolynomial = 0xEB31D82E;
    public const ulong EmptyCombination = 0x9E3779B97F4A7C15;

    public static uint Fnv1a32(ReadOnlySpan<byte> bytes)
    { fixed (byte* p = bytes) return Native.Fnv1a32(p, (nuint)bytes.Length); }
    public static ulong Fnv1a64(ReadOnlySpan<byte> bytes)
    { fixed (byte* p = bytes) return Native.Fnv1a64(p, (nuint)bytes.Length); }
    public static uint Murmur3(ReadOnlySpan<byte> bytes, uint seed = 0)
    { fixed (byte* p = bytes) return Native.Murmur3(p, (nuint)bytes.Length, seed); }
    public static ulong Xx64(ReadOnlySpan<byte> bytes, ulong seed = 0)
    { fixed (byte* p = bytes) return Native.Xx64(p, (nuint)bytes.Length, seed); }
    public static uint Crc32(ReadOnlySpan<byte> bytes)
    { fixed (byte* p = bytes) return Native.Crc32(p, (nuint)bytes.Length); }
    public static uint Crc32c(ReadOnlySpan<byte> bytes)
    { fixed (byte* p = bytes) return Native.Crc32c(p, (nuint)bytes.Length); }
    public static uint Crc(ReadOnlySpan<byte> bytes, uint polynomial)
    { fixed (byte* p = bytes) return Native.Crc(p, (nuint)bytes.Length, polynomial); }
    public static uint CombineCrc(uint first, uint second, ulong secondLength, uint polynomial = IeeePolynomial)
        => Native.CombineCrc(first, second, secondLength, polynomial);
    public static ulong CombinePair(ulong first, ulong second) => Native.CombinePair(first, second);
    public static ulong CombineStep(ulong state, ulong value) => Native.CombineStep(state, value);
    public static ulong Combine(ReadOnlySpan<ulong> values)
    { fixed (ulong* p = values) return Native.Combine(p, (nuint)values.Length); }
    public static ulong CombineUnordered(ReadOnlySpan<ulong> values)
    { fixed (ulong* p = values) return Native.CombineUnordered(p, (nuint)values.Length); }

    public static uint Fnv1a32(ReadOnlySpan<byte> bytes, uint seed) => (uint)Seeded(Algorithm.Fnv1a32, bytes, seed);
    public static ulong Fnv1a64(ReadOnlySpan<byte> bytes, ulong seed) => Seeded(Algorithm.Fnv1a64, bytes, seed);
    private static ulong Seeded(Algorithm algorithm, ReadOnlySpan<byte> bytes, ulong seed)
    {
        Native.State s;
        _ = Native.InitSeed(&s, algorithm, seed);
        fixed (byte* p = bytes) Native.Update(&s, p, (nuint)bytes.Length);
        return Native.Final(&s);
    }
    public static ulong Value<T>(T value, Algorithm algorithm = Algorithm.Xx64, ValueOptions options = default)
    { var h = new Hasher(algorithm); h.AppendValue(value, options); return h.GetCurrentHash(); }
    public static ulong ValueSeed<T>(ulong seed, T value, Algorithm algorithm = Algorithm.Xx64, ValueOptions options = default)
    { var h = new Hasher(algorithm, seed); h.AppendValue(value, options); return h.GetCurrentHash(); }
}

/// <summary>Incremental hashing without native allocations. Instances are not thread safe.
/// Reading a digest does not consume the state. All 32-bit digests are zero-extended.
/// CRC seeds are completed checksums to resume from; FNV seeds replace the offset basis.</summary>
public sealed unsafe class Hasher
{
    private Native.State _state;
    private readonly uint? _polynomial;
    public Algorithm Algorithm { get; }
    public uint? Polynomial => _polynomial;
    public Hasher(Algorithm algorithm = Algorithm.Xx64)
    { Algorithm = algorithm; Reset(); }
    public Hasher(Algorithm algorithm, ulong seed)
    { Algorithm = algorithm; Reset(seed); }
    public Hasher(uint polynomial, uint completedDigest = 0)
    { Algorithm = Algorithm.Crc32; _polynomial = polynomial; Reset(completedDigest); }
    public void Reset()
    {
        fixed (Native.State* s = &_state)
        {
            if (_polynomial is uint polynomial) Native.CrcInitFrom(s, polynomial, 0);
            else if (Native.Init(s, Algorithm) != 0) throw new ArgumentOutOfRangeException(nameof(Algorithm));
        }
    }
    public void Reset(ulong seed)
    {
        fixed (Native.State* s = &_state)
        {
            if (_polynomial is uint polynomial) Native.CrcInitFrom(s, polynomial, (uint)seed);
            else if (Native.InitSeed(s, Algorithm, seed) != 0) throw new ArgumentOutOfRangeException(nameof(Algorithm));
        }
    }
    public void Append(ReadOnlySpan<byte> bytes)
    { fixed (Native.State* s = &_state) fixed (byte* p = bytes) Native.Update(s, p, (nuint)bytes.Length); }
    public ulong GetCurrentHash()
    { fixed (Native.State* s = &_state) return Native.Final(s); }
    public void AppendValue<T>(T value, ValueOptions options = default)
    {
        var copy = _state;
        var writer = new ValueWriter(&copy, options);
        writer.Write(value);
        _state = copy;
    }
    public void AppendSlice<T>(ReadOnlySpan<T> value, ValueOptions options = default)
    {
        var copy = _state;
        var writer = new ValueWriter(&copy, options);
        writer.WriteSlice(value);
        _state = copy;
    }
}

public sealed class Combiner
{
    private ulong _state;
    public Combiner(ulong seed = Hash.EmptyCombination) { _state = seed; }
    public void Add(ulong value) => _state = Hash.CombineStep(_state, value);
    public void AddAll(ReadOnlySpan<ulong> values) { foreach (ulong value in values) Add(value); }
    public ulong GetCurrentHash() => _state;
    public void Reset(ulong seed = Hash.EmptyCombination) => _state = seed;
}

/// <summary>A mutable multiset hash. Adding and removing the same value restores its state.</summary>
public sealed unsafe class UnorderedCombiner
{
    private Native.UnorderedState _state;
    public void Add(ulong value)
    { fixed (Native.UnorderedState* s = &_state) Native.UnorderedAdd(s, value); }
    public void Remove(ulong value)
    { fixed (Native.UnorderedState* s = &_state) Native.UnorderedRemove(s, value); }
    public ulong GetCurrentHash()
    { fixed (Native.UnorderedState* s = &_state) return Native.UnorderedFinal(s); }
    public void Reset() => _state = default;
    public void AddAll(ReadOnlySpan<ulong> values) { foreach (ulong value in values) Add(value); }
}
