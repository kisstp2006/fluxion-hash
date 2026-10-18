// SPDX-License-Identifier: CC0-1.0
using Fluxion.Hash;
using H = Fluxion.Hash.Hash;
using Fluxion.Hash.Tests;

static void Equal<T>(T expected, T actual) where T : IEquatable<T>
{
    if (!expected.Equals(actual)) throw new Exception($"Expected {expected}, got {actual}");
}

Equal(0x811C9DC5u, H.Fnv1a32([]));
Equal(0x1A47E90Bu, H.Fnv1a32("abc"u8));
Equal(0xE71FA2190541574Bul, H.Fnv1a64("abc"u8));
Equal(0xA6BC0EC0u, H.Murmur3("fluxion"u8, 0x1234));
Equal(0xEF46DB3751D8E999ul, H.Xx64([]));
Equal(0x44BC2CF5AD770999ul, H.Xx64("abc"u8));
Equal(0x7695D4A839645C48ul, H.Xx64("fluxion"u8, 0xDEADBEEF));
Equal(0xCBF43926u, H.Crc32("123456789"u8));
Equal(0xE3069283u, H.Crc32c("123456789"u8));
Equal(0x2D3DD0AEu, H.Crc("123456789"u8, H.KoopmanPolynomial));

byte[] storage = new byte[258];
for (int i = 0; i < storage.Length; ++i) storage[i] = (byte)i;
ReadOnlySpan<byte> bytes = storage.AsSpan(1, 256);
foreach (var algorithm in Enum.GetValues<Algorithm>())
{
    ulong expected = algorithm switch
    {
        Algorithm.Fnv1a32 => H.Fnv1a32(bytes), Algorithm.Fnv1a64 => H.Fnv1a64(bytes),
        Algorithm.Murmur3 => H.Murmur3(bytes), Algorithm.Xx64 => H.Xx64(bytes),
        Algorithm.Crc32 => H.Crc32(bytes), Algorithm.Crc32c => H.Crc32c(bytes),
        _ => H.Crc(bytes, H.KoopmanPolynomial)
    };
    var stream = new Hasher(algorithm);
    for (int split = 0; split <= bytes.Length; ++split)
    {
        stream.Reset(); stream.Append(bytes[..split]);
        _ = stream.GetCurrentHash();
        stream.Append([]); stream.Append(bytes[split..]);
        Equal(expected, stream.GetCurrentHash());
        Equal(expected, stream.GetCurrentHash());
    }
}
var seeded = new Hasher(Algorithm.Xx64, 0xDEADBEEF);
seeded.Append("fluxion"u8);
Equal(0x7695D4A839645C48ul, seeded.GetCurrentHash());
seeded.Reset(); seeded.Append("abc"u8);
Equal(H.Xx64("abc"u8), seeded.GetCurrentHash());

foreach (uint polynomial in new[] { H.IeeePolynomial, H.CastagnoliPolynomial, H.KoopmanPolynomial, 0xA833982Bu })
{
    uint first = H.Crc("1234"u8, polynomial), second = H.Crc("56789"u8, polynomial);
    Equal(H.Crc("123456789"u8, polynomial), H.CombineCrc(first, second, 5, polynomial));
}
var resumed = new Hasher(Algorithm.Crc32, H.Crc32("1234"u8));
resumed.Append("56789"u8);
Equal((ulong)H.Crc32("123456789"u8), resumed.GetCurrentHash());
Equal(0xB18793696892B468ul, H.CombinePair(1, 2));
Equal(0x1D3C257254114B29ul, H.Combine([1, 2, 3]));
Equal(0x31463BA4ACD51A67ul, H.CombineUnordered([1, 2, 3]));
Equal(H.EmptyCombination, H.Combine([]));
var set = new UnorderedCombiner();
foreach (ulong v in new ulong[] { 1, 2, 3 }) set.Add(v);
set.Add(99); set.Remove(99);
Equal(H.CombineUnordered([1, 2, 3]), set.GetCurrentHash());
set.Reset(); Equal(H.CombineUnordered([]), set.GetCurrentHash());
try { _ = new Hasher((Algorithm)99); throw new Exception("Invalid algorithm accepted"); }
catch (ArgumentOutOfRangeException) { }
Console.WriteLine("C# API: passed (native library loaded, ABI checked, streaming and frozen digests verified)");

Fixture.Check(0, new Record("engine", 42, 1.5f));
Fixture.Check(1, ((sbyte)-5, (ushort)0x1234, long.MinValue, BitConverter.UInt32BitsToSingle(0x80000000), true));
Fixture.Check(2, new[] { "ab", "c" });
Fixture.Check(3, new[] { "a", "bc" });
Fixture.Check<ushort?>(4, null);
Fixture.Check<ushort?>(5, 42);
Fixture.Check(6, new FixedArray<ushort>(new ushort[] { 1, 2, 65535 }));
Fixture.Check(7, new ushort[] { 1, 2, 65535 });
Fixture.Check(8, new Tagged(1, "hello"));
Fixture.Check(9, new IntegerBits(5 | (127 << 3) | (3 << 10), 13));
Fixture.Check(10, (Int128)(-1234567890123456789L));
Fixture.Check(11, ((UInt128)0xFFEEDDCCBBAA9988UL << 64) | 0x7766554433221100UL);
Fixture.Check(12, new FixedArray<short?>(new short?[] { -2, null, 3 }));
Fixture.Check(13, new IntegerBits(-1, 7));
Fixture.Check(14, BitConverter.UInt64BitsToDouble(0x7FF8000000000123));
Fixture.Check(15, (nint)0x1234);
Equal(H.Value<ushort?>(null), H.Value(Optional<string>.None));
Equal(H.Value((true, "hello")), H.Value(new Optional<string>("hello")));
Equal(H.Value((true, (ushort?)null)), H.Value(new Optional<ushort?>(null)));

var ordered = new Combiner(); ordered.AddAll([1, 2, 3]);
Equal(H.Combine([1, 2, 3]), ordered.GetCurrentHash());
ordered.Reset(); Equal(H.EmptyCombination, ordered.GetCurrentHash());
var customCrc = new Hasher(0xA833982Bu);
customCrc.Append("1234"u8); uint partialCrc = (uint)customCrc.GetCurrentHash();
customCrc.Reset(partialCrc); customCrc.Append("56789"u8);
Equal((ulong)H.Crc("123456789"u8, 0xA833982B), customCrc.GetCurrentHash());
customCrc.Reset(); Equal(0ul, customCrc.GetCurrentHash());
var rollback = new Hasher(); rollback.Append("prefix"u8);
ulong prefixHash = rollback.GetCurrentHash();
var cycle = new Cycle(); cycle.Next = cycle;
try { rollback.AppendValue(cycle); throw new Exception("Cycle accepted"); }
catch (ArgumentException) { }
Equal(prefixHash, rollback.GetCurrentHash());
try { rollback.AppendValue(1.5m); throw new Exception("Unsupported decimal accepted"); }
catch (NotSupportedException) { }
Equal(prefixHash, rollback.GetCurrentHash());
rollback.Append("suffix"u8); Equal(H.Xx64("prefixsuffix"u8), rollback.GetCurrentHash());
var slice = new Hasher(); slice.AppendSlice<ushort>([1, 2, 65535]);
if (Fixture.Applies) Equal(Fixture.Expected(7, 0), slice.GetCurrentHash());
// Explicit 32-bit lengths remain available to readers of 32-bit files.
Equal(H.Xx64([3, 0, 0, 0, (byte)'a', (byte)'b', (byte)'c']), H.Value("abc", options: new ValueOptions(32)));
using (var sink = new HashStream())
{
    sink.Write("fluxion"u8); sink.WriteByte((byte)' ');
    using (var text = new StreamWriter(sink, new System.Text.UTF8Encoding(false), 1024, leaveOpen: true)) text.Write(42);
    Equal(H.Xx64("fluxion 42"u8), sink.GetCurrentHash());
    await sink.WriteAsync(" more"u8.ToArray());
    Equal(H.Xx64("fluxion 42 more"u8), sink.GetCurrentHash());
    ulong beforeCancellation = sink.GetCurrentHash();
    try { await sink.WriteAsync(new byte[] { 1 }, new CancellationToken(true)); throw new Exception("Cancellation ignored"); }
    catch (OperationCanceledException) { }
    Equal(beforeCancellation, sink.GetCurrentHash());
}
var disposed = new HashStream(); disposed.Dispose();
try { disposed.WriteByte(1); throw new Exception("Disposed stream accepted bytes"); }
catch (ObjectDisposedException) { }
Console.WriteLine(Fixture.Applies
    ? "C# values and streams: passed (48 original Zig value vectors, rollback, custom CRC, async writes)"
    : $"C# values and streams: passed (rollback, custom CRC, async writes; the original Zig value vectors are 64-bit and this process is {IntPtr.Size * 8}-bit)");
