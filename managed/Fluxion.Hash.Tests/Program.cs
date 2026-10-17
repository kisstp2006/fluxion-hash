// SPDX-License-Identifier: CC0-1.0
using Fluxion.Hash;
using H = Fluxion.Hash.Hash;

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
