// SPDX-License-Identifier: CC0-1.0
using System.Collections;
using System.Collections.Concurrent;
using System.Numerics;
using System.Reflection;
using System.Text;

namespace Fluxion.Hash;

public readonly record struct ValueOptions(uint LengthBits = 0);

// Implement this only when the language's field layout does not describe the
// value, e.g. packed integers or a union with an explicit discriminant.
public interface IHashValue { void WriteHash(ref ValueWriter writer); }
public readonly struct Optional<T> : IHashValue
{
    private readonly T? _value;
    public bool HasValue { get; }
    public T Value => HasValue ? _value! : throw new InvalidOperationException("Optional has no value.");
    public Optional(T value) { _value = value; HasValue = true; }
    public static Optional<T> None => default;
    public void WriteHash(ref ValueWriter writer)
    { writer.Write(HasValue); if (HasValue) writer.Write<T>(_value!); }
}
public readonly record struct FixedArray<T>(ReadOnlyMemory<T> Items) : IHashValue
{
    public void WriteHash(ref ValueWriter writer)
    { foreach (T item in Items.Span) writer.Write(item); }
}
public readonly record struct IntegerBits(BigInteger Value, uint Bits) : IHashValue
{
    public void WriteHash(ref ValueWriter writer)
    {
        if (Bits > int.MaxValue - 7) throw new ArgumentOutOfRangeException(nameof(Bits));
        int count = checked((int)((Bits + 7) / 8));
        byte[] bytes = new byte[count];
        byte[] encoded = Value.ToByteArray(isUnsigned: false, isBigEndian: false);
        if (Value.Sign < 0) Array.Fill(bytes, (byte)255);
        encoded.AsSpan(0, Math.Min(encoded.Length, count)).CopyTo(bytes);
        writer.WriteIntegerBytes(bytes, Bits);
    }
}

public unsafe ref struct ValueWriter
{
    private readonly Native.State* _state;
    private readonly ValueOptions _options;
    private readonly HashSet<object> _path;
    private int _depth;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly ConcurrentDictionary<Type, FieldInfo[]> Fields = new();

    internal ValueWriter(Native.State* state, ValueOptions options)
    {
        if (options.LengthBits is not (0 or 32 or 64)) throw new ArgumentOutOfRangeException(nameof(options));
        _state = state; _options = options;
        _path = new(ReferenceEqualityComparer.Instance); _depth = 0;
    }
    private static void Check(int status)
    { if (status != 0) throw new ArgumentException("Invalid hash value encoding."); }
    public void WriteInteger(UInt128 bits, uint width)
        => Check(Native.ValueInteger(_state, unchecked((ulong)bits), (ulong)(bits >> 64), width));
    public void WriteIntegerBytes(ReadOnlySpan<byte> littleEndian, uint bits)
    {
        if ((ulong)littleEndian.Length < ((ulong)bits + 7) / 8) throw new ArgumentException("Integer buffer too short.");
        fixed (byte* p = littleEndian) Check(Native.ValueIntegerBytes(_state, p, bits));
    }
    public void WriteLength(ulong length) => Check(Native.ValueLength(_state, length, _options.LengthBits));
    public void WriteBytes(ReadOnlySpan<byte> bytes)
    { fixed (byte* p = bytes) Check(Native.ValueBytes(_state, p, (nuint)bytes.Length, _options.LengthBits)); }
    public void WriteSlice<T>(ReadOnlySpan<T> values)
    { WriteLength((ulong)values.Length); foreach (T value in values) Write(value); }
    public void Write<T>(T value) => WriteObject(value, typeof(T));

    private void WriteObject(object? value, Type declared)
    {
        if (_depth >= 128) throw new ArgumentException("Cyclic or excessively nested hash value.");
        ++_depth;
        bool added = false;
        try
        {
            Type? optional = Nullable.GetUnderlyingType(declared);
            if (optional is not null)
            { WriteInteger(value is null ? 0u : 1u, 1); if (value is not null) WriteObject(value, optional); return; }
            ArgumentNullException.ThrowIfNull(value);
            Type type = value.GetType();
            if (type.IsEnum)
            { Type underlying = Enum.GetUnderlyingType(type); WriteObject(Convert.ChangeType(value, underlying), underlying); return; }
            switch (value)
            {
                case bool b: WriteInteger(b ? 1u : 0u, 1); return;
                case byte n: WriteInteger(n, 8); return;
                case sbyte n: WriteInteger(unchecked((byte)n), 8); return;
                case ushort n: WriteInteger(n, 16); return;
                case short n: WriteInteger(unchecked((ushort)n), 16); return;
                case char n: WriteInteger(n, 16); return;
                case uint n: WriteInteger(n, 32); return;
                case int n: WriteInteger(unchecked((uint)n), 32); return;
                case ulong n: WriteInteger(n, 64); return;
                case long n: WriteInteger(unchecked((ulong)n), 64); return;
                case UInt128 n: WriteInteger(n, 128); return;
                case Int128 n: WriteInteger(unchecked((UInt128)n), 128); return;
                case nuint n: WriteInteger(n, (uint)(IntPtr.Size * 8)); return;
                case nint n: WriteInteger(unchecked((nuint)n), (uint)(IntPtr.Size * 8)); return;
                case Half n: WriteInteger(BitConverter.HalfToUInt16Bits(n), 16); return;
                case float n: WriteInteger(BitConverter.SingleToUInt32Bits(n), 32); return;
                case double n: WriteInteger(BitConverter.DoubleToUInt64Bits(n), 64); return;
                case string text: WriteBytes(Utf8.GetBytes(text)); return;
                case byte[] bytes: WriteBytes(bytes); return;
            }
            if (!type.IsValueType)
            {
                added = _path.Add(value);
                if (!added) throw new ArgumentException("Cyclic hash value.");
            }
            if (value is IHashValue custom) { custom.WriteHash(ref this); return; }
            if (value is Array array)
            {
                if (array.Rank != 1 || array.GetLowerBound(0) != 0) throw new NotSupportedException("Use explicit fields for multidimensional arrays.");
                WriteLength((ulong)array.Length);
                Type element = type.GetElementType()!;
                foreach (object? item in array) WriteObject(item, element);
                return;
            }
            if (value is IList list)
            {
                Type? sequence = type.GetInterfaces().FirstOrDefault(t => t.IsGenericType && t.GetGenericTypeDefinition() == typeof(IList<>));
                if (sequence is null) throw new NotSupportedException("Use a typed slice for non-generic collections.");
                Type element = sequence.GetGenericArguments()[0];
                WriteLength((ulong)list.Count);
                foreach (object? item in list) WriteObject(item, element);
                return;
            }
            if (type.IsPrimitive || (type.Namespace?.StartsWith("System", StringComparison.Ordinal) == true && value is not System.Runtime.CompilerServices.ITuple) || value is Delegate)
                throw new NotSupportedException($"Provide IHashValue for {type}.");
            foreach (FieldInfo field in Fields.GetOrAdd(type, GetFields)) WriteObject(field.GetValue(value), field.FieldType);
        }
        finally { if (added) _path.Remove(value!); --_depth; }
    }
    private static FieldInfo[] GetFields(Type type)
    {
        // Fields only, base first and declaration order. No getters, padding,
        // static fields, GetHashCode(), or process-randomized string hashes.
        var hierarchy = new Stack<Type>();
        for (Type? t = type; t is not null && t != typeof(object) && t != typeof(ValueType); t = t.BaseType) hierarchy.Push(t);
        return hierarchy.SelectMany(t => t.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly).OrderBy(f => f.MetadataToken)).ToArray();
    }
}
