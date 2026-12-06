// SPDX-License-Identifier: CC0-1.0
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Fluxion.Hash;

internal static unsafe partial class Native
{
    private const string Library = "fluxion_hash";

    // Kept in sync with fx_hash_state. Checked against the loaded library.
    [StructLayout(LayoutKind.Sequential)]
    internal struct State
    {
        internal fixed ulong Lanes[4];
        internal ulong Seed;
        internal ulong Total;
        internal uint Buffered;
        internal uint Algorithm;
        internal fixed byte Buffer[32];
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct UnorderedState
    {
        internal ulong Total;
        internal ulong Count;
    }

    static Native()
    {
        if (AbiVersion() != 2 || StateSize() != (nuint)sizeof(State))
            throw new BadImageFormatException("Fluxion.Hash native ABI does not match the managed binding.");
    }

    [LibraryImport(Library, EntryPoint = "fx_hash_abi_version")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint AbiVersion();

    [LibraryImport(Library, EntryPoint = "fx_hash_state_size")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nuint StateSize();

    [LibraryImport(Library, EntryPoint = "fx_hash_init")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int Init(State* state, Algorithm algorithm);

    [LibraryImport(Library, EntryPoint = "fx_hash_init_seed")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int InitSeed(State* state, Algorithm algorithm, ulong seed);

    [LibraryImport(Library, EntryPoint = "fx_hash_update")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void Update(State* state, byte* bytes, nuint length);

    [LibraryImport(Library, EntryPoint = "fx_hash_final")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong Final(State* state);

    [LibraryImport(Library, EntryPoint = "fx_hash_fnv1a32")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint Fnv1a32(byte* bytes, nuint length);

    [LibraryImport(Library, EntryPoint = "fx_hash_fnv1a64")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong Fnv1a64(byte* bytes, nuint length);

    [LibraryImport(Library, EntryPoint = "fx_hash_murmur3")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint Murmur3(byte* bytes, nuint length, uint seed);

    [LibraryImport(Library, EntryPoint = "fx_hash_xx64")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong Xx64(byte* bytes, nuint length, ulong seed);

    [LibraryImport(Library, EntryPoint = "fx_hash_crc32")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint Crc32(byte* bytes, nuint length);

    [LibraryImport(Library, EntryPoint = "fx_hash_crc32c")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint Crc32c(byte* bytes, nuint length);

    [LibraryImport(Library, EntryPoint = "fx_hash_crc")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint Crc(byte* bytes, nuint length, uint polynomial);

    [LibraryImport(Library, EntryPoint = "fx_hash_crc_combine")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint CombineCrc(uint first, uint second, ulong secondLength, uint polynomial);

    [LibraryImport(Library, EntryPoint = "fx_hash_combine_pair")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong CombinePair(ulong first, ulong second);

    [LibraryImport(Library, EntryPoint = "fx_hash_combine_step")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong CombineStep(ulong state, ulong value);

    [LibraryImport(Library, EntryPoint = "fx_hash_combine_all")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong Combine(ulong* values, nuint count);

    [LibraryImport(Library, EntryPoint = "fx_hash_combine_unordered")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong CombineUnordered(ulong* values, nuint count);

    [LibraryImport(Library, EntryPoint = "fx_hash_unordered_add")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void UnorderedAdd(UnorderedState* state, ulong value);

    [LibraryImport(Library, EntryPoint = "fx_hash_unordered_remove")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void UnorderedRemove(UnorderedState* state, ulong value);

    [LibraryImport(Library, EntryPoint = "fx_hash_unordered_final")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong UnorderedFinal(UnorderedState* state);

    [LibraryImport(Library, EntryPoint = "fx_hash_value_integer")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int ValueInteger(State* state, ulong low, ulong high, uint bits);

    [LibraryImport(Library, EntryPoint = "fx_hash_value_integer_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int ValueIntegerBytes(State* state, byte* bytes, uint bits);

    [LibraryImport(Library, EntryPoint = "fx_hash_value_length")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int ValueLength(State* state, ulong length, uint bits);

    [LibraryImport(Library, EntryPoint = "fx_hash_value_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int ValueBytes(State* state, byte* bytes, nuint length, uint bits);

    [LibraryImport(Library, EntryPoint = "fx_hash_crc_init_from")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void CrcInitFrom(State* state, uint polynomial, uint digest);
}

