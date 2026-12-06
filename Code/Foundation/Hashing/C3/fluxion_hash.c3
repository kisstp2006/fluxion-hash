// SPDX-License-Identifier: CC0-1.0
<*
 Fluxion Hash for C3: the hashes, checksums and combiners of the C core
 (../fluxion_hash.h). Link the static library (`zig build native` ->
 zig-out/lib/fluxion_hash_static.lib or libfluxion_hash_static.a) or the
 shared one.

 ```c3
 import fluxion::foundation::hash;

 ulong h = hash::xx64("fluxion");
 uint c = hash::crc32("123456789");

 hash::State s;
 s.init(XX64)!;
 s.update("a stream ");
 s.update("in chunks");
 ulong same = s.final();
 ```

 A short key hashes in one call; a stream through a `State`, which gives the
 same digest. A failure comes back as `hash::INVALID_VALUE`, `DEPTH_LIMIT`
 or `IO_ERROR`.
*>
module fluxion::foundation::hash;

// ------------------------------------------------------------------- C ABI

const uint ABI_VERSION = 2;
<* What combining nothing gives, and the seed of a combination. *>
const ulong COMBINE_EMPTY = 0x9E3779B97F4A7C15;
<* Reflected CRC-32 polynomials. *>
const uint CRC_IEEE = 0xEDB88320;
const uint CRC_CASTAGNOLI = 0x82F63B78;
const uint CRC_KOOPMAN = 0xEB31D82E;

constset Algorithm : uint
{
	FNV1A32 = 1,
	FNV1A64,
	MURMUR3,
	XX64,
	CRC32,
	CRC32C,
	CRC32_KOOPMAN,
}

<* fx_hash_state: the caller's, copyable, allocating nothing. Fields are private. *>
struct State
{
	ulong[4] lanes;
	ulong seed;
	ulong total;
	uint buffered;
	uint algorithm;
	char[32] buffer;
}

<* An order-independent combination: add and remove in any order. *>
struct Unordered
{
	ulong total;
	ulong count;
}

constset ValueKind : uint
{
	INTEGER = 1,
	RAW_BYTES,
	BYTE_SLICE,
	SEQUENCE,
	SLICE,
	OPTIONAL,
	EMPTY,
}

<*
 fx_hash_value: one node of a value tree hashed in its canonical encoding
 (see the header). The tree is borrowed, never kept.
*>
struct Value
{
	ValueKind kind;
	uint bit_width;
	ulong low;
	ulong high;
	void* bytes;
	Value* items;
	usz count;
}

<* Writes at most `capacity` bytes and says how many; zero at the end. Non-zero is an I/O error. *>
alias ReadFn = fn CInt(void* context, void* buffer, usz capacity, usz* length);

extern fn uint fx_hash_abi_version();
extern fn usz fx_hash_state_size();
extern fn CInt fx_hash_init(State* state, Algorithm algorithm);
extern fn CInt fx_hash_init_seed(State* state, Algorithm algorithm, ulong seed);
extern fn void fx_hash_update(State* state, void* bytes, usz length);
extern fn ulong fx_hash_final(State* state);
extern fn uint fx_hash_fnv1a32(void* bytes, usz length);
extern fn ulong fx_hash_fnv1a64(void* bytes, usz length);
extern fn uint fx_hash_fnv1a32_seed(void* bytes, usz length, uint basis);
extern fn ulong fx_hash_fnv1a64_seed(void* bytes, usz length, ulong basis);
extern fn uint fx_hash_murmur3(void* bytes, usz length, uint seed);
extern fn ulong fx_hash_xx64(void* bytes, usz length, ulong seed);
extern fn uint fx_hash_crc32(void* bytes, usz length);
extern fn uint fx_hash_crc32c(void* bytes, usz length);
extern fn void fx_hash_crc_init_from(State* state, uint polynomial, uint digest);
extern fn uint fx_hash_crc(void* bytes, usz length, uint polynomial);
extern fn uint fx_hash_crc_combine(uint first, uint second, ulong second_length, uint polynomial);
extern fn ulong fx_hash_combine_step(ulong state, ulong value);
extern fn ulong fx_hash_combine_pair(ulong first, ulong second);
extern fn ulong fx_hash_combine_all(ulong* values, usz count);
extern fn void fx_hash_unordered_init(Unordered* state);
extern fn void fx_hash_unordered_add(Unordered* state, ulong value);
extern fn void fx_hash_unordered_remove(Unordered* state, ulong value);
extern fn ulong fx_hash_unordered_final(Unordered* state);
extern fn ulong fx_hash_combine_unordered(ulong* values, usz count);
extern fn CInt fx_hash_value_integer(State* state, ulong low, ulong high, uint bits);
extern fn CInt fx_hash_value_integer_bytes(State* state, void* little_endian, uint bits);
extern fn CInt fx_hash_value_length(State* state, ulong length, uint bits);
extern fn CInt fx_hash_value_bytes(State* state, void* bytes, usz length, uint length_bits);
extern fn CInt fx_hash_value_f32(State* state, float value);
extern fn CInt fx_hash_value_f64(State* state, double value);
extern fn CInt fx_hash_update_value(State* state, Value* value);
extern fn CInt fx_hash_value_hash(Algorithm algorithm, Value* value, ulong* digest);
extern fn CInt fx_hash_value_hash_seed(Algorithm algorithm, ulong seed, Value* value, ulong* digest);
extern fn CInt fx_hash_read(State* state, ReadFn read, void* context, void* scratch, usz capacity);

// ------------------------------------------------------------------ status

excuse
{
	INVALID_VALUE,
	DEPTH_LIMIT,
	IO_ERROR,
}

macro void? check(CInt status) @local
{
	switch (status)
	{
		case 0: return;
		case -2: return DEPTH_LIMIT~;
		case -3: return IO_ERROR~;
		default: return INVALID_VALUE~;
	}
}

fn uint abi_version() => fx_hash_abi_version();

// ------------------------------------------------------------- one call

fn uint fnv1a32(char[] bytes) => fx_hash_fnv1a32(bytes.ptr, bytes.len);
fn ulong fnv1a64(char[] bytes) => fx_hash_fnv1a64(bytes.ptr, bytes.len);
<* FNV with its offset basis replaced, as `State.init_seed` does. *>
fn uint fnv1a32_seed(char[] bytes, uint basis) => fx_hash_fnv1a32_seed(bytes.ptr, bytes.len, basis);
fn ulong fnv1a64_seed(char[] bytes, ulong basis) => fx_hash_fnv1a64_seed(bytes.ptr, bytes.len, basis);
fn uint murmur3(char[] bytes, uint seed = 0) => fx_hash_murmur3(bytes.ptr, bytes.len, seed);
fn ulong xx64(char[] bytes, ulong seed = 0) => fx_hash_xx64(bytes.ptr, bytes.len, seed);
fn uint crc32(char[] bytes) => fx_hash_crc32(bytes.ptr, bytes.len);
fn uint crc32c(char[] bytes) => fx_hash_crc32c(bytes.ptr, bytes.len);
<* A CRC-32 of any reflected polynomial. *>
fn uint crc(char[] bytes, uint polynomial) => fx_hash_crc(bytes.ptr, bytes.len, polynomial);
<* The CRC of two runs back to back, from the CRC of each. *>
fn uint crc_combine(uint first, uint second, ulong second_length, uint polynomial = CRC_IEEE)
	=> fx_hash_crc_combine(first, second, second_length, polynomial);

// ------------------------------------------------------------- combining

fn ulong combine_step(ulong state, ulong value) => fx_hash_combine_step(state, value);
fn ulong combine_pair(ulong first, ulong second) => fx_hash_combine_pair(first, second);
<* In order: `combine_step` from COMBINE_EMPTY over each. *>
fn ulong combine_all(ulong[] values) => fx_hash_combine_all(values.ptr, values.len);
fn ulong combine_unordered(ulong[] values) => fx_hash_combine_unordered(values.ptr, values.len);

fn void Unordered.init(&self) => fx_hash_unordered_init(self);
fn void Unordered.add(&self, ulong value) => fx_hash_unordered_add(self, value);
fn void Unordered.remove(&self, ulong value) => fx_hash_unordered_remove(self, value);
fn ulong Unordered.final(&self) => fx_hash_unordered_final(self);

// ---------------------------------------------------------------- streams

<*
 FNV starts from its offset basis, the others from seed 0.
 @return? INVALID_VALUE
*>
fn void? State.init(&self, Algorithm algorithm) => check(fx_hash_init(self, algorithm));
<*
 FNV's seed replaces its basis; a CRC's resumes from a completed checksum.
 @return? INVALID_VALUE
*>
fn void? State.init_seed(&self, Algorithm algorithm, ulong seed) => check(fx_hash_init_seed(self, algorithm, seed));
<* A CRC of any reflected polynomial, resuming from `digest`. *>
fn void State.init_crc(&self, uint polynomial, uint digest = 0) => fx_hash_crc_init_from(self, polynomial, digest);
fn void State.update(&self, char[] bytes) => fx_hash_update(self, bytes.ptr, bytes.len);
<* The digest so far, the state unchanged; a 32-bit one zero-extended. *>
fn ulong State.final(&self) => fx_hash_final(self);

<*
 Every chunk `read` gives, through `scratch`, to the end.
 @return? INVALID_VALUE, IO_ERROR
*>
fn void? State.read(&self, ReadFn read, void* context, char[] scratch)
	=> check(fx_hash_read(self, read, context, scratch.ptr, scratch.len));

// ---------------------------------------------------------------- values

<* The low `bits` (1..128) of an integer, little-endian. *>
fn void? State.value_integer(&self, uint128 value, uint bits)
	=> check(fx_hash_value_integer(self, (ulong)value, (ulong)(value >> 64), bits));
<*
 An integer of any width, given as its little-endian bytes.
 @require little_endian.len * 8 >= bits
*>
fn void? State.value_integer_bytes(&self, char[] little_endian, uint bits)
	=> check(fx_hash_value_integer_bytes(self, little_endian.ptr, bits));
<* A slice's length, in 32 or 64 bits (0: the pointer width). *>
fn void? State.value_length(&self, ulong length, uint bits = 0) => check(fx_hash_value_length(self, length, bits));
<* A byte slice: its length in `length_bits`, then the bytes. *>
fn void? State.value_bytes(&self, char[] bytes, uint length_bits = 0)
	=> check(fx_hash_value_bytes(self, bytes.ptr, bytes.len, length_bits));
fn void? State.value_f32(&self, float value) => check(fx_hash_value_f32(self, value));
fn void? State.value_f64(&self, double value) => check(fx_hash_value_f64(self, value));
<*
 A whole tree; on failure the state is as it was.
 @return? INVALID_VALUE, DEPTH_LIMIT
*>
fn void? State.update_value(&self, Value* value) => check(fx_hash_update_value(self, value));

<* A value tree's digest, as a fresh `State` of `algorithm` gives. *>
fn ulong? value_hash(Value* value, Algorithm algorithm = XX64)
{
	ulong digest;
	check(fx_hash_value_hash(algorithm, value, &digest))!;
	return digest;
}

<* The same from a State made with `init_seed`. *>
fn ulong? value_hash_seed(Value* value, ulong seed, Algorithm algorithm = XX64)
{
	ulong digest;
	check(fx_hash_value_hash_seed(algorithm, seed, value, &digest))!;
	return digest;
}
