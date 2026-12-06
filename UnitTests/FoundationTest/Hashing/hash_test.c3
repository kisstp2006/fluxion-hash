// SPDX-License-Identifier: CC0-1.0
// The C3 module against the digests native_c.c pins. Run with
// `zig build test-c3 -Dc3c=<path to c3c>`.
module fluxion::foundation::hash::tests;
import fluxion::foundation::hash;
import std::core::test;

fn void abi() @test
{
	assert(hash::abi_version() == hash::ABI_VERSION);
	assert(hash::fx_hash_state_size() == hash::State::size);
}

fn void one_call() @test
{
	assert(hash::fnv1a32("") == 0x811C9DC5);
	assert(hash::fnv1a32("abc") == 0x1A47E90B);
	assert(hash::fnv1a64("abc") == 0xE71FA2190541574B);
	assert(hash::murmur3("fluxion", 0x1234) == 0xA6BC0EC0);
	assert(hash::xx64("") == 0xEF46DB3751D8E999);
	assert(hash::xx64("fluxion", 0xDEADBEEF) == 0x7695D4A839645C48);
	assert(hash::crc32("123456789") == 0xCBF43926);
	assert(hash::crc32c("123456789") == 0xE3069283);
	assert(hash::crc("123456789", hash::CRC_KOOPMAN) == 0x2D3DD0AE);
}

fn void streams_match_one_call() @test
{
	hash::State s;
	s.init(XX64)!!;
	s.update("flu");
	s.update("xion");
	assert(s.final() == hash::xx64("fluxion"));
	s.init_seed(FNV1A32, 0x811C9DC5)!!;
	s.update("abc");
	assert(s.final() == 0x1A47E90B);
	test::@error(s.init((hash::Algorithm)99), hash::INVALID_VALUE);

	uint a = hash::crc32("1234");
	s.init_crc(hash::CRC_IEEE, a);
	s.update("56789");
	assert(s.final() == 0xCBF43926);
	assert(hash::crc_combine(a, hash::crc32("56789"), 5) == 0xCBF43926);
}

fn void combining() @test
{
	ulong[3] values = { 1, 2, 3 };
	assert(hash::combine_pair(1, 2) == 0xB18793696892B468);
	assert(hash::combine_all(&values) == 0x1D3C257254114B29);
	assert(hash::combine_unordered(&values) == 0x31463BA4ACD51A67);
	assert(hash::combine_all({}) == hash::COMBINE_EMPTY);
	hash::Unordered u;
	u.init();
	foreach (v : values) u.add(v);
	u.remove(99);
	u.add(99);
	assert(u.final() == hash::combine_unordered(&values));
}

fn void value_trees() @test
{
	hash::Value float_value = { .kind = INTEGER, .bit_width = 32, .low = 0x3FC00000 };
	hash::Value[3] fields = {
		{ .kind = BYTE_SLICE, .bytes = "engine", .count = 6 },
		{ .kind = INTEGER, .bit_width = 16, .low = 42 },
		{ .kind = OPTIONAL, .items = &float_value, .count = 1 },
	};
	hash::Value record = { .kind = SEQUENCE, .items = &fields, .count = 3 };
	$if usz::size == 8:
		assert(hash::value_hash(&record)!! == 0x79B78EB3BFD62A5F);
		assert(hash::value_hash_seed(&record, 42)!! == 0x75019913F2FA2F35);
	$endif

	// A failed update leaves the state as it was.
	hash::State s;
	s.init(XX64)!!;
	s.update("prefix");
	hash::State saved = s;
	fields[1].bit_width = 129;
	test::@error(s.update_value(&record), hash::INVALID_VALUE);
	test::@error(s.value_integer(0, 129), hash::INVALID_VALUE);
	test::@error(s.value_length(0x100000000, 32), hash::INVALID_VALUE);
	hash::Value cycle = { .kind = SEQUENCE, .count = 1 };
	cycle.items = &cycle;
	test::@error(s.update_value(&cycle), hash::DEPTH_LIMIT);
	test::@check(s.final() == saved.final(), "state unchanged");

	s.init(XX64)!!;
	s.value_f32(-0.0f)!!;
	assert(s.final() == hash::xx64({ 0, 0, 0, 128 }));
	s.init(XX64)!!;
	s.value_integer(uint128::max, 7)!!;
	assert(s.final() == 0x49D1C4F1C492EF50);
}

struct Input
{
	String data;
	bool fail;
}

fn CInt read_chunk(void* context, void* buffer, usz capacity, usz* length)
{
	Input* in = context;
	if (in.fail) return 1;
	usz n = in.data.len < capacity ? in.data.len : capacity;
	((char*)buffer)[:n] = in.data[:n];
	in.data = in.data[n..];
	*length = n;
	return 0;
}

fn void reading() @test
{
	char[3] scratch;
	Input in = { "a stream in chunks", false };
	hash::State s;
	s.init(XX64)!!;
	s.read(&read_chunk, &in, &scratch)!!;
	assert(s.final() == hash::xx64("a stream in chunks"));
	in.fail = true;
	test::@error(s.read(&read_chunk, &in, &scratch), hash::IO_ERROR);
}
