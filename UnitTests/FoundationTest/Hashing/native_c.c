/* SPDX-License-Identifier: CC0-1.0 */
#include "fluxion_test.h"
#include "fluxion_hash.h"
#include <stdio.h>
#include <string.h>
#include "../../../Data/UnitTests/Hashing/legacy_values.inc"

struct input { const char *data; size_t length; int fail; };
static int read_chunk(void *context, void *buffer, size_t capacity, size_t *length) {
    struct input *in = context;
    if (in->fail) return 1;
    *length = in->length < capacity ? in->length : capacity;
    memcpy(buffer, in->data, *length);
    in->data += *length; in->length -= *length;
    return 0;
}
static int bad_read(void *context, void *buffer, size_t capacity, size_t *length) {
    (void)context; (void)buffer; *length = capacity + 1; return 0;
}

int main(void) {
    FX_REQUIRE(fx_hash_abi_version() == FX_HASH_ABI_VERSION);
    FX_REQUIRE(fx_hash_state_size() == sizeof(fx_hash_state));
    FX_REQUIRE(fx_hash_fnv1a32(NULL, 0) == UINT32_C(0x811C9DC5));
    FX_REQUIRE(fx_hash_fnv1a32("abc", 3) == UINT32_C(0x1A47E90B));
    FX_REQUIRE(fx_hash_fnv1a64("abc", 3) == UINT64_C(0xE71FA2190541574B));
    FX_REQUIRE(fx_hash_murmur3("fluxion", 7, 0x1234) == UINT32_C(0xA6BC0EC0));
    FX_REQUIRE(fx_hash_xx64(NULL, 0, 0) == UINT64_C(0xEF46DB3751D8E999));
    FX_REQUIRE(fx_hash_xx64("fluxion", 7, 0xDEADBEEF) == UINT64_C(0x7695D4A839645C48));
    FX_REQUIRE(fx_hash_crc32("123456789", 9) == UINT32_C(0xCBF43926));
    FX_REQUIRE(fx_hash_crc32c("123456789", 9) == UINT32_C(0xE3069283));
    FX_REQUIRE(fx_hash_crc("123456789", 9, FX_HASH_CRC_KOOPMAN) == UINT32_C(0x2D3DD0AE));
    uint8_t storage[258];
    for (size_t i = 0; i < sizeof(storage); ++i) storage[i] = (uint8_t)i;
    /* Unaligned input, all byte values, every split and a non-consuming final. */
    for (int algorithm = FX_HASH_FNV1A32; algorithm <= FX_HASH_CRC32_KOOPMAN; ++algorithm) {
        fx_hash_state whole;
        FX_REQUIRE(fx_hash_init(&whole, (fx_hash_algorithm)algorithm) == 0);
        fx_hash_update(&whole, storage + 1, 256);
        uint64_t expected = fx_hash_final(&whole);
        for (size_t split = 0; split <= 256; ++split) {
            fx_hash_state s;
            FX_REQUIRE(fx_hash_init(&s, (fx_hash_algorithm)algorithm) == 0);
            fx_hash_update(&s, storage + 1, split);
            (void)fx_hash_final(&s);
            fx_hash_update(&s, NULL, 0);
            fx_hash_update(&s, storage + 1 + split, 256 - split);
            FX_REQUIRE(fx_hash_final(&s) == expected);
            FX_REQUIRE(fx_hash_final(&s) == expected);
        }
    }
    fx_hash_state s;
    FX_REQUIRE(fx_hash_init(&s, (fx_hash_algorithm)99) == -1);
    FX_REQUIRE(s.algorithm == 0);
    uint32_t a = fx_hash_crc32("1234", 4), b = fx_hash_crc32("56789", 5);
    fx_hash_crc_init_from(&s, FX_HASH_CRC_IEEE, a);
    fx_hash_update(&s, "56789", 5);
    FX_REQUIRE(fx_hash_final(&s) == UINT32_C(0xCBF43926));
    FX_REQUIRE(fx_hash_crc_combine(a, b, 5, FX_HASH_CRC_IEEE) == UINT32_C(0xCBF43926));
    FX_REQUIRE(fx_hash_crc_combine(a, b, 0, FX_HASH_CRC_IEEE) == a);
    uint64_t values[] = {1, 2, 3};
    FX_REQUIRE(fx_hash_combine_pair(1, 2) == UINT64_C(0xB18793696892B468));
    FX_REQUIRE(fx_hash_combine_all(values, 3) == UINT64_C(0x1D3C257254114B29));
    FX_REQUIRE(fx_hash_combine_unordered(values, 3) == UINT64_C(0x31463BA4ACD51A67));
    fx_hash_unordered u;
    fx_hash_unordered_init(&u);
    for (size_t i = 0; i < 3; ++i) fx_hash_unordered_add(&u, values[i]);
    fx_hash_unordered_remove(&u, 99); fx_hash_unordered_add(&u, 99);
    FX_REQUIRE(fx_hash_unordered_final(&u) == fx_hash_combine_unordered(values, 3));
    FX_REQUIRE(fx_hash_combine_all(NULL, 0) == FX_HASH_COMBINE_EMPTY);
    fx_hash_value float_value = { .kind = FX_HASH_VALUE_INTEGER, .bit_width = 32, .low = UINT32_C(0x3FC00000) };
    fx_hash_value fields[] = {
        { .kind = FX_HASH_VALUE_BYTE_SLICE, .bytes = "engine", .count = 6 },
        { .kind = FX_HASH_VALUE_INTEGER, .bit_width = 16, .low = 42 },
        { .kind = FX_HASH_VALUE_OPTIONAL, .items = &float_value, .count = 1 }
    };
    fx_hash_value record = { .kind = FX_HASH_VALUE_SEQUENCE, .items = fields, .count = 3 };
    uint64_t digest;
    if (sizeof(size_t) == 8) {
        FX_REQUIRE(fx_hash_value_hash(FX_HASH_XX64, &record, &digest) == FX_HASH_OK);
        FX_REQUIRE(digest == legacy_values[0][0]);
        FX_REQUIRE(fx_hash_value_hash_seed(FX_HASH_XX64, 42, &record, &digest) == FX_HASH_OK);
        FX_REQUIRE(digest == legacy_values[0][1]);
    }
    FX_REQUIRE(fx_hash_init(&s, FX_HASH_XX64) == 0);
    fx_hash_update(&s, "prefix", 6);
    fx_hash_state saved = s;
    fields[1].bit_width = 129; /* Fails after the first field: update is atomic. */
    FX_REQUIRE(fx_hash_update_value(&s, &record) == FX_HASH_INVALID_VALUE);
    FX_REQUIRE(memcmp(&s, &saved, sizeof(s)) == 0);
    FX_REQUIRE(fx_hash_value_integer(&s, 0, 0, 129) == FX_HASH_INVALID_VALUE);
    FX_REQUIRE(fx_hash_value_length(&s, UINT64_C(0x100000000), 32) == FX_HASH_INVALID_VALUE);
    FX_REQUIRE(fx_hash_value_bytes(&s, NULL, 1, 64) == FX_HASH_INVALID_VALUE);
    FX_REQUIRE(memcmp(&s, &saved, sizeof(s)) == 0);
    fx_hash_value cycle = { .kind = FX_HASH_VALUE_SEQUENCE, .count = 1 };
    cycle.items = &cycle;
    FX_REQUIRE(fx_hash_update_value(&s, &cycle) == FX_HASH_DEPTH_LIMIT);
    FX_REQUIRE(memcmp(&s, &saved, sizeof(s)) == 0);
    FX_REQUIRE(fx_hash_value_hash(FX_HASH_XX64, &record, NULL) == FX_HASH_INVALID_VALUE);
    FX_REQUIRE(fx_hash_init(&s, FX_HASH_XX64) == 0);
    FX_REQUIRE(fx_hash_value_f32(&s, -0.0f) == 0);
    const uint8_t negative_zero[] = {0, 0, 0, 128};
    FX_REQUIRE(fx_hash_final(&s) == fx_hash_xx64(negative_zero, 4, 0));
    FX_REQUIRE(fx_hash_init(&s, FX_HASH_XX64) == 0);
    FX_REQUIRE(fx_hash_value_integer(&s, UINT64_MAX, UINT64_MAX, 7) == 0);
    FX_REQUIRE(fx_hash_final(&s) == legacy_values[13][0]);
    uint8_t wide[33]; memset(wide, 255, sizeof(wide));
    FX_REQUIRE(fx_hash_init(&s, FX_HASH_XX64) == 0);
    FX_REQUIRE(fx_hash_value_integer_bytes(&s, wide, 257) == 0);
    wide[32] = 1;
    FX_REQUIRE(fx_hash_final(&s) == fx_hash_xx64(wide, sizeof(wide), 0));
    char scratch[3]; struct input in = { "a stream in chunks", 18, 0 };
    FX_REQUIRE(fx_hash_init(&s, FX_HASH_XX64) == 0);
    FX_REQUIRE(fx_hash_read(&s, read_chunk, &in, scratch, sizeof(scratch)) == 0);
    FX_REQUIRE(fx_hash_final(&s) == fx_hash_xx64("a stream in chunks", 18, 0));
    saved = s;
    FX_REQUIRE(fx_hash_read(&s, bad_read, NULL, scratch, sizeof(scratch)) == FX_HASH_INVALID_VALUE);
    FX_REQUIRE(memcmp(&s, &saved, sizeof(s)) == 0);
    in.fail = 1;
    FX_REQUIRE(fx_hash_read(&s, read_chunk, &in, scratch, sizeof(scratch)) == FX_HASH_IO_ERROR);
    FX_REQUIRE(fx_hash_read(&s, read_chunk, &in, NULL, 0) == FX_HASH_INVALID_VALUE);
    return fx_test_result("C API");
}
