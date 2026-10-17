/* SPDX-License-Identifier: CC0-1.0 */
#include "fluxion_hash.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)

int main(void) {
    CHECK(fx_hash_abi_version() == FX_HASH_ABI_VERSION);
    CHECK(fx_hash_state_size() == sizeof(fx_hash_state));
    CHECK(fx_hash_fnv1a32(NULL, 0) == UINT32_C(0x811C9DC5));
    CHECK(fx_hash_fnv1a32("abc", 3) == UINT32_C(0x1A47E90B));
    CHECK(fx_hash_fnv1a64("abc", 3) == UINT64_C(0xE71FA2190541574B));
    CHECK(fx_hash_murmur3("fluxion", 7, 0x1234) == UINT32_C(0xA6BC0EC0));
    CHECK(fx_hash_xx64(NULL, 0, 0) == UINT64_C(0xEF46DB3751D8E999));
    CHECK(fx_hash_xx64("fluxion", 7, 0xDEADBEEF) == UINT64_C(0x7695D4A839645C48));
    CHECK(fx_hash_crc32("123456789", 9) == UINT32_C(0xCBF43926));
    CHECK(fx_hash_crc32c("123456789", 9) == UINT32_C(0xE3069283));
    CHECK(fx_hash_crc("123456789", 9, FX_HASH_CRC_KOOPMAN) == UINT32_C(0x2D3DD0AE));
    uint8_t storage[258];
    for (size_t i = 0; i < sizeof(storage); ++i) storage[i] = (uint8_t)i;
    /* Unaligned input, all byte values, every split and a non-consuming final. */
    for (int algorithm = FX_HASH_FNV1A32; algorithm <= FX_HASH_CRC32_KOOPMAN; ++algorithm) {
        fx_hash_state whole;
        CHECK(fx_hash_init(&whole, (fx_hash_algorithm)algorithm) == 0);
        fx_hash_update(&whole, storage + 1, 256);
        uint64_t expected = fx_hash_final(&whole);
        for (size_t split = 0; split <= 256; ++split) {
            fx_hash_state s;
            CHECK(fx_hash_init(&s, (fx_hash_algorithm)algorithm) == 0);
            fx_hash_update(&s, storage + 1, split);
            (void)fx_hash_final(&s);
            fx_hash_update(&s, NULL, 0);
            fx_hash_update(&s, storage + 1 + split, 256 - split);
            CHECK(fx_hash_final(&s) == expected);
            CHECK(fx_hash_final(&s) == expected);
        }
    }
    fx_hash_state s;
    CHECK(fx_hash_init(&s, (fx_hash_algorithm)99) == -1);
    CHECK(s.algorithm == 0);
    uint32_t a = fx_hash_crc32("1234", 4), b = fx_hash_crc32("56789", 5);
    fx_hash_crc_init_from(&s, FX_HASH_CRC_IEEE, a);
    fx_hash_update(&s, "56789", 5);
    CHECK(fx_hash_final(&s) == UINT32_C(0xCBF43926));
    CHECK(fx_hash_crc_combine(a, b, 5, FX_HASH_CRC_IEEE) == UINT32_C(0xCBF43926));
    CHECK(fx_hash_crc_combine(a, b, 0, FX_HASH_CRC_IEEE) == a);
    uint64_t values[] = {1, 2, 3};
    CHECK(fx_hash_combine_pair(1, 2) == UINT64_C(0xB18793696892B468));
    CHECK(fx_hash_combine_all(values, 3) == UINT64_C(0x1D3C257254114B29));
    CHECK(fx_hash_combine_unordered(values, 3) == UINT64_C(0x31463BA4ACD51A67));
    fx_hash_unordered u;
    fx_hash_unordered_init(&u);
    for (size_t i = 0; i < 3; ++i) fx_hash_unordered_add(&u, values[i]);
    fx_hash_unordered_remove(&u, 99); fx_hash_unordered_add(&u, 99);
    CHECK(fx_hash_unordered_final(&u) == fx_hash_combine_unordered(values, 3));
    CHECK(fx_hash_combine_all(NULL, 0) == FX_HASH_COMBINE_EMPTY);
    puts("C API: passed");
    return 0;
}
