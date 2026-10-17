/* SPDX-License-Identifier: CC0-1.0 */
#include "fluxion_hash.h"
#include <string.h>

#define P1 UINT64_C(0x9E3779B185EBCA87)
#define P2 UINT64_C(0xC2B2AE3D27D4EB4F)
#define P3 UINT64_C(0x165667B19E3779F9)
#define P4 UINT64_C(0x85EBCA77C2B2AE63)
#define P5 UINT64_C(0x27D4EB2F165667C5)
#define CUSTOM_CRC 8u

static uint32_t rot32(uint32_t x, unsigned n) { return (x << n) | (x >> (32 - n)); }
static uint64_t rot64(uint64_t x, unsigned n) { return (x << n) | (x >> (64 - n)); }
static uint32_t read32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t read64(const uint8_t *p) { return read32(p) | ((uint64_t)read32(p + 4) << 32); }
static uint32_t mix32(uint32_t h) {
    h ^= h >> 16; h *= UINT32_C(0x85EBCA6B);
    h ^= h >> 13; h *= UINT32_C(0xC2B2AE35);
    return h ^ (h >> 16);
}
static uint64_t mix64(uint64_t h) {
    h ^= h >> 33; h *= UINT64_C(0xFF51AFD7ED558CCD);
    h ^= h >> 33; h *= UINT64_C(0xC4CEB9FE1A85EC53);
    return h ^ (h >> 33);
}
static uint32_t murmur_word(uint32_t k) {
    return rot32(k * UINT32_C(0xCC9E2D51), 15) * UINT32_C(0x1B873593);
}
static void murmur_block(fx_hash_state *s, const uint8_t *p) {
    uint32_t h = (uint32_t)s->lanes[0] ^ murmur_word(read32(p));
    s->lanes[0] = rot32(h, 13) * UINT32_C(5) + UINT32_C(0xE6546B64);
}
static uint64_t xx_accumulate(uint64_t acc, uint64_t input) { return rot64(acc + input * P2, 31) * P1; }
static void xx_block(fx_hash_state *s, const uint8_t *p) {
    for (unsigned i = 0; i < 4; ++i) s->lanes[i] = xx_accumulate(s->lanes[i], read64(p + i * 8));
}

/* Immutable tables generated from the original reflected polynomials. */
#include "crc_tables.inc"

uint32_t fx_hash_abi_version(void) { return FX_HASH_ABI_VERSION; }
size_t fx_hash_state_size(void) { return sizeof(fx_hash_state); }

void fx_hash_crc_init_from(fx_hash_state *s, uint32_t polynomial, uint32_t digest) {
    memset(s, 0, sizeof(*s));
    s->algorithm = CUSTOM_CRC;
    s->seed = polynomial;
    s->lanes[0] = (uint32_t)~digest;
}

int fx_hash_init_seed(fx_hash_state *s, fx_hash_algorithm algorithm, uint64_t seed) {
    memset(s, 0, sizeof(*s));
    s->algorithm = (uint32_t)algorithm;
    s->seed = seed;
    switch (algorithm) {
    case FX_HASH_FNV1A32: case FX_HASH_MURMUR3: s->lanes[0] = (uint32_t)seed; break;
    case FX_HASH_FNV1A64: s->lanes[0] = seed; break;
    case FX_HASH_XX64:
        s->lanes[0] = seed + P1 + P2; s->lanes[1] = seed + P2;
        s->lanes[2] = seed; s->lanes[3] = seed - P1;
        break;
    case FX_HASH_CRC32: case FX_HASH_CRC32C: case FX_HASH_CRC32_KOOPMAN:
        s->lanes[0] = (uint32_t)~(uint32_t)seed;
        s->seed = algorithm == FX_HASH_CRC32 ? FX_HASH_CRC_IEEE :
            algorithm == FX_HASH_CRC32C ? FX_HASH_CRC_CASTAGNOLI : FX_HASH_CRC_KOOPMAN;
        break;
    default: memset(s, 0, sizeof(*s)); return -1;
    }
    return 0;
}

int fx_hash_init(fx_hash_state *s, fx_hash_algorithm algorithm) {
    uint64_t seed = algorithm == FX_HASH_FNV1A32 ? UINT64_C(0x811C9DC5) :
        algorithm == FX_HASH_FNV1A64 ? UINT64_C(0xCBF29CE484222325) : 0;
    return fx_hash_init_seed(s, algorithm, seed);
}

void fx_hash_update(fx_hash_state *s, const void *bytes, size_t length) {
    const uint8_t *p = (const uint8_t *)bytes;
    if (length == 0) return; /* Also permits NULL without pointer arithmetic. */
    s->total += length;
    switch (s->algorithm) {
    case FX_HASH_FNV1A32: {
        uint32_t h = (uint32_t)s->lanes[0];
        for (size_t i = 0; i < length; ++i) h = (h ^ p[i]) * UINT32_C(0x01000193);
        s->lanes[0] = h; return;
    }
    case FX_HASH_FNV1A64:
        for (size_t i = 0; i < length; ++i) s->lanes[0] = (s->lanes[0] ^ p[i]) * UINT64_C(0x100000001B3);
        return;
    case FX_HASH_MURMUR3: case FX_HASH_XX64: {
        const uint32_t block = s->algorithm == FX_HASH_MURMUR3 ? 4 : 32;
        if (s->buffered) {
            size_t take = block - s->buffered;
            if (take > length) take = length;
            memcpy(s->buffer + s->buffered, p, take);
            s->buffered += (uint32_t)take; p += take; length -= take;
            if (s->buffered < block) return;
            if (block == 4) murmur_block(s, s->buffer); else xx_block(s, s->buffer);
            s->buffered = 0;
        }
        while (length >= block) {
            if (block == 4) murmur_block(s, p); else xx_block(s, p);
            p += block; length -= block;
        }
        if (length) memcpy(s->buffer, p, length);
        s->buffered = (uint32_t)length; return;
    }
    case FX_HASH_CRC32: case FX_HASH_CRC32C: case FX_HASH_CRC32_KOOPMAN: case CUSTOM_CRC: {
        uint32_t h = (uint32_t)s->lanes[0], polynomial = (uint32_t)s->seed;
        const uint32_t *table = polynomial == FX_HASH_CRC_IEEE ? crc_ieee :
            polynomial == FX_HASH_CRC_CASTAGNOLI ? crc_castagnoli :
            polynomial == FX_HASH_CRC_KOOPMAN ? crc_koopman : NULL;
        for (size_t i = 0; i < length; ++i) {
            if (table) h = table[(h ^ p[i]) & 255] ^ (h >> 8);
            else {
                h ^= p[i];
                for (unsigned bit = 0; bit < 8; ++bit) h = (h >> 1) ^ ((0u - (h & 1u)) & polynomial);
            }
        }
        s->lanes[0] = h; return;
    }
    default: return; /* Only reachable if the caller ignored failed init. */
    }
}

uint64_t fx_hash_final(const fx_hash_state *s) {
    switch (s->algorithm) {
    case FX_HASH_FNV1A32: case FX_HASH_FNV1A64: return s->lanes[0];
    case FX_HASH_MURMUR3: {
        uint32_t h = (uint32_t)s->lanes[0], tail = 0;
        for (uint32_t i = 0; i < s->buffered; ++i) tail |= (uint32_t)s->buffer[i] << (8 * i);
        if (s->buffered) h ^= murmur_word(tail);
        return mix32(h ^ (uint32_t)s->total);
    }
    case FX_HASH_XX64: {
        uint64_t h;
        if (s->total >= 32) {
            h = rot64(s->lanes[0], 1) + rot64(s->lanes[1], 7) + rot64(s->lanes[2], 12) + rot64(s->lanes[3], 18);
            for (unsigned i = 0; i < 4; ++i) h = (h ^ xx_accumulate(0, s->lanes[i])) * P1 + P4;
        } else h = s->seed + P5;
        h += s->total;
        const uint8_t *p = s->buffer;
        size_t n = s->buffered;
        while (n >= 8) { h ^= xx_accumulate(0, read64(p)); h = rot64(h, 27) * P1 + P4; p += 8; n -= 8; }
        if (n >= 4) { h ^= (uint64_t)read32(p) * P1; h = rot64(h, 23) * P2 + P3; p += 4; n -= 4; }
        while (n--) { h ^= (uint64_t)*p++ * P5; h = rot64(h, 11) * P1; }
        h ^= h >> 33; h *= P2; h ^= h >> 29; h *= P3;
        return h ^ (h >> 32);
    }
    case FX_HASH_CRC32: case FX_HASH_CRC32C: case FX_HASH_CRC32_KOOPMAN: case CUSTOM_CRC:
        return (uint32_t)~(uint32_t)s->lanes[0];
    default: return 0;
    }
}

#define ONE_SHOT(name, type, alg) \
    type name(const void *bytes, size_t length) { \
        fx_hash_state s; (void)fx_hash_init(&s, alg); fx_hash_update(&s, bytes, length); return (type)fx_hash_final(&s); \
    }
ONE_SHOT(fx_hash_fnv1a32, uint32_t, FX_HASH_FNV1A32)
ONE_SHOT(fx_hash_fnv1a64, uint64_t, FX_HASH_FNV1A64)
ONE_SHOT(fx_hash_crc32, uint32_t, FX_HASH_CRC32)
ONE_SHOT(fx_hash_crc32c, uint32_t, FX_HASH_CRC32C)
uint32_t fx_hash_murmur3(const void *p, size_t n, uint32_t seed) {
    fx_hash_state s; (void)fx_hash_init_seed(&s, FX_HASH_MURMUR3, seed); fx_hash_update(&s, p, n); return (uint32_t)fx_hash_final(&s);
}
uint64_t fx_hash_xx64(const void *p, size_t n, uint64_t seed) {
    fx_hash_state s; (void)fx_hash_init_seed(&s, FX_HASH_XX64, seed); fx_hash_update(&s, p, n); return fx_hash_final(&s);
}
uint32_t fx_hash_crc(const void *p, size_t n, uint32_t polynomial) {
    fx_hash_state s; fx_hash_crc_init_from(&s, polynomial, 0); fx_hash_update(&s, p, n); return (uint32_t)fx_hash_final(&s);
}
static uint32_t matrix_apply(const uint32_t matrix[32], uint32_t vector) {
    uint32_t sum = 0;
    for (unsigned i = 0; vector; ++i, vector >>= 1) if (vector & 1u) sum ^= matrix[i];
    return sum;
}
static void matrix_square(uint32_t out[32], const uint32_t matrix[32]) {
    for (unsigned i = 0; i < 32; ++i) out[i] = matrix_apply(matrix, matrix[i]);
}
uint32_t fx_hash_crc_combine(uint32_t first, uint32_t second, uint64_t n, uint32_t polynomial) {
    uint32_t odd[32], even[32];
    if (n == 0) return first;
    odd[0] = polynomial;
    for (unsigned i = 1; i < 32; ++i) odd[i] = UINT32_C(1) << (i - 1);
    matrix_square(even, odd); matrix_square(odd, even);
    do {
        matrix_square(even, odd); if (n & 1u) first = matrix_apply(even, first);
        n >>= 1; if (!n) break;
        matrix_square(odd, even); if (n & 1u) first = matrix_apply(odd, first);
        n >>= 1;
    } while (n);
    return first ^ second;
}

uint64_t fx_hash_combine_step(uint64_t state, uint64_t value) { return mix64(state * FX_HASH_COMBINE_EMPTY ^ mix64(value)); }
uint64_t fx_hash_combine_pair(uint64_t a, uint64_t b) { return fx_hash_combine_step(fx_hash_combine_step(FX_HASH_COMBINE_EMPTY, a), b); }
uint64_t fx_hash_combine_all(const uint64_t *values, size_t count) {
    uint64_t state = FX_HASH_COMBINE_EMPTY;
    for (size_t i = 0; i < count; ++i) state = fx_hash_combine_step(state, values[i]);
    return state;
}
void fx_hash_unordered_init(fx_hash_unordered *s) { s->total = 0; s->count = 0; }
void fx_hash_unordered_add(fx_hash_unordered *s, uint64_t v) { s->total += mix64(v); ++s->count; }
void fx_hash_unordered_remove(fx_hash_unordered *s, uint64_t v) { s->total -= mix64(v); --s->count; }
uint64_t fx_hash_unordered_final(const fx_hash_unordered *s) { return mix64(FX_HASH_COMBINE_EMPTY ^ s->total ^ s->count * FX_HASH_COMBINE_EMPTY); }
uint64_t fx_hash_combine_unordered(const uint64_t *values, size_t count) {
    fx_hash_unordered s; fx_hash_unordered_init(&s);
    for (size_t i = 0; i < count; ++i) fx_hash_unordered_add(&s, values[i]);
    return fx_hash_unordered_final(&s);
}
