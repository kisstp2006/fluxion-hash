/* SPDX-License-Identifier: CC0-1.0 */
#ifndef FLUXION_HASH_H
#define FLUXION_HASH_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(FX_HASH_SHARED)
# if defined(FX_HASH_BUILD)
#  define FX_HASH_API __declspec(dllexport)
# else
#  define FX_HASH_API __declspec(dllimport)
# endif
#elif defined(FX_HASH_SHARED) && defined(FX_HASH_BUILD) && defined(__GNUC__)
# define FX_HASH_API __attribute__((visibility("default")))
#else
# define FX_HASH_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define FX_HASH_ABI_VERSION 2
#define FX_HASH_COMBINE_EMPTY UINT64_C(0x9E3779B97F4A7C15)
#define FX_HASH_CRC_IEEE UINT32_C(0xEDB88320)
#define FX_HASH_CRC_CASTAGNOLI UINT32_C(0x82F63B78)
#define FX_HASH_CRC_KOOPMAN UINT32_C(0xEB31D82E)

typedef enum fx_hash_algorithm {
    FX_HASH_FNV1A32 = 1,
    FX_HASH_FNV1A64,
    FX_HASH_MURMUR3,
    FX_HASH_XX64,
    FX_HASH_CRC32,
    FX_HASH_CRC32C,
    FX_HASH_CRC32_KOOPMAN
} fx_hash_algorithm;

/* Caller-owned, copyable state. Treat fields as private. No allocations.
 * Inputs may be NULL only when their length is zero. State must be initialized
 * before use. Buffers must not overlap the state. final() does not change it.
 * A state may be used on one thread at a time; independent states share no
 * mutable storage. ABI version changes whenever this layout changes. */
typedef struct fx_hash_state {
    uint64_t lanes[4];
    uint64_t seed;
    uint64_t total;
    uint32_t buffered;
    uint32_t algorithm;
    uint8_t buffer[32];
} fx_hash_state;

typedef struct fx_hash_unordered {
    uint64_t total;
    uint64_t count;
} fx_hash_unordered;

FX_HASH_API uint32_t fx_hash_abi_version(void);
FX_HASH_API size_t fx_hash_state_size(void);
/* Return 0 on success, -1 for an unknown algorithm (leaves a zeroed state).
 * FNV uses its offset basis by default; init_seed replaces that basis.
 * CRC init_seed resumes from the low 32 bits of a completed checksum. */
FX_HASH_API int fx_hash_init(fx_hash_state *state, fx_hash_algorithm algorithm);
FX_HASH_API int fx_hash_init_seed(fx_hash_state *state, fx_hash_algorithm algorithm, uint64_t seed);
FX_HASH_API void fx_hash_update(fx_hash_state *state, const void *bytes, size_t length);
/* 32-bit algorithms return their result zero-extended to 64 bits. */
FX_HASH_API uint64_t fx_hash_final(const fx_hash_state *state);

/* The short-key hashes and the combiners are defined in this header so that a
 * caller can inline them; Implementation/fluxion_hash.c compiles every one of them
 * once more as an exported symbol, for callers that cannot inline a header
 * (a DLL loaded by .NET, the web build). Neither keeps state: each one gives
 * the same digest as init/update/final over the same bytes. */
#if defined(FX_HASH_EXPORT_INLINE)
# define FX_HASH_DEF FX_HASH_API
#else
# define FX_HASH_DEF static inline
#endif
/* The helpers are always inlined: a translated copy (Zig) inlines only what
 * it is told to. */
#if defined(__GNUC__)
# define FXH_INLINE static inline __attribute__((always_inline))
#else
# define FXH_INLINE static inline
#endif

#define FXH_P1 UINT64_C(0x9E3779B185EBCA87)
#define FXH_P2 UINT64_C(0xC2B2AE3D27D4EB4F)
#define FXH_P3 UINT64_C(0x165667B19E3779F9)
#define FXH_P4 UINT64_C(0x85EBCA77C2B2AE63)
#define FXH_P5 UINT64_C(0x27D4EB2F165667C5)

FXH_INLINE uint32_t fxh_rot32(uint32_t x, unsigned n) { return (x << n) | (x >> (32u - n)); }
FXH_INLINE uint64_t fxh_rot64(uint64_t x, unsigned n) { return (x << n) | (x >> (64u - n)); }
FXH_INLINE uint32_t fxh_read32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
FXH_INLINE uint64_t fxh_read64(const uint8_t *p) { return (uint64_t)fxh_read32(p) | ((uint64_t)fxh_read32(p + 4) << 32); }
FXH_INLINE uint32_t fxh_mix32(uint32_t h) {
    h ^= h >> 16; h *= UINT32_C(0x85EBCA6B);
    h ^= h >> 13; h *= UINT32_C(0xC2B2AE35);
    return h ^ (h >> 16);
}
FXH_INLINE uint64_t fxh_mix64(uint64_t h) {
    h ^= h >> 33; h *= UINT64_C(0xFF51AFD7ED558CCD);
    h ^= h >> 33; h *= UINT64_C(0xC4CEB9FE1A85EC53);
    return h ^ (h >> 33);
}
FXH_INLINE uint32_t fxh_murmur_word(uint32_t k) { return fxh_rot32(k * UINT32_C(0xCC9E2D51), 15) * UINT32_C(0x1B873593); }
FXH_INLINE uint32_t fxh_murmur_block(uint32_t h, uint32_t k) { return fxh_rot32(h ^ fxh_murmur_word(k), 13) * UINT32_C(5) + UINT32_C(0xE6546B64); }
FXH_INLINE uint64_t fxh_xx_round(uint64_t acc, uint64_t input) { return fxh_rot64(acc + input * FXH_P2, 31) * FXH_P1; }
FXH_INLINE uint64_t fxh_xx_merge(uint64_t h, uint64_t lane) { return (h ^ fxh_xx_round(0, lane)) * FXH_P1 + FXH_P4; }
FXH_INLINE uint64_t fxh_xx_lanes(uint64_t v1, uint64_t v2, uint64_t v3, uint64_t v4) {
    uint64_t h = fxh_rot64(v1, 1) + fxh_rot64(v2, 7) + fxh_rot64(v3, 12) + fxh_rot64(v4, 18);
    h = fxh_xx_merge(h, v1); h = fxh_xx_merge(h, v2); h = fxh_xx_merge(h, v3);
    return fxh_xx_merge(h, v4);
}
/* h already holds the total length; p/n are the last length % 32 bytes. */
FXH_INLINE uint64_t fxh_xx_finish(uint64_t h, const uint8_t *p, size_t n) {
    for (; n >= 8; p += 8, n -= 8) { h ^= fxh_xx_round(0, fxh_read64(p)); h = fxh_rot64(h, 27) * FXH_P1 + FXH_P4; }
    if (n >= 4) { h ^= (uint64_t)fxh_read32(p) * FXH_P1; h = fxh_rot64(h, 23) * FXH_P2 + FXH_P3; p += 4; n -= 4; }
    for (; n; ++p, --n) { h ^= (uint64_t)*p * FXH_P5; h = fxh_rot64(h, 11) * FXH_P1; }
    h ^= h >> 33; h *= FXH_P2; h ^= h >> 29; h *= FXH_P3;
    return h ^ (h >> 32);
}
FXH_INLINE uint32_t fxh_fnv1a32(uint32_t h, const uint8_t *p, size_t length) {
    for (size_t i = 0; i < length; ++i) h = (h ^ p[i]) * UINT32_C(0x01000193);
    return h;
}
FXH_INLINE uint64_t fxh_fnv1a64(uint64_t h, const uint8_t *p, size_t length) {
    for (size_t i = 0; i < length; ++i) h = (h ^ p[i]) * UINT64_C(0x100000001B3);
    return h;
}
FXH_INLINE uint64_t fxh_combine_step(uint64_t state, uint64_t value) { return fxh_mix64(state * FX_HASH_COMBINE_EMPTY ^ fxh_mix64(value)); }

FX_HASH_DEF uint32_t fx_hash_fnv1a32(const void *bytes, size_t length) {
    return fxh_fnv1a32(UINT32_C(0x811C9DC5), (const uint8_t *)bytes, length);
}
FX_HASH_DEF uint64_t fx_hash_fnv1a64(const void *bytes, size_t length) {
    return fxh_fnv1a64(UINT64_C(0xCBF29CE484222325), (const uint8_t *)bytes, length);
}
/* FNV with the offset basis replaced, as init_seed does. */
FX_HASH_DEF uint32_t fx_hash_fnv1a32_seed(const void *bytes, size_t length, uint32_t basis) {
    return fxh_fnv1a32(basis, (const uint8_t *)bytes, length);
}
FX_HASH_DEF uint64_t fx_hash_fnv1a64_seed(const void *bytes, size_t length, uint64_t basis) {
    return fxh_fnv1a64(basis, (const uint8_t *)bytes, length);
}
FX_HASH_DEF uint32_t fx_hash_murmur3(const void *bytes, size_t length, uint32_t seed) {
    const uint8_t *p = (const uint8_t *)bytes;
    const size_t whole = length & ~(size_t)3;
    uint32_t h = seed, tail = 0;
    for (size_t i = 0; i < whole; i += 4) h = fxh_murmur_block(h, fxh_read32(p + i));
    for (size_t i = whole; i < length; ++i) tail |= (uint32_t)p[i] << (8u * (unsigned)(i - whole));
    if (length & 3u) h ^= fxh_murmur_word(tail);
    return fxh_mix32(h ^ (uint32_t)length);
}
FX_HASH_DEF uint64_t fx_hash_xx64(const void *bytes, size_t length, uint64_t seed) {
    const uint8_t *p = (const uint8_t *)bytes;
    size_t n = length;
    uint64_t h;
    if (n >= 32) {
        uint64_t v1 = seed + FXH_P1 + FXH_P2, v2 = seed + FXH_P2, v3 = seed, v4 = seed - FXH_P1;
        do {
            v1 = fxh_xx_round(v1, fxh_read64(p)); v2 = fxh_xx_round(v2, fxh_read64(p + 8));
            v3 = fxh_xx_round(v3, fxh_read64(p + 16)); v4 = fxh_xx_round(v4, fxh_read64(p + 24));
            p += 32; n -= 32;
        } while (n >= 32);
        h = fxh_xx_lanes(v1, v2, v3, v4);
    } else h = seed + FXH_P5;
    return fxh_xx_finish(h + (uint64_t)length, p, n);
}
FX_HASH_API uint32_t fx_hash_crc32(const void *bytes, size_t length);
FX_HASH_API uint32_t fx_hash_crc32c(const void *bytes, size_t length);
/* Custom reflected polynomials, including the original Zig Koopman variant. */
FX_HASH_API void fx_hash_crc_init_from(fx_hash_state *state, uint32_t polynomial, uint32_t digest);
FX_HASH_API uint32_t fx_hash_crc(const void *bytes, size_t length, uint32_t polynomial);
FX_HASH_API uint32_t fx_hash_crc_combine(uint32_t first, uint32_t second, uint64_t second_length, uint32_t polynomial);

FX_HASH_DEF uint64_t fx_hash_combine_step(uint64_t state, uint64_t value) { return fxh_combine_step(state, value); }
FX_HASH_DEF uint64_t fx_hash_combine_pair(uint64_t first, uint64_t second) {
    return fxh_combine_step(fxh_combine_step(FX_HASH_COMBINE_EMPTY, first), second);
}
FX_HASH_API uint64_t fx_hash_combine_all(const uint64_t *values, size_t count);
FX_HASH_DEF void fx_hash_unordered_init(fx_hash_unordered *state) { state->total = 0; state->count = 0; }
FX_HASH_DEF void fx_hash_unordered_add(fx_hash_unordered *state, uint64_t value) { state->total += fxh_mix64(value); ++state->count; }
FX_HASH_DEF void fx_hash_unordered_remove(fx_hash_unordered *state, uint64_t value) { state->total -= fxh_mix64(value); --state->count; }
FX_HASH_DEF uint64_t fx_hash_unordered_final(const fx_hash_unordered *state) {
    return fxh_mix64(FX_HASH_COMBINE_EMPTY ^ state->total ^ state->count * FX_HASH_COMBINE_EMPTY);
}
FX_HASH_API uint64_t fx_hash_combine_unordered(const uint64_t *values, size_t count);

typedef enum fx_hash_status {
    FX_HASH_OK = 0,
    FX_HASH_INVALID_VALUE = -1,
    FX_HASH_DEPTH_LIMIT = -2,
    FX_HASH_IO_ERROR = -3
} fx_hash_status;

/* Canonical value encoding: integers/floats use little-endian bits without
 * padding. Sequences have no prefix; slices prefix their length with 32 or
 * 64 bits (zero selects the host pointer width). Optionals prefix 0 or 1.
 * Structs are sequences of fields in declaration order; tagged unions are
 * sequences of an explicitly sized integer tag followed by the active value.
 * Integer bits above bit_width are ignored, including sign extension. */
typedef enum fx_hash_value_kind {
    FX_HASH_VALUE_INTEGER = 1,
    FX_HASH_VALUE_RAW_BYTES,
    FX_HASH_VALUE_BYTE_SLICE,
    FX_HASH_VALUE_SEQUENCE,
    FX_HASH_VALUE_SLICE,
    FX_HASH_VALUE_OPTIONAL,
    FX_HASH_VALUE_EMPTY
} fx_hash_value_kind;

typedef struct fx_hash_value {
    uint32_t kind;
    uint32_t bit_width;
    uint64_t low;
    uint64_t high;
    const void *bytes;
    const struct fx_hash_value *items;
    size_t count;
} fx_hash_value;

FX_HASH_API int fx_hash_value_integer(fx_hash_state *state, uint64_t low, uint64_t high, uint32_t bits);
FX_HASH_API int fx_hash_value_integer_bytes(fx_hash_state *state, const void *little_endian, uint32_t bits);
FX_HASH_API int fx_hash_value_length(fx_hash_state *state, uint64_t length, uint32_t bits);
FX_HASH_API int fx_hash_value_bytes(fx_hash_state *state, const void *bytes, size_t length, uint32_t length_bits);
FX_HASH_API int fx_hash_value_f32(fx_hash_state *state, float value);
FX_HASH_API int fx_hash_value_f64(fx_hash_state *state, double value);
/* Failed value updates leave state unchanged. Trees borrow all their memory;
 * no descriptor or input is retained. Maximum nesting is 128. */
FX_HASH_API int fx_hash_update_value(fx_hash_state *state, const fx_hash_value *value);
FX_HASH_API int fx_hash_value_hash(fx_hash_algorithm algorithm, const fx_hash_value *value, uint64_t *digest);
FX_HASH_API int fx_hash_value_hash_seed(fx_hash_algorithm algorithm, uint64_t seed, const fx_hash_value *value, uint64_t *digest);

/* A reader writes at most capacity bytes, returns zero on success, and sets
 * *length to zero at EOF. Successfully read chunks remain hashed on error.
 * The caller owns the scratch buffer; no allocation or file API is required. */
typedef int (*fx_hash_read_fn)(void *context, void *buffer, size_t capacity, size_t *length);
FX_HASH_API int fx_hash_read(fx_hash_state *state, fx_hash_read_fn read, void *context, void *scratch, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
