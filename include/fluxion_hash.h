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
#elif defined(__GNUC__)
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

FX_HASH_API uint32_t fx_hash_fnv1a32(const void *bytes, size_t length);
FX_HASH_API uint64_t fx_hash_fnv1a64(const void *bytes, size_t length);
FX_HASH_API uint32_t fx_hash_murmur3(const void *bytes, size_t length, uint32_t seed);
FX_HASH_API uint64_t fx_hash_xx64(const void *bytes, size_t length, uint64_t seed);
FX_HASH_API uint32_t fx_hash_crc32(const void *bytes, size_t length);
FX_HASH_API uint32_t fx_hash_crc32c(const void *bytes, size_t length);
/* Custom reflected polynomials, including the original Zig Koopman variant. */
FX_HASH_API void fx_hash_crc_init_from(fx_hash_state *state, uint32_t polynomial, uint32_t digest);
FX_HASH_API uint32_t fx_hash_crc(const void *bytes, size_t length, uint32_t polynomial);
FX_HASH_API uint32_t fx_hash_crc_combine(uint32_t first, uint32_t second, uint64_t second_length, uint32_t polynomial);

FX_HASH_API uint64_t fx_hash_combine_step(uint64_t state, uint64_t value);
FX_HASH_API uint64_t fx_hash_combine_pair(uint64_t first, uint64_t second);
FX_HASH_API uint64_t fx_hash_combine_all(const uint64_t *values, size_t count);
FX_HASH_API void fx_hash_unordered_init(fx_hash_unordered *state);
FX_HASH_API void fx_hash_unordered_add(fx_hash_unordered *state, uint64_t value);
FX_HASH_API void fx_hash_unordered_remove(fx_hash_unordered *state, uint64_t value);
FX_HASH_API uint64_t fx_hash_unordered_final(const fx_hash_unordered *state);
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
