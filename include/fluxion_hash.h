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

#define FX_HASH_ABI_VERSION 1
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

#ifdef __cplusplus
}
#endif
#endif
