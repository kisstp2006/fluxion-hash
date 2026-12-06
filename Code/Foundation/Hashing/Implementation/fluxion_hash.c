/* SPDX-License-Identifier: CC0-1.0 */
/* Also emits every header-inline function as an exported symbol. */
#define FX_HASH_EXPORT_INLINE
#include "fluxion_hash.h"
#include <string.h>

#define CUSTOM_CRC 8u

static void xx_blocks(fx_hash_state *s, const uint8_t *p, size_t blocks) {
    uint64_t v1 = s->lanes[0], v2 = s->lanes[1], v3 = s->lanes[2], v4 = s->lanes[3];
    for (; blocks; --blocks, p += 32) {
        v1 = fx_hash_xx_round(v1, fx_hash_read64(p)); v2 = fx_hash_xx_round(v2, fx_hash_read64(p + 8));
        v3 = fx_hash_xx_round(v3, fx_hash_read64(p + 16)); v4 = fx_hash_xx_round(v4, fx_hash_read64(p + 24));
    }
    s->lanes[0] = v1; s->lanes[1] = v2; s->lanes[2] = v3; s->lanes[3] = v4;
}
static void murmur_blocks(fx_hash_state *s, const uint8_t *p, size_t blocks) {
    uint32_t h = (uint32_t)s->lanes[0];
    for (; blocks; --blocks, p += 4) h = fx_hash_murmur_block(h, fx_hash_read32(p));
    s->lanes[0] = h;
}

/* Immutable tables generated from the original reflected polynomials:
 * slicing-by-8 tables and x^(2^k) mod p for crc_combine. */
#include "crc_tables.inc"

typedef struct crc_tables {
    const uint32_t (*slices)[256];
    const uint64_t *fold;
} crc_tables;
static int crc_builtin(uint32_t polynomial, crc_tables *out) {
    if (polynomial == FX_HASH_CRC_IEEE) { out->slices = crc_ieee; out->fold = crc_ieee_fold; return 1; }
    if (polynomial == FX_HASH_CRC_CASTAGNOLI) { out->slices = crc_castagnoli; out->fold = crc_castagnoli_fold; return 1; }
    if (polynomial == FX_HASH_CRC_KOOPMAN) { out->slices = crc_koopman; out->fold = crc_koopman_fold; return 1; }
    return 0;
}
static const uint32_t *crc_powers(uint32_t polynomial) {
    return polynomial == FX_HASH_CRC_IEEE ? crc_ieee_x2n :
        polynomial == FX_HASH_CRC_CASTAGNOLI ? crc_castagnoli_x2n :
        polynomial == FX_HASH_CRC_KOOPMAN ? crc_koopman_x2n : NULL;
}
static uint32_t crc_slice8(uint32_t h, const uint8_t *p, size_t n, const uint32_t (*t)[256]) {
    for (; n && ((uintptr_t)p & 7u); --n) h = t[0][(h ^ *p++) & 255u] ^ (h >> 8);
    for (; n >= 8; n -= 8, p += 8) {
        const uint32_t lo = fx_hash_read32(p) ^ h, hi = fx_hash_read32(p + 4);
        h = t[7][lo & 255u] ^ t[6][(lo >> 8) & 255u] ^ t[5][(lo >> 16) & 255u] ^ t[4][lo >> 24] ^
            t[3][hi & 255u] ^ t[2][(hi >> 8) & 255u] ^ t[1][(hi >> 16) & 255u] ^ t[0][hi >> 24];
    }
    for (; n; --n) h = t[0][(h ^ *p++) & 255u] ^ (h >> 8);
    return h;
}

/* x86 with PCLMULQDQ: the bulk is folded 64 bytes at a time with carry-less
 * multiplication, then the one 16-byte remainder goes through the tables
 * (from a zero register: folding keeps the remainder congruent to the whole).
 * The instruction is looked up at run time unless the target has it; any
 * other processor, compiler or build (wasm) takes slicing-by-8 throughout.
 * Both give the same register. */
#if !defined(FX_HASH_NO_SIMD) && (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
#define CRC_CLMUL 1
#include <immintrin.h>
#if !defined(__PCLMUL__)
#include <cpuid.h>
#endif
static int crc_clmul_available(void) {
#if defined(__PCLMUL__)
    return 1;
#else
    static int known; /* 0 unknown, 1 no, 2 yes; every thread stores the same */
    int state = __atomic_load_n(&known, __ATOMIC_RELAXED);
    if (!state) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        state = __get_cpuid(1, &a, &b, &c, &d) && (c & bit_PCLMUL) ? 2 : 1;
        __atomic_store_n(&known, state, __ATOMIC_RELAXED);
    }
    return state == 2;
#endif
}
__attribute__((target("pclmul,sse2")))
static inline __m128i crc_fold16(__m128i x, __m128i k) {
    return _mm_xor_si128(_mm_clmulepi64_si128(x, k, 0x00), _mm_clmulepi64_si128(x, k, 0x11));
}
/* n is a multiple of 16 and at least 64. Returns the register after p[0..n). */
__attribute__((target("pclmul,sse2")))
static uint32_t crc_clmul(uint32_t h, const uint8_t *p, size_t n, const uint64_t *fold, const uint32_t (*t)[256]) {
    __m128i x0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)p), _mm_cvtsi32_si128((int)h));
    __m128i x1 = _mm_loadu_si128((const __m128i *)(p + 16));
    __m128i x2 = _mm_loadu_si128((const __m128i *)(p + 32));
    __m128i x3 = _mm_loadu_si128((const __m128i *)(p + 48));
    p += 64; n -= 64;
    const __m128i by4 = _mm_set_epi64x((long long)fold[1], (long long)fold[0]);
    for (; n >= 64; p += 64, n -= 64) {
        x0 = _mm_xor_si128(crc_fold16(x0, by4), _mm_loadu_si128((const __m128i *)p));
        x1 = _mm_xor_si128(crc_fold16(x1, by4), _mm_loadu_si128((const __m128i *)(p + 16)));
        x2 = _mm_xor_si128(crc_fold16(x2, by4), _mm_loadu_si128((const __m128i *)(p + 32)));
        x3 = _mm_xor_si128(crc_fold16(x3, by4), _mm_loadu_si128((const __m128i *)(p + 48)));
    }
    const __m128i by1 = _mm_set_epi64x((long long)fold[3], (long long)fold[2]);
    x1 = _mm_xor_si128(crc_fold16(x0, by1), x1);
    x2 = _mm_xor_si128(crc_fold16(x1, by1), x2);
    x3 = _mm_xor_si128(crc_fold16(x2, by1), x3);
    for (; n; p += 16, n -= 16) x3 = _mm_xor_si128(crc_fold16(x3, by1), _mm_loadu_si128((const __m128i *)p));
    uint8_t rest[16];
    _mm_storeu_si128((__m128i *)rest, x3);
    return crc_slice8(0, rest, sizeof rest, t);
}
#endif

/* h is the running (inverted) register, as kept in lanes[0]. */
static uint32_t crc_bytes(uint32_t h, const uint8_t *p, size_t n, uint32_t polynomial) {
    crc_tables tables;
    if (!crc_builtin(polynomial, &tables)) {
        for (size_t i = 0; i < n; ++i) {
            h ^= p[i];
            for (unsigned bit = 0; bit < 8; ++bit) h = (h >> 1) ^ ((0u - (h & 1u)) & polynomial);
        }
        return h;
    }
#if defined(CRC_CLMUL)
    if (n >= 128 && crc_clmul_available()) {
        const size_t bulk = n & ~(size_t)15;
        h = crc_clmul(h, p, bulk, tables.fold, tables.slices);
        p += bulk; n -= bulk;
    }
#endif
    return crc_slice8(h, p, n, tables.slices);
}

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
        s->lanes[0] = seed + FX_HASH_P1 + FX_HASH_P2; s->lanes[1] = seed + FX_HASH_P2;
        s->lanes[2] = seed; s->lanes[3] = seed - FX_HASH_P1;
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
    case FX_HASH_FNV1A32: s->lanes[0] = fx_hash_fnv1a32_impl((uint32_t)s->lanes[0], p, length); return;
    case FX_HASH_FNV1A64: s->lanes[0] = fx_hash_fnv1a64_impl(s->lanes[0], p, length); return;
    case FX_HASH_MURMUR3: case FX_HASH_XX64: {
        const uint32_t block = s->algorithm == FX_HASH_MURMUR3 ? 4 : 32;
        if (s->buffered) {
            size_t take = block - s->buffered;
            if (take > length) take = length;
            memcpy(s->buffer + s->buffered, p, take);
            s->buffered += (uint32_t)take; p += take; length -= take;
            if (s->buffered < block) return;
            if (block == 4) murmur_blocks(s, s->buffer, 1); else xx_blocks(s, s->buffer, 1);
            s->buffered = 0;
        }
        const size_t blocks = length / block;
        if (blocks) {
            if (block == 4) murmur_blocks(s, p, blocks); else xx_blocks(s, p, blocks);
            p += blocks * block; length -= blocks * block;
        }
        if (length) memcpy(s->buffer, p, length);
        s->buffered = (uint32_t)length; return;
    }
    case FX_HASH_CRC32: case FX_HASH_CRC32C: case FX_HASH_CRC32_KOOPMAN: case CUSTOM_CRC:
        s->lanes[0] = crc_bytes((uint32_t)s->lanes[0], p, length, (uint32_t)s->seed);
        return;
    default: return; /* Only reachable if the caller ignored failed init. */
    }
}

uint64_t fx_hash_final(const fx_hash_state *s) {
    switch (s->algorithm) {
    case FX_HASH_FNV1A32: case FX_HASH_FNV1A64: return s->lanes[0];
    case FX_HASH_MURMUR3: {
        uint32_t h = (uint32_t)s->lanes[0], tail = 0;
        for (uint32_t i = 0; i < s->buffered; ++i) tail |= (uint32_t)s->buffer[i] << (8 * i);
        if (s->buffered) h ^= fx_hash_murmur_word(tail);
        return fx_hash_mix32(h ^ (uint32_t)s->total);
    }
    case FX_HASH_XX64: {
        const uint64_t h = s->total >= 32 ? fx_hash_xx_lanes(s->lanes[0], s->lanes[1], s->lanes[2], s->lanes[3]) : s->seed + FX_HASH_P5;
        return fx_hash_xx_finish(h + s->total, s->buffer, s->buffered);
    }
    case FX_HASH_CRC32: case FX_HASH_CRC32C: case FX_HASH_CRC32_KOOPMAN: case CUSTOM_CRC:
        return (uint32_t)~(uint32_t)s->lanes[0];
    default: return 0;
    }
}

uint32_t fx_hash_crc32(const void *bytes, size_t length) {
    return length ? ~crc_bytes(UINT32_MAX, (const uint8_t *)bytes, length, FX_HASH_CRC_IEEE) : 0;
}
uint32_t fx_hash_crc32c(const void *bytes, size_t length) {
    return length ? ~crc_bytes(UINT32_MAX, (const uint8_t *)bytes, length, FX_HASH_CRC_CASTAGNOLI) : 0;
}
uint32_t fx_hash_crc(const void *bytes, size_t length, uint32_t polynomial) {
    return length ? ~crc_bytes(UINT32_MAX, (const uint8_t *)bytes, length, polynomial) : 0;
}

/* a * b modulo p, bit 31 holding x^0 (zlib's multmodp). */
static uint32_t multmodp(uint32_t a, uint32_t b, uint32_t polynomial) {
    uint32_t m = UINT32_C(1) << 31, product = 0;
    if (!a) return 0; /* x^k mod x^32 with a zero polynomial */
    for (;;) {
        if (a & m) {
            product ^= b;
            if ((a & (m - 1)) == 0) break;
        }
        m >>= 1;
        b = b & 1u ? (b >> 1) ^ polynomial : b >> 1;
    }
    return product;
}
/* Appending n zero bytes multiplies the register by x^(8n) mod p: one product
 * per set bit of n, from x^(2^k) mod p, which a built-in polynomial has in a
 * table and any other gets by squaring as far as n reaches. */
uint32_t fx_hash_crc_combine(uint32_t first, uint32_t second, uint64_t n, uint32_t polynomial) {
    if (n == 0) return first;
    const uint32_t *table = crc_powers(polynomial);
    uint32_t power = UINT32_C(1) << 23; /* x^8: one byte */
    uint32_t shift = UINT32_C(1) << 31; /* x^0 */
    for (unsigned k = 3; n; n >>= 1, ++k) {
        if (table) power = table[k];
        if (n & 1u) shift = multmodp(power, shift, polynomial);
        if (!table && n > 1) power = multmodp(power, power, polynomial);
    }
    return multmodp(shift, first, polynomial) ^ second;
}

uint64_t fx_hash_combine_all(const uint64_t *values, size_t count) {
    uint64_t state = FX_HASH_COMBINE_EMPTY;
    for (size_t i = 0; i < count; ++i) state = fx_hash_combine_step_impl(state, values[i]);
    return state;
}
uint64_t fx_hash_combine_unordered(const uint64_t *values, size_t count) {
    uint64_t total = 0;
    for (size_t i = 0; i < count; ++i) total += fx_hash_mix64(values[i]);
    return fx_hash_mix64(FX_HASH_COMBINE_EMPTY ^ total ^ (uint64_t)count * FX_HASH_COMBINE_EMPTY);
}

static int valid_state(const fx_hash_state *s) {
    return s != NULL && s->algorithm >= FX_HASH_FNV1A32 && s->algorithm <= CUSTOM_CRC;
}
int fx_hash_value_integer(fx_hash_state *s, uint64_t low, uint64_t high, uint32_t bits) {
    uint8_t bytes[16];
    if (!valid_state(s) || bits > 128) return FX_HASH_INVALID_VALUE;
    const size_t n = (bits + 7u) / 8u;
    for (size_t i = 0; i < n; ++i) bytes[i] = (uint8_t)(i < 8 ? low >> (8 * i) : high >> (8 * (i - 8)));
    if (bits & 7u) bytes[n - 1] &= (uint8_t)((1u << (bits & 7u)) - 1u);
    fx_hash_update(s, bytes, n);
    return FX_HASH_OK;
}
int fx_hash_value_length(fx_hash_state *s, uint64_t length, uint32_t bits) {
    if (!bits) bits = (uint32_t)(sizeof(size_t) * 8);
    if ((bits != 32 && bits != 64) || (bits == 32 && length > UINT32_MAX)) return FX_HASH_INVALID_VALUE;
    return fx_hash_value_integer(s, length, 0, bits);
}
int fx_hash_value_integer_bytes(fx_hash_state *s, const void *little_endian, uint32_t bits) {
    if (!valid_state(s) || (bits && !little_endian)) return FX_HASH_INVALID_VALUE;
    const uint8_t *bytes = (const uint8_t *)little_endian;
    const size_t whole = bits / 8u;
    fx_hash_update(s, bytes, whole);
    if (bits & 7u) {
        const uint8_t last = bytes[whole] & (uint8_t)((1u << (bits & 7u)) - 1u);
        fx_hash_update(s, &last, 1);
    }
    return FX_HASH_OK;
}
int fx_hash_value_bytes(fx_hash_state *s, const void *bytes, size_t length, uint32_t length_bits) {
    if (length && !bytes) return FX_HASH_INVALID_VALUE;
    const int status = fx_hash_value_length(s, length, length_bits);
    if (status != FX_HASH_OK) return status;
    fx_hash_update(s, bytes, length);
    return FX_HASH_OK;
}
int fx_hash_value_f32(fx_hash_state *s, float value) {
    uint32_t bits;
    memcpy(&bits, &value, sizeof(bits));
    return fx_hash_value_integer(s, bits, 0, 32);
}
int fx_hash_value_f64(fx_hash_state *s, double value) {
    uint64_t bits;
    memcpy(&bits, &value, sizeof(bits));
    return fx_hash_value_integer(s, bits, 0, 64);
}
static int value_walk(fx_hash_state *s, const fx_hash_value *v, unsigned depth) {
    if (!v) return FX_HASH_INVALID_VALUE;
    if (depth >= 128) return FX_HASH_DEPTH_LIMIT;
    switch (v->kind) {
    case FX_HASH_VALUE_INTEGER:
        if (v->bit_width > 128) return fx_hash_value_integer_bytes(s, v->bytes, v->bit_width);
        return fx_hash_value_integer(s, v->low, v->high, v->bit_width);
    case FX_HASH_VALUE_RAW_BYTES:
        if (v->count && !v->bytes) return FX_HASH_INVALID_VALUE;
        fx_hash_update(s, v->bytes, v->count);
        return FX_HASH_OK;
    case FX_HASH_VALUE_BYTE_SLICE:
        return fx_hash_value_bytes(s, v->bytes, v->count, v->bit_width);
    case FX_HASH_VALUE_SEQUENCE: case FX_HASH_VALUE_SLICE: case FX_HASH_VALUE_OPTIONAL:
        if (v->count && !v->items) return FX_HASH_INVALID_VALUE;
        if (v->kind == FX_HASH_VALUE_OPTIONAL) {
            if (v->count > 1) return FX_HASH_INVALID_VALUE;
            (void)fx_hash_value_integer(s, v->count, 0, 1);
        } else if (v->kind == FX_HASH_VALUE_SLICE) {
            const int status = fx_hash_value_length(s, v->count, v->bit_width);
            if (status) return status;
        }
        for (size_t i = 0; i < v->count; ++i) {
            const int status = value_walk(s, v->items + i, depth + 1);
            if (status) return status;
        }
        return FX_HASH_OK;
    case FX_HASH_VALUE_EMPTY: return FX_HASH_OK;
    default: return FX_HASH_INVALID_VALUE;
    }
}
int fx_hash_update_value(fx_hash_state *s, const fx_hash_value *value) {
    if (!valid_state(s)) return FX_HASH_INVALID_VALUE;
    fx_hash_state copy = *s;
    const int status = value_walk(&copy, value, 0);
    if (status == FX_HASH_OK) *s = copy;
    return status;
}
int fx_hash_value_hash(fx_hash_algorithm algorithm, const fx_hash_value *value, uint64_t *digest) {
    fx_hash_state s;
    if (!digest || fx_hash_init(&s, algorithm)) return FX_HASH_INVALID_VALUE;
    const int status = fx_hash_update_value(&s, value);
    if (!status) *digest = fx_hash_final(&s);
    return status;
}
int fx_hash_value_hash_seed(fx_hash_algorithm algorithm, uint64_t seed, const fx_hash_value *value, uint64_t *digest) {
    fx_hash_state s;
    if (!digest || fx_hash_init_seed(&s, algorithm, seed)) return FX_HASH_INVALID_VALUE;
    const int status = fx_hash_update_value(&s, value);
    if (!status) *digest = fx_hash_final(&s);
    return status;
}
int fx_hash_read(fx_hash_state *s, fx_hash_read_fn read, void *context, void *scratch, size_t capacity) {
    if (!valid_state(s) || !read || !scratch || !capacity) return FX_HASH_INVALID_VALUE;
    for (;;) {
        size_t length = 0;
        if (read(context, scratch, capacity, &length)) return FX_HASH_IO_ERROR;
        if (length > capacity) return FX_HASH_INVALID_VALUE;
        if (!length) return FX_HASH_OK;
        fx_hash_update(s, scratch, length);
    }
}
