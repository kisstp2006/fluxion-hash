// SPDX-License-Identifier: CC0-1.0
#ifndef FLUXION_HASH_HPP
#define FLUXION_HASH_HPP
#include "fluxion_hash.h"
#include <span>
#include <string_view>
#include <type_traits>

namespace fluxion::hash {
enum class Algorithm {
    fnv1a32 = FX_HASH_FNV1A32, fnv1a64 = FX_HASH_FNV1A64,
    murmur3 = FX_HASH_MURMUR3, xx64 = FX_HASH_XX64,
    crc32 = FX_HASH_CRC32, crc32c = FX_HASH_CRC32C, crc32_koopman = FX_HASH_CRC32_KOOPMAN
};

template<Algorithm A> class Hasher {
    static_assert(A >= Algorithm::fnv1a32 && A <= Algorithm::crc32_koopman);
    fx_hash_state state_{};
public:
    using Digest = std::conditional_t<A == Algorithm::fnv1a64 || A == Algorithm::xx64, uint64_t, uint32_t>;
    Hasher() noexcept { reset(); }
    explicit Hasher(Digest seed) noexcept { reset(seed); }
    void reset() noexcept { (void)fx_hash_init(&state_, static_cast<fx_hash_algorithm>(A)); }
    void reset(Digest seed) noexcept { (void)fx_hash_init_seed(&state_, static_cast<fx_hash_algorithm>(A), seed); }
    void update(std::span<const std::byte> bytes) noexcept { fx_hash_update(&state_, bytes.data(), bytes.size()); }
    void update(std::string_view bytes) noexcept { fx_hash_update(&state_, bytes.data(), bytes.size()); }
    [[nodiscard]] Digest final() const noexcept { return static_cast<Digest>(fx_hash_final(&state_)); }
    [[nodiscard]] static Digest hash(std::span<const std::byte> bytes) noexcept { Hasher h; h.update(bytes); return h.final(); }
    [[nodiscard]] static Digest hash(std::string_view bytes) noexcept { Hasher h; h.update(bytes); return h.final(); }
    [[nodiscard]] static Digest hash_seed(Digest seed, std::string_view bytes) noexcept { Hasher h(seed); h.update(bytes); return h.final(); }
    [[nodiscard]] static Digest hash_seed(Digest seed, std::span<const std::byte> bytes) noexcept { Hasher h(seed); h.update(bytes); return h.final(); }
};
using Fnv1a32 = Hasher<Algorithm::fnv1a32>;
using Fnv1a64 = Hasher<Algorithm::fnv1a64>;
using Murmur3 = Hasher<Algorithm::murmur3>;
using Xx64 = Hasher<Algorithm::xx64>;
using Crc32 = Hasher<Algorithm::crc32>;
using Crc32c = Hasher<Algorithm::crc32c>;

class Combiner {
    uint64_t state_;
public:
    explicit Combiner(uint64_t seed = FX_HASH_COMBINE_EMPTY) noexcept : state_(seed) {}
    void add(uint64_t value) noexcept { state_ = fx_hash_combine_step(state_, value); }
    void add_all(std::span<const uint64_t> values) noexcept { for (auto v : values) add(v); }
    [[nodiscard]] uint64_t final() const noexcept { return state_; }
};
class Unordered {
    fx_hash_unordered state_{};
public:
    void add(uint64_t value) noexcept { fx_hash_unordered_add(&state_, value); }
    void add_all(std::span<const uint64_t> values) noexcept { for (auto v : values) add(v); }
    void remove(uint64_t value) noexcept { fx_hash_unordered_remove(&state_, value); }
    [[nodiscard]] uint64_t final() const noexcept { return fx_hash_unordered_final(&state_); }
};
[[nodiscard]] inline uint64_t combine(std::span<const uint64_t> values) noexcept { return fx_hash_combine_all(values.data(), values.size()); }
[[nodiscard]] inline uint64_t unordered(std::span<const uint64_t> values) noexcept { return fx_hash_combine_unordered(values.data(), values.size()); }
[[nodiscard]] inline uint32_t crc_combine(uint32_t a, uint32_t b, uint64_t length, uint32_t polynomial = FX_HASH_CRC_IEEE) noexcept {
    return fx_hash_crc_combine(a, b, length, polynomial);
}
} // namespace fluxion::hash
#endif
