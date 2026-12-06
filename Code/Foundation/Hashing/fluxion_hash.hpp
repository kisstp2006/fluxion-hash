// SPDX-License-Identifier: CC0-1.0
#ifndef FLUXION_HASH_HPP
#define FLUXION_HASH_HPP
#include "fluxion_hash.h"
#include <span>
#include <string_view>
#include <type_traits>
#include <bit>
#include <tuple>
#include <optional>
#include <vector>
#include <string>
#include <stdexcept>
#include <ostream>
#include <streambuf>
#include <limits>

namespace fluxion::hash {
enum class Algorithm {
    fnv1a32 = FX_HASH_FNV1A32, fnv1a64 = FX_HASH_FNV1A64,
    murmur3 = FX_HASH_MURMUR3, xx64 = FX_HASH_XX64,
    crc32 = FX_HASH_CRC32, crc32c = FX_HASH_CRC32C, crc32_koopman = FX_HASH_CRC32_KOOPMAN
};

enum class Follow { contents, address };
struct ValueOptions { Follow follow = Follow::contents; uint32_t length_bits = 0; };
namespace detail {
template<class T> struct optional : std::false_type {};
template<class T> struct optional<std::optional<T>> : std::true_type {};
template<class T> struct slice : std::false_type {};
template<class T, size_t N> struct slice<std::span<T, N>> : std::true_type {};
template<class T, class A> struct slice<std::vector<T, A>> : std::true_type {};
template<class Traits, class A> struct slice<std::basic_string<char, Traits, A>> : std::true_type {};
template<class Traits> struct slice<std::basic_string_view<char, Traits>> : std::true_type {};
template<class> inline constexpr bool unsupported = false;
}

class ValueWriter {
    fx_hash_state &state_;
    ValueOptions options_;
    unsigned depth_ = 0;
    static void check(int status) { if (status) throw std::invalid_argument("invalid hash value encoding"); }
public:
    explicit ValueWriter(fx_hash_state &state, ValueOptions options = {}) : state_(state), options_(options) {}
    void integer(uint64_t low, uint64_t high, uint32_t bits) { check(fx_hash_value_integer(&state_, low, high, bits)); }
    void integer_bytes(std::span<const std::byte> bytes, uint32_t bits) {
        if (bytes.size() < (uint64_t(bits) + 7) / 8) throw std::invalid_argument("integer buffer too short");
        check(fx_hash_value_integer_bytes(&state_, bytes.data(), bits));
    }
    void length(uint64_t size) { check(fx_hash_value_length(&state_, size, options_.length_bits)); }
    void bytes(std::span<const std::byte> value) { check(fx_hash_value_bytes(&state_, value.data(), value.size(), options_.length_bits)); }

    template<class T> void write(const T &value) {
        if (depth_ >= 128) throw std::invalid_argument("cyclic or excessively nested hash value");
        ++depth_;
        struct Guard { unsigned &n; ~Guard() { --n; } } guard{depth_};
        using V = std::remove_cvref_t<T>;
        if constexpr (std::is_same_v<V, bool>) integer(value ? 1 : 0, 0, 1);
        else if constexpr (std::is_enum_v<V>) write(static_cast<std::underlying_type_t<V>>(value));
        else if constexpr (std::is_integral_v<V>
#if defined(__SIZEOF_INT128__)
            || std::is_same_v<V, __int128_t> || std::is_same_v<V, __uint128_t>
#endif
        ) {
#if defined(__SIZEOF_INT128__)
            if constexpr (sizeof(V) > 8) {
                const auto bits = static_cast<__uint128_t>(value);
                integer(static_cast<uint64_t>(bits), static_cast<uint64_t>(bits >> 64), 128);
            } else
#endif
            integer(static_cast<uint64_t>(value), 0, sizeof(V) * 8);
        } else if constexpr (std::is_same_v<V, float>) integer(std::bit_cast<uint32_t>(value), 0, 32);
        else if constexpr (std::is_same_v<V, double>) integer(std::bit_cast<uint64_t>(value), 0, 64);
        else if constexpr (detail::optional<V>::value) {
            write(value.has_value()); if (value) write(*value);
        } else if constexpr (std::is_pointer_v<V>) {
            if (options_.follow == Follow::address) integer(reinterpret_cast<uintptr_t>(value), 0, sizeof(uintptr_t) * 8);
            else {
                if (!value) throw std::invalid_argument("null pointer hash contents");
                if constexpr (!std::is_void_v<std::remove_pointer_t<V>> && !std::is_function_v<std::remove_pointer_t<V>>) write(*value);
                else throw std::invalid_argument("pointer requires Follow::address");
            }
        } else if constexpr (detail::slice<V>::value) {
            if (options_.follow == Follow::address) {
                if constexpr (requires { value.data(); }) integer(reinterpret_cast<uintptr_t>(value.data()), 0, sizeof(uintptr_t) * 8);
                else throw std::invalid_argument("non-contiguous slice has no address");
                length(value.size());
            } else {
                using E = typename V::value_type;
                if constexpr ((std::is_same_v<E, char> || std::is_same_v<E, uint8_t> || std::is_same_v<E, std::byte>) && requires { value.data(); })
                    check(fx_hash_value_bytes(&state_, value.data(), value.size(), options_.length_bits));
                else { length(value.size()); for (const auto &item : value) write(static_cast<E>(item)); }
            }
        } else if constexpr (std::is_array_v<V>) { for (const auto &item : value) write(item); }
        else if constexpr (requires { std::tuple_size<V>::value; }) {
            std::apply([&](const auto &...item) { (write(item), ...); }, value);
        } else if constexpr (requires { hash_fields(value); }) write(hash_fields(value));
        else if constexpr (requires { hash_append(*this, value); }) hash_append(*this, value);
        else static_assert(detail::unsupported<V>, "provide hash_fields(value) as a tuple or hash_append(ValueWriter&, value)");
    }
};

template<Algorithm A, uint64_t Polynomial = UINT64_MAX> class Hasher {
    static_assert(A >= Algorithm::fnv1a32 && A <= Algorithm::crc32_koopman);
    fx_hash_state state_{};
public:
    using Digest = std::conditional_t<A == Algorithm::fnv1a64 || A == Algorithm::xx64, uint64_t, uint32_t>;
    Hasher() noexcept { reset(); }
    explicit Hasher(Digest seed) noexcept { reset(seed); }
    static_assert(Polynomial == UINT64_MAX || (Polynomial <= UINT32_MAX && A == Algorithm::crc32));
    void reset() noexcept {
        if constexpr (Polynomial != UINT64_MAX) fx_hash_crc_init_from(&state_, static_cast<uint32_t>(Polynomial), 0);
        else (void)fx_hash_init(&state_, static_cast<fx_hash_algorithm>(A));
    }
    void reset(Digest seed) noexcept {
        if constexpr (Polynomial != UINT64_MAX) fx_hash_crc_init_from(&state_, static_cast<uint32_t>(Polynomial), seed);
        else (void)fx_hash_init_seed(&state_, static_cast<fx_hash_algorithm>(A), seed);
    }
    void update(std::span<const std::byte> bytes) noexcept { fx_hash_update(&state_, bytes.data(), bytes.size()); }
    void update(std::string_view bytes) noexcept { fx_hash_update(&state_, bytes.data(), bytes.size()); }
    [[nodiscard]] Digest final() const noexcept { return static_cast<Digest>(fx_hash_final(&state_)); }
    [[nodiscard]] static Digest hash(std::span<const std::byte> bytes) noexcept { Hasher h; h.update(bytes); return h.final(); }
    [[nodiscard]] static Digest hash(std::string_view bytes) noexcept { Hasher h; h.update(bytes); return h.final(); }
    [[nodiscard]] static Digest hash_seed(Digest seed, std::string_view bytes) noexcept { Hasher h(seed); h.update(bytes); return h.final(); }
    [[nodiscard]] static Digest hash_seed(Digest seed, std::span<const std::byte> bytes) noexcept { Hasher h(seed); h.update(bytes); return h.final(); }
    template<class T> void update_value(const T &value, ValueOptions options = {}) {
        auto copy = state_; ValueWriter writer(copy, options); writer.write(value); state_ = copy;
    }
    template<class T> [[nodiscard]] static Digest hash_value(const T &value, ValueOptions options = {}) {
        Hasher h; h.update_value(value, options); return h.final();
    }
    template<class T> [[nodiscard]] static Digest hash_value_seed(Digest seed, const T &value, ValueOptions options = {}) {
        Hasher h(seed); h.update_value(value, options); return h.final();
    }
};
using Fnv1a32 = Hasher<Algorithm::fnv1a32>;
using Fnv1a64 = Hasher<Algorithm::fnv1a64>;
using Murmur3 = Hasher<Algorithm::murmur3>;
using Xx64 = Hasher<Algorithm::xx64>;
using Crc32 = Hasher<Algorithm::crc32>;
using Crc32c = Hasher<Algorithm::crc32c>;
using Crc32Koopman = Hasher<Algorithm::crc32_koopman>;
template<uint32_t Polynomial> using Crc = Hasher<Algorithm::crc32, Polynomial>;

template<Algorithm A = Algorithm::xx64, uint64_t Polynomial = UINT64_MAX> class Stream : public std::ostream {
    class Buffer : public std::streambuf {
    public:
        Hasher<A, Polynomial> hasher;
        explicit Buffer(Hasher<A, Polynomial> h) : hasher(h) {}
    protected:
        std::streamsize xsputn(const char *p, std::streamsize n) override {
            if (n <= 0) return 0;
            hasher.update(std::string_view(p, static_cast<size_t>(n))); return n;
        }
        int_type overflow(int_type ch) override {
            if (!traits_type::eq_int_type(ch, traits_type::eof())) {
                const char byte = traits_type::to_char_type(ch); hasher.update(std::string_view(&byte, 1));
            }
            return traits_type::not_eof(ch);
        }
    } buffer_;
public:
    explicit Stream(Hasher<A, Polynomial> hasher = {}) : std::ostream(nullptr), buffer_(hasher) { rdbuf(&buffer_); }
    [[nodiscard]] typename Hasher<A, Polynomial>::Digest final() const noexcept { return buffer_.hasher.final(); }
};
template<class T> [[nodiscard]] uint64_t hash_value(const T &value, ValueOptions options = {}) { return Xx64::hash_value(value, options); }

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
