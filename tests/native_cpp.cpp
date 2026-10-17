// SPDX-License-Identifier: CC0-1.0
#include "fluxion_hash.hpp"
#include <array>
#include <cstdio>
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
int main() {
    using namespace fluxion::hash;
    static_assert(std::is_same_v<Xx64::Digest, uint64_t>);
    static_assert(std::is_same_v<Murmur3::Digest, uint32_t>);
    CHECK(Xx64::hash("abc") == UINT64_C(0x44BC2CF5AD770999));
    CHECK(Fnv1a32::hash("abc") == UINT32_C(0x1A47E90B));
    CHECK(Murmur3::hash_seed(0x1234, "fluxion") == UINT32_C(0xA6BC0EC0));
    Xx64 h;
    h.update("fluxion");
    auto copy = h;
    CHECK(h.final() == Xx64::hash("fluxion"));
    h.update(" hash");
    CHECK(h.final() == Xx64::hash("fluxion hash"));
    CHECK(copy.final() == Xx64::hash("fluxion"));
    h.reset(0xDEADBEEF);
    h.update("fluxion");
    CHECK(h.final() == UINT64_C(0x7695D4A839645C48));
    std::array<std::byte, 3> bytes{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
    CHECK(Xx64::hash(std::span<const std::byte>{bytes}) == Xx64::hash("abc"));
    CHECK(crc_combine(Crc32::hash("1234"), Crc32::hash("56789"), 5) == UINT32_C(0xCBF43926));
    const uint64_t values[]{1, 2, 3};
    Combiner ordered; ordered.add_all(values);
    CHECK(ordered.final() == combine(values));
    Unordered set; set.add_all(values);
    set.add(5); set.remove(5);
    CHECK(set.final() == unordered(values));
    std::puts("C++ API: passed");
    return 0;
}
