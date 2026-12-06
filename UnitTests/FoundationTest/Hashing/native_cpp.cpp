// SPDX-License-Identifier: CC0-1.0
#include "fluxion_hash.hpp"
#include <array>
#include <cstdio>
#include <cstring>
#include "../../../tests/fixtures/legacy_values.inc"
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
struct Record { std::string_view name; uint16_t number; std::optional<float> optional; };
auto hash_fields(const Record &v) { return std::tie(v.name, v.number, v.optional); }
struct Bits { uint64_t low, high; uint32_t count; };
void hash_append(fluxion::hash::ValueWriter &w, const Bits &v) { w.integer(v.low, v.high, v.count); }
struct Node { Node *next; };
auto hash_fields(const Node &n) { return std::tie(n.next); }
struct Padded { uint8_t flag; uint32_t count; };
auto hash_fields(const Padded &v) { return std::tie(v.flag, v.count); }
template<class T> bool legacy(int index, const T &value) {
    const uint64_t seeds[]{0, 42, UINT64_MAX};
    for (size_t i = 0; i < 3; ++i) if (fluxion::hash::Xx64::hash_value_seed(seeds[i], value) != legacy_values[index][i]) return false;
    return true;
}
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
    if constexpr (sizeof(size_t) == 8) {
        CHECK(legacy(0, Record{"engine", 42, 1.5f}));
        CHECK(legacy(2, std::vector<std::string_view>{"ab", "c"}));
        CHECK(legacy(3, std::vector<std::string_view>{"a", "bc"}));
        const std::array<uint16_t, 3> numbers{1, 2, 65535};
        CHECK(legacy(7, std::span<const uint16_t>(numbers)));
        CHECK(legacy(8, std::tuple<uint8_t, std::string_view>{1, "hello"}));
        ValueOptions address; address.follow = Follow::address;
        CHECK(Xx64::hash_value(reinterpret_cast<void *>(uintptr_t(0x1234)), address) == legacy_values[15][0]);
    }
    CHECK(legacy(1, std::tuple<int8_t, uint16_t, int64_t, float, bool>{-5, 0x1234, INT64_MIN, std::bit_cast<float>(UINT32_C(0x80000000)), true}));
    CHECK(legacy(4, std::optional<uint16_t>{}));
    CHECK(legacy(5, std::optional<uint16_t>{42}));
    CHECK(legacy(6, std::array<uint16_t, 3>{1, 2, 65535}));
    CHECK(legacy(9, Bits{5u | (127u << 3) | (3u << 10), 0, 13}));
    CHECK(legacy(10, Bits{static_cast<uint64_t>(INT64_C(-1234567890123456789)), UINT64_MAX, 128}));
    CHECK(legacy(11, Bits{UINT64_C(0x7766554433221100), UINT64_C(0xFFEEDDCCBBAA9988), 128}));
    CHECK(legacy(12, std::array<std::optional<int16_t>, 3>{-2, std::nullopt, 3}));
    CHECK(legacy(13, Bits{UINT64_MAX, 0, 7}));
    CHECK(legacy(14, std::bit_cast<double>(UINT64_C(0x7FF8000000000123))));
    Padded a, b; std::memset(&a, 0xAA, sizeof(a)); std::memset(&b, 0x55, sizeof(b));
    a.flag = b.flag = 1; a.count = b.count = 2;
    CHECK(Xx64::hash_value(a) == Xx64::hash_value(b));
    CHECK(Crc<0xA833982B>::hash("123456789") == fx_hash_crc("123456789", 9, 0xA833982B));
    CHECK(Crc<0>::hash("123456789") == fx_hash_crc("123456789", 9, 0));
    Xx64 rollback; rollback.update("prefix");
    const auto prefix = rollback.final(); Node cycle; cycle.next = &cycle;
    bool rejected = false;
    try { rollback.update_value(cycle); } catch (const std::invalid_argument &) { rejected = true; }
    CHECK(rejected && rollback.final() == prefix);
    Stream sink; sink << "fluxion " << 42;
    CHECK(sink.final() == Xx64::hash("fluxion 42"));
    sink.put('!'); sink.flush();
    CHECK(sink.final() == Xx64::hash("fluxion 42!"));
    Stream<Algorithm::crc32, 0xA833982B> custom_sink;
    custom_sink << "123456789";
    CHECK(custom_sink.final() == Crc<0xA833982B>::hash("123456789"));
    const char narrow_length[]{3, 0, 0, 0, 'a', 'b', 'c'};
    ValueOptions length32; length32.length_bits = 32;
    CHECK(Xx64::hash_value(std::string_view("abc"), length32) == Xx64::hash(std::string_view(narrow_length, sizeof(narrow_length))));
    std::puts("C++ API: passed");
    return 0;
}
