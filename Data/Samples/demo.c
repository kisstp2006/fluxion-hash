/* SPDX-License-Identifier: CC0-1.0 */
#include "fluxion_hash.h"
#include <inttypes.h>
#include <stdio.h>
int main(void) {
    printf("xxHash64: %016" PRIx64 "\n", fx_hash_xx64("fluxion", 7, 0));
    printf("CRC-32: %08" PRIx32 "\n", fx_hash_crc32("fluxion", 7));
    const fx_hash_value fields[] = {
        { .kind = FX_HASH_VALUE_BYTE_SLICE, .bytes = "fluxion", .count = 7 },
        { .kind = FX_HASH_VALUE_INTEGER, .bit_width = 16, .low = 42 }
    };
    const fx_hash_value record = { .kind = FX_HASH_VALUE_SEQUENCE, .items = fields, .count = 2 };
    uint64_t digest;
    if (fx_hash_value_hash(FX_HASH_XX64, &record, &digest) != FX_HASH_OK) return 1;
    printf("value: %016" PRIx64 "\n", digest);
    return 0;
}
