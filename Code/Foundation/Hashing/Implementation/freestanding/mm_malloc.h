// SPDX-License-Identifier: CC0-1.0
// <xmmintrin.h> brings in _mm_malloc and _mm_free, and with them <stdlib.h>;
// the core allocates nothing, so where it is built without a C library (the
// static library, a browser build) this stands in for the compiler's own.
#ifndef FX_HASH_FREESTANDING_MM_MALLOC_H
#define FX_HASH_FREESTANDING_MM_MALLOC_H
#endif
