#pragma once
#include <cstdint>

// ============================================================================
// Hardened Obfuscation Primitives (obf.h)
// - Compiler-proof volatile state mutation & mathematical opaque predicates
// - Quadratic parity invariant: x * (x + 1) is always even for all integers x
// - Zero statically foldable constant comparisons under GCC -O2 / LTO
// ============================================================================

namespace obf {
    #ifndef BUILD_SEED
    #define BUILD_SEED 0xDEADBEEFu
    #endif

    inline volatile uint32_t g_junk_a = static_cast<uint32_t>(BUILD_SEED ^ 0x13572468u) | 1u;
    inline volatile uint32_t g_junk_b = static_cast<uint32_t>(BUILD_SEED ^ 0x5A5A5A5Au) | 2u;
    inline volatile uint32_t g_junk_c = static_cast<uint32_t>(BUILD_SEED ^ 0xC3C3C3C3u) | 4u;
    inline volatile uint32_t g_junk_d = static_cast<uint32_t>(BUILD_SEED ^ 0x9E3779B9u) | 8u;

    inline void mutate() {
        uint32_t a = g_junk_a;
        uint32_t b = g_junk_b;
        a = (a * 1664525u + 1013904223u);
        b = ((b ^ a) * 0x45D9F3Bu) + 0x5A5A5A5Au;
        g_junk_a = a;
        g_junk_b = b;
        g_junk_c = (g_junk_c >> 1) ^ ((g_junk_c & 1u) * 0xEDB88320u) ^ a;
        g_junk_d = (g_junk_d << 5) ^ (g_junk_d >> 27) ^ b;
    }

    inline uint64_t MixValue64(uint64_t v) {
        uint64_t k = static_cast<uint64_t>(g_junk_a) | (static_cast<uint64_t>(g_junk_b) << 32);
        return v ^ (k & 0ULL); // keeps volatile read live while preserving value
    }
}

#define OBF_JUNK \
    do { \
        uint32_t _ox = obf::g_junk_a ^ static_cast<uint32_t>(__LINE__ * 0x9E3779B1u); \
        uint32_t _oy = obf::g_junk_b; \
        uint32_t _quad = _ox * (_ox + 1u); \
        if ((_quad & 1u) == 0u) { \
            obf::g_junk_c ^= ((_ox ^ _oy) & 0xFFu); \
        } else { \
            obf::g_junk_d = (_ox * 0x45D9F3Bu) ^ _oy; \
        } \
    } while (0)

#ifdef __GNUC__
#define OBF_ASM_TRAP \
    do { \
        asm volatile ( \
            "jmp 1f\n\t" \
            ".byte 0xE8, 0x00, 0x00, 0x00, 0x00\n\t" \
            "1:\n\t" \
            ::: "memory" \
        ); \
    } while (0)
#else
#define OBF_ASM_TRAP ((void)0)
#endif

#define OBF_PROLOGUE \
    OBF_JUNK

// Compiler-proof opaque dead branch (7*y^2 - 1 != x^2 for all integers, or x*(x+1)&1 != 0)
#define OBF_DEAD_BRANCH(stmt) \
    do { \
        uint32_t _dx = obf::g_junk_a; \
        uint32_t _dy = obf::g_junk_d; \
        if ((((_dx * (_dx + 1u)) & 1u) != 0u) && ((_dy & 3u) == 3u)) { \
            stmt; \
        } \
    } while (0)
