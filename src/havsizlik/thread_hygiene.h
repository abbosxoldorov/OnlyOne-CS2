#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <intrin.h>

// =============================================================================
// ThreadHygiene: Jittered Thread Pacing
//
// - Eliminates rigid fixed-period Sleep(N) heartbeat signatures via lightweight
//   entropy-driven micro-jitter (zero extra syscalls).
// =============================================================================

namespace ThreadHygiene {

    inline std::atomic<uint64_t> g_rngState{0};

    inline uint64_t NextEntropy64() {
        uint64_t x = g_rngState.load(std::memory_order_relaxed);
        if (x == 0ULL) {
            x = __rdtsc() ^ GetTickCount64() ^ static_cast<uint64_t>(GetCurrentThreadId()) ^ 0x9E3779B97F4A7C15ULL;
            if (x == 0ULL) x = 0x517CC1B727220A95ULL;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        g_rngState.store(x, std::memory_order_relaxed);
        return x * 0x2545F4914F6CDD1DULL;
    }

    // Sleeps for [baseMs .. baseMs + jitterSpanMs] milliseconds
    inline void SleepJittered(DWORD baseMs, DWORD jitterSpanMs) {
        DWORD extra = (jitterSpanMs > 0)
            ? static_cast<DWORD>(NextEntropy64() % (static_cast<uint64_t>(jitterSpanMs) + 1ULL))
            : 0u;
        Sleep(baseMs + extra);
    }

    // Returns a randomized interval in [minMs .. maxMs] milliseconds
    inline ULONGLONG RandomIntervalMs(ULONGLONG minMs, ULONGLONG maxMs) {
        if (maxMs <= minMs) return minMs;
        return minMs + (NextEntropy64() % (maxMs - minMs + 1ULL));
    }

} // namespace ThreadHygiene
