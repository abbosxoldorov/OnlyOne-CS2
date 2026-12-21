#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include "../indirect_syscall.h"

// =============================================================================
// WriteGuard: Safe Writable-Page Validator & Burst Write-Budget Controller
//
// Sits ahead of game-memory writes (e.g. entity Glow) to ensure:
//   1. Target range is committed and genuinely writable (never PAGE_GUARD / RO)
//   2. Global suspend gate immediately halts non-scrub writes on Panic / Unload
//   3. Sliding-window write budget prevents abnormal write bursts on map change
// =============================================================================

namespace WriteGuard {

    inline constexpr uint32_t  kMaxWritesPerWindow = 512u;
    inline constexpr ULONGLONG kWindowMs           = 100ULL;
    inline constexpr uintptr_t kMaxUserAddress     = 0x00007FFFFFFFFFFFULL;

    inline std::atomic<bool>     g_writesAllowed{true};
    // Packed atomic state: upper 48 bits = windowStartMs, lower 16 bits = write count in window
    inline std::atomic<uint64_t> g_windowState{0};
    inline std::atomic<uint64_t> g_blockedWrites{0};

    inline uint64_t PackWindowState(ULONGLONG startMs, uint16_t count) {
        return ((startMs & 0x0000FFFFFFFFFFFFULL) << 16) | static_cast<uint64_t>(count);
    }

    inline bool IsValidAddressRange(uintptr_t addr, size_t bytes) {
        if (addr < 0x10000ULL || bytes == 0) return false;
        if (addr > kMaxUserAddress) return false;
        if (bytes > (kMaxUserAddress - addr + 1ULL)) return false;
        return (addr + bytes >= addr);
    }

    inline void Reset() {
        g_writesAllowed.store(true, std::memory_order_release);
        g_windowState.store(PackWindowState(GetTickCount64(), 0u), std::memory_order_release);
    }

    inline void SetWritesAllowed(bool allowed) {
        g_writesAllowed.store(allowed, std::memory_order_release);
    }

    inline bool AreWritesAllowed() {
        return g_writesAllowed.load(std::memory_order_acquire);
    }

    inline uint64_t GetBlockedWriteCount() {
        return g_blockedWrites.load(std::memory_order_relaxed);
    }

    // Pure lock-free CAS sliding-window budget check (testable without syscalls)
    inline bool ConsumeWriteBudgetAt(ULONGLONG nowMs) {
        const ULONGLONG now48 = nowMs & 0x0000FFFFFFFFFFFFULL;
        uint64_t cur = g_windowState.load(std::memory_order_acquire);
        for (;;) {
            ULONGLONG winStart = (cur >> 16) & 0x0000FFFFFFFFFFFFULL;
            uint16_t  winCount = static_cast<uint16_t>(cur & 0xFFFFu);
            uint64_t  next = 0;

            if (now48 < winStart || (now48 - winStart) >= kWindowMs) {
                next = PackWindowState(now48, 1u);
            } else {
                if (winCount >= kMaxWritesPerWindow) {
                    return false;
                }
                next = PackWindowState(winStart, static_cast<uint16_t>(winCount + 1u));
            }
            if (g_windowState.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                return true;
            }
        }
    }

    inline bool IsWritableRange(uintptr_t addr, size_t bytes) {
        if (!IsValidAddressRange(addr, bytes)) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(addr), &mbi)) {
            return false;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            return false;
        }
        DWORD baseProt = mbi.Protect & 0xFFu;
        bool writable = (baseProt == PAGE_READWRITE || baseProt == PAGE_WRITECOPY ||
                         baseProt == PAGE_EXECUTE_READWRITE || baseProt == PAGE_EXECUTE_WRITECOPY);
        if (!writable) return false;
        uintptr_t regEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        return (addr + bytes <= regEnd);
    }

    // Validates global gate + writable page + atomic sliding-window burst budget
    inline bool AllowGameWrite(uintptr_t addr, size_t bytes, bool isScrubCleanup = false) {
        if (!isScrubCleanup && !g_writesAllowed.load(std::memory_order_acquire)) {
            g_blockedWrites.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        if (!IsWritableRange(addr, bytes)) {
            g_blockedWrites.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        if (isScrubCleanup) {
            return true; // Always allow cleanup/zeroing writes on teardown or panic
        }

        if (!ConsumeWriteBudgetAt(GetTickCount64())) {
            g_blockedWrites.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        return true;
    }

} // namespace WriteGuard
