#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include "../indirect_syscall.h"

// =============================================================================
// MemoryFastGuard: Zero-Syscall Verified MEM_IMAGE Region Cache
//
// Caches committed, readable MEM_IMAGE regions (e.g. client.dll .data/.rdata/.text)
// so high-frequency reads of game globals, ViewMatrix, EntityList heads, ConVars,
// and VTables avoid redundant NtReadVirtualMemory kernel transitions while
// keeping all dynamic MEM_PRIVATE heap reads on the exception-safe syscall path.
// =============================================================================

namespace MemoryFastGuard {

    struct ImageRegion {
        uintptr_t start = 0;
        uintptr_t end   = 0;
    };

    inline constexpr size_t kMaxRegions = 32;
    inline ImageRegion        g_regions[kMaxRegions]{};
    inline std::atomic<size_t> g_regionCount{0};
    inline std::atomic_flag   g_writeLock = ATOMIC_FLAG_INIT;

    inline void Reset() {
        while (g_writeLock.test_and_set(std::memory_order_acquire)) {}
        g_regionCount.store(0, std::memory_order_release);
        for (size_t i = 0; i < kMaxRegions; ++i) {
            g_regions[i] = {};
        }
        g_writeLock.clear(std::memory_order_release);
    }

    inline bool IsReadableProt(DWORD protect) {
        if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        DWORD base = protect & 0xFFu;
        return (base == PAGE_READONLY || base == PAGE_READWRITE ||
                base == PAGE_WRITECOPY || base == PAGE_EXECUTE_READ ||
                base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY);
    }

    // Registers all committed readable MEM_IMAGE regions of a loaded module (e.g. client.dll).
    // Rebuilds cleanly from scratch so repeated match transitions never saturate kMaxRegions.
    inline void WarmModule(uintptr_t moduleBase, size_t imageSize) {
        if (!moduleBase || imageSize < 0x1000) return;

        ImageRegion fresh[kMaxRegions]{};
        size_t count = 0;
        uintptr_t cur   = moduleBase;
        uintptr_t limit = moduleBase + imageSize;

        while (cur < limit && count < kMaxRegions) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(cur), &mbi)) {
                break;
            }
            uintptr_t rStart = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            uintptr_t rEnd   = rStart + mbi.RegionSize;
            if (rEnd <= cur) break;

            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && IsReadableProt(mbi.Protect)) {
                uintptr_t clampedStart = (rStart < moduleBase) ? moduleBase : rStart;
                uintptr_t clampedEnd   = (rEnd > limit) ? limit : rEnd;
                if (clampedEnd > clampedStart) {
                    if (count > 0 && fresh[count - 1].end == clampedStart) {
                        fresh[count - 1].end = clampedEnd;
                    } else {
                        fresh[count].start = clampedStart;
                        fresh[count].end   = clampedEnd;
                        ++count;
                    }
                }
            }
            cur = rEnd;
        }

        while (g_writeLock.test_and_set(std::memory_order_acquire)) {}
        // Briefly set count=0 while swapping entries so lock-free readers fall back to syscall safely
        g_regionCount.store(0, std::memory_order_release);
        for (size_t i = 0; i < count; ++i) {
            g_regions[i] = fresh[i];
        }
        for (size_t i = count; i < kMaxRegions; ++i) {
            g_regions[i] = {};
        }
        g_regionCount.store(count, std::memory_order_release);
        g_writeLock.clear(std::memory_order_release);
    }

    // Lock-free fast check: true iff [addr, addr + size) is inside a verified MEM_IMAGE region
    inline bool IsCachedImageRange(uintptr_t addr, size_t size) {
        if (addr < 0x10000ULL || size == 0 || addr + size < addr) return false;
        const size_t count = g_regionCount.load(std::memory_order_acquire);
        const uintptr_t endAddr = addr + size;
        for (size_t i = 0; i < count; ++i) {
            if (addr >= g_regions[i].start && endAddr <= g_regions[i].end) {
                return true;
            }
        }
        return false;
    }

    inline bool TryReadCachedImage(uintptr_t addr, void* dst, size_t size) {
        if (!dst || !IsCachedImageRange(addr, size)) return false;
        std::memcpy(dst, reinterpret_cast<const void*>(addr), size);
        return true;
    }

} // namespace MemoryFastGuard
