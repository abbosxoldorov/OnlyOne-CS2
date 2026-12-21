#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include "../encrypt.h"
#include "../lazy_importer.h"
#include "crypto_core.h"
#include "game_entropy_seal.h"
#include "execution_hooking/dxgi_memory_resolver.h"

// =============================================================================
// CodeBaselineSeal: Live Read-Only CS2 .text Code-Window SipHash Baseline
//
// Reads 32-byte live machine-code windows from core CS2 module exports at init,
// seals them with a session-bound SipHash-2-4 key derived from GameEntropySeal,
// and periodically re-verifies that not even a single byte in those code windows
// was modified at runtime. Zero writes, zero allocations, < 10us per tick.
// =============================================================================

namespace CodeBaselineSeal {

    inline constexpr size_t kWindowBytes = 32u;
    inline constexpr size_t kMaxSlots    = 12u;

    struct BaselineSlot {
        uintptr_t addr         = 0;
        uintptr_t textStart    = 0;
        uintptr_t textEnd      = 0;
        uint64_t  sealedDigest = 0;
        bool      valid        = false;
    };

    inline uint64_t ComputeWindowDigest(const uint8_t* bytes, size_t len, uint64_t k0, uint64_t k1) {
        if (!bytes || len == 0u) return 0ULL;
        return HavsizCrypto::SipHash24(bytes, len, k0, k1);
    }

    inline bool SealBufferSlot(BaselineSlot& slot, const void* ptr, size_t len, uint64_t k0, uint64_t k1) {
        if (!ptr || len < kWindowBytes) return false;
        uint8_t buf[kWindowBytes]{};
        std::memcpy(buf, ptr, kWindowBytes);
        slot.addr         = reinterpret_cast<uintptr_t>(ptr);
        slot.sealedDigest = ComputeWindowDigest(buf, kWindowBytes, k0, k1);
        slot.valid        = true;
        return true;
    }

    inline bool VerifyBufferSlot(const BaselineSlot& slot, uint64_t k0, uint64_t k1) {
        if (!slot.valid || !slot.addr) return false;
        uint8_t buf[kWindowBytes]{};
        std::memcpy(buf, reinterpret_cast<const void*>(slot.addr), kWindowBytes);
        return ComputeWindowDigest(buf, kWindowBytes, k0, k1) == slot.sealedDigest;
    }

    inline BaselineSlot          g_slots[kMaxSlots]{};
    inline uint64_t              g_key0 = 0ULL;
    inline uint64_t              g_key1 = 0ULL;
    inline std::atomic<bool>     g_initialized{false};
    inline std::atomic<bool>     g_baselineClean{true};
    inline std::atomic<uint32_t> g_sealedCount{0u};
    inline std::atomic<uint32_t> g_mismatchCount{0u};

    inline void SealModuleExport(size_t idx, const char* modName, uint32_t apiHash) {
        if (idx >= kMaxSlots) return;
        ExecutionHooking::DxgiMemoryResolver::ModuleRange m{};
        if (!ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(modName, m)) return;
        if (!m.textStart || m.textEnd <= m.textStart + kWindowBytes) return;

        void* fn = li::get_api(reinterpret_cast<HMODULE>(m.base), apiHash);
        if (!fn) return;
        uintptr_t addr = reinterpret_cast<uintptr_t>(fn);
        if (addr < m.textStart || addr + kWindowBytes > m.textEnd) return;
        if (!ExecutionHooking::DxgiMemoryResolver::IsReadable(fn, kWindowBytes)) return;

        g_slots[idx].textStart = m.textStart;
        g_slots[idx].textEnd   = m.textEnd;
        SealBufferSlot(g_slots[idx], fn, kWindowBytes, g_key0, g_key1);
    }

    inline uint32_t Initialize() {
        if (g_initialized.load(std::memory_order_acquire)) {
            return g_sealedCount.load(std::memory_order_acquire);
        }

        uint64_t ent = GameEntropySeal::DeriveSessionKey();
        g_key0 = HavsizCrypto::SplitMix64(ent ^ 0x9E3779B97F4A7C15ULL) | 1ULL;
        g_key1 = HavsizCrypto::SplitMix64(g_key0 ^ 0xBF58476D1CE4E5B9ULL) | 1ULL;

        SealModuleExport(0, ENCRYPT("client.dll"),           li::hash("CreateInterface"));
        SealModuleExport(1, ENCRYPT("engine2.dll"),          li::hash("CreateInterface"));
        SealModuleExport(2, ENCRYPT("rendersystemdx11.dll"), li::hash("CreateInterface"));
        SealModuleExport(3, ENCRYPT("schemasystem.dll"),     li::hash("CreateInterface"));
        SealModuleExport(4, ENCRYPT("scenesystem.dll"),      li::hash("CreateInterface"));
        SealModuleExport(5, ENCRYPT("inputsystem.dll"),      li::hash("CreateInterface"));
        SealModuleExport(6, ENCRYPT("tier0.dll"),            li::hash("CreateInterface"));
        SealModuleExport(7, ENCRYPT("dxgi.dll"),             li::hash("CreateDXGIFactory1"));
        SealModuleExport(8, ENCRYPT("SDL3.dll"),             li::hash("SDL_PollEvent"));
        SealModuleExport(9, ENCRYPT("materialsystem2.dll"),  li::hash("CreateInterface"));
        SealModuleExport(10, ENCRYPT("user32.dll"),          li::hash("PostMessageW"));
        SealModuleExport(11, ENCRYPT("winmm.dll"),           li::hash("PlaySoundW"));

        uint32_t count = 0u;
        for (size_t i = 0; i < kMaxSlots; ++i) {
            if (g_slots[i].valid) ++count;
        }
        g_sealedCount.store(count, std::memory_order_release);
        g_mismatchCount.store(0u, std::memory_order_release);
        g_baselineClean.store(true, std::memory_order_release);
        g_initialized.store(true, std::memory_order_release);
        return count;
    }

    inline bool VerifyBaseline() {
        if (!g_initialized.load(std::memory_order_acquire)) {
            Initialize();
        }
        uint32_t mismatches = 0u;
        for (size_t i = 0; i < kMaxSlots; ++i) {
            const auto& s = g_slots[i];
            if (!s.valid) continue;
            if (s.addr < s.textStart || s.addr + kWindowBytes > s.textEnd ||
                !ExecutionHooking::DxgiMemoryResolver::IsReadable(reinterpret_cast<const void*>(s.addr), kWindowBytes)) {
                ++mismatches;
                continue;
            }
            if (!VerifyBufferSlot(s, g_key0, g_key1)) {
                ++mismatches;
            }
        }
        g_mismatchCount.store(mismatches, std::memory_order_release);
        bool clean = (mismatches == 0u);
        g_baselineClean.store(clean, std::memory_order_release);
        return clean;
    }

    inline bool IsClean() {
        return g_baselineClean.load(std::memory_order_acquire);
    }

    inline uint32_t GetSealedCount() {
        return g_sealedCount.load(std::memory_order_acquire);
    }

    inline uint32_t GetMismatchCount() {
        return g_mismatchCount.load(std::memory_order_acquire);
    }

} // namespace CodeBaselineSeal
