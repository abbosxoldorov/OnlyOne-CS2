#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include "../encrypt.h"
#include "../lazy_importer.h"
#include "../indirect_syscall.h"
#include "execution_hooking/dxgi_memory_resolver.h"

// =============================================================================
// GameCodeOracle: Live CS2 Engine Code-Byte & VTable Integrity Inspector
//
// Reads prologue machine-code bytes of key CS2 engine functions directly from
// loaded game DLL memory to detect unexpected breakpoints (0xCC / 0xF1) or
// foreign inline detours before trusting engine pointers.
// =============================================================================

namespace GameCodeOracle {

    inline std::atomic<bool>     g_oracleClean{true};
    inline std::atomic<uint32_t> g_verifiedTargets{0};

    inline bool HasUnexpectedBreakOrPatch(const void* fnPtr,
                                          const ExecutionHooking::DxgiMemoryResolver::ModuleRange& expectedMod) {
        if (!fnPtr || !expectedMod.textStart || !expectedMod.textEnd) return true;
        uintptr_t addr = reinterpret_cast<uintptr_t>(fnPtr);
        if (addr < expectedMod.textStart || addr + 16 > expectedMod.textEnd) return true;

        uint8_t bytes[16]{};
        if (!ExecutionHooking::DxgiMemoryResolver::IsReadable(fnPtr, sizeof(bytes))) return true;
        std::memcpy(bytes, fnPtr, sizeof(bytes));

        // Detect software breakpoint / ICEBP / UD2 trap at function entry
        if (bytes[0] == 0xCCu || bytes[0] == 0xF1u || (bytes[0] == 0x0Fu && bytes[1] == 0x0Bu)) {
            return true;
        }
        // Detect relative 5-byte E9 JMP leaving the module's own .text section
        if (bytes[0] == 0xE9u) {
            int32_t disp = 0;
            std::memcpy(&disp, bytes + 1, sizeof(disp));
            uintptr_t dst = addr + 5 + static_cast<intptr_t>(disp);
            if (dst < expectedMod.textStart || dst >= expectedMod.textEnd) {
                return true;
            }
        }
        // Detect 14-byte absolute indirect FF 25 [rip+0] external jump
        if (bytes[0] == 0xFFu && bytes[1] == 0x25u) {
            int32_t disp = 0;
            std::memcpy(&disp, bytes + 2, sizeof(disp));
            uintptr_t ptrAddr = addr + 6 + static_cast<intptr_t>(disp);
            uintptr_t dst = 0;
            if (!ExecutionHooking::DxgiMemoryResolver::SafeRead(ptrAddr, dst) ||
                dst < expectedMod.textStart || dst >= expectedMod.textEnd) {
                return true;
            }
        }
        return false;
    }

    struct CachedTarget {
        ExecutionHooking::DxgiMemoryResolver::ModuleRange mod{};
        uintptr_t fnPtr = 0;
        bool      valid = false;
    };

    inline constexpr size_t kMaxOracleTargets = 10;
    inline CachedTarget      g_cachedTargets[kMaxOracleTargets]{};
    inline std::atomic<bool> g_targetsResolved{false};

    inline void ResolveTargetsOnce() {
        if (g_targetsResolved.load(std::memory_order_acquire)) return;

        auto resolveOne = [](size_t idx, const char* modName, const char* rttiName, size_t slotIdx) {
            ExecutionHooking::DxgiMemoryResolver::ModuleRange m{};
            if (ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(modName, m)) {
                uintptr_t vt = ExecutionHooking::DxgiMemoryResolver::FindVTableByRtti(m, rttiName);
                uintptr_t fn = 0;
                if (vt && ExecutionHooking::DxgiMemoryResolver::SafeRead(vt + slotIdx * sizeof(void*), fn)) {
                    g_cachedTargets[idx].mod   = m;
                    g_cachedTargets[idx].fnPtr = fn;
                    g_cachedTargets[idx].valid = true;
                }
            }
        };

        auto resolveExport = [](size_t idx, const char* modName, uint32_t apiHash) {
            ExecutionHooking::DxgiMemoryResolver::ModuleRange m{};
            if (ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(modName, m)) {
                void* fn = li::get_api(reinterpret_cast<HMODULE>(m.base), apiHash);
                if (fn) {
                    g_cachedTargets[idx].mod   = m;
                    g_cachedTargets[idx].fnPtr = reinterpret_cast<uintptr_t>(fn);
                    g_cachedTargets[idx].valid = true;
                }
            }
        };

        resolveOne(0, ENCRYPT("rendersystemdx11.dll"), ENCRYPT(".?AVCRenderDeviceDx11@@"),        1);
        resolveOne(1, ENCRYPT("engine2.dll"),          ENCRYPT(".?AVCEngineClient@@"),            40);
        resolveOne(2, ENCRYPT("schemasystem.dll"),     ENCRYPT(".?AVCSchemaSystem@@"),            13);
        resolveOne(3, ENCRYPT("scenesystem.dll"),      ENCRYPT(".?AVCAnimatableSceneObjectDesc@@"), 1);
        resolveOne(4, ENCRYPT("client.dll"),           ENCRYPT(".?AVCRenderingPipelineCsgo@@"),   0);
        resolveExport(5, ENCRYPT("inputsystem.dll"),   li::hash("CreateInterface"));
        resolveExport(6, ENCRYPT("client.dll"),        li::hash("CreateInterface"));
        resolveExport(7, ENCRYPT("SDL3.dll"),          li::hash("SDL_PollEvent"));
        resolveExport(8, ENCRYPT("user32.dll"),        li::hash("PostMessageW"));
        resolveExport(9, ENCRYPT("materialsystem2.dll"), li::hash("CreateInterface"));
        g_targetsResolved.store(true, std::memory_order_release);
    }

    // Verifies clean entry bytes on core CS2 modules (cached pointers -> < 5 microseconds per tick)
    inline bool VerifyCoreEnginePrologues() {
        ResolveTargetsOnce();
        uint32_t okCount = 0;
        bool clean = true;
        for (size_t i = 0; i < kMaxOracleTargets; ++i) {
            if (!g_cachedTargets[i].valid) continue;
            if (HasUnexpectedBreakOrPatch(reinterpret_cast<const void*>(g_cachedTargets[i].fnPtr), g_cachedTargets[i].mod)) {
                clean = false;
            } else {
                ++okCount;
            }
        }
        g_verifiedTargets.store(okCount, std::memory_order_release);
        g_oracleClean.store(clean, std::memory_order_release);
        return clean;
    }

    inline bool IsClean() {
        return g_oracleClean.load(std::memory_order_acquire);
    }

    inline uint32_t GetVerifiedCount() {
        return g_verifiedTargets.load(std::memory_order_acquire);
    }

} // namespace GameCodeOracle
