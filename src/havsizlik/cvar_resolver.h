#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <cmath>
#include "../encrypt.h"
#include "../indirect_syscall.h"
#include "../scanner.h"
#include "schema_resolver.h"

// =============================================================================
// CvarResolver: Live Read-Only tier0.dll (VEngineCvar007) ConVar Pool Reader
//
// Reads CS2 ConVar objects directly from CCvar's in-memory pool without
// scanning client.dll .text or calling CCvar virtual methods at runtime.
//
// Verified provenance (CS2 1.42.0.1, tier0.dll):
//   - PE TimeDateStamp : 0x6AF4A3E4, SizeOfImage : 0x00401000
//   - Interface        : CreateInterface("VEngineCvar007", nullptr) -> CCvar*
//   - CCvar pool layout (verified CCvar::VTable[39] RVA 0x06C380 +0x8A..+0xA8):
//       +0x4A : uint16_t m_nPoolCap (masked 0x7FFF)
//       +0x50 : void*    m_pPool    (stride 0x10, entry[0] = ConVar*)
//   - ConVar layout (verified esp.cpp + tier0.dll):
//       +0x00 : const char* m_pszName
//       +0x58 : union value (uint8_t bool / int32_t / float)
// =============================================================================

namespace CvarResolver {

    inline constexpr size_t kOffCvarPoolCap    = 0x4A;
    inline constexpr size_t kOffCvarPoolPtr    = 0x50;
    inline constexpr size_t kCvarEntryStride   = 0x10;
    inline constexpr size_t kOffConVarName     = 0x00;
    inline constexpr size_t kOffConVarValue    = 0x58;

    inline std::atomic<uintptr_t> g_pCvarInterface{0};
    inline std::atomic<uintptr_t> g_pMpTeammatesCvar{0};
    inline std::atomic<bool>      g_resolved{false};

    inline bool Initialize() {
        if (g_resolved.load(std::memory_order_acquire)) return true;

        HMODULE hTier0 = PatternScanner::FindModulePEB(ENCRYPT("tier0.dll"));
        if (!hTier0) return false;

        using CreateInterfaceFn = void*(__cdecl*)(const char*, int*);
        auto fnCI = reinterpret_cast<CreateInterfaceFn>(SchemaResolver::ResolveExportNoIat(hTier0, ENCRYPT("CreateInterface")));
        if (!fnCI) return false;

        int retCode = 0;
        void* pCvar = fnCI(ENCRYPT("VEngineCvar007"), &retCode);
        if (!pCvar || !SchemaResolver::IsReadable(pCvar, 0x60)) return false;

        g_pCvarInterface.store(reinterpret_cast<uintptr_t>(pCvar), std::memory_order_release);
        g_resolved.store(true, std::memory_order_release);
        return true;
    }

    inline uintptr_t FindConVar(const char* cvarName) {
        if (!cvarName || !cvarName[0]) return 0;
        if (!g_resolved.load(std::memory_order_acquire) && !Initialize()) return 0;

        uintptr_t pCvar = g_pCvarInterface.load(std::memory_order_acquire);
        if (!pCvar) return 0;

        uint16_t rawCap = 0;
        uintptr_t poolPtr = 0;
        if (!SchemaResolver::SafeRead(pCvar + kOffCvarPoolCap, rawCap) ||
            !SchemaResolver::SafeRead(pCvar + kOffCvarPoolPtr, poolPtr)) {
            return 0;
        }
        uint32_t cap = static_cast<uint32_t>(rawCap & 0x7FFFu);
        if (cap == 0 || cap > 16384u || poolPtr < 0x10000ULL) return 0;

        // Validate pool buffer once instead of per-entry QueryVirtual (keeps lookup < 1ms)
        const size_t poolBytes = static_cast<size_t>(cap) * kCvarEntryStride;
        if (!SchemaResolver::IsReadable(reinterpret_cast<const void*>(poolPtr), poolBytes)) return 0;

        const uint8_t* poolBase = reinterpret_cast<const uint8_t*>(poolPtr);
        for (uint32_t i = 0; i < cap; ++i) {
            uintptr_t convarPtr = 0;
            std::memcpy(&convarPtr, poolBase + static_cast<size_t>(i) * kCvarEntryStride, sizeof(convarPtr));
            if (convarPtr < 0x10000ULL) continue;
            uintptr_t namePtr = 0;
            if (!SchemaResolver::SafeRead(convarPtr + kOffConVarName, namePtr)) continue;
            if (SchemaResolver::SafeStrEq(namePtr, cvarName)) {
                return convarPtr;
            }
        }
        return 0;
    }

    inline bool WarmDefaultConVars() {
        if (!Initialize()) return false;
        uintptr_t mpTm = FindConVar(ENCRYPT("mp_teammates_are_enemies"));
        if (mpTm) {
            g_pMpTeammatesCvar.store(mpTm, std::memory_order_release);
        }
        return mpTm != 0;
    }

    inline bool TryReadMpTeammatesAreEnemies(bool& outEnabled) {
        outEnabled = false;
        uintptr_t ptr = g_pMpTeammatesCvar.load(std::memory_order_acquire);
        if (!ptr) return false;
        uint8_t val = 0;
        if (!SchemaResolver::SafeRead(ptr + kOffConVarValue, val)) return false;
        outEnabled = (val == 1u);
        return true;
    }

    inline bool IsResolved() {
        return g_resolved.load(std::memory_order_acquire) &&
               (g_pMpTeammatesCvar.load(std::memory_order_acquire) != 0);
    }

} // namespace CvarResolver
