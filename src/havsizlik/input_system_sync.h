#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include "../encrypt.h"
#include "../scanner.h"
#include "schema_resolver.h"

// =============================================================================
// InputSystemSync: Read-Only Live inputsystem.dll (InputSystemVersion001) Sync
//
// Reads CS2's internal window focus & relative-mouse-capture flags directly
// from CInputSystem memory (zero virtual calls at runtime, zero WndProc removal).
//
// Verified provenance (CS2 1.42.0.1, inputsystem.dll):
//   - PE TimeDateStamp : 0x6AFCFDBD, SizeOfImage : 0x00053000
//   - Interface        : CreateInterface("InputSystemVersion001", nullptr)
//   - CInputSystem::VTable[62] (0x006320: 0F B6 41 53 C3) -> byte at +0x53
//   - CInputSystem::VTable[77] (0x00B020: 0F B6 41 54 C3) -> byte at +0x54
// =============================================================================

namespace InputSystemSync {

    inline std::atomic<uintptr_t> g_pInputSystem{0};
    inline std::atomic<uint32_t>  g_offFocusByte{0x53u};
    inline std::atomic<uint32_t>  g_offRelMouseByte{0x54u};
    inline std::atomic<bool>      g_resolved{false};

    inline bool ExtractMovzxByteOffset(const void* fnPtr, uint32_t& outOff) {
        uint8_t b[8]{};
        if (!SchemaResolver::IsReadable(fnPtr, sizeof(b))) return false;
        std::memcpy(b, fnPtr, sizeof(b));
        // Pattern: 0F B6 41 <disp8> C3  (movzx eax, byte ptr [rcx + disp8]; ret)
        if (b[0] == 0x0Fu && b[1] == 0xB6u && b[2] == 0x41u && b[4] == 0xC3u) {
            outOff = static_cast<uint32_t>(b[3]);
            return true;
        }
        return false;
    }

    inline bool Initialize() {
        if (g_resolved.load(std::memory_order_acquire)) return true;

        HMODULE hInput = PatternScanner::FindModulePEB(ENCRYPT("inputsystem.dll"));
        if (!hInput) return false;

        using CreateInterfaceFn = void*(__cdecl*)(const char*, int*);
        auto fnCI = reinterpret_cast<CreateInterfaceFn>(SchemaResolver::ResolveExportNoIat(hInput, ENCRYPT("CreateInterface")));
        if (!fnCI) return false;

        int retCode = 0;
        void* pInput = fnCI(ENCRYPT("InputSystemVersion001"), &retCode);
        if (!pInput || !SchemaResolver::IsReadable(pInput, 0x80)) return false;

        void** vtbl = nullptr;
        if (!SchemaResolver::SafeRead(reinterpret_cast<uintptr_t>(pInput), vtbl) ||
            !SchemaResolver::IsReadable(vtbl, 80 * sizeof(void*))) {
            return false;
        }

        uint32_t off62 = 0, off77 = 0;
        if (ExtractMovzxByteOffset(vtbl[62], off62)) {
            g_offFocusByte.store(off62, std::memory_order_release);
        }
        if (ExtractMovzxByteOffset(vtbl[77], off77)) {
            g_offRelMouseByte.store(off77, std::memory_order_release);
        }

        g_pInputSystem.store(reinterpret_cast<uintptr_t>(pInput), std::memory_order_release);
        g_resolved.store(true, std::memory_order_release);
        return true;
    }

    inline bool IsResolved() {
        return g_resolved.load(std::memory_order_acquire);
    }

    inline bool IsRelativeMouseActive() {
        if (!g_resolved.load(std::memory_order_acquire)) return false;
        uint8_t v = 0;
        if (!SchemaResolver::SafeRead(g_pInputSystem.load(std::memory_order_acquire) +
                                      g_offRelMouseByte.load(std::memory_order_acquire), v)) {
            return false;
        }
        return v != 0u;
    }

    inline bool IsEngineInputFocused() {
        if (!g_resolved.load(std::memory_order_acquire)) return true;
        uint8_t v = 0;
        if (!SchemaResolver::SafeRead(g_pInputSystem.load(std::memory_order_acquire) +
                                      g_offFocusByte.load(std::memory_order_acquire), v)) {
            return true;
        }
        return v != 0u;
    }

} // namespace InputSystemSync
