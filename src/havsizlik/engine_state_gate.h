#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include "../encrypt.h"
#include "../indirect_syscall.h"
#include "../scanner.h"

// =============================================================================
// EngineStateGate: Zero-Call Live engine2.dll Match-State Reader
//
// Reads CS2's live CNetworkGameClient::m_nSignonState directly from engine2.dll
// memory without invoking any engine virtual functions.
//
// Verified provenance (CS2 1.42.0.1, engine2.dll):
//   - PE TimeDateStamp : 0x6B171509, SizeOfImage : 0x00A0A000
//   - CEngineClient::IsConnected (VTable[40], RVA 0x00073F20, 1-match AOB):
//       "48 8B 05 ? ? ? ? 48 85 C0 74 0B 83 B8 ? ? 00 00 02 0F 9D C0 C3"
//       -> RIP(+3, 7) = g_pNetworkGameClient (RVA 0x009AFB70)
//       -> *(uint32_t*)(hit + 14) = m_nSignonState (+0x230)
//   - CEngineClient::IsInGame (VTable[39], RVA 0x00073EF0):
//       -> m_nSignonState >= 6 (SIGNONSTATE_FULL) and [client + 0x2C143F] == 0
// =============================================================================

namespace EngineStateGate {

    inline constexpr int32_t kSignonStateFull = 6;

    inline std::atomic<uintptr_t> g_ppNetworkGameClient{0};
    inline std::atomic<uint32_t>  g_offSignonState{0x230u};
    inline std::atomic<uint32_t>  g_offTransitioning{0u};
    inline std::atomic<bool>      g_resolved{false};
    inline std::atomic<bool>      g_cachedInMatch{true};

    inline bool SafeReadRaw(uintptr_t addr, void* dst, size_t bytes) {
        constexpr uintptr_t kMaxUserAddr = 0x00007FFFFFFFFFFFULL;
        if (addr < 0x10000ULL || addr > kMaxUserAddr || !dst || bytes == 0 || bytes > (kMaxUserAddr - addr + 1ULL)) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(addr), &mbi)) {
            return false;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        DWORD baseProt = mbi.Protect & 0xFFu;
        bool readable = (baseProt == PAGE_READONLY || baseProt == PAGE_READWRITE ||
                         baseProt == PAGE_WRITECOPY || baseProt == PAGE_EXECUTE_READ ||
                         baseProt == PAGE_EXECUTE_READWRITE || baseProt == PAGE_EXECUTE_WRITECOPY);
        if (!readable) return false;
        uintptr_t end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (addr + bytes > end) return false;
        std::memcpy(dst, reinterpret_cast<const void*>(addr), bytes);
        return true;
    }

    template<typename T>
    inline bool SafeRead(uintptr_t addr, T& out) {
        return SafeReadRaw(addr, &out, sizeof(T));
    }

    inline bool Initialize() {
        if (g_resolved.load(std::memory_order_acquire)) return true;

        HMODULE hEngine = PatternScanner::FindModulePEB(ENCRYPT("engine2.dll"));
        if (!hEngine) return false;
        uintptr_t engBase = reinterpret_cast<uintptr_t>(hEngine);
        IMAGE_DOS_HEADER dos{};
        if (!SafeRead(engBase, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
        IMAGE_NT_HEADERS nt{};
        if (!SafeRead(engBase + static_cast<uintptr_t>(dos.e_lfanew), nt) || nt.Signature != IMAGE_NT_SIGNATURE) return false;
        uintptr_t engEnd = engBase + static_cast<uintptr_t>(nt.OptionalHeader.SizeOfImage);

        // 1. Primary 1-match AOB on CEngineClient::IsConnected (VTable[40])
        uintptr_t hitConn = PatternScanner::FindPattern(
            ENCRYPT("engine2.dll"),
            ENCRYPT("48 8B 05 ? ? ? ? 48 85 C0 74 0B 83 B8 ? ? 00 00 02 0F 9D C0 C3"));
        if (hitConn) {
            uintptr_t ppClient = PatternScanner::ResolveRIP(hitConn, 3, 7);
            uint32_t offSignon = 0;
            if (ppClient >= engBase && ppClient + sizeof(void*) <= engEnd &&
                SafeRead(hitConn + 14, offSignon) && offSignon >= 0x40u && offSignon < 0x4000u) {
                g_ppNetworkGameClient.store(ppClient, std::memory_order_release);
                g_offSignonState.store(offSignon, std::memory_order_release);

                // Optional: also extract transitioning byte offset from CEngineClient::IsInGame directly above
                uintptr_t hitInGame = PatternScanner::FindPattern(
                    ENCRYPT("engine2.dll"),
                    ENCRYPT("48 8B 05 ? ? ? ? 48 85 C0 74 15 80 B8 ? ? ? 00 00 75 0C 83 B8 ? ? 00 00 06"));
                if (hitInGame) {
                    uint32_t offTrans = 0;
                    if (SafeRead(hitInGame + 14, offTrans) && offTrans >= 0x100u && offTrans < 0x1000000u) {
                        g_offTransitioning.store(offTrans, std::memory_order_release);
                    }
                }
                g_resolved.store(true, std::memory_order_release);
                return true;
            }
        }
        return false;
    }

    inline bool IsResolved() {
        return g_resolved.load(std::memory_order_acquire);
    }

    // Returns current CS2 signon state (0=none, 2=connected, 6=SIGNONSTATE_FULL), or -1 if unresolved
    inline int32_t GetSignonState() {
        if (!g_resolved.load(std::memory_order_acquire)) return -1;
        uintptr_t ppClient = g_ppNetworkGameClient.load(std::memory_order_acquire);
        uintptr_t pClient  = 0;
        if (!SafeRead(ppClient, pClient) || pClient < 0x10000ULL) return 0;
        int32_t state = 0;
        if (!SafeRead(pClient + g_offSignonState.load(std::memory_order_acquire), state)) return 0;
        return state;
    }

    // Returns true when CS2 is fully inside an active match (not lobby, loading screen, or transitioning).
    // Fail-open when unresolved on an unseen future build so existing features are never silently broken.
    inline bool IsFullyInMatch() {
        if (!g_resolved.load(std::memory_order_acquire)) {
            g_cachedInMatch.store(true, std::memory_order_relaxed);
            return true;
        }
        uintptr_t ppClient = g_ppNetworkGameClient.load(std::memory_order_acquire);
        uintptr_t pClient  = 0;
        if (!SafeRead(ppClient, pClient) || pClient < 0x10000ULL) {
            g_cachedInMatch.store(false, std::memory_order_relaxed);
            return false;
        }

        int32_t state = 0;
        if (!SafeRead(pClient + g_offSignonState.load(std::memory_order_acquire), state) || state < kSignonStateFull) {
            g_cachedInMatch.store(false, std::memory_order_relaxed);
            return false;
        }

        uint32_t offTrans = g_offTransitioning.load(std::memory_order_acquire);
        if (offTrans != 0u) {
            uint8_t trans = 0;
            if (SafeRead(pClient + offTrans, trans) && trans != 0u) {
                g_cachedInMatch.store(false, std::memory_order_relaxed);
                return false;
            }
        }
        g_cachedInMatch.store(true, std::memory_order_relaxed);
        return true;
    }

    // Zero-syscall cached reader for high-FPS render thread (updated every ~20ms by MainThread)
    inline bool IsFullyInMatchCached() {
        return g_cachedInMatch.load(std::memory_order_relaxed);
    }

} // namespace EngineStateGate
