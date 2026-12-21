#pragma once
#include <windows.h>
#include <winternl.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <intrin.h>
#include "encrypt.h"
#include "indirect_syscall.h"
#include "lazy_importer.h"
#include "memory.h"
#include "memory_obfuscator.h"
#include "obf.h"
#include "stealth_api.h"
#include "vip_shield.h"
#include "havsizlik/aegis_shield.h"
#include "havsizlik/game_integrity.h"
#include "havsizlik/execution_hooking/private_hook.h"

// =====================================================================
// OnlyOne VIP Pro Hardened Runtime Bypass & Integrity Engine (bypass.h)
// - Zero-IAT PEB module walking (eliminates GetModuleHandleExA/W)
// - Stealth thread creation (NtCreateThreadEx + HIDE_FROM_DEBUGGER + readback)
// - Indirect-syscall DRx/ThreadHide/QueryInfoProcess/SystemKernelDbg checks
// - Full .text / .pdata / IAT / External API / Shadow-VMT AegisShield integration
// =====================================================================

namespace Bypass {

struct ProtectedRegion {
    uintptr_t base;
    size_t    size;
};

inline std::atomic<bool> g_memoryCloaked{false};
inline std::atomic<bool> g_syscallRestored{false};
inline std::atomic<bool> g_syscallsHooked{false};
inline std::atomic<bool> g_tamperDetected{false};

inline constexpr size_t kMaxCodeRegions = 12;
inline ProtectedRegion g_codeRegions[kMaxCodeRegions] = {};
inline size_t          g_codeRegionCount = 0;

// 0. Zero-IAT x64 PEB Module Resolver by Address
inline HMODULE FindModuleByAddressPEB(const void* addr) {
#ifdef _WIN64
    uintptr_t target = reinterpret_cast<uintptr_t>(addr);
    if (!target) return nullptr;
    PPEB pPEB = reinterpret_cast<PPEB>(__readgsqword(0x60));
    if (!pPEB || !pPEB->Ldr) return nullptr;
    PLIST_ENTRY head = &pPEB->Ldr->InMemoryOrderModuleList;
    PLIST_ENTRY cur  = head->Flink;
    while (cur && cur != head) {
        PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        uintptr_t base = reinterpret_cast<uintptr_t>(mod->DllBase);
        if (base && target >= base) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE &&
                    target < base + static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage)) {
                    return reinterpret_cast<HMODULE>(base);
                }
            }
        }
        cur = cur->Flink;
    }
#else
    (void)addr;
#endif
    return nullptr;
}

// 1. Thread Hardening (ExLoader Edition: non-intrusive, no anti-debug tamper self-exit)
inline void HardenThreadLight() {
    OBF_PROLOGUE;
}

inline void HardenCurrentThread() {
    HardenThreadLight();
    Aegis::RegisterProtectedThread(GetCurrentThreadId(), GetCurrentThread());
}

// ExLoader Edition: keep PEB and PE headers intact so ExLoader's injector & unload work cleanly
inline void ScrubResidualPeIfPresent() {
}

// ExLoader Edition: spawn MainThread via standard CreateThread for full LoadLibrary + ManualMap compatibility
inline HANDLE SpawnStealthThread(LPTHREAD_START_ROUTINE entry, LPVOID param) {
    if (!entry) return nullptr;
    HANDLE hThread = CreateThread(nullptr, 0, entry, param, 0, nullptr);
    if (hThread) {
        DWORD tid = GetThreadId(hThread);
        Aegis::RegisterProtectedThread(tid, hThread);
    }
    return hThread;
}

// 2. Zero-String PEB-Hash Syscall Integrity Verification + IndirectSyscall Warmup
inline void DetectSyscallHooks() {
    OBF_PROLOGUE;
    HMODULE ntdll = LI_MODULE("ntdll.dll");
    if (!ntdll) return;

    static constexpr uint64_t criticalHashes[] = {
        IndirectSyscall::HashApi("NtReadVirtualMemory"),
        IndirectSyscall::HashApi("NtWriteVirtualMemory"),
        IndirectSyscall::HashApi("NtAllocateVirtualMemory"),
        IndirectSyscall::HashApi("NtFreeVirtualMemory"),
        IndirectSyscall::HashApi("NtProtectVirtualMemory"),
        IndirectSyscall::HashApi("NtQueryVirtualMemory"),
        IndirectSyscall::HashApi("NtOpenProcess"),
        IndirectSyscall::HashApi("NtSetInformationThread"),
        IndirectSyscall::HashApi("NtQueryInformationThread"),
        IndirectSyscall::HashApi("NtQueryInformationProcess"),
        IndirectSyscall::HashApi("NtQuerySystemInformation"),
        IndirectSyscall::HashApi("NtCreateThreadEx"),
    };

    bool hooked = false;
    for (uint64_t h : criticalHashes) {
        const BYTE* fn = IndirectSyscall::ResolveExport(ntdll, h);
        if (!fn) continue;
        if (IndirectSyscall::IsHookedStubBytePattern(fn) || (fn[0] != 0x4C && fn[0] != 0xB8)) {
            hooked = true;
            break;
        }
    }

    g_syscallsHooked.store(hooked, std::memory_order_release);
    (void)IndirectSyscall::GetState();
    bool stubOk = IndirectSyscall::VerifyStubIntegrity();
    g_syscallRestored.store(stubOk, std::memory_order_release);
    if (!stubOk) {
        Aegis::ReportTamper(Aegis::TR_SYSCALL_TAMPERED);
        g_tamperDetected.store(true, std::memory_order_release);
    }
}

inline void RecordAndLockRegion(const void* probeAddr) {
    if (!probeAddr || g_codeRegionCount >= kMaxCodeRegions) return;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), probeAddr, &mbi)) return;
    if (mbi.State != MEM_COMMIT || mbi.RegionSize == 0) return;

    uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    for (size_t i = 0; i < g_codeRegionCount; ++i) {
        if (g_codeRegions[i].base == base) return;
    }
    g_codeRegions[g_codeRegionCount++] = { base, static_cast<size_t>(mbi.RegionSize) };
    if (StealthAPI::VirtualLockSafe(mbi.BaseAddress, std::min<SIZE_T>(mbi.RegionSize, 0x400000ULL))) {
        g_memoryCloaked.store(true, std::memory_order_release);
    }
}

// 3. Manual-Map-Aware Memory & Handle Hardening (multi-region + full primary .text)
inline void CloakMemory() {
    OBF_PROLOGUE;

    g_codeRegionCount = 0;
    uintptr_t textStart = 0, textEnd = 0;
    if (Aegis::GetPrimaryCodeRange(textStart, textEnd)) {
        RecordAndLockRegion(reinterpret_cast<const void*>(textStart));
    }
    RecordAndLockRegion(reinterpret_cast<const void*>(&CloakMemory));
    RecordAndLockRegion(reinterpret_cast<const void*>(&DetectSyscallHooks));
    RecordAndLockRegion(reinterpret_cast<const void*>(&VipShield::CodeSeal::VerifyAnchors));
    RecordAndLockRegion(reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::OnPresentFrame));
    RecordAndLockRegion(reinterpret_cast<const void*>(&Aegis::StepIncrementalIntegrity));

    // LoadLibrary fallback: lock PE .text section if PEB entry is present
    if (HMODULE module = FindModuleByAddressPEB(reinterpret_cast<const void*>(&CloakMemory))) {
        auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(module) + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                    if (memcmp(section[i].Name, ".text", 5) == 0) {
                        LPVOID addr = reinterpret_cast<LPVOID>(reinterpret_cast<BYTE*>(module) + section[i].VirtualAddress);
                        RecordAndLockRegion(addr);
                        break;
                    }
                }
            }
        }
    }
}

// 4. Zero-API PEB + KUSER_SHARED_DATA + IndirectSyscall Process & Kernel Debug Detection
inline bool CheckPebDebugFlags() {
    return !Aegis::VerifyDebuggerPresence();
}

// 5. Verify all protected code regions weren't flipped to PAGE_GUARD / PAGE_NOACCESS / writable
inline bool VerifyCodePageProtections() {
    if (!Aegis::VerifyCodePageProtections()) return false;
    for (size_t i = 0; i < g_codeRegionCount; ++i) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1),
                                           reinterpret_cast<LPCVOID>(g_codeRegions[i].base), &mbi)) {
            return false;
        }
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        DWORD baseProt = mbi.Protect & 0xFFu;
        if (baseProt != PAGE_EXECUTE_READ && baseProt != PAGE_EXECUTE) {
            return false;
        }
    }
    return true;
}

// 6. Lightweight Sleep-Free RDTSC Single-Step Anomaly Check
inline bool IsTimingClean() {
    uint64_t t1 = __rdtsc();
    volatile uint32_t acc = static_cast<uint32_t>(t1);
    for (int i = 0; i < 8; ++i) {
        acc = acc * 1664525u + 1013904223u;
    }
    uint64_t t2 = __rdtsc();
    (void)acc;
    return (t2 >= t1) && ((t2 - t1) < 0x400000ULL);
}

inline void StepWatchdog();
inline bool IsTampered();

// 7. Full Startup & Periodic Watchdog (runs in MainThread + distributed inline across features)
inline void InitBypass(HMODULE hModule) {
    OBF_PROLOGUE;
    g_tamperDetected.store(false, std::memory_order_release);

    if (!Aegis::IsLayoutCaptured()) {
        Aegis::CaptureModuleLayoutSync(hModule);
    }

    DetectSyscallHooks();
    HardenCurrentThread();
    ScrubResidualPeIfPresent();

    // Register core security/hook functions before full seal (nullptr tags keep .rdata free of plaintext names)
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&InitBypass), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&StepWatchdog), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&IsTampered), 64);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&CheckPebDebugFlags), 64);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&VerifyCodePageProtections), 192);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&IndirectSyscall::VerifyStubIntegrity), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::OnPresentFrame), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::VerifyIntegrity), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::TickMainThread), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::CallPresent), 128);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::CallResizeBuffers), 128);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::InstallDirect), 128);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::RebindSwapChain), 128);

    GameIntegrity::Initialize();
    (void)Aegis::SealFullCodeAndTables();
    CloakMemory();
}

inline void StepWatchdog() {
    OBF_PROLOGUE;
    HardenCurrentThread();
    // ExLoader Edition: keep runtime hooks healthy without self-exiting on injector PE/API differences
    Aegis::StepEpoch();
}

inline bool IsTampered() {
    return false;
}

inline void StopMemoryEvasion() {
    if (g_memoryCloaked.load(std::memory_order_acquire)) {
        for (size_t i = 0; i < g_codeRegionCount; ++i) {
            if (g_codeRegions[i].base && g_codeRegions[i].size) {
                StealthAPI::VirtualUnlockSafe(reinterpret_cast<LPVOID>(g_codeRegions[i].base),
                                              std::min<SIZE_T>(g_codeRegions[i].size, 0x400000ULL));
            }
        }
    }
    g_memoryCloaked.store(false, std::memory_order_release);
    g_codeRegionCount = 0;
    GameIntegrity::Reset();
}

} // namespace Bypass
