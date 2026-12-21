#pragma once
#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <atomic>
#include <intrin.h>

#ifndef BUILD_SEED
#define BUILD_SEED 0x4D9E3779u
#endif

// ============================================================================
// AegisShield: Full-Code Cryptographic Integrity, Anti-Hook & Anti-Bypass Engine
//
// Defense Layers:
//  1. Synchronous PE Layout Capture (in DllMain before manual-map wipes PE headers)
//  2. Full .text Chunk Sealing (100% of executable code in 256-byte SipHash-2-4
//     chunks + master SHA-256, stored in PAGE_READONLY randomized heap vault)
//  3. Full .pdata Function Sealing (every RUNTIME_FUNCTION [Begin..End) sealed
//     with SipHash-2-4 + pre-seal external jump/breakpoint detection)
//  4. IAT & Read-Only Section (.pdata/.rdata) Integrity Verification
//  5. External Win32/WinSock/DXGI Anti-Hook Inspection (forwarder-aware, zero FP)
//  6. Entangled Rolling GuardMatrix (no single bool patch can unlock features)
//  7. Distributed Inline Probes + Return-Address Containment Checks
// ============================================================================

namespace Aegis {

    // Tamper violation bitmask flags
    enum TamperReason : uint64_t {
        TR_NONE                  = 0ULL,
        TR_NOT_INITIALIZED       = 1ULL << 0,
        TR_DEBUG_PEB_FLAG        = 1ULL << 1,
        TR_DEBUG_KERNEL          = 1ULL << 2,
        TR_DEBUG_PORT_OBJ        = 1ULL << 3,
        TR_HWBP_DETECTED         = 1ULL << 4,
        TR_THREAD_UNHIDDEN       = 1ULL << 5,
        TR_TEXT_CHUNK_MISMATCH   = 1ULL << 6,
        TR_TEXT_MASTER_MISMATCH  = 1ULL << 7,
        TR_PDATA_FUNC_MISMATCH   = 1ULL << 8,
        TR_REG_FUNC_HOOKED       = 1ULL << 9,
        TR_IAT_TAMPERED          = 1ULL << 10,
        TR_RODATA_TAMPERED       = 1ULL << 11,
        TR_VAULT_TAMPERED        = 1ULL << 12,
        TR_CODE_PROT_INVALID     = 1ULL << 13,
        TR_SYSCALL_TAMPERED      = 1ULL << 14,
        TR_VMT_HOOK_TAMPERED     = 1ULL << 15,
        TR_EXTERNAL_API_HOOKED   = 1ULL << 16,
        TR_CALLER_OUT_OF_MODULE  = 1ULL << 17,
        TR_GUARD_MATRIX_CORRUPT  = 1ULL << 18,
        TR_AUTH_MISMATCH         = 1ULL << 19,
        TR_TIMING_ANOMALY        = 1ULL << 20,
        TR_CANARY_CORRUPT        = 1ULL << 21,
        TR_WNDPROC_HIJACKED      = 1ULL << 22
    };

    // 1. Capture exact PE layout & .pdata function table synchronously in DllMain
    //    before ManualMapInjectBuffer scrubs PE headers.
    void CaptureModuleLayoutSync(HMODULE hSelfBase);

    // 2. Wait safely for manual-map header scrub & RX protection lock (no-op on LoadLibrary)
    void WaitForManualMapStabilize();

    // 3. Register explicit high-value functions for dedicated prologue + body checks
    void RegisterProtectedFunction(const char* tag, const void* fnPtr, size_t minWindow = 64);

    // 4. Register owned background threads (MainThread, ESP_Thread, ObfThread)
    void RegisterProtectedThread(DWORD tid, HANDLE hThreadDupOrPseudo);

    // 4B. Register protected game WndProc hook to enforce TR_WNDPROC_HIJACKED
    void RegisterWindowHook(HWND hwnd, WNDPROC expectedHook, WNDPROC origProc);
    void ClearWindowHook();

    // 5. Seal 100% of .text, .pdata functions, .rdata, DIR[IAT], System32 Vault, and GuardMatrix in PAGE_READONLY
    bool SealFullCodeAndTables();

    // 6. Clean teardown on DLL unload
    void Shutdown();

    // 7. Full & Incremental Integrity Sweeps
    bool VerifyFullTextSweep();
    bool VerifyAllPdataFunctionsSweep();
    bool VerifyRegisteredFunctions();
    bool VerifyIatAndReadOnlyIntegrity();
    bool VerifyCodePageProtections();
    bool VerifyExternalApisClean();
    bool VerifyWs2ApisClean();
    bool VerifySystem32DiskIntegrity();
    bool VerifyPebIntegrityClean();
    bool VerifyWindowHookIntegrity();
    bool VerifyThreadHiddenAndClean(HANDLE hThread);
    bool VerifyAllProtectedThreads();
    bool VerifyDebuggerPresence();

    // Verify a single external API pointer resolves inside a clean PEB system image
    bool VerifyExternalApiClean(HMODULE expectedMod, const void* fnPtr, const char* dbgTag = nullptr);

    // Inspect raw x64 machine code for external detour / breakpoint signatures
    bool HasSuspiciousHookOpcodes(const uint8_t* code, size_t len, uintptr_t ownModStart, uintptr_t ownModEnd);

    // Fast inline step called inside EVERY protected function across the binary
#if defined(_MSC_VER)
#define AEGIS_NOINLINE __declspec(noinline)
#else
#define AEGIS_NOINLINE __attribute__((noinline, noclone))
#endif
    AEGIS_NOINLINE
    bool StepIncrementalIntegrity(uint32_t siteTag, const void* retAddr, bool requireInternalCaller);

    // 8. Auth Session Entanglement & Execution Token Gate
    void UpdateAuthSessionSeal(bool active, uint64_t sessionToken, uint64_t keyDigest, uint64_t codeBaseline);
    bool VerifyAuthCoherence(uint64_t sessionToken, uint64_t keyDigest, uint64_t codeBaseline);

    uint64_t GetMasterCodeHash();
    uint64_t GetTamperReasons();
    bool     IsLayoutCaptured();
    bool     IsSealed();
    bool     IsHealthy();
    void     ReportTamper(uint64_t reasonBits);

    // Cryptographic execution permit: requires BOTH Aegis full integrity AND valid Auth seal
    uint64_t EvaluateExecutionPermit(uint64_t siteSeed);
    uint64_t ExpectedExecutionPermit(uint64_t siteSeed);

    // Integrity-only permit (for pre-login / UI / watchdog paths that don't require login yet)
    uint64_t EvaluateIntegrityPermit(uint64_t siteSeed);
    uint64_t ExpectedIntegrityPermit(uint64_t siteSeed);

    // Query primary code range for return-address & WndProc verification
    bool GetPrimaryCodeRange(uintptr_t& outStart, uintptr_t& outEnd);
    bool GetCapturedPdata(uintptr_t& outPdataBase, size_t& outPdataSize);
    bool IsAddressInModuleCode(const void* addr);

    // Periodic rotation & background heavy integrity sweeps called from MainThread (never stalls hkPresent)
    void StepEpoch();
    bool StepBackgroundHeavySweeps();
    uint64_t GetEpochCounter();

} // namespace Aegis

// ============================================================================
// Distributed Inline Protection Macros (Unique per-callsite seeds)
// ============================================================================
#if defined(_MSC_VER)
#define AEGIS_RET_ADDR() _ReturnAddress()
#else
#define AEGIS_RET_ADDR() __builtin_return_address(0)
#endif

#define AEGIS_SITE_SEED(tag) \
    (static_cast<uint64_t>(BUILD_SEED) ^ (static_cast<uint64_t>(tag) * 0x9E3779B97F4A7C15ULL) ^ \
     (static_cast<uint64_t>(__LINE__) * 0xBF58476D1CE4E5B9ULL) ^ \
     (static_cast<uint64_t>(__COUNTER__) * 0x94D049BB133111EBULL))

#define AEGIS_GUARD_CALLBACK(tag) \
    Aegis::StepIncrementalIntegrity(static_cast<uint32_t>(tag ^ (__LINE__ * 0x45D9F3Bu)), AEGIS_RET_ADDR(), false)

#define AEGIS_GUARD_INTERNAL(tag) \
    Aegis::StepIncrementalIntegrity(static_cast<uint32_t>(tag ^ (__LINE__ * 0x45D9F3Bu)), AEGIS_RET_ADDR(), true)

#define AEGIS_REQUIRE_EXEC_PERMIT(tag) \
    ([&]() -> bool { \
        constexpr uint64_t _seed = AEGIS_SITE_SEED(tag); \
        if (!Aegis::StepIncrementalIntegrity(static_cast<uint32_t>(_seed), AEGIS_RET_ADDR(), true)) return false; \
        for (int _attempt = 0; _attempt < 8; ++_attempt) { \
            uint64_t _ep1 = Aegis::GetEpochCounter(); \
            uint64_t _got = Aegis::EvaluateExecutionPermit(_seed); \
            uint64_t _exp = Aegis::ExpectedExecutionPermit(_seed); \
            if ((_got != 0ULL) && (_got == _exp)) return true; \
            if (Aegis::GetEpochCounter() == _ep1) break; \
        } \
        return false; \
    }())

#define AEGIS_REQUIRE_EXEC_PERMIT_CALLBACK(tag) \
    ([&]() -> bool { \
        constexpr uint64_t _seed = AEGIS_SITE_SEED(tag); \
        if (!Aegis::StepIncrementalIntegrity(static_cast<uint32_t>(_seed), AEGIS_RET_ADDR(), false)) return false; \
        for (int _attempt = 0; _attempt < 8; ++_attempt) { \
            uint64_t _ep1 = Aegis::GetEpochCounter(); \
            uint64_t _got = Aegis::EvaluateExecutionPermit(_seed); \
            uint64_t _exp = Aegis::ExpectedExecutionPermit(_seed); \
            if ((_got != 0ULL) && (_got == _exp)) return true; \
            if (Aegis::GetEpochCounter() == _ep1) break; \
        } \
        return false; \
    }())

#define AEGIS_REQUIRE_INTEGRITY_PERMIT(tag) \
    ([&]() -> bool { \
        constexpr uint64_t _seed = AEGIS_SITE_SEED(tag); \
        if (!Aegis::StepIncrementalIntegrity(static_cast<uint32_t>(_seed), AEGIS_RET_ADDR(), false)) return false; \
        for (int _attempt = 0; _attempt < 8; ++_attempt) { \
            uint64_t _ep1 = Aegis::GetEpochCounter(); \
            uint64_t _got = Aegis::EvaluateIntegrityPermit(_seed); \
            uint64_t _exp = Aegis::ExpectedIntegrityPermit(_seed); \
            if ((_got != 0ULL) && (_got == _exp)) return true; \
            if (Aegis::GetEpochCounter() == _ep1) break; \
        } \
        return false; \
    }())
