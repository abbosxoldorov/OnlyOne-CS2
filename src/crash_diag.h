#pragma once
#include <windows.h>
#include <atomic>
#include <cstdio>
#include <cstdint>

namespace CrashDiag {
#ifdef OO_ENABLE_CRASH_DIAG
    inline std::atomic<int>       g_step{0};
    inline std::atomic<uintptr_t> g_dllBase{0};
    inline std::atomic<bool>      g_logged{false};
    inline PVOID                  g_vehHandle = nullptr;

    inline void SetStep(int step) {
        g_step.store(step, std::memory_order_release);
    }

    inline void WriteCrashReport(DWORD code, uintptr_t rip, uintptr_t faultAddr) {
        if (g_logged.exchange(true, std::memory_order_acq_rel)) return;

        char tmpDir[MAX_PATH] = {};
        DWORD len = GetTempPathA(MAX_PATH, tmpDir);
        char path[MAX_PATH] = {};
        if (len > 0 && len < MAX_PATH - 32) {
            snprintf(path, sizeof(path), "%soo_crash.txt", tmpDir);
        } else {
            snprintf(path, sizeof(path), "oo_crash.txt");
        }

        uintptr_t base = g_dllBase.load(std::memory_order_acquire);
        uintptr_t rva  = (base && rip >= base) ? (rip - base) : 0;

        char modName[MAX_PATH] = "UNBACKED_OR_DLL";
        uintptr_t modRva = 0;
        HMODULE hMod = nullptr;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCSTR>(rip), &hMod) && hMod) {
            GetModuleFileNameA(hMod, modName, MAX_PATH);
            modRva = rip - reinterpret_cast<uintptr_t>(hMod);
        }

        char buf[1024] = {};
        int n = snprintf(buf, sizeof(buf),
            "step=%d\r\n"
            "code=0x%08lX\r\n"
            "rip=0x%016llX\r\n"
            "dllBase=0x%016llX\r\n"
            "dllRva=0x%llX\r\n"
            "mod=%s\r\n"
            "modRva=0x%llX\r\n"
            "faultAddr=0x%016llX\r\n",
            g_step.load(std::memory_order_acquire),
            static_cast<unsigned long>(code),
            static_cast<unsigned long long>(rip),
            static_cast<unsigned long long>(base),
            static_cast<unsigned long long>(rva),
            modName,
            static_cast<unsigned long long>(modRva),
            static_cast<unsigned long long>(faultAddr));

        HANDLE hFile = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE && n > 0) {
            DWORD written = 0;
            WriteFile(hFile, buf, static_cast<DWORD>(n), &written, nullptr);
            CloseHandle(hFile);
        }
    }

    inline LONG CALLBACK VehHandler(EXCEPTION_POINTERS* ep) {
        if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        bool isFatal =
            code == EXCEPTION_ACCESS_VIOLATION ||
            code == EXCEPTION_IN_PAGE_ERROR ||
            code == EXCEPTION_ILLEGAL_INSTRUCTION ||
            code == EXCEPTION_PRIV_INSTRUCTION ||
            code == EXCEPTION_INT_DIVIDE_BY_ZERO ||
            code == EXCEPTION_STACK_OVERFLOW ||
            code == 0xC0000409UL ||
            code == 0xE06D7363UL ||
            code == 0x20474343UL;

        if (isFatal) {
            uintptr_t rip = 0;
#ifdef _WIN64
            if (ep->ContextRecord) rip = static_cast<uintptr_t>(ep->ContextRecord->Rip);
#endif
            if (!rip) rip = reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
            uintptr_t faultAddr = (ep->ExceptionRecord->NumberParameters >= 2)
                ? static_cast<uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1])
                : 0;
            WriteCrashReport(code, rip, faultAddr);
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    inline void Install(HMODULE hMod) {
        g_dllBase.store(reinterpret_cast<uintptr_t>(hMod), std::memory_order_release);
        if (!g_vehHandle) {
            g_vehHandle = AddVectoredExceptionHandler(1, VehHandler);
        }
    }

    inline void Remove() {
        if (g_vehHandle) {
            RemoveVectoredExceptionHandler(g_vehHandle);
            g_vehHandle = nullptr;
        }
    }
#else
    inline void SetStep(int) {}
    inline void Install(HMODULE) {}
    inline void Remove() {}
#endif
}
