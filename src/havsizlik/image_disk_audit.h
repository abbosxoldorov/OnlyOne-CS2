#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include "../encrypt.h"
#include "../lazy_importer.h"
#include "execution_hooking/dxgi_memory_resolver.h"

// =============================================================================
// ImageDiskAudit: One-Shot Startup Read-Only Disk-vs-Memory Export Prologue Audit
//
// Compares the first 16 bytes of core CS2 module exports in live memory against
// the corresponding file offset inside the read-only PE binary on disk.
// Catches pre-existing inline hooks/breakpoints present BEFORE DLL init (which
// live-only baselines like CodeBaselineSeal would otherwise seal as "normal").
//
// Performance: runs ONCE at startup on MainThread (zero render-thread cost).
// =============================================================================

namespace ImageDiskAudit {

    inline constexpr size_t kPrologueBytes = 16u;

    inline std::atomic<bool>     g_audited{false};
    inline std::atomic<bool>     g_clean{true};
    inline std::atomic<uint32_t> g_verifiedCount{0u};
    inline std::atomic<uint32_t> g_mismatchCount{0u};

    // Converts an RVA inside a PE image to its raw file offset using section headers.
    inline bool RvaToFileOffset(const IMAGE_NT_HEADERS64* nt, DWORD rva, DWORD& outFileOff) {
        if (!nt) return false;
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        WORD numSec = nt->FileHeader.NumberOfSections;
        if (numSec > 64u) numSec = 64u;
        for (WORD i = 0; i < numSec; ++i) {
            DWORD va = sec[i].VirtualAddress;
            DWORD span = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
            if (rva >= va && rva < va + span) {
                DWORD delta = rva - va;
                if (delta + kPrologueBytes > sec[i].SizeOfRawData) return false;
                outFileOff = sec[i].PointerToRawData + delta;
                return true;
            }
        }
        return false;
    }

    // Audits one module export against its on-disk PE image.
    // Returns: +1 if verified clean, -1 if mismatch detected, 0 if skipped (module/file unavailable).
    inline int AuditModuleExport(const char* modName, uint32_t apiHash) {
        ExecutionHooking::DxgiMemoryResolver::ModuleRange mod{};
        if (!ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(modName, mod)) return 0;
        if (!mod.base || !mod.textStart || mod.textEnd <= mod.textStart + kPrologueBytes) return 0;

        HMODULE hMod = reinterpret_cast<HMODULE>(mod.base);
        void* fn = li::get_api(hMod, apiHash);
        if (!fn) return 0;

        uintptr_t fnAddr = reinterpret_cast<uintptr_t>(fn);
        if (fnAddr < mod.textStart || fnAddr + kPrologueBytes > mod.textEnd) return 0;
        if (!ExecutionHooking::DxgiMemoryResolver::IsReadable(fn, kPrologueBytes)) return 0;

        DWORD fnRva = static_cast<DWORD>(fnAddr - mod.base);

        // Read PE headers from loaded module to map RVA -> file offset
        IMAGE_DOS_HEADER dos{};
        if (!ExecutionHooking::DxgiMemoryResolver::SafeRead(mod.base, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
            return 0;
        }
        if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) return 0;

        uint8_t hdrBuf[0x1000]{};
        size_t hdrReadSz = std::min<size_t>(sizeof(hdrBuf), mod.imageSize);
        if (static_cast<size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > hdrReadSz) return 0;
        if (!ExecutionHooking::DxgiMemoryResolver::IsReadable(reinterpret_cast<const void*>(mod.base), hdrReadSz)) return 0;
        std::memcpy(hdrBuf, reinterpret_cast<const void*>(mod.base), hdrReadSz);

        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdrBuf + dos.e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return 0;
        }

        DWORD fileOff = 0;
        if (!RvaToFileOffset(nt, fnRva, fileOff)) return 0;

        wchar_t pathW[MAX_PATH * 2]{};
        DWORD pathLen = GetModuleFileNameW(hMod, pathW, static_cast<DWORD>(sizeof(pathW) / sizeof(wchar_t)));
        if (pathLen == 0 || pathLen >= (sizeof(pathW) / sizeof(wchar_t))) return 0;

        HANDLE hFile = CreateFileW(pathW, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return 0;

        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(fileOff);
        uint8_t diskBytes[kPrologueBytes]{};
        DWORD bytesRead = 0;
        bool readOk = (SetFilePointerEx(hFile, pos, nullptr, FILE_BEGIN) != FALSE) &&
                      (ReadFile(hFile, diskBytes, static_cast<DWORD>(kPrologueBytes), &bytesRead, nullptr) != FALSE) &&
                      (bytesRead == kPrologueBytes);
        CloseHandle(hFile);
        if (!readOk) return 0;

        uint8_t memBytes[kPrologueBytes]{};
        std::memcpy(memBytes, fn, kPrologueBytes);

        // Compare first 8 bytes (entry prologue; avoids false positives from RIP relocs deeper in function)
        if (std::memcmp(memBytes, diskBytes, 8u) != 0) {
            return -1;
        }
        return 1;
    }

    inline bool RunStartupAudit() {
        if (g_audited.load(std::memory_order_acquire)) {
            return g_clean.load(std::memory_order_acquire);
        }

        uint32_t ok = 0u;
        uint32_t bad = 0u;

        auto check = [&](const char* mod, uint32_t hash) {
            int r = AuditModuleExport(mod, hash);
            if (r > 0) ++ok;
            else if (r < 0) ++bad;
        };

        // Audit Valve CS2 engine DLLs only (skip dxgi.dll because Steam/NVIDIA/AMD overlays hook it before init)
        check(ENCRYPT("client.dll"),           li::hash("CreateInterface"));
        check(ENCRYPT("engine2.dll"),          li::hash("CreateInterface"));
        check(ENCRYPT("rendersystemdx11.dll"), li::hash("CreateInterface"));
        check(ENCRYPT("scenesystem.dll"),      li::hash("CreateInterface"));
        check(ENCRYPT("schemasystem.dll"),     li::hash("CreateInterface"));

        g_verifiedCount.store(ok, std::memory_order_release);
        g_mismatchCount.store(bad, std::memory_order_release);
        bool isClean = (bad == 0u);
        g_clean.store(isClean, std::memory_order_release);
        g_audited.store(true, std::memory_order_release);
        return isClean;
    }

    inline bool IsClean() {
        return g_clean.load(std::memory_order_acquire);
    }

    inline uint32_t GetVerifiedCount() {
        return g_verifiedCount.load(std::memory_order_acquire);
    }

} // namespace ImageDiskAudit
