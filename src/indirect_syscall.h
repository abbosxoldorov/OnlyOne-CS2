#pragma once
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <atomic>
#include <intrin.h>
#include "lazy_importer.h"
#include "havsizlik/crypto_core.h"

#ifndef BUILD_SEED
#define BUILD_SEED 0x4D9E3779u
#endif

namespace IndirectSyscall {

    struct ScObjectAttributes {
        ULONG  Length;
        HANDLE RootDirectory;
        PVOID  ObjectName;
        ULONG  Attributes;
        PVOID  SecurityDescriptor;
        PVOID  SecurityQualityOfService;
    };

    struct ScClientId {
        HANDLE UniqueProcess;
        HANDLE UniqueThread;
    };

    struct ScUnicodeString {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR  Buffer;
    };

    struct ScIoStatusBlock {
        union {
            LONG  Status;
            PVOID Pointer;
        };
        ULONG_PTR Information;
    };

    struct ScFileStandardInfo {
        LARGE_INTEGER AllocationSize;
        LARGE_INTEGER EndOfFile;
        ULONG         NumberOfLinks;
        BOOLEAN       DeletePending;
        BOOLEAN       Directory;
    };

    using pNtReadVirtualMemory        = LONG(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    using pNtWriteVirtualMemory       = LONG(NTAPI*)(HANDLE, PVOID, LPCVOID, SIZE_T, PSIZE_T);
    using pNtAllocateVirtualMemory    = LONG(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    using pNtFreeVirtualMemory        = LONG(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG);
    using pNtProtectVirtualMemory     = LONG(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
    using pNtQueryVirtualMemory       = LONG(NTAPI*)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
    using pNtSetInformationThread     = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
    using pNtQueryInformationThread   = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    using pNtQueryInformationProcess  = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    using pNtQuerySystemInformation   = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    using pNtGetContextThread         = LONG(NTAPI*)(HANDLE, PCONTEXT);
    using pNtSetContextThread         = LONG(NTAPI*)(HANDLE, PCONTEXT);
    using pNtOpenProcess              = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, PVOID);
    using pNtCreateThreadEx           = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
    using pNtOpenFile                 = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, PVOID, ULONG, ULONG);
    using pNtReadFile                 = LONG(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, PVOID, PVOID, ULONG, PLARGE_INTEGER, PULONG);
    using pNtQueryInformationFile     = LONG(NTAPI*)(HANDLE, PVOID, PVOID, ULONG, ULONG);
    using pNtClose                    = LONG(NTAPI*)(HANDLE);
    using pNtOpenSection              = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID);
    using pNtMapViewOfSection         = LONG(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    using pNtUnmapViewOfSection       = LONG(NTAPI*)(HANDLE, PVOID);

    inline constexpr int kSyscallCount = 21;
    inline constexpr size_t kStubStride = 32;
    inline constexpr size_t kMaxGadgets = 32;

    // consteval forces compile-time evaluation: zero NT API names ever appear in .rdata
    consteval uint64_t HashApi(const char* str) {
        uint64_t h = 0xCBF29CE484222325ULL;
        while (*str) {
            h ^= static_cast<uint64_t>(static_cast<unsigned char>(*str++));
            h *= 0x100000001B3ULL;
        }
        return h;
    }

    inline uint64_t HashApiRuntime(const char* str) {
        uint64_t h = 0xCBF29CE484222325ULL;
        while (*str) {
            h ^= static_cast<uint64_t>(static_cast<unsigned char>(*str++));
            h *= 0x100000001B3ULL;
        }
        return h;
    }

    inline uint64_t HashNtEquivalentFromZw(const char* zwName) {
        if (!zwName || zwName[0] != 'Z' || zwName[1] != 'w') return 0;
        uint64_t h = 0xCBF29CE484222325ULL;
        h ^= static_cast<uint64_t>('N');
        h *= 0x100000001B3ULL;
        h ^= static_cast<uint64_t>('t');
        h *= 0x100000001B3ULL;
        const char* p = zwName + 2;
        while (*p) {
            h ^= static_cast<uint64_t>(static_cast<unsigned char>(*p++));
            h *= 0x100000001B3ULL;
        }
        return h;
    }

    inline bool GetNtdllExecRange(HMODULE hNtdll, uintptr_t& outStart, uintptr_t& outEnd) {
        if (!hNtdll) return false;
        const auto* base = reinterpret_cast<const BYTE*>(hNtdll);
        const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const auto* nt   = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
                !(sec[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
                outStart = reinterpret_cast<uintptr_t>(base) + sec[i].VirtualAddress;
                size_t sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
                outEnd = outStart + sz;
                return sz > 16;
            }
        }
        return false;
    }

    inline const BYTE* ResolveExport(HMODULE hMod, uint64_t apiHash) {
        if (!hMod) return nullptr;
        const auto* base = reinterpret_cast<const BYTE*>(hMod);
        const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
        const auto* nt   = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dir.VirtualAddress || !dir.Size) return nullptr;

        const auto* exp   = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
        const auto* names = reinterpret_cast<const DWORD*>(base + exp->AddressOfNames);
        const auto* funcs = reinterpret_cast<const DWORD*>(base + exp->AddressOfFunctions);
        const auto* ords  = reinterpret_cast<const WORD*>(base + exp->AddressOfNameOrdinals);

        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            const char* name = reinterpret_cast<const char*>(base + names[i]);
            if (HashApiRuntime(name) == apiHash) {
                DWORD rva = funcs[ords[i]];
                if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) {
                    return nullptr; // forwarded export
                }
                return base + rva;
            }
        }
        return nullptr;
    }

    inline bool ExtractSsnFromStub(const BYTE* p, DWORD& outSsn) {
        // Standard x64 stub: mov r10, rcx (4C 8B D1) ; mov eax, imm32 (B8 lo hi 00 00)
        if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 &&
            p[3] == 0xB8 && p[6] == 0x00 && p[7] == 0x00) {
            outSsn = static_cast<DWORD>(p[4]) | (static_cast<DWORD>(p[5]) << 8);
            return true;
        }
        return false;
    }

    inline bool IsHookedStubBytePattern(const BYTE* p) {
        if (p[0] == 0xE9 || p[0] == 0xEB || p[0] == 0xCC || p[0] == 0xE8) return true;
        if (p[0] == 0xFF && p[1] == 0x25) return true;
        if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 &&
            (p[3] == 0xE9 || p[3] == 0xEB || p[3] == 0xCC || (p[3] == 0xFF && p[4] == 0x25))) {
            return true;
        }
        if (p[0] == 0x48 && p[1] == 0xB8) return true; // mov rax, imm64
        if (p[0] == 0x49 && (p[1] == 0xBA || p[1] == 0xBB)) return true; // mov r10/r11, imm64
        return false;
    }

    // Deterministic Zw* RVA-sorting fallback: exact SSN even if 100% of ntdll stubs are hooked
    inline bool ResolveAllSsnsViaZwSort(HMODULE hNtdll, const uint64_t* targetHashes, int count, DWORD* outSsns, bool* outOk) {
        if (!hNtdll || !targetHashes || !outSsns || !outOk || count <= 0) return false;
        const auto* base = reinterpret_cast<const BYTE*>(hNtdll);
        const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const auto* nt   = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        const auto& dir  = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dir.VirtualAddress || !dir.Size) return false;

        const auto* exp   = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
        const auto* names = reinterpret_cast<const DWORD*>(base + exp->AddressOfNames);
        const auto* funcs = reinterpret_cast<const DWORD*>(base + exp->AddressOfFunctions);
        const auto* ords  = reinterpret_cast<const WORD*>(base + exp->AddressOfNameOrdinals);

        struct ZwEntry {
            DWORD    rva;
            uint64_t ntHash;
        };
        constexpr size_t kMaxZw = 1024;
        ZwEntry entries[kMaxZw]{};
        size_t zwCount = 0;

        for (DWORD i = 0; i < exp->NumberOfNames && zwCount < kMaxZw; ++i) {
            const char* name = reinterpret_cast<const char*>(base + names[i]);
            if (name[0] == 'Z' && name[1] == 'w' && name[2] != '\0') {
                DWORD rva = funcs[ords[i]];
                if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) {
                    continue; // skip forwarded
                }
                entries[zwCount].rva    = rva;
                entries[zwCount].ntHash = HashNtEquivalentFromZw(name);
                ++zwCount;
            }
        }
        if (zwCount == 0) return false;

        // Insertion sort by RVA ascending
        for (size_t i = 1; i < zwCount; ++i) {
            ZwEntry key = entries[i];
            size_t j = i;
            while (j > 0 && entries[j - 1].rva > key.rva) {
                entries[j] = entries[j - 1];
                --j;
            }
            entries[j] = key;
        }

        bool anyMatched = false;
        for (int t = 0; t < count; ++t) {
            if (outOk[t]) continue;
            for (size_t ssn = 0; ssn < zwCount; ++ssn) {
                if (entries[ssn].ntHash == targetHashes[t]) {
                    outSsns[t] = static_cast<DWORD>(ssn);
                    outOk[t]   = true;
                    anyMatched = true;
                    break;
                }
            }
        }
        return anyMatched;
    }

    // Halo's Gate + Tartarus' Gate: resolves SSN even when ntdll stub is hooked at +0 or +3
    inline bool ResolveSsnHalosGate(const BYTE* fn, uintptr_t execStart, uintptr_t execEnd, DWORD& outSsn) {
        if (!fn) return false;
        uintptr_t addr = reinterpret_cast<uintptr_t>(fn);
        if (addr < execStart || addr + 8 > execEnd) return false;

        if (ExtractSsnFromStub(fn, outSsn)) return true;

        if (IsHookedStubBytePattern(fn)) {
            for (int idx = 1; idx <= 32; ++idx) {
                uintptr_t down = addr + static_cast<uintptr_t>(idx) * 32ULL;
                if (down + 8 <= execEnd) {
                    DWORD neighborSsn = 0;
                    if (ExtractSsnFromStub(reinterpret_cast<const BYTE*>(down), neighborSsn) &&
                        neighborSsn >= static_cast<DWORD>(idx)) {
                        outSsn = neighborSsn - static_cast<DWORD>(idx);
                        return true;
                    }
                }
                if (addr >= execStart + static_cast<uintptr_t>(idx) * 32ULL) {
                    uintptr_t up = addr - static_cast<uintptr_t>(idx) * 32ULL;
                    DWORD neighborSsn = 0;
                    if (ExtractSsnFromStub(reinterpret_cast<const BYTE*>(up), neighborSsn)) {
                        outSsn = neighborSsn + static_cast<DWORD>(idx);
                        return true;
                    }
                }
            }
        }
        return false;
    }

    inline size_t CollectSyscallRetGadgets(uintptr_t execStart, uintptr_t execEnd, uintptr_t* outGadgets, size_t maxCount) {
        if (!outGadgets || maxCount == 0 || execEnd <= execStart + 3) return 0;
        const auto* p = reinterpret_cast<const BYTE*>(execStart);
        size_t len = static_cast<size_t>(execEnd - execStart);
        size_t found = 0;
        // Skip first 4KB so we don't always pick the earliest export stub
        size_t startIdx = (len > 4096) ? 4096 : 0;
        for (size_t i = startIdx; i + 3 <= len && found < maxCount; ++i) {
            if (p[i] == 0x0F && p[i + 1] == 0x05 && p[i + 2] == 0xC3) {
                outGadgets[found++] = execStart + i;
                i += 15;
            }
        }
        if (found == 0) {
            for (size_t i = 0; i + 3 <= len && found < maxCount; ++i) {
                if (p[i] == 0x0F && p[i + 1] == 0x05 && p[i + 2] == 0xC3) {
                    outGadgets[found++] = execStart + i;
                }
            }
        }
        return found;
    }

    inline void WriteIndirectStub(BYTE* dst, DWORD ssn, uintptr_t gadgetAddr) {
        // 4C 8B D1              mov r10, rcx
        // B8 <ssn32>            mov eax, ssn
        // FF 25 00 00 00 00     jmp qword ptr [rip+0]
        // <gadgetAddr64>
        dst[0] = 0x4C; dst[1] = 0x8B; dst[2] = 0xD1;
        dst[3] = 0xB8;
        memcpy(dst + 4, &ssn, sizeof(DWORD));
        dst[8]  = 0xFF; dst[9]  = 0x25;
        dst[10] = 0x00; dst[11] = 0x00; dst[12] = 0x00; dst[13] = 0x00;
        memcpy(dst + 14, &gadgetAddr, sizeof(uintptr_t));
    }

    inline uint64_t HashRegion(const BYTE* p, size_t bytes, uint64_t k0, uint64_t k1) {
        return HavsizCrypto::SipHash24(p, bytes, k0, k1) | 1ULL;
    }

    struct State {
        uintptr_t         stubPageMask    = 0;
        uint64_t          sipK0           = 0;
        uint64_t          sipK1           = 0;
        uintptr_t         maskedPageBase  = 0;
        uintptr_t         maskedStubStart = 0;
        size_t            stubRegionBytes = 0;
        uint64_t          stubDigest      = 0;
        uint64_t          gadgetDigest    = 0;
        uintptr_t         maskedGadgets[kSyscallCount]{};
        uintptr_t         maskedStubPtrs[kSyscallCount]{};
        bool              allIndirectOk   = false;
        std::atomic<bool> initialized{false};
        std::atomic_flag  initLock = ATOMIC_FLAG_INIT;
    };

    inline uintptr_t PtrSalt(size_t idx, uintptr_t mask) {
        return mask ^ (static_cast<uintptr_t>(idx + 1u) * 0x9E3779B97F4A7C15ULL);
    }

    inline State& GetState() {
        static State s;
        if (s.initialized.load(std::memory_order_acquire)) {
            return s;
        }

        while (s.initLock.test_and_set(std::memory_order_acquire)) {
            _mm_pause();
        }

        if (!s.initialized.load(std::memory_order_relaxed)) {
            HMODULE hNtdll = LI_MODULE("ntdll.dll");
            uintptr_t execStart = 0, execEnd = 0;
            if (GetNtdllExecRange(hNtdll, execStart, execEnd)) {
                static constexpr uint64_t kHashes[kSyscallCount] = {
                    HashApi("NtReadVirtualMemory"),
                    HashApi("NtWriteVirtualMemory"),
                    HashApi("NtAllocateVirtualMemory"),
                    HashApi("NtFreeVirtualMemory"),
                    HashApi("NtProtectVirtualMemory"),
                    HashApi("NtQueryVirtualMemory"),
                    HashApi("NtSetInformationThread"),
                    HashApi("NtQueryInformationThread"),
                    HashApi("NtQueryInformationProcess"),
                    HashApi("NtQuerySystemInformation"),
                    HashApi("NtGetContextThread"),
                    HashApi("NtSetContextThread"),
                    HashApi("NtOpenProcess"),
                    HashApi("NtCreateThreadEx"),
                    HashApi("NtOpenFile"),
                    HashApi("NtReadFile"),
                    HashApi("NtQueryInformationFile"),
                    HashApi("NtClose"),
                    HashApi("NtOpenSection"),
                    HashApi("NtMapViewOfSection"),
                    HashApi("NtUnmapViewOfSection")
                };

                auto verifyBootstrapStubClean = [&](const BYTE* fn) -> bool {
                    if (!fn || reinterpret_cast<uintptr_t>(fn) < execStart ||
                        reinterpret_cast<uintptr_t>(fn) + 16 > execEnd) {
                        return false;
                    }
                    if (IsHookedStubBytePattern(fn)) return false;
                    DWORD directSsn = 0;
                    if (!ExtractSsnFromStub(fn, directSsn)) return false;
                    // Verify unhooked neighbor stubs above/below agree with directSsn (defeats silent SSN rewrite)
                    bool matchedNeighbor = false;
                    uintptr_t a = reinterpret_cast<uintptr_t>(fn);
                    for (int idx = 1; idx <= 8; ++idx) {
                        uintptr_t dn = a + static_cast<uintptr_t>(idx) * 32ULL;
                        if (dn + 8 <= execEnd) {
                            DWORD nSsn = 0;
                            if (ExtractSsnFromStub(reinterpret_cast<const BYTE*>(dn), nSsn)) {
                                if (nSsn != directSsn + static_cast<DWORD>(idx)) return false;
                                matchedNeighbor = true;
                                break;
                            }
                        }
                    }
                    for (int idx = 1; idx <= 8; ++idx) {
                        if (a >= execStart + static_cast<uintptr_t>(idx) * 32ULL) {
                            uintptr_t up = a - static_cast<uintptr_t>(idx) * 32ULL;
                            DWORD nSsn = 0;
                            if (ExtractSsnFromStub(reinterpret_cast<const BYTE*>(up), nSsn)) {
                                if (nSsn + static_cast<DWORD>(idx) != directSsn) return false;
                                matchedNeighbor = true;
                                break;
                            }
                        }
                    }
                    return matchedNeighbor;
                };

                const BYTE* exports[kSyscallCount] = {};
                DWORD ssns[kSyscallCount] = {};
                bool ssnOk[kSyscallCount] = {};
                int missingCount = 0;
                for (int i = 0; i < kSyscallCount; ++i) {
                    exports[i] = ResolveExport(hNtdll, kHashes[i]);
                    ssnOk[i]   = ResolveSsnHalosGate(exports[i], execStart, execEnd, ssns[i]);
                    if (!ssnOk[i]) ++missingCount;
                }
                if (missingCount > 0) {
                    ResolveAllSsnsViaZwSort(hNtdll, kHashes, kSyscallCount, ssns, ssnOk);
                }

                uintptr_t gadgets[kMaxGadgets] = {};
                size_t gadgetCount = CollectSyscallRetGadgets(execStart, execEnd, gadgets, kMaxGadgets);

                // Strictly verify bootstrap NtAllocateVirtualMemory & NtProtectVirtualMemory are unhooked & SSN-consistent
                bool bootClean = verifyBootstrapStubClean(exports[2]) && verifyBootstrapStubClean(exports[4]);
                auto rawAlloc   = bootClean ? reinterpret_cast<pNtAllocateVirtualMemory>(const_cast<BYTE*>(exports[2])) : nullptr;
                auto rawProtect = bootClean ? reinterpret_cast<pNtProtectVirtualMemory>(const_cast<BYTE*>(exports[4])) : nullptr;

                BYTE* page = nullptr;
                SIZE_T pageSz = 4096;
                if (gadgetCount > 0 && rawAlloc && rawProtect) {
                    PVOID allocAddr = nullptr;
                    if (rawAlloc(reinterpret_cast<HANDLE>(-1), &allocAddr, 0, &pageSz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == 0 && allocAddr) {
                        page = static_cast<BYTE*>(allocAddr);
                    }
                }

                if (page && gadgetCount > 0) {
                    uint64_t ent = __rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(page) ^ BUILD_SEED;
                    ent = HavsizCrypto::SplitMix64(ent) | 1ULL;
                    uint64_t k0 = HavsizCrypto::SplitMix64(ent ^ 0xA55A3C3C69691337ULL);
                    uint64_t k1 = HavsizCrypto::SplitMix64(ent ^ 0x5AA5C3C396967331ULL);

                    size_t baseSlot = static_cast<size_t>((ent >> 3) % 48u);
                    BYTE* stubStart = page + baseSlot * kStubStride;

                    // Fill surrounding slack with INT3 traps / RET sleds
                    memset(page, 0xCC, 4096);

                    uintptr_t chosenGadgets[kSyscallCount]{};
                    bool allOk = true;
                    for (int i = 0; i < kSyscallCount; ++i) {
                        if (ssnOk[i]) {
                            size_t gIdx = static_cast<size_t>((ent + static_cast<uint64_t>(i) * 7ULL) % gadgetCount);
                            BYTE* slot = stubStart + static_cast<size_t>(i) * kStubStride;
                            memset(slot, 0xCC, kStubStride);
                            WriteIndirectStub(slot, ssns[i], gadgets[gIdx]);
                            chosenGadgets[i] = gadgets[gIdx];
                        } else {
                            allOk = false;
                        }
                    }

                    PVOID protBase = page;
                    SIZE_T protSz  = 4096;
                    ULONG oldProt  = 0;
                    if (allOk && rawProtect(reinterpret_cast<HANDLE>(-1), &protBase, &protSz, PAGE_EXECUTE_READ, &oldProt) == 0) {
                        uintptr_t mask = static_cast<uintptr_t>(ent | 1ULL);
                        s.stubPageMask    = mask;
                        s.sipK0           = k0;
                        s.sipK1           = k1;
                        s.maskedPageBase  = reinterpret_cast<uintptr_t>(page) ^ mask;
                        s.maskedStubStart = reinterpret_cast<uintptr_t>(stubStart) ^ mask;
                        s.stubRegionBytes = static_cast<size_t>(kSyscallCount) * kStubStride;
                        s.stubDigest      = HashRegion(stubStart, s.stubRegionBytes, k0, k1);
                        s.gadgetDigest    = HashRegion(reinterpret_cast<const BYTE*>(chosenGadgets), sizeof(chosenGadgets), k0, k1);
                        s.allIndirectOk   = true;

                        for (int i = 0; i < kSyscallCount; ++i) {
                            BYTE* slot = stubStart + static_cast<size_t>(i) * kStubStride;
                            s.maskedStubPtrs[i] = reinterpret_cast<uintptr_t>(slot) ^ PtrSalt(static_cast<size_t>(i), mask);
                            s.maskedGadgets[i]  = chosenGadgets[i] ^ PtrSalt(static_cast<size_t>(i + 32), mask);
                        }
                    } else {
                        auto rawFree = reinterpret_cast<pNtFreeVirtualMemory>(const_cast<BYTE*>(exports[3]));
                        if (rawFree) {
                            PVOID fb = page;
                            SIZE_T fsz = 0;
                            rawFree(reinterpret_cast<HANDLE>(-1), &fb, &fsz, MEM_RELEASE);
                        }
                    }
                }
            }
            s.initialized.store(true, std::memory_order_release);
        }

        s.initLock.clear(std::memory_order_release);
        return s;
    }

    template<typename FnPtr>
    inline FnPtr GetSyscallFn(int idx) {
        State& s = GetState();
        if (!s.allIndirectOk || !s.stubPageMask || idx < 0 || idx >= kSyscallCount) return nullptr;
        uintptr_t raw = s.maskedStubPtrs[idx] ^ PtrSalt(static_cast<size_t>(idx), s.stubPageMask);
        return reinterpret_cast<FnPtr>(raw);
    }

    inline pNtReadVirtualMemory  GetNtRead()  { return GetSyscallFn<pNtReadVirtualMemory>(0); }
    inline pNtWriteVirtualMemory GetNtWrite() { return GetSyscallFn<pNtWriteVirtualMemory>(1); }

    inline PVOID AllocVirtualEx(HANDLE hProc, SIZE_T size, ULONG allocType, ULONG protect) {
        auto fn = GetSyscallFn<pNtAllocateVirtualMemory>(2);
        if (!fn || size == 0) return nullptr;
        PVOID base = nullptr;
        SIZE_T regionSize = size;
        LONG st = fn(hProc, &base, 0, &regionSize, allocType, protect);
        return (st == 0) ? base : nullptr;
    }

    inline PVOID AllocVirtual(SIZE_T size, ULONG protect = PAGE_READWRITE) {
        return AllocVirtualEx(reinterpret_cast<HANDLE>(-1), size, MEM_COMMIT | MEM_RESERVE, protect);
    }

    inline bool FreeVirtualEx(HANDLE hProc, PVOID addr) {
        auto fn = GetSyscallFn<pNtFreeVirtualMemory>(3);
        if (!fn || !addr) return false;
        PVOID base = addr;
        SIZE_T regionSize = 0;
        return fn(hProc, &base, &regionSize, MEM_RELEASE) == 0;
    }

    inline bool FreeVirtual(PVOID addr) {
        return FreeVirtualEx(reinterpret_cast<HANDLE>(-1), addr);
    }

    inline bool ProtectVirtualEx(HANDLE hProc, PVOID addr, SIZE_T size, ULONG newProt, ULONG* oldProtOut = nullptr) {
        auto fn = GetSyscallFn<pNtProtectVirtualMemory>(4);
        if (!fn || !addr || size == 0) return false;
        PVOID base = addr;
        SIZE_T regionSize = size;
        ULONG oldProt = 0;
        LONG st = fn(hProc, &base, &regionSize, newProt, &oldProt);
        if (oldProtOut) *oldProtOut = oldProt;
        return st == 0;
    }

    inline bool ProtectVirtual(PVOID addr, SIZE_T size, ULONG newProt, ULONG* oldProtOut = nullptr) {
        return ProtectVirtualEx(reinterpret_cast<HANDLE>(-1), addr, size, newProt, oldProtOut);
    }

    inline bool QueryVirtual(HANDLE hProc, LPCVOID addr, PMEMORY_BASIC_INFORMATION mbi) {
        auto fn = GetSyscallFn<pNtQueryVirtualMemory>(5);
        if (!fn || !mbi) return false;
        SIZE_T retLen = 0;
        return fn(hProc, const_cast<PVOID>(addr), 0, mbi, sizeof(*mbi), &retLen) == 0 && retLen >= sizeof(*mbi);
    }

    inline bool SetInfoThread(HANDLE hThread, ULONG infoClass, PVOID info, ULONG len) {
        auto fn = GetSyscallFn<pNtSetInformationThread>(6);
        if (!fn) return false;
        return fn(hThread, infoClass, info, len) == 0;
    }

    inline bool QueryInfoThread(HANDLE hThread, ULONG infoClass, PVOID info, ULONG len, PULONG retLen = nullptr) {
        auto fn = GetSyscallFn<pNtQueryInformationThread>(7);
        if (!fn) return false;
        return fn(hThread, infoClass, info, len, retLen) == 0;
    }

    inline LONG QueryInfoProcess(HANDLE hProc, ULONG infoClass, PVOID info, ULONG len, PULONG retLen = nullptr) {
        auto fn = GetSyscallFn<pNtQueryInformationProcess>(8);
        if (!fn) return -1;
        return fn(hProc, infoClass, info, len, retLen);
    }

    inline LONG QuerySystemInfo(ULONG infoClass, PVOID info, ULONG len, PULONG retLen = nullptr) {
        auto fn = GetSyscallFn<pNtQuerySystemInformation>(9);
        if (!fn) return -1;
        return fn(infoClass, info, len, retLen);
    }

    inline bool GetContextThread(HANDLE hThread, PCONTEXT ctx) {
        auto fn = GetSyscallFn<pNtGetContextThread>(10);
        if (!fn || !ctx) return false;
        return fn(hThread, ctx) == 0;
    }

    inline bool SetContextThread(HANDLE hThread, PCONTEXT ctx) {
        auto fn = GetSyscallFn<pNtSetContextThread>(11);
        if (!fn || !ctx) return false;
        return fn(hThread, ctx) == 0;
    }

    inline HANDLE OpenProcessByPid(DWORD pid, ACCESS_MASK access) {
        auto fn = GetSyscallFn<pNtOpenProcess>(12);
        if (!fn || pid == 0) return nullptr;
        ScObjectAttributes oa{};
        oa.Length = sizeof(oa);
        ScClientId cid{};
        cid.UniqueProcess = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(pid));
        cid.UniqueThread  = nullptr;
        HANDLE hProc = nullptr;
        LONG st = fn(&hProc, access, &oa, &cid);
        return (st == 0) ? hProc : nullptr;
    }

    inline HANDLE CreateThreadHidden(HANDLE hProc, PVOID startRoutine, PVOID arg, bool hidden = true) {
        auto fn = GetSyscallFn<pNtCreateThreadEx>(13);
        if (!fn || !startRoutine) return nullptr;
        HANDLE hThread = nullptr;
        ULONG flags = hidden ? 0x04u /* THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER */ : 0u;
        LONG st = fn(&hThread, THREAD_ALL_ACCESS, nullptr, hProc, startRoutine, arg, flags, 0, 0, 0, nullptr);
        return (st == 0) ? hThread : nullptr;
    }

    inline HANDLE OpenFileReadOnlyNt(const wchar_t* ntPath) {
        auto fn = GetSyscallFn<pNtOpenFile>(14);
        if (!fn || !ntPath || !*ntPath) return nullptr;
        size_t chars = 0;
        while (ntPath[chars] && chars < 512) ++chars;
        if (chars == 0 || chars >= 512) return nullptr;

        ScUnicodeString us{};
        us.Length        = static_cast<USHORT>(chars * sizeof(wchar_t));
        us.MaximumLength = static_cast<USHORT>((chars + 1) * sizeof(wchar_t));
        us.Buffer        = const_cast<PWSTR>(ntPath);

        ScObjectAttributes oa{};
        oa.Length     = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = 0x40u; // OBJ_CASE_INSENSITIVE

        ScIoStatusBlock iosb{};
        HANDLE hFile = nullptr;
        // FILE_READ_DATA | SYNCHRONIZE (0x00100001), FILE_SHARE_READ|WRITE|DELETE (7), FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE (0x60)
        LONG st = fn(&hFile, 0x00100001u, &oa, &iosb, 0x7u, 0x60u);
        return (st == 0) ? hFile : nullptr;
    }

    inline bool GetFileSizeNt(HANDLE hFile, uint64_t& outSize) {
        auto fn = GetSyscallFn<pNtQueryInformationFile>(16);
        if (!fn || !hFile) return false;
        ScIoStatusBlock iosb{};
        ScFileStandardInfo info{};
        if (fn(hFile, &iosb, &info, sizeof(info), 5u /* FileStandardInformation */) != 0) {
            return false;
        }
        if (info.Directory || info.EndOfFile.QuadPart <= 0) return false;
        outSize = static_cast<uint64_t>(info.EndOfFile.QuadPart);
        return true;
    }

    inline bool ReadFileChunkNt(HANDLE hFile, void* dst, ULONG bytesToRead, uint64_t byteOffset, ULONG& outRead) {
        auto fn = GetSyscallFn<pNtReadFile>(15);
        if (!fn || !hFile || !dst || bytesToRead == 0) return false;
        ScIoStatusBlock iosb{};
        LARGE_INTEGER off{};
        off.QuadPart = static_cast<LONGLONG>(byteOffset);
        LONG st = fn(hFile, nullptr, nullptr, nullptr, &iosb, dst, bytesToRead, &off, nullptr);
        if (st != 0) return false;
        outRead = static_cast<ULONG>(iosb.Information);
        return true;
    }

    inline bool CloseHandleNt(HANDLE hObj) {
        auto fn = GetSyscallFn<pNtClose>(17);
        if (!fn || !hObj) return false;
        return fn(hObj) == 0;
    }

    inline HANDLE OpenSectionReadNt(const wchar_t* objPath) {
        auto fn = GetSyscallFn<pNtOpenSection>(18);
        if (!fn || !objPath || !*objPath) return nullptr;
        size_t chars = 0;
        while (objPath[chars] && chars < 260) ++chars;
        if (chars == 0 || chars >= 260) return nullptr;

        ScUnicodeString us{};
        us.Length        = static_cast<USHORT>(chars * sizeof(wchar_t));
        us.MaximumLength = static_cast<USHORT>((chars + 1) * sizeof(wchar_t));
        us.Buffer        = const_cast<PWSTR>(objPath);

        ScObjectAttributes oa{};
        oa.Length     = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = 0x40u; // OBJ_CASE_INSENSITIVE

        HANDLE hSec = nullptr;
        LONG st = fn(&hSec, SECTION_MAP_READ | SECTION_QUERY, &oa);
        return (st == 0) ? hSec : nullptr;
    }

    inline PVOID MapSectionReadOnlyNt(HANDLE hSec, SIZE_T& ioViewSize) {
        auto fn = GetSyscallFn<pNtMapViewOfSection>(19);
        if (!fn || !hSec) return nullptr;
        PVOID base = nullptr;
        LONG st = fn(hSec, reinterpret_cast<HANDLE>(-1), &base, 0, 0, nullptr, &ioViewSize, 2u /* ViewUnmap */, 0, PAGE_READONLY);
        return (st >= 0) ? base : nullptr;
    }

    inline bool UnmapSectionNt(PVOID base) {
        auto fn = GetSyscallFn<pNtUnmapViewOfSection>(20);
        if (!fn || !base) return false;
        return fn(reinterpret_cast<HANDLE>(-1), base) == 0;
    }

    // Strictly fail-closed integrity check: verifies stub page protection, SipHash digest, and ntdll gadgets
    inline bool VerifyStubIntegrity() {
        State& s = GetState();
        if (!s.initialized.load(std::memory_order_acquire) ||
            !s.allIndirectOk || !s.stubPageMask || !s.maskedPageBase ||
            !s.maskedStubStart || !s.stubRegionBytes || !s.stubDigest) {
            return false;
        }
        const BYTE* pageBase  = reinterpret_cast<const BYTE*>(s.maskedPageBase ^ s.stubPageMask);
        const BYTE* stubStart = reinterpret_cast<const BYTE*>(s.maskedStubStart ^ s.stubPageMask);

        MEMORY_BASIC_INFORMATION mbi{};
        if (!QueryVirtual(reinterpret_cast<HANDLE>(-1), pageBase, &mbi)) return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        if ((mbi.Protect & 0xFFu) != PAGE_EXECUTE_READ) return false;

        if (HashRegion(stubStart, s.stubRegionBytes, s.sipK0, s.sipK1) != s.stubDigest) {
            return false;
        }

        uintptr_t ntStart = 0, ntEnd = 0;
        if (!GetNtdllExecRange(LI_MODULE("ntdll.dll"), ntStart, ntEnd)) return false;

        // Verify all 21 ntdll syscall;ret gadgets still reside inside ntdll .text and intact
        uintptr_t chosenGadgets[kSyscallCount]{};
        for (int i = 0; i < kSyscallCount; ++i) {
            uintptr_t gAddr = s.maskedGadgets[i] ^ PtrSalt(static_cast<size_t>(i + 32), s.stubPageMask);
            chosenGadgets[i] = gAddr;
            if (gAddr < ntStart || gAddr + 3 > ntEnd) {
                return false;
            }
            const BYTE* gp = reinterpret_cast<const BYTE*>(gAddr);
            if (!gp || gp[0] != 0x0F || gp[1] != 0x05 || gp[2] != 0xC3) {
                return false;
            }
        }
        if (HashRegion(reinterpret_cast<const BYTE*>(chosenGadgets), sizeof(chosenGadgets), s.sipK0, s.sipK1) != s.gadgetDigest) {
            return false;
        }
        return true;
    }

    inline uint64_t GetStubDigest() {
        State& s = GetState();
        return s.allIndirectOk ? s.stubDigest : 0ULL;
    }

} // namespace IndirectSyscall
