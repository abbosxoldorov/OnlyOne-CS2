#pragma once
#include <windows.h>
#include <winternl.h>
#include <vector>
#include <string>
#include <cstdint>
#include <cstdlib>
#include <cctype>

class PatternScanner {
public:
    // Zero-IAT x64 PEB Module Lookup (avoids GetModuleHandleA hooks/imports)
    static HMODULE FindModulePEB(const char* moduleName) {
        if (!moduleName || !*moduleName) return nullptr;
#ifdef _WIN64
        PPEB pPEB = reinterpret_cast<PPEB>(__readgsqword(0x60));
#else
        PPEB pPEB = reinterpret_cast<PPEB>(__readfsdword(0x30));
#endif
        if (!pPEB || !pPEB->Ldr) return nullptr;
        PLIST_ENTRY head = &pPEB->Ldr->InMemoryOrderModuleList;
        PLIST_ENTRY cur  = head->Flink;
        while (cur && cur != head) {
            PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
            if (mod->FullDllName.Buffer && mod->DllBase) {
                const wchar_t* full = mod->FullDllName.Buffer;
                const wchar_t* baseName = full;
                for (const wchar_t* p = full; *p; ++p) {
                    if (*p == L'\\' || *p == L'/') baseName = p + 1;
                }
                const char* a = moduleName;
                const wchar_t* b = baseName;
                bool match = true;
                while (*a && *b) {
                    char ca = static_cast<char>(std::tolower(static_cast<unsigned char>(*a)));
                    char cb = static_cast<char>(std::tolower(static_cast<unsigned char>(*b & 0xFF)));
                    if (ca != cb) { match = false; break; }
                    ++a;
                    ++b;
                }
                if (match && *a == '\0' && *b == L'\0') {
                    return reinterpret_cast<HMODULE>(mod->DllBase);
                }
            }
            cur = cur->Flink;
        }
        return nullptr;
    }

    // Safe PE Section-Aware Pattern Scanner (scans only executable .text sections)
    static uintptr_t FindPattern(const char* moduleName, const char* signature) {
        HMODULE hMod = FindModulePEB(moduleName);
        if (!hMod) return 0;

        std::vector<int> pattern = ParseSignature(signature);
        if (pattern.empty()) return 0;
        const size_t patternSize = pattern.size();
        const int* patData = pattern.data();

        auto base = reinterpret_cast<uintptr_t>(hMod);
        auto dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
        auto nt   = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;

        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD s = 0; s < nt->FileHeader.NumberOfSections; ++s) {
            // Only scan executable, non-discardable code sections (.text)
            if (!(sec[s].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            if (sec[s].Characteristics & IMAGE_SCN_MEM_DISCARDABLE) continue;

            uintptr_t secStart = base + sec[s].VirtualAddress;
            size_t secSize     = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (secSize < patternSize) continue;

            uintptr_t secLimit = secStart + secSize;
            uintptr_t curPage  = secStart;
            while (curPage + patternSize <= secLimit) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(curPage), &mbi)) {
                    curPage += 4096;
                    continue;
                }
                uintptr_t regionEnd = std::min<uintptr_t>(reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize, secLimit);
                DWORD prot = mbi.Protect & 0xFFu;
                bool canRead = (mbi.State == MEM_COMMIT) && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && (prot != 0);
                if (canRead && curPage + patternSize <= regionEnd) {
                    uintptr_t scanEnd = regionEnd - patternSize;
                    for (uintptr_t i = curPage; i <= scanEnd; ++i) {
                        bool found = true;
                        const auto* bytes = reinterpret_cast<const uint8_t*>(i);
                        for (size_t j = 0; j < patternSize; ++j) {
                            if (patData[j] != -1 && bytes[j] != static_cast<uint8_t>(patData[j])) {
                                found = false;
                                break;
                            }
                        }
                        if (found) return i;
                    }
                }
                if (regionEnd <= curPage) break;
                curPage = regionEnd;
            }
        }
        return 0;
    }

    // Resolves a RIP-relative address safely using VirtualQuery readability validation
    static uintptr_t ResolveRIP(uintptr_t instructionAddress, uint32_t instructionOffset, uint32_t instructionSize) {
        if (!instructionAddress) return 0;
        MEMORY_BASIC_INFORMATION mbi{};
        uintptr_t dispAddr = instructionAddress + instructionOffset;
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(dispAddr), &mbi) ||
            mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            return 0;
        }
        if (dispAddr + sizeof(int32_t) > reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize) {
            return 0;
        }
        int32_t offset = *reinterpret_cast<const int32_t*>(dispAddr);
        return instructionAddress + instructionSize + offset;
    }

private:
    static std::vector<int> ParseSignature(const char* signature) {
        std::vector<int> pattern;
        const char* p = signature;
        while (*p) {
            if (*p == ' ') {
                p++;
                continue;
            }
            if (*p == '?') {
                pattern.push_back(-1);
                p++;
                if (*p == '?') p++;
            } else {
                pattern.push_back(strtol(p, nullptr, 16));
                p += 2;
            }
        }
        return pattern;
    }
};
