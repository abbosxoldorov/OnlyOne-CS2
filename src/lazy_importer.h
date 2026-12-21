#pragma once
#include <windows.h>
#include <winternl.h>
#include <cstdint>

namespace li {
    // Compile-time FNV-1a hash (consteval guarantees zero plaintext string literals even under -O0)
    consteval uint32_t hash(const char* str) {
        uint32_t hash = 0x811c9dc5;
        while (*str) {
            hash ^= (uint8_t)*str++;
            hash *= 0x01000193;
        }
        return hash;
    }
    
    consteval uint32_t hash_w(const wchar_t* str) {
        uint32_t hash = 0x811c9dc5;
        while (*str) {
            wchar_t wc = *str++;
            char c = static_cast<char>((wc >= L'A' && wc <= L'Z') ? (wc + 32) : wc);
            hash ^= (uint8_t)c;
            hash *= 0x01000193;
        }
        return hash;
    }

    // Dynamic resolution at runtime using the hash
    inline HMODULE get_module(uint32_t modHash) {
#if defined(_WIN64)
        PPEB pPEB = (PPEB)__readgsqword(0x60);
#else
        PPEB pPEB = (PPEB)__readfsdword(0x30);
#endif
        PPEB_LDR_DATA pLdr = pPEB->Ldr;
        PLIST_ENTRY pListHead = &pLdr->InMemoryOrderModuleList;
        PLIST_ENTRY pEntry = pListHead->Flink;

        while (pEntry != pListHead) {
            PLDR_DATA_TABLE_ENTRY pModule = CONTAINING_RECORD(pEntry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
            if (pModule->FullDllName.Buffer) {
                wchar_t* p1 = pModule->FullDllName.Buffer;
                wchar_t* filename = p1;
                for (wchar_t* ptr = p1; *ptr; ++ptr) {
                    if (*ptr == L'\\' || *ptr == L'/') filename = ptr + 1;
                }
                
                uint32_t current_hash = 0x811c9dc5;
                while (*filename) {
                    char c = (char)towlower(*filename++);
                    current_hash ^= (uint8_t)c;
                    current_hash *= 0x01000193;
                }
                if (current_hash == modHash) {
                    return (HMODULE)pModule->DllBase;
                }
            }
            pEntry = pEntry->Flink;
        }
        return nullptr;
    }

    inline PVOID get_api(HMODULE hModule, uint32_t apiHash) {
        if (!hModule) return nullptr;
        PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)hModule;
        if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
        PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)((BYTE*)hModule + pDos->e_lfanew);
        if (pNt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
        
        IMAGE_DATA_DIRECTORY expDir = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!expDir.VirtualAddress || !expDir.Size) return nullptr;
        
        PIMAGE_EXPORT_DIRECTORY pExp = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)hModule + expDir.VirtualAddress);
        DWORD* pNames = (DWORD*)((BYTE*)hModule + pExp->AddressOfNames);
        DWORD* pFuncs = (DWORD*)((BYTE*)hModule + pExp->AddressOfFunctions);
        WORD* pOrds = (WORD*)((BYTE*)hModule + pExp->AddressOfNameOrdinals);
        
        for (DWORD j = 0; j < pExp->NumberOfNames; j++) {
            const char* name = (const char*)((BYTE*)hModule + pNames[j]);
            uint32_t current_hash = 0x811c9dc5;
            const char* p = name;
            while (*p) {
                current_hash ^= (uint8_t)*p++;
                current_hash *= 0x01000193;
            }
            if (current_hash == apiHash) {
                return (PVOID)((BYTE*)hModule + pFuncs[pOrds[j]]);
            }
        }
        return nullptr;
    }
}

// LI_FN uses hashes to completely hide string imports from IAT and string dumps
#define LI_MODULE(modName) li::get_module(li::hash_w(L##modName))
#define LI_API(modName, apiName) li::get_api(LI_MODULE(modName), li::hash(#apiName))
