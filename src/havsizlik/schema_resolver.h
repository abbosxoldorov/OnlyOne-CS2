#pragma once
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <atomic>
#include "../encrypt.h"
#include "../indirect_syscall.h"
#include "../scanner.h"

// =============================================================================
// SchemaResolver: Live Source 2 schemasystem.dll Runtime Offset Engine
//
// Reads field offsets directly from CS2's live SchemaSystem_001 reflection
// tables in RAM (zero hardcoded offsets required; keeps offsets.h as fallback).
//
// Verified provenance (CS2 1.42.0.1, schemasystem.dll):
//   - PE TimeDateStamp : 0x6B04A815, SizeOfImage : 0x0007F000
//   - Interface        : CreateInterface("SchemaSystem_001", nullptr)
//   - CSchemaSystem::FindTypeScopeForModule   : VTable[13] (RVA 0x00011350)
//   - CSchemaSystemTypeScope::FindDeclaredClass: VTable[2] (RVA 0x000162B0)
//   - SchemaClassInfoData_t:
//       +0x08 : const char* m_pszName
//       +0x24 : uint16_t    m_nFieldCount
//       +0x29 : uint8_t     m_nBaseClassCount
//       +0x30 : SchemaClassFieldData_t*    m_pFields     (stride 0x20)
//       +0x38 : SchemaBaseClassInfoData_t* m_pBaseClasses(stride 0x10, +0x08 = classInfo*)
//   - SchemaClassFieldData_t (stride 0x20):
//       +0x00 : const char* m_pszName
//       +0x10 : int32_t     m_nSingleInheritanceOffset
// =============================================================================

namespace SchemaResolver {

    inline constexpr size_t kFindTypeScopeVTableIdx    = 13;
    inline constexpr size_t kFindDeclaredClassVTableIdx = 2;

    inline constexpr size_t kOffClassName        = 0x08;
    inline constexpr size_t kOffClassFieldCount  = 0x24;
    inline constexpr size_t kOffClassBaseCount   = 0x29;
    inline constexpr size_t kOffClassFieldsPtr   = 0x30;
    inline constexpr size_t kOffClassBasesPtr    = 0x38;

    inline constexpr size_t kFieldEntryStride    = 0x20;
    inline constexpr size_t kOffFieldName        = 0x00;
    inline constexpr size_t kOffFieldOffset      = 0x10;

    inline constexpr size_t kBaseEntryStride     = 0x10;
    inline constexpr size_t kOffBaseClassPtr     = 0x08;

    inline std::atomic<void*>    g_clientTypeScope{nullptr};
    inline std::atomic<uint32_t> g_resolvedFieldCount{0};

    inline bool IsReadable(const void* ptr, size_t bytes) {
        uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
        if (addr < 0x10000ULL || bytes == 0 || addr + bytes < addr) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), ptr, &mbi)) return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        if ((mbi.Protect & 0xFFu) == 0) return false;
        uintptr_t end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        return (addr + bytes <= end);
    }

    template<typename T>
    inline bool SafeRead(uintptr_t addr, T& out) {
        if (!IsReadable(reinterpret_cast<const void*>(addr), sizeof(T))) return false;
        std::memcpy(&out, reinterpret_cast<const void*>(addr), sizeof(T));
        return true;
    }

    inline bool SafeStrEq(uintptr_t strPtr, const char* target) {
        if (!target || strPtr < 0x10000ULL) return false;
        size_t len = std::strlen(target);
        if (len == 0 || len > 128) return false;
        if (!IsReadable(reinterpret_cast<const void*>(strPtr), len + 1)) return false;
        return std::memcmp(reinterpret_cast<const void*>(strPtr), target, len + 1) == 0;
    }

    inline void* ResolveExportNoIat(HMODULE hMod, const char* exportName) {
        if (!hMod || !exportName) return nullptr;
        const auto* base = reinterpret_cast<const uint8_t*>(hMod);
        const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (!IsReadable(dos, sizeof(IMAGE_DOS_HEADER)) || dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (!IsReadable(nt, sizeof(IMAGE_NT_HEADERS)) || nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dir.VirtualAddress || !dir.Size) return nullptr;

        const auto* exp   = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
        const auto* names = reinterpret_cast<const DWORD*>(base + exp->AddressOfNames);
        const auto* funcs = reinterpret_cast<const DWORD*>(base + exp->AddressOfFunctions);
        const auto* ords  = reinterpret_cast<const WORD*>(base + exp->AddressOfNameOrdinals);
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            const char* nm = reinterpret_cast<const char*>(base + names[i]);
            if (std::strcmp(nm, exportName) == 0) {
                DWORD rva = funcs[ords[i]];
                if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) return nullptr;
                return const_cast<uint8_t*>(base + rva);
            }
        }
        return nullptr;
    }

    inline bool Initialize() {
        if (g_clientTypeScope.load(std::memory_order_acquire) != nullptr) return true;

        HMODULE hSchema = PatternScanner::FindModulePEB(ENCRYPT("schemasystem.dll"));
        if (!hSchema) return false;

        using CreateInterfaceFn = void*(__cdecl*)(const char*, int*);
        auto fnCI = reinterpret_cast<CreateInterfaceFn>(ResolveExportNoIat(hSchema, ENCRYPT("CreateInterface")));
        if (!fnCI) return false;

        int retCode = 0;
        void* pSchemaSys = fnCI(ENCRYPT("SchemaSystem_001"), &retCode);
        if (!pSchemaSys || !IsReadable(pSchemaSys, sizeof(void*))) return false;

        void** vtbl = nullptr;
        if (!SafeRead(reinterpret_cast<uintptr_t>(pSchemaSys), vtbl) ||
            !IsReadable(vtbl, (kFindTypeScopeVTableIdx + 1) * sizeof(void*))) {
            return false;
        }

        using FindScopeFn = void*(__fastcall*)(void*, const char*, void*);
        auto fnFindScope = reinterpret_cast<FindScopeFn>(vtbl[kFindTypeScopeVTableIdx]);
        if (!fnFindScope) return false;

        void* scope = fnFindScope(pSchemaSys, ENCRYPT("client.dll"), nullptr);
        if (!scope || !IsReadable(scope, sizeof(void*))) return false;

        g_clientTypeScope.store(scope, std::memory_order_release);
        return true;
    }

    inline bool SearchClassInfoRecursive(uintptr_t classInfo, const char* fieldName, uintptr_t& outOffset, int depth) {
        if (depth > 8 || classInfo < 0x10000ULL || !IsReadable(reinterpret_cast<const void*>(classInfo), 0x48)) {
            return false;
        }

        uint16_t fieldCount = 0;
        uintptr_t fieldsPtr = 0;
        if (SafeRead(classInfo + kOffClassFieldCount, fieldCount) &&
            SafeRead(classInfo + kOffClassFieldsPtr, fieldsPtr) &&
            fieldCount > 0 && fieldCount <= 2048u && fieldsPtr >= 0x10000ULL) {
            for (uint16_t i = 0; i < fieldCount; ++i) {
                uintptr_t entry = fieldsPtr + static_cast<uintptr_t>(i) * kFieldEntryStride;
                uintptr_t nmPtr = 0;
                int32_t   fOff  = 0;
                if (!SafeRead(entry + kOffFieldName, nmPtr)) break;
                if (SafeStrEq(nmPtr, fieldName)) {
                    if (SafeRead(entry + kOffFieldOffset, fOff) && fOff >= 0 && fOff < 0x20000) {
                        outOffset = static_cast<uintptr_t>(fOff);
                        return true;
                    }
                }
            }
        }

        uint8_t baseCount = 0;
        uintptr_t basesPtr = 0;
        if (SafeRead(classInfo + kOffClassBaseCount, baseCount) &&
            SafeRead(classInfo + kOffClassBasesPtr, basesPtr) &&
            baseCount > 0 && baseCount <= 8u && basesPtr >= 0x10000ULL) {
            for (uint8_t b = 0; b < baseCount; ++b) {
                uintptr_t baseInfo = 0;
                if (SafeRead(basesPtr + static_cast<uintptr_t>(b) * kBaseEntryStride + kOffBaseClassPtr, baseInfo)) {
                    if (SearchClassInfoRecursive(baseInfo, fieldName, outOffset, depth + 1)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    // Resolves a client.dll Source 2 schema field offset dynamically (e.g. "C_BaseEntity", "m_iHealth")
    inline bool ResolveClientField(const char* className, const char* fieldName, uintptr_t& outOffset) {
        outOffset = 0;
        if (!className || !fieldName) return false;
        void* scope = g_clientTypeScope.load(std::memory_order_acquire);
        if (!scope && !Initialize()) return false;
        scope = g_clientTypeScope.load(std::memory_order_acquire);
        if (!scope || !IsReadable(scope, sizeof(void*))) return false;

        void** vtbl = nullptr;
        if (!SafeRead(reinterpret_cast<uintptr_t>(scope), vtbl) ||
            !IsReadable(vtbl, (kFindDeclaredClassVTableIdx + 1) * sizeof(void*))) {
            return false;
        }

        using FindClassFn = void*(__fastcall*)(void*, void**, const char*);
        auto fnFindClass = reinterpret_cast<FindClassFn>(vtbl[kFindDeclaredClassVTableIdx]);
        if (!fnFindClass) return false;

        void* classInfo = nullptr;
        fnFindClass(scope, &classInfo, className);
        if (!classInfo) return false;

        if (SearchClassInfoRecursive(reinterpret_cast<uintptr_t>(classInfo), fieldName, outOffset, 0)) {
            g_resolvedFieldCount.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        return false;
    }

    inline uint32_t GetResolvedFieldCount() {
        return g_resolvedFieldCount.load(std::memory_order_relaxed);
    }

} // namespace SchemaResolver
