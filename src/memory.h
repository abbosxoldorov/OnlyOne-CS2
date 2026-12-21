#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include <cmath>
#include "encrypt.h"
#include "offsets.h"
#include "indirect_syscall.h"
#include "lazy_importer.h"
#include "havsizlik/memory_fast_guard.h"

#ifndef NT_SUCCESS
typedef LONG NTSTATUS;
#endif

struct Vector3 {
    float x, y, z;
    Vector3 operator+(const Vector3& o) const { return {x + o.x, y + o.y, z + o.z}; }
    Vector3 operator-(const Vector3& o) const { return {x - o.x, y - o.y, z - o.z}; }
    Vector3 operator*(float s) const { return {x * s, y * s, z * s}; }
    float Length() const { return std::sqrt(x*x + y*y + z*z); }
};

struct Vector2 {
    float x, y;
};

// ============================================================
// Internal Memory Class - Safe x64 NtRead/NtWrite Access
// ============================================================

class Memory {
public:
    uintptr_t clientBase = 0;
    uintptr_t clientSize = 0;

    bool Attach(const wchar_t* processName) {
        (void)processName;
        HMODULE hClient = LI_MODULE("client.dll");
        if (hClient) {
            clientBase = (uintptr_t)hClient;
            auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(clientBase);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(clientBase + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.SizeOfImage > 0) {
                    clientSize = static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage);
                }
            }
            if (clientSize == 0) clientSize = 0x3000000ULL;
            MemoryFastGuard::WarmModule(clientBase, static_cast<size_t>(clientSize));
            return true;
        }
        return false;
    }

    void Detach() {
        MemoryFastGuard::Reset();
        clientBase = 0;
        clientSize = 0;
    }

    bool IsValid() const {
        return clientBase != 0;
    }

    bool IsValidAddress(uintptr_t address) const {
        return address > 0x10000ULL && address < 0x00007FFFFFFFFFFFULL;
    }

    bool IsValidClientPtr(uintptr_t address, size_t bytes = sizeof(uintptr_t), bool requireWrite = false) const {
        if (!clientBase || !clientSize || !IsValidAddress(address) || bytes == 0) return false;
        if (address < clientBase || address + bytes > clientBase + clientSize) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(address), &mbi)) {
            return false;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        if (requireWrite && !(mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
            return false;
        }
        uintptr_t regEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        return (address + bytes <= regEnd);
    }

    // x64 Windows ABI: 4th & 5th parameters are SIZE_T and PSIZE_T (8 bytes), NOT ULONG/PULONG (4 bytes)
    typedef NTSTATUS (NTAPI *pNtReadVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *pNtWriteVirtualMemory)(HANDLE, PVOID, LPCVOID, SIZE_T, PSIZE_T);

    static pNtReadVirtualMemory GetNtRead() {
        return IndirectSyscall::GetNtRead();
    }

    static pNtWriteVirtualMemory GetNtWrite() {
        return IndirectSyscall::GetNtWrite();
    }

    template<typename T>
    T Read(uintptr_t address) const {
        if (!IsValidAddress(address)) return T{};

        T result{};
        if (MemoryFastGuard::TryReadCachedImage(address, &result, sizeof(T))) {
            return result;
        }
        pNtReadVirtualMemory NtRead = GetNtRead();
        if (NtRead) {
            SIZE_T bytesRead = 0;
            if (NtRead((HANDLE)-1, (PVOID)address, &result, sizeof(T), &bytesRead) == 0 && bytesRead == sizeof(T)) {
                return result;
            }
        }
        return T{};
    }

    bool ReadRaw(uintptr_t address, void* buffer, size_t size) const {
        if (!IsValidAddress(address) || !buffer || size == 0) return false;

        if (MemoryFastGuard::TryReadCachedImage(address, buffer, size)) {
            return true;
        }
        pNtReadVirtualMemory NtReadRaw = GetNtRead();
        if (NtReadRaw) {
            SIZE_T bytesRead = 0;
            if (NtReadRaw((HANDLE)-1, (PVOID)address, buffer, (SIZE_T)size, &bytesRead) == 0 && bytesRead == size) {
                return true;
            }
        }
        return false;
    }

    template<typename T>
    bool Write(uintptr_t address, const T& value) const {
        if (!IsValidAddress(address)) return false;

        pNtWriteVirtualMemory NtWrite = GetNtWrite();
        if (NtWrite) {
            SIZE_T bytesWritten = 0;
            if (NtWrite((HANDLE)-1, (PVOID)address, &value, sizeof(T), &bytesWritten) == 0 && bytesWritten == sizeof(T)) {
                return true;
            }
        }
        return false;
    }

    std::string ReadString(uintptr_t address, size_t maxLength = 128) const {
        if (!IsValidAddress(address)) return "";
        char buffer[256] = {0};
        size_t readSize = (maxLength > 255) ? 255 : maxLength;
        if (!ReadRaw(address, buffer, readSize)) return "";
        buffer[readSize] = '\0';
        return std::string(buffer);
    }
};
