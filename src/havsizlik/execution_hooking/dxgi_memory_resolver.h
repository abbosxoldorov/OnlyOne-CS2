#pragma once
#include <windows.h>
#include <dxgi.h>
#include <cstdint>
#include <cstring>
#include <algorithm>
#include "../../encrypt.h"
#include "../../indirect_syscall.h"
#include "../../scanner.h"

// =============================================================================
// DxgiMemoryResolver: Zero-Inline CS2 Live IDXGISwapChain* Resolver
//
// Reads the live IDXGISwapChain* directly from CS2's rendersystemdx11.dll
// memory without creating a dummy D3D11 device or patching dxgi.dll .text.
//
// Verified provenance (CS2 1.42.0.1, rendersystemdx11.dll):
//   - PE TimeDateStamp : 0x6B04A81B
//   - PE SizeOfImage   : 0x004B4000
//   - g_RenderDeviceDx11 static singleton : .data RVA 0x00495980
//       (VTable at +0x00 == .?AVCRenderDeviceDx11@@ RVA 0x003F4138)
//   - CRenderDeviceDx11 swapchain pool    :
//       +0x6D4 (uint32_t, masked 0x7FFFFFFF) count / high-water
//       +0x6D8 (void**)                      entry array, stride 0x10,
//                                            entry[0] = CSwapChainDx11*
//   - CSwapChainDx11 -> IDXGISwapChain*   : +0x170
//
// 3-Layer Resilience:
//   Layer 1: 1-match wildcarded AOB + RIP-resolve for g_RenderDeviceDx11 &
//            dynamic extraction of array/member offsets from .text.
//   Layer 2: MSVC RTTI CompleteObjectLocator scan for CRenderDeviceDx11
//            VTable -> .data singleton lookup (zero hardcoded RVAs).
//   Layer 3: Bounded COM VTable auto-probe on CSwapChainDx11 [0x00..0x280]
//            verified against dxgi.dll executable code range.
// =============================================================================

namespace ExecutionHooking {
namespace DxgiMemoryResolver {

    struct ModuleRange {
        uintptr_t base      = 0;
        size_t    imageSize = 0;
        uintptr_t textStart = 0;
        uintptr_t textEnd   = 0;
        uintptr_t rdataStart = 0;
        uintptr_t rdataEnd   = 0;
        uintptr_t dataStart = 0;
        uintptr_t dataEnd   = 0;
        uint32_t  timeStamp = 0;
    };

    struct ResolveInfo {
        IDXGISwapChain* swapChain          = nullptr;
        uintptr_t       renderDeviceAddr   = 0;
        uintptr_t       swapChainWrapper   = 0;
        uint32_t        countOffset        = 0;
        uint32_t        arrayPtrOffset     = 0;
        uint32_t        dxgiMemberOffset   = 0;
        uint32_t        methodUsed         = 0; // 1 = AOB, 2 = RTTI
        bool            autoProbedOffset   = false;
    };

    inline bool IsReadable(const void* ptr, size_t bytes) {
        uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
        if (addr < 0x10000ULL || bytes == 0) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), ptr, &mbi)) return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        DWORD prot = mbi.Protect & 0xFFu;
        if (prot == 0) return false;
        uintptr_t end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        return (addr + bytes <= end);
    }

    inline bool IsExecutable(const void* ptr) {
        uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
        if (addr < 0x10000ULL) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), ptr, &mbi)) return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        DWORD prot = mbi.Protect & 0xFFu;
        return (prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ ||
                prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY);
    }

    template<typename T>
    inline bool SafeRead(uintptr_t addr, T& outVal) {
        if (!IsReadable(reinterpret_cast<const void*>(addr), sizeof(T))) return false;
        std::memcpy(&outVal, reinterpret_cast<const void*>(addr), sizeof(T));
        return true;
    }

    inline bool GetModuleRangePEB(const char* modName, ModuleRange& out) {
        out = {};
        HMODULE hMod = PatternScanner::FindModulePEB(modName);
        if (!hMod) return false;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        IMAGE_DOS_HEADER dos{};
        if (!SafeRead(base, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
        if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) return false;
        IMAGE_NT_HEADERS nt{};
        if (!SafeRead(base + static_cast<uintptr_t>(dos.e_lfanew), nt) || nt.Signature != IMAGE_NT_SIGNATURE) return false;

        out.base      = base;
        out.imageSize = static_cast<size_t>(nt.OptionalHeader.SizeOfImage);
        out.timeStamp = nt.FileHeader.TimeDateStamp;

        uintptr_t secAddr = base + static_cast<uintptr_t>(dos.e_lfanew) +
                            offsetof(IMAGE_NT_HEADERS, OptionalHeader) +
                            nt.FileHeader.SizeOfOptionalHeader;
        WORD numSec = std::min<WORD>(nt.FileHeader.NumberOfSections, 32);
        for (WORD i = 0; i < numSec; ++i) {
            IMAGE_SECTION_HEADER sec{};
            if (!SafeRead(secAddr + static_cast<uintptr_t>(i) * sizeof(IMAGE_SECTION_HEADER), sec)) break;
            size_t sz = sec.Misc.VirtualSize ? sec.Misc.VirtualSize : sec.SizeOfRawData;
            uintptr_t sStart = base + sec.VirtualAddress;
            uintptr_t sEnd   = sStart + sz;
            if ((sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) && !(sec.Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
                if (!out.textStart) {
                    out.textStart = sStart;
                    out.textEnd   = sEnd;
                }
            } else if (std::memcmp(sec.Name, ".rdata", 6) == 0) {
                out.rdataStart = sStart;
                out.rdataEnd   = sEnd;
            } else if (std::memcmp(sec.Name, ".data", 5) == 0) {
                out.dataStart = sStart;
                out.dataEnd   = sEnd;
            }
        }
        return (out.base != 0 && out.imageSize > 0x1000);
    }

    // Region-aware readable memory walker: queries NtQueryVirtualMemory ONCE per contiguous
    // committed readable region instead of per byte/word (turns ~10M syscalls into ~2 syscalls).
    template<typename Fn>
    inline void WalkReadableRegions(uintptr_t rangeStart, uintptr_t rangeEnd, Fn&& fn) {
        if (rangeStart < 0x10000ULL || rangeEnd <= rangeStart) return;
        uintptr_t cur = rangeStart;
        while (cur < rangeEnd) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(cur), &mbi)) {
                uintptr_t nextPage = (cur + 0x1000ULL) & ~0xFFFULL;
                if (nextPage <= cur) break;
                cur = nextPage;
                continue;
            }
            uintptr_t regBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            uintptr_t regEnd  = regBase + mbi.RegionSize;
            if (regEnd <= cur) break;
            uintptr_t segEnd = (regEnd < rangeEnd) ? regEnd : rangeEnd;

            bool readable = (mbi.State == MEM_COMMIT) &&
                            !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
                            ((mbi.Protect & 0xFFu) != 0);
            if (readable && segEnd > cur) {
                if (!fn(cur, segEnd)) return;
            }
            cur = segEnd;
        }
    }

    // Layer 2 helper: find MSVC x64 VTable VA by mangled RTTI name (e.g. ".?AVCRenderDeviceDx11@@")
    inline uintptr_t FindVTableByRtti(const ModuleRange& mod, const char* rttiName) {
        if (!mod.base || !mod.rdataStart || !mod.rdataEnd || !mod.dataStart || !mod.dataEnd || !rttiName) return 0;
        const size_t nameLen = std::strlen(rttiName);
        if (nameLen == 0 || nameLen > 96) return 0;

        // 1. Locate TypeDescriptor in .data (name starts at TypeDescriptor + 0x10)
        uintptr_t tdRva = 0;
        if (mod.dataEnd > mod.dataStart + nameLen + 0x10) {
            WalkReadableRegions(mod.dataStart + 0x10, mod.dataEnd, [&](uintptr_t segStart, uintptr_t segEnd) -> bool {
                if (segEnd - segStart < nameLen + 1) return true;
                const uint8_t* p     = reinterpret_cast<const uint8_t*>(segStart);
                const uint8_t* end   = reinterpret_cast<const uint8_t*>(segEnd - nameLen);
                const uint8_t  first = static_cast<uint8_t>(rttiName[0]);
                while (p < end) {
                    const void* hit = std::memchr(p, first, static_cast<size_t>(end - p));
                    if (!hit) break;
                    const uint8_t* cand = static_cast<const uint8_t*>(hit);
                    if (std::memcmp(cand, rttiName, nameLen + 1) == 0) {
                        uintptr_t a = reinterpret_cast<uintptr_t>(cand);
                        if (a >= mod.base + 0x10) {
                            tdRva = (a - 0x10) - mod.base;
                            return false;
                        }
                    }
                    p = cand + 1;
                }
                return true;
            });
        }
        if (!tdRva) return 0;

        // 2. Locate CompleteObjectLocator in .rdata: { sig=1, offset=0, cdOffset=0, pTypeDescriptor=tdRva }
        struct ColPrefix {
            uint32_t signature;
            uint32_t offset;
            uint32_t cdOffset;
            uint32_t pTypeDescriptor;
        };
        const ColPrefix want{ 1u, 0u, 0u, static_cast<uint32_t>(tdRva) };

        uintptr_t colVa = 0;
        WalkReadableRegions(mod.rdataStart, mod.rdataEnd, [&](uintptr_t segStart, uintptr_t segEnd) -> bool {
            uintptr_t a = (segStart + 3ULL) & ~3ULL;
            while (a + sizeof(ColPrefix) <= segEnd) {
                if (std::memcmp(reinterpret_cast<const void*>(a), &want, sizeof(ColPrefix)) == 0) {
                    colVa = a;
                    return false;
                }
                a += 4;
            }
            return true;
        });
        if (!colVa) return 0;

        // 3. Locate VTable in .rdata where slot[-1] == colVa and slot[0] is in .text
        uintptr_t foundVt = 0;
        WalkReadableRegions(mod.rdataStart, mod.rdataEnd, [&](uintptr_t segStart, uintptr_t segEnd) -> bool {
            uintptr_t a = (segStart + 7ULL) & ~7ULL;
            while (a + 16 <= segEnd) {
                uintptr_t ptr = 0;
                std::memcpy(&ptr, reinterpret_cast<const void*>(a), sizeof(ptr));
                if (ptr == colVa) {
                    uintptr_t slot0 = 0;
                    std::memcpy(&slot0, reinterpret_cast<const void*>(a + 8), sizeof(slot0));
                    if (slot0 >= mod.textStart && slot0 < mod.textEnd) {
                        foundVt = a + 8;
                        return false;
                    }
                }
                a += 8;
            }
            return true;
        });
        return foundVt;
    }

    // Validate a candidate IDXGISwapChain* COM object
    inline bool IsValidDxgiSwapChain(const void* candidate, const ModuleRange& dxgiMod) {
        if (!candidate || !IsReadable(candidate, sizeof(void*))) return false;
        void** vtbl = nullptr;
        if (!SafeRead(reinterpret_cast<uintptr_t>(candidate), vtbl)) return false;
        if (!vtbl || !IsReadable(vtbl, 18 * sizeof(void*))) return false;

        // Verify all 18 core IDXGISwapChain vtable slots are valid executable code pointers
        for (size_t i = 0; i < 18; ++i) {
            if (!IsExecutable(vtbl[i])) return false;
        }

        // Verify either the vtable itself lives in dxgi.dll (unhooked state)
        // or core non-detoured COM methods (QueryInterface[0], GetBuffer[9], GetDesc[12])
        // or Present[8]/ResizeBuffers[13] live in dxgi.dll (works both before and after Shadow VTable swap).
        uintptr_t vtblAddr    = reinterpret_cast<uintptr_t>(vtbl);
        uintptr_t qiAddr      = reinterpret_cast<uintptr_t>(vtbl[0]);
        uintptr_t presentAddr = reinterpret_cast<uintptr_t>(vtbl[8]);
        uintptr_t getBufAddr  = reinterpret_cast<uintptr_t>(vtbl[9]);
        uintptr_t getDescAddr = reinterpret_cast<uintptr_t>(vtbl[12]);
        uintptr_t resizeAddr  = reinterpret_cast<uintptr_t>(vtbl[13]);

        bool inDxgi = false;
        if (dxgiMod.base && dxgiMod.imageSize) {
            uintptr_t dxgiEnd = dxgiMod.base + dxgiMod.imageSize;
            bool vtblInDxgi = (vtblAddr >= dxgiMod.base && vtblAddr < dxgiEnd);
            bool fnInDxgi   = (presentAddr >= dxgiMod.textStart && presentAddr < dxgiMod.textEnd) &&
                              (resizeAddr  >= dxgiMod.textStart && resizeAddr  < dxgiMod.textEnd);
            bool coreInDxgi = (qiAddr      >= dxgiMod.textStart && qiAddr      < dxgiMod.textEnd) &&
                              (getBufAddr  >= dxgiMod.textStart && getBufAddr  < dxgiMod.textEnd) &&
                              (getDescAddr >= dxgiMod.textStart && getDescAddr < dxgiMod.textEnd);
            inDxgi = (vtblInDxgi || fnInDxgi || coreInDxgi);
        }
        // Also accept SwapChains wrapped by known legitimate graphics overlays
        // (Steam, Discord, RTSS, NVIDIA) without breaking their Present chain
        if (!inDxgi) {
            const char* kKnownOverlays[] = {
                ENCRYPT("gameoverlayrenderer64.dll"),
                ENCRYPT("DiscordHook64.dll"),
                ENCRYPT("RTSSHooks64.dll"),
                ENCRYPT("NvCamera64.dll")
            };
            for (const char* ovName : kKnownOverlays) {
                ModuleRange ovMod{};
                if (GetModuleRangePEB(ovName, ovMod) && ovMod.base && ovMod.imageSize) {
                    uintptr_t ovEnd = ovMod.base + ovMod.imageSize;
                    bool vtblInOv = (vtblAddr >= ovMod.base && vtblAddr < ovEnd);
                    bool fnInOv   = (presentAddr >= ovMod.textStart && presentAddr < ovMod.textEnd);
                    if (vtblInOv || fnInOv) {
                        inDxgi = true;
                        break;
                    }
                }
            }
        }
        return inDxgi;
    }

    // Cached static layout of rendersystemdx11.dll so PollSwapChainChange() runs in < 2 microseconds (zero AOB/RTTI rescans!)
    struct CachedLayout {
        ModuleRange rsMod{};
        ModuleRange dxgiMod{};
        uintptr_t   devAddr          = 0;
        uintptr_t   scWrapperVt      = 0;
        uint32_t    countOff         = 0x6D4u;
        uint32_t    arrayPtrOff      = 0x6D8u;
        uint32_t    dxgiMemberOff    = 0x170u;
        uint32_t    methodUsed       = 0;
        bool        valid            = false;
    };
    inline CachedLayout g_cachedLayout{};

    // Main 3-layer resolver: returns live CS2 IDXGISwapChain* or nullptr
    inline IDXGISwapChain* ResolveLiveSwapChain(ResolveInfo* outInfo = nullptr) {
        ResolveInfo info{};

        // Resolve rendersystemdx11.dll & AOB/RTTI layout ONCE, then reuse cached addresses/offsets
        if (!g_cachedLayout.valid) {
            ModuleRange rsMod{};
            ModuleRange dxgiMod{};
            if (!GetModuleRangePEB(ENCRYPT("rendersystemdx11.dll"), rsMod)) return nullptr;
            if (!GetModuleRangePEB(ENCRYPT("dxgi.dll"), dxgiMod)) return nullptr;

            // --- Layer 1: Primary 1-match AOB + RIP-resolve for g_RenderDeviceDx11 ---
            uintptr_t devAddr = 0;
            uint32_t methodUsed = 0;
            uintptr_t aobDev = PatternScanner::FindPattern(
                ENCRYPT("rendersystemdx11.dll"),
                ENCRYPT("48 89 05 ? ? ? ? 33 D2 66 0F 7F 05 ? ? ? ? 48 8D 0D"));
            if (aobDev) {
                uintptr_t resolved = PatternScanner::ResolveRIP(aobDev, 3, 7);
                if (resolved >= rsMod.dataStart && resolved < rsMod.dataEnd) {
                    devAddr = resolved;
                    methodUsed = 1u;
                }
            }

            // --- Layer 2: RTTI CompleteObjectLocator fallback -> .data singleton scan ---
            if (!devAddr) {
                uintptr_t devVt = FindVTableByRtti(rsMod, ENCRYPT(".?AVCRenderDeviceDx11@@"));
                if (devVt && rsMod.dataStart && rsMod.dataEnd > rsMod.dataStart + 0x700) {
                    for (uintptr_t a = rsMod.dataStart; a + 0x700 <= rsMod.dataEnd; a += 8) {
                        uintptr_t v = 0;
                        if (SafeRead(a, v) && v == devVt) {
                            devAddr = a;
                            methodUsed = 2u;
                            break;
                        }
                    }
                }
            }
            if (!devAddr) return nullptr;

            // Extract swapchain pool offsets dynamically from CreateSwapChain (verified 1-match AOB on CS2 1.42.0.1)
            uint32_t countOff    = 0x6D4u;
            uint32_t arrayPtrOff = 0x6D8u;
            uintptr_t aobArr = PatternScanner::FindPattern(
                ENCRYPT("rendersystemdx11.dll"),
                ENCRYPT("41 F7 86 ? ? 00 00 FF FF FF 7F 48 8B CD 74 07 49 8B 8E ? ? 00 00"));
            if (aobArr) {
                uint32_t cOff = 0, pOff = 0;
                if (SafeRead(aobArr + 3, cOff) && SafeRead(aobArr + 19, pOff) &&
                    cOff >= 0x100u && cOff < 0x4000u && pOff >= 0x100u && pOff < 0x4000u) {
                    countOff    = cOff;
                    arrayPtrOff = pOff;
                }
            }

            // Extract CSwapChainDx11 -> IDXGISwapChain* member offset dynamically from dtor (verified 1-match AOB)
            uint32_t dxgiMemberOff = 0x170u;
            uintptr_t aobMem = PatternScanner::FindPattern(
                ENCRYPT("rendersystemdx11.dll"),
                ENCRYPT("48 8B 8B ? ? 00 00 33 F6 48 85 C9 74 ? 89 74 24 ? 48 8D 54 24 ? 48 8B 01 45 33 C0 FF 50 58"));
            if (aobMem) {
                uint32_t mOff = 0;
                if (SafeRead(aobMem + 3, mOff) && mOff >= 0x10u && mOff < 0x400u) {
                    dxgiMemberOff = mOff;
                }
            }

            g_cachedLayout.rsMod         = rsMod;
            g_cachedLayout.dxgiMod       = dxgiMod;
            g_cachedLayout.devAddr       = devAddr;
            g_cachedLayout.scWrapperVt   = FindVTableByRtti(rsMod, ENCRYPT(".?AVCSwapChainDx11@@"));
            g_cachedLayout.countOff      = countOff;
            g_cachedLayout.arrayPtrOff   = arrayPtrOff;
            g_cachedLayout.dxgiMemberOff = dxgiMemberOff;
            g_cachedLayout.methodUsed    = methodUsed;
            g_cachedLayout.valid         = true;
        }

        const ModuleRange& rsMod   = g_cachedLayout.rsMod;
        const ModuleRange& dxgiMod = g_cachedLayout.dxgiMod;
        const uintptr_t devAddr    = g_cachedLayout.devAddr;
        const uint32_t countOff    = g_cachedLayout.countOff;
        const uint32_t arrayPtrOff = g_cachedLayout.arrayPtrOff;
        const uint32_t dxgiMemberOff = g_cachedLayout.dxgiMemberOff;
        const uintptr_t scWrapperVt  = g_cachedLayout.scWrapperVt;

        // Confirm g_RenderDeviceDx11 has been initialized (its vtable slot[0] points inside rendersystemdx11.dll)
        uintptr_t liveDevVt = 0;
        if (!SafeRead(devAddr, liveDevVt) || liveDevVt < rsMod.base || liveDevVt >= rsMod.base + rsMod.imageSize) {
            return nullptr;
        }
        info.renderDeviceAddr = devAddr;
        info.methodUsed       = g_cachedLayout.methodUsed;
        info.countOffset      = countOff;
        info.arrayPtrOffset   = arrayPtrOff;
        info.dxgiMemberOffset = dxgiMemberOff;

        // Read swapchain pool count and array pointer
        uint32_t rawCount = 0;
        uintptr_t arrPtr  = 0;
        if (!SafeRead(devAddr + countOff, rawCount) || !SafeRead(devAddr + arrayPtrOff, arrPtr)) {
            return nullptr;
        }
        uint32_t count = rawCount & 0x7FFFFFFFu;
        if (count == 0 || count > 64u || arrPtr < 0x10000ULL) {
            return nullptr;
        }

        const uint32_t maxCheck = std::min<uint32_t>(count, 16u);
        for (uint32_t i = 0; i < maxCheck; ++i) {
            uintptr_t wrapperPtr = 0;
            // Stride is 0x10 bytes: entry[0] = CSwapChainDx11*
            if (!SafeRead(arrPtr + static_cast<uintptr_t>(i) * 0x10ULL, wrapperPtr)) continue;
            if (wrapperPtr < 0x10000ULL || !IsReadable(reinterpret_cast<const void*>(wrapperPtr), 0x200)) continue;

            if (scWrapperVt) {
                uintptr_t wVt = 0;
                if (!SafeRead(wrapperPtr, wVt) || wVt != scWrapperVt) continue;
            }

            // Primary offset check (+0x170 or dynamically extracted)
            IDXGISwapChain* pSc = nullptr;
            if (SafeRead(wrapperPtr + dxgiMemberOff, pSc) && IsValidDxgiSwapChain(pSc, dxgiMod)) {
                info.swapChain        = pSc;
                info.swapChainWrapper = wrapperPtr;
                info.autoProbedOffset = false;
                if (outInfo) *outInfo = info;
                return pSc;
            }

            // --- Layer 3: Bounded Auto-Probe [0x08..0x280] if struct offset shifted in a future build ---
            for (uint32_t off = 0x08u; off <= 0x280u; off += 8u) {
                if (off == dxgiMemberOff) continue;
                IDXGISwapChain* probeSc = nullptr;
                if (SafeRead(wrapperPtr + off, probeSc) && IsValidDxgiSwapChain(probeSc, dxgiMod)) {
                    info.swapChain        = probeSc;
                    info.swapChainWrapper = wrapperPtr;
                    info.dxgiMemberOffset = off;
                    info.autoProbedOffset = true;
                    if (outInfo) *outInfo = info;
                    return probeSc;
                }
            }
        }

        return nullptr;
    }

} // namespace DxgiMemoryResolver
} // namespace ExecutionHooking
