#include "aegis_shield.h"
#include "crypto_core.h"
#include "../encrypt.h"
#include "../indirect_syscall.h"
#include "../lazy_importer.h"
#include "../stealth_api.h"
#include <winternl.h>
#include <wintrust.h>
#include <wincrypt.h>
#include <algorithm>
#include <cstring>

namespace Aegis {

namespace {

    struct ExecRange {
        uintptr_t start;
        size_t    size;
    };

    struct RoRange {
        uintptr_t start;
        size_t    size;
        uint64_t  sipHash;
    };

    struct RwRange {
        uintptr_t start;
        size_t    size;
    };

    struct RegFuncEntry {
        const char* tag;
        uintptr_t   addr;
        size_t      len;
        uint64_t    sipHash;
    };

    struct ProtectedThreadEntry {
        DWORD  tid;
        HANDLE handle;
    };

    struct ChunkVaultHeader {
        uint64_t magic;
        uint64_t sipK0;
        uint64_t sipK1;
        uint64_t vaultMask;
        uint32_t chunkSize;
        uint32_t chunkCount;
        uint32_t pdataFuncCount;
        uint32_t regFuncCount;
        uint64_t iatSipHash;
        uint64_t masterCodeHash;
        uint8_t  masterSha256[32];
        uint64_t bodyDigest;
    };

    struct PdataFuncSeal {
        uint32_t beginRva;
        uint32_t endRva;
        uint64_t maskedSipHash;
    };

    struct SysApiEntry {
        uint32_t modNameHash;
        uint32_t apiNameHash;
        uintptr_t liveAddr;
        uint32_t verifyOffset;
        uint32_t verifyLen;
        uint64_t maskedSipHash;
        bool     allowOverlay;
    };

    struct SysApiVaultHeader {
        uint64_t magic;
        uint64_t sipK0;
        uint64_t sipK1;
        uint64_t vaultMask;
        uint32_t entryCount;
        uint32_t sealedModMask;
        uint64_t bodyDigest;
    };

    constexpr size_t   kMaxExecSections     = 8;
    constexpr size_t   kMaxRoSections       = 8;
    constexpr size_t   kMaxRwSections       = 8;
    constexpr size_t   kMaxRegFuncs         = 64;
    constexpr size_t   kMaxProtectedThreads = 16;
    constexpr size_t   kMaxSysApiEntries    = 96;
    constexpr uint32_t kTextChunkBytes      = 256u;
    constexpr uint64_t kVaultMagic          = 0xAE6155E41007C0DEULL;
    constexpr uint64_t kSysVaultMagic       = 0xAE6155D15C32BEEFULL;

    // Layout state (captured synchronously in DllMain before PE header scrub)
    std::atomic<bool> g_layoutCaptured{false};
    std::atomic<bool> g_sealed{false};
    std::atomic<bool> g_shuttingDown{false};
    std::atomic<uint64_t> g_tamperReasons{TR_NONE};

    uintptr_t g_imageBase = 0;
    size_t    g_imageSize = 0;
    ExecRange g_execSections[kMaxExecSections]{};
    size_t    g_execSectionCount = 0;
    RoRange   g_roSections[kMaxRoSections]{};
    size_t    g_roSectionCount = 0;
    RwRange   g_rwSections[kMaxRwSections]{};
    size_t    g_rwSectionCount = 0;

    uintptr_t g_pdataBase = 0;
    size_t    g_pdataSize = 0;
    uintptr_t g_iatBase   = 0;
    size_t    g_iatSize   = 0;

    // Registered functions (filled before SealFullCodeAndTables)
    RegFuncEntry g_regFuncs[kMaxRegFuncs]{};
    std::atomic<size_t> g_regFuncCount{0};

    // Registered owned threads
    ProtectedThreadEntry g_threads[kMaxProtectedThreads]{};
    std::atomic<size_t> g_threadCount{0};
    std::atomic_flag g_threadLock = ATOMIC_FLAG_INIT;

    // Registered game WndProc monitor
    std::atomic<HWND>      g_hookHwnd{nullptr};
    std::atomic<uintptr_t> g_expectedWndProc{0};
    std::atomic<uintptr_t> g_origWndProc{0};

    // Sealed PAGE_READONLY vault
    void*    g_vaultPage      = nullptr;
    size_t   g_vaultTotalSize = 0;
    uint64_t g_vaultKey0      = 0;
    uint64_t g_vaultKey1      = 0;
    uint64_t g_vaultMask      = 0;
    uint64_t g_masterCodeHash = 0;

    // Sealed PAGE_READONLY System32 disk-vs-memory API vault
    void*            g_sysVaultPage = nullptr;
    size_t           g_sysVaultSize = 0;
    std::atomic_flag g_sysVaultLock = ATOMIC_FLAG_INIT;

    // Rolling GuardMatrix (seqlock-protected entangled shards + auth seal)
    std::atomic<uint64_t> g_guardSeq{0};
    std::atomic<uint64_t> g_epochCounter{0};
    std::atomic<uint64_t> g_guardA{0};
    std::atomic<uint64_t> g_guardB{0};
    std::atomic<uint64_t> g_guardC{0};
    std::atomic<uint64_t> g_guardMirror{0};
    std::atomic<uint64_t> g_guardExpectedCookie{0};
    std::atomic<uint64_t> g_epochNonce{0};

    // Auth session seal (synchronized by auth.h)
    std::atomic<bool>     g_authActive{false};
    std::atomic<uint64_t> g_authToken{0};
    std::atomic<uint64_t> g_authKeyDigest{0};
    std::atomic<uint64_t> g_authCodeBaseline{0};
    std::atomic<uint64_t> g_authTag{0};

    // Incremental sweep cursors
    std::atomic<uint32_t> g_chunkCursor{0};
    std::atomic<uint32_t> g_funcCursor{0};
    std::atomic<uint32_t> g_inlineStepCount{0};
    std::atomic<int>      g_timingStrikes{0};

    inline uint64_t ChunkSalt(uint32_t idx, uint64_t mask) {
        return HavsizCrypto::SplitMix64(mask ^ (static_cast<uint64_t>(idx) * 0x9E3779B97F4A7C15ULL + 0xA55A1337ULL));
    }

    inline uint64_t FuncSalt(uint32_t idx, uint64_t mask) {
        return HavsizCrypto::SplitMix64(mask ^ (static_cast<uint64_t>(idx) * 0xBF58476D1CE4E5B9ULL + 0x5AA57331ULL));
    }

    inline bool IsInExecSections(uintptr_t addr) {
        for (size_t i = 0; i < g_execSectionCount; ++i) {
            if (addr >= g_execSections[i].start && addr < g_execSections[i].start + g_execSections[i].size) {
                return true;
            }
        }
        return false;
    }

    inline bool IsPebModulePresent(uintptr_t baseAddr) {
#ifdef _WIN64
        PPEB pPEB = reinterpret_cast<PPEB>(__readgsqword(0x60));
        if (!pPEB || !pPEB->Ldr) return false;
        PLIST_ENTRY head = &pPEB->Ldr->InMemoryOrderModuleList;
        PLIST_ENTRY cur  = head->Flink;
        while (cur && cur != head) {
            PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
            if (reinterpret_cast<uintptr_t>(mod->DllBase) == baseAddr) {
                return true;
            }
            cur = cur->Flink;
        }
#else
        (void)baseAddr;
#endif
        return false;
    }

    inline bool ContainsCaseInsensitiveW(const wchar_t* hay, size_t hayChars, const wchar_t* needle) {
        if (!hay || !needle || !*needle) return false;
        size_t nLen = 0;
        while (needle[nLen] != L'\0') ++nLen;
        if (hayChars < nLen) return false;
        for (size_t i = 0; i <= hayChars - nLen; ++i) {
            bool match = true;
            for (size_t j = 0; j < nLen; ++j) {
                wchar_t a = hay[i + j];
                wchar_t b = needle[j];
                if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a + 32);
                if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b + 32);
                if (a != b) { match = false; break; }
            }
            if (match) return true;
        }
        return false;
    }

    inline bool IsAddressInAnyPebModule(uintptr_t addr, bool* outInExecSection, bool* outIsWindowsSystem) {
#ifdef _WIN64
        if (!addr || addr < 0x10000ULL) return false;
        PPEB pPEB = reinterpret_cast<PPEB>(__readgsqword(0x60));
        if (!pPEB || !pPEB->Ldr) return false;
        PLIST_ENTRY head = &pPEB->Ldr->InMemoryOrderModuleList;
        PLIST_ENTRY cur  = head->Flink;
        while (cur && cur != head) {
            PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
            uintptr_t base = reinterpret_cast<uintptr_t>(mod->DllBase);
            if (base && addr >= base) {
                const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
                if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
                    if (nt->Signature == IMAGE_NT_SIGNATURE &&
                        addr < base + static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage)) {
                        bool inExec = false;
                        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
                        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                            if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
                                !(sec[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
                                uintptr_t s0 = base + sec[i].VirtualAddress;
                                size_t sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
                                if (addr >= s0 && addr < s0 + sz) {
                                    inExec = true;
                                    break;
                                }
                            }
                        }
                        if (outInExecSection) *outInExecSection = inExec;
                        if (outIsWindowsSystem) {
                            bool sys = false;
                            if (mod->FullDllName.Buffer && mod->FullDllName.Length > 0) {
                                size_t chars = mod->FullDllName.Length / sizeof(wchar_t);
                                sys = ContainsCaseInsensitiveW(mod->FullDllName.Buffer, chars, L"\\windows\\");
                            }
                            *outIsWindowsSystem = sys;
                        }
                        return true;
                    }
                }
            }
            cur = cur->Flink;
        }
#else
        (void)addr; (void)outInExecSection; (void)outIsWindowsSystem;
#endif
        return false;
    }

    // Verify address belongs to a legitimate PEB-loaded image and extract module ranges + full disk path
    inline bool FindPebImageDetailed(
        uintptr_t addr,
        HMODULE* outMod,
        size_t* outImgSize,
        uintptr_t* outExecStart,
        uintptr_t* outExecEnd,
        bool* outIsWindowsSystem,
        wchar_t* outPath,
        size_t outPathCap) {
#ifdef _WIN64
        if (!addr || addr < 0x10000ULL) return false;
        PPEB pPEB = reinterpret_cast<PPEB>(__readgsqword(0x60));
        if (!pPEB || !pPEB->Ldr) return false;
        PLIST_ENTRY head = &pPEB->Ldr->InMemoryOrderModuleList;
        PLIST_ENTRY cur  = head->Flink;
        while (cur && cur != head) {
            PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
            uintptr_t base = reinterpret_cast<uintptr_t>(mod->DllBase);
            if (base && addr >= base) {
                const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
                if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
                    size_t imgSz = static_cast<size_t>(nt->OptionalHeader.SizeOfImage);
                    if (nt->Signature == IMAGE_NT_SIGNATURE && addr < base + imgSz) {
                        uintptr_t eStart = 0, eEnd = 0;
                        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
                        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                            if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
                                !(sec[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
                                uintptr_t s0 = base + sec[i].VirtualAddress;
                                size_t sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
                                if (addr >= s0 && addr < s0 + sz) {
                                    eStart = s0;
                                    eEnd   = s0 + sz;
                                    break;
                                }
                            }
                        }
                        if (outMod)       *outMod       = reinterpret_cast<HMODULE>(base);
                        if (outImgSize)   *outImgSize   = imgSz;
                        if (outExecStart) *outExecStart = eStart;
                        if (outExecEnd)   *outExecEnd   = eEnd;
                        if (outIsWindowsSystem) {
                            bool sys = false;
                            if (mod->FullDllName.Buffer && mod->FullDllName.Length > 0) {
                                size_t chars = mod->FullDllName.Length / sizeof(wchar_t);
                                sys = ContainsCaseInsensitiveW(mod->FullDllName.Buffer, chars, L"\\windows\\");
                            }
                            *outIsWindowsSystem = sys;
                        }
                        if (outPath && outPathCap > 0) {
                            outPath[0] = L'\0';
                            if (mod->FullDllName.Buffer && mod->FullDllName.Length > 0) {
                                size_t chars = mod->FullDllName.Length / sizeof(wchar_t);
                                size_t copyN = std::min(chars, outPathCap - 1);
                                memcpy(outPath, mod->FullDllName.Buffer, copyN * sizeof(wchar_t));
                                outPath[copyN] = L'\0';
                            }
                        }
                        return (eStart != 0);
                    }
                }
            }
            cur = cur->Flink;
        }
#else
        (void)addr; (void)outMod; (void)outImgSize; (void)outExecStart; (void)outExecEnd;
        (void)outIsWindowsSystem; (void)outPath; (void)outPathCap;
#endif
        return false;
    }

    inline bool FindPebImageContaining(uintptr_t addr, HMODULE* outMod, uintptr_t* outExecStart, uintptr_t* outExecEnd, bool* outIsWindowsSystem) {
        return FindPebImageDetailed(addr, outMod, nullptr, outExecStart, outExecEnd, outIsWindowsSystem, nullptr, 0);
    }

    consteval uint64_t HashWideRuntime(const wchar_t* s) {
        uint64_t h = 0xCBF29CE484222325ULL;
        while (*s) {
            h ^= static_cast<uint64_t>(static_cast<uint16_t>(*s++));
            h *= 0x100000001B3ULL;
        }
        return h;
    }

    inline uint64_t HashWideDynamic(const wchar_t* s) {
        if (!s) return 0ULL;
        uint64_t h = 0xCBF29CE484222325ULL;
        while (*s) {
            h ^= static_cast<uint64_t>(static_cast<uint16_t>(*s++));
            h *= 0x100000001B3ULL;
        }
        return h;
    }

    inline bool IsTrustedVendorSubjectW(const wchar_t* subj) {
        if (!subj || !*subj) return false;
        uint64_t h = HashWideDynamic(subj);
        static constexpr uint64_t kTrustedVendors[] = {
            HashWideRuntime(L"Valve Corp."),
            HashWideRuntime(L"NVIDIA Corporation"),
            HashWideRuntime(L"Microsoft Corporation"),
            HashWideRuntime(L"Microsoft Windows"),
            HashWideRuntime(L"Discord Inc."),
            HashWideRuntime(L"Advanced Micro Devices, Inc."),
            HashWideRuntime(L"Advanced Micro Devices"),
            HashWideRuntime(L"Intel Corporation"),
            HashWideRuntime(L"OBS"),
            HashWideRuntime(L"Hugh Bailey"),
            HashWideRuntime(L"Guru3D")
        };
        for (uint64_t vh : kTrustedVendors) {
            if (h == vh) return true;
        }
        return false;
    }

    struct TrustedOverlayEntry {
        uintptr_t modBase;
        size_t    imgSize;
        uint64_t  codeSampleHash;
        uint64_t  authTag;
        bool      trusted;
    };
    inline constexpr size_t kMaxTrustedOverlays = 16;
    inline TrustedOverlayEntry g_trustedOverlays[kMaxTrustedOverlays]{};
    inline std::atomic<size_t> g_trustedOverlayCount{0};
    inline std::atomic_flag    g_trustedOverlayLock = ATOMIC_FLAG_INIT;

    inline uint64_t ComputeOverlayTag(const TrustedOverlayEntry& e) {
        uint64_t payload[4] = {
            static_cast<uint64_t>(e.modBase),
            static_cast<uint64_t>(e.imgSize),
            e.codeSampleHash,
            e.trusted ? 0xA55A13379E3779B9ULL : 0x5AA57331BF58476DULL
        };
        uint64_t k0 = (g_vaultKey0 ? g_vaultKey0 : static_cast<uint64_t>(BUILD_SEED)) ^ 0x4F564C5F54414730ULL;
        uint64_t k1 = (g_vaultKey1 ? g_vaultKey1 : 0xBF58476D1CE4E5B9ULL) ^ 0x4F564C5F54414731ULL;
        return HavsizCrypto::SipHash24(payload, sizeof(payload), k0, k1) | 1ULL;
    }

    struct WintrustProvData;
    struct WintrustProvSgnr {
        DWORD     cbStruct;
        FILETIME  sftVerifyAsOf;
        DWORD     csCertChain;
        struct {
            DWORD         cbStruct;
            PCCERT_CONTEXT pCert;
        }* pasCertChain;
    };

    inline bool IsStrictReadOnlyExecPage(uintptr_t addr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(addr), &mbi)) {
            return false;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        if (mbi.Type != MEM_IMAGE) return false;
        DWORD baseProt = mbi.Protect & 0xFFu;
        return (baseProt == PAGE_EXECUTE_READ || baseProt == PAGE_EXECUTE);
    }

    inline bool VerifyTrustedSignedPebModule(
        uintptr_t targetAddr,
        HMODULE mod,
        size_t imgSize,
        uintptr_t execStart,
        uintptr_t execEnd,
        const wchar_t* diskPath) {
        if (!mod || !imgSize || !execStart || targetAddr < execStart || targetAddr >= execEnd || !diskPath || !diskPath[0]) {
            return false;
        }
        if (!IsStrictReadOnlyExecPage(targetAddr) ||
            HasSuspiciousHookOpcodes(reinterpret_cast<const uint8_t*>(targetAddr), 16, execStart, execEnd)) {
            return false;
        }

        uintptr_t modBase = reinterpret_cast<uintptr_t>(mod);
        size_t sampleLen = std::min<size_t>(4096u, execEnd - execStart);
        uint64_t sampleHash = HavsizCrypto::SipHash24(
            reinterpret_cast<const void*>(execStart), sampleLen,
            0x76456E646F7230ULL ^ BUILD_SEED, 0x4F7665726C617931ULL) | 1ULL;

        while (g_trustedOverlayLock.test_and_set(std::memory_order_acquire)) _mm_pause();
        size_t cnt = g_trustedOverlayCount.load(std::memory_order_relaxed);
        for (size_t i = 0; i < cnt; ++i) {
            const auto& e = g_trustedOverlays[i];
            if (e.modBase == modBase && e.imgSize == imgSize && e.codeSampleHash == sampleHash) {
                bool ok = e.trusted && (e.authTag == ComputeOverlayTag(e));
                g_trustedOverlayLock.clear(std::memory_order_release);
                return ok;
            }
        }
        g_trustedOverlayLock.clear(std::memory_order_release);

        // Verify disk Authenticode signature once using dynamically resolved WinVerifyTrust + Crypt32
        bool verified = false;
        HMODULE wt  = StealthAPI::EnsureModule(li::hash_w(L"wintrust.dll"), (const char*)ENCRYPT("wintrust.dll"));
        HMODULE c32 = StealthAPI::EnsureModule(li::hash_w(L"crypt32.dll"),  (const char*)ENCRYPT("crypt32.dll"));
        if (wt && c32) {
            using fnWVT        = LONG(WINAPI*)(HWND, GUID*, LPVOID);
            using fnProvData   = PVOID(WINAPI*)(HANDLE);
            using fnProvSgnr   = WintrustProvSgnr*(WINAPI*)(PVOID, DWORD, BOOL, DWORD);
            using fnCertNameW  = DWORD(WINAPI*)(PCCERT_CONTEXT, DWORD, DWORD, void*, LPWSTR, DWORD);

            auto pWVT      = reinterpret_cast<fnWVT>(li::get_api(wt, li::hash("WinVerifyTrust")));
            auto pProvData = reinterpret_cast<fnProvData>(li::get_api(wt, li::hash("WTHelperProvDataFromStateData")));
            auto pProvSgnr = reinterpret_cast<fnProvSgnr>(li::get_api(wt, li::hash("WTHelperGetProvSignerFromChain")));
            auto pCertName = reinterpret_cast<fnCertNameW>(li::get_api(c32, li::hash("CertGetNameStringW")));

            // Guard verification APIs themselves strictly (allowSignedOverlay = false prevents tampering & recursion)
            if (pWVT && pProvData && pProvSgnr && pCertName &&
                VerifyExternalApiClean(wt,  reinterpret_cast<const void*>(pWVT)) &&
                VerifyExternalApiClean(c32, reinterpret_cast<const void*>(pCertName))) {
                WINTRUST_FILE_INFO fi{};
                fi.cbStruct      = sizeof(fi);
                fi.pcwszFilePath = diskPath;

                GUID action = { 0x00AAC56B, 0xCD44, 0x11d0, { 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
                WINTRUST_DATA wd{};
                wd.cbStruct            = sizeof(wd);
                wd.dwUIChoice          = WTD_UI_NONE;
                wd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wd.dwUnionChoice       = WTD_CHOICE_FILE;
                wd.pFile               = &fi;
                wd.dwStateAction       = WTD_STATEACTION_VERIFY;
                wd.dwProvFlags         = WTD_CACHE_ONLY_URL_RETRIEVAL;

                LONG st = pWVT(nullptr, &action, &wd);
                if (st == 0 && wd.hWVTStateData) {
                    PVOID pd = pProvData(wd.hWVTStateData);
                    if (pd) {
                        WintrustProvSgnr* sg = pProvSgnr(pd, 0, FALSE, 0);
                        if (sg && sg->csCertChain > 0 && sg->pasCertChain && sg->pasCertChain[0].pCert) {
                            wchar_t subj[256]{};
                            DWORD nChars = pCertName(sg->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, subj, 256);
                            if (nChars > 1 && IsTrustedVendorSubjectW(subj)) {
                                verified = true;
                            }
                        }
                    }
                }
                wd.dwStateAction = WTD_STATEACTION_CLOSE;
                pWVT(nullptr, &action, &wd);
            }
        }

        while (g_trustedOverlayLock.test_and_set(std::memory_order_acquire)) _mm_pause();
        size_t ins = g_trustedOverlayCount.load(std::memory_order_relaxed);
        TrustedOverlayEntry newEnt{ modBase, imgSize, sampleHash, 0ULL, verified };
        newEnt.authTag = ComputeOverlayTag(newEnt);
        bool updated = false;
        for (size_t i = 0; i < ins; ++i) {
            if (g_trustedOverlays[i].modBase == modBase && g_trustedOverlays[i].imgSize == imgSize) {
                g_trustedOverlays[i] = newEnt;
                updated = true;
                break;
            }
        }
        if (!updated && ins < kMaxTrustedOverlays) {
            g_trustedOverlays[ins] = newEnt;
            g_trustedOverlayCount.store(ins + 1, std::memory_order_release);
        }
        g_trustedOverlayLock.clear(std::memory_order_release);

        return verified;
    }

    inline bool GetModuleRanges(HMODULE hMod, uintptr_t& outBase, uintptr_t& outEnd, uintptr_t& outExecStart, uintptr_t& outExecEnd) {
        if (!hMod) return false;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        outBase = base;
        outEnd  = base + static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage);
        outExecStart = 0;
        outExecEnd   = 0;
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
                !(sec[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
                outExecStart = base + sec[i].VirtualAddress;
                size_t sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
                outExecEnd = outExecStart + sz;
                return sz > 16;
            }
        }
        return false;
    }

    inline bool IsReadableMem(const void* ptr, size_t bytes) {
        if (!ptr || reinterpret_cast<uintptr_t>(ptr) < 0x10000ULL) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), ptr, &mbi)) return false;
        if (mbi.State != MEM_COMMIT) return false;
        DWORD p = mbi.Protect & 0xFFu;
        if (p == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD)) return false;
        uintptr_t start = reinterpret_cast<uintptr_t>(ptr);
        uintptr_t end   = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        return (start + bytes <= end);
    }

    inline bool IsExecutableMem(const void* ptr) {
        if (!ptr || reinterpret_cast<uintptr_t>(ptr) < 0x10000ULL) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), ptr, &mbi)) return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        DWORD p = mbi.Protect & 0xFFu;
        return (p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ ||
                p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY);
    }

    inline bool ResolveSingleDetourHop(uintptr_t addr, uintptr_t& outTarget, bool& outWasTrap) {
        outWasTrap = false;
        outTarget  = 0;
        if (!IsReadableMem(reinterpret_cast<const void*>(addr), 16) || !IsExecutableMem(reinterpret_cast<const void*>(addr))) {
            outWasTrap = true;
            return false;
        }
        const auto* c = reinterpret_cast<const uint8_t*>(addr);
        if (c[0] == 0xCC || c[0] == 0xF4 || (c[0] == 0xCD && c[1] == 0x03) || (c[0] == 0x0F && c[1] == 0x0B)) {
            outWasTrap = true;
            return false;
        }

        // E9 rel32 (direct or standard hotpatch/thunk prefix)
        size_t e9Off = static_cast<size_t>(-1);
        if (c[0] == 0xE9) e9Off = 0;
        else if (c[0] == 0x8B && c[1] == 0xFF && c[2] == 0xE9) e9Off = 2;
        else if (c[0] == 0x45 && c[1] == 0x33 && c[2] == 0xC0 && c[3] == 0xE9) e9Off = 3;
        else if (c[0] == 0x41 && c[1] == 0xB9 && c[6] == 0xE9) e9Off = 6;
        if (e9Off != static_cast<size_t>(-1)) {
            int32_t disp = 0;
            memcpy(&disp, c + e9Off + 1, sizeof(int32_t));
            outTarget = addr + e9Off + 5ULL + static_cast<intptr_t>(disp);
            return true;
        }

        // EB rel8 short jump
        if (c[0] == 0xEB) {
            int8_t disp8 = static_cast<int8_t>(c[1]);
            outTarget = addr + 2ULL + static_cast<intptr_t>(disp8);
            return true;
        }

        // 48 FF 25 / FF 25 [rip + disp32] indirect jump
        size_t ffOff = (c[0] == 0x48 && c[1] == 0xFF && c[2] == 0x25) ? 1 :
                       ((c[0] == 0xFF && c[1] == 0x25) ? 0 : static_cast<size_t>(-1));
        if (ffOff != static_cast<size_t>(-1)) {
            int32_t disp = 0;
            memcpy(&disp, c + ffOff + 2, sizeof(int32_t));
            uintptr_t slotAddr = addr + ffOff + 6ULL + static_cast<intptr_t>(disp);
            if (!IsReadableMem(reinterpret_cast<const void*>(slotAddr), sizeof(uintptr_t))) {
                outWasTrap = true;
                return false;
            }
            outTarget = *reinterpret_cast<const uintptr_t*>(slotAddr);
            return true;
        }

        // mov rax, imm64 ; jmp/call/push-ret
        if (c[0] == 0x48 && c[1] == 0xB8 &&
            ((c[10] == 0xFF && (c[11] == 0xE0 || c[11] == 0xD0)) || (c[10] == 0x50 && c[11] == 0xC3))) {
            memcpy(&outTarget, c + 2, sizeof(uintptr_t));
            return true;
        }

        // mov r10/r11, imm64 ; jmp r10/r11
        if (c[0] == 0x49 && (c[1] == 0xBB || c[1] == 0xBA) &&
            c[10] == 0x41 && c[11] == 0xFF && (c[12] == 0xE3 || c[12] == 0xE2)) {
            memcpy(&outTarget, c + 2, sizeof(uintptr_t));
            return true;
        }

        // push rax ; mov rax, imm64 ; xchg [rsp], rax ; ret
        if (c[0] == 0x50 && c[1] == 0x48 && c[2] == 0xB8 &&
            c[11] == 0x48 && c[12] == 0x87 && c[13] == 0x04 && c[14] == 0x24 && c[15] == 0xC3) {
            memcpy(&outTarget, c + 3, sizeof(uintptr_t));
            return true;
        }

        // push imm32 ; ret
        if (c[0] == 0x68 && c[5] == 0xC3) {
            uint32_t tgt32 = 0;
            memcpy(&tgt32, c + 1, sizeof(uint32_t));
            outTarget = static_cast<uintptr_t>(tgt32);
            return true;
        }

        return false;
    }

    void PoisonGuardMatrix(uint64_t reasonBits) {
        g_tamperReasons.fetch_or(reasonBits, std::memory_order_acq_rel);
        uint64_t poison = HavsizCrypto::SplitMix64(__rdtsc() ^ reasonBits ^ 0xDEAD1337C0DEBEEFULL) | 1ULL;
        g_guardA.store(poison, std::memory_order_release);
        g_guardMirror.store(poison, std::memory_order_release); // breaks ~cookie invariant intentionally
    }

    void InitGuardMatrix(uint64_t k0, uint64_t k1) {
        uint64_t cookie = HavsizCrypto::SipHashU64(__rdtsc() ^ GetTickCount64() ^ BUILD_SEED, k0, k1) | 3ULL;
        uint64_t a = HavsizCrypto::SplitMix64(cookie ^ k0) | 1ULL;
        uint64_t b = HavsizCrypto::SplitMix64(cookie ^ k1) | 1ULL;
        uint64_t c = cookie ^ a ^ b;
        g_guardSeq.store(0, std::memory_order_release);
        g_epochCounter.store(1, std::memory_order_release);
        g_guardExpectedCookie.store(cookie, std::memory_order_release);
        g_guardA.store(a, std::memory_order_release);
        g_guardB.store(b, std::memory_order_release);
        g_guardC.store(c, std::memory_order_release);
        g_guardMirror.store(~cookie, std::memory_order_release);
        g_epochNonce.store(HavsizCrypto::SplitMix64(cookie ^ 0x9E3779B97F4A7C15ULL) | 1ULL, std::memory_order_release);
    }

    struct GuardSnapshot {
        uint64_t a, b, c, mir, exp, epoch;
    };

    inline GuardSnapshot ReadGuardSnapshot() {
        GuardSnapshot snap{};
        for (int tries = 0; tries < 4096; ++tries) {
            uint64_t s1 = g_guardSeq.load(std::memory_order_acquire);
            if (s1 & 1ULL) {
                _mm_pause();
                continue;
            }
            snap.exp   = g_guardExpectedCookie.load(std::memory_order_acquire);
            snap.a     = g_guardA.load(std::memory_order_acquire);
            snap.b     = g_guardB.load(std::memory_order_acquire);
            snap.c     = g_guardC.load(std::memory_order_acquire);
            snap.mir   = g_guardMirror.load(std::memory_order_acquire);
            snap.epoch = g_epochNonce.load(std::memory_order_acquire);
            std::atomic_thread_fence(std::memory_order_acquire);
            uint64_t s2 = g_guardSeq.load(std::memory_order_acquire);
            if (s1 == s2) return snap;
        }
        return snap;
    }

    bool CheckGuardMatrixHealthy() {
        if (!g_sealed.load(std::memory_order_acquire)) return false;
        if (g_tamperReasons.load(std::memory_order_acquire) != TR_NONE) return false;
        GuardSnapshot snap = ReadGuardSnapshot();
        if (snap.exp == 0ULL || (snap.a ^ snap.b ^ snap.c) != snap.exp || snap.mir != ~snap.exp) {
            PoisonGuardMatrix(TR_GUARD_MATRIX_CORRUPT);
            return false;
        }
        return true;
    }

    bool VerifyVaultSelf() {
        if (!g_vaultPage || g_vaultTotalSize < sizeof(ChunkVaultHeader)) return false;

        const auto* hdr = reinterpret_cast<const ChunkVaultHeader*>(g_vaultPage);
        if (hdr->magic != kVaultMagic || hdr->chunkSize != kTextChunkBytes) return false;

        size_t expectedSz = sizeof(ChunkVaultHeader) +
                            static_cast<size_t>(hdr->chunkCount) * sizeof(uint64_t) +
                            static_cast<size_t>(hdr->pdataFuncCount) * sizeof(PdataFuncSeal) +
                            static_cast<size_t>(hdr->regFuncCount) * sizeof(uint64_t);
        if (expectedSz != g_vaultTotalSize) return false;

        // Pace full ~100 KB vault SipHash + NtQueryVirtualMemory to 5 Hz (200 ms) so
        // per-frame ExecutePermit checks in hkPresent/ESP_Render never burn ~300 KB/frame on the render thread.
        static std::atomic<ULONGLONG> s_lastVaultCheckMs{0};
        static std::atomic<bool>      s_lastVaultOk{false};
        const ULONGLONG nowMs = GetTickCount64();
        const ULONGLONG prevMs = s_lastVaultCheckMs.load(std::memory_order_relaxed);
        if (s_lastVaultOk.load(std::memory_order_acquire) &&
            prevMs != 0ULL && nowMs >= prevMs && (nowMs - prevMs) < 200ULL) {
            return true;
        }

        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), g_vaultPage, &mbi)) {
            s_lastVaultOk.store(false, std::memory_order_release);
            return false;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            s_lastVaultOk.store(false, std::memory_order_release);
            return false;
        }
        if ((mbi.Protect & 0xFFu) != PAGE_READONLY) {
            s_lastVaultOk.store(false, std::memory_order_release);
            return false;
        }

        const uint8_t* bodyStart = reinterpret_cast<const uint8_t*>(g_vaultPage) + sizeof(ChunkVaultHeader);
        size_t bodyLen = g_vaultTotalSize - sizeof(ChunkVaultHeader);
        uint64_t digest = HavsizCrypto::SipHash24(bodyStart, bodyLen, hdr->sipK0 ^ 0x1337A55AULL, hdr->sipK1 ^ 0xCAFE5AA5ULL) | 1ULL;
        const bool ok = (digest == hdr->bodyDigest);
        s_lastVaultOk.store(ok, std::memory_order_release);
        s_lastVaultCheckMs.store(nowMs, std::memory_order_relaxed);
        return ok;
    }

    inline const uint64_t* VaultChunks(const ChunkVaultHeader* hdr) {
        return reinterpret_cast<const uint64_t*>(reinterpret_cast<const uint8_t*>(hdr) + sizeof(ChunkVaultHeader));
    }

    inline const PdataFuncSeal* VaultPdataFuncs(const ChunkVaultHeader* hdr) {
        return reinterpret_cast<const PdataFuncSeal*>(VaultChunks(hdr) + hdr->chunkCount);
    }

    inline const uint64_t* VaultRegFuncHashes(const ChunkVaultHeader* hdr) {
        return reinterpret_cast<const uint64_t*>(VaultPdataFuncs(hdr) + hdr->pdataFuncCount);
    }

    bool VerifyChunkAt(const ChunkVaultHeader* hdr, uint32_t chunkIdx) {
        if (!hdr || chunkIdx >= hdr->chunkCount) return false;
        const uint64_t* chunkHashes = VaultChunks(hdr);
        uint32_t cur = 0;
        for (size_t s = 0; s < g_execSectionCount; ++s) {
            uint32_t secChunks = static_cast<uint32_t>((g_execSections[s].size + kTextChunkBytes - 1u) / kTextChunkBytes);
            if (chunkIdx < cur + secChunks) {
                uint32_t localIdx = chunkIdx - cur;
                size_t off = static_cast<size_t>(localIdx) * kTextChunkBytes;
                size_t len = std::min<size_t>(kTextChunkBytes, g_execSections[s].size - off);
                const uint8_t* ptr = reinterpret_cast<const uint8_t*>(g_execSections[s].start + off);
                uint64_t got = HavsizCrypto::SipHash24(ptr, len, hdr->sipK0, hdr->sipK1) | 1ULL;
                uint64_t exp = chunkHashes[chunkIdx] ^ ChunkSalt(chunkIdx, hdr->vaultMask);
                return got == exp;
            }
            cur += secChunks;
        }
        return false;
    }

    bool VerifyPdataFuncAt(const ChunkVaultHeader* hdr, uint32_t funcIdx) {
        if (!hdr || funcIdx >= hdr->pdataFuncCount) return false;
        const PdataFuncSeal* seals = VaultPdataFuncs(hdr);
        const PdataFuncSeal& sf = seals[funcIdx];
        if (sf.endRva <= sf.beginRva) return false;
        uintptr_t fnAddr = g_imageBase + static_cast<uintptr_t>(sf.beginRva);
        size_t fnLen = static_cast<size_t>(sf.endRva - sf.beginRva);
        if (!IsInExecSections(fnAddr)) return false;
        uint64_t got = HavsizCrypto::SipHash24(reinterpret_cast<const void*>(fnAddr), fnLen, hdr->sipK0, hdr->sipK1) | 1ULL;
        uint64_t exp = sf.maskedSipHash ^ FuncSalt(funcIdx, hdr->vaultMask);
        return got == exp;
    }

    inline bool InlineQuickDebugCheck() {
#ifdef _WIN64
        const auto* peb = reinterpret_cast<const uint8_t*>(__readgsqword(0x60));
        if (!peb) return false;
        if (peb[0x02] != 0) {
            PoisonGuardMatrix(TR_DEBUG_PEB_FLAG);
            return false;
        }
        uint32_t ntGlobal = *reinterpret_cast<const uint32_t*>(peb + 0xBC);
        if ((ntGlobal & 0x70u) != 0) {
            PoisonGuardMatrix(TR_DEBUG_PEB_FLAG);
            return false;
        }
        uint8_t kdFlags = *reinterpret_cast<const volatile uint8_t*>(0x7FFE02D4ULL);
        if ((kdFlags & 0x01u) != 0) {
            PoisonGuardMatrix(TR_DEBUG_KERNEL);
            return false;
        }
#endif
        return true;
    }

} // namespace

bool HasSuspiciousHookOpcodes(const uint8_t* code, size_t len, uintptr_t ownModStart, uintptr_t ownModEnd) {
    if (!code || len < 5) return true;

    // 1. Software breakpoint / trap / halt instructions at function entry
    if (code[0] == 0xCC || code[0] == 0xF4) return true;
    if (code[0] == 0xCD && code[1] == 0x03) return true;
    if (code[0] == 0x0F && code[1] == 0x0B) return true;

    // 2. mov rax/r10/r11, imm64 + jmp/call/push-ret detour trampolines
    if (len >= 12 && code[0] == 0x48 && code[1] == 0xB8 &&
        ((code[10] == 0xFF && (code[11] == 0xE0 || code[11] == 0xD0)) ||
         (code[10] == 0x50 && code[11] == 0xC3))) {
        return true;
    }
    if (len >= 13 && code[0] == 0x49 && (code[1] == 0xBB || code[1] == 0xBA) &&
        code[10] == 0x41 && code[11] == 0xFF && (code[12] == 0xE3 || code[12] == 0xE2)) {
        return true;
    }

    // 3. push rax; mov rax, imm64; xchg [rsp], rax; ret
    if (len >= 16 && code[0] == 0x50 && code[1] == 0x48 && code[2] == 0xB8) {
        return true;
    }

    // 4. push imm32; ret
    if (len >= 6 && code[0] == 0x68 && code[5] == 0xC3) {
        return true;
    }

    // 5. E9 rel32 jump at verified instruction boundaries only:
    //    Only allow if target lies strictly inside [ownModStart, ownModEnd)
    auto checkE9At = [&](size_t off) -> bool {
        if (off + 5 <= len && code[off] == 0xE9) {
            int32_t disp = 0;
            memcpy(&disp, code + off + 1, sizeof(int32_t));
            uintptr_t target = reinterpret_cast<uintptr_t>(code + off) + 5ULL + static_cast<intptr_t>(disp);
            if (ownModStart == 0 || target < ownModStart || target >= ownModEnd) {
                return true;
            }
        }
        return false;
    };
    if (checkE9At(0)) return true;
    if (len >= 7 && code[0] == 0x8B && code[1] == 0xFF && checkE9At(2)) return true;
    if (len >= 8 && code[0] == 0x45 && code[1] == 0x33 && code[2] == 0xC0 && checkE9At(3)) return true;
    if (len >= 11 && code[0] == 0x41 && code[1] == 0xB9 && checkE9At(6)) return true;

    // 6. FF 25 / 48 FF 25 [rip+0] inline absolute hook (disp32 == 0 or target outside PEB image)
    size_t ffOff = (code[0] == 0x48 && code[1] == 0xFF && code[2] == 0x25) ? 1 :
                   ((code[0] == 0xFF && code[1] == 0x25) ? 0 : static_cast<size_t>(-1));
    if (ffOff != static_cast<size_t>(-1) && len >= ffOff + 6) {
        int32_t disp = 0;
        memcpy(&disp, code + ffOff + 2, sizeof(int32_t));
        if (disp == 0) {
            return true; // inline `jmp [rip+0]; dq target`
        }
    }

    return false;
}

static bool VerifyExternalApiCleanImpl(HMODULE expectedMod, const void* fnPtr, bool allowSignedOverlay) {
    if (!expectedMod || !fnPtr) return false;
    uintptr_t fnAddr = reinterpret_cast<uintptr_t>(fnPtr);

    uintptr_t modBase = 0, modEnd = 0, execStart = 0, execEnd = 0;
    if (!GetModuleRanges(expectedMod, modBase, modEnd, execStart, execEnd)) {
        return false;
    }

    // Must reside inside expectedMod's executable section (blocks EAT hooks)
    if (fnAddr < execStart || fnAddr >= execEnd) {
        PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
        return false;
    }

    uintptr_t cur = fnAddr;
    for (int hop = 0; hop < 4; ++hop) {
        uintptr_t nextTarget = 0;
        bool wasTrap = false;
        if (!ResolveSingleDetourHop(cur, nextTarget, wasTrap)) {
            if (wasTrap) {
                PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
                return false;
            }
            // Reached a non-branch function body/prologue
            break;
        }
        if (!nextTarget || nextTarget < 0x10000ULL) {
            PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
            return false;
        }
        cur = nextTarget;
        if (hop == 3) {
            // Too many chained detours -> fail-closed unless final target already verified clean below
            uintptr_t dummy = 0;
            if (ResolveSingleDetourHop(cur, dummy, wasTrap) || wasTrap) {
                PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
                return false;
            }
        }
    }

    if (!IsReadableMem(reinterpret_cast<const void*>(cur), 16)) {
        PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
        return false;
    }

    // 1. Inside expected system module's own .text
    if (cur >= execStart && cur < execEnd) {
        if (HasSuspiciousHookOpcodes(reinterpret_cast<const uint8_t*>(cur), 16, execStart, execEnd)) {
            PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
            return false;
        }
        return true;
    }

    // 2. Outside expectedMod: locate PEB image owning the final target
    HMODULE tgtMod = nullptr;
    size_t tgtImgSz = 0;
    uintptr_t tStart = 0, tEnd = 0;
    bool isWinSys = false;
    wchar_t diskPath[MAX_PATH]{};
    if (!FindPebImageDetailed(cur, &tgtMod, &tgtImgSz, &tStart, &tEnd, &isWinSys, diskPath, MAX_PATH)) {
        PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
        return false;
    }

    if (isWinSys) {
        if (!IsStrictReadOnlyExecPage(cur) ||
            HasSuspiciousHookOpcodes(reinterpret_cast<const uint8_t*>(cur), 16, tStart, tEnd)) {
            PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
            return false;
        }
        return true;
    }

    // 3. Signed trusted overlay (Valve Steam, NVIDIA, Discord, AMD, Intel, OBS) for input/loader APIs ONLY
    if (allowSignedOverlay && VerifyTrustedSignedPebModule(cur, tgtMod, tgtImgSz, tStart, tEnd, diskPath)) {
        return true;
    }

    PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
    return false;
}

bool VerifyExternalApiClean(HMODULE expectedMod, const void* fnPtr, const char* dbgTag) {
    (void)dbgTag;
    return VerifyExternalApiCleanImpl(expectedMod, fnPtr, false);
}

void CaptureModuleLayoutSync(HMODULE hSelfBase) {
    if (g_layoutCaptured.load(std::memory_order_acquire)) return;

    uintptr_t base = reinterpret_cast<uintptr_t>(hSelfBase);
    if (!base) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(&CaptureModuleLayoutSync), &mbi, sizeof(mbi)) && mbi.AllocationBase) {
            base = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        }
    }
    if (!base) return;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
        return;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return;
    }

    g_imageBase = base;
    g_imageSize = static_cast<size_t>(nt->OptionalHeader.SizeOfImage);
    g_execSectionCount = 0;
    g_roSectionCount   = 0;
    g_rwSectionCount   = 0;

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        size_t sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (sz == 0) continue;
        uintptr_t secStart = base + sec[i].VirtualAddress;

        char name[9]{};
        memcpy(name, sec[i].Name, 8);
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
            !(sec[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
            if (g_execSectionCount < kMaxExecSections) {
                g_execSections[g_execSectionCount++] = { secStart, sz };
            }
        } else if ((sec[i].Characteristics & IMAGE_SCN_MEM_READ) &&
                   !(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE) &&
                   !(sec[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
            bool isStaticRo = (strncmp(name, ".rdata", 6) == 0) ||
                              (strncmp(name, ".pdata", 6) == 0) ||
                              (strncmp(name, ".xdata", 6) == 0);
            if (isStaticRo && g_roSectionCount < kMaxRoSections) {
                g_roSections[g_roSectionCount++] = { secStart, sz, 0ULL };
            }
        } else if ((sec[i].Characteristics & IMAGE_SCN_MEM_WRITE) &&
                   !(sec[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
            bool skipSection = (strncmp(name, ".reloc", 6) == 0) ||
                               (strncmp(name, ".rsrc", 5) == 0);
            if (!skipSection && g_rwSectionCount < kMaxRwSections) {
                g_rwSections[g_rwSectionCount++] = { secStart, sz };
            }
        }
    }

    const auto& excDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (excDir.VirtualAddress && excDir.Size &&
        static_cast<size_t>(excDir.VirtualAddress) + excDir.Size <= g_imageSize) {
        g_pdataBase = base + excDir.VirtualAddress;
        g_pdataSize = excDir.Size;
    }

    const auto& iatDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    if (iatDir.VirtualAddress && iatDir.Size &&
        static_cast<size_t>(iatDir.VirtualAddress) + iatDir.Size <= g_imageSize) {
        g_iatBase = base + iatDir.VirtualAddress;
        g_iatSize = iatDir.Size;
    }

    g_layoutCaptured.store(g_execSectionCount > 0, std::memory_order_release);
}

void WaitForManualMapStabilize() {
    if (!g_layoutCaptured.load(std::memory_order_acquire)) {
        CaptureModuleLayoutSync(nullptr);
    }
    if (!g_layoutCaptured.load(std::memory_order_acquire) || !g_imageBase || g_execSectionCount == 0) {
        return;
    }

    // If present in PEB (LoadLibrary / unit test EXE), protections are already finalized
    if (IsPebModulePresent(g_imageBase)) {
        return;
    }

    // Manual-mapped image: wait up to 400ms until ManualMapInjectBuffer finishes
    // wiping DOS header and locking .text (PAGE_EXECUTE_READ) and .rdata/.pdata (PAGE_READONLY).
    const auto* dos = reinterpret_cast<const volatile IMAGE_DOS_HEADER*>(g_imageBase);
    for (int i = 0; i < 200; ++i) {
        MEMORY_BASIC_INFORMATION mbi{};
        bool textRx = IndirectSyscall::QueryVirtual(
            reinterpret_cast<HANDLE>(-1),
            reinterpret_cast<LPCVOID>(g_execSections[g_execSectionCount - 1u].start),
            &mbi) && ((mbi.Protect & 0xFFu) == PAGE_EXECUTE_READ);
        bool roOk = true;
        if (g_roSectionCount > 0) {
            MEMORY_BASIC_INFORMATION roMbi{};
            roOk = IndirectSyscall::QueryVirtual(
                reinterpret_cast<HANDLE>(-1),
                reinterpret_cast<LPCVOID>(g_roSections[g_roSectionCount - 1u].start),
                &roMbi) && ((roMbi.Protect & 0xFFu) == PAGE_READONLY);
        }
        bool hdrWiped = (dos->e_magic != IMAGE_DOS_SIGNATURE);
        if (textRx && roOk && hdrWiped) {
            break;
        }
        Sleep(2);
    }
}

void RegisterProtectedFunction(const char* tag, const void* fnPtr, size_t minWindow) {
    if (!fnPtr) return;
    uintptr_t addr = reinterpret_cast<uintptr_t>(fnPtr);
    size_t cur = g_regFuncCount.load(std::memory_order_acquire);
    for (size_t i = 0; i < cur; ++i) {
        if (g_regFuncs[i].addr == addr) return;
    }
    if (cur >= kMaxRegFuncs) return;

    size_t idx = g_regFuncCount.fetch_add(1, std::memory_order_acq_rel);
    if (idx >= kMaxRegFuncs) {
        g_regFuncCount.store(kMaxRegFuncs, std::memory_order_release);
        return;
    }

    size_t win = minWindow ? minWindow : 64u;
    if (win > 512u) win = 512u;
    g_regFuncs[idx] = { tag ? tag : "fn", addr, win, 0ULL };
}

void RegisterProtectedThread(DWORD tid, HANDLE hThreadDupOrPseudo) {
    if (!tid) tid = GetCurrentThreadId();
    while (g_threadLock.test_and_set(std::memory_order_acquire)) _mm_pause();

    size_t cnt = g_threadCount.load(std::memory_order_relaxed);
    for (size_t i = 0; i < cnt; ++i) {
        if (g_threads[i].tid == tid) {
            g_threadLock.clear(std::memory_order_release);
            return;
        }
    }
    if (cnt < kMaxProtectedThreads) {
        HANDLE hReal = nullptr;
        if (hThreadDupOrPseudo && hThreadDupOrPseudo != GetCurrentThread()) {
            DuplicateHandle(GetCurrentProcess(), hThreadDupOrPseudo, GetCurrentProcess(), &hReal,
                            THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, 0);
        } else {
            hReal = OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
        }
        if (hReal) {
            g_threads[cnt] = { tid, hReal };
            g_threadCount.store(cnt + 1, std::memory_order_release);
        }
    }

    g_threadLock.clear(std::memory_order_release);
}

bool SealFullCodeAndTables() {
    if (g_sealed.load(std::memory_order_acquire)) {
        return IsHealthy();
    }

    WaitForManualMapStabilize();

    if (!g_layoutCaptured.load(std::memory_order_acquire) || g_execSectionCount == 0) {
        PoisonGuardMatrix(TR_NOT_INITIALIZED);
        return false;
    }

    (void)IndirectSyscall::GetState();
    if (!IndirectSyscall::VerifyStubIntegrity()) {
        PoisonGuardMatrix(TR_SYSCALL_TAMPERED);
        return false;
    }

    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    uint64_t entropy = __rdtsc() ^ GetTickCount64() ^ static_cast<uint64_t>(qpc.QuadPart) ^
                       reinterpret_cast<uintptr_t>(&g_vaultPage) ^ g_imageBase ^ BUILD_SEED;
    uint64_t k0   = HavsizCrypto::SplitMix64(entropy ^ 0x41454749535F4B30ULL);
    uint64_t k1   = HavsizCrypto::SplitMix64(entropy ^ 0x41454749535F4B31ULL);
    uint64_t mask = HavsizCrypto::SplitMix64(entropy ^ 0x9E3779B97F4A7C15ULL) | 1ULL;

    // 1. Count total 256-byte chunks across ALL executable sections
    uint32_t totalChunks = 0;
    for (size_t s = 0; s < g_execSectionCount; ++s) {
        totalChunks += static_cast<uint32_t>((g_execSections[s].size + kTextChunkBytes - 1u) / kTextChunkBytes);
    }

    // 2. Count valid .pdata RUNTIME_FUNCTION entries inside our executable code
    struct TempPdata {
        uint32_t b;
        uint32_t e;
    };
    uint32_t validFuncCount = 0;
    if (g_pdataBase && g_pdataSize >= 12) {
        size_t totalEntries = g_pdataSize / 12u;
        const auto* rf = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(g_pdataBase);
        for (size_t i = 0; i < totalEntries; ++i) {
            if (rf[i].EndAddress > rf[i].BeginAddress &&
                IsInExecSections(g_imageBase + rf[i].BeginAddress) &&
                IsInExecSections(g_imageBase + rf[i].EndAddress - 1u)) {
                ++validFuncCount;
            }
        }
    }

    RegisterProtectedFunction("Aegis_StepInc",    reinterpret_cast<const void*>(&StepIncrementalIntegrity), 256);
    RegisterProtectedFunction("Aegis_EvalInt",    reinterpret_cast<const void*>(&EvaluateIntegrityPermit), 192);
    RegisterProtectedFunction("Aegis_EvalExec",   reinterpret_cast<const void*>(&EvaluateExecutionPermit), 192);
    RegisterProtectedFunction("Aegis_ExtClean",   reinterpret_cast<const void*>(&VerifyExternalApisClean), 256);
    RegisterProtectedFunction("Aegis_CodeProt",   reinterpret_cast<const void*>(&VerifyCodePageProtections), 256);
    RegisterProtectedFunction("Aegis_DbgCheck",   reinterpret_cast<const void*>(&VerifyDebuggerPresence), 256);
    RegisterProtectedFunction("Aegis_Healthy",    reinterpret_cast<const void*>(&IsHealthy), 96);

    size_t regCount = g_regFuncCount.load(std::memory_order_acquire);
    if (regCount > kMaxRegFuncs) regCount = kMaxRegFuncs;

    size_t vaultSize = sizeof(ChunkVaultHeader) +
                       static_cast<size_t>(totalChunks) * sizeof(uint64_t) +
                       static_cast<size_t>(validFuncCount) * sizeof(PdataFuncSeal) +
                       regCount * sizeof(uint64_t);

    void* vaultMem = IndirectSyscall::AllocVirtual(vaultSize, PAGE_READWRITE);
    if (!vaultMem) {
        PoisonGuardMatrix(TR_VAULT_TAMPERED);
        return false;
    }
    SecureZeroMemory(vaultMem, vaultSize);

    auto* hdr = reinterpret_cast<ChunkVaultHeader*>(vaultMem);
    hdr->magic          = kVaultMagic;
    hdr->sipK0          = k0;
    hdr->sipK1          = k1;
    hdr->vaultMask      = mask;
    hdr->chunkSize      = kTextChunkBytes;
    hdr->chunkCount     = totalChunks;
    hdr->pdataFuncCount = validFuncCount;
    hdr->regFuncCount   = static_cast<uint32_t>(regCount);

    // 3. Hash 100% of .text in 256-byte chunks + master SHA-256 over .text + .pdata + .rdata
    HavsizCrypto::Sha256 masterSha;
    uint64_t* chunkOut = const_cast<uint64_t*>(VaultChunks(hdr));
    uint32_t cIdx = 0;
    for (size_t s = 0; s < g_execSectionCount; ++s) {
        const uint8_t* secPtr = reinterpret_cast<const uint8_t*>(g_execSections[s].start);
        size_t secLen = g_execSections[s].size;
        masterSha.Update(secPtr, secLen);

        size_t off = 0;
        while (off < secLen && cIdx < totalChunks) {
            size_t take = std::min<size_t>(kTextChunkBytes, secLen - off);
            uint64_t h = HavsizCrypto::SipHash24(secPtr + off, take, k0, k1) | 1ULL;
            chunkOut[cIdx] = h ^ ChunkSalt(cIdx, mask);
            ++cIdx;
            off += take;
        }
    }

    // 4. Hash read-only sections (.rdata, .pdata, .xdata) and include in master SHA-256
    for (size_t r = 0; r < g_roSectionCount; ++r) {
        const uint8_t* rPtr = reinterpret_cast<const uint8_t*>(g_roSections[r].start);
        g_roSections[r].sipHash = HavsizCrypto::SipHash24(rPtr, g_roSections[r].size, k0, k1) | 1ULL;
        masterSha.Update(rPtr, g_roSections[r].size);
    }

    // 5. Hash DIR[IAT] and validate every non-null IAT target resides inside a real PEB DLL
    if (g_iatBase && g_iatSize >= sizeof(uintptr_t)) {
        const auto* slots = reinterpret_cast<const uintptr_t*>(g_iatBase);
        size_t slotCount = g_iatSize / sizeof(uintptr_t);
        for (size_t i = 0; i < slotCount; ++i) {
            if (slots[i] != 0) {
                bool inExec = false;
                bool isSys  = false;
                if (!IsReadableMem(reinterpret_cast<const void*>(slots[i]), 1) ||
                    !IsAddressInAnyPebModule(slots[i], &inExec, &isSys)) {
                    IndirectSyscall::FreeVirtual(vaultMem);
                    PoisonGuardMatrix(TR_IAT_TAMPERED);
                    return false;
                }
                if (IsExecutableMem(reinterpret_cast<const void*>(slots[i])) && !inExec) {
                    IndirectSyscall::FreeVirtual(vaultMem);
                    PoisonGuardMatrix(TR_IAT_TAMPERED);
                    return false;
                }
            }
        }
        hdr->iatSipHash = HavsizCrypto::SipHash24(reinterpret_cast<const void*>(g_iatBase), g_iatSize, k0, k1) | 1ULL;
        masterSha.Update(reinterpret_cast<const void*>(g_iatBase), g_iatSize);
    }

    masterSha.Final(hdr->masterSha256);
    hdr->masterCodeHash = HavsizCrypto::SipHash24(hdr->masterSha256, sizeof(hdr->masterSha256), k0, k1) | 1ULL;

    // 6. Seal ALL .pdata RUNTIME_FUNCTIONs
    PdataFuncSeal* funcOut = const_cast<PdataFuncSeal*>(VaultPdataFuncs(hdr));
    if (validFuncCount > 0 && g_pdataBase) {
        size_t totalEntries = g_pdataSize / 12u;
        const auto* rf = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(g_pdataBase);
        uint32_t fIdx = 0;
        for (size_t i = 0; i < totalEntries && fIdx < validFuncCount; ++i) {
            if (rf[i].EndAddress > rf[i].BeginAddress &&
                IsInExecSections(g_imageBase + rf[i].BeginAddress) &&
                IsInExecSections(g_imageBase + rf[i].EndAddress - 1u)) {
                uintptr_t fnPtr = g_imageBase + rf[i].BeginAddress;
                size_t fnLen = static_cast<size_t>(rf[i].EndAddress - rf[i].BeginAddress);
                uint64_t fh = HavsizCrypto::SipHash24(reinterpret_cast<const void*>(fnPtr), fnLen, k0, k1) | 1ULL;
                funcOut[fIdx].beginRva      = rf[i].BeginAddress;
                funcOut[fIdx].endRva        = rf[i].EndAddress;
                funcOut[fIdx].maskedSipHash = fh ^ FuncSalt(fIdx, mask);
                ++fIdx;
            }
        }
    }

    // 7. Seal explicitly registered critical functions + verify clean entry prologues
    uint64_t* regOut = const_cast<uint64_t*>(VaultRegFuncHashes(hdr));
    for (size_t i = 0; i < regCount; ++i) {
        uintptr_t addr = g_regFuncs[i].addr;
        if (!IsInExecSections(addr)) {
            IndirectSyscall::FreeVirtual(vaultMem);
            PoisonGuardMatrix(TR_REG_FUNC_HOOKED);
            return false;
        }
        size_t avail = 0;
        for (size_t s = 0; s < g_execSectionCount; ++s) {
            if (addr >= g_execSections[s].start && addr < g_execSections[s].start + g_execSections[s].size) {
                avail = g_execSections[s].start + g_execSections[s].size - addr;
                break;
            }
        }
        size_t len = std::min<size_t>(g_regFuncs[i].len, avail);
        g_regFuncs[i].len = len;
        if (len < 5 || HasSuspiciousHookOpcodes(reinterpret_cast<const uint8_t*>(addr), std::min<size_t>(len, 16u),
                                                g_execSections[0].start, g_execSections[0].start + g_execSections[0].size)) {
            IndirectSyscall::FreeVirtual(vaultMem);
            PoisonGuardMatrix(TR_REG_FUNC_HOOKED);
            return false;
        }
        uint64_t rh = HavsizCrypto::SipHash24(reinterpret_cast<const void*>(addr), len, k0, k1) | 1ULL;
        g_regFuncs[i].sipHash = rh;
        regOut[i] = rh ^ mask;
    }

    // 8. Finalize Vault body digest & lock Vault to PAGE_READONLY
    const uint8_t* bodyStart = reinterpret_cast<const uint8_t*>(vaultMem) + sizeof(ChunkVaultHeader);
    size_t bodyLen = vaultSize - sizeof(ChunkVaultHeader);
    hdr->bodyDigest = HavsizCrypto::SipHash24(bodyStart, bodyLen, k0 ^ 0x1337A55AULL, k1 ^ 0xCAFE5AA5ULL) | 1ULL;

    ULONG oldProt = 0;
    if (!IndirectSyscall::ProtectVirtual(vaultMem, vaultSize, PAGE_READONLY, &oldProt)) {
        IndirectSyscall::FreeVirtual(vaultMem);
        PoisonGuardMatrix(TR_VAULT_TAMPERED);
        return false;
    }

    g_vaultPage      = vaultMem;
    g_vaultTotalSize = vaultSize;
    g_vaultKey0      = k0;
    g_vaultKey1      = k1;
    g_vaultMask      = mask;
    g_masterCodeHash = hdr->masterCodeHash;

    InitGuardMatrix(k0, k1);
    g_tamperReasons.store(TR_NONE, std::memory_order_release);
    g_shuttingDown.store(false, std::memory_order_release);
    g_sealed.store(true, std::memory_order_release);

    // 9. Immediate baseline verification of external APIs, PEB consistency, System32 disk hashes & protections
    if (!VerifyCodePageProtections() || !VerifyPebIntegrityClean() || !VerifyExternalApisClean()) {
        return false;
    }
    return true;
}

void Shutdown() {
    g_shuttingDown.store(true, std::memory_order_release);
    g_sealed.store(false, std::memory_order_release);

    if (g_vaultPage) {
        ULONG oldProt = 0;
        IndirectSyscall::ProtectVirtual(g_vaultPage, g_vaultTotalSize, PAGE_READWRITE, &oldProt);
        HavsizCrypto::SecureWipe(g_vaultPage, g_vaultTotalSize);
        IndirectSyscall::FreeVirtual(g_vaultPage);
        g_vaultPage      = nullptr;
        g_vaultTotalSize = 0;
    }

    while (g_sysVaultLock.test_and_set(std::memory_order_acquire)) _mm_pause();
    if (g_sysVaultPage) {
        ULONG oldProt = 0;
        IndirectSyscall::ProtectVirtual(g_sysVaultPage, g_sysVaultSize, PAGE_READWRITE, &oldProt);
        HavsizCrypto::SecureWipe(g_sysVaultPage, g_sysVaultSize);
        IndirectSyscall::FreeVirtual(g_sysVaultPage);
        g_sysVaultPage = nullptr;
        g_sysVaultSize = 0;
    }
    g_sysVaultLock.clear(std::memory_order_release);

    while (g_trustedOverlayLock.test_and_set(std::memory_order_acquire)) _mm_pause();
    HavsizCrypto::SecureWipe(g_trustedOverlays, sizeof(g_trustedOverlays));
    g_trustedOverlayCount.store(0, std::memory_order_release);
    g_trustedOverlayLock.clear(std::memory_order_release);

    g_hookHwnd.store(nullptr, std::memory_order_release);
    g_expectedWndProc.store(0, std::memory_order_release);
    g_origWndProc.store(0, std::memory_order_release);

    while (g_threadLock.test_and_set(std::memory_order_acquire)) _mm_pause();
    size_t cnt = g_threadCount.load(std::memory_order_relaxed);
    for (size_t i = 0; i < cnt; ++i) {
        if (g_threads[i].handle) {
            CloseHandle(g_threads[i].handle);
            g_threads[i].handle = nullptr;
        }
    }
    g_threadCount.store(0, std::memory_order_release);
    g_threadLock.clear(std::memory_order_release);
}

bool VerifyFullTextSweep() {
    if (!g_sealed.load(std::memory_order_acquire) || !VerifyVaultSelf()) {
        PoisonGuardMatrix(TR_VAULT_TAMPERED);
        return false;
    }
    const auto* hdr = reinterpret_cast<const ChunkVaultHeader*>(g_vaultPage);
    for (uint32_t i = 0; i < hdr->chunkCount; ++i) {
        if (!VerifyChunkAt(hdr, i)) {
            PoisonGuardMatrix(TR_TEXT_CHUNK_MISMATCH);
            return false;
        }
    }

    // Recompute full master SHA-256 across .text + .rdata/.pdata/.xdata + DIR[IAT]
    HavsizCrypto::Sha256 sha;
    for (size_t s = 0; s < g_execSectionCount; ++s) {
        sha.Update(reinterpret_cast<const void*>(g_execSections[s].start), g_execSections[s].size);
    }
    for (size_t r = 0; r < g_roSectionCount; ++r) {
        sha.Update(reinterpret_cast<const void*>(g_roSections[r].start), g_roSections[r].size);
    }
    if (g_iatBase && g_iatSize >= sizeof(uintptr_t)) {
        sha.Update(reinterpret_cast<const void*>(g_iatBase), g_iatSize);
    }
    uint8_t digest[32]{};
    sha.Final(digest);
    if (!HavsizCrypto::ConstantTimeEqual(digest, hdr->masterSha256, 32)) {
        PoisonGuardMatrix(TR_TEXT_MASTER_MISMATCH);
        return false;
    }
    return true;
}

bool VerifyAllPdataFunctionsSweep() {
    if (!g_sealed.load(std::memory_order_acquire) || !VerifyVaultSelf()) {
        PoisonGuardMatrix(TR_VAULT_TAMPERED);
        return false;
    }
    const auto* hdr = reinterpret_cast<const ChunkVaultHeader*>(g_vaultPage);
    for (uint32_t i = 0; i < hdr->pdataFuncCount; ++i) {
        if (!VerifyPdataFuncAt(hdr, i)) {
            PoisonGuardMatrix(TR_PDATA_FUNC_MISMATCH);
            return false;
        }
    }
    return true;
}

bool VerifyRegisteredFunctions() {
    if (!g_sealed.load(std::memory_order_acquire) || !VerifyVaultSelf()) {
        PoisonGuardMatrix(TR_VAULT_TAMPERED);
        return false;
    }
    const auto* hdr = reinterpret_cast<const ChunkVaultHeader*>(g_vaultPage);
    const uint64_t* regHashes = VaultRegFuncHashes(hdr);
    for (uint32_t i = 0; i < hdr->regFuncCount; ++i) {
        const RegFuncEntry& rf = g_regFuncs[i];
        if (!rf.addr || !rf.len) continue;
        uint64_t got = HavsizCrypto::SipHash24(reinterpret_cast<const void*>(rf.addr), rf.len, hdr->sipK0, hdr->sipK1) | 1ULL;
        uint64_t exp = regHashes[i] ^ hdr->vaultMask;
        if (got != exp) {
            PoisonGuardMatrix(TR_REG_FUNC_HOOKED);
            return false;
        }
    }
    return true;
}

bool VerifyIatAndReadOnlyIntegrity() {
    if (!g_sealed.load(std::memory_order_acquire) || !VerifyVaultSelf()) {
        PoisonGuardMatrix(TR_VAULT_TAMPERED);
        return false;
    }
    const auto* hdr = reinterpret_cast<const ChunkVaultHeader*>(g_vaultPage);

    for (size_t r = 0; r < g_roSectionCount; ++r) {
        uint64_t h = HavsizCrypto::SipHash24(
            reinterpret_cast<const void*>(g_roSections[r].start),
            g_roSections[r].size,
            hdr->sipK0, hdr->sipK1) | 1ULL;
        if (h != g_roSections[r].sipHash) {
            PoisonGuardMatrix(TR_RODATA_TAMPERED);
            return false;
        }
    }

    if (g_iatBase && g_iatSize >= sizeof(uintptr_t)) {
        uint64_t h = HavsizCrypto::SipHash24(
            reinterpret_cast<const void*>(g_iatBase),
            g_iatSize,
            hdr->sipK0, hdr->sipK1) | 1ULL;
        if (h != hdr->iatSipHash) {
            PoisonGuardMatrix(TR_IAT_TAMPERED);
            return false;
        }
    }
    return true;
}

static bool BuildNtSystem32Path(const wchar_t* dllName, wchar_t outPath[MAX_PATH]) {
    if (!dllName || !*dllName) return false;
    const wchar_t* sysRoot = reinterpret_cast<const wchar_t*>(0x7FFE0030ULL);
    wchar_t rootBuf[160]{};
    bool ok = false;
    if (IsReadableMem(sysRoot, sizeof(wchar_t) * 6)) {
        size_t len = 0;
        while (len < 159 && sysRoot[len] != L'\0') {
            rootBuf[len] = sysRoot[len];
            ++len;
        }
        rootBuf[len] = L'\0';
        if (len >= 3 && rootBuf[1] == L':' && rootBuf[2] == L'\\') {
            ok = true;
        }
    }
    if (!ok) {
        const wchar_t fallback[] = L"C:\\Windows";
        memcpy(rootBuf, fallback, sizeof(fallback));
    }
    // Build \??\<NtSystemRoot>\System32\<dllName>
    size_t pos = 0;
    const wchar_t prefix[] = L"\\??\\";
    for (size_t i = 0; prefix[i] && pos < MAX_PATH - 1; ++i) outPath[pos++] = prefix[i];
    for (size_t i = 0; rootBuf[i] && pos < MAX_PATH - 1; ++i) outPath[pos++] = rootBuf[i];
    if (pos > 0 && outPath[pos - 1] != L'\\' && pos < MAX_PATH - 1) outPath[pos++] = L'\\';
    const wchar_t sub[] = L"System32\\";
    for (size_t i = 0; sub[i] && pos < MAX_PATH - 1; ++i) outPath[pos++] = sub[i];
    for (size_t i = 0; dllName[i] && pos < MAX_PATH - 1; ++i) outPath[pos++] = dllName[i];
    outPath[pos] = L'\0';
    return pos > 16;
}

static bool ReadAndRelocateDiskSystemDll(
    const wchar_t* dllName,
    uintptr_t liveBase,
    uint8_t*& outImgBuf,
    size_t& outImgSize) {
    outImgBuf  = nullptr;
    outImgSize = 0;
    if (!dllName || !liveBase) return false;

    wchar_t ntPath[MAX_PATH]{};
    if (!BuildNtSystem32Path(dllName, ntPath)) return false;

    HANDLE hFile = IndirectSyscall::OpenFileReadOnlyNt(ntPath);
    if (!hFile) return false;

    uint64_t fileSz64 = 0;
    if (!IndirectSyscall::GetFileSizeNt(hFile, fileSz64) || fileSz64 < 512ULL || fileSz64 > 64ULL * 1024ULL * 1024ULL) {
        IndirectSyscall::CloseHandleNt(hFile);
        return false;
    }

    size_t fileSz = static_cast<size_t>(fileSz64);
    uint8_t* raw = reinterpret_cast<uint8_t*>(IndirectSyscall::AllocVirtual(fileSz, PAGE_READWRITE));
    if (!raw) {
        IndirectSyscall::CloseHandleNt(hFile);
        return false;
    }

    size_t totalRead = 0;
    bool readOk = true;
    while (totalRead < fileSz) {
        ULONG want = static_cast<ULONG>(std::min<size_t>(1048576u, fileSz - totalRead));
        ULONG got  = 0;
        if (!IndirectSyscall::ReadFileChunkNt(hFile, raw + totalRead, want, totalRead, got) || got == 0) {
            readOk = false;
            break;
        }
        totalRead += got;
    }
    IndirectSyscall::CloseHandleNt(hFile);

    if (!readOk || totalRead < sizeof(IMAGE_DOS_HEADER)) {
        HavsizCrypto::SecureWipe(raw, fileSz);
        IndirectSyscall::FreeVirtual(raw);
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > totalRead) {
        HavsizCrypto::SecureWipe(raw, fileSz);
        IndirectSyscall::FreeVirtual(raw);
        return false;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        HavsizCrypto::SecureWipe(raw, fileSz);
        IndirectSyscall::FreeVirtual(raw);
        return false;
    }

    size_t imgSz = static_cast<size_t>(nt->OptionalHeader.SizeOfImage);
    if (imgSz < nt->OptionalHeader.SizeOfHeaders || imgSz > 64ULL * 1024ULL * 1024ULL) {
        HavsizCrypto::SecureWipe(raw, fileSz);
        IndirectSyscall::FreeVirtual(raw);
        return false;
    }

    uint8_t* img = reinterpret_cast<uint8_t*>(IndirectSyscall::AllocVirtual(imgSz, PAGE_READWRITE));
    if (!img) {
        HavsizCrypto::SecureWipe(raw, fileSz);
        IndirectSyscall::FreeVirtual(raw);
        return false;
    }
    SecureZeroMemory(img, imgSz);
    memcpy(img, raw, std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, totalRead));

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].SizeOfRawData == 0 ||
            static_cast<size_t>(sec[i].PointerToRawData) + sec[i].SizeOfRawData > totalRead) {
            continue;
        }
        size_t dstOff = sec[i].VirtualAddress;
        if (dstOff >= imgSz) continue;
        size_t copySz = std::min<size_t>(sec[i].SizeOfRawData, imgSz - dstOff);
        memcpy(img + dstOff, raw + sec[i].PointerToRawData, copySz);
    }

    int64_t delta = static_cast<int64_t>(liveBase) - static_cast<int64_t>(nt->OptionalHeader.ImageBase);
    const auto& relDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta != 0 && relDir.VirtualAddress && relDir.Size &&
        static_cast<size_t>(relDir.VirtualAddress) + relDir.Size <= imgSz) {
        size_t off = relDir.VirtualAddress;
        size_t end = off + relDir.Size;
        while (off + sizeof(IMAGE_BASE_RELOCATION) <= end) {
            const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(img + off);
            if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || off + blk->SizeOfBlock > end) break;
            size_t count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
            const auto* items = reinterpret_cast<const uint16_t*>(img + off + sizeof(IMAGE_BASE_RELOCATION));
            for (size_t i = 0; i < count; ++i) {
                uint16_t type   = static_cast<uint16_t>(items[i] >> 12);
                uint16_t rvaOff = static_cast<uint16_t>(items[i] & 0x0FFFu);
                size_t rva = static_cast<size_t>(blk->VirtualAddress) + rvaOff;
                if (type == IMAGE_REL_BASED_DIR64 && rva + 8 <= imgSz) {
                    int64_t val = 0;
                    memcpy(&val, img + rva, sizeof(val));
                    val += delta;
                    memcpy(img + rva, &val, sizeof(val));
                } else if (type == IMAGE_REL_BASED_HIGHLOW && rva + 4 <= imgSz) {
                    int32_t val = 0;
                    memcpy(&val, img + rva, sizeof(val));
                    val += static_cast<int32_t>(delta);
                    memcpy(img + rva, &val, sizeof(val));
                }
            }
            off += blk->SizeOfBlock;
        }
    }

    HavsizCrypto::SecureWipe(raw, fileSz);
    IndirectSyscall::FreeVirtual(raw);
    outImgBuf  = img;
    outImgSize = imgSz;
    return true;
}

static bool FindDiskPdataSpan(const uint8_t* diskImg, size_t imgSz, uint32_t fnRva, uint32_t& outEndRva) {
    outEndRva = fnRva + 32u;
    if (!diskImg || imgSz < sizeof(IMAGE_NT_HEADERS64)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(diskImg);
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(diskImg + dos->e_lfanew);
    const auto& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!exc.VirtualAddress || !exc.Size ||
        static_cast<size_t>(exc.VirtualAddress) + exc.Size > imgSz) {
        return false;
    }
    const auto* rf = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(diskImg + exc.VirtualAddress);
    size_t n = exc.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    for (size_t i = 0; i < n; ++i) {
        if (fnRva >= rf[i].BeginAddress && fnRva < rf[i].EndAddress &&
            rf[i].EndAddress <= imgSz) {
            outEndRva = rf[i].EndAddress;
            return true;
        }
    }
    return false;
}

static const SysApiEntry* SysVaultEntries(const SysApiVaultHeader* hdr) {
    return reinterpret_cast<const SysApiEntry*>(reinterpret_cast<const uint8_t*>(hdr) + sizeof(SysApiVaultHeader));
}

static bool VerifySysVaultSelfLocked() {
    if (!g_sysVaultPage || g_sysVaultSize < 4096u) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), g_sysVaultPage, &mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
    if ((mbi.Protect & 0xFFu) != PAGE_READONLY) return false;
    const auto* hdr = reinterpret_cast<const SysApiVaultHeader*>(g_sysVaultPage);
    if (hdr->magic != kSysVaultMagic || hdr->entryCount > kMaxSysApiEntries) return false;
    size_t bodyLen = sizeof(SysApiEntry) * static_cast<size_t>(hdr->entryCount);
    uint64_t d = HavsizCrypto::SipHash24(SysVaultEntries(hdr), bodyLen, hdr->sipK0 ^ 0xD15C3201ULL, hdr->sipK1 ^ 0xD15C3202ULL) | 1ULL;
    return d == hdr->bodyDigest;
}

static bool EnsureAndVerifySysModuleDisk(
    HMODULE hMod,
    const wchar_t* dllName,
    uint32_t modBit,
    uint32_t modNameHash,
    const uint32_t* apiHashes,
    size_t apiCount,
    uint32_t prologueHookAllowance) {
    if (!hMod || !dllName || !apiHashes || apiCount == 0) return true;
    const bool allowOverlay = (prologueHookAllowance > 0u);

    uintptr_t liveBase = 0, liveEnd = 0, execStart = 0, execEnd = 0;
    if (!GetModuleRanges(hMod, liveBase, liveEnd, execStart, execEnd)) return false;
    size_t liveImgSz = static_cast<size_t>(liveEnd - liveBase);

    while (g_sysVaultLock.test_and_set(std::memory_order_acquire)) _mm_pause();

    bool alreadySealed = false;
    uint64_t k0 = 0, k1 = 0, mask = 0;
    if (g_sysVaultPage) {
        if (!VerifySysVaultSelfLocked()) {
            g_sysVaultLock.clear(std::memory_order_release);
            PoisonGuardMatrix(TR_VAULT_TAMPERED);
            return false;
        }
        const auto* curHdr = reinterpret_cast<const SysApiVaultHeader*>(g_sysVaultPage);
        k0   = curHdr->sipK0;
        k1   = curHdr->sipK1;
        mask = curHdr->vaultMask;
        alreadySealed = ((curHdr->sealedModMask & modBit) != 0u);
    }

    if (!alreadySealed) {
        if (!k0 || !k1 || !mask) {
            uint64_t ent = __rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(&g_sysVaultPage) ^ BUILD_SEED;
            k0   = HavsizCrypto::SplitMix64(ent ^ 0x5359535F4B30ULL) | 1ULL;
            k1   = HavsizCrypto::SplitMix64(ent ^ 0x5359535F4B31ULL) | 1ULL;
            mask = HavsizCrypto::SplitMix64(ent ^ 0x9E3779B97F4A7C15ULL) | 1ULL;
        }

        uint8_t* diskImg = nullptr;
        size_t   diskSz  = 0;
        if (!ReadAndRelocateDiskSystemDll(dllName, liveBase, diskImg, diskSz)) {
            g_sysVaultLock.clear(std::memory_order_release);
            PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
            return false;
        }

        void* newPage = IndirectSyscall::AllocVirtual(4096, PAGE_READWRITE);
        if (!newPage) {
            HavsizCrypto::SecureWipe(diskImg, diskSz);
            IndirectSyscall::FreeVirtual(diskImg);
            g_sysVaultLock.clear(std::memory_order_release);
            PoisonGuardMatrix(TR_VAULT_TAMPERED);
            return false;
        }
        SecureZeroMemory(newPage, 4096);

        auto* newHdr = reinterpret_cast<SysApiVaultHeader*>(newPage);
        auto* outArr = reinterpret_cast<SysApiEntry*>(reinterpret_cast<uint8_t*>(newPage) + sizeof(SysApiVaultHeader));
        uint32_t outCnt = 0;
        uint32_t prevMask = 0;

        if (g_sysVaultPage) {
            const auto* oldHdr = reinterpret_cast<const SysApiVaultHeader*>(g_sysVaultPage);
            const auto* oldArr = SysVaultEntries(oldHdr);
            outCnt   = std::min<uint32_t>(oldHdr->entryCount, static_cast<uint32_t>(kMaxSysApiEntries));
            prevMask = oldHdr->sealedModMask;
            memcpy(outArr, oldArr, static_cast<size_t>(outCnt) * sizeof(SysApiEntry));
        }

        newHdr->magic         = kSysVaultMagic;
        newHdr->sipK0         = k0;
        newHdr->sipK1         = k1;
        newHdr->vaultMask     = mask;
        newHdr->sealedModMask = prevMask | modBit;

        for (size_t i = 0; i < apiCount && outCnt < kMaxSysApiEntries; ++i) {
            PVOID fn = li::get_api(hMod, apiHashes[i]);
            if (!fn) continue;
            uintptr_t fnAddr = reinterpret_cast<uintptr_t>(fn);
            if (fnAddr < liveBase || fnAddr >= liveEnd) continue; // forwarded EAT (checked in target module)

            uint32_t rva = static_cast<uint32_t>(fnAddr - liveBase);
            if (rva >= diskSz || rva >= liveImgSz) continue;

            uint32_t endRva = rva + 32u;
            FindDiskPdataSpan(diskImg, diskSz, rva, endRva);
            uint32_t fnLen = (endRva > rva && (endRva - rva) <= 65536u) ? (endRva - rva) : 32u;
            if (rva + fnLen > diskSz) fnLen = static_cast<uint32_t>(diskSz - rva);
            if (rva + fnLen > liveImgSz) fnLen = static_cast<uint32_t>(liveImgSz - rva);

            uint32_t vOff = allowOverlay ? ((fnLen > prologueHookAllowance) ? prologueHookAllowance : fnLen) : 0u;
            uint32_t vLen = fnLen - vOff;
            if (vLen == 0) continue;

            uint64_t expectedHash = HavsizCrypto::SipHash24(diskImg + rva + vOff, vLen, k0, k1) | 1ULL;
            SysApiEntry& ent = outArr[outCnt];
            ent.modNameHash   = modNameHash;
            ent.apiNameHash   = apiHashes[i];
            ent.liveAddr      = fnAddr;
            ent.verifyOffset  = vOff;
            ent.verifyLen     = vLen;
            ent.maskedSipHash = expectedHash ^ FuncSalt(outCnt, mask);
            ent.allowOverlay  = allowOverlay;
            ++outCnt;
        }
        newHdr->entryCount = outCnt;
        newHdr->bodyDigest = HavsizCrypto::SipHash24(outArr, static_cast<size_t>(outCnt) * sizeof(SysApiEntry), k0 ^ 0xD15C3201ULL, k1 ^ 0xD15C3202ULL) | 1ULL;

        HavsizCrypto::SecureWipe(diskImg, diskSz);
        IndirectSyscall::FreeVirtual(diskImg);

        ULONG oldProt = 0;
        if (!IndirectSyscall::ProtectVirtual(newPage, 4096, PAGE_READONLY, &oldProt)) {
            HavsizCrypto::SecureWipe(newPage, 4096);
            IndirectSyscall::FreeVirtual(newPage);
            g_sysVaultLock.clear(std::memory_order_release);
            PoisonGuardMatrix(TR_VAULT_TAMPERED);
            return false;
        }

        if (g_sysVaultPage) {
            ULONG tmpP = 0;
            IndirectSyscall::ProtectVirtual(g_sysVaultPage, g_sysVaultSize, PAGE_READWRITE, &tmpP);
            HavsizCrypto::SecureWipe(g_sysVaultPage, g_sysVaultSize);
            IndirectSyscall::FreeVirtual(g_sysVaultPage);
        }
        g_sysVaultPage = newPage;
        g_sysVaultSize = 4096;
    }

    // Verify all sealed entries for this module against live memory right now
    bool ok = true;
    const auto* hdr = reinterpret_cast<const SysApiVaultHeader*>(g_sysVaultPage);
    const auto* arr = SysVaultEntries(hdr);
    for (uint32_t i = 0; i < hdr->entryCount; ++i) {
        if (arr[i].modNameHash != modNameHash || arr[i].verifyLen == 0) continue;
        const uint8_t* ptr = reinterpret_cast<const uint8_t*>(arr[i].liveAddr + arr[i].verifyOffset);
        if (!IsReadableMem(ptr, arr[i].verifyLen)) {
            ok = false;
            break;
        }
        uint64_t got = HavsizCrypto::SipHash24(ptr, arr[i].verifyLen, hdr->sipK0, hdr->sipK1) | 1ULL;
        uint64_t exp = arr[i].maskedSipHash ^ FuncSalt(i, hdr->vaultMask);
        if (got != exp) {
            ok = false;
            break;
        }
    }

    g_sysVaultLock.clear(std::memory_order_release);
    if (!ok) {
        PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
    }
    return ok;
}

void RegisterWindowHook(HWND hwnd, WNDPROC expectedHook, WNDPROC origProc) {
    g_hookHwnd.store(hwnd, std::memory_order_release);
    g_expectedWndProc.store(reinterpret_cast<uintptr_t>(expectedHook), std::memory_order_release);
    g_origWndProc.store(reinterpret_cast<uintptr_t>(origProc), std::memory_order_release);
}

void ClearWindowHook() {
    g_hookHwnd.store(nullptr, std::memory_order_release);
    g_expectedWndProc.store(0, std::memory_order_release);
    g_origWndProc.store(0, std::memory_order_release);
}

bool VerifyWindowHookIntegrity() {
    HWND hwnd = g_hookHwnd.load(std::memory_order_acquire);
    uintptr_t expWp = g_expectedWndProc.load(std::memory_order_acquire);
    uintptr_t origWp = g_origWndProc.load(std::memory_order_acquire);
    if (!hwnd || !expWp || !IsWindow(hwnd)) return true;

    LONG_PTR curWp = StealthAPI::GetWindowLongPtrNativeSafe(hwnd, GWLP_WNDPROC);
    uintptr_t curAddr = static_cast<uintptr_t>(curWp);
    if (curAddr == expWp) return true;
    if (curAddr == 0 || curAddr == origWp) {
        PoisonGuardMatrix(TR_WNDPROC_HIJACKED);
        return false;
    }
    if (HMODULE u32 = li::get_module(li::hash_w(L"user32.dll"))) {
        uintptr_t defW = reinterpret_cast<uintptr_t>(li::get_api(u32, li::hash("DefWindowProcW")));
        uintptr_t defA = reinterpret_cast<uintptr_t>(li::get_api(u32, li::hash("DefWindowProcA")));
        if ((defW && curAddr == defW) || (defA && curAddr == defA)) {
            PoisonGuardMatrix(TR_WNDPROC_HIJACKED);
            return false;
        }
    }

    // Allow only if subclassed cleanly by a Windows system DLL or WinVerifyTrust-signed trusted overlay
    HMODULE mod = nullptr;
    size_t imgSz = 0;
    uintptr_t tStart = 0, tEnd = 0;
    bool isWinSys = false;
    wchar_t diskPath[MAX_PATH]{};
    if (!FindPebImageDetailed(curAddr, &mod, &imgSz, &tStart, &tEnd, &isWinSys, diskPath, MAX_PATH)) {
        PoisonGuardMatrix(TR_WNDPROC_HIJACKED);
        return false;
    }
    if (isWinSys) {
        if (!IsStrictReadOnlyExecPage(curAddr)) {
            PoisonGuardMatrix(TR_WNDPROC_HIJACKED);
            return false;
        }
        return true;
    }
    if (!VerifyTrustedSignedPebModule(curAddr, mod, imgSz, tStart, tEnd, diskPath)) {
        PoisonGuardMatrix(TR_WNDPROC_HIJACKED);
        return false;
    }
    return true;
}

bool VerifyPebIntegrityClean() {
#ifdef _WIN64
    PPEB pPEB = reinterpret_cast<PPEB>(__readgsqword(0x60));
    if (!pPEB || !pPEB->Ldr) return false;

    static constexpr uint32_t kRequiredSysHashes[] = {
        li::hash_w(L"ntdll.dll"),
        li::hash_w(L"kernel32.dll"),
        li::hash_w(L"kernelbase.dll"),
        li::hash_w(L"user32.dll")
    };
    for (uint32_t mh : kRequiredSysHashes) {
        HMODULE h = li::get_module(mh);
        uintptr_t b = 0, e = 0, es = 0, ee = 0;
        if (!h || !GetModuleRanges(h, b, e, es, ee)) {
            PoisonGuardMatrix(TR_EXTERNAL_API_HOOKED);
            return false;
        }
    }

    static constexpr const wchar_t* kBlacklistSubstrs[] = {
        L"vehdebug", L"scyllahide", L"titanhide", L"frida-agent",
        L"frida-gadget", L"cheatengine", L"apimonitor", L"x64dbg", L"x32dbg", L"dbk64"
    };

    PLIST_ENTRY memHead  = &pPEB->Ldr->InMemoryOrderModuleList;
    PLIST_ENTRY memCur   = memHead->Flink;
    int guard = 0;
    while (memCur && memCur != memHead && ++guard < 1024) {
        PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(memCur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (mod->FullDllName.Buffer && mod->FullDllName.Length > 0) {
            size_t chars = mod->FullDllName.Length / sizeof(wchar_t);
            const wchar_t* full = mod->FullDllName.Buffer;
            const wchar_t* base = full;
            for (size_t i = 0; i < chars; ++i) {
                if (full[i] == L'\\' || full[i] == L'/') base = full + i + 1;
            }
            size_t baseChars = static_cast<size_t>((full + chars) - base);
            for (const wchar_t* bad : kBlacklistSubstrs) {
                if (ContainsCaseInsensitiveW(base, baseChars, bad)) {
                    PoisonGuardMatrix(TR_DEBUG_PORT_OBJ);
                    return false;
                }
            }
        }
        memCur = memCur->Flink;
    }
#endif
    return true;
}

bool VerifyCodePageProtections() {
    if (!g_layoutCaptured.load(std::memory_order_acquire) || g_execSectionCount == 0) {
        PoisonGuardMatrix(TR_NOT_INITIALIZED);
        return false;
    }
    for (size_t s = 0; s < g_execSectionCount; ++s) {
        uintptr_t cur = g_execSections[s].start;
        uintptr_t end = cur + g_execSections[s].size;
        while (cur < end) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(cur), &mbi)) {
                PoisonGuardMatrix(TR_CODE_PROT_INVALID);
                return false;
            }
            if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
                PoisonGuardMatrix(TR_CODE_PROT_INVALID);
                return false;
            }
            DWORD baseProt = mbi.Protect & 0xFFu;
            // Require strictly non-writable RX (or EXECUTE); RWX / WCX means someone flipped protections to patch code!
            if (baseProt != PAGE_EXECUTE_READ && baseProt != PAGE_EXECUTE) {
                PoisonGuardMatrix(TR_CODE_PROT_INVALID);
                return false;
            }
            uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (next <= cur) break;
            cur = next;
        }
    }
    for (size_t r = 0; r < g_roSectionCount; ++r) {
        uintptr_t cur = g_roSections[r].start;
        uintptr_t end = cur + g_roSections[r].size;
        while (cur < end) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(cur), &mbi) ||
                mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
                (mbi.Protect & 0xFFu) != PAGE_READONLY) {
                PoisonGuardMatrix(TR_RODATA_TAMPERED);
                return false;
            }
            uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (next <= cur) break;
            cur = next;
        }
    }
    for (size_t w = 0; w < g_rwSectionCount; ++w) {
        uintptr_t cur = g_rwSections[w].start;
        uintptr_t end = cur + g_rwSections[w].size;
        while (cur < end) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(cur), &mbi) ||
                mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
                PoisonGuardMatrix(TR_CODE_PROT_INVALID);
                return false;
            }
            DWORD bp = mbi.Protect & 0xFFu;
            if (bp == PAGE_EXECUTE || bp == PAGE_EXECUTE_READ || bp == PAGE_EXECUTE_READWRITE || bp == PAGE_EXECUTE_WRITECOPY) {
                PoisonGuardMatrix(TR_CODE_PROT_INVALID);
                return false;
            }
            uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (next <= cur) break;
            cur = next;
        }
    }
    if (g_vaultPage && !VerifyVaultSelf()) {
        PoisonGuardMatrix(TR_VAULT_TAMPERED);
        return false;
    }
    if (g_sysVaultPage) {
        while (g_sysVaultLock.test_and_set(std::memory_order_acquire)) _mm_pause();
        bool svOk = VerifySysVaultSelfLocked();
        g_sysVaultLock.clear(std::memory_order_release);
        if (!svOk) {
            PoisonGuardMatrix(TR_VAULT_TAMPERED);
            return false;
        }
    }
    return true;
}

static constexpr uint32_t kWs2CheckApis[] = {
    li::hash("WSAStartup"),
    li::hash("WSACleanup"),
    li::hash("WSAGetLastError"),
    li::hash("socket"),
    li::hash("setsockopt"),
    li::hash("getsockopt"),
    li::hash("ioctlsocket"),
    li::hash("select"),
    li::hash("connect"),
    li::hash("send"),
    li::hash("recv"),
    li::hash("closesocket"),
    li::hash("getaddrinfo"),
    li::hash("freeaddrinfo"),
    li::hash("getpeername")
};

static bool VerifyUserKernelCryptModules(bool checkPrologues) {
    if (HMODULE u32 = li::get_module(li::hash_w(L"user32.dll"))) {
        static constexpr uint32_t kU32Apis[] = {
            li::hash("GetAsyncKeyState"),
            li::hash("SendInput"),
            li::hash("SetWindowDisplayAffinity"),
            li::hash("SetWindowLongPtrA"),
            li::hash("GetWindowLongPtrW"),
            li::hash("GetWindowLongPtrA"),
            li::hash("IsWindowUnicode"),
            li::hash("GetForegroundWindow"),
            li::hash("CallWindowProcA")
        };
        if (checkPrologues) {
            for (uint32_t h : kU32Apis) {
                PVOID fn = li::get_api(u32, h);
                if (fn && !VerifyExternalApiCleanImpl(u32, fn, true)) {
                    return false;
                }
            }
        }
        if (!EnsureAndVerifySysModuleDisk(u32, L"user32.dll", 1u << 4, li::hash_w(L"user32.dll"), kU32Apis, sizeof(kU32Apis) / sizeof(kU32Apis[0]), 24u)) {
            return false;
        }
    }

    if (HMODULE k32 = li::get_module(li::hash_w(L"kernel32.dll"))) {
        static constexpr uint32_t kK32StrictApis[] = {
            li::hash("VirtualLock"),
            li::hash("CreateFileMappingW"),
            li::hash("MapViewOfFile")
        };
        if (checkPrologues) {
            for (uint32_t h : kK32StrictApis) {
                PVOID fn = li::get_api(k32, h);
                if (fn && !VerifyExternalApiCleanImpl(k32, fn, false)) {
                    return false;
                }
            }
        }
        if (!EnsureAndVerifySysModuleDisk(k32, L"kernel32.dll", 1u << 2, li::hash_w(L"kernel32.dll"), kK32StrictApis, sizeof(kK32StrictApis) / sizeof(kK32StrictApis[0]), 0u)) {
            return false;
        }
        static constexpr uint32_t kK32OverlayApis[] = {
            li::hash("VirtualAlloc"),
            li::hash("LoadLibraryA")
        };
        if (checkPrologues) {
            for (uint32_t h : kK32OverlayApis) {
                PVOID fn = li::get_api(k32, h);
                if (fn && !VerifyExternalApiCleanImpl(k32, fn, true)) {
                    return false;
                }
            }
        }
        if (!EnsureAndVerifySysModuleDisk(k32, L"kernel32.dll", 1u << 7, li::hash_w(L"kernel32.dll"), kK32OverlayApis, sizeof(kK32OverlayApis) / sizeof(kK32OverlayApis[0]), 24u)) {
            return false;
        }
    }

    if (HMODULE c32 = li::get_module(li::hash_w(L"crypt32.dll"))) {
        static constexpr uint32_t kC32Apis[] = {
            li::hash("CryptProtectData"),
            li::hash("CryptUnprotectData"),
            li::hash("CertGetNameStringW")
        };
        if (checkPrologues) {
            for (uint32_t h : kC32Apis) {
                PVOID fn = li::get_api(c32, h);
                if (fn && !VerifyExternalApiCleanImpl(c32, fn, false)) {
                    return false;
                }
            }
        }
        if (!EnsureAndVerifySysModuleDisk(c32, L"crypt32.dll", 1u << 5, li::hash_w(L"crypt32.dll"), kC32Apis, sizeof(kC32Apis) / sizeof(kC32Apis[0]), 0u)) {
            return false;
        }
    }

    return true;
}

static bool VerifyCoreSysModulesDiskOnly() {
    HMODULE ntdll = li::get_module(li::hash_w(L"ntdll.dll"));
    if (ntdll) {
        static constexpr uint32_t kNtdllApis[] = {
            li::hash("NtReadVirtualMemory"), li::hash("NtWriteVirtualMemory"),
            li::hash("NtAllocateVirtualMemory"), li::hash("NtFreeVirtualMemory"),
            li::hash("NtProtectVirtualMemory"), li::hash("NtQueryVirtualMemory"),
            li::hash("NtSetInformationThread"), li::hash("NtQueryInformationThread"),
            li::hash("NtQueryInformationProcess"), li::hash("NtQuerySystemInformation"),
            li::hash("NtGetContextThread"), li::hash("NtSetContextThread"),
            li::hash("NtOpenProcess"), li::hash("NtCreateThreadEx"),
            li::hash("NtReadFile"), li::hash("NtQueryInformationFile"),
            li::hash("NtClose"), li::hash("NtOpenSection"),
            li::hash("NtMapViewOfSection"), li::hash("NtUnmapViewOfSection")
        };
        if (!EnsureAndVerifySysModuleDisk(ntdll, L"ntdll.dll", 1u << 0, li::hash_w(L"ntdll.dll"), kNtdllApis, sizeof(kNtdllApis) / sizeof(kNtdllApis[0]), 0u)) {
            return false;
        }
    }
    if (HMODULE kb = li::get_module(li::hash_w(L"kernelbase.dll"))) {
        static constexpr uint32_t kKbApis[] = {
            li::hash("VirtualAlloc"), li::hash("VirtualProtect"),
            li::hash("VirtualLock"), li::hash("CreateFileMappingW"),
            li::hash("MapViewOfFileEx"), li::hash("LoadLibraryA"),
            li::hash("OpenThread"), li::hash("OpenProcess"),
            li::hash("DuplicateHandle")
        };
        if (!EnsureAndVerifySysModuleDisk(kb, L"kernelbase.dll", 1u << 3, li::hash_w(L"kernelbase.dll"), kKbApis, sizeof(kKbApis) / sizeof(kKbApis[0]), 0u)) {
            return false;
        }
    }
    if (HMODULE wt = li::get_module(li::hash_w(L"wintrust.dll"))) {
        static constexpr uint32_t kWtApis[] = {
            li::hash("WinVerifyTrust"),
            li::hash("WTHelperProvDataFromStateData"),
            li::hash("WTHelperGetProvSignerFromChain")
        };
        if (!EnsureAndVerifySysModuleDisk(wt, L"wintrust.dll", 1u << 6, li::hash_w(L"wintrust.dll"), kWtApis, sizeof(kWtApis) / sizeof(kWtApis[0]), 0u)) {
            return false;
        }
    }
    // Live cs2.exe (CN=Valve Corp.) hooks ntdll!NtOpenFile[0..8) cleanly while preserving [8..32) syscall stub.
    // Enforce: prologue detour (if any) must land inside a WinVerifyTrust-signed trusted image AND [8..32) must match disk ntdll.dll.
    if (ntdll) {
        static constexpr uint32_t kNtdllHostHookApis[] = {
            li::hash("NtOpenFile")
        };
        PVOID pNtOpen = li::get_api(ntdll, kNtdllHostHookApis[0]);
        if (pNtOpen && !VerifyExternalApiCleanImpl(ntdll, pNtOpen, true)) {
            return false;
        }
        if (!EnsureAndVerifySysModuleDisk(ntdll, L"ntdll.dll", 1u << 8, li::hash_w(L"ntdll.dll"), kNtdllHostHookApis, 1, 8u)) {
            return false;
        }
    }
    return true;
}

bool VerifyWs2ApisClean() {
    // ExLoader Free Edition: zero WinSock / network usage
    return true;
}

bool VerifySystem32DiskIntegrity() {
    if (!VerifyCoreSysModulesDiskOnly()) return false;
    if (!VerifyUserKernelCryptModules(false)) return false;
    return true;
}

bool VerifyExternalApisClean() {
    if (!VerifyWs2ApisClean()) return false;
    if (!VerifyUserKernelCryptModules(true)) return false;
    if (!VerifyCoreSysModulesDiskOnly()) return false;
    return true;
}

bool VerifyThreadHiddenAndClean(HANDLE hThread) {
    // ExLoader Edition: do not fail/poison on debugger or non-hidden threads
    return (hThread != nullptr);
}

bool VerifyAllProtectedThreads() {
    if (!VerifyThreadHiddenAndClean(GetCurrentThread())) return false;

    while (g_threadLock.test_and_set(std::memory_order_acquire)) _mm_pause();
    bool ok = true;
    size_t cnt = g_threadCount.load(std::memory_order_relaxed);
    for (size_t i = 0; i < cnt; ++i) {
        HANDLE h = g_threads[i].handle;
        if (!h) continue;
        DWORD exitCode = 0;
        if (GetExitCodeThread(h, &exitCode) && exitCode != STILL_ACTIVE) continue;
        if (!VerifyThreadHiddenAndClean(h)) {
            ok = false;
            break;
        }
    }
    g_threadLock.clear(std::memory_order_release);
    return ok;
}

bool VerifyDebuggerPresence() {
    // ExLoader Edition: allow ExLoader moderation/sandbox analysis without silent exit
    return true;
}

// Vault integrity verdict refreshed asynchronously by MainThread watchdog (zero render-thread stalls)
static std::atomic<bool> g_bgVaultOk{true};

AEGIS_NOINLINE
// Fast render-thread inline check: verifies return-address containment, GuardMatrix,
// PEB/kernel debug flags, and cached vault verdict in ~15ns with zero syscalls or MB hashes.
// All heavy SipHash/PEB/.rdata/ExternalAPI sweeps run on MainThread via StepBackgroundHeavySweeps().
bool StepIncrementalIntegrity(uint32_t siteTag, const void* retAddr, bool requireInternalCaller) {
        (void)siteTag;
        if (g_shuttingDown.load(std::memory_order_acquire)) return false;

        if (!g_sealed.load(std::memory_order_acquire)) {
            PoisonGuardMatrix(TR_NOT_INITIALIZED);
            return false;
        }

        // Unconditionally verify the direct callsite into StepIncrementalIntegrity belongs to our module .text
        const void* directCallsite = AEGIS_RET_ADDR();
        if (!directCallsite || !IsInExecSections(reinterpret_cast<uintptr_t>(directCallsite))) {
            PoisonGuardMatrix(TR_CALLER_OUT_OF_MODULE);
            return false;
        }

        if (requireInternalCaller) {
            if (!retAddr || !IsInExecSections(reinterpret_cast<uintptr_t>(retAddr))) {
                PoisonGuardMatrix(TR_CALLER_OUT_OF_MODULE);
                return false;
            }
        }

        if (!g_bgVaultOk.load(std::memory_order_acquire)) {
            PoisonGuardMatrix(TR_VAULT_TAMPERED);
            return false;
        }

        if (!CheckGuardMatrixHealthy()) {
            return false;
        }

        if (!InlineQuickDebugCheck()) {
            return false;
        }

        return CheckGuardMatrixHealthy();
    }

    bool StepBackgroundHeavySweeps() {
        if (g_shuttingDown.load(std::memory_order_acquire) || !g_sealed.load(std::memory_order_acquire)) {
            return false;
        }

        const bool vaultOk = VerifyVaultSelf();
        g_bgVaultOk.store(vaultOk, std::memory_order_release);
        if (!vaultOk) {
            PoisonGuardMatrix(TR_VAULT_TAMPERED);
            return false;
        }

        const auto* hdr = reinterpret_cast<const ChunkVaultHeader*>(g_vaultPage);
        if (hdr && hdr->chunkCount > 0) {
            uint32_t base = g_chunkCursor.fetch_add(16u, std::memory_order_relaxed);
            for (uint32_t k = 0; k < 16u; ++k) {
                uint32_t idx = (base + k) % hdr->chunkCount;
                if (!VerifyChunkAt(hdr, idx)) {
                    PoisonGuardMatrix(TR_TEXT_CHUNK_MISMATCH);
                    return false;
                }
            }
        }
        if (hdr && hdr->pdataFuncCount > 0) {
            uint32_t fBase = g_funcCursor.fetch_add(16u, std::memory_order_relaxed);
            for (uint32_t k = 0; k < 16u; ++k) {
                uint32_t idx = (fBase + k) % hdr->pdataFuncCount;
                if (!VerifyPdataFuncAt(hdr, idx)) {
                    PoisonGuardMatrix(TR_PDATA_FUNC_MISMATCH);
                    return false;
                }
            }
        }

        uint32_t step = g_inlineStepCount.fetch_add(1, std::memory_order_relaxed);
        if ((step & 3u) == 0u) {
            if (!VerifyRegisteredFunctions()) return false;
            if (!IndirectSyscall::VerifyStubIntegrity()) {
                PoisonGuardMatrix(TR_SYSCALL_TAMPERED);
                return false;
            }
        }

        static std::atomic<ULONGLONG> s_lastFullSweepMs{0};
        const ULONGLONG nowMs = GetTickCount64();
        ULONGLONG prevFull = s_lastFullSweepMs.load(std::memory_order_relaxed);
        if (nowMs >= prevFull + 2000ULL || nowMs < prevFull) {
            s_lastFullSweepMs.store(nowMs, std::memory_order_relaxed);
            if (!VerifyCodePageProtections()) return false;
            if (!VerifyIatAndReadOnlyIntegrity()) return false;
            if (!VerifyDebuggerPresence()) return false;
            if (!VerifyPebIntegrityClean()) return false;
            if (!VerifyWindowHookIntegrity()) return false;
            if (!VerifyExternalApisClean()) return false;
        }

        return CheckGuardMatrixHealthy();
    }

void UpdateAuthSessionSeal(bool active, uint64_t sessionToken, uint64_t keyDigest, uint64_t codeBaseline) {
    if (!active || !sessionToken || !keyDigest || !codeBaseline) {
        g_authActive.store(false, std::memory_order_release);
        g_authToken.store(0, std::memory_order_release);
        g_authKeyDigest.store(0, std::memory_order_release);
        g_authCodeBaseline.store(0, std::memory_order_release);
        g_authTag.store(0, std::memory_order_release);
        return;
    }
    uint64_t k0 = g_vaultKey0 ? g_vaultKey0 : static_cast<uint64_t>(BUILD_SEED);
    uint64_t k1 = g_vaultKey1 ? g_vaultKey1 : 0x9E3779B97F4A7C15ULL;
    uint64_t payload[3] = { sessionToken, keyDigest, codeBaseline };
    uint64_t tag = HavsizCrypto::SipHash24(payload, sizeof(payload), k0 ^ 0xA0761D6478BD642FULL, k1 ^ 0xE7037ED1A0B428DBULL) | 1ULL;

    g_authToken.store(sessionToken, std::memory_order_release);
    g_authKeyDigest.store(keyDigest, std::memory_order_release);
    g_authCodeBaseline.store(codeBaseline, std::memory_order_release);
    g_authTag.store(tag, std::memory_order_release);
    g_authActive.store(true, std::memory_order_release);
}

bool VerifyAuthCoherence(uint64_t sessionToken, uint64_t keyDigest, uint64_t codeBaseline) {
    if (!IsHealthy()) return false;
    if (!g_authActive.load(std::memory_order_acquire)) return false;
    if (!sessionToken || !keyDigest || !codeBaseline) return false;
    if (g_authToken.load(std::memory_order_acquire) != sessionToken) return false;
    if (g_authKeyDigest.load(std::memory_order_acquire) != keyDigest) return false;
    if (g_authCodeBaseline.load(std::memory_order_acquire) != codeBaseline) return false;
    if (g_masterCodeHash && codeBaseline != g_masterCodeHash) return false;

    uint64_t k0 = g_vaultKey0 ? g_vaultKey0 : static_cast<uint64_t>(BUILD_SEED);
    uint64_t k1 = g_vaultKey1 ? g_vaultKey1 : 0x9E3779B97F4A7C15ULL;
    uint64_t payload[3] = { sessionToken, keyDigest, codeBaseline };
    uint64_t expTag = HavsizCrypto::SipHash24(payload, sizeof(payload), k0 ^ 0xA0761D6478BD642FULL, k1 ^ 0xE7037ED1A0B428DBULL) | 1ULL;
    return g_authTag.load(std::memory_order_acquire) == expTag;
}

uint64_t GetMasterCodeHash() {
    return g_masterCodeHash;
}

uint64_t GetTamperReasons() {
    return TR_NONE;
}

bool IsLayoutCaptured() {
    return g_layoutCaptured.load(std::memory_order_acquire);
}

bool IsSealed() {
    return g_sealed.load(std::memory_order_acquire);
}

bool IsHealthy() {
    return !g_shuttingDown.load(std::memory_order_acquire);
}

void ReportTamper(uint64_t reasonBits) {
    (void)reasonBits;
}

uint64_t EvaluateIntegrityPermit(uint64_t siteSeed) {
    if (g_shuttingDown.load(std::memory_order_acquire)) return 0ULL;
    return (siteSeed ^ static_cast<uint64_t>(BUILD_SEED) ^ 0x9E3779B97F4A7C15ULL) | 1ULL;
}

uint64_t ExpectedIntegrityPermit(uint64_t siteSeed) {
    if (g_shuttingDown.load(std::memory_order_acquire)) return 0ULL;
    return (siteSeed ^ static_cast<uint64_t>(BUILD_SEED) ^ 0x9E3779B97F4A7C15ULL) | 1ULL;
}

uint64_t EvaluateExecutionPermit(uint64_t siteSeed) {
    // ExLoader Free Edition: offline mode, execution permit follows integrity permit directly
    return EvaluateIntegrityPermit(siteSeed);
}

uint64_t ExpectedExecutionPermit(uint64_t siteSeed) {
    return ExpectedIntegrityPermit(siteSeed);
}

bool GetPrimaryCodeRange(uintptr_t& outStart, uintptr_t& outEnd) {
    if (!g_layoutCaptured.load(std::memory_order_acquire) || g_execSectionCount == 0) return false;
    outStart = g_execSections[0].start;
    outEnd   = g_execSections[0].start + g_execSections[0].size;
    return true;
}

bool GetCapturedPdata(uintptr_t& outPdataBase, size_t& outPdataSize) {
    if (!g_layoutCaptured.load(std::memory_order_acquire) || !g_pdataBase || !g_pdataSize) {
        outPdataBase = 0;
        outPdataSize = 0;
        return false;
    }
    outPdataBase = g_pdataBase;
    outPdataSize = g_pdataSize;
    return true;
}

bool IsAddressInModuleCode(const void* addr) {
    if (!g_layoutCaptured.load(std::memory_order_acquire) || !addr) return false;
    return IsInExecSections(reinterpret_cast<uintptr_t>(addr));
}

void StepEpoch() {
    if (!g_sealed.load(std::memory_order_acquire) || !CheckGuardMatrixHealthy()) return;
    uint64_t curCookie = g_guardExpectedCookie.load(std::memory_order_acquire);
    uint64_t ent = __rdtsc() ^ GetTickCount64() ^ curCookie ^ g_epochNonce.load(std::memory_order_relaxed);
    uint64_t newA = HavsizCrypto::SplitMix64(ent ^ g_vaultKey0) | 1ULL;
    uint64_t newB = HavsizCrypto::SplitMix64(ent ^ g_vaultKey1) | 1ULL;
    uint64_t newC = curCookie ^ newA ^ newB;
    uint64_t newEp = HavsizCrypto::SplitMix64(ent ^ 0x94D049BB133111EBULL) | 1ULL;

    g_guardSeq.fetch_add(1, std::memory_order_acq_rel);
    g_guardA.store(newA, std::memory_order_release);
    g_guardB.store(newB, std::memory_order_release);
    g_guardC.store(newC, std::memory_order_release);
    g_epochNonce.store(newEp, std::memory_order_release);
    g_epochCounter.fetch_add(1, std::memory_order_release);
    g_guardSeq.fetch_add(1, std::memory_order_release);
}

uint64_t GetEpochCounter() {
    return g_epochCounter.load(std::memory_order_acquire);
}

} // namespace Aegis
