#include "private_hook.h"
#ifndef OO_STRICT_STEALTH_ONLY
#include "minhook_manager.h"
#endif
#include "../crypto_core.h"
#include "../aegis_shield.h"
#include "../../indirect_syscall.h"
#include "../../stealth_api.h"
#include <cstring>
#include <mutex>
#include <intrin.h>

namespace ExecutionHooking {

    namespace {
        std::mutex s_hookMutex;

        std::atomic<uintptr_t> s_ptrVaultKey{0};
        std::atomic<uintptr_t> s_maskedActivePresent{0};
        std::atomic<uintptr_t> s_maskedActiveResize{0};
        std::atomic<uint64_t>  s_sipK0{0};
        std::atomic<uint64_t>  s_sipK1{0};

        PresentFn       s_detourPresent      = nullptr;
        ResizeBuffersFn s_detourResize       = nullptr;
        uintptr_t       s_maskedBootstrapTgt = 0;
        uintptr_t       s_maskedBootstrapOrig = 0;
        uintptr_t       s_maskedTruePresent  = 0;
        uintptr_t       s_maskedTrueResize   = 0;

        uintptr_t       s_maskedSwapChain    = 0;
        uintptr_t       s_maskedOrigVtable   = 0;
        uintptr_t       s_maskedShadowPage   = 0;
        uintptr_t       s_maskedShadowTable  = 0;
        uintptr_t       s_maskedRetiredPage  = 0;
        size_t          s_vtableEntries      = 0;
        uint64_t        s_shadowHash         = 0;

        std::atomic<bool>      s_installed{false};
        std::atomic<bool>      s_shadowActive{false};
        std::atomic<bool>      s_directMode{false};
        std::atomic<bool>      s_bootstrapPendingCleanup{false};
        std::atomic<bool>      s_minhookAlive{false};
        std::atomic<bool>      s_shuttingDown{false};
        std::atomic<int>       s_inBootstrapCalls{0};
        std::atomic<ULONGLONG> s_lastPresentTickMs{0};

        inline uintptr_t EnsureVaultKey() {
            uintptr_t k = s_ptrVaultKey.load(std::memory_order_acquire);
            if (!k) {
                k = static_cast<uintptr_t>(HavsizCrypto::SplitMix64(__rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(&s_ptrVaultKey) ^ BUILD_SEED)) | 1ULL;
                s_ptrVaultKey.store(k, std::memory_order_release);
            }
            return k;
        }

        template<typename T>
        inline uintptr_t MaskPtr(T ptr) {
            return ptr ? (reinterpret_cast<uintptr_t>(ptr) ^ EnsureVaultKey()) : 0;
        }

        template<typename T>
        inline T UnmaskPtr(uintptr_t val) {
            uintptr_t k = s_ptrVaultKey.load(std::memory_order_acquire);
            return (val && k) ? reinterpret_cast<T>(val ^ k) : nullptr;
        }

        uint64_t HashShadowTable(void** tbl, size_t count) {
            uint64_t k0 = s_sipK0.load(std::memory_order_acquire);
            uint64_t k1 = s_sipK1.load(std::memory_order_acquire);
            if (!k0 || !k1) {
                uint64_t seed = __rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(&s_sipK0) ^ BUILD_SEED;
                k0 = HavsizCrypto::SplitMix64(seed ^ 0x564D545F4B30ULL) | 1ULL;
                k1 = HavsizCrypto::SplitMix64(seed ^ 0x564D545F4B31ULL) | 1ULL;
                s_sipK0.store(k0, std::memory_order_release);
                s_sipK1.store(k1, std::memory_order_release);
            }
            return HavsizCrypto::SipHash24(tbl, count * sizeof(void*), k0, k1) | 1ULL;
        }

        bool IsReadablePtr(const void* ptr, size_t bytes) {
            if (!ptr || reinterpret_cast<uintptr_t>(ptr) < 0x10000ULL) return false;
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), ptr, &mbi)) return false;
            if (mbi.State != MEM_COMMIT) return false;
            DWORD prot = mbi.Protect & 0xFFu;
            if (prot == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD)) return false;
            uintptr_t start = reinterpret_cast<uintptr_t>(ptr);
            uintptr_t end   = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            return (start + bytes <= end);
        }

        bool IsCodePtr(const void* ptr) {
            if (!ptr || reinterpret_cast<uintptr_t>(ptr) < 0x10000ULL) return false;
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), ptr, &mbi)) return false;
            if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
            DWORD prot = mbi.Protect & 0xFFu;
            return (prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ ||
                    prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY);
        }

        size_t ProbeVtableLength(void** vtbl) {
            constexpr size_t kMinEntries = 18;
            constexpr size_t kMaxEntries = 64;
            size_t count = 0;
            for (size_t i = 0; i < kMaxEntries; ++i) {
                if (!IsReadablePtr(&vtbl[i], sizeof(void*))) break;
                if (!IsCodePtr(vtbl[i])) break;
                count++;
            }
            return (count >= kMinEntries) ? count : 0;
        }

        void ReleasePage(void* page) {
            if (!page) return;
            StealthAPI::VirtualUnlockSafe(page, 4096);
            ULONG oldProt = 0;
            IndirectSyscall::ProtectVirtual(page, 4096, PAGE_READWRITE, &oldProt);
            SecureZeroMemory(page, 4096);
            IndirectSyscall::FreeVirtual(page);
        }

        void FreeShadowPage() {
            void* shadowPage = UnmaskPtr<void*>(s_maskedShadowPage);
            ReleasePage(shadowPage);
            s_maskedShadowPage  = 0;
            s_maskedShadowTable = 0;
            s_vtableEntries     = 0;
            s_shadowHash        = 0;
        }

        void FreeRetiredPage() {
            void* retiredPage = UnmaskPtr<void*>(s_maskedRetiredPage);
            ReleasePage(retiredPage);
            s_maskedRetiredPage = 0;
        }

        // Installs an RTTI-preserving (vtable[-1]), PAGE_READONLY, RAM-locked Shadow VTable
        // onto `pSwapChain`. Caller must hold `s_hookMutex`.
        bool BindShadowVTableLocked(IDXGISwapChain* pSwapChain) {
            if (!pSwapChain || !IsReadablePtr(pSwapChain, sizeof(void*))) return false;
            void** curVtable = *reinterpret_cast<void***>(pSwapChain);
            void** curShadow = UnmaskPtr<void**>(s_maskedShadowTable);
            if (!curVtable || curVtable == curShadow) return (curVtable == curShadow && curShadow != nullptr);

            size_t count = ProbeVtableLength(curVtable);
            if (count < 18) return false;
            if (curVtable[8] == reinterpret_cast<void*>(s_detourPresent)) return false;

            // Restore previous SwapChain's vtable if we are rebinding to a different live object
            IDXGISwapChain* prevSc = UnmaskPtr<IDXGISwapChain*>(s_maskedSwapChain);
            void** prevOrig        = UnmaskPtr<void**>(s_maskedOrigVtable);
            if (prevSc && prevSc != pSwapChain && prevOrig && curShadow && IsReadablePtr(prevSc, sizeof(void*))) {
                void** prevLive = *reinterpret_cast<void***>(prevSc);
                if (prevLive == curShadow) {
                    InterlockedExchangePointer(reinterpret_cast<PVOID*>(prevSc), static_cast<PVOID>(prevOrig));
                }
            }

            // Defer retirement of previous shadow page so any in-flight call on old SwapChain cannot UAF
            void* prevShadowPage = UnmaskPtr<void*>(s_maskedShadowPage);
            if (prevShadowPage) {
                FreeRetiredPage();
                s_maskedRetiredPage = MaskPtr(prevShadowPage);
                s_maskedShadowPage  = 0;
                s_maskedShadowTable = 0;
                s_vtableEntries     = 0;
                s_shadowHash        = 0;
            }

            void* page = IndirectSyscall::AllocVirtual(4096, PAGE_READWRITE);
            if (!page) return false;
            SecureZeroMemory(page, 4096);

            // Reserve slot 0..randSlot-1 so shadowTbl[-1] always fits in-page for MSVC RTTI CompleteObjectLocator
            size_t maxSlots = 4096 / sizeof(void*);
            size_t maxOffsetSlots = (maxSlots > count + 2) ? (maxSlots - count - 2) : 0;
            size_t randSlot = maxOffsetSlots ? (1 + ((static_cast<size_t>(__rdtsc()) >> 4) % maxOffsetSlots)) : 1;
            if ((randSlot & 1u) == 0u && randSlot + 1 < maxSlots - count) randSlot += 1;

            void** shadowTbl = reinterpret_cast<void**>(reinterpret_cast<BYTE*>(page) + randSlot * sizeof(void*));
            if (IsReadablePtr(curVtable - 1, sizeof(void*))) {
                shadowTbl[-1] = curVtable[-1];
            }
            memcpy(shadowTbl, curVtable, count * sizeof(void*));

            void* truePresent = curVtable[8];
            void* trueResize  = curVtable[13];

            s_maskedOrigVtable  = MaskPtr(curVtable);
            s_maskedSwapChain   = MaskPtr(pSwapChain);
            s_maskedTruePresent = MaskPtr(truePresent);
            s_maskedTrueResize  = MaskPtr(trueResize);

            if (!s_minhookAlive.load(std::memory_order_acquire)) {
                s_maskedActivePresent.store(s_maskedTruePresent, std::memory_order_release);
            }
            s_maskedActiveResize.store(s_maskedTrueResize, std::memory_order_release);

            shadowTbl[8]  = reinterpret_cast<void*>(s_detourPresent);
            shadowTbl[13] = reinterpret_cast<void*>(s_detourResize);
            s_shadowHash  = HashShadowTable(shadowTbl, count);

            ULONG oldProt = 0;
            IndirectSyscall::ProtectVirtual(page, 4096, PAGE_READONLY, &oldProt);
            StealthAPI::VirtualLockSafe(page, 4096);

            s_maskedShadowPage  = MaskPtr(page);
            s_maskedShadowTable = MaskPtr(shadowTbl);
            s_vtableEntries     = count;

            InterlockedExchangePointer(reinterpret_cast<PVOID*>(pSwapChain), static_cast<PVOID>(shadowTbl));
            s_shadowActive.store(true, std::memory_order_release);
            return true;
        }
    } // namespace

    bool PrivateHook::Install(void* pTargetPresent, PresentFn detourPresent, ResizeBuffersFn detourResize) {
#ifdef OO_STRICT_STEALTH_ONLY
        (void)pTargetPresent;
        (void)detourPresent;
        (void)detourResize;
        return false;
#else
        if (!pTargetPresent || !detourPresent || !detourResize) return false;

        (void)IndirectSyscall::GetState();

        std::lock_guard<std::mutex> lk(s_hookMutex);
        uint64_t ent = HavsizCrypto::SplitMix64(__rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(&s_ptrVaultKey) ^ BUILD_SEED) | 1ULL;
        s_ptrVaultKey.store(static_cast<uintptr_t>(ent), std::memory_order_release);
        s_sipK0.store(HavsizCrypto::SplitMix64(ent ^ 0x484F4F4B5F4B30ULL) | 1ULL, std::memory_order_release);
        s_sipK1.store(HavsizCrypto::SplitMix64(ent ^ 0x484F4F4B5F4B31ULL) | 1ULL, std::memory_order_release);

        s_shuttingDown.store(false, std::memory_order_release);
        s_shadowActive.store(false, std::memory_order_release);
        s_bootstrapPendingCleanup.store(false, std::memory_order_release);

        s_detourPresent       = detourPresent;
        s_detourResize        = detourResize;
        s_maskedBootstrapTgt  = MaskPtr(pTargetPresent);
        s_maskedBootstrapOrig = 0;
        s_maskedTruePresent   = 0;
        s_maskedTrueResize    = 0;
        s_maskedSwapChain     = 0;
        s_maskedOrigVtable    = 0;

        if (!MinHookManager::Init()) return false;
        s_minhookAlive.store(true, std::memory_order_release);

        void* bootstrapOrig = nullptr;
        if (!MinHookManager::CreateHook(pTargetPresent, reinterpret_cast<void*>(detourPresent), &bootstrapOrig) ||
            !MinHookManager::EnableHook(pTargetPresent)) {
            MinHookManager::Shutdown();
            s_minhookAlive.store(false, std::memory_order_release);
            return false;
        }

        s_maskedBootstrapOrig = MaskPtr(bootstrapOrig);
        s_maskedActivePresent.store(s_maskedBootstrapOrig, std::memory_order_release);
        s_maskedActiveResize.store(0, std::memory_order_release);
        s_directMode.store(false, std::memory_order_release);
        s_installed.store(true, std::memory_order_release);
        return true;
#endif
    }

    bool PrivateHook::InstallDirect(IDXGISwapChain* pLiveSwapChain, PresentFn detourPresent, ResizeBuffersFn detourResize) {
        if (!pLiveSwapChain || !detourPresent || !detourResize) return false;

        (void)IndirectSyscall::GetState();

        std::lock_guard<std::mutex> lk(s_hookMutex);
        uint64_t ent = HavsizCrypto::SplitMix64(__rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(&s_ptrVaultKey) ^ BUILD_SEED) | 1ULL;
        s_ptrVaultKey.store(static_cast<uintptr_t>(ent), std::memory_order_release);
        s_sipK0.store(HavsizCrypto::SplitMix64(ent ^ 0x484F4F4B5F4B30ULL) | 1ULL, std::memory_order_release);
        s_sipK1.store(HavsizCrypto::SplitMix64(ent ^ 0x484F4F4B5F4B31ULL) | 1ULL, std::memory_order_release);

        s_shuttingDown.store(false, std::memory_order_release);
        s_shadowActive.store(false, std::memory_order_release);
        s_bootstrapPendingCleanup.store(false, std::memory_order_release);
        s_minhookAlive.store(false, std::memory_order_release);

        s_detourPresent       = detourPresent;
        s_detourResize        = detourResize;
        s_maskedBootstrapTgt  = 0;
        s_maskedBootstrapOrig = 0;
        s_maskedTruePresent   = 0;
        s_maskedTrueResize    = 0;
        s_maskedSwapChain     = 0;
        s_maskedOrigVtable    = 0;

        if (!BindShadowVTableLocked(pLiveSwapChain)) {
            return false;
        }

        s_directMode.store(true, std::memory_order_release);
        s_installed.store(true, std::memory_order_release);
        return true;
    }

    bool PrivateHook::RebindSwapChain(IDXGISwapChain* pNewSwapChain) {
        if (!pNewSwapChain || s_shuttingDown.load(std::memory_order_acquire)) return false;
        if (!s_installed.load(std::memory_order_acquire)) return false;
        std::lock_guard<std::mutex> lk(s_hookMutex);
        if (s_shuttingDown.load(std::memory_order_acquire)) return false;
        return BindShadowVTableLocked(pNewSwapChain);
    }

    bool PrivateHook::RotateShadowTable(const std::atomic<int>& inFlightCallbacks) {
        if (s_shuttingDown.load(std::memory_order_acquire)) return false;
        if (!s_shadowActive.load(std::memory_order_acquire) || s_minhookAlive.load(std::memory_order_acquire)) {
            return false;
        }
        if (inFlightCallbacks.load(std::memory_order_acquire) > 0) return false;

        void* prevRetiredToFree = nullptr;
        {
            std::lock_guard<std::mutex> lk(s_hookMutex);
            if (s_shuttingDown.load(std::memory_order_acquire) || !s_shadowActive.load(std::memory_order_acquire)) {
                return false;
            }
            IDXGISwapChain* sc    = UnmaskPtr<IDXGISwapChain*>(s_maskedSwapChain);
            void** oldShadowTbl   = UnmaskPtr<void**>(s_maskedShadowTable);
            void*  oldShadowPage  = UnmaskPtr<void*>(s_maskedShadowPage);
            size_t count          = s_vtableEntries;
            if (!sc || !oldShadowTbl || !oldShadowPage || count < 18 || !IsReadablePtr(sc, sizeof(void*))) {
                return false;
            }
            if (*reinterpret_cast<void***>(sc) != oldShadowTbl) {
                return false;
            }

            void* newPage = IndirectSyscall::AllocVirtual(4096, PAGE_READWRITE);
            if (!newPage) return false;
            SecureZeroMemory(newPage, 4096);

            size_t maxSlots = 4096 / sizeof(void*);
            size_t maxOffsetSlots = (maxSlots > count + 2) ? (maxSlots - count - 2) : 0;
            size_t randSlot = maxOffsetSlots ? (1 + ((static_cast<size_t>(__rdtsc()) >> 4) % maxOffsetSlots)) : 1;
            if ((randSlot & 1u) == 0u && randSlot + 1 < maxSlots - count) randSlot += 1;

            void** newShadowTbl = reinterpret_cast<void**>(reinterpret_cast<BYTE*>(newPage) + randSlot * sizeof(void*));
            if (IsReadablePtr(oldShadowTbl - 1, sizeof(void*))) {
                newShadowTbl[-1] = oldShadowTbl[-1];
            }
            memcpy(newShadowTbl, oldShadowTbl, count * sizeof(void*));

            uint64_t newHash = HashShadowTable(newShadowTbl, count);
            ULONG oldProt = 0;
            if (!IndirectSyscall::ProtectVirtual(newPage, 4096, PAGE_READONLY, &oldProt)) {
                SecureZeroMemory(newPage, 4096);
                IndirectSyscall::FreeVirtual(newPage);
                return false;
            }
            StealthAPI::VirtualLockSafe(newPage, 4096);

            // Atomically swap SwapChain vtable pointer to the freshly sealed page.
            // Defer freeing oldShadowPage until the next rotation (60-95s later) or Shutdown()
            // so slow Alt+Tab / shader-compile stalls can never hit a UAF on the old page.
            InterlockedExchangePointer(reinterpret_cast<PVOID*>(sc), static_cast<PVOID>(newShadowTbl));
            prevRetiredToFree   = UnmaskPtr<void*>(s_maskedRetiredPage);
            s_maskedRetiredPage = MaskPtr(oldShadowPage);
            s_maskedShadowPage  = MaskPtr(newPage);
            s_maskedShadowTable = MaskPtr(newShadowTbl);
            s_shadowHash        = newHash;
        }

        // Release the page retired 60-95 seconds ago outside s_hookMutex
        if (prevRetiredToFree) {
            ReleasePage(prevRetiredToFree);
        }
        return true;
    }

    AEGIS_NOINLINE
    void PrivateHook::OnPresentFrame(IDXGISwapChain* pSwapChain) {
        if (!pSwapChain || s_shuttingDown.load(std::memory_order_acquire)) return;
        if (!AEGIS_GUARD_INTERNAL(0x4101u)) return;
        s_lastPresentTickMs.store(GetTickCount64(), std::memory_order_relaxed);
        IDXGISwapChain* hookedSc = UnmaskPtr<IDXGISwapChain*>(s_maskedSwapChain);
        if (s_shadowActive.load(std::memory_order_acquire) && hookedSc == pSwapChain) {
            return;
        }

        std::lock_guard<std::mutex> lk(s_hookMutex);
        if (s_shuttingDown.load(std::memory_order_acquire)) return;
        if (!BindShadowVTableLocked(pSwapChain)) return;

        if (s_minhookAlive.load(std::memory_order_acquire)) {
            s_bootstrapPendingCleanup.store(true, std::memory_order_release);
        }
    }

    AEGIS_NOINLINE
    void PrivateHook::TickMainThread(const std::atomic<int>& inFlightCallbacks) {
        if (s_shuttingDown.load(std::memory_order_acquire)) return;
        if (!AEGIS_GUARD_INTERNAL(0x4102u)) return;

#ifndef OO_STRICT_STEALTH_ONLY
        if (s_bootstrapPendingCleanup.exchange(false, std::memory_order_acq_rel)) {
            std::lock_guard<std::mutex> lk(s_hookMutex);
            if (s_minhookAlive.load(std::memory_order_acquire)) {
                MinHookManager::DisableAll();
                if (s_maskedTruePresent) {
                    s_maskedActivePresent.store(s_maskedTruePresent, std::memory_order_release);
                }
                for (int i = 0; i < 60 && (inFlightCallbacks.load(std::memory_order_acquire) > 0 ||
                                           s_inBootstrapCalls.load(std::memory_order_acquire) > 0); ++i) {
                    Sleep(2);
                }
                if (s_inBootstrapCalls.load(std::memory_order_acquire) > 0 ||
                    inFlightCallbacks.load(std::memory_order_acquire) > 0) {
                    s_bootstrapPendingCleanup.store(true, std::memory_order_release);
                    return;
                }
                MinHookManager::Shutdown();
                s_minhookAlive.store(false, std::memory_order_release);
                s_maskedBootstrapOrig = 0;
                s_maskedBootstrapTgt  = 0;
            }
            return;
        }
#else
        (void)inFlightCallbacks;
#endif

        ULONGLONG lastTick = s_lastPresentTickMs.load(std::memory_order_relaxed);
        if (s_shadowActive.load(std::memory_order_acquire) && lastTick > 0 && (GetTickCount64() - lastTick) < 1000ULL) {
            std::lock_guard<std::mutex> lk(s_hookMutex);
            void* shadowPage = UnmaskPtr<void*>(s_maskedShadowPage);
            if (shadowPage) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), shadowPage, &mbi) &&
                    mbi.State == MEM_COMMIT && (mbi.Protect & 0xFFu) != PAGE_READONLY) {
                    ULONG oldP = 0;
                    IndirectSyscall::ProtectVirtual(shadowPage, 4096, PAGE_READONLY, &oldP);
                }
            }
            IDXGISwapChain* sc = UnmaskPtr<IDXGISwapChain*>(s_maskedSwapChain);
            void** shadowTbl   = UnmaskPtr<void**>(s_maskedShadowTable);
            void** origVtbl    = UnmaskPtr<void**>(s_maskedOrigVtable);
            if (sc && shadowTbl && origVtbl && IsReadablePtr(sc, sizeof(void*))) {
                void** cur = *reinterpret_cast<void***>(sc);
                if (cur == origVtbl) {
                    InterlockedExchangePointer(reinterpret_cast<PVOID*>(sc), static_cast<PVOID>(shadowTbl));
                }
            }
        }
    }

    bool PrivateHook::VerifyIntegrity() {
        if (s_shuttingDown.load(std::memory_order_acquire)) return true;
        if (!s_installed.load(std::memory_order_acquire)) return true;
        if (!s_shadowActive.load(std::memory_order_acquire)) {
            return s_minhookAlive.load(std::memory_order_acquire);
        }

        std::lock_guard<std::mutex> lk(s_hookMutex);
        void* shadowPage = UnmaskPtr<void*>(s_maskedShadowPage);
        void** shadowTbl = UnmaskPtr<void**>(s_maskedShadowTable);
        IDXGISwapChain* sc = UnmaskPtr<IDXGISwapChain*>(s_maskedSwapChain);
        if (!shadowPage || !shadowTbl || s_vtableEntries < 18 || !s_detourPresent || !s_detourResize) {
            Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
            return false;
        }

        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), shadowPage, &mbi)) {
            Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
            return false;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
            (mbi.Protect & 0xFFu) != PAGE_READONLY) {
            Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
            return false;
        }

        if (HashShadowTable(shadowTbl, s_vtableEntries) != s_shadowHash) {
            Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
            return false;
        }

        if (shadowTbl[8] != reinterpret_cast<void*>(s_detourPresent) ||
            shadowTbl[13] != reinterpret_cast<void*>(s_detourResize)) {
            Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
            return false;
        }

        uintptr_t modStart = 0, modEnd = 0;
        if (Aegis::GetPrimaryCodeRange(modStart, modEnd)) {
            if (!Aegis::IsAddressInModuleCode(reinterpret_cast<const void*>(s_detourPresent)) ||
                !Aegis::IsAddressInModuleCode(reinterpret_cast<const void*>(s_detourResize)) ||
                Aegis::HasSuspiciousHookOpcodes(reinterpret_cast<const uint8_t*>(s_detourPresent), 16, modStart, modEnd) ||
                Aegis::HasSuspiciousHookOpcodes(reinterpret_cast<const uint8_t*>(s_detourResize), 16, modStart, modEnd)) {
                Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
                return false;
            }
        }

        if (!s_minhookAlive.load(std::memory_order_acquire)) {
            if (s_maskedActivePresent.load(std::memory_order_acquire) != s_maskedTruePresent ||
                s_maskedActiveResize.load(std::memory_order_acquire) != s_maskedTrueResize) {
                Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
                return false;
            }
        }

        if (sc && IsReadablePtr(sc, sizeof(void*))) {
            void** liveVtbl = *reinterpret_cast<void***>(sc);
            if (liveVtbl != shadowTbl) {
                Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
                return false;
            }
        }

        return true;
    }

    bool PrivateHook::Shutdown(const std::atomic<int>& inFlightCallbacks) {
        s_shuttingDown.store(true, std::memory_order_release);

        {
            std::lock_guard<std::mutex> lk(s_hookMutex);
            IDXGISwapChain* sc = UnmaskPtr<IDXGISwapChain*>(s_maskedSwapChain);
            void** origVtbl    = UnmaskPtr<void**>(s_maskedOrigVtable);
            void** shadowTbl   = UnmaskPtr<void**>(s_maskedShadowTable);
            if (sc && origVtbl && shadowTbl && IsReadablePtr(sc, sizeof(void*))) {
                void** cur = *reinterpret_cast<void***>(sc);
                if (cur == shadowTbl) {
                    InterlockedExchangePointer(reinterpret_cast<PVOID*>(sc), static_cast<PVOID>(origVtbl));
                }
            }
            s_shadowActive.store(false, std::memory_order_release);
            s_directMode.store(false, std::memory_order_release);
            s_installed.store(false, std::memory_order_release);

#ifndef OO_STRICT_STEALTH_ONLY
            if (s_minhookAlive.load(std::memory_order_acquire)) {
                MinHookManager::DisableAll();
            }
#endif
        }

        for (int i = 0; i < 600 && (inFlightCallbacks.load(std::memory_order_acquire) > 0 ||
                                    s_inBootstrapCalls.load(std::memory_order_acquire) > 0); ++i) {
            Sleep(5);
        }
        Sleep(50);

        bool drained = (inFlightCallbacks.load(std::memory_order_acquire) == 0 &&
                        s_inBootstrapCalls.load(std::memory_order_acquire) == 0);

        std::lock_guard<std::mutex> lk(s_hookMutex);
        if (drained) {
#ifndef OO_STRICT_STEALTH_ONLY
            if (s_minhookAlive.load(std::memory_order_acquire)) {
                MinHookManager::Shutdown();
                s_minhookAlive.store(false, std::memory_order_release);
            }
#endif
            // Defer retirement of previous shadow page so any in-flight call on old SwapChain cannot UAF
            void* prevShadowPage = UnmaskPtr<void*>(s_maskedShadowPage);
            if (prevShadowPage) {
                FreeRetiredPage();
                s_maskedRetiredPage = MaskPtr(prevShadowPage);
                s_maskedShadowPage  = 0;
                s_maskedShadowTable = 0;
                s_vtableEntries     = 0;
                s_shadowHash        = 0;
            }
            FreeRetiredPage();
            s_maskedActivePresent.store(0, std::memory_order_release);
            s_maskedActiveResize.store(0, std::memory_order_release);
        }

        s_maskedSwapChain  = 0;
        s_maskedOrigVtable = 0;
        return drained;
    }

    HRESULT PrivateHook::CallPresent(IDXGISwapChain* pSwapChain, UINT SyncInterval, UINT Flags) {
        uintptr_t maskedFn = s_maskedActivePresent.load(std::memory_order_acquire);
        PresentFn fn = UnmaskPtr<PresentFn>(maskedFn);
        if (!fn) return S_OK;
        if (s_maskedBootstrapOrig && maskedFn == s_maskedBootstrapOrig) {
            s_inBootstrapCalls.fetch_add(1, std::memory_order_acq_rel);
            HRESULT hr = fn(pSwapChain, SyncInterval, Flags);
            s_inBootstrapCalls.fetch_sub(1, std::memory_order_acq_rel);
            return hr;
        }
        return fn(pSwapChain, SyncInterval, Flags);
    }

    HRESULT PrivateHook::CallResizeBuffers(IDXGISwapChain* pSwapChain, UINT BufferCount, UINT Width, UINT Height, DXGI_FORMAT NewFormat, UINT SwapChainFlags) {
        uintptr_t maskedFn = s_maskedActiveResize.load(std::memory_order_acquire);
        ResizeBuffersFn fn = UnmaskPtr<ResizeBuffersFn>(maskedFn);
        return fn ? fn(pSwapChain, BufferCount, Width, Height, NewFormat, SwapChainFlags) : S_OK;
    }

    bool PrivateHook::IsShadowActive() {
        return s_shadowActive.load(std::memory_order_acquire);
    }

    bool PrivateHook::IsDirectMode() {
        return s_directMode.load(std::memory_order_acquire);
    }

} // namespace ExecutionHooking
