#pragma once
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <atomic>
#include <intrin.h>
#include "indirect_syscall.h"
#include "havsizlik/crypto_core.h"
#include "havsizlik/aegis_shield.h"

#ifndef BUILD_SEED
#define BUILD_SEED 0x4D9E3779u
#endif

// ============================================================================
// OnlyOne VIP Pro Custom Security Engine (VipShield) - Hardened Edition
//   1. Cipher64       : Process-keyed SipHash-2-4 + SplitMix64 ARX stream vault
//   2. GuardedValue<T>: Dual-masked + inverted mirror + SipHash tag (anti-freeze)
//   3. SecureArena<T> : Randomized heap arena outside .bss with cryptographic
//                       head/tail canaries that report directly to AegisShield
//   4. CodeSeal       : Coordinated multi-anchor + full .text/.pdata Aegis gate
//   5. PanicGuard     : Instant F9 clean-screen & Type-3 Glow memory scrubber
// ============================================================================

namespace VipShield {

    // ------------------------------------------------------------------------
    // 1. Keyed SipHash-2-4 + SplitMix64 Stream Cipher Vault
    // ------------------------------------------------------------------------
    class Cipher64 {
    private:
        static inline std::atomic<uint64_t> s_nonceSeq{1};
        static inline std::atomic<uint64_t> s_procK0{0};
        static inline std::atomic<uint64_t> s_procK1{0};

        static inline void EnsureProcKeys(uint64_t& k0, uint64_t& k1) {
            k0 = s_procK0.load(std::memory_order_acquire);
            k1 = s_procK1.load(std::memory_order_acquire);
            if (!k0 || !k1) {
                uint64_t seed = __rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(&s_procK0) ^ BUILD_SEED;
                k0 = HavsizCrypto::SplitMix64(seed ^ 0x5649505F4B30ULL) | 1ULL;
                k1 = HavsizCrypto::SplitMix64(seed ^ 0x5649505F4B31ULL) | 1ULL;
                s_procK0.store(k0, std::memory_order_release);
                s_procK1.store(k1, std::memory_order_release);
            }
        }

    public:
        static inline uint64_t NextStreamWord(uint64_t state) {
            uint64_t k0 = 0, k1 = 0;
            EnsureProcKeys(k0, k1);
            return HavsizCrypto::SipHashU64(state, k0, k1);
        }

        static inline uint64_t PackValue(uint32_t plain) {
            uint64_t seq = s_nonceSeq.fetch_add(1, std::memory_order_relaxed) * 0x9E3779B97F4A7C15ULL;
            uint32_t nonce = static_cast<uint32_t>((__rdtsc() ^ GetTickCount64() ^ seq ^ BUILD_SEED) & 0xFFFFFFFFu) | 1u;
            uint32_t mask  = static_cast<uint32_t>(NextStreamWord(nonce));
            uint32_t enc   = plain ^ mask;
            return (static_cast<uint64_t>(nonce) << 32) | static_cast<uint64_t>(enc);
        }

        static inline uint32_t UnpackValue(uint64_t packed) {
            if (!packed) return 0;
            uint32_t nonce = static_cast<uint32_t>(packed >> 32);
            uint32_t mask  = static_cast<uint32_t>(NextStreamWord(nonce));
            return static_cast<uint32_t>(packed) ^ mask;
        }
    };

    // ------------------------------------------------------------------------
    // 1B. Anti-Cheat-Engine Dual-Mirrored Encrypted Integer Vault
    //     Stores encrypted value + bitwise-inverted shadow + SipHash tag.
    //     Any external freeze/single-write edit triggers Aegis::TR_CANARY_CORRUPT.
    // ------------------------------------------------------------------------
    template<typename IntT>
    class GuardedValue {
    private:
        volatile uint64_t m_packed  = 0;
        volatile uint64_t m_mirror  = 0;
        volatile uint64_t m_authTag = 0;

    public:
        GuardedValue(IntT initVal = 0) { Set(initVal); }

        inline void Set(IntT val) {
            uint32_t raw = static_cast<uint32_t>(val);
            uint64_t p   = Cipher64::PackValue(raw);
            uint64_t m   = Cipher64::PackValue(~raw);
            uint64_t tag = Cipher64::NextStreamWord(p ^ (m * 0x9E3779B97F4A7C15ULL)) | 1ULL;
            m_packed  = p;
            m_mirror  = m;
            m_authTag = tag;
        }

        inline IntT Get() const {
            uint64_t p   = m_packed;
            uint64_t m   = m_mirror;
            uint64_t tag = m_authTag;
            uint64_t expTag = Cipher64::NextStreamWord(p ^ (m * 0x9E3779B97F4A7C15ULL)) | 1ULL;
            uint32_t v1 = Cipher64::UnpackValue(p);
            uint32_t v2 = ~Cipher64::UnpackValue(m);
            if (tag != expTag || v1 != v2) {
                Aegis::ReportTamper(Aegis::TR_CANARY_CORRUPT);
                return static_cast<IntT>(0);
            }
            return static_cast<IntT>(v1);
        }

        inline void Rotate() {
            IntT cur = Get();
            if (Aegis::GetTamperReasons() == Aegis::TR_NONE) {
                Set(cur);
            }
        }
    };

    class EncryptedInt : public GuardedValue<int> {
    public:
        using GuardedValue<int>::GuardedValue;
    };

    // ------------------------------------------------------------------------
    // 2. Randomized Heap Arena (Moves sensitive ESP buffers out of DLL .bss)
    // ------------------------------------------------------------------------
    template<typename T, size_t Count>
    class SecureArena {
    private:
        void*     m_rawAlloc   = nullptr;
        size_t    m_allocBytes = 0;
        T*        m_ptr        = nullptr;
        uint64_t* m_headCanary = nullptr;
        uint64_t* m_tailCanary = nullptr;
        uint64_t  m_expectedCanary = 0;
        T         m_fallback[Count]{};

    public:
        void Init() {
            if (m_rawAlloc) return;
            uint64_t entropy = __rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(this);
            size_t jitterOffset = 64 + static_cast<size_t>((entropy & 0x1Fu) * 64u);
            size_t payloadBytes = sizeof(T) * Count;
            m_allocBytes = jitterOffset + payloadBytes + 128;

            m_rawAlloc = IndirectSyscall::AllocVirtual(m_allocBytes, PAGE_READWRITE);
            if (!m_rawAlloc) {
                using pVA = LPVOID(WINAPI*)(LPVOID, SIZE_T, DWORD, DWORD);
                if (auto fn = reinterpret_cast<pVA>(LI_API("kernel32.dll", VirtualAlloc))) {
                    m_rawAlloc = fn(nullptr, m_allocBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                }
            }
            if (m_rawAlloc) {
                BYTE* base = reinterpret_cast<BYTE*>(m_rawAlloc) + jitterOffset;
                m_headCanary = reinterpret_cast<uint64_t*>(base - sizeof(uint64_t));
                m_ptr        = reinterpret_cast<T*>(base);
                m_tailCanary = reinterpret_cast<uint64_t*>(base + payloadBytes);

                m_expectedCanary = Cipher64::NextStreamWord(entropy ^ BUILD_SEED) | 1ULL;
                *m_headCanary = m_expectedCanary;
                *m_tailCanary = m_expectedCanary ^ 0xA5A55A5AA5A55A5AULL;
                memset(m_ptr, 0, payloadBytes);
            }
        }

        void Release() {
            if (m_rawAlloc) {
                SecureZeroMemory(m_rawAlloc, m_allocBytes);
                if (!IndirectSyscall::FreeVirtual(m_rawAlloc)) {
                    using pVF = BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD);
                    if (auto fn = reinterpret_cast<pVF>(LI_API("kernel32.dll", VirtualFree))) {
                        fn(m_rawAlloc, 0, MEM_RELEASE);
                    }
                }
                m_rawAlloc   = nullptr;
                m_ptr        = nullptr;
                m_headCanary = nullptr;
                m_tailCanary = nullptr;
                m_allocBytes = 0;
            }
            SecureZeroMemory(m_fallback, sizeof(m_fallback));
        }

        bool IsCanaryIntact() const {
            if (!m_rawAlloc || !m_headCanary || !m_tailCanary) return true;
            bool ok = (*m_headCanary == m_expectedCanary) &&
                      (*m_tailCanary == (m_expectedCanary ^ 0xA5A55A5AA5A55A5AULL));
            if (!ok) {
                Aegis::ReportTamper(Aegis::TR_CANARY_CORRUPT);
            }
            return ok;
        }

        inline T* Data() {
            if (!m_ptr) Init();
            return m_ptr ? m_ptr : m_fallback;
        }

        inline T& operator[](size_t idx) {
            return Data()[idx < Count ? idx : 0];
        }
    };

    // ------------------------------------------------------------------------
    // 3. Multi-Anchor + Full-Code Integrity Seal (Coordinated with AegisShield)
    // ------------------------------------------------------------------------
    class CodeSeal {
    private:
        static constexpr size_t kMaxAnchors = 8;
        static inline std::atomic<bool>  s_initialized{false};
        static inline volatile uint64_t  s_sealMask = 0;
        static inline volatile uint64_t  s_anchorHashes[kMaxAnchors] = {};
        static inline volatile uintptr_t s_anchorMaskedPtrs[kMaxAnchors] = {};
        static inline volatile uint16_t  s_anchorLens[kMaxAnchors] = {};

        static size_t SafeCodeWindowLen(const void* fnPtr) {
            if (!fnPtr) return 0;
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), fnPtr, &mbi) ||
                mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
                return 0;
            }
            uintptr_t addr = reinterpret_cast<uintptr_t>(fnPtr);
            uintptr_t end  = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (addr >= end) return 0;
            size_t avail = static_cast<size_t>(end - addr);
            return avail < 512u ? avail : 512u;
        }

        static uint64_t HashCodeWindow(const void* fnPtr, size_t len, uint64_t keySeed) {
            if (!fnPtr || len == 0) return 0;
            return HavsizCrypto::SipHash24(fnPtr, len, keySeed ^ BUILD_SEED, keySeed * 0x9E3779B97F4A7C15ULL) | 1ULL;
        }

    public:
        static void SealAnchors(
            const void* fnA,
            const void* fnB,
            const void* fnC = nullptr,
            const void* fnD = nullptr,
            const void* fnE = nullptr,
            const void* fnF = nullptr,
            const void* fnG = nullptr,
            const void* fnH = nullptr) {
            uint64_t mask = Cipher64::NextStreamWord(__rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(&s_sealMask) ^ BUILD_SEED) | 1ULL;
            s_sealMask = mask;
            const void* ptrs[kMaxAnchors] = { fnA, fnB, fnC, fnD, fnE, fnF, fnG, fnH };
            const char* tags[kMaxAnchors] = { "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7" };
            for (size_t i = 0; i < kMaxAnchors; ++i) {
                size_t len = SafeCodeWindowLen(ptrs[i]);
                s_anchorLens[i] = static_cast<uint16_t>(len);
                if (ptrs[i] && len > 0) {
                    s_anchorMaskedPtrs[i] = reinterpret_cast<uintptr_t>(ptrs[i]) ^ static_cast<uintptr_t>(mask);
                    s_anchorHashes[i]     = HashCodeWindow(ptrs[i], len, mask) ^ mask;
                    Aegis::RegisterProtectedFunction(tags[i], ptrs[i], len);
                } else {
                    s_anchorMaskedPtrs[i] = 0;
                    s_anchorHashes[i]     = 0;
                }
            }
            s_initialized.store(true, std::memory_order_release);
        }

        static bool VerifyAnchors() {
            if (!s_initialized.load(std::memory_order_acquire)) return false;
            uint64_t mask = s_sealMask;
            if (!mask) return false; // fail-closed!
            for (size_t i = 0; i < kMaxAnchors; ++i) {
                uintptr_t maskedPtr = s_anchorMaskedPtrs[i];
                uint16_t  len       = s_anchorLens[i];
                if (!maskedPtr || !len) continue;
                const void* fnPtr = reinterpret_cast<const void*>(maskedPtr ^ static_cast<uintptr_t>(mask));
                uint64_t expected = s_anchorHashes[i] ^ mask;
                if (HashCodeWindow(fnPtr, len, mask) != expected) {
                    Aegis::ReportTamper(Aegis::TR_REG_FUNC_HOOKED);
                    return false;
                }
            }
            if (Aegis::IsSealed() && !Aegis::VerifyRegisteredFunctions()) {
                return false;
            }
            return true;
        }
    };

    // ------------------------------------------------------------------------
    // 4. Instant Panic / Clean-Screen & Glow-Scrub Controller (F9 Key)
    // ------------------------------------------------------------------------
    class PanicGuard {
    private:
        static inline std::atomic<bool> s_panicActive{false};
        static inline std::atomic<bool> s_needsGlowScrub{false};

    public:
        static inline bool IsPanicActive() {
            return s_panicActive.load(std::memory_order_relaxed);
        }

        static inline bool ConsumeGlowScrubRequest() {
            return s_needsGlowScrub.exchange(false, std::memory_order_acq_rel);
        }

        static inline void TogglePanic() {
            bool newState = !s_panicActive.load(std::memory_order_relaxed);
            s_panicActive.store(newState, std::memory_order_release);
            if (newState) {
                s_needsGlowScrub.store(true, std::memory_order_release);
            }
        }
    };

    // ------------------------------------------------------------------------
    // 5. PAGE_READONLY SipHash-Sealed Shadow VTable (matches .rdata protection)
    //    Allocates a page-aligned buffer via IndirectSyscall, places the copy
    //    (including slot [-1] RTTI CompleteObjectLocator) at a randomized
    //    16-byte-aligned offset, seals with SipHash-2-4, and locks PAGE_READONLY.
    // ------------------------------------------------------------------------
    struct SealedShadowVTable {
        void*    pageBase   = nullptr;
        size_t   pageBytes  = 0u;
        void**   allocBase  = nullptr; // points to slot [-1] (RTTI)
        void**   vtable     = nullptr; // points to slot [0]
        size_t   totalSlots = 0u;      // slotCount + 1 (includes [-1])
        uint64_t sipK0      = 0ULL;
        uint64_t sipK1      = 0ULL;
        uint64_t sealedHash = 0ULL;

        inline bool IsValid() const {
            return pageBase != nullptr && vtable != nullptr && totalSlots >= 2u;
        }

        inline bool Create(void** origVTable, size_t slotCount, size_t hookSlotIdx, void* hookFn,
                           size_t hookSlotIdx2 = ~static_cast<size_t>(0u), void* hookFn2 = nullptr) {
            Destroy();
            if (!origVTable || slotCount == 0u || hookSlotIdx >= slotCount || !hookFn) return false;
            if (hookFn2 && hookSlotIdx2 >= slotCount) return false;

            const size_t needSlots = slotCount + 1u; // [-1] RTTI + [0..slotCount-1]
            const size_t needBytes = needSlots * sizeof(void*);
            const size_t allocBytes = (needBytes + 4095u) & ~static_cast<size_t>(4095u);

            void* page = IndirectSyscall::AllocVirtual(allocBytes, PAGE_READWRITE);
            if (!page) return false;
            SecureZeroMemory(page, allocBytes);

            const size_t maxSlots = allocBytes / sizeof(void*);
            const size_t maxOffSlots = (maxSlots > needSlots) ? (maxSlots - needSlots) : 0u;
            size_t randSlot = maxOffSlots
                ? (static_cast<size_t>(HavsizCrypto::SplitMix64(__rdtsc() ^ reinterpret_cast<uintptr_t>(page) ^ BUILD_SEED)) % maxOffSlots)
                : 0u;
            randSlot &= ~static_cast<size_t>(1u); // preserve 16-byte alignment

            void** basePtr = reinterpret_cast<void**>(reinterpret_cast<uint8_t*>(page) + randSlot * sizeof(void*));
            std::memcpy(basePtr, origVTable - 1, needBytes);
            void** vtPtr = basePtr + 1;
            vtPtr[hookSlotIdx] = hookFn;
            if (hookFn2) {
                vtPtr[hookSlotIdx2] = hookFn2;
            }

            uint64_t seed = __rdtsc() ^ GetTickCount64() ^ reinterpret_cast<uintptr_t>(page) ^ BUILD_SEED;
            uint64_t k0 = HavsizCrypto::SplitMix64(seed ^ 0x535654424C5F4B30ULL) | 1ULL;
            uint64_t k1 = HavsizCrypto::SplitMix64(seed ^ 0x535654424C5F4B31ULL) | 1ULL;
            uint64_t hash = HavsizCrypto::SipHash24(basePtr, needBytes, k0, k1) | 1ULL;

            ULONG oldProt = 0;
            if (!IndirectSyscall::ProtectVirtual(page, allocBytes, PAGE_READONLY, &oldProt)) {
                SecureZeroMemory(page, allocBytes);
                IndirectSyscall::FreeVirtual(page);
                return false;
            }
            {
                using pVirtualLock = BOOL(WINAPI*)(LPVOID, SIZE_T);
                static pVirtualLock s_vl = nullptr;
                if (!s_vl) s_vl = reinterpret_cast<pVirtualLock>(LI_API("kernel32.dll", VirtualLock));
                if (s_vl) s_vl(page, allocBytes);
            }

            pageBase   = page;
            pageBytes  = allocBytes;
            allocBase  = basePtr;
            vtable     = vtPtr;
            totalSlots = needSlots;
            sipK0      = k0;
            sipK1      = k1;
            sealedHash = hash;
            return true;
        }

        inline bool Verify() const {
            if (!IsValid()) return true; // not installed yet -> no false positive
            MEMORY_BASIC_INFORMATION mbi{};
            if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), pageBase, &mbi)) return false;
            if (mbi.State != MEM_COMMIT || (mbi.Protect & 0xFFu) != PAGE_READONLY) return false;
            uint64_t got = HavsizCrypto::SipHash24(allocBase, totalSlots * sizeof(void*), sipK0, sipK1) | 1ULL;
            return got == sealedHash;
        }

        inline void Destroy() {
            if (pageBase && pageBytes) {
                {
                    using pVirtualUnlock = BOOL(WINAPI*)(LPVOID, SIZE_T);
                    static pVirtualUnlock s_vu = nullptr;
                    if (!s_vu) s_vu = reinterpret_cast<pVirtualUnlock>(LI_API("kernel32.dll", VirtualUnlock));
                    if (s_vu) s_vu(pageBase, pageBytes);
                }
                ULONG oldProt = 0;
                IndirectSyscall::ProtectVirtual(pageBase, pageBytes, PAGE_READWRITE, &oldProt);
                SecureZeroMemory(pageBase, pageBytes);
                IndirectSyscall::FreeVirtual(pageBase);
            }
            pageBase   = nullptr;
            pageBytes  = 0u;
            allocBase  = nullptr;
            vtable     = nullptr;
            totalSlots = 0u;
            sipK0      = 0ULL;
            sipK1      = 0ULL;
            sealedHash = 0ULL;
        }
    };

} // namespace VipShield
