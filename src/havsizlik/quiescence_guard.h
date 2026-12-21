#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>

// =============================================================================
// QuiescenceGuard: Unified Atomic Callback Drain & Shutdown Barrier
//
// Tracks in-flight hook callbacks across Present, ResizeBuffers, and WndProc
// with a single draining gate so shutdown/unload cleanly rejects new entries
// and waits for all active callbacks to exit before tearing down resources.
// =============================================================================

namespace QuiescenceGuard {

    enum HookChannel : uint32_t {
        kChannelPresent = 0,
        kChannelResize  = 1,
        kChannelWndProc = 2,
        kChannelCount   = 3
    };

    inline std::atomic<bool>     g_draining{false};
    inline std::atomic<int32_t>  g_inFlight[kChannelCount]{};

    inline void Reset() {
        g_draining.store(false, std::memory_order_release);
        for (uint32_t i = 0; i < kChannelCount; ++i) {
            g_inFlight[i].store(0, std::memory_order_release);
        }
    }

    inline void BeginDrain() {
        g_draining.store(true, std::memory_order_seq_cst);
    }

    inline bool IsDraining() {
        return g_draining.load(std::memory_order_acquire);
    }

    inline int32_t TotalInFlight() {
        int32_t sum = 0;
        for (uint32_t i = 0; i < kChannelCount; ++i) {
            sum += g_inFlight[i].load(std::memory_order_seq_cst);
        }
        return sum;
    }

    inline bool WaitUntilQuiesced(uint32_t timeoutMs = 2000u) {
        BeginDrain();
        ULONGLONG start = GetTickCount64();
        while (TotalInFlight() > 0) {
            if (GetTickCount64() - start >= timeoutMs) {
                return false;
            }
            Sleep(2);
        }
        return true;
    }

    class ChannelScope {
    public:
        explicit ChannelScope(HookChannel ch) : m_ch(ch), m_entered(false) {
            if (ch < kChannelCount && !g_draining.load(std::memory_order_acquire)) {
                g_inFlight[ch].fetch_add(1, std::memory_order_seq_cst);
                if (!g_draining.load(std::memory_order_seq_cst)) {
                    m_entered = true;
                } else {
                    g_inFlight[ch].fetch_sub(1, std::memory_order_acq_rel);
                }
            }
        }

        ~ChannelScope() {
            if (m_entered) {
                g_inFlight[m_ch].fetch_sub(1, std::memory_order_acq_rel);
            }
        }

        bool Entered() const { return m_entered; }

        ChannelScope(const ChannelScope&) = delete;
        ChannelScope& operator=(const ChannelScope&) = delete;

    private:
        HookChannel m_ch;
        bool        m_entered;
    };

} // namespace QuiescenceGuard
