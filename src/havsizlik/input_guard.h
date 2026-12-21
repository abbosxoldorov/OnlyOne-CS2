#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include "../stealth_api.h"

// =============================================================================
// InputGuard: Additive Game-Window Focus & WndProc Chain Integrity Watchdog
//
// Monitors CS2's active HWND and GWLP_WNDPROC state across Alt+Tab, fullscreen
// switches, and overlay transitions without removing or altering WndProcHook.
// =============================================================================

namespace InputGuard {

    inline std::atomic<HWND>     g_trackedHwnd{nullptr};
    inline std::atomic<bool>     g_windowFocused{true};

    inline void Reset() {
        g_trackedHwnd.store(nullptr, std::memory_order_release);
        g_windowFocused.store(true, std::memory_order_release);
    }

    inline void TrackWindow(HWND hwnd) {
        g_trackedHwnd.store(hwnd, std::memory_order_release);
        if (hwnd && IsWindow(hwnd)) {
            g_windowFocused.store(GetForegroundWindow() == hwnd, std::memory_order_relaxed);
        }
    }

    inline bool IsGameWindowFocused() {
        return g_windowFocused.load(std::memory_order_relaxed);
    }

    // Fast O(1) focus refresh for MainThread's 20 ms tick (zero render-thread cost)
    inline void RefreshFocusFast(HWND hwnd) {
        if (!hwnd || !IsWindow(hwnd)) {
            g_windowFocused.store(false, std::memory_order_relaxed);
            return;
        }
        g_windowFocused.store(GetForegroundWindow() == hwnd, std::memory_order_relaxed);
    }

    // Periodic watchdog tick: updates focus state and verifies HWND + WndProc chain health
    inline bool VerifyWindowChain(HWND hwnd, WNDPROC expectedHook) {
        if (!hwnd || !IsWindow(hwnd)) {
            g_windowFocused.store(false, std::memory_order_relaxed);
            return false;
        }
        g_trackedHwnd.store(hwnd, std::memory_order_release);
        g_windowFocused.store(GetForegroundWindow() == hwnd, std::memory_order_relaxed);
        if (!expectedHook) return true;
        LONG_PTR cur = StealthAPI::GetWindowLongPtrSafe(hwnd, GWLP_WNDPROC);
        return (cur == reinterpret_cast<LONG_PTR>(expectedHook));
    }

} // namespace InputGuard
