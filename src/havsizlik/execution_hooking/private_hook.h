#pragma once
#include <windows.h>
#include <dxgi.h>
#include <atomic>
#include <cstdint>

namespace ExecutionHooking {

    using PresentFn       = HRESULT(__stdcall*)(IDXGISwapChain*, UINT, UINT);
    using ResizeBuffersFn = HRESULT(__stdcall*)(IDXGISwapChain*, UINT, UINT, UINT, DXGI_FORMAT, UINT);

    // =========================================================================
    // PrivateHook: 1-Shot Bootstrap -> Zero-Inline Shadow COM VTable Engine
    // - Captures live game IDXGISwapChain* on Frame 1 via 1-shot detour
    // - Allocates & locks PAGE_READONLY Shadow VTable via IndirectSyscall
    // - Seals Shadow VTable entries with FNV-1a integrity verification
    // - Safe bootstrap trampoline drain prevents Frame-1 shutdown UAF
    // =========================================================================
    class PrivateHook {
    public:
        static bool Install(void* pTargetPresent, PresentFn detourPresent, ResizeBuffersFn detourResize);
        // Additive zero-inline primary path: binds directly to a live IDXGISwapChain* read from game memory
        // without creating a dummy device or initializing MinHook.
        static bool InstallDirect(IDXGISwapChain* pLiveSwapChain, PresentFn detourPresent, ResizeBuffersFn detourResize);
        static bool RebindSwapChain(IDXGISwapChain* pNewSwapChain);
        static bool RotateShadowTable(const std::atomic<int>& inFlightCallbacks);
        static void OnPresentFrame(IDXGISwapChain* pSwapChain);
        static void TickMainThread(const std::atomic<int>& inFlightCallbacks);
        static bool Shutdown(const std::atomic<int>& inFlightCallbacks);

        static HRESULT CallPresent(IDXGISwapChain* pSwapChain, UINT SyncInterval, UINT Flags);
        static HRESULT CallResizeBuffers(IDXGISwapChain* pSwapChain, UINT BufferCount, UINT Width, UINT Height, DXGI_FORMAT NewFormat, UINT SwapChainFlags);

        static bool IsShadowActive();
        static bool IsDirectMode();
        static bool VerifyIntegrity();
    };

} // namespace ExecutionHooking
