#pragma once
#include <windows.h>
#include <dxgi.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include "aegis_shield.h"
#include "execution_hooking/dxgi_memory_resolver.h"

// =============================================================================
// GameIntegrity: Additive Game-Memory Module & SwapChain Integrity Watchdog
//
// Strengthens runtime reliability & verification purely by reading game memory
// and validating module identities without altering or removing existing
// Bypass / AegisShield functionality.
// =============================================================================

namespace GameIntegrity {

    struct TrackedModules {
        ExecutionHooking::DxgiMemoryResolver::ModuleRange renderDx11{};
        ExecutionHooking::DxgiMemoryResolver::ModuleRange dxgi{};
        ExecutionHooking::DxgiMemoryResolver::ModuleRange client{};
        ExecutionHooking::DxgiMemoryResolver::ModuleRange sceneSys{};
        ExecutionHooking::DxgiMemoryResolver::ModuleRange matSys2{};
        ExecutionHooking::DxgiMemoryResolver::ModuleRange engine2{};
        ExecutionHooking::DxgiMemoryResolver::ModuleRange tier0{};
        ExecutionHooking::DxgiMemoryResolver::ModuleRange vphysics2{};
        ExecutionHooking::DxgiMemoryResolver::ModuleRange inputSys{};
        bool initialized = false;
    };

    inline TrackedModules                g_modules{};
    inline std::atomic<bool>             g_initialized{false};
    inline std::atomic<bool>             g_directSwapChainMode{false};
    inline std::atomic<uint32_t>         g_directMethodUsed{0};
    inline std::atomic<IDXGISwapChain*>  g_lastKnownSwapChain{nullptr};
    inline std::atomic<uint32_t>         g_rebindCount{0};

    inline bool Initialize() {
        TrackedModules m{};
        bool okRs   = ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("rendersystemdx11.dll"), m.renderDx11);
        bool okDxgi = ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("dxgi.dll"), m.dxgi);
        bool okCli  = ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("client.dll"), m.client);
        (void)ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("scenesystem.dll"), m.sceneSys);
        (void)ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("materialsystem2.dll"), m.matSys2);
        (void)ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("engine2.dll"), m.engine2);
        (void)ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("tier0.dll"), m.tier0);
        (void)ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("vphysics2.dll"), m.vphysics2);
        (void)ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(ENCRYPT("inputsystem.dll"), m.inputSys);
        m.initialized = (okRs && okDxgi && okCli);
        g_modules = m;
        g_initialized.store(m.initialized, std::memory_order_release);
        return m.initialized;
    }

    inline void RecordDirectSwapChainBinding(IDXGISwapChain* sc, uint32_t methodUsed) {
        g_lastKnownSwapChain.store(sc, std::memory_order_release);
        g_directMethodUsed.store(methodUsed, std::memory_order_release);
        g_directSwapChainMode.store(sc != nullptr, std::memory_order_release);
    }

    inline bool IsDirectSwapChainActive() {
        return g_directSwapChainMode.load(std::memory_order_acquire);
    }

    inline uint32_t GetDirectMethodUsed() {
        return g_directMethodUsed.load(std::memory_order_acquire);
    }

    inline uint32_t GetRebindCount() {
        return g_rebindCount.load(std::memory_order_relaxed);
    }

    inline bool IsModuleHeaderIntact(const ExecutionHooking::DxgiMemoryResolver::ModuleRange& mod) {
        if (!mod.base || !mod.imageSize) return true; // optional module not present at init
        IMAGE_DOS_HEADER dos{};
        if (!ExecutionHooking::DxgiMemoryResolver::SafeRead(mod.base, dos)) return false;
        if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
        if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) return false;
        IMAGE_NT_HEADERS nt{};
        if (!ExecutionHooking::DxgiMemoryResolver::SafeRead(mod.base + static_cast<uintptr_t>(dos.e_lfanew), nt)) return false;
        if (nt.Signature != IMAGE_NT_SIGNATURE) return false;
        return (nt.OptionalHeader.SizeOfImage == mod.imageSize &&
                nt.FileHeader.TimeDateStamp == mod.timeStamp);
    }

    // Verifies that core game/graphics modules remain mapped at their initial bases with intact PE identity
    inline bool VerifyGameModulesIntact() {
        if (!g_initialized.load(std::memory_order_acquire)) return true;
        return IsModuleHeaderIntact(g_modules.renderDx11) &&
               IsModuleHeaderIntact(g_modules.dxgi) &&
               IsModuleHeaderIntact(g_modules.client) &&
               IsModuleHeaderIntact(g_modules.sceneSys) &&
               IsModuleHeaderIntact(g_modules.matSys2) &&
               IsModuleHeaderIntact(g_modules.engine2) &&
               IsModuleHeaderIntact(g_modules.tier0) &&
               IsModuleHeaderIntact(g_modules.vphysics2) &&
               IsModuleHeaderIntact(g_modules.inputSys);
    }

    // Checks if CS2 recreated its live IDXGISwapChain* (e.g. Alt+Tab / display mode switch).
    // Returns the new IDXGISwapChain* if it changed, or nullptr if unchanged / unavailable.
    inline IDXGISwapChain* PollSwapChainChange() {
        if (!g_directSwapChainMode.load(std::memory_order_acquire)) return nullptr;
        IDXGISwapChain* prev = g_lastKnownSwapChain.load(std::memory_order_acquire);
        IDXGISwapChain* cur  = ExecutionHooking::DxgiMemoryResolver::ResolveLiveSwapChain();
        if (cur && cur != prev) {
            g_lastKnownSwapChain.store(cur, std::memory_order_release);
            g_rebindCount.fetch_add(1, std::memory_order_relaxed);
            return cur;
        }
        return nullptr;
    }

    inline void Reset() {
        g_directSwapChainMode.store(false, std::memory_order_release);
        g_directMethodUsed.store(0, std::memory_order_release);
        g_lastKnownSwapChain.store(nullptr, std::memory_order_release);
        g_initialized.store(false, std::memory_order_release);
    }

} // namespace GameIntegrity
