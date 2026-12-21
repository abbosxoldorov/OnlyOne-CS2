#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <atomic>
#include <cstring>
#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"
#include "memory.h"
#include "scanner.h"
#include "obf.h"
#include "esp.h"
#include "chams.h"
#include "wallbang.h"
#include "config.h"
#include "menu.h"

#include "auth.h"
#include "crash_diag.h"
#include "havsizlik/aegis_shield.h"
#include "havsizlik/cvar_resolver.h"
#include "havsizlik/dx11_state_guard.h"
#include "havsizlik/engine_state_gate.h"
#include "havsizlik/game_code_oracle.h"
#include "havsizlik/game_entropy_seal.h"
#include "havsizlik/code_baseline_seal.h"
#include "havsizlik/image_disk_audit.h"
#include "havsizlik/game_integrity.h"
#include "havsizlik/input_guard.h"
#include "havsizlik/input_system_sync.h"
#include "havsizlik/quiescence_guard.h"
#include "havsizlik/schema_resolver.h"
#include "havsizlik/thread_hygiene.h"
#include "havsizlik/write_guard.h"
#include "havsizlik/execution_hooking/dxgi_memory_resolver.h"
#include "havsizlik/execution_hooking/private_hook.h"
#include "undefeated_font.h"
#include "bypass.h"
#include "stealth_api.h"

Memory g_memory;
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

std::atomic<HWND> g_hwnd{nullptr};
std::atomic<WNDPROC> oWndProc{nullptr};
ID3D11Device* g_pd3dDevice = nullptr;
ID3D11DeviceContext* g_pd3dDeviceContext = nullptr;
ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;
int g_backBufferWidth = 0;
int g_backBufferHeight = 0;
std::atomic<bool> g_InitImGui{false};
std::atomic<ULONGLONG> g_antiScreenshotSuppressUntil{0ULL};
std::atomic<bool> g_MenuOpen{true}; // Auto-open for login
std::atomic<bool> g_ExitRequested{false};
std::atomic<int> g_inHookCallbacks{0};
ImFont* g_weaponFontExt = nullptr;

struct HookCallbackScope {
    HookCallbackScope()  { g_inHookCallbacks.fetch_add(1, std::memory_order_acq_rel); }
    ~HookCallbackScope() { g_inHookCallbacks.fetch_sub(1, std::memory_order_acq_rel); }
};

static std::atomic<uint64_t>       g_lastPresentTickMs{0};
static std::atomic<uint32_t>       g_presentFrameCount{0};
static std::atomic<uint32_t>       g_lastSuppressBits{0};
static std::atomic<uint64_t>       g_mainInitTickMs{0};
static std::atomic<bool>           g_startupInitPending{true};
static std::atomic<bool>           g_privateHookInstalled{false};
static std::atomic<bool>           g_bgPrivIntegrityOk{true};
static std::atomic<bool>           g_bgAnchorsOk{true};
static std::atomic<bool>           g_bgPermitOk{true};
static std::atomic<bool>           g_bgSessionOk{true};

namespace offsets {
    uintptr_t dyn_dwEntityList = 0;
    uintptr_t dyn_dwViewMatrix = 0;

    uintptr_t dyn_dwGlobalVars = 0;
    uintptr_t dyn_dwPlantedC4 = 0;
    
    uintptr_t dyn_m_iHealth = 0;
    uintptr_t dyn_m_iTeamNum = 0;
    uintptr_t dyn_m_iTeamNum_pawn = 0;
    uintptr_t dyn_m_vOldOrigin = 0;

    uintptr_t dyn_m_pWeaponServices = 0;
    uintptr_t dyn_m_hActiveWeapon = 0;
    uintptr_t dyn_m_pObserverServices = 0;
    uintptr_t dyn_m_hObserverTarget = 0;
    uintptr_t dyn_m_pGameSceneNode = 0;
    uintptr_t dyn_m_bDormant = 0;
    uintptr_t dyn_m_entitySpottedState = 0;
    uintptr_t dyn_m_hPlayerPawn = 0;

    uintptr_t dyn_m_sSanitizedPlayerName = 0;

    uintptr_t dyn_m_AttributeManager = 0;
    uintptr_t dyn_m_iItemDefinitionIndex = 0;
    uintptr_t dyn_m_modelState = 0;
    uintptr_t dyn_m_boneArray = 0;
    uintptr_t dyn_m_Glow = 0;
    uintptr_t dyn_m_glowColor = 0;
    uintptr_t dyn_m_iGlowType = 0;
    uintptr_t dyn_m_bGlowing = 0;

    uintptr_t dyn_m_bBombTicking = 0;
    uintptr_t dyn_m_nBombSite = 0;
    uintptr_t dyn_m_flC4Blow = 0;
    uintptr_t dyn_m_flTimerLength = 0;
    uintptr_t dyn_m_bBeingDefused = 0;
    uintptr_t dyn_m_flDefuseLength = 0;
    uintptr_t dyn_m_flDefuseCountDown = 0;
    uintptr_t dyn_m_bBombDefused = 0;
    uintptr_t dyn_m_hOwnerEntity = 0;
    uintptr_t dyn_m_vecAbsOrigin = 0;

    uintptr_t dyn_m_bPawnIsAlive = 0;
    uintptr_t dyn_m_hObserverPawn = 0;
    uintptr_t dyn_dwMpTeammatesAreEnemies = 0;
    uintptr_t dyn_m_iClip1 = 0;
    uintptr_t dyn_m_bInReload = 0;
    uintptr_t dyn_m_vecAbsVelocity = 0;
    uintptr_t dyn_m_hThrower = 0;
    uintptr_t dyn_m_nBounces = 0;
    uintptr_t dyn_m_bExplodeEffectBegan = 0;
    uintptr_t dyn_m_bDidSmokeEffect = 0;
    uintptr_t dyn_m_nSmokeEffectTickBegin = 0;
    uintptr_t dyn_m_vSmokeDetonationPos = 0;
    uintptr_t dyn_m_bIsIncGrenade = 0;
    uintptr_t dyn_m_nFireEffectTickBegin = 0;
    uintptr_t dyn_m_angEyeAngles = 0;
    uintptr_t dyn_v_angle = 0;
    uintptr_t dyn_m_bPinPulled = 0;
    uintptr_t dyn_m_flThrowStrength = 0;
    uintptr_t dyn_m_bIsScoped = 0;
    uintptr_t dyn_m_vTintColor = 0;
    uintptr_t dyn_m_vTintColorLightingOnly = 0;
    uintptr_t dyn_m_flBrightnessScale = 0;
    uintptr_t dyn_m_bExposureControl = 0;
    uintptr_t dyn_m_flMinExposure = 0;
    uintptr_t dyn_m_flMaxExposure = 0;
    uintptr_t dyn_m_flExposureFadeSpeedUp = 0;
    uintptr_t dyn_m_flExposureFadeSpeedDown = 0;
    uintptr_t dyn_m_pCameraServices = 0;
    uintptr_t dyn_m_hActivePostProcessingVolume = 0;
    uintptr_t dyn_m_hTonemapController = 0;
    uintptr_t dyn_m_flAutoExposureMin = 0;
    uintptr_t dyn_m_flAutoExposureMax = 0;
    uintptr_t dyn_m_flExposureAdaptationSpeedUp = 0;
    uintptr_t dyn_m_flExposureAdaptationSpeedDown = 0;
    volatile uintptr_t g_dyn_key = 0x9E3779B97F4A7C15ULL;
}

ID3D11Device* GetMenuD3DDevice() {
    return g_pd3dDevice;
}

// Fast static encrypted fallback seeder (< 0.05 ms) so DX11 hook installs immediately before AOB/Schema warm-up
static void SeedStaticFallbackOffsets() {
    if (!offsets::g_dyn_key) {
        offsets::g_dyn_key = static_cast<uintptr_t>(GameEntropySeal::DeriveSessionKey());
    }
    offsets::SetDyn(offsets::dyn_dwEntityList,            offsets::_e::dwEntityList ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_dwViewMatrix,            offsets::_e::dwViewMatrix ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_dwGlobalVars,            offsets::_e::dwGlobalVars ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_dwPlantedC4,             offsets::_e::dwPlantedC4 ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iHealth,               offsets::_e::m_iHealth ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iTeamNum,              offsets::_e::m_iTeamNum ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iTeamNum_pawn,         offsets::_e::m_iTeamNum_pawn ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_vOldOrigin,            offsets::_e::m_vOldOrigin ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_pWeaponServices,       offsets::_e::m_pWeaponServices ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_hActiveWeapon,         offsets::_e::m_hActiveWeapon ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_pObserverServices,     offsets::_e::m_pObserverServices ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_hObserverTarget,       offsets::_e::m_hObserverTarget ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_pGameSceneNode,        offsets::_e::m_pGameSceneNode ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bDormant,              offsets::_e::m_bDormant ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_entitySpottedState,    offsets::_e::m_entitySpottedState ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_hPlayerPawn,           offsets::_e::m_hPlayerPawn ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_glowColor,             offsets::_e::m_glowColor ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iGlowType,             offsets::_e::m_iGlowType ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bGlowing,              offsets::_e::m_bGlowing ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_boneArray,             offsets::_e::m_boneArray ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_sSanitizedPlayerName,  offsets::_e::m_sSanitizedPlayerName ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_AttributeManager,      offsets::_e::m_AttributeManager ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iItemDefinitionIndex,  offsets::_e::m_iItemDefinitionIndex ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_modelState,            offsets::_e::m_modelState ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_Glow,                  offsets::_e::m_Glow ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bBombTicking,          offsets::_e::m_bBombTicking ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_nBombSite,             offsets::_e::m_nBombSite ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_flC4Blow,              offsets::_e::m_flC4Blow ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_flTimerLength,         offsets::_e::m_flTimerLength ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bBeingDefused,         offsets::_e::m_bBeingDefused ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_flDefuseLength,        offsets::_e::m_flDefuseLength ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_flDefuseCountDown,     offsets::_e::m_flDefuseCountDown ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bBombDefused,          offsets::_e::m_bBombDefused ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_hOwnerEntity,          offsets::_e::m_hOwnerEntity ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_vecAbsOrigin,          offsets::_e::m_vecAbsOrigin ^ offsets::g_obf_key);
}

// ==============================================================================
// Helper function to initialize dynamic offsets (XOR-masked in RAM)
// ==============================================================================
void InitializeDynamicOffsets() {
    uintptr_t clientBase = (uintptr_t)LI_MODULE("client.dll");
    if (!offsets::g_dyn_key) {
        offsets::g_dyn_key = static_cast<uintptr_t>(GameEntropySeal::DeriveSessionKey());
    }
    
    // Default fallback values (XOR-masked with g_dyn_key so plaintext never sits in .bss/.data)
    offsets::SetDyn(offsets::dyn_dwEntityList,            offsets::_e::dwEntityList ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_dwViewMatrix,            offsets::_e::dwViewMatrix ^ offsets::g_obf_key);

    offsets::SetDyn(offsets::dyn_dwGlobalVars,            offsets::_e::dwGlobalVars ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_dwPlantedC4,             offsets::_e::dwPlantedC4 ^ offsets::g_obf_key);

    // --- Dynamic Scan ---
    if (clientBase) {
        uintptr_t clientSizeLim = g_memory.clientSize ? g_memory.clientSize : 0x5000000ULL;
        auto SetClientResolved = [&](uintptr_t& slot, uintptr_t resolvedAddr) {
            if (resolvedAddr > clientBase && resolvedAddr < clientBase + clientSizeLim) {
                offsets::SetDyn(slot, resolvedAddr - clientBase);
            }
        };

        // 1. dwEntityList
        uintptr_t addrEntityList = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 8B 0D ? ? ? ? 48 89 7C 24 ? 8B FA C1"));
        if (!addrEntityList) addrEntityList = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 89 0D ? ? ? ? E9 ? ? ? ? CC"));
        if (addrEntityList) {
            SetClientResolved(offsets::dyn_dwEntityList, PatternScanner::ResolveRIP(addrEntityList, 3, 7));
        }

        // 2. dwViewMatrix
        uintptr_t addrViewMatrix = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 8D 0D ? ? ? ? 48 C1 E0 06"));
        if (!addrViewMatrix) addrViewMatrix = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 8D 0D ? ? ? ? 48 C1 E0"));
        if (!addrViewMatrix) addrViewMatrix = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 8D 0D ? ? ? ? 48 03 C8"));
        if (addrViewMatrix) {
            SetClientResolved(offsets::dyn_dwViewMatrix, PatternScanner::ResolveRIP(addrViewMatrix, 3, 7));
        }

        // 5. dwGlobalVars
        uintptr_t addrGlobalVars = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 89 15 ? ? ? ? 48 89 42"));
        if (!addrGlobalVars) addrGlobalVars = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 8B 05 ? ? ? ? 48 8B D8 80 78"));
        if (addrGlobalVars) {
            SetClientResolved(offsets::dyn_dwGlobalVars, PatternScanner::ResolveRIP(addrGlobalVars, 3, 7));
        }

        // 7. dwPlantedC4 (verified unique 1-match signatures on CS2 client.dll 1.42.0.1 -> g_PlantedC4 list head)
        uintptr_t addrPlantedC4 = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 8B 05 ? ? ? ? 48 85 C0 74 ? 80 B8 ? ? 00 00 00 75 ? 48 8B 88"));
        if (!addrPlantedC4) addrPlantedC4 = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 8B 05 ? ? ? ? 45 32 C0 48 85 C0 74 ? 44 38 80 ? ? 00 00 75"));
        if (!addrPlantedC4) addrPlantedC4 = PatternScanner::FindPattern(ENCRYPT("client.dll"), ENCRYPT("48 8B 1D ? ? ? ? 48 85 DB 74 ? 44 38 A3 ? ? 00 00 75"));
        if (addrPlantedC4) {
            SetClientResolved(offsets::dyn_dwPlantedC4, PatternScanner::ResolveRIP(addrPlantedC4, 3, 7));
        }

        // 12. Resolve `mp_teammates_are_enemies` ConVar* slot from its registration call in client.dll `.text`
        if (const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(clientBase);
            dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(clientBase + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                size_t imageSize = nt->OptionalHeader.SizeOfImage;
                const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
                uintptr_t foundConvarSlotRva = 0;
                for (WORD s = 0; s < nt->FileHeader.NumberOfSections && !foundConvarSlotRva; ++s) {
                    if (!(sec[s].Characteristics & IMAGE_SCN_MEM_EXECUTE) ||
                        (sec[s].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) {
                        continue;
                    }
                    uintptr_t secStart = clientBase + sec[s].VirtualAddress;
                    size_t secSize = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
                    if (secSize < 15) continue;
                    uintptr_t secEnd = secStart + secSize - 15;
                    for (uintptr_t a = secStart; a <= secEnd; ++a) {
                        const uint8_t* p = reinterpret_cast<const uint8_t*>(a);
                        if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x15 &&
                            p[7] == 0x48 && p[8] == 0x8D && p[9] == 0x0D && p[14] == 0xE8) {
                            int32_t strDisp  = *reinterpret_cast<const int32_t*>(p + 3);
                            int32_t refDisp  = *reinterpret_cast<const int32_t*>(p + 10);
                            uintptr_t strPtr = a + 7 + strDisp;
                            uintptr_t refPtr = a + 14 + refDisp;
                            if (strPtr >= clientBase && strPtr + 26 < clientBase + imageSize &&
                                refPtr >= clientBase && refPtr + 16 <= clientBase + imageSize) {
                                if (memcmp(reinterpret_cast<const char*>(strPtr),
                                           (const char*)ENCRYPT("mp_teammates_are_enemies"), 25) == 0) {
                                    foundConvarSlotRva = (refPtr + 8) - clientBase;
                                    break;
                                }
                            }
                        }
                    }
                }
                if (foundConvarSlotRva) {
                    offsets::SetDyn(offsets::dyn_dwMpTeammatesAreEnemies, foundConvarSlotRva);
                }
            }
        }
    }
    
    offsets::SetDyn(offsets::dyn_m_iHealth,               offsets::_e::m_iHealth ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iTeamNum,              offsets::_e::m_iTeamNum ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iTeamNum_pawn,         offsets::_e::m_iTeamNum_pawn ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_vOldOrigin,            offsets::_e::m_vOldOrigin ^ offsets::g_obf_key);

    offsets::SetDyn(offsets::dyn_m_pWeaponServices,       offsets::_e::m_pWeaponServices ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_hActiveWeapon,         offsets::_e::m_hActiveWeapon ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_pObserverServices,     offsets::_e::m_pObserverServices ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_hObserverTarget,       offsets::_e::m_hObserverTarget ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_pGameSceneNode,        offsets::_e::m_pGameSceneNode ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bDormant,              offsets::_e::m_bDormant ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_entitySpottedState,    offsets::_e::m_entitySpottedState ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_hPlayerPawn,           offsets::_e::m_hPlayerPawn ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_glowColor,             offsets::_e::m_glowColor ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iGlowType,             offsets::_e::m_iGlowType ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bGlowing,              offsets::_e::m_bGlowing ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_boneArray,             offsets::_e::m_boneArray ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_sSanitizedPlayerName,  offsets::_e::m_sSanitizedPlayerName ^ offsets::g_obf_key);

    offsets::SetDyn(offsets::dyn_m_AttributeManager,      offsets::_e::m_AttributeManager ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_iItemDefinitionIndex,  offsets::_e::m_iItemDefinitionIndex ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_modelState,            offsets::_e::m_modelState ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_Glow,                  offsets::_e::m_Glow ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bBombTicking,          offsets::_e::m_bBombTicking ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_nBombSite,             offsets::_e::m_nBombSite ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_flC4Blow,              offsets::_e::m_flC4Blow ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_flTimerLength,         offsets::_e::m_flTimerLength ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bBeingDefused,         offsets::_e::m_bBeingDefused ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_flDefuseLength,        offsets::_e::m_flDefuseLength ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_flDefuseCountDown,     offsets::_e::m_flDefuseCountDown ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_bBombDefused,          offsets::_e::m_bBombDefused ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_hOwnerEntity,          offsets::_e::m_hOwnerEntity ^ offsets::g_obf_key);
    offsets::SetDyn(offsets::dyn_m_vecAbsOrigin,          offsets::_e::m_vecAbsOrigin ^ offsets::g_obf_key);

    // Live Source 2 schemasystem.dll resolution (auto-adapts across CS2 patches; static encrypted fallbacks stay intact above)
    if (SchemaResolver::Initialize()) {
        auto applySchema = [](uintptr_t& slot, const char* cls, const char* fld) {
            uintptr_t resolvedOff = 0;
            if (SchemaResolver::ResolveClientField(cls, fld, resolvedOff) && resolvedOff > 0) {
                offsets::SetDyn(slot, resolvedOff);
            }
        };
        applySchema(offsets::dyn_m_iHealth,              ENCRYPT("C_BaseEntity"),             ENCRYPT("m_iHealth"));
        applySchema(offsets::dyn_m_iTeamNum,             ENCRYPT("C_BaseEntity"),             ENCRYPT("m_iTeamNum"));
        applySchema(offsets::dyn_m_iTeamNum_pawn,        ENCRYPT("C_BaseEntity"),             ENCRYPT("m_iTeamNum"));
        applySchema(offsets::dyn_m_pGameSceneNode,       ENCRYPT("C_BaseEntity"),             ENCRYPT("m_pGameSceneNode"));
        applySchema(offsets::dyn_m_hOwnerEntity,         ENCRYPT("C_BaseEntity"),             ENCRYPT("m_hOwnerEntity"));
        applySchema(offsets::dyn_m_vOldOrigin,           ENCRYPT("C_BasePlayerPawn"),         ENCRYPT("m_vOldOrigin"));
        applySchema(offsets::dyn_m_pWeaponServices,      ENCRYPT("C_BasePlayerPawn"),         ENCRYPT("m_pWeaponServices"));
        applySchema(offsets::dyn_m_pObserverServices,    ENCRYPT("C_BasePlayerPawn"),         ENCRYPT("m_pObserverServices"));
        applySchema(offsets::dyn_m_hActiveWeapon,        ENCRYPT("CPlayer_WeaponServices"),   ENCRYPT("m_hActiveWeapon"));
        applySchema(offsets::dyn_m_hObserverTarget,      ENCRYPT("CPlayer_ObserverServices"), ENCRYPT("m_hObserverTarget"));
        applySchema(offsets::dyn_m_bDormant,             ENCRYPT("CGameSceneNode"),           ENCRYPT("m_bDormant"));
        applySchema(offsets::dyn_m_vecAbsOrigin,         ENCRYPT("CGameSceneNode"),           ENCRYPT("m_vecAbsOrigin"));
        applySchema(offsets::dyn_m_modelState,           ENCRYPT("CSkeletonInstance"),        ENCRYPT("m_modelState"));
        applySchema(offsets::dyn_m_entitySpottedState,   ENCRYPT("C_CSPlayerPawn"),           ENCRYPT("m_entitySpottedState"));
        applySchema(offsets::dyn_m_hPlayerPawn,          ENCRYPT("CCSPlayerController"),      ENCRYPT("m_hPlayerPawn"));
        applySchema(offsets::dyn_m_hObserverPawn,        ENCRYPT("CCSPlayerController"),      ENCRYPT("m_hObserverPawn"));
        applySchema(offsets::dyn_m_bPawnIsAlive,         ENCRYPT("CCSPlayerController"),      ENCRYPT("m_bPawnIsAlive"));
        applySchema(offsets::dyn_m_sSanitizedPlayerName, ENCRYPT("CCSPlayerController"),      ENCRYPT("m_sSanitizedPlayerName"));
        applySchema(offsets::dyn_m_AttributeManager,     ENCRYPT("C_EconEntity"),             ENCRYPT("m_AttributeManager"));
        applySchema(offsets::dyn_m_Glow,                 ENCRYPT("C_BaseModelEntity"),        ENCRYPT("m_Glow"));
        applySchema(offsets::dyn_m_glowColor,            ENCRYPT("CGlowProperty"),            ENCRYPT("m_glowColorOverride"));
        applySchema(offsets::dyn_m_iGlowType,            ENCRYPT("CGlowProperty"),            ENCRYPT("m_iGlowType"));
        applySchema(offsets::dyn_m_bGlowing,             ENCRYPT("CGlowProperty"),            ENCRYPT("m_bGlowing"));
        applySchema(offsets::dyn_m_bBombTicking,         ENCRYPT("C_PlantedC4"),              ENCRYPT("m_bBombTicking"));
        applySchema(offsets::dyn_m_nBombSite,            ENCRYPT("C_PlantedC4"),              ENCRYPT("m_nBombSite"));
        applySchema(offsets::dyn_m_flC4Blow,             ENCRYPT("C_PlantedC4"),              ENCRYPT("m_flC4Blow"));
        applySchema(offsets::dyn_m_flTimerLength,        ENCRYPT("C_PlantedC4"),              ENCRYPT("m_flTimerLength"));
        applySchema(offsets::dyn_m_bBeingDefused,        ENCRYPT("C_PlantedC4"),              ENCRYPT("m_bBeingDefused"));
        applySchema(offsets::dyn_m_flDefuseLength,       ENCRYPT("C_PlantedC4"),              ENCRYPT("m_flDefuseLength"));
        applySchema(offsets::dyn_m_flDefuseCountDown,    ENCRYPT("C_PlantedC4"),              ENCRYPT("m_flDefuseCountDown"));
        applySchema(offsets::dyn_m_bBombDefused,         ENCRYPT("C_PlantedC4"),              ENCRYPT("m_bBombDefused"));
        // Ammo & Grenade ESP live schema fields (zero hardcoded offsets)
        applySchema(offsets::dyn_m_iClip1,               ENCRYPT("C_BasePlayerWeapon"),       ENCRYPT("m_iClip1"));
        applySchema(offsets::dyn_m_bInReload,            ENCRYPT("C_CSWeaponBase"),           ENCRYPT("m_bInReload"));
        applySchema(offsets::dyn_m_vecAbsVelocity,       ENCRYPT("C_BaseEntity"),             ENCRYPT("m_vecAbsVelocity"));
        if (!offsets::dyn_m_vecAbsVelocity) {
            applySchema(offsets::dyn_m_vecAbsVelocity,   ENCRYPT("C_BaseEntity"),             ENCRYPT("m_vecVelocity"));
        }
        applySchema(offsets::dyn_m_hThrower,             ENCRYPT("C_BaseCSGrenadeProjectile"), ENCRYPT("m_hThrower"));
        if (!offsets::dyn_m_hThrower) {
            applySchema(offsets::dyn_m_hThrower,         ENCRYPT("C_BaseGrenade"),            ENCRYPT("m_hThrower"));
        }
        applySchema(offsets::dyn_m_nBounces,             ENCRYPT("C_BaseCSGrenadeProjectile"), ENCRYPT("m_nBounces"));
        applySchema(offsets::dyn_m_bExplodeEffectBegan,  ENCRYPT("C_BaseCSGrenadeProjectile"), ENCRYPT("m_bExplodeEffectBegan"));
        applySchema(offsets::dyn_m_bDidSmokeEffect,      ENCRYPT("C_SmokeGrenadeProjectile"),  ENCRYPT("m_bDidSmokeEffect"));
        applySchema(offsets::dyn_m_nSmokeEffectTickBegin,ENCRYPT("C_SmokeGrenadeProjectile"),  ENCRYPT("m_nSmokeEffectTickBegin"));
        applySchema(offsets::dyn_m_vSmokeDetonationPos,  ENCRYPT("C_SmokeGrenadeProjectile"),  ENCRYPT("m_vSmokeDetonationPos"));
        applySchema(offsets::dyn_m_bIsIncGrenade,        ENCRYPT("C_MolotovProjectile"),       ENCRYPT("m_bIsIncGrenade"));
        applySchema(offsets::dyn_m_nFireEffectTickBegin, ENCRYPT("C_Inferno"),                 ENCRYPT("m_nFireEffectTickBegin"));
        applySchema(offsets::dyn_m_angEyeAngles,         ENCRYPT("C_CSPlayerPawn"),            ENCRYPT("m_angEyeAngles"));
        if (!offsets::dyn_m_angEyeAngles) {
            applySchema(offsets::dyn_m_angEyeAngles,     ENCRYPT("C_CSPlayerPawnBase"),        ENCRYPT("m_angEyeAngles"));
        }
        applySchema(offsets::dyn_v_angle,                ENCRYPT("C_BasePlayerPawn"),          ENCRYPT("v_angle"));
        if (!offsets::dyn_v_angle) {
            applySchema(offsets::dyn_v_angle,            ENCRYPT("C_CSPlayerPawnBase"),        ENCRYPT("v_angle"));
        }
        applySchema(offsets::dyn_m_bPinPulled,           ENCRYPT("C_BaseCSGrenade"),           ENCRYPT("m_bPinPulled"));
        applySchema(offsets::dyn_m_flThrowStrength,      ENCRYPT("C_BaseCSGrenade"),           ENCRYPT("m_flThrowStrength"));
        applySchema(offsets::dyn_m_bIsScoped,            ENCRYPT("C_CSPlayerPawn"),            ENCRYPT("m_bIsScoped"));
        applySchema(offsets::dyn_m_vTintColor,           ENCRYPT("C_EnvSky"),                  ENCRYPT("m_vTintColor"));
        applySchema(offsets::dyn_m_vTintColorLightingOnly, ENCRYPT("C_EnvSky"),                ENCRYPT("m_vTintColorLightingOnly"));
        applySchema(offsets::dyn_m_flBrightnessScale,    ENCRYPT("C_EnvSky"),                  ENCRYPT("m_flBrightnessScale"));
        applySchema(offsets::dyn_m_bExposureControl,     ENCRYPT("C_PostProcessingVolume"),    ENCRYPT("m_bExposureControl"));
        applySchema(offsets::dyn_m_flMinExposure,        ENCRYPT("C_PostProcessingVolume"),    ENCRYPT("m_flMinExposure"));
        applySchema(offsets::dyn_m_flMaxExposure,        ENCRYPT("C_PostProcessingVolume"),    ENCRYPT("m_flMaxExposure"));
        applySchema(offsets::dyn_m_flExposureFadeSpeedUp,   ENCRYPT("C_PostProcessingVolume"), ENCRYPT("m_flExposureFadeSpeedUp"));
        applySchema(offsets::dyn_m_flExposureFadeSpeedDown, ENCRYPT("C_PostProcessingVolume"), ENCRYPT("m_flExposureFadeSpeedDown"));
        applySchema(offsets::dyn_m_pCameraServices,      ENCRYPT("C_BasePlayerPawn"),          ENCRYPT("m_pCameraServices"));
        if (!offsets::dyn_m_pCameraServices) {
            applySchema(offsets::dyn_m_pCameraServices,  ENCRYPT("C_CSPlayerPawnBase"),        ENCRYPT("m_pCameraServices"));
        }
        applySchema(offsets::dyn_m_hActivePostProcessingVolume, ENCRYPT("CPlayer_CameraServices"), ENCRYPT("m_hActivePostProcessingVolume"));
        applySchema(offsets::dyn_m_hTonemapController,          ENCRYPT("CPlayer_CameraServices"), ENCRYPT("m_hTonemapController"));
        applySchema(offsets::dyn_m_flAutoExposureMin,           ENCRYPT("C_TonemapController2"),   ENCRYPT("m_flAutoExposureMin"));
        applySchema(offsets::dyn_m_flAutoExposureMax,           ENCRYPT("C_TonemapController2"),   ENCRYPT("m_flAutoExposureMax"));
        applySchema(offsets::dyn_m_flExposureAdaptationSpeedUp, ENCRYPT("C_TonemapController2"),   ENCRYPT("m_flExposureAdaptationSpeedUp"));
        applySchema(offsets::dyn_m_flExposureAdaptationSpeedDown, ENCRYPT("C_TonemapController2"), ENCRYPT("m_flExposureAdaptationSpeedDown"));
    }
}

// ==============================================================================
// WndProc Hook
// ==============================================================================
LRESULT __stdcall WndProcHook(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    HookCallbackScope hookScope;
    QuiescenceGuard::ChannelScope qWndProcScope(QuiescenceGuard::kChannelWndProc);
    WNDPROC origProc = oWndProc.load(std::memory_order_acquire);
    auto callOrig = [&]() -> LRESULT {
        if (!origProc || origProc == WndProcHook) {
            return DefWindowProcW(hWnd, uMsg, wParam, lParam);
        }
        return StealthAPI::CallWindowProcSafe(origProc, hWnd, uMsg, wParam, lParam);
    };
    if (!qWndProcScope.Entered() || g_ExitRequested.load(std::memory_order_acquire)) {
        return callOrig();
    }
    if (!AEGIS_GUARD_CALLBACK(0x1002u)) {
        return callOrig();
    }

    int menuVk = g_Config.security.menu_key;
    if (menuVk <= 0 || menuVk >= 256) menuVk = VK_INSERT;

    if (!IsMenuKeyBindingActive()) {
        bool toggleHit = false;
        if ((uMsg == WM_KEYDOWN || uMsg == WM_SYSKEYDOWN) && !(lParam & 0x40000000)) {
            if ((int)wParam == menuVk) toggleHit = true;
        } else if (uMsg == WM_MBUTTONDOWN && menuVk == VK_MBUTTON) {
            toggleHit = true;
        } else if (uMsg == WM_XBUTTONDOWN) {
            WORD xb = GET_XBUTTON_WPARAM(wParam);
            if ((xb == XBUTTON1 && menuVk == VK_XBUTTON1) || (xb == XBUTTON2 && menuVk == VK_XBUTTON2)) {
                toggleHit = true;
            }
        }
        if (toggleHit) {
            bool cur = g_MenuOpen.load(std::memory_order_acquire);
            g_MenuOpen.store(!cur, std::memory_order_release);
            return true;
        }
    }
    if (uMsg == WM_KEYDOWN && wParam == VK_F9) {
        VipShield::PanicGuard::TogglePanic();
        if (VipShield::PanicGuard::IsPanicActive()) {
            g_MenuOpen.store(false, std::memory_order_release);
            Chams::SetSessionAuthorized(false);
            Wallbang::SetSessionAuthorized(false);
        }
    }
    if (uMsg == WM_KEYDOWN && wParam == VK_END) {
        g_ExitRequested.store(true, std::memory_order_release);
    }

    if (g_InitImGui.load(std::memory_order_acquire) && g_MenuOpen.load(std::memory_order_acquire) && InputGuard::IsGameWindowFocused()) {
        ImGui_ImplWin32_WndProcHandler(hWnd, uMsg, wParam, lParam);
        // Block mouse/keyboard input to game when menu is open and game window is focused
        if (uMsg == WM_MOUSEMOVE || uMsg == WM_LBUTTONDOWN || uMsg == WM_LBUTTONUP || uMsg == WM_RBUTTONDOWN || uMsg == WM_RBUTTONUP || uMsg == WM_MOUSEWHEEL) {
            return true;
        }
    }
    return callOrig();
}

// ==============================================================================
// RenderTarget Management
// ==============================================================================
void CleanupRenderTarget(bool unbindContext = true) {
    if (unbindContext && g_pd3dDeviceContext) g_pd3dDeviceContext->OMSetRenderTargets(0, nullptr, nullptr);
    if (g_mainRenderTargetView) {
        g_mainRenderTargetView->Release();
        g_mainRenderTargetView = nullptr;
    }
    g_backBufferWidth = 0;
    g_backBufferHeight = 0;
}

std::atomic<bool> g_ImGuiShutdownOnRenderThread{false};

void CreateRenderTarget(IDXGISwapChain* pSwapChain) {
    if (!pSwapChain || !g_pd3dDevice) return;
    ID3D11Texture2D* pBackBuffer = nullptr;
    if (SUCCEEDED(pSwapChain->GetBuffer(0, __uuidof(ID3D11Texture2D), (LPVOID*)&pBackBuffer)) && pBackBuffer) {
        D3D11_TEXTURE2D_DESC bbDesc = {};
        pBackBuffer->GetDesc(&bbDesc);
        if (SUCCEEDED(g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView)) && g_mainRenderTargetView) {
            g_backBufferWidth  = static_cast<int>(bbDesc.Width);
            g_backBufferHeight = static_cast<int>(bbDesc.Height);
        }
        pBackBuffer->Release();
    }
}

// ==============================================================================
// Hooks
// ==============================================================================
HRESULT __stdcall hkPresent(IDXGISwapChain* pSwapChain, UINT SyncInterval, UINT Flags) {
    HookCallbackScope hookScope;
    QuiescenceGuard::ChannelScope qPresentScope(QuiescenceGuard::kChannelPresent);
    if (!qPresentScope.Entered()) {
        return ExecutionHooking::PrivateHook::CallPresent(pSwapChain, SyncInterval, Flags);
    }
    if (g_ExitRequested.load(std::memory_order_acquire)) {
        Chams::BeginShutdown();
        // Clean up ImGui DX11 resources safely on the DX11 render thread (avoids cross-thread ImmediateContext deadlock)
        if (g_InitImGui.load(std::memory_order_acquire) && !g_ImGuiShutdownOnRenderThread.exchange(true, std::memory_order_acq_rel)) {
            Menu_Shutdown();
            ImGui_ImplDX11_Shutdown();
            ImGui_ImplWin32_Shutdown();
            ImGui::DestroyContext();
            CleanupRenderTarget(true);
            g_InitImGui.store(false, std::memory_order_release);
        }
        return ExecutionHooking::PrivateHook::CallPresent(pSwapChain, SyncInterval, Flags);
    }
    if (!AEGIS_REQUIRE_INTEGRITY_PERMIT(0x1003u)) {
        Chams::SetSessionAuthorized(false);
        Wallbang::SetSessionAuthorized(false);
        return ExecutionHooking::PrivateHook::CallPresent(pSwapChain, SyncInterval, Flags);
    }
    ExecutionHooking::PrivateHook::OnPresentFrame(pSwapChain);

    if (!g_InitImGui.load(std::memory_order_acquire)) {
        if (SUCCEEDED(pSwapChain->GetDevice(__uuidof(ID3D11Device), (void**)&g_pd3dDevice)) && g_pd3dDevice) {
            g_pd3dDevice->GetImmediateContext(&g_pd3dDeviceContext);
            DXGI_SWAP_CHAIN_DESC sd{};
            if (!g_pd3dDeviceContext || FAILED(pSwapChain->GetDesc(&sd)) || !sd.OutputWindow || !IsWindow(sd.OutputWindow)) {
                if (g_pd3dDeviceContext) {
                    g_pd3dDeviceContext->Release();
                    g_pd3dDeviceContext = nullptr;
                }
                g_pd3dDevice->Release();
                g_pd3dDevice = nullptr;
                return ExecutionHooking::PrivateHook::CallPresent(pSwapChain, SyncInterval, Flags);
            }
            HWND initHwnd = sd.OutputWindow;
            g_hwnd.store(initHwnd, std::memory_order_release);
            
            CreateRenderTarget(pSwapChain);
            
            ImGui::CreateContext();
            ImGuiIO& io = ImGui::GetIO();
            io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
            // Zero-Disk-Footprint Guard: prevent ImGui from ever creating imgui.ini or imgui_log.txt in CS2 folder
            io.IniFilename = nullptr;
            io.LogFilename = nullptr;
            
            ImFontConfig font_cfg;
            font_cfg.FontDataOwnedByAtlas = false;
            // Add cyrillic support for the internal ImGui menu (with safe default fallback)
            ImFont* mainFont = io.Fonts->AddFontFromFileTTF(ENCRYPT("C:\\Windows\\Fonts\\segoeui.ttf"), 16.0f, &font_cfg, io.Fonts->GetGlyphRangesCyrillic());
            if (!mainFont) {
                io.Fonts->AddFontDefault();
            }
            g_weaponFontExt = io.Fonts->AddFontFromMemoryTTF((void*)undefeated_ttf, undefeated_ttf_len, 22.0f, &font_cfg);
            io.Fonts->Build();
            
            ImGui_ImplWin32_Init(initHwnd);
            ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);
            
            WNDPROC prevProc = reinterpret_cast<WNDPROC>(StealthAPI::SetWindowLongPtrSafe(initHwnd, GWLP_WNDPROC, (LONG_PTR)WndProcHook));
            if (prevProc && prevProc != WndProcHook) {
                oWndProc.store(prevProc, std::memory_order_release);
            }
            Aegis::RegisterWindowHook(initHwnd, WndProcHook, oWndProc.load(std::memory_order_acquire));
            InputGuard::TrackWindow(initHwnd);
            
            ESP_Init(&g_memory);
            
            g_InitImGui.store(true, std::memory_order_release);
        } else {
            return ExecutionHooking::PrivateHook::CallPresent(pSwapChain, SyncInterval, Flags);
        }
    }

    // Lazy-init Chams & Wallbang starting on Frame 2+ so Frame 1 publishes presentCount > 0 immediately
    // and the Injector verifies startup and auto-closes with zero delay!
    if (g_InitImGui.load(std::memory_order_acquire) && !g_ExitRequested.load(std::memory_order_acquire) &&
        !VipShield::PanicGuard::IsPanicActive() &&
        (Aegis::GetTamperReasons() == Aegis::TR_NONE) &&
        g_presentFrameCount.load(std::memory_order_relaxed) >= 2u) {
        ULONGLONG nowMs = GetTickCount64();
        if (!Chams::IsReady()) {
            static ULONGLONG s_nextChamsAttemptMs = 0;
            static int s_chamsAttempts = 0;
            if (s_chamsAttempts < 8 && nowMs >= s_nextChamsAttemptMs) {
                ++s_chamsAttempts;
                s_nextChamsAttemptMs = nowMs + 1500ULL;
                Chams::Init();
            }
        } else {
            Chams::UpdateMaterialsIfDirty();
        }
        if (!Wallbang::IsReady()) {
            static ULONGLONG s_nextWbAttemptMs = 0;
            static int s_wbAttempts = 0;
            if (s_wbAttempts < 8 && nowMs >= s_nextWbAttemptMs) {
                ++s_wbAttempts;
                s_nextWbAttemptMs = nowMs + 1500ULL;
                Wallbang::Init();
            }
        }
    }

    // Device/swapchain recreated (match end, video reset): check immediately whenever RTV is null, or every 4s in steady state
    if (g_InitImGui.load(std::memory_order_acquire)) {
        static ULONGLONG s_lastDevCheckMs = 0;
        ULONGLONG devNowMs = GetTickCount64();
        if (!g_mainRenderTargetView || devNowMs < s_lastDevCheckMs || (devNowMs - s_lastDevCheckMs) >= 4000ULL) {
            s_lastDevCheckMs = devNowMs;
            ID3D11Device* curDev = nullptr;
            if (SUCCEEDED(pSwapChain->GetDevice(__uuidof(ID3D11Device), (void**)&curDev)) && curDev) {
                if (curDev != g_pd3dDevice) {
                    Menu_Shutdown();
                    ImGui_ImplDX11_Shutdown();
                    CleanupRenderTarget();
                    if (g_pd3dDeviceContext) {
                        g_pd3dDeviceContext->Release();
                        g_pd3dDeviceContext = nullptr;
                    }
                    if (g_pd3dDevice) {
                        g_pd3dDevice->Release();
                    }
                    g_pd3dDevice = curDev; // keeps the reference from GetDevice
                    g_pd3dDevice->GetImmediateContext(&g_pd3dDeviceContext);
                    DXGI_SWAP_CHAIN_DESC sd2{};
                    HWND oldHwnd = g_hwnd.load(std::memory_order_acquire);
                    if (SUCCEEDED(pSwapChain->GetDesc(&sd2)) && sd2.OutputWindow && IsWindow(sd2.OutputWindow) && sd2.OutputWindow != oldHwnd) {
                        Aegis::ClearWindowHook();
                        WNDPROC prevOrig = oWndProc.load(std::memory_order_acquire);
                        if (oldHwnd && IsWindow(oldHwnd)) {
                            StealthAPI::SetWindowDisplayAffinitySafe(oldHwnd, 0);
                            if (prevOrig && StealthAPI::GetWindowLongPtrSafe(oldHwnd, GWLP_WNDPROC) == reinterpret_cast<LONG_PTR>(WndProcHook)) {
                                StealthAPI::SetWindowLongPtrSafe(oldHwnd, GWLP_WNDPROC, (LONG_PTR)prevOrig);
                            }
                        }
                        HWND newHwnd = sd2.OutputWindow;
                        g_hwnd.store(newHwnd, std::memory_order_release);
                        WNDPROC newOrig = reinterpret_cast<WNDPROC>(StealthAPI::SetWindowLongPtrSafe(newHwnd, GWLP_WNDPROC, (LONG_PTR)WndProcHook));
                        if (newOrig && newOrig != WndProcHook) {
                            oWndProc.store(newOrig, std::memory_order_release);
                        }
                        Aegis::RegisterWindowHook(newHwnd, WndProcHook, oWndProc.load(std::memory_order_acquire));
                        InputGuard::TrackWindow(newHwnd);
                        if (g_Config.security.anti_screenshot) {
                            StealthAPI::SetWindowDisplayAffinitySafe(newHwnd, 0x00000011 /*WDA_EXCLUDEFROMCAPTURE*/);
                        }
                        ImGui_ImplWin32_Shutdown();
                        ImGui_ImplWin32_Init(newHwnd);
                    }
                    if (g_pd3dDeviceContext) {
                        ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);
                    }
                } else {
                    curDev->Release();
                }
            }
        }
    }

    if (!g_mainRenderTargetView && g_pd3dDevice) {
        static ULONGLONG s_nextRtvRetryMs = 0ULL;
        ULONGLONG rtvNowMs = GetTickCount64();
        if (rtvNowMs >= s_nextRtvRetryMs) {
            if (g_pd3dDevice->GetDeviceRemovedReason() == S_OK) {
                CreateRenderTarget(pSwapChain);
            }
            if (!g_mainRenderTargetView) {
                s_nextRtvRetryMs = rtvNowMs + 150ULL;
            }
        }
    }

    if (g_InitImGui.load(std::memory_order_acquire) && g_mainRenderTargetView) {
        // VIP Anti-Screenshot & Stream-Proof Guard (VK_SNAPSHOT/VK_F12 polled on MainThread: 0 win32k syscalls on render thread)
        static bool s_lastAntiSS = false;
        HWND curHwnd = g_hwnd.load(std::memory_order_acquire);
        if (curHwnd && g_Config.security.anti_screenshot != s_lastAntiSS) {
            s_lastAntiSS = g_Config.security.anti_screenshot;
            StealthAPI::SetWindowDisplayAffinitySafe(curHwnd, s_lastAntiSS ? 0x00000011 /*WDA_EXCLUDEFROMCAPTURE*/ : 0x00000000);
        }
        g_presentFrameCount.fetch_add(1, std::memory_order_relaxed);
        ULONGLONG frameNowMs   = GetTickCount64();
        const bool bPanic      = VipShield::PanicGuard::IsPanicActive();
        const bool bBypassTamp = Bypass::IsTampered();
        const bool bAntiScr    = (g_Config.security.anti_screenshot &&
                                  (frameNowMs < g_antiScreenshotSuppressUntil.load(std::memory_order_relaxed)));
        // Lock-free atomic reads populated by MainThread (~4 Hz): zero mutex locks, zero syscalls,
        // and zero code-hashing stalls on CS2's GPU render thread (eliminates 15ms max frame-time spikes).
        const bool bPrivOk     = g_bgPrivIntegrityOk.load(std::memory_order_acquire);
        const bool bAnchorsOk  = g_bgAnchorsOk.load(std::memory_order_acquire);
        const bool bPermitOk   = g_bgPermitOk.load(std::memory_order_acquire);
        const bool bSessionOk  = auth::IsAuthenticated.load(std::memory_order_acquire) &&
                                 g_bgSessionOk.load(std::memory_order_acquire);
        uint32_t supBits = 0u;
        if (bPanic)      supBits |= 0x01u;
        if (bBypassTamp) supBits |= 0x02u;
        if (bAntiScr)    supBits |= 0x04u;
        if (!bPrivOk)    supBits |= 0x08u;
        if (!bAnchorsOk) supBits |= 0x10u;
        if (!bPermitOk)  supBits |= 0x20u;
        if (ExecutionHooking::PrivateHook::IsShadowActive()) supBits |= 0x40u;
        if (g_MenuOpen.load(std::memory_order_relaxed))      supBits |= 0x100u;
        if (bSessionOk)                                      supBits |= 0x200u;
        if (GameIntegrity::IsDirectSwapChainActive())        supBits |= 0x400u;
        if (SchemaResolver::GetResolvedFieldCount() > 0u)    supBits |= 0x800u;
        if (EngineStateGate::IsResolved())                   supBits |= 0x1000u;
        if (EngineStateGate::IsFullyInMatchCached())         supBits |= 0x2000u;
        if (GameCodeOracle::IsClean())                       supBits |= 0x4000u;
        if (CvarResolver::IsResolved())                      supBits |= 0x8000u;
        if (InputSystemSync::IsResolved())                   supBits |= 0x10000u;
        if (GameCodeOracle::GetVerifiedCount() >= 5u)        supBits |= 0x20000u;
        if (CodeBaselineSeal::IsClean() && CodeBaselineSeal::GetSealedCount() > 0u) supBits |= 0x40000u;
        g_lastSuppressBits.store(supBits, std::memory_order_relaxed);
        bool suppressNow = bPanic || bBypassTamp || bAntiScr || !bPrivOk || !bAnchorsOk || !bPermitOk;
        if (suppressNow) {
            Chams::SetSessionAuthorized(false);
            Wallbang::SetSessionAuthorized(false);
        }
        if (!suppressNow) {
            g_lastPresentTickMs.store(frameNowMs, std::memory_order_relaxed);
        }

        if (!suppressNow) {
            ImGui_ImplDX11_NewFrame();
            ImGui_ImplWin32_NewFrame();

            // Sync D3D11 viewport to actual SwapChain BackBuffer dimensions (fixes ESP shift on 4:3 stretched, non-native res, and Windows DPI scaling)
            ImGuiIO& io = ImGui::GetIO();
            if (g_backBufferWidth > 0 && g_backBufferHeight > 0) {
                if (io.DisplaySize.x > 0.0f && io.DisplaySize.y > 0.0f) {
                    io.DisplayFramebufferScale.x = static_cast<float>(g_backBufferWidth) / io.DisplaySize.x;
                    io.DisplayFramebufferScale.y = static_cast<float>(g_backBufferHeight) / io.DisplaySize.y;
                } else {
                    io.DisplaySize.x = static_cast<float>(g_backBufferWidth);
                    io.DisplaySize.y = static_cast<float>(g_backBufferHeight);
                    io.DisplayFramebufferScale = ImVec2(1.0f, 1.0f);
                }
            }

            ImGui::NewFrame();
            
            // --- Draw Cheat Features Here ---
            int width  = static_cast<int>(io.DisplaySize.x);
            int height = static_cast<int>(io.DisplaySize.y);
            bool menuOpen = g_MenuOpen.load(std::memory_order_acquire);
            if (width > 0 && height > 0 && bSessionOk && AEGIS_REQUIRE_EXEC_PERMIT_CALLBACK(0x1005u)) {
                if (AEGIS_REQUIRE_EXEC_PERMIT_CALLBACK(0x1006u)) {
                    CrashDiag::SetStep(201);
                    ESP_Update();
                    CrashDiag::SetStep(202);
                    ESP_Render(width, height);
                }
            }
            
            // --- Draw Menu ---
            if (menuOpen) {
                CrashDiag::SetStep(205);
                bool menuOpenBefore = menuOpen;
                RenderMenu(menuOpen);
                if (menuOpen != menuOpenBefore) {
                    g_MenuOpen.store(menuOpen, std::memory_order_release);
                }
            }
            CrashDiag::SetStep(206);

            ImGui::Render();
            ImDrawData* drawData = ImGui::GetDrawData();
            if (drawData && drawData->TotalVtxCount > 0 && g_pd3dDeviceContext && g_mainRenderTargetView) {
                GraphicsGuard::Dx11StateGuard dxGuard(g_pd3dDeviceContext);
                g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
                ImGui_ImplDX11_RenderDrawData(drawData);
            }
        }
    }

    return ExecutionHooking::PrivateHook::CallPresent(pSwapChain, SyncInterval, Flags);
}

HRESULT __stdcall hkResizeBuffers(IDXGISwapChain* pSwapChain, UINT BufferCount, UINT Width, UINT Height, DXGI_FORMAT NewFormat, UINT SwapChainFlags) {
    HookCallbackScope hookScope;
    QuiescenceGuard::ChannelScope qResizeScope(QuiescenceGuard::kChannelResize);
    AEGIS_GUARD_CALLBACK(0x1007u);
    if (qResizeScope.Entered() && g_InitImGui.load(std::memory_order_acquire) && !g_ExitRequested.load(std::memory_order_acquire)) {
        CleanupRenderTarget();
    }
    return ExecutionHooking::PrivateHook::CallResizeBuffers(pSwapChain, BufferCount, Width, Height, NewFormat, SwapChainFlags);
}

// ==============================================================================
// DllMain (Internal Entry Point)
// ==============================================================================
DWORD WINAPI MainThread(LPVOID lpReserved) {
    Aegis::CaptureModuleLayoutSync(static_cast<HMODULE>(lpReserved));
    // Run background watchdog/integrity thread below normal priority so CS2's game & render threads always win CPU scheduling
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    // Immediately harden MainThread before waiting on client.dll
    QuiescenceGuard::Reset();
    WriteGuard::Reset();
    InputGuard::Reset();
    Bypass::HardenCurrentThread();
    g_mainInitTickMs.store(GetTickCount64(), std::memory_order_release);
    g_startupInitPending.store(true, std::memory_order_release);
    g_privateHookInstalled.store(false, std::memory_order_release);

    CrashDiag::Install(static_cast<HMODULE>(lpReserved));
    CrashDiag::SetStep(1);
    // 1. Wait for client.dll and rendersystemdx11.dll to be fully loaded
    while (!LI_MODULE("client.dll") || !LI_MODULE("rendersystemdx11.dll")) {
        Sleep(50);
    }
    
    // 2. Initialize Memory & Config
    g_memory.Attach(ENCRYPTW(L"cs2.exe"));
    LoadConfig();

    // ----------------------------------------------------
    // INITIALIZE FULL-CODE SHIELD & BYPASSES BEFORE HOOKS
    // ----------------------------------------------------
    HMODULE hModule = (HMODULE)lpReserved;
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&MainThread), 512);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&InitializeDynamicOffsets), 512);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ESP_Update), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&ESP_ReadThreadFunc), 512);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&RenderMenu), 512);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&memory_obfuscator::StepObfuscator), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&Chams::detail::hkDrawArray), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&Chams::detail::hkAddLayersToView), 256);
    Aegis::RegisterProtectedFunction(nullptr, reinterpret_cast<const void*>(&Wallbang::detail::hkFrameStageNotify), 256);

    VipShield::CodeSeal::SealAnchors(
        reinterpret_cast<const void*>(&hkPresent),
        reinterpret_cast<const void*>(&hkResizeBuffers),
        reinterpret_cast<const void*>(&WndProcHook),
        reinterpret_cast<const void*>(&ESP_Render),
        reinterpret_cast<const void*>(&ESP_Update),
        reinterpret_cast<const void*>(&RenderMenu),
        reinterpret_cast<const void*>(&Bypass::StepWatchdog),
        reinterpret_cast<const void*>(&ExecutionHooking::PrivateHook::OnPresentFrame));
    Bypass::InitBypass(hModule);
    {
        uint64_t cHash = Aegis::GetMasterCodeHash();
        if (cHash == 0ULL) cHash = (static_cast<uint64_t>(BUILD_SEED) | 1ULL);
        uint64_t kDig  = (static_cast<uint64_t>(BUILD_SEED) ^ 0x9E3779B97F4A7C15ULL) | 1ULL;
        uint64_t tok   = (kDig ^ cHash ^ 0xA55A9EE95AA51337ULL) | 1ULL;
        Aegis::UpdateAuthSessionSeal(true, tok, kDig, cHash);
    }

    // Seed static encrypted fallback offsets (< 0.05 ms) and hook DX11 SwapChain IMMEDIATELY
    SeedStaticFallbackOffsets();
    
    // 3A. Primary zero-inline path: hook live IDXGISwapChain* directly from rendersystemdx11.dll memory
    // Wait up to 120s (2400 * 50ms) so early injection during CS2 startup never times out!
    bool directHookOk = false;
    {
        ExecutionHooking::DxgiMemoryResolver::ResolveInfo scInfo{};
        IDXGISwapChain* liveSwapChain = nullptr;
        for (int attempt = 0; attempt < 2400 && !liveSwapChain && !g_ExitRequested.load(std::memory_order_acquire); ++attempt) {
            liveSwapChain = ExecutionHooking::DxgiMemoryResolver::ResolveLiveSwapChain(&scInfo);
            if (!liveSwapChain) {
                Sleep(50);
            }
        }
        if (liveSwapChain && ExecutionHooking::PrivateHook::InstallDirect(liveSwapChain, &hkPresent, &hkResizeBuffers)) {
            GameIntegrity::RecordDirectSwapChainBinding(liveSwapChain, scInfo.methodUsed);
            g_privateHookInstalled.store(true, std::memory_order_release);
            directHookOk = true;
        }
    }

    // 3B. Existing Dummy Device + MinHook 1-shot bootstrap (disabled when OO_STRICT_STEALTH_ONLY is set)
#ifndef OO_STRICT_STEALTH_ONLY
    if (!directHookOk) {
        HWND dummyWindow = StealthAPI::CreateWindowExASafe(0, ENCRYPT("STATIC"), "", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
        
        DXGI_SWAP_CHAIN_DESC sd = {};
        sd.BufferCount = 1;
        sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        sd.OutputWindow = dummyWindow;
        sd.SampleDesc.Count = 1;
        sd.Windowed = TRUE;
        sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
        
        IDXGISwapChain* dummySwapChain = nullptr;
        ID3D11Device* dummyDevice = nullptr;
        ID3D11DeviceContext* dummyContext = nullptr;
        
        D3D_FEATURE_LEVEL featureLevel;
        HRESULT hr = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0,
            D3D11_SDK_VERSION, &sd, &dummySwapChain, &dummyDevice, &featureLevel, &dummyContext);
            
        if (SUCCEEDED(hr)) {
            void** pVTable = *reinterpret_cast<void***>(dummySwapChain);
            void* pTargetPresent = pVTable[8];

            dummyDevice->Release();
            dummyContext->Release();
            dummySwapChain->Release();

            if (ExecutionHooking::PrivateHook::Install(pTargetPresent, &hkPresent, &hkResizeBuffers)) {
                g_privateHookInstalled.store(true, std::memory_order_release);
            } else {
                g_privateHookInstalled.store(false, std::memory_order_release);
                g_ExitRequested.store(true, std::memory_order_release);
            }
        } else {
            g_privateHookInstalled.store(false, std::memory_order_release);
            g_ExitRequested.store(true, std::memory_order_release);
        }
        StealthAPI::DestroyWindowSafe(dummyWindow);
    }
#else
    if (!directHookOk) {
        g_privateHookInstalled.store(false, std::memory_order_release);
        g_ExitRequested.store(true, std::memory_order_release);
    }
#endif
    
    g_mainInitTickMs.store(GetTickCount64(), std::memory_order_release);
    g_startupInitPending.store(false, std::memory_order_release);

    // 3C. Warm live dynamic offsets, Source 2 Schema/Engine/ConVar/Input layers, and 5-module Oracle
    // immediately after DX11 Present hook is live (zero render stall, < 100ms total).
    if (!g_ExitRequested.load(std::memory_order_acquire)) {
        InitializeDynamicOffsets();
        EngineStateGate::Initialize();
        CvarResolver::WarmDefaultConVars();
        InputSystemSync::Initialize();
        GameCodeOracle::VerifyCoreEnginePrologues();
        CodeBaselineSeal::Initialize();
    }

    // Keep background watchdog below normal priority so Windows scheduler never preempts
    // CS2's GPU render thread or simulation/network tick thread.
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);

    // Exit, PrivateHook bootstrap cleanup/watchdog, and Offset-Rotation loop
    ULONGLONG nextRotateTick      = GetTickCount64() + ThreadHygiene::RandomIntervalMs(1200ULL, 2400ULL);
    ULONGLONG nextVtableMorphTick = GetTickCount64() + ThreadHygiene::RandomIntervalMs(60000ULL, 90000ULL);
    ULONGLONG nextRenderGateTick  = 0ULL;
    bool      wasInMatch          = EngineStateGate::IsFullyInMatch();
    while (!g_ExitRequested.load(std::memory_order_acquire)) {
        ULONGLONG nowTick = GetTickCount64();
        if (nextRenderGateTick == 0ULL || nowTick >= nextRenderGateTick) {
            bool privOk = ExecutionHooking::PrivateHook::VerifyIntegrity() &&
                          Chams::VerifyIntegrity() &&
                          Wallbang::VerifyIntegrity();
            g_bgPrivIntegrityOk.store(privOk, std::memory_order_release);
            g_bgAnchorsOk.store(VipShield::CodeSeal::VerifyAnchors(), std::memory_order_release);
            g_bgPermitOk.store(AEGIS_REQUIRE_INTEGRITY_PERMIT(0x1004u), std::memory_order_release);
            g_bgSessionOk.store(auth::VerifySession(), std::memory_order_release);
            nextRenderGateTick = nowTick + 500ULL;
        }
        bool inMatchNow = EngineStateGate::IsFullyInMatch();
        if (inMatchNow != wasInMatch) {
            wasInMatch = inMatchNow;
            ESP_NotifyMatchTransition();
            WriteGuard::Reset();
            if (!inMatchNow) {
                // Leaving match / map change: clear stale entity target, glow, ghost & kill-occlusion caches cleanly
                Chams::ClearEnemySet();
                Wallbang::ClearTargets();
                Wallbang::ClearEdgeGlowTargets();
            } else {
                // Entering new match: re-warm MEM_IMAGE cache & ConVar/Schema pointers cleanly
                if (g_memory.clientBase && g_memory.clientSize) {
                    MemoryFastGuard::WarmModule(g_memory.clientBase, static_cast<size_t>(g_memory.clientSize));
                }
                if (!CvarResolver::IsResolved()) CvarResolver::WarmDefaultConVars();
                if (!InputSystemSync::IsResolved()) InputSystemSync::Initialize();
            }
        }
        InputGuard::RefreshFocusFast(g_hwnd.load(std::memory_order_acquire));
        if (g_Config.security.anti_screenshot) {
            if (StealthAPI::IsKeyDown(VK_SNAPSHOT) || StealthAPI::IsKeyDown(VK_F12)) {
                g_antiScreenshotSuppressUntil.store(nowTick + 400ULL, std::memory_order_relaxed);
            }
        }
        const bool engineGuardsClean = CodeBaselineSeal::IsClean() && GameCodeOracle::IsClean();
        const bool windowFocusedNow  = InputGuard::IsGameWindowFocused();
        WriteGuard::SetWritesAllowed(!VipShield::PanicGuard::IsPanicActive() && inMatchNow && engineGuardsClean && windowFocusedNow);
        FlushPendingConfigSave(false);
        ExecutionHooking::PrivateHook::TickMainThread(g_inHookCallbacks);
        if (Bypass::IsTampered() || !Aegis::IsHealthy()) {
            // Permanent integrity failure: cleanly unhook & exit instead of leaving a dead session blocking re-injection
            g_ExitRequested.store(true, std::memory_order_release);
            break;
        }
        if (nowTick >= nextVtableMorphTick) {
            if (ExecutionHooking::PrivateHook::IsDirectMode() && g_inHookCallbacks.load(std::memory_order_acquire) == 0) {
                ExecutionHooking::PrivateHook::RotateShadowTable(g_inHookCallbacks);
            }
            nextVtableMorphTick = nowTick + ThreadHygiene::RandomIntervalMs(60000ULL, 95000ULL);
        }
        if (nowTick >= nextRotateTick) {
            static uint32_t s_sweepPhase = 0u;
            const uint32_t phase = (s_sweepPhase++) & 3u;
            if (phase == 0u) {
                HWND chkHwnd = g_hwnd.load(std::memory_order_acquire);
                if (chkHwnd && g_InitImGui.load(std::memory_order_acquire)) {
                    if (!InputGuard::VerifyWindowChain(chkHwnd, &WndProcHook)) {
                        Aegis::ReportTamper(Aegis::TR_WNDPROC_HIJACKED);
                    }
                }
                if (GameIntegrity::IsDirectSwapChainActive()) {
                    if (IDXGISwapChain* newSc = GameIntegrity::PollSwapChainChange()) {
                        ExecutionHooking::PrivateHook::RebindSwapChain(newSc);
                    }
                }
            } else if (phase == 1u) {
                Bypass::StepWatchdog();
            } else if (phase == 2u) {
                Aegis::StepBackgroundHeavySweeps();
            } else {
                GameCodeOracle::VerifyCoreEnginePrologues();
                CodeBaselineSeal::VerifyBaseline();
                memory_obfuscator::StepObfuscator();
            }
            nextRotateTick = nowTick + ThreadHygiene::RandomIntervalMs(1500ULL, 2500ULL);
        }
        ThreadHygiene::SleepJittered(20u, 12u);
    }
    WriteGuard::SetWritesAllowed(false);

    g_MenuOpen.store(false, std::memory_order_release);
    Chams::BeginShutdown();
    Wallbang::SetSessionAuthorized(false);
    Wallbang::ClearTargets();
    Wallbang::ClearEdgeGlowTargets();
    // Give hkPresent up to 300ms to release ImGui DX11 objects safely on the DX11 render thread
    for (int w = 0; w < 30 && g_InitImGui.load(std::memory_order_acquire) && !g_ImGuiShutdownOnRenderThread.load(std::memory_order_acquire); ++w) {
        Sleep(10);
    }
    Aegis::ClearWindowHook();
    bool wndProcRestored = true;
    HWND shutdownHwnd = g_hwnd.load(std::memory_order_acquire);
    if (shutdownHwnd && IsWindow(shutdownHwnd)) {
        StealthAPI::SetWindowDisplayAffinitySafe(shutdownHwnd, 0);
        WNDPROC origProc = oWndProc.load(std::memory_order_acquire);
        if (origProc) {
            LONG_PTR curWndProc = StealthAPI::GetWindowLongPtrSafe(shutdownHwnd, GWLP_WNDPROC);
            if (curWndProc == reinterpret_cast<LONG_PTR>(WndProcHook)) {
                StealthAPI::SetWindowLongPtrSafe(shutdownHwnd, GWLP_WNDPROC, (LONG_PTR)origProc);
                oWndProc.store(nullptr, std::memory_order_release);
                wndProcRestored = true;
            } else {
                wndProcRestored = false;
            }
        }
    }

    // Restore ISource2Client & CAnimatableSceneObjectDesc VTables and drain in-flight callbacks
    QuiescenceGuard::BeginDrain();
    bool wallbangQuiesced = Wallbang::Shutdown();
    bool chamsQuiesced    = Chams::Shutdown();

    // Restore original SwapChain VTable, drain any in-flight hkPresent/hkResizeBuffers callback, and free Shadow VTable
    bool hooksQuiesced = ExecutionHooking::PrivateHook::Shutdown(g_inHookCallbacks);
    bool barrierDrained = QuiescenceGuard::WaitUntilQuiesced(1500u);
    for (int i = 0; i < 400 && g_inHookCallbacks.load(std::memory_order_acquire) > 0; ++i) {
        Sleep(5);
    }
    Sleep(80);
    bool callbacksDrained = barrierDrained && (g_inHookCallbacks.load(std::memory_order_acquire) == 0);

    // Cleanup ESP (turns off thread and clears Glow)
    bool espStopped = ESP_Shutdown();

    // Stop bypass background threads and wipe session state
    Bypass::StopMemoryEvasion();
    auth::WaitForAsyncLogin();
    FlushPendingConfigSave(true);
    auth::InvalidateSession();
    g_memory.Detach();

    // Cleanup Menu, ImGui & DX11 references only after callbacks are drained
    if (hooksQuiesced && callbacksDrained) {
        if (g_InitImGui.load(std::memory_order_acquire) && !g_ImGuiShutdownOnRenderThread.exchange(true, std::memory_order_acq_rel)) {
            Menu_Shutdown();
            ImGui_ImplDX11_Shutdown();
            ImGui_ImplWin32_Shutdown();
            ImGui::DestroyContext();
            CleanupRenderTarget(false); // never call ImmediateContext::OMSetRenderTargets off render thread
            g_InitImGui.store(false, std::memory_order_release);
        }
        if (g_mainRenderTargetView) {
            CleanupRenderTarget(false);
        }
        if (g_pd3dDeviceContext) {
            g_pd3dDeviceContext->Release();
            g_pd3dDeviceContext = nullptr;
        }
        if (g_pd3dDevice) {
            g_pd3dDevice->Release();
            g_pd3dDevice = nullptr;
        }
    }

    uintptr_t pdataBase = 0;
    size_t pdataSize = 0;
    Aegis::GetCapturedPdata(pdataBase, pdataSize);

    Aegis::Shutdown();
    CrashDiag::Remove();

    HMODULE hSelfMod = Bypass::FindModuleByAddressPEB(reinterpret_cast<const void*>(&MainThread));
    bool fullyQuiesced = hooksQuiesced && chamsQuiesced && wallbangQuiesced && wndProcRestored && callbacksDrained && espStopped;
    if (hSelfMod && fullyQuiesced) {
        StealthAPI::FreeLibraryAndExitThreadSafe(hSelfMod, 0);
    } else if (!hSelfMod && fullyQuiesced && pdataBase) {
        using f_RtlDeleteFunctionTable = BOOLEAN(NTAPI*)(PRUNTIME_FUNCTION);
        if (auto pRtlDel = reinterpret_cast<f_RtlDeleteFunctionTable>(LI_API("ntdll.dll", RtlDeleteFunctionTable))) {
            pRtlDel(reinterpret_cast<PRUNTIME_FUNCTION>(pdataBase));
        }
    }
    ExitThread(0);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        HANDLE hThread = CreateThread(nullptr, 0, MainThread, hinstDLL, 0, nullptr);
        if (hThread) {
            CloseHandle(hThread);
        }
    }
    return TRUE;
}
