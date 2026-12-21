#include "memory_obfuscator.h"
#include "offsets.h"
#include "auth.h"
#include "havsizlik/aegis_shield.h"
#include <vector>
#include <random>
#include <intrin.h>

namespace offsets {
    // Verified against CS2 client.dll PatchVersion=1.42.0.1, SourceRevision=11314713 (TimeDateStamp=0x6B171503)
    volatile uint32_t g_obf_key = 0xCAFE1337u;
    namespace _e {
        volatile uintptr_t dwEntityList = 0x23B46C8 ^ 0xCAFE1337u;
        volatile uintptr_t dwViewMatrix = 0x25643D0 ^ 0xCAFE1337u;
        volatile uintptr_t dwGlobalVars = 0x222AAD0 ^ 0xCAFE1337u;
        volatile uintptr_t dwPlantedC4 = 0x24C4F68 ^ 0xCAFE1337u;

        volatile uintptr_t m_hPlayerPawn = 0x92C ^ 0xCAFE1337u;
        volatile uintptr_t m_iTeamNum = 0x3E7 ^ 0xCAFE1337u;
        volatile uintptr_t m_sSanitizedPlayerName = 0x878 ^ 0xCAFE1337u;
        volatile uintptr_t m_iHealth = 0x34C ^ 0xCAFE1337u;
        volatile uintptr_t m_iTeamNum_pawn = 0x3E7 ^ 0xCAFE1337u;

        volatile uintptr_t m_pGameSceneNode = 0x330 ^ 0xCAFE1337u;
        volatile uintptr_t m_vOldOrigin = 0x14A4 ^ 0xCAFE1337u;

        volatile uintptr_t m_pWeaponServices = 0x12F0 ^ 0xCAFE1337u;
        volatile uintptr_t m_hActiveWeapon = 0x60 ^ 0xCAFE1337u;
        volatile uintptr_t m_pObserverServices = 0x1308 ^ 0xCAFE1337u;
        volatile uintptr_t m_hObserverTarget = 0x4C ^ 0xCAFE1337u;
        volatile uintptr_t m_AttributeManager = 0x1290 ^ 0xCAFE1337u;
        volatile uintptr_t m_iItemDefinitionIndex = 0x1BA ^ 0xCAFE1337u;
        volatile uintptr_t m_entitySpottedState = 0x1EB8 ^ 0xCAFE1337u;
        volatile uintptr_t m_bDormant = 0x103 ^ 0xCAFE1337u;
        volatile uintptr_t m_modelState = 0x140 ^ 0xCAFE1337u;
        volatile uintptr_t m_boneArray = 0x80 ^ 0xCAFE1337u;
        volatile uintptr_t m_Glow = 0xDE8 ^ 0xCAFE1337u;
        volatile uintptr_t m_glowColor = 0x40 ^ 0xCAFE1337u;
        volatile uintptr_t m_iGlowType = 0x30 ^ 0xCAFE1337u;
        volatile uintptr_t m_bGlowing = 0x51 ^ 0xCAFE1337u;
        volatile uintptr_t m_bBombTicking = 0x1288 ^ 0xCAFE1337u;
        volatile uintptr_t m_nBombSite = 0x128C ^ 0xCAFE1337u;
        volatile uintptr_t m_flC4Blow = 0x12B8 ^ 0xCAFE1337u;
        volatile uintptr_t m_flTimerLength = 0x12C0 ^ 0xCAFE1337u;
        volatile uintptr_t m_bBeingDefused = 0x12C4 ^ 0xCAFE1337u;
        volatile uintptr_t m_flDefuseLength = 0x12D4 ^ 0xCAFE1337u;
        volatile uintptr_t m_flDefuseCountDown = 0x12D8 ^ 0xCAFE1337u;
        volatile uintptr_t m_bBombDefused = 0x12DC ^ 0xCAFE1337u;
        volatile uintptr_t m_hOwnerEntity = 0x520 ^ 0xCAFE1337u;
        volatile uintptr_t m_vecAbsOrigin = 0xC8 ^ 0xCAFE1337u;
    }
}

namespace memory_obfuscator {
    static std::vector<uintptr_t*> GetDynOffsetPointers() {
        return {
            &offsets::dyn_dwEntityList,
            &offsets::dyn_dwViewMatrix,
            &offsets::dyn_dwGlobalVars,
            &offsets::dyn_dwPlantedC4,
            &offsets::dyn_m_iHealth,
            &offsets::dyn_m_iTeamNum,
            &offsets::dyn_m_iTeamNum_pawn,
            &offsets::dyn_m_vOldOrigin,
            &offsets::dyn_m_pWeaponServices,
            &offsets::dyn_m_hActiveWeapon,
            &offsets::dyn_m_pObserverServices,
            &offsets::dyn_m_hObserverTarget,
            &offsets::dyn_m_pGameSceneNode,
            &offsets::dyn_m_bDormant,
            &offsets::dyn_m_entitySpottedState,
            &offsets::dyn_m_hPlayerPawn,
            &offsets::dyn_m_sSanitizedPlayerName,
            &offsets::dyn_m_AttributeManager,
            &offsets::dyn_m_iItemDefinitionIndex,
            &offsets::dyn_m_modelState,
            &offsets::dyn_m_boneArray,
            &offsets::dyn_m_Glow,
            &offsets::dyn_m_glowColor,
            &offsets::dyn_m_iGlowType,
            &offsets::dyn_m_bGlowing,
            &offsets::dyn_m_bBombTicking,
            &offsets::dyn_m_nBombSite,
            &offsets::dyn_m_flC4Blow,
            &offsets::dyn_m_flTimerLength,
            &offsets::dyn_m_bBeingDefused,
            &offsets::dyn_m_flDefuseLength,
            &offsets::dyn_m_flDefuseCountDown,
            &offsets::dyn_m_bBombDefused,
            &offsets::dyn_m_hOwnerEntity,
            &offsets::dyn_m_vecAbsOrigin,
            &offsets::dyn_m_bPawnIsAlive,
            &offsets::dyn_m_hObserverPawn,
            &offsets::dyn_dwMpTeammatesAreEnemies,
            &offsets::dyn_m_iClip1,
            &offsets::dyn_m_bInReload,
            &offsets::dyn_m_vecAbsVelocity,
            &offsets::dyn_m_hThrower,
            &offsets::dyn_m_nBounces,
            &offsets::dyn_m_bExplodeEffectBegan,
            &offsets::dyn_m_bDidSmokeEffect,
            &offsets::dyn_m_nSmokeEffectTickBegin,
            &offsets::dyn_m_vSmokeDetonationPos,
            &offsets::dyn_m_bIsIncGrenade,
            &offsets::dyn_m_nFireEffectTickBegin,
            &offsets::dyn_m_angEyeAngles,
            &offsets::dyn_v_angle,
            &offsets::dyn_m_bPinPulled,
            &offsets::dyn_m_flThrowStrength,
            &offsets::dyn_m_bIsScoped,
            &offsets::dyn_m_vTintColor,
            &offsets::dyn_m_vTintColorLightingOnly,
            &offsets::dyn_m_flBrightnessScale,
            &offsets::dyn_m_bExposureControl,
            &offsets::dyn_m_flMinExposure,
            &offsets::dyn_m_flMaxExposure,
            &offsets::dyn_m_flExposureFadeSpeedUp,
            &offsets::dyn_m_flExposureFadeSpeedDown,
            &offsets::dyn_m_pCameraServices,
            &offsets::dyn_m_hActivePostProcessingVolume,
            &offsets::dyn_m_hTonemapController,
            &offsets::dyn_m_flAutoExposureMin,
            &offsets::dyn_m_flAutoExposureMax,
            &offsets::dyn_m_flExposureAdaptationSpeedUp,
            &offsets::dyn_m_flExposureAdaptationSpeedDown
        };
    }

    AEGIS_NOINLINE
    void StepObfuscator() {
        if (!AEGIS_GUARD_INTERNAL(0x3001u)) {
            return;
        }
        static uint32_t s_seed = static_cast<uint32_t>(GetTickCount64() ^ __rdtsc()) | 1u;
        static std::mt19937 s_gen(s_seed);
        static std::uniform_int_distribution<uint32_t> s_dis(1, 0xFFFFFFFF);
        static auto s_dynPtrs = GetDynOffsetPointers();

        // Only rotate self-contained 64-bit packed dynamic offsets (key32<<32 | val32^key32)
        // using atomic 64-bit stores so concurrent readers never observe torn key/value pairs.
        for (auto dp : s_dynPtrs) {
            auto* slot = reinterpret_cast<volatile LONG64*>(dp);
            uintptr_t cur = static_cast<uintptr_t>(InterlockedCompareExchange64(slot, 0, 0));
            if (!cur) continue;
            uint32_t oldK = static_cast<uint32_t>(cur >> 32);
            if (oldK == 0) continue;
            uint32_t plain32 = static_cast<uint32_t>(cur) ^ oldK;
            uint32_t freshK  = s_dis(s_gen) | 1u;
            uintptr_t packed = (static_cast<uintptr_t>(freshK) << 32) | static_cast<uintptr_t>(plain32 ^ freshK);
            InterlockedExchange64(slot, static_cast<LONG64>(packed));
        }

        auth::RotateSessionShards((static_cast<uint64_t>(s_dis(s_gen)) << 32) | s_dis(s_gen));
    }
}
