#pragma once
#include <cstdint>

// =====================================================================
// CS2 Offsets - XOR-ENCRYPTED at compile time, decrypted at runtime.
// Plaintext qiymatlar (0x24E44E0 kabi) binary'da yo'q - faqat XOR-shifted.
// VAC va RE tools signature scan'lari uchun signature topib bo'lmaydi.
// Source: https://github.com/a2x/cs2-dumper/blob/main/output/offsets.hpp
// =====================================================================

namespace offsets {
    // Runtime XOR key - volatile bo'lgani uchun compile-time'da optimize bo'lmaydi
    extern volatile uint32_t g_obf_key;

    // ENCRYPTED STORAGE - binary'da bu shifrlangan qiymatlar saqlanadi
    namespace _e {
        extern volatile uintptr_t dwEntityList;
        extern volatile uintptr_t dwViewMatrix;
        extern volatile uintptr_t dwGlobalVars;
        extern volatile uintptr_t dwPlantedC4;
        extern volatile uintptr_t m_hPlayerPawn;
        extern volatile uintptr_t m_iTeamNum;
        extern volatile uintptr_t m_sSanitizedPlayerName;
        extern volatile uintptr_t m_iHealth;
        extern volatile uintptr_t m_iTeamNum_pawn;

        extern volatile uintptr_t m_pGameSceneNode;
        extern volatile uintptr_t m_vOldOrigin;
        extern volatile uintptr_t m_pWeaponServices;
        extern volatile uintptr_t m_hActiveWeapon;
        extern volatile uintptr_t m_pObserverServices;
        extern volatile uintptr_t m_hObserverTarget;
        extern volatile uintptr_t m_AttributeManager;
        extern volatile uintptr_t m_iItemDefinitionIndex;
        extern volatile uintptr_t m_entitySpottedState;
        extern volatile uintptr_t m_bDormant;
        extern volatile uintptr_t m_modelState;
        extern volatile uintptr_t m_boneArray;
        extern volatile uintptr_t m_Glow;
        extern volatile uintptr_t m_glowColor;
        extern volatile uintptr_t m_iGlowType;
        extern volatile uintptr_t m_bGlowing;
        extern volatile uintptr_t m_bBombTicking;
        extern volatile uintptr_t m_nBombSite;
        extern volatile uintptr_t m_flC4Blow;
        extern volatile uintptr_t m_flTimerLength;
        extern volatile uintptr_t m_bBeingDefused;
        extern volatile uintptr_t m_flDefuseLength;
        extern volatile uintptr_t m_flDefuseCountDown;
        extern volatile uintptr_t m_bBombDefused;
        extern volatile uintptr_t m_hOwnerEntity;
        extern volatile uintptr_t m_vecAbsOrigin;
    }

    // Dynamic offsets (global - stable, from pattern scanner OR runtime scanner)
    extern uintptr_t dyn_dwEntityList;
    extern uintptr_t dyn_dwViewMatrix;

    extern uintptr_t dyn_dwGlobalVars;
    extern uintptr_t dyn_dwPlantedC4;

    // Runtime-scanned class member offsets (override static encrypted values)
    // CS2 har safar update bo'lganda yoki restart qilganda o'zgarishi mumkin
    extern uintptr_t dyn_m_iHealth;
    extern uintptr_t dyn_m_iTeamNum;          // controller
    extern uintptr_t dyn_m_iTeamNum_pawn;
    extern uintptr_t dyn_m_vOldOrigin;

    extern uintptr_t dyn_m_pWeaponServices;
    extern uintptr_t dyn_m_hActiveWeapon;
    extern uintptr_t dyn_m_pObserverServices;
    extern uintptr_t dyn_m_hObserverTarget;
    extern uintptr_t dyn_m_pGameSceneNode;
    extern uintptr_t dyn_m_bDormant;
    extern uintptr_t dyn_m_entitySpottedState;
    extern uintptr_t dyn_m_hPlayerPawn;       // controller handle

    // Extra dynamic class member offsets to make the cheat 100% update-proof
    extern uintptr_t dyn_m_sSanitizedPlayerName;

    extern uintptr_t dyn_m_AttributeManager;
    extern uintptr_t dyn_m_iItemDefinitionIndex;
    extern uintptr_t dyn_m_modelState;
    extern uintptr_t dyn_m_boneArray;
    extern uintptr_t dyn_m_Glow;
    extern uintptr_t dyn_m_glowColor;
    extern uintptr_t dyn_m_iGlowType;
    extern uintptr_t dyn_m_bGlowing;

    extern uintptr_t dyn_m_bBombTicking;
    extern uintptr_t dyn_m_nBombSite;
    extern uintptr_t dyn_m_flC4Blow;
    extern uintptr_t dyn_m_flTimerLength;
    extern uintptr_t dyn_m_bBeingDefused;
    extern uintptr_t dyn_m_flDefuseLength;
    extern uintptr_t dyn_m_flDefuseCountDown;
    extern uintptr_t dyn_m_bBombDefused;
    extern uintptr_t dyn_m_hOwnerEntity;
    extern uintptr_t dyn_m_vecAbsOrigin;

    extern uintptr_t dyn_m_bPawnIsAlive;
    extern uintptr_t dyn_m_hObserverPawn;
    extern uintptr_t dyn_dwMpTeammatesAreEnemies;
    // Live SchemaResolver-only offsets (Ammo & Grenade ESP; 0 = unresolved, never guessed)
    extern uintptr_t dyn_m_iClip1;
    extern uintptr_t dyn_m_bInReload;
    extern uintptr_t dyn_m_vecAbsVelocity;
    extern uintptr_t dyn_m_hThrower;
    extern uintptr_t dyn_m_nBounces;
    extern uintptr_t dyn_m_bExplodeEffectBegan;
    extern uintptr_t dyn_m_bDidSmokeEffect;
    extern uintptr_t dyn_m_nSmokeEffectTickBegin;
    extern uintptr_t dyn_m_vSmokeDetonationPos;
    extern uintptr_t dyn_m_bIsIncGrenade;
    extern uintptr_t dyn_m_nFireEffectTickBegin;
    extern uintptr_t dyn_m_angEyeAngles;
    extern uintptr_t dyn_v_angle;
    extern uintptr_t dyn_m_bPinPulled;
    extern uintptr_t dyn_m_flThrowStrength;
    extern uintptr_t dyn_m_bIsScoped;
    extern uintptr_t dyn_m_vTintColor;
    extern uintptr_t dyn_m_vTintColorLightingOnly;
    extern uintptr_t dyn_m_flBrightnessScale;
    extern uintptr_t dyn_m_bExposureControl;
    extern uintptr_t dyn_m_flMinExposure;
    extern uintptr_t dyn_m_flMaxExposure;
    extern uintptr_t dyn_m_flExposureFadeSpeedUp;
    extern uintptr_t dyn_m_flExposureFadeSpeedDown;
    extern uintptr_t dyn_m_pCameraServices;
    extern uintptr_t dyn_m_hActivePostProcessingVolume;
    extern uintptr_t dyn_m_hTonemapController;
    extern uintptr_t dyn_m_flAutoExposureMin;
    extern uintptr_t dyn_m_flAutoExposureMax;
    extern uintptr_t dyn_m_flExposureAdaptationSpeedUp;
    extern uintptr_t dyn_m_flExposureAdaptationSpeedDown;
    extern volatile uintptr_t g_dyn_key;

    // Atomic 64-bit self-keyed packing: [63..32 = 32-bit key K] [31..0 = plain32 ^ K]
    // Completely lock-free and data-race-free across reader & rotator threads
    inline void SetDyn(uintptr_t& slot, uintptr_t plain) {
        if (!plain) { slot = 0; return; }
        uint32_t k = static_cast<uint32_t>((g_dyn_key ^ reinterpret_cast<uintptr_t>(&slot)) & 0xFFFFFFFFu) | 1u;
        uint32_t enc = static_cast<uint32_t>(plain) ^ k;
        slot = (static_cast<uintptr_t>(k) << 32) | static_cast<uintptr_t>(enc);
    }
    inline uintptr_t GetDyn(uintptr_t slot) {
        uintptr_t v = *reinterpret_cast<volatile const uintptr_t*>(&slot);
        if (!v) return 0;
        uint32_t k = static_cast<uint32_t>(v >> 32);
        if (k == 0) return v ^ g_dyn_key;
        return static_cast<uintptr_t>(static_cast<uint32_t>(v) ^ k);
    }

    inline uintptr_t dwEntityList()                       { return GetDyn(dyn_dwEntityList); }
    inline uintptr_t dwViewMatrix()                       { return GetDyn(dyn_dwViewMatrix); }

    inline uintptr_t dwGlobalVars()                       { return GetDyn(dyn_dwGlobalVars); }
    inline uintptr_t dwPlantedC4()                        { return GetDyn(dyn_dwPlantedC4); }

    // Use runtime-masked offsets if available, fallback to static encrypted
    inline uintptr_t m_hPlayerPawn() {
        if (dyn_m_hPlayerPawn) return GetDyn(dyn_m_hPlayerPawn);
        return _e::m_hPlayerPawn ^ g_obf_key;
    }
    inline uintptr_t m_hObserverPawn() {
        if (dyn_m_hObserverPawn) return GetDyn(dyn_m_hObserverPawn);
        return 0x930;
    }
    inline uintptr_t m_bPawnIsAlive() {
        if (dyn_m_bPawnIsAlive) return GetDyn(dyn_m_bPawnIsAlive);
        return 0x934;
    }
    inline uintptr_t m_iTeamNum() {
        if (dyn_m_iTeamNum) return GetDyn(dyn_m_iTeamNum);
        return _e::m_iTeamNum ^ g_obf_key;
    }
    inline uintptr_t m_iHealth() {
        if (dyn_m_iHealth) return GetDyn(dyn_m_iHealth);
        return _e::m_iHealth ^ g_obf_key;
    }
    inline uintptr_t m_iTeamNum_pawn() {
        if (dyn_m_iTeamNum_pawn) return GetDyn(dyn_m_iTeamNum_pawn);
        return _e::m_iTeamNum_pawn ^ g_obf_key;
    }
    inline uintptr_t m_pGameSceneNode() {
        if (dyn_m_pGameSceneNode) return GetDyn(dyn_m_pGameSceneNode);
        return _e::m_pGameSceneNode ^ g_obf_key;
    }
    inline uintptr_t m_vOldOrigin() {
        if (dyn_m_vOldOrigin) return GetDyn(dyn_m_vOldOrigin);
        return _e::m_vOldOrigin ^ g_obf_key;
    }
    inline uintptr_t m_pWeaponServices() {
        if (dyn_m_pWeaponServices) return GetDyn(dyn_m_pWeaponServices);
        return _e::m_pWeaponServices ^ g_obf_key;
    }
    inline uintptr_t m_hActiveWeapon() {
        if (dyn_m_hActiveWeapon) return GetDyn(dyn_m_hActiveWeapon);
        return _e::m_hActiveWeapon ^ g_obf_key;
    }
    inline uintptr_t m_pObserverServices() {
        if (dyn_m_pObserverServices) return GetDyn(dyn_m_pObserverServices);
        return _e::m_pObserverServices ^ g_obf_key;
    }
    inline uintptr_t m_hObserverTarget() {
        if (dyn_m_hObserverTarget) return GetDyn(dyn_m_hObserverTarget);
        return _e::m_hObserverTarget ^ g_obf_key;
    }
    inline uintptr_t m_bDormant() {
        if (dyn_m_bDormant) return GetDyn(dyn_m_bDormant);
        return _e::m_bDormant ^ g_obf_key;
    }
    inline uintptr_t m_entitySpottedState() {
        if (dyn_m_entitySpottedState) return GetDyn(dyn_m_entitySpottedState);
        return _e::m_entitySpottedState ^ g_obf_key;
    }
    inline uintptr_t m_sSanitizedPlayerName() {
        if (dyn_m_sSanitizedPlayerName) return GetDyn(dyn_m_sSanitizedPlayerName);
        return _e::m_sSanitizedPlayerName ^ g_obf_key;
    }
    inline uintptr_t m_AttributeManager() {
        if (dyn_m_AttributeManager) return GetDyn(dyn_m_AttributeManager);
        return _e::m_AttributeManager ^ g_obf_key;
    }
    inline uintptr_t m_iItemDefinitionIndex() {
        if (dyn_m_iItemDefinitionIndex) return GetDyn(dyn_m_iItemDefinitionIndex);
        return _e::m_iItemDefinitionIndex ^ g_obf_key;
    }
    inline uintptr_t m_modelState() {
        if (dyn_m_modelState) return GetDyn(dyn_m_modelState);
        return _e::m_modelState ^ g_obf_key;
    }
    inline uintptr_t m_boneArray() {
        if (dyn_m_boneArray) return GetDyn(dyn_m_boneArray);
        return _e::m_boneArray ^ g_obf_key;
    }
    inline uintptr_t m_Glow() {
        if (dyn_m_Glow) return GetDyn(dyn_m_Glow);
        return _e::m_Glow ^ g_obf_key;
    }
    inline uintptr_t m_glowColor() {
        if (dyn_m_glowColor) return GetDyn(dyn_m_glowColor);
        return _e::m_glowColor ^ g_obf_key;
    }
    inline uintptr_t m_iGlowType() {
        if (dyn_m_iGlowType) return GetDyn(dyn_m_iGlowType);
        return _e::m_iGlowType ^ g_obf_key;
    }
    inline uintptr_t m_bGlowing() {
        if (dyn_m_bGlowing) return GetDyn(dyn_m_bGlowing);
        return _e::m_bGlowing ^ g_obf_key;
    }
    inline uintptr_t m_bBombTicking() {
        if (dyn_m_bBombTicking) return GetDyn(dyn_m_bBombTicking);
        return _e::m_bBombTicking ^ g_obf_key;
    }
    inline uintptr_t m_nBombSite() {
        if (dyn_m_nBombSite) return GetDyn(dyn_m_nBombSite);
        return _e::m_nBombSite ^ g_obf_key;
    }
    inline uintptr_t m_flC4Blow() {
        if (dyn_m_flC4Blow) return GetDyn(dyn_m_flC4Blow);
        return _e::m_flC4Blow ^ g_obf_key;
    }
    inline uintptr_t m_flDefuseCountDown() {
        if (dyn_m_flDefuseCountDown) return GetDyn(dyn_m_flDefuseCountDown);
        return _e::m_flDefuseCountDown ^ g_obf_key;
    }
    inline uintptr_t m_flTimerLength() {
        if (dyn_m_flTimerLength) return GetDyn(dyn_m_flTimerLength);
        return _e::m_flTimerLength ^ g_obf_key;
    }
    inline uintptr_t m_bBeingDefused() {
        if (dyn_m_bBeingDefused) return GetDyn(dyn_m_bBeingDefused);
        return _e::m_bBeingDefused ^ g_obf_key;
    }
    inline uintptr_t m_flDefuseLength() {
        if (dyn_m_flDefuseLength) return GetDyn(dyn_m_flDefuseLength);
        return _e::m_flDefuseLength ^ g_obf_key;
    }
    inline uintptr_t m_bBombDefused() {
        if (dyn_m_bBombDefused) return GetDyn(dyn_m_bBombDefused);
        return _e::m_bBombDefused ^ g_obf_key;
    }
    inline uintptr_t m_hOwnerEntity() {
        if (dyn_m_hOwnerEntity) return GetDyn(dyn_m_hOwnerEntity);
        return _e::m_hOwnerEntity ^ g_obf_key;
    }
    inline uintptr_t m_vecAbsOrigin() {
        if (dyn_m_vecAbsOrigin) return GetDyn(dyn_m_vecAbsOrigin);
        return _e::m_vecAbsOrigin ^ g_obf_key;
    }
    inline uintptr_t dwMpTeammatesAreEnemies() {
        return dyn_dwMpTeammatesAreEnemies ? GetDyn(dyn_dwMpTeammatesAreEnemies) : 0;
    }
    inline uintptr_t m_iClip1() {
        return dyn_m_iClip1 ? GetDyn(dyn_m_iClip1) : 0;
    }
    inline uintptr_t m_bInReload() {
        return dyn_m_bInReload ? GetDyn(dyn_m_bInReload) : 0;
    }
    inline uintptr_t m_vecAbsVelocity() {
        return dyn_m_vecAbsVelocity ? GetDyn(dyn_m_vecAbsVelocity) : 0;
    }
    inline uintptr_t m_hThrower() {
        return dyn_m_hThrower ? GetDyn(dyn_m_hThrower) : 0;
    }
    inline uintptr_t m_nBounces() {
        return dyn_m_nBounces ? GetDyn(dyn_m_nBounces) : 0;
    }
    inline uintptr_t m_bExplodeEffectBegan() {
        return dyn_m_bExplodeEffectBegan ? GetDyn(dyn_m_bExplodeEffectBegan) : 0;
    }
    inline uintptr_t m_bDidSmokeEffect() {
        return dyn_m_bDidSmokeEffect ? GetDyn(dyn_m_bDidSmokeEffect) : 0;
    }
    inline uintptr_t m_nSmokeEffectTickBegin() {
        return dyn_m_nSmokeEffectTickBegin ? GetDyn(dyn_m_nSmokeEffectTickBegin) : 0;
    }
    inline uintptr_t m_vSmokeDetonationPos() {
        return dyn_m_vSmokeDetonationPos ? GetDyn(dyn_m_vSmokeDetonationPos) : 0;
    }
    inline uintptr_t m_bIsIncGrenade() {
        return dyn_m_bIsIncGrenade ? GetDyn(dyn_m_bIsIncGrenade) : 0;
    }
    inline uintptr_t m_nFireEffectTickBegin() {
        return dyn_m_nFireEffectTickBegin ? GetDyn(dyn_m_nFireEffectTickBegin) : 0;
    }
    inline uintptr_t m_angEyeAngles() {
        return dyn_m_angEyeAngles ? GetDyn(dyn_m_angEyeAngles) : 0;
    }
    inline uintptr_t v_angle() {
        return dyn_v_angle ? GetDyn(dyn_v_angle) : 0;
    }
    inline uintptr_t m_bPinPulled() {
        return dyn_m_bPinPulled ? GetDyn(dyn_m_bPinPulled) : 0;
    }
    inline uintptr_t m_flThrowStrength() {
        return dyn_m_flThrowStrength ? GetDyn(dyn_m_flThrowStrength) : 0;
    }
    inline uintptr_t m_bIsScoped() {
        return dyn_m_bIsScoped ? GetDyn(dyn_m_bIsScoped) : 0;
    }
    inline uintptr_t m_vTintColor() {
        return dyn_m_vTintColor ? GetDyn(dyn_m_vTintColor) : 0;
    }
    inline uintptr_t m_vTintColorLightingOnly() {
        return dyn_m_vTintColorLightingOnly ? GetDyn(dyn_m_vTintColorLightingOnly) : 0;
    }
    inline uintptr_t m_flBrightnessScale() {
        return dyn_m_flBrightnessScale ? GetDyn(dyn_m_flBrightnessScale) : 0;
    }
    inline uintptr_t m_bExposureControl() {
        return dyn_m_bExposureControl ? GetDyn(dyn_m_bExposureControl) : 0;
    }
    inline uintptr_t m_flMinExposure() {
        return dyn_m_flMinExposure ? GetDyn(dyn_m_flMinExposure) : 0;
    }
    inline uintptr_t m_flMaxExposure() {
        return dyn_m_flMaxExposure ? GetDyn(dyn_m_flMaxExposure) : 0;
    }
    inline uintptr_t m_flExposureFadeSpeedUp() {
        return dyn_m_flExposureFadeSpeedUp ? GetDyn(dyn_m_flExposureFadeSpeedUp) : 0;
    }
    inline uintptr_t m_flExposureFadeSpeedDown() {
        return dyn_m_flExposureFadeSpeedDown ? GetDyn(dyn_m_flExposureFadeSpeedDown) : 0;
    }
    inline uintptr_t m_pCameraServices() {
        return dyn_m_pCameraServices ? GetDyn(dyn_m_pCameraServices) : 0;
    }
    inline uintptr_t m_hActivePostProcessingVolume() {
        return dyn_m_hActivePostProcessingVolume ? GetDyn(dyn_m_hActivePostProcessingVolume) : 0;
    }
    inline uintptr_t m_hTonemapController() {
        return dyn_m_hTonemapController ? GetDyn(dyn_m_hTonemapController) : 0;
    }
    inline uintptr_t m_flAutoExposureMin() {
        return dyn_m_flAutoExposureMin ? GetDyn(dyn_m_flAutoExposureMin) : 0;
    }
    inline uintptr_t m_flAutoExposureMax() {
        return dyn_m_flAutoExposureMax ? GetDyn(dyn_m_flAutoExposureMax) : 0;
    }
    inline uintptr_t m_flExposureAdaptationSpeedUp() {
        return dyn_m_flExposureAdaptationSpeedUp ? GetDyn(dyn_m_flExposureAdaptationSpeedUp) : 0;
    }
    inline uintptr_t m_flExposureAdaptationSpeedDown() {
        return dyn_m_flExposureAdaptationSpeedDown ? GetDyn(dyn_m_flExposureAdaptationSpeedDown) : 0;
    }
}

// Bone indices for CS2 1.42.0.1 player models (verified from pak01_dir.vpk:
// agents/models/ctm_sas/ctm_sas.vmdl_c, tm_phoenix.vmdl_c, ctm_fbi.vmdl_c).
// Note: index 15 is jiggle_primary (holstered rifle jiggle); legs start at 16.
namespace bones {
    constexpr int HEAD          = 6;  // head_0
    constexpr int NECK          = 5;  // neck_0
    constexpr int SPINE_1       = 4;  // spine_3 (upper chest)
    constexpr int SPINE_2       = 2;  // spine_1 (mid torso)
    constexpr int PELVIS        = 0;  // pelvis

    constexpr int ARM_UPPER_L   = 8;  // arm_upper_L
    constexpr int ARM_LOWER_L   = 9;  // arm_lower_L
    constexpr int HAND_L        = 10; // hand_L

    constexpr int ARM_UPPER_R   = 12; // arm_upper_R
    constexpr int ARM_LOWER_R   = 13; // arm_lower_R
    constexpr int HAND_R        = 14; // hand_R

    constexpr int LEG_UPPER_L   = 16; // leg_upper_L
    constexpr int LEG_LOWER_L   = 17; // leg_lower_L
    constexpr int ANKLE_L       = 18; // ankle_L

    constexpr int LEG_UPPER_R   = 19; // leg_upper_R
    constexpr int LEG_LOWER_R   = 20; // leg_lower_R
    constexpr int ANKLE_R       = 21; // ankle_R

    // Aliases
    constexpr int CHEST          = SPINE_1;
    constexpr int SPINE          = SPINE_2;
    constexpr int LEFT_SHOULDER  = ARM_UPPER_L;
    constexpr int LEFT_ELBOW     = ARM_LOWER_L;
    constexpr int RIGHT_SHOULDER = ARM_UPPER_R;
    constexpr int RIGHT_ELBOW    = ARM_LOWER_R;
    constexpr int LEFT_HIP       = LEG_UPPER_L;
    constexpr int LEFT_KNEE      = LEG_LOWER_L;
    constexpr int LEFT_FOOT      = ANKLE_L;
    constexpr int RIGHT_HIP      = LEG_UPPER_R;
    constexpr int RIGHT_KNEE     = LEG_LOWER_R;
    constexpr int RIGHT_FOOT     = ANKLE_R;

    constexpr int MAX_BONE_INDEX = 30;

    struct BoneChain { const int* bones; int count; };
    constexpr int TRUNK_CHAIN[]    = { HEAD, NECK, SPINE_2, PELVIS };
    constexpr int L_ARM_CHAIN[]    = { NECK, ARM_UPPER_L, ARM_LOWER_L, HAND_L };
    constexpr int R_ARM_CHAIN[]    = { NECK, ARM_UPPER_R, ARM_LOWER_R, HAND_R };
    constexpr int L_LEG_CHAIN[]    = { LEG_UPPER_L, LEG_LOWER_L, ANKLE_L };
    constexpr int R_LEG_CHAIN[]    = { LEG_UPPER_R, LEG_LOWER_R, ANKLE_R };

    struct BoneConnection { int from; int to; };
    constexpr BoneConnection SKELETON[] = { { HEAD, NECK } };
    constexpr int SKELETON_COUNT = 1;
}
