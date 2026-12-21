#pragma once
#include <windows.h>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <new>
#include "scanner.h"
#include "encrypt.h"
#include "config.h"
#include "offsets.h"
#include "memory.h"
#include "vip_shield.h"
#include "grenade_esp.h"
#include "havsizlik/write_guard.h"
#include "havsizlik/engine_state_gate.h"

namespace Wallbang {

// ============================================================================
// Verified CS2 1.42.0.1 (client.dll) Raycast & Surface Material Layout
//   - ISource2Client ("Source2Client002") VTable[36] : FrameStageNotify (stage 9 = RenderStart)
//   - CGameTraceManager::TraceShape                  : RVA 0x00A19830 (1-match AOB)
//   - g_pGameTraceManager                            : RVA 0x02221B10 (RIP-resolved)
//   - CTraceFilter VTable                            : RVA 0x01AD6618 (RIP-resolved)
//   - GetEntityHandle                                : RVA 0x009DCF60 (1-match AOB)
//   - GetCollisionGroup                              : RVA 0x009E9E40 (1-match AOB)
//   - GetSurfaceData                                 : RVA 0x009E2EC0 (1-match AOB)
//   - C_BaseEntity::m_pVData                         : +0x388 (m_nSubclassID + 0x8)
//   - CCSWeaponBaseVData                             : m_nDamage(+0x820), m_flArmorRatio(+0x828),
//                                                      m_flPenetration(+0x82C), m_flRange(+0x830),
//                                                      m_flRangeModifier(+0x834)
//   - C_BaseModelEntity::m_vecViewOffset             : +0xF60
//   - C_CSPlayerPawn::m_ArmorValue                   : +0x1F00
// ============================================================================

inline constexpr size_t   kFrameStageNotifyIdx  = 36;
inline constexpr int      kStageNetUpdateEnd    = 5; // Verified engine2.dll main frame loop stages 4..8
inline constexpr int      kStageRenderStartMain = 6; // Verified engine2.dll main frame loop stage 6
inline constexpr int      kStageRenderStart     = 9; // Auxiliary RenderStart stage
inline constexpr uint32_t kMaxEntityIndex       = 32768u;
inline constexpr size_t   kBitsetWords          = kMaxEntityIndex / 64u;
inline constexpr size_t   kMaxTargets           = 64u;
// Verified CS2 1.42.0.1 vphysics2.dll InteractionLayer bitmasks (0x296F80..0x297C80):
//   0x000001 = solid (walls, floors, boxes, doors, static props)
//   0x000002 = hitboxes (target player)
//   0x000008 = ConditionallySolid / sky (breakable panels/doors)
//   0x000040 = blocklos (line-of-sight blockers: opaque curtains, foliage, visual barriers)
//   0x001000 = window (glass windows, frosted glass doors)
//   0x002000 = passbullets (grates, chainlink fences, thin glass panels)
//   0x004000 = worldGeometry (static map geometry)
//   0x040000 = player (foreground players skipped natively via skipHandles[1])
//   0x080000 = npc
//   0x100000 = debris
//   0x200000 = physics_prop (movable doors, barrels, office props, crates)
// Explicitly excludes invisible clip layers (playerclip, npcclip, nodraw, trigger, blocklight, blocksound).
inline constexpr uint64_t kTraceMaskShot            = 0x1C300BULL;
inline constexpr uint64_t kTraceMaskVisibility      = 0x3C704BULL;
// Strictly window (0x1000) ONLY — never include passbullets (0x2000), which is set on solid opaque
// wooden barriers/planks/fences and falsely triggers HDR glass chams with orange ACES bloom!
inline constexpr uint64_t kContentsWindowMask       = 0x001000ULL;
inline constexpr uint16_t kSurfaceMatGlass          = 89u;         // 'Y' Glass
inline constexpr uint16_t kSurfaceMatGrate          = 71u;         // 'G' Grate (alpha-tested opaque, not frosted glass)
inline constexpr size_t   kOffSurfaceDataMaterial   = 0x14u;       // Verified client.dll!0x8a1d2b/0x8a1fb3 ([rax+0x14])
inline constexpr uint64_t kTraceMaskWorldCover      = 0x007049ULL;
// Grenade collision mask: solid(0x1) | sky/breakable(0x8) | window(0x1000) | passbullets(0x2000) | worldGeometry(0x4000) | physics_prop(0x200000), excludes blocklos foliage(0x40)
inline constexpr uint64_t kTraceMaskGrenade         = 0x207009ULL;

inline constexpr uintptr_t kOffEntityVData      = 0x388;
inline constexpr uintptr_t kOffOwnerEntity      = 0x520; // Verified client.dll!0x3536C9 C_BaseEntity::m_hOwnerEntity
inline constexpr uintptr_t kOffWeaponDamage     = 0x820;
inline constexpr uintptr_t kOffWeaponArmorRatio = 0x828;
inline constexpr uintptr_t kOffWeaponPen        = 0x82C;
inline constexpr uintptr_t kOffWeaponRange      = 0x830;
inline constexpr uintptr_t kOffWeaponRangeMod   = 0x834;
inline constexpr uintptr_t kOffViewOffset       = 0xF60;
inline constexpr uintptr_t kOffArmorValue       = 0x1F00;

// Verified CS2 1.42.0.1 CGameSceneNode -> CSceneAnimatableObject* far-visibility ABI:
//   client.dll!0x180c99fa6 / 0x1801c97c0 / 0x1803b8d78:
//     CGameSceneNode + 0x38 (int32_t)     : m_nSceneObjectCount
//     CGameSceneNode + 0x40 (uintptr_t*)  : m_ppSceneObjectWrappers ([wrapper + 0x20] = CSceneAnimatableObject*)
//   client.dll!0x180c9a266 / 0x180c9a5e3 & scenesystem.dll!0x1800f07d9 / 0x1800f092e / 0x1800f0acb:
//     CSceneAnimatableObject + 0x78       : m_nObjectFlags (bit 0x08 = USE_PVS_CULLING)
//     CSceneAnimatableObject + 0x80       : m_nObjectTypeFlags (bit 0x20 = NO_CULL/ALWAYS_VISIBLE; 0x2000000000000 = CHARACTERS)
//     CSceneAnimatableObject + 0x9A       : screen-size cull multiplier index bits [3:2] (3 -> 4.0x)
//     CSceneAnimatableObject + 0xC0       : m_hOwner (low 15 bits = pawn entity index)
//   client.dll!0x180c9a5d1 -> g_pSceneSystem (RVA 0x02796C50), VTable[+0x458] = UpdateObjectFlags(this, pSceneObj)
inline constexpr uintptr_t kOffSceneNodeObjCount    = 0x38;
inline constexpr uintptr_t kOffSceneNodeObjArr      = 0x40;
inline constexpr uintptr_t kOffSceneWrapperObjPtr   = 0x20;
inline constexpr uintptr_t kOffSceneObjFlags78      = 0x78;
inline constexpr uintptr_t kOffSceneObjTypeFlags80  = 0x80;
inline constexpr uintptr_t kOffSceneObjSizeCull9A   = 0x9A;
inline constexpr uintptr_t kOffSceneObjOwnerC0      = 0xC0;
inline constexpr uint64_t  kSceneObjFlagUsePvs      = 0x08ULL;
inline constexpr uint64_t  kSceneObjTypeNoCull      = 0x20ULL;
inline constexpr uint64_t  kSceneObjTypeCharacters  = 0x2000000000000ULL;
inline constexpr size_t    kSceneSysUpdateFlagsOff  = 0x458;

// Verified CS2 client.dll (Timestamp 0x6B171503) native voxel smoke LOS ABI:
//   - SmokeVolume::GetSmokeDensityLOS(const Vec3* start, const Vec3* end, Vec3* outHitPos)
//     RVA 0x007CCBF0 (1-match wildcarded AOB) -> returns normalized [0.0f .. 1.0f] live voxel smoke opacity
//     accounting for exact map walls, expansion, fade-in/out, HE blast holes, and bullet holes.
//   - g_ppSmokeListHead : RVA 0x024BB610 (RIP-resolved at +0x3F inside GetSmokeDensityLOS)
//   - C_SmokeGrenadeProjectile::m_pNextSmoke      : +0x1358 (extracted dynamically from +0x268)
//   - C_SmokeGrenadeProjectile::m_bDidSmokeEffect : +0x1364 (extracted dynamically from +0xD3)
inline constexpr uint8_t   kSmokeStateNone          = 0u; // Behind wall OR clear open air (normal occ + Z-tested vis)
inline constexpr uint8_t   kSmokeStatePartial       = 1u; // Wall-clear & grazing/partial smoke or bullet/HE hole (pSmokeMat + Z-tested vis)
inline constexpr uint8_t   kSmokeStateFull          = 2u; // Wall-clear & 100% covered by opaque voxel smoke (pSmokeMat, skip vis)
inline constexpr float     kSmokeEdgeThreshold      = 0.25f;
inline constexpr float     kSmokeFullThreshold      = 0.95f;
inline constexpr uint32_t  kMaxSmokeListNodes       = 24u;

struct Vec3 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};

struct WeaponStats {
    float damage        = 0.0f;
    float penetration   = 0.0f;
    float armorRatio    = 1.0f;
    float range         = 4096.0f;
    float rangeModifier = 0.98f;
};

struct SurfaceAttenuation {
    float    penMod   = 1.0f;
    float    dmgMod   = 0.16f;
    uint16_t material = 0;
};

// Pure Source 2 cover penetration step (CS2 sv_penetration_type 1 math)
// Returns updated remaining damage after crossing one obstacle of thickness `thickness`.
// Returns <= 0.0f if the obstacle stops the projectile.
inline float ComputePostObstacleDamage(
    float currentDamage,
    float weaponPenetration,
    const SurfaceAttenuation& enterSurf,
    const SurfaceAttenuation& exitSurf,
    float thickness
) {
    if (currentDamage <= 0.0f || weaponPenetration <= 0.0f) return 0.0f;
    if (!std::isfinite(thickness) || thickness < 0.0f) return 0.0f;

    float enterPen = enterSurf.penMod;
    float exitPen  = exitSurf.penMod;
    if (!std::isfinite(enterPen) || enterPen < 0.05f) return 0.0f;
    if (!std::isfinite(exitPen)  || exitPen  < 0.05f) exitPen = enterPen;

    // Grate ('G'=71) and Glass ('Y'=89) pass easily with minimal loss
    const bool isGrateOrGlass = (enterSurf.material == 71u || enterSurf.material == 89u);
    float combinedPenMod = 1.0f;
    float finalDamageMod = 0.16f;

    if (isGrateOrGlass) {
        combinedPenMod = 3.0f;
        finalDamageMod = 0.05f;
    } else {
        combinedPenMod = (enterPen + exitPen) * 0.5f;
        finalDamageMod = 0.16f;
        if (enterSurf.material == exitSurf.material) {
            // Wood ('W'=87) and Cardboard ('U'=85) double combined penetration modifier
            if (exitSurf.material == 87u || exitSurf.material == 85u) {
                combinedPenMod = 3.0f;
            } else if (exitSurf.material == 76u) { // Plastic ('L'=76)
                combinedPenMod = 2.0f;
            }
        }
    }

    if (combinedPenMod < 0.05f) return 0.0f;

    const float mod = std::fmax(0.0f, 1.0f / combinedPenMod);
    const float penScale = std::fmax(0.0f, (3.0f / weaponPenetration) * 1.25f);
    const float lostDamage =
        (currentDamage * finalDamageMod) +
        (penScale * mod * 3.0f) +
        ((thickness * thickness * mod) / 24.0f);

    if (!std::isfinite(lostDamage)) return 0.0f;
    return currentDamage - std::fmax(0.0f, lostDamage);
}

inline float ApplyDistanceFalloff(float damage, float rangeModifier, float distUnits) {
    if (damage <= 0.0f || !std::isfinite(distUnits) || distUnits < 0.0f) return 0.0f;
    float rm = (std::isfinite(rangeModifier) && rangeModifier > 0.1f && rangeModifier <= 1.0f)
        ? rangeModifier : 0.98f;
    return damage * std::pow(rm, distUnits / 500.0f);
}

inline float ApplyArmorScale(float damage, float armorRatio, int armorValue) {
    if (damage <= 0.0f) return 0.0f;
    if (armorValue <= 0) return damage;
    float ar = (std::isfinite(armorRatio) && armorRatio > 0.05f && armorRatio <= 2.0f)
        ? (armorRatio * 0.5f) : 0.5f;
    return damage * ar;
}

inline constexpr size_t kHullPointCount = 7u;
inline constexpr size_t kHullHead       = 0u;
inline constexpr size_t kHullChest      = 1u;
inline constexpr size_t kHullPelvis     = 2u;
inline constexpr size_t kHullArmL       = 3u;
inline constexpr size_t kHullArmR       = 4u;
inline constexpr size_t kHullKneeL      = 5u;
inline constexpr size_t kHullKneeR      = 6u;

struct TargetSample {
    uint32_t  pawnIdx = 0;
    uintptr_t pawnPtr = 0;
    int       armor   = 0;
    Vec3      chest   = {};
    Vec3      head    = {};
    bool      hasHead = false;
    // 7-point bounding hull: [0]head, [1]chest, [2]pelvis, [3]arm_upper_L, [4]arm_upper_R, [5]leg_lower_L, [6]leg_lower_R
    // for open-view full-visibility & zone-aware Pass-1 gating
    Vec3      hullPts[kHullPointCount] = {};
    uint8_t   hullCount = 0;
};

struct HullSmokeSample {
    bool  wallClear = false;
    float density   = 0.0f; // [0.0f .. 1.0f] from CS2 GetSmokeDensityLOS
};

// Pure-math 4-zone smoke state classifier (packed 2 bits per submesh zone):
//   bits [1:0] = Body    (kSubmeshBody    = 0)
//   bits [3:2] = Head    (kSubmeshHead    = 1)
//   bits [5:4] = Hands   (kSubmeshHands   = 2)
//   bits [7:6] = Defuser (kSubmeshDefuser = 3)
// Guarantees:
//   - Wall-blocked zones ALWAYS stay kSmokeStateNone -> behind-wall col_occluded (even if smoke is present).
//   - Open-air / bullet-hole / HE-hole zones NEVER trigger kSmokeStateFull -> instant 0ms col_visible.
//   - Wall-clear opaque voxel smoke zones trigger kSmokeStateFull -> rock-solid col_smoke even in front smoke.
//   - Boundary / partial / one-way smoke zones trigger kSmokeStatePartial -> GPU WriteSmokeDepth per-pixel split.
inline uint8_t ComputeSmokeZoneStates(const HullSmokeSample (&pts)[kHullPointCount]) {
    const auto& head   = pts[kHullHead];
    const auto& chest  = pts[kHullChest];
    const auto& pelvis = pts[kHullPelvis];
    const auto& armL   = pts[kHullArmL];
    const auto& armR   = pts[kHullArmR];
    const auto& kneeL  = pts[kHullKneeL];
    const auto& kneeR  = pts[kHullKneeR];

    auto isEdge = [](const HullSmokeSample& p) -> bool {
        return p.wallClear && std::isfinite(p.density) && p.density >= kSmokeEdgeThreshold;
    };
    auto isFull = [](const HullSmokeSample& p) -> bool {
        return p.wallClear && std::isfinite(p.density) && p.density >= kSmokeFullThreshold;
    };
    auto isOpen = [](const HullSmokeSample& p) -> bool {
        return p.wallClear && (!std::isfinite(p.density) || p.density < kSmokeFullThreshold);
    };

    const bool anyWallSmoke =
        isEdge(head) || isEdge(chest) || isEdge(pelvis) ||
        isEdge(armL) || isEdge(armR)  || isEdge(kneeL)  || isEdge(kneeR);
    if (!anyWallSmoke) return 0u;

    // 1. Head submesh
    uint8_t stHead = kSmokeStateNone;
    if (head.wallClear) {
        if (isFull(head)) {
            stHead = kSmokeStateFull;
        } else if (isEdge(head) || isEdge(chest) || isEdge(armL) || isEdge(armR)) {
            stHead = kSmokeStatePartial;
        }
    }

    // 2. Hands / gloves / arms submesh
    uint8_t stHands = kSmokeStateNone;
    if (armL.wallClear || armR.wallClear || chest.wallClear) {
        const bool anyUpperFull = isFull(armL) || isFull(armR) || isFull(chest);
        const bool anyUpperOpen = isOpen(armL) || isOpen(armR) || isOpen(chest);
        const bool anyUpperEdge = isEdge(armL) || isEdge(armR) || isEdge(chest);
        if (anyUpperFull && !anyUpperOpen) {
            stHands = kSmokeStateFull;
        } else if (anyUpperEdge) {
            stHands = kSmokeStatePartial;
        }
    }

    // 3. Defuser / hip pouch submesh
    uint8_t stDefuser = kSmokeStateNone;
    if (pelvis.wallClear) {
        if (isFull(pelvis)) {
            stDefuser = kSmokeStateFull;
        } else if (isEdge(pelvis) || isEdge(chest)) {
            stDefuser = kSmokeStatePartial;
        }
    }

    // 4. Body (torso + legs) submesh — requires core torso (chest or pelvis) wall-clear so
    //    an enemy behind a solid wall never turns yellow from a stray peeking hand/foot.
    uint8_t stBody = kSmokeStateNone;
    if (chest.wallClear || pelvis.wallClear) {
        const bool anyCoreFull = isFull(chest) || isFull(pelvis);
        const bool anyOpenPoint =
            isOpen(head) || isOpen(chest) || isOpen(pelvis) ||
            isOpen(armL) || isOpen(armR)  || isOpen(kneeL)  || isOpen(kneeR);
        if (anyCoreFull && !anyOpenPoint) {
            stBody = kSmokeStateFull;
        } else if (isEdge(chest) || isEdge(pelvis) ||
                   (chest.wallClear && pelvis.wallClear && anyWallSmoke)) {
            stBody = kSmokeStatePartial;
        }
    }

    return static_cast<uint8_t>(
        (stBody    & 0x3u) |
        ((stHead   & 0x3u) << 2u) |
        ((stHands  & 0x3u) << 4u) |
        ((stDefuser & 0x3u) << 6u));
}

struct TargetSnapshot {
    uintptr_t    localPawn   = 0;
    uintptr_t    activeWep   = 0;
    Vec3         localEye    = {};
    uint32_t     targetCount = 0;
    TargetSample targets[kMaxTargets] = {};
    // All live player pawns (enemies + teammates) for native CTraceFilter foreground-player skip
    uint32_t     allPlayerCount = 0;
    uintptr_t    allPlayerPawns[kMaxTargets]   = {};
    uint32_t     allPlayerIndices[kMaxTargets] = {};
};

struct EdgeGlowTarget {
    uintptr_t entityPtr = 0;
    uint32_t  rgba      = 0;
    int32_t   glowType  = 3;
    bool      isBomb    = false;
};

struct EdgeGlowSnapshot {
    uint32_t       count = 0;
    EdgeGlowTarget items[kMaxTargets + 2] = {}; // up to 64 enemy pawns + planted/dropped C4
};

// Exact CS2 1.42.0.1 Ray_t (point ray: +0x28 == 0)
struct alignas(16) TraceRay {
    uint8_t raw[0x30] = {};
};

// Exact CS2 1.42.0.1 CTraceFilter (verified from client.dll!0x353620 & MASK_SHOT caller 0x888200)
struct alignas(8) TraceFilter {
    void*    vtable          = nullptr; // +0x00
    uint64_t traceMask       = 0;       // +0x08
    uint64_t reserved[2]     = {};      // +0x10
    uint32_t skipHandles[4]  = { 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu }; // +0x20
    uint16_t collisions[2]   = { 0, 0 }; // +0x30
    uint16_t unk34           = 0xFFFFu; // +0x34
    uint16_t unk36           = 0x0F00u; // +0x36 (byte +0x36=0x00, +0x37=0x0F)
    uint8_t  layer           = 0x03u;   // +0x38 (0x03 at 0x353640 & 0x888200)
    uint8_t  flags           = 0x4Bu;   // +0x39 (0x49 | 0x02 at 0x35363E & 0x888224)
    uint8_t  pad3A[6]        = {};      // +0x3A..+0x3F
    uint8_t  unk40           = 0u;      // +0x40 (zeroed at 0x35367A)
    uint8_t  pad41[7]        = {};      // +0x41..+0x47
};
static_assert(offsetof(TraceFilter, skipHandles) == 0x20, "TraceFilter skipHandles offset");
static_assert(offsetof(TraceFilter, collisions)  == 0x30, "TraceFilter collisions offset");
static_assert(offsetof(TraceFilter, layer)       == 0x38, "TraceFilter layer offset");
static_assert(offsetof(TraceFilter, unk40)       == 0x40, "TraceFilter unk40 offset");
static_assert(sizeof(TraceFilter)                == 0x48, "TraceFilter size must be 0x48");

// Exact CS2 1.42.0.1 CGameTrace (verified from client.dll 0x9d28c0..0x9d2bb0)
struct alignas(8) GameTrace {
    uint8_t raw[0x110] = {};

    void*     SurfacePtr() const { return *reinterpret_cast<void* const*>(raw + 0x00); }
    uintptr_t HitEntity()  const { return *reinterpret_cast<const uintptr_t*>(raw + 0x08); }
    Vec3      EndPos()     const { return *reinterpret_cast<const Vec3*>(raw + 0x84); }
    Vec3      Normal()     const { return *reinterpret_cast<const Vec3*>(raw + 0x90); }
    float     Fraction()   const { return *reinterpret_cast<const float*>(raw + 0xAC); }
    uint64_t  Contents()   const { return *reinterpret_cast<const uint64_t*>(raw + 0xB0); } // Verified client.dll!0x9d2a9c
    uint8_t   RayType()    const { return raw[0xBA]; }
    bool      AllSolid()   const { return raw[0xBB] != 0; }
};

using FnCreateInterface    = void*(__cdecl*)(const char* szName, int* pRet);
using FnFrameStageNotify   = void(__fastcall*)(void* pClient, int stage);
using FnTraceShape         = bool(__fastcall*)(void* pTraceMgr, const TraceRay* pRay, const Vec3* pStart, const Vec3* pEnd, TraceFilter* pFilter, GameTrace* pOut);
using FnGetEntityHandle    = uint32_t(__fastcall*)(void* pEntity);
using FnGetCollisionGroup  = uint16_t(__fastcall*)(void* pEntity);
using FnGetSurfaceData     = void*(__fastcall*)(void* pSurfacePtr);
using FnGetSmokeDensityLOS = float(__fastcall*)(const Vec3* pStart, const Vec3* pEnd, Vec3* pOutHitPos);

namespace detail {

    inline std::atomic<bool>     g_initialized{false};
    inline std::atomic<bool>     g_shuttingDown{false};
    inline std::atomic<int>      g_inCallbacks{0};
    inline std::atomic<bool>     g_sessionAuthorized{false};
    // When hardware stencil chams is active, visibility rays only need to detect enemies
    // 100% behind non-Z-writing translucent glass so Pass 1 is skipped and Pass 2 draws unified pOccMat.
    inline std::atomic<bool>     g_stencilFastMode{false};

    // Double-buffered target snapshot written by ESP reader, read by FrameStageNotify
    inline std::atomic<int>      g_snapActive{0};
    inline std::atomic<uint32_t> g_snapSeq{0};
    inline TargetSnapshot        g_snaps[2] = {};

    // Double-buffered synchronous CGlowProperty refresh list (eliminates 64-tick / 50ms glow flicker!)
    inline std::atomic<int>      g_edgeSnapActive{0};
    inline EdgeGlowSnapshot      g_edgeSnaps[2] = {};

    // Double-buffered bitsets written by FrameStageNotify, read lock-free by Chams/ESP:
    //   g_fullyVisBits         : enemy 100% unobstructed across all 7 hull points (skip Pass 1 completely)
    //   g_headVisBits          : enemy head unobstructed (prevents Pass 1 bleed on visible head/gasmask above cover)
    //   g_handsVisBits         : enemy chest + both shoulders unobstructed (prevents Pass 1 bleed on visible gloves/arms)
    //   g_pelvisVisBits        : enemy pelvis unobstructed (prevents Pass 1 bleed on visible hip defuser/holster)
    //   g_fullyOccBits         : ALL 7 hull points positively blocked by cover (skip Stage 2 so translucent walls don't erase Stage 1!)
    //   g_translucentCoverBits : blocking cover is glass/window/grate (Stage 1 uses HDR-boosted material to punch through frosted glass!)
    inline std::atomic<int>      g_wbBufActive{0};
    inline uint64_t              g_fullyVisBits[2][kBitsetWords]         = {};
    inline uint64_t              g_headVisBits[2][kBitsetWords]          = {};
    inline uint64_t              g_handsVisBits[2][kBitsetWords]         = {};
    inline uint64_t              g_pelvisVisBits[2][kBitsetWords]        = {};
    inline uint64_t              g_fullyOccBits[2][kBitsetWords]         = {};
    inline uint64_t              g_translucentCoverBits[2][kBitsetWords] = {};
    // Double-buffered per-entity 4-zone packed smoke states (0=None, 1=Partial, 2=Full per submesh zone)
    inline std::atomic<int>      g_smokeBufActive{0};
    inline std::atomic<bool>     g_hasAnySmokeStates{false};
    inline std::atomic<bool>     g_hasLiveSmokeInWorld{true};
    inline uint8_t               g_smokeZoneStates[2][kMaxEntityIndex]   = {};

    // Lock-free double-buffered live pre-throw grenade trajectory inputs & traced outputs (0 heap allocs)
    inline GrenadeESP::GrenadeHolderBatch    g_grenadeHolders[2]{};
    inline std::atomic<int>                  g_grenadeHoldersActive{0};
    inline GrenadeESP::GrenadePreviewSnapshot g_grenadePreviews[2]{};
    inline std::atomic<int>                  g_grenadePreviewsActive{0};

    // Resolved CS2 1.42.0.1 / 0x6B171503 client.dll pointers
    inline uintptr_t             g_clientBase          = 0;
    inline size_t                g_clientSize          = 0;
    inline uintptr_t             g_sceneSysBase        = 0;
    inline size_t                g_sceneSysSize        = 0;
    inline void**                g_ppSceneSystem       = nullptr;
    inline void**                g_ppTraceMgr          = nullptr;
    inline void*                 g_pTraceFilterVTable  = nullptr;
    inline FnTraceShape          g_fnTraceShape        = nullptr;
    inline FnGetEntityHandle     g_fnGetEntityHandle   = nullptr;
    inline FnGetCollisionGroup   g_fnGetCollisionGroup = nullptr;
    inline FnGetSurfaceData      g_fnGetSurfaceData    = nullptr;
    inline FnGetSmokeDensityLOS  g_fnGetSmokeDensityLOS = nullptr;
    inline uintptr_t*            g_ppSmokeListHead      = nullptr;
    inline uintptr_t             g_offSmokeDidEffect    = 0x1364u;
    inline uintptr_t             g_offSmokeNext         = 0x1358u;

    // Tracks live enemy CSceneAnimatableObjects whose client PVS/cull bits we relaxed, for clean restore
    struct FarVisRecord {
        uintptr_t sceneObj = 0;
        uint32_t  entIdx   = 0;
        uint8_t   origPvs  = 0; // original bit 0x08 at +0x78
        uint8_t   origNoC  = 0; // original bit 0x20 at +0x80
        uint8_t   orig9A   = 0; // original bits 0x0C at +0x9A
        bool      seen     = false;
    };
    inline constexpr size_t kMaxFarVisRecords = 128u;
    inline FarVisRecord g_farVisRecs[kMaxFarVisRecords] = {};
    inline size_t       g_farVisCount = 0;
    inline std::atomic<bool> g_farVisRestorePending{false};

    // Tracks C4 entities whose CGlowProperty was activated on game thread for clean Panic/Disable/Shutdown scrub
    inline constexpr size_t kMaxTrackedBombGlows = 4u;
    inline uintptr_t g_trackedBombGlows[kMaxTrackedBombGlows] = {};
    inline size_t    g_trackedBombGlowCount = 0;

    using FnSceneSysUpdateFlags = void(__fastcall*)(void* pSceneSystem, void* pSceneObj);

    // PAGE_READONLY SipHash-sealed Shadow VTable state for ISource2Client::FrameStageNotify
    inline void***                        g_ppClientVTable     = nullptr;
    inline void**                         g_pOrigClientVTable  = nullptr;
    inline VipShield::SealedShadowVTable  g_clientShadow{};
    inline FnFrameStageNotify             g_oFrameStageNotify  = nullptr;
    inline ULONGLONG             g_lastTraceTickMs     = 0;
    inline ULONGLONG             g_lastMainStageTickMs = 0;
    inline uint32_t              g_rrCursor            = 0;

    // Persistent working masks for bounded round-robin updates (zero frame spikes in 20p DM)
    inline uint64_t              g_workVisMask[kBitsetWords]         = {};
    inline uint64_t              g_workHeadMask[kBitsetWords]        = {};
    inline uint64_t              g_workHandsMask[kBitsetWords]       = {};
    inline uint64_t              g_workPelvisMask[kBitsetWords]      = {};
    inline uint64_t              g_workFullOccMask[kBitsetWords]     = {};
    inline uint64_t              g_workTranslucentMask[kBitsetWords] = {};
    inline uint32_t              g_activeSmokeIndices[2][kMaxTargets] = {};
    inline uint32_t              g_activeSmokeIdxCount[2]             = {};

    struct CallbackScope {
        CallbackScope()  { g_inCallbacks.fetch_add(1, std::memory_order_acq_rel); }
        ~CallbackScope() { g_inCallbacks.fetch_sub(1, std::memory_order_acq_rel); }
    };

    inline bool IsPlausiblePtr(uintptr_t addr) {
        return addr >= 0x10000ULL && addr < 0x00007FFFFFFFFFFFULL;
    }

    // Persistent TTL-cached validated readable/writable-region table (eliminates per-tick VirtualQuery syscalls on main game thread)
    struct PageRangeCache {
        static constexpr int kCap = 64;
        uintptr_t base[kCap]     = {};
        uintptr_t end[kCap]      = {};
        bool      writable[kCap] = {};
        int       count          = 0;
        ULONGLONG lastFlushMs    = 0;

        void Reset(ULONGLONG nowMs = 0) {
            count = 0;
            lastFlushMs = nowMs;
        }

        void RefreshIfStale(ULONGLONG nowMs) {
            if (lastFlushMs == 0 || (nowMs >= lastFlushMs && (nowMs - lastFlushMs) >= 500ULL)) {
                Reset(nowMs);
            }
        }

        bool QueryRegion(uintptr_t addr, size_t len, bool requireWrite) {
            if (!IsPlausiblePtr(addr) || !len) return false;
            uintptr_t needEnd = addr + len;
            if (needEnd < addr) return false;
            for (int i = 0; i < count; ++i) {
                if (addr >= base[i] && needEnd <= end[i]) {
                    return !requireWrite || writable[i];
                }
            }
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) return false;
            if (mbi.State != MEM_COMMIT) return false;
            if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
            uintptr_t rBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            uintptr_t rEnd  = rBase + mbi.RegionSize;
            if (needEnd > rEnd) return false;
            bool isWr = (mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            if (count < kCap) {
                base[count]     = rBase;
                end[count]      = rEnd;
                writable[count] = isWr;
                ++count;
            }
            return !requireWrite || isWr;
        }

        bool IsReadable(uintptr_t addr, size_t len) { return QueryRegion(addr, len, false); }
        bool IsWritable(uintptr_t addr, size_t len) { return QueryRegion(addr, len, true); }
    };

    inline PageRangeCache g_gameThreadPageCache{};

    template<typename T>
    inline bool SafeReadCached(PageRangeCache& cache, uintptr_t addr, T& out) {
        if (!cache.IsReadable(addr, sizeof(T))) return false;
        std::memcpy(&out, reinterpret_cast<const void*>(addr), sizeof(T));
        return true;
    }

    inline bool IsInClientSection(HMODULE hMod, uintptr_t addr, DWORD reqChars, DWORD forbChars) {
        if (!hMod || !addr) return false;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD s = 0; s < nt->FileHeader.NumberOfSections; ++s) {
            DWORD ch = sec[s].Characteristics;
            if ((ch & reqChars) != reqChars || (ch & forbChars) != 0) continue;
            uintptr_t start = base + sec[s].VirtualAddress;
            size_t sz = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (addr >= start && addr < start + sz) return true;
        }
        return false;
    }

    inline void* ResolveExport(HMODULE hMod, const char* name) {
        if (!hMod || !name) return nullptr;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dir.VirtualAddress || !dir.Size) return nullptr;
        const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
        const auto* names = reinterpret_cast<const uint32_t*>(base + exp->AddressOfNames);
        const auto* ords  = reinterpret_cast<const uint16_t*>(base + exp->AddressOfNameOrdinals);
        const auto* funcs = reinterpret_cast<const uint32_t*>(base + exp->AddressOfFunctions);
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            if (std::strcmp(reinterpret_cast<const char*>(base + names[i]), name) == 0) {
                uint32_t rva = funcs[ords[i]];
                if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) return nullptr;
                return reinterpret_cast<void*>(base + rva);
            }
        }
        return nullptr;
    }

    inline bool IsLiveEntityFast(PageRangeCache& cache, uintptr_t ent) {
        if (!IsPlausiblePtr(ent) || !g_clientBase || !g_clientSize) return false;
        uintptr_t vt = 0;
        if (!SafeReadCached(cache, ent, vt)) return false;
        if (vt <= g_clientBase || vt >= g_clientBase + g_clientSize) return false;
        uintptr_t idPtr = 0;
        if (!SafeReadCached(cache, ent + 0x10, idPtr) || !IsPlausiblePtr(idPtr)) return false;
        uintptr_t backPtr = 0;
        if (!SafeReadCached(cache, idPtr, backPtr) || backPtr != ent) return false;
        return true;
    }

    inline bool IsBombEntityDesignerFast(PageRangeCache& cache, uintptr_t ent, bool* outIsPlanted = nullptr) {
        if (outIsPlanted) *outIsPlanted = false;
        if (!IsLiveEntityFast(cache, ent)) return false;
        uintptr_t idPtr = 0;
        if (!SafeReadCached(cache, ent + 0x10, idPtr) || !IsPlausiblePtr(idPtr)) return false;
        uintptr_t namePtr = 0;
        if (!SafeReadCached(cache, idPtr + 0x20, namePtr) || !IsPlausiblePtr(namePtr)) return false;
        if (!cache.IsReadable(namePtr, 11u)) return false;
        char nameBuf[12] = {};
        std::memcpy(nameBuf, reinterpret_cast<const void*>(namePtr), 11u);
        auto plantedTag = ENCRYPT("planted_c4");
        if (std::memcmp(nameBuf, (const char*)plantedTag, 11u) == 0) {
            if (outIsPlanted) *outIsPlanted = true;
            return true;
        }
        auto weaponC4Tag = ENCRYPT("weapon_c4");
        if (std::memcmp(nameBuf, (const char*)weaponC4Tag, 10u) == 0) {
            return true;
        }
        return false;
    }

    inline bool IsBombEntityFast(PageRangeCache& cache, uintptr_t ent) {
        bool isPlanted = false;
        if (!IsBombEntityDesignerFast(cache, ent, &isPlanted)) return false;
        if (isPlanted) return true;
        // Dropped weapon_c4: strictly glow ONLY while unowned on the ground and not planted
        // Offsets verified on CS2 1.42.0.1 client.dll: m_hOwnerEntity=0x520, C_C4::m_bBombPlanted=0x1F9B
        uint32_t ownerHandle = 0u;
        if (!SafeReadCached(cache, ent + offsets::m_hOwnerEntity(), ownerHandle)) return false;
        if (ownerHandle != 0u && ownerHandle != 0xFFFFFFFFu) return false;
        uint8_t alreadyPlanted = 0u;
        if (SafeReadCached(cache, ent + 0x1F9Bu, alreadyPlanted) && alreadyPlanted != 0u) return false;
        return true;
    }

    inline void InitFilterForPawn(PageRangeCache& cache, TraceFilter& f, uintptr_t localPawn) {
        f = TraceFilter{};
        f.vtable    = g_pTraceFilterVTable;
        // Verified CS2 1.42.0.1 visibility mask (MASK_SHOT | blocklos | worldGeometry | physics_prop):
        // hits walls, glass windows, frosted doors, grates, blocklos barriers, and props while skipping
        // invisible clip brushes; foreground players are skipped natively via skipHandles[1]/skipHandles[3]!
        f.traceMask = kTraceMaskVisibility;
        f.layer     = 0x03u;
        f.flags     = 0x4Bu;
        f.unk40     = 0u;
        if (localPawn && g_fnGetEntityHandle && g_fnGetCollisionGroup && IsLiveEntityFast(cache, localPawn)) {
            uint32_t hLocal = g_fnGetEntityHandle(reinterpret_cast<void*>(localPawn));
            f.skipHandles[0] = hLocal;
            f.skipHandles[2] = hLocal;
            f.collisions[0]  = g_fnGetCollisionGroup(reinterpret_cast<void*>(localPawn));
        }
    }

    inline bool FindOtherPlayerPawn(
        const TargetSnapshot& snap,
        uintptr_t candidatePawn,
        uintptr_t targetPawn,
        uint32_t& outIdx
    ) {
        outIdx = 0u;
        if (!candidatePawn || candidatePawn == targetPawn) return false;
        uint32_t lim = (snap.allPlayerCount > kMaxTargets) ? kMaxTargets : snap.allPlayerCount;
        for (uint32_t i = 0; i < lim; ++i) {
            if (snap.allPlayerPawns[i] == candidatePawn) {
                outIdx = snap.allPlayerIndices[i];
                return true;
            }
        }
        return false;
    }

    inline uintptr_t FindOtherPlayerByIndex(
        const TargetSnapshot& snap,
        uint32_t candidateIdx,
        uint32_t targetIdx
    ) {
        uint32_t cIdx = candidateIdx & 0x7FFFu;
        if (cIdx == 0u || cIdx == (targetIdx & 0x7FFFu)) return 0;
        uint32_t lim = (snap.allPlayerCount > kMaxTargets) ? kMaxTargets : snap.allPlayerCount;
        for (uint32_t i = 0; i < lim; ++i) {
            if ((snap.allPlayerIndices[i] & 0x7FFFu) == cIdx) {
                return snap.allPlayerPawns[i];
            }
        }
        return 0;
    }

    // Pure helper: evaluates whether a single visibility ray result hit the target directly
    inline bool IsTraceHitDirectToTarget(
        uintptr_t hitEnt,
        float fraction,
        bool allSolid,
        uintptr_t targetPawn,
        uint32_t targetIdx,
        uint32_t hitEntOwnerHandle
    ) {
        if (allSolid || !std::isfinite(fraction)) return false;
        if (hitEnt == targetPawn && targetPawn != 0) return true;
        // Only treat high fraction as unobstructed when NO world/prop entity was hit;
        // at 40m..120m a solid wall 2..6m in front of the target yields frac >= 0.95 with hitEnt != 0!
        if (hitEnt == 0 && fraction >= 0.99f) return true;
        if (hitEnt != 0 && targetIdx != 0u && hitEntOwnerHandle != 0u && hitEntOwnerHandle != 0xFFFFFFFFu) {
            if ((hitEntOwnerHandle & 0x7FFFu) == (targetIdx & 0x7FFFu)) return true;
        }
        return false;
    }

    // Pure helper: identifies non-Z-writing translucent glass cover (windows / frosted glass doors).
    // Excludes solid wooden barriers/fences (passbullets 0x2000) and alpha-tested metal grates ('G').
    inline bool IsTranslucentCoverHit(uint64_t hitContents, uint16_t surfMaterial) {
        if ((hitContents & kContentsWindowMask) != 0ULL) return true;
        if (surfMaterial == kSurfaceMatGlass) return true;
        return false;
    }

    inline uint16_t QueryTraceSurfaceMaterial(PageRangeCache& cache, const GameTrace& tr) {
        if (!g_fnGetSurfaceData) return 0u;
        uintptr_t surfPtr = reinterpret_cast<uintptr_t>(tr.SurfacePtr());
        if (!IsPlausiblePtr(surfPtr) || !cache.IsReadable(surfPtr, 0x18u)) return 0u;
        int32_t surfIdx = -1;
        if (!SafeReadCached(cache, surfPtr + 0x10u, surfIdx) || surfIdx < 0 || surfIdx > 4096) return 0u;
        void* pSurfData = g_fnGetSurfaceData(reinterpret_cast<void*>(surfPtr));
        uintptr_t dataAddr = reinterpret_cast<uintptr_t>(pSurfData);
        if (!IsPlausiblePtr(dataAddr) || !cache.IsReadable(dataAddr, 0x20u)) return 0u;
        uint16_t mat = 0u;
        SafeReadCached(cache, dataAddr + kOffSurfaceDataMaterial, mat);
        return mat;
    }

    // Fast single-ray direct visibility test (verified kTraceMaskVisibility = 0x3C704B,
    // with native CTraceFilter skipHandles[1] retry whenever a foreground player blocks the ray!)
    inline bool IsPointDirectlyVisible(
        PageRangeCache& cache,
        const TargetSnapshot& snap,
        void* pTraceMgr,
        const TraceFilter& baseFilter,
        const Vec3& eye,
        uintptr_t targetPawn,
        uint32_t targetIdx,
        const Vec3& pt,
        bool* outHitTranslucent = nullptr
    ) {
        if (!std::isfinite(pt.x) || !std::isfinite(pt.y) || !std::isfinite(pt.z)) return false;
        float dx = pt.x - eye.x;
        float dy = pt.y - eye.y;
        float dz = pt.z - eye.z;
        float distSq = dx * dx + dy * dy + dz * dz;
        if (!std::isfinite(distSq) || distSq < 16.0f) return true;

        TraceFilter filter = baseFilter;
        Vec3 curStart = eye;
        uintptr_t lastSkippedPawn = 0;

        for (int hop = 0; hop < 3; ++hop) {
            TraceRay ray{};
            GameTrace tr{};
            g_fnTraceShape(pTraceMgr, &ray, &curStart, &pt, &filter, &tr);

            if (tr.AllSolid()) return false;
            uintptr_t hitEnt = tr.HitEntity();
            float frac = tr.Fraction();
            if (hitEnt == targetPawn && targetPawn != 0) return true;
            // Never bypass a solid wall/prop hit based on raw fraction (at 80m..120m, 5% == 4..6m of real cover!)
            if (hitEnt == 0 && std::isfinite(frac) && frac >= 0.99f) return true;

            // Check if hitEnt is target's held weapon/wearable OR another player (enemy/teammate) in front
            uintptr_t blockingPlayerPawn = 0;
            uint32_t  blockingIdx = 0u;
            if (FindOtherPlayerPawn(snap, hitEnt, targetPawn, blockingIdx)) {
                blockingPlayerPawn = hitEnt;
            } else if (hitEnt != 0 && IsLiveEntityFast(cache, hitEnt)) {
                uint32_t hitOwnerHandle = 0xFFFFFFFFu;
                if (SafeReadCached(cache, hitEnt + kOffOwnerEntity, hitOwnerHandle) &&
                    hitOwnerHandle != 0u && hitOwnerHandle != 0xFFFFFFFFu) {
                    if (IsTraceHitDirectToTarget(hitEnt, frac, false, targetPawn, targetIdx, hitOwnerHandle)) {
                        return true;
                    }
                    blockingPlayerPawn = FindOtherPlayerByIndex(snap, hitOwnerHandle, targetIdx);
                }
            }

            if (!blockingPlayerPawn || blockingPlayerPawn == lastSkippedPawn) {
                if (outHitTranslucent && !(*outHitTranslucent)) {
                    uint16_t surfMat = QueryTraceSurfaceMaterial(cache, tr);
                    if (IsTranslucentCoverHit(tr.Contents(), surfMat)) {
                        *outHitTranslucent = true;
                    }
                }
                return false; // Hit real cover (wall/building/crate/prop/door/glass)
            }

            // Natively skip the foreground player + their owned weapons on the next hop (zero AllSolid!)
            lastSkippedPawn = blockingPlayerPawn;
            if (g_fnGetEntityHandle && g_fnGetCollisionGroup && IsLiveEntityFast(cache, blockingPlayerPawn)) {
                if (filter.skipHandles[1] != 0xFFFFFFFFu) {
                    // Already skipped an earlier foreground player: advance start to this hit so the first player stays behind us
                    curStart = tr.EndPos();
                }
                uint32_t hBlock = g_fnGetEntityHandle(reinterpret_cast<void*>(blockingPlayerPawn));
                filter.skipHandles[1] = hBlock;
                filter.skipHandles[3] = hBlock;
                filter.collisions[1]  = g_fnGetCollisionGroup(reinterpret_cast<void*>(blockingPlayerPawn));
            } else {
                // Offline/test fallback: step forward past blocking point
                Vec3 endP = tr.EndPos();
                float invLen = 1.0f / std::sqrt(distSq);
                curStart = { endP.x + dx * invLen * 40.0f, endP.y + dy * invLen * 40.0f, endP.z + dz * invLen * 40.0f };
                float rx = pt.x - curStart.x, ry = pt.y - curStart.y, rz = pt.z - curStart.z;
                if (rx * dx + ry * dy + rz * dz <= 0.0f) return true;
            }
        }
        return false;
    }

    struct TargetVisibilityZones {
        bool fullVis          = false;
        bool headVis          = false;
        bool handsVis         = false;
        bool pelvisVis        = false;
        bool fullOcc          = false; // ALL 7 hull points positively confirmed occluded
        bool translucentCover = false; // Blocking cover hit glass/window/grate
    };

    // Ultra-fast visibility evaluation:
    //   - When stencilFastMode is ON (normal path with hardware stencil):
    //     tests chest FIRST (1 ray -> exits immediately if visible), then head + pelvis;
    //     if none of the 3 core rays hit real glass, exits at 3 rays (solid cover handled by GPU stencil!).
    //     Only traces all 7 hull points when all 3 core rays are blocked AND glass was hit.
    //   - When stencilFastMode is OFF (fallback): full 3..7 ray zone evaluation.
    inline TargetVisibilityZones EvaluateTargetVisibilityZones(
        PageRangeCache& cache,
        const TargetSnapshot& snap,
        void* pTraceMgr,
        const TraceFilter& filter,
        const Vec3& eye,
        const TargetSample& t,
        bool stencilFastMode = false
    ) {
        TargetVisibilityZones z{};
        if (t.hullCount < 4u || t.hullCount > kHullPointCount) return z;

        int blockedRays     = 0;
        int translucentRays = 0;
        auto checkPt = [&](const Vec3& pt) -> bool {
            bool hitGlass = false;
            bool vis = IsPointDirectlyVisible(cache, snap, pTraceMgr, filter, eye, t.pawnPtr, t.pawnIdx, pt, &hitGlass);
            if (!vis) {
                ++blockedRays;
                if (hitGlass) ++translucentRays;
            }
            return vis;
        };

        if (stencilFastMode) {
            if (checkPt(t.hullPts[kHullChest])) {
                return z; // 1 ray: visible chest -> never fullOcc behind glass
            }
            if (checkPt(t.hullPts[kHullHead]) || checkPt(t.hullPts[kHullPelvis])) {
                return z; // 2..3 rays: peeking head/pelvis -> never fullOcc
            }
            if (translucentRays == 0) {
                return z; // 3 rays: solid opaque cover -> GPU hardware stencil handles 100% of pixels
            }
            if (t.hullCount == kHullPointCount) {
                if (!checkPt(t.hullPts[kHullArmL]) &&
                    !checkPt(t.hullPts[kHullArmR]) &&
                    !checkPt(t.hullPts[kHullKneeL]) &&
                    !checkPt(t.hullPts[kHullKneeR])) {
                    z.fullOcc = true;
                    z.translucentCover = (blockedRays > 0 && translucentRays * 2 >= blockedRays);
                }
            }
            return z;
        }

        z.headVis   = checkPt(t.hullPts[kHullHead]);
        z.pelvisVis = checkPt(t.hullPts[kHullPelvis]);

        bool chestVis = checkPt(t.hullPts[kHullChest]);
        if (!chestVis) {
            if (z.headVis || z.pelvisVis) {
                return z;
            }
            if (t.hullCount == kHullPointCount) {
                if (!checkPt(t.hullPts[kHullArmL]) &&
                    !checkPt(t.hullPts[kHullArmR]) &&
                    !checkPt(t.hullPts[kHullKneeL]) &&
                    !checkPt(t.hullPts[kHullKneeR])) {
                    z.fullOcc = true;
                    z.translucentCover = (blockedRays > 0 && translucentRays * 2 >= blockedRays);
                }
            }
            return z;
        }

        if (t.hullCount >= 5u) {
            bool armLVis = checkPt(t.hullPts[kHullArmL]);
            if (armLVis) {
                bool armRVis = checkPt(t.hullPts[kHullArmR]);
                z.handsVis = armRVis;
            }
        }

        if (t.hullCount == kHullPointCount && z.headVis && z.pelvisVis && z.handsVis) {
            bool kneeLVis = checkPt(t.hullPts[kHullKneeL]);
            if (kneeLVis) {
                z.fullVis = checkPt(t.hullPts[kHullKneeR]);
            }
        }
        return z;
    }

    inline void PublishMasks(
        const uint64_t (&visBits)[kBitsetWords],
        const uint64_t (&headBits)[kBitsetWords],
        const uint64_t (&handsBits)[kBitsetWords],
        const uint64_t (&pelvisBits)[kBitsetWords],
        const uint64_t (&fullOccBits)[kBitsetWords],
        const uint64_t (&translucentBits)[kBitsetWords]
    ) {
        int next = 1 - g_wbBufActive.load(std::memory_order_relaxed);
        std::memcpy(g_fullyVisBits[next],         visBits,         sizeof(g_fullyVisBits[next]));
        std::memcpy(g_headVisBits[next],          headBits,        sizeof(g_headVisBits[next]));
        std::memcpy(g_handsVisBits[next],         handsBits,       sizeof(g_handsVisBits[next]));
        std::memcpy(g_pelvisVisBits[next],        pelvisBits,      sizeof(g_pelvisVisBits[next]));
        std::memcpy(g_fullyOccBits[next],         fullOccBits,     sizeof(g_fullyOccBits[next]));
        std::memcpy(g_translucentCoverBits[next], translucentBits, sizeof(g_translucentCoverBits[next]));
        g_wbBufActive.store(next, std::memory_order_release);
    }

    inline void PublishSmokeZoneStates(const uint32_t* entIndices, const uint8_t* states, uint32_t count) {
        int next = 1 - g_smokeBufActive.load(std::memory_order_relaxed);
        // Zero ONLY the inactive `next` buffer's previously written entries (100% data-race-free, O(active))
        uint32_t prevCount = g_activeSmokeIdxCount[next];
        for (uint32_t i = 0; i < prevCount; ++i) {
            uint32_t e = g_activeSmokeIndices[next][i];
            if (e < kMaxEntityIndex) g_smokeZoneStates[next][e] = 0u;
        }
        uint32_t written = 0u;
        if (entIndices && states) {
            for (uint32_t i = 0; i < count && written < kMaxTargets; ++i) {
                uint32_t e = entIndices[i] & 0x7FFFu;
                uint8_t  s = states[i];
                if (e > 0u && e < kMaxEntityIndex && s != 0u) {
                    g_smokeZoneStates[next][e] = s;
                    g_activeSmokeIndices[next][written++] = e;
                }
            }
        }
        g_activeSmokeIdxCount[next] = written;
        g_smokeBufActive.store(next, std::memory_order_release);
        g_hasAnySmokeStates.store(written > 0u, std::memory_order_release);
    }

    inline void ClearSmokeZoneStates() {
        if (!g_hasAnySmokeStates.load(std::memory_order_acquire) &&
            g_activeSmokeIdxCount[0] == 0u && g_activeSmokeIdxCount[1] == 0u) {
            return;
        }
        // Publish empty state atomically without mutating the currently active reader buffer
        PublishSmokeZoneStates(nullptr, nullptr, 0u);
    }

    inline void ClearMask() {
        std::memset(g_workVisMask,         0, sizeof(g_workVisMask));
        std::memset(g_workHeadMask,        0, sizeof(g_workHeadMask));
        std::memset(g_workHandsMask,       0, sizeof(g_workHandsMask));
        std::memset(g_workPelvisMask,      0, sizeof(g_workPelvisMask));
        std::memset(g_workFullOccMask,     0, sizeof(g_workFullOccMask));
        std::memset(g_workTranslucentMask, 0, sizeof(g_workTranslucentMask));
        g_rrCursor = 0;
        g_gameThreadPageCache.Reset(0);
        ClearSmokeZoneStates();
        PublishMasks(g_workVisMask, g_workHeadMask, g_workHandsMask, g_workPelvisMask,
                     g_workFullOccMask, g_workTranslucentMask);
    }

    // Validates CS2's live active smoke linked list (*g_ppSmokeListHead) before calling GetSmokeDensityLOS.
    // Returns true ONLY when every node is live/readable AND at least one smoke has detonated (m_bDidSmokeEffect != 0).
    inline bool HasActiveBloomedSmoke(PageRangeCache& pageCache) {
        if (!g_fnGetSmokeDensityLOS || !g_ppSmokeListHead) return false;
        uintptr_t node = 0;
        if (!SafeReadCached(pageCache, reinterpret_cast<uintptr_t>(g_ppSmokeListHead), node) || node == 0u) {
            return false;
        }
        bool anyBloomed = false;
        for (uint32_t step = 0; step < kMaxSmokeListNodes && node != 0u; ++step) {
            if (!IsLiveEntityFast(pageCache, node)) return false;
            uint8_t didEffect = 0u;
            if (!SafeReadCached(pageCache, node + g_offSmokeDidEffect, didEffect)) return false;
            if (didEffect != 0u) anyBloomed = true;
            uintptr_t nextNode = 0u;
            if (!SafeReadCached(pageCache, node + g_offSmokeNext, nextNode)) return false;
            if (nextNode == node) return false;
            node = nextNode;
        }
        return anyBloomed;
    }

    // Reads frame-interpolated local eye position directly on the main game thread (0ms lag, no 64-tick stepping).
    inline Vec3 ReadLiveLocalEye(PageRangeCache& pageCache, uintptr_t localPawn, const Vec3& fallbackEye) {
        if (!localPawn) return fallbackEye;
        Vec3 origin = {};
        bool gotOrigin = false;
        uintptr_t pNode = 0;
        if (SafeReadCached(pageCache, localPawn + offsets::m_pGameSceneNode(), pNode) && IsPlausiblePtr(pNode)) {
            Vec3 absOrg = {};
            if (SafeReadCached(pageCache, pNode + offsets::m_vecAbsOrigin(), absOrg) &&
                std::isfinite(absOrg.x) && std::isfinite(absOrg.y) && std::isfinite(absOrg.z) &&
                (std::fabs(absOrg.x) + std::fabs(absOrg.y) + std::fabs(absOrg.z) > 1.0f)) {
                origin = absOrg;
                gotOrigin = true;
            }
        }
        if (!gotOrigin) {
            Vec3 oldOrg = {};
            if (SafeReadCached(pageCache, localPawn + offsets::m_vOldOrigin(), oldOrg) &&
                std::isfinite(oldOrg.x) && std::isfinite(oldOrg.y) && std::isfinite(oldOrg.z) &&
                (std::fabs(oldOrg.x) + std::fabs(oldOrg.y) + std::fabs(oldOrg.z) > 1.0f)) {
                origin = oldOrg;
                gotOrigin = true;
            }
        }
        if (!gotOrigin) return fallbackEye;

        Vec3 viewOff = {};
        float vx = 0.0f, vy = 0.0f, vz = 64.0f;
        if (SafeReadCached(pageCache, localPawn + kOffViewOffset, viewOff)) {
            if (std::isfinite(viewOff.x) && std::fabs(viewOff.x) < 32.0f) vx = viewOff.x;
            if (std::isfinite(viewOff.y) && std::fabs(viewOff.y) < 32.0f) vy = viewOff.y;
            if (std::isfinite(viewOff.z) && viewOff.z >= -5.0f && viewOff.z <= 85.0f) vz = viewOff.z;
        }
        return { origin.x + vx, origin.y + vy, origin.z + vz };
    }

    // Reads frame-interpolated enemy 7-point bone hull directly on the main game thread (matches current GPU frame 1:1).
    inline void ReadLiveTargetHull(PageRangeCache& pageCache, const TargetSample& t, Vec3 (&outPts)[kHullPointCount]) {
        for (size_t k = 0; k < kHullPointCount; ++k) outPts[k] = t.hullPts[k];
        uintptr_t pNode = 0;
        if (!SafeReadCached(pageCache, t.pawnPtr + offsets::m_pGameSceneNode(), pNode) || !IsPlausiblePtr(pNode)) {
            return;
        }
        Vec3 pos = {};
        if (!SafeReadCached(pageCache, pNode + offsets::m_vecAbsOrigin(), pos) ||
            !std::isfinite(pos.x) || !std::isfinite(pos.y) || !std::isfinite(pos.z) ||
            (std::fabs(pos.x) + std::fabs(pos.y) + std::fabs(pos.z) <= 1.0f)) {
            if (!SafeReadCached(pageCache, t.pawnPtr + offsets::m_vOldOrigin(), pos) ||
                !std::isfinite(pos.x) || !std::isfinite(pos.y) || !std::isfinite(pos.z) ||
                (std::fabs(pos.x) + std::fabs(pos.y) + std::fabs(pos.z) <= 1.0f)) {
                return;
            }
        }

        uintptr_t boneArr = 0;
        bool hasBoneArr =
            SafeReadCached(pageCache, pNode + offsets::m_modelState() + offsets::m_boneArray(), boneArr) &&
            IsPlausiblePtr(boneArr) &&
            pageCache.IsReadable(boneArr, static_cast<size_t>(bones::LEG_LOWER_R + 1) * 32u);

        auto pickBone = [&](int boneIdx, float fbDx, float fbDz) -> Vec3 {
            if (hasBoneArr) {
                Vec3 b = {};
                std::memcpy(&b, reinterpret_cast<const uint8_t*>(boneArr) + static_cast<size_t>(boneIdx) * 32u, sizeof(Vec3));
                if (std::isfinite(b.x) && std::isfinite(b.y) && std::isfinite(b.z)) {
                    float rx = b.x - pos.x;
                    float ry = b.y - pos.y;
                    float rz = b.z - pos.z;
                    if (rz >= 4.0f && rz <= 86.0f && (rx * rx + ry * ry) <= 2025.0f) {
                        return b;
                    }
                }
            }
            return { pos.x + fbDx, pos.y, pos.z + fbDz };
        };

        outPts[kHullHead]   = pickBone(bones::HEAD,         0.0f, 64.0f);
        outPts[kHullChest]  = pickBone(bones::SPINE_1,      0.0f, 46.0f);
        outPts[kHullPelvis] = pickBone(bones::PELVIS,       0.0f, 34.0f);
        outPts[kHullArmL]   = pickBone(bones::ARM_UPPER_L, -11.0f, 52.0f);
        outPts[kHullArmR]   = pickBone(bones::ARM_UPPER_R,  11.0f, 52.0f);
        outPts[kHullKneeL]  = pickBone(bones::LEG_LOWER_L,  -6.0f, 18.0f);
        outPts[kHullKneeR]  = pickBone(bones::LEG_LOWER_R,   6.0f, 18.0f);
    }

    inline float QueryNativeSmokeDensitySafe(const Vec3& eye, const Vec3& pt) {
        if (!g_fnGetSmokeDensityLOS) return 0.0f;
        if (!std::isfinite(eye.x) || !std::isfinite(eye.y) || !std::isfinite(eye.z) ||
            !std::isfinite(pt.x)  || !std::isfinite(pt.y)  || !std::isfinite(pt.z)) {
            return 0.0f;
        }
        float d = g_fnGetSmokeDensityLOS(&eye, &pt, nullptr);
        if (!std::isfinite(d) || d <= 0.0f) return 0.0f;
        return (d > 1.0f) ? 1.0f : d;
    }

    inline void EvaluateAllTargetsOnGameThread(ULONGLONG nowMs) {
        const bool fastMode  = g_stencilFastMode.load(std::memory_order_acquire);
        const bool wantSmoke = g_Config.visuals.chams_smoke;
        // When the 3-layer GPU hardware stencil + post-smoke pipeline is active (fastMode),
        // ALL 3 visual states (behind wall / in smoke / open air) are resolved 100% per-pixel on the GPU
        // with 0ms latency -> ZERO CPU TraceShape / GetSmokeDensityLOS overhead needed!
        if (fastMode) {
            if (g_hasAnySmokeStates.load(std::memory_order_acquire) || g_rrCursor != 0u) {
                ClearMask();
            }
            return;
        }
        if (!g_Config.visuals.wallhack ||
            (!g_Config.visuals.chams_occluded && !wantSmoke) ||
            !g_sessionAuthorized.load(std::memory_order_acquire) ||
            VipShield::PanicGuard::IsPanicActive() ||
            (Aegis::GetTamperReasons() != Aegis::TR_NONE)) {
            ClearMask();
            return;
        }

        if (!g_ppTraceMgr || !g_fnTraceShape || !g_pTraceFilterVTable) return;

        // Lock-free snapshot read BEFORE touching page cache
        int idx = g_snapActive.load(std::memory_order_acquire);
        const TargetSnapshot& snap = g_snaps[idx];
        if (snap.targetCount == 0u || !snap.localPawn) {
            ClearMask();
            return;
        }

        PageRangeCache& pageCache = g_gameThreadPageCache;
        pageCache.RefreshIfStale(nowMs);

        // Fast-mode zero-overhead path: if no bloomed smoke exists on the map, return in ~2ns!
        const bool hasActiveSmoke = wantSmoke && HasActiveBloomedSmoke(pageCache);
        if (fastMode && !hasActiveSmoke) {
            ClearSmokeZoneStates();
            return;
        }

        uintptr_t traceMgrAddr = 0;
        if (!SafeReadCached(pageCache, reinterpret_cast<uintptr_t>(g_ppTraceMgr), traceMgrAddr) || !IsPlausiblePtr(traceMgrAddr)) {
            ClearMask();
            return;
        }
        void* pTraceMgr = reinterpret_cast<void*>(traceMgrAddr);

        if (!IsLiveEntityFast(pageCache, snap.localPawn)) {
            ClearMask();
            return;
        }

        // Read live frame-interpolated eye position directly on game thread (zero 8ms reader lag!)
        const Vec3 liveEye = ReadLiveLocalEye(pageCache, snap.localPawn, snap.localEye);

        // Build TraceFilter ONCE per frame
        TraceFilter sharedFilter{};
        InitFilterForPawn(pageCache, sharedFilter, snap.localPawn);

        uint32_t lim = (snap.targetCount > kMaxTargets) ? kMaxTargets : snap.targetCount;

        if (fastMode) {
            // Post-smoke pipeline active + at least 1 bloomed smoke on map:
            // Evaluate EVERY live enemy synchronously on THIS exact render frame (0ms lag)!
            // Voxel GetSmokeDensityLOS (~0.3us) runs FIRST so open-air/far enemies cost ZERO TraceShape rays.
            uint32_t outIdx[kMaxTargets]    = {};
            uint8_t  outStates[kMaxTargets] = {};
            uint32_t outCount               = 0u;
            uint32_t tracedEnemies          = 0u;
            constexpr uint32_t kMaxSmokeTraceEnemiesPerFrame = 12u;

            for (uint32_t i = 0; i < lim; ++i) {
                const TargetSample& t = snap.targets[i];
                uint32_t entIdx = t.pawnIdx & 0x7FFFu;
                if (entIdx == 0u || entIdx >= kMaxEntityIndex) continue;
                if (!IsLiveEntityFast(pageCache, t.pawnPtr)) continue;

                Vec3 pts[kHullPointCount];
                ReadLiveTargetHull(pageCache, t, pts);

                HullSmokeSample samples[kHullPointCount] = {};
                bool anySmokeOnEnemy = false;
                for (size_t k = 0; k < kHullPointCount; ++k) {
                    float d = QueryNativeSmokeDensitySafe(liveEye, pts[k]);
                    samples[k].density = d;
                    if (d >= kSmokeEdgeThreshold) anySmokeOnEnemy = true;
                }

                if (!anySmokeOnEnemy) {
                    continue; // Not touching any CS2 voxel smoke -> 0 TraceShape rays, instant GPU Z-test!
                }

                if (tracedEnemies >= kMaxSmokeTraceEnemiesPerFrame) {
                    continue;
                }
                ++tracedEnemies;

                // Verify solid-wall clearance ONLY for enemies actually touching CS2 voxel smoke
                for (size_t k = 0; k < 5u; ++k) { // head, chest, pelvis, armL, armR
                    samples[k].wallClear = IsPointDirectlyVisible(
                        pageCache, snap, pTraceMgr, sharedFilter, liveEye, t.pawnPtr, entIdx, pts[k], nullptr);
                }
                // Trace knees only when open of full smoke (one-way smoke legs check) or touching smoke while core clear
                for (size_t k = kHullKneeL; k <= kHullKneeR; ++k) {
                    if (samples[k].density < kSmokeFullThreshold) {
                        samples[k].wallClear = IsPointDirectlyVisible(
                            pageCache, snap, pTraceMgr, sharedFilter, liveEye, t.pawnPtr, entIdx, pts[k], nullptr);
                    }
                }

                uint8_t packed = ComputeSmokeZoneStates(samples);
                if (packed != 0u && outCount < kMaxTargets) {
                    outIdx[outCount]    = entIdx;
                    outStates[outCount] = packed;
                    ++outCount;
                }
            }

            PublishSmokeZoneStates(outIdx, outStates, outCount);
            return;
        }

        // Fallback path (only when post-smoke pipeline hook is inactive)
        uint64_t liveMask[kBitsetWords] = {};
        for (uint32_t i = 0; i < lim; ++i) {
            uint32_t eIdx = snap.targets[i].pawnIdx & 0x7FFFu;
            if (eIdx > 0u && eIdx < kMaxEntityIndex) {
                liveMask[eIdx >> 6] |= (1ULL << (eIdx & 63u));
            }
        }
        for (size_t w = 0; w < kBitsetWords; ++w) {
            uint64_t m = liveMask[w];
            g_workVisMask[w]         &= m;
            g_workHeadMask[w]        &= m;
            g_workHandsMask[w]       &= m;
            g_workPelvisMask[w]      &= m;
            g_workFullOccMask[w]     &= m;
            g_workTranslucentMask[w] &= m;
        }

        constexpr uint32_t kMaxPerTick = 5u;
        uint32_t batchCount = (lim <= kMaxPerTick) ? lim : kMaxPerTick;
        uint32_t startIdx   = (lim <= kMaxPerTick) ? 0u : (g_rrCursor % lim);
        g_rrCursor = (startIdx + batchCount) % lim;

        uint32_t outIdx[kMaxTargets]    = {};
        uint8_t  outStates[kMaxTargets] = {};
        uint32_t outCount               = 0u;

        for (uint32_t n = 0; n < batchCount; ++n) {
            uint32_t i = (startIdx + n) % lim;
            const TargetSample& t = snap.targets[i];
            uint32_t entIdx = t.pawnIdx & 0x7FFFu;
            if (entIdx == 0u || entIdx >= kMaxEntityIndex) continue;
            if (!IsLiveEntityFast(pageCache, t.pawnPtr)) continue;

            const size_t   word = entIdx >> 6;
            const uint64_t bit  = 1ULL << (entIdx & 63u);

            g_workVisMask[word]         &= ~bit;
            g_workHeadMask[word]        &= ~bit;
            g_workHandsMask[word]       &= ~bit;
            g_workPelvisMask[word]      &= ~bit;
            g_workFullOccMask[word]     &= ~bit;
            g_workTranslucentMask[word] &= ~bit;

            TargetSample liveSample = t;
            ReadLiveTargetHull(pageCache, t, liveSample.hullPts);
            liveSample.hullCount = kHullPointCount;

            TargetVisibilityZones zones = EvaluateTargetVisibilityZones(
                pageCache, snap, pTraceMgr, sharedFilter, liveEye, liveSample, false);
            if (zones.headVis)          g_workHeadMask[word]        |= bit;
            if (zones.handsVis)         g_workHandsMask[word]       |= bit;
            if (zones.pelvisVis)        g_workPelvisMask[word]      |= bit;
            if (zones.fullOcc)          g_workFullOccMask[word]     |= bit;
            if (zones.translucentCover) g_workTranslucentMask[word] |= bit;
            if (zones.fullVis) {
                g_workVisMask[word]    |= bit;
                g_workHeadMask[word]   |= bit;
                g_workHandsMask[word]  |= bit;
                g_workPelvisMask[word] |= bit;
            }

            if (hasActiveSmoke && !zones.fullOcc) {
                HullSmokeSample samples[kHullPointCount] = {};
                samples[kHullHead].wallClear   = zones.headVis;
                samples[kHullPelvis].wallClear = zones.pelvisVis;
                samples[kHullChest].wallClear  = zones.handsVis || zones.fullVis;
                samples[kHullArmL].wallClear   = zones.handsVis;
                samples[kHullArmR].wallClear   = zones.handsVis;
                samples[kHullKneeL].wallClear  = zones.fullVis;
                samples[kHullKneeR].wallClear  = zones.fullVis;
                for (size_t k = 0; k < kHullPointCount; ++k) {
                    samples[k].density = QueryNativeSmokeDensitySafe(liveEye, liveSample.hullPts[k]);
                }
                uint8_t packed = ComputeSmokeZoneStates(samples);
                if (packed != 0u && outCount < kMaxTargets) {
                    outIdx[outCount]    = entIdx;
                    outStates[outCount] = packed;
                    ++outCount;
                }
            }
        }

        if (hasActiveSmoke) {
            PublishSmokeZoneStates(outIdx, outStates, outCount);
        } else {
            ClearSmokeZoneStates();
        }
        PublishMasks(g_workVisMask, g_workHeadMask, g_workHandsMask, g_workPelvisMask,
                     g_workFullOccMask, g_workTranslucentMask);
    }

    inline void ScrubSingleBombGlow(PageRangeCache& pageCache, uintptr_t entPtr) {
        if (!IsBombEntityDesignerFast(pageCache, entPtr)) return;
        const uintptr_t offGlow  = offsets::m_Glow();
        const uintptr_t offColor = offsets::m_glowColor();
        const uintptr_t offType  = offsets::m_iGlowType();
        const uintptr_t offOn    = offsets::m_bGlowing();
        if (!offGlow || !offColor || !offType || !offOn ||
            offColor + sizeof(uint32_t) > 0x58u ||
            offType + sizeof(int32_t) > 0x58u ||
            offOn + sizeof(uint8_t) > 0x58u) {
            return;
        }

        uintptr_t glowBase = entPtr + offGlow;
        uintptr_t glowVt = 0;
        if (!SafeReadCached(pageCache, glowBase, glowVt)) return;
        if (glowVt <= g_clientBase || glowVt >= g_clientBase + g_clientSize) return;
        if (!pageCache.IsWritable(glowBase, 0x58u)) return;
        if (!WriteGuard::AllowGameWrite(glowBase, 0x58u, true)) return;

        auto* pColor = reinterpret_cast<uint32_t*>(glowBase + offColor);
        auto* pType  = reinterpret_cast<int32_t*>(glowBase + offType);
        auto* pOn    = reinterpret_cast<uint8_t*>(glowBase + offOn);
        if (*pOn    != 0u) *pOn    = 0u;
        if (*pType  != 0)  *pType  = 0;
        if (*pColor != 0u) *pColor = 0u;
    }

    inline void ScrubAllTrackedBombGlows(PageRangeCache& pageCache) {
        for (size_t i = 0; i < g_trackedBombGlowCount; ++i) {
            ScrubSingleBombGlow(pageCache, g_trackedBombGlows[i]);
        }
        SecureZeroMemory(g_trackedBombGlows, sizeof(g_trackedBombGlows));
        g_trackedBombGlowCount = 0;
    }

    // Synchronous main-thread CGlowProperty refresh right after CS2's FrameStageNotify
    // Uses persistent TTL page cache (zero per-frame VirtualQuery syscalls!)
    inline void RefreshEdgeGlowOnGameThread(ULONGLONG nowMs) {
        PageRangeCache& pageCache = g_gameThreadPageCache;
        pageCache.RefreshIfStale(nowMs);

        const bool allowBombGlow =
            g_Config.visuals.bomb_esp &&
            g_sessionAuthorized.load(std::memory_order_acquire) &&
            WriteGuard::AreWritesAllowed() &&
            EngineStateGate::IsFullyInMatchCached() &&
            !VipShield::PanicGuard::IsPanicActive() &&
            (Aegis::GetTamperReasons() == Aegis::TR_NONE) &&
            !g_farVisRestorePending.load(std::memory_order_acquire);

        if (!allowBombGlow) {
            if (g_trackedBombGlowCount > 0) ScrubAllTrackedBombGlows(pageCache);
            return;
        }

        int eIdx = g_edgeSnapActive.load(std::memory_order_acquire);
        const EdgeGlowSnapshot& snap = g_edgeSnaps[eIdx];
        if (snap.count == 0u) {
            if (g_trackedBombGlowCount > 0) ScrubAllTrackedBombGlows(pageCache);
            return;
        }

        bool seen[kMaxTrackedBombGlows] = {};
        uint32_t lim = (snap.count > (kMaxTargets + 2u)) ? (kMaxTargets + 2u) : snap.count;
        const uintptr_t offGlow  = offsets::m_Glow();
        const uintptr_t offColor = offsets::m_glowColor();
        const uintptr_t offType  = offsets::m_iGlowType();
        const uintptr_t offOn    = offsets::m_bGlowing();
        if (!offGlow || !offColor || !offType || !offOn ||
            offColor + sizeof(uint32_t) > 0x58u ||
            offType + sizeof(int32_t) > 0x58u ||
            offOn + sizeof(uint8_t) > 0x58u) {
            return;
        }

        for (uint32_t i = 0; i < lim; ++i) {
            const EdgeGlowTarget& item = snap.items[i];
            if (!item.isBomb) continue;
            if (!IsBombEntityFast(pageCache, item.entityPtr)) continue;

            uintptr_t glowBase = item.entityPtr + offGlow;
            uintptr_t glowVt = 0;
            if (!SafeReadCached(pageCache, glowBase, glowVt)) continue;
            if (glowVt <= g_clientBase || glowVt >= g_clientBase + g_clientSize) continue;
            if (!pageCache.IsWritable(glowBase, 0x58u)) continue;

            auto* pColor = reinterpret_cast<uint32_t*>(glowBase + offColor);
            auto* pType  = reinterpret_cast<int32_t*>(glowBase + offType);
            auto* pOn    = reinterpret_cast<uint8_t*>(glowBase + offOn);
            const bool needsWrite = (*pColor != item.rgba) || (*pType != item.glowType) || (*pOn != 1u);
            if (needsWrite) {
                if (!WriteGuard::AllowGameWrite(glowBase, 0x58u, false)) continue;
                if (*pColor != item.rgba)     *pColor = item.rgba;
                if (*pType  != item.glowType) *pType  = item.glowType;
                if (*pOn    != 1u)            *pOn    = 1u;
            }

            bool tracked = false;
            for (size_t t = 0; t < g_trackedBombGlowCount; ++t) {
                if (g_trackedBombGlows[t] == item.entityPtr) {
                    seen[t] = true;
                    tracked = true;
                    break;
                }
            }
            if (!tracked && g_trackedBombGlowCount < kMaxTrackedBombGlows) {
                g_trackedBombGlows[g_trackedBombGlowCount] = item.entityPtr;
                seen[g_trackedBombGlowCount] = true;
                ++g_trackedBombGlowCount;
            }
        }

        size_t w = 0;
        for (size_t t = 0; t < g_trackedBombGlowCount; ++t) {
            if (seen[t]) {
                g_trackedBombGlows[w++] = g_trackedBombGlows[t];
            } else {
                ScrubSingleBombGlow(pageCache, g_trackedBombGlows[t]);
            }
        }
        g_trackedBombGlowCount = w;
    }

    inline bool ShouldRunTraceOnStage(int stage) {
        return stage == kStageRenderStartMain || stage == kStageRenderStart;
    }

    inline void NotifySceneSystemFlagsChanged(PageRangeCache& cache, uintptr_t pSceneObj) {
        if (!g_ppSceneSystem || !g_sceneSysBase || !g_sceneSysSize) return;
        uintptr_t pSceneSys = 0;
        if (!SafeReadCached(cache, reinterpret_cast<uintptr_t>(g_ppSceneSystem), pSceneSys) || !IsPlausiblePtr(pSceneSys)) return;
        uintptr_t vt = 0;
        if (!SafeReadCached(cache, pSceneSys, vt) || vt < g_sceneSysBase || vt >= g_sceneSysBase + g_sceneSysSize) return;
        uintptr_t fnAddr = 0;
        if (!SafeReadCached(cache, vt + kSceneSysUpdateFlagsOff, fnAddr) ||
            fnAddr < g_sceneSysBase || fnAddr >= g_sceneSysBase + g_sceneSysSize) return;
        reinterpret_cast<FnSceneSysUpdateFlags>(fnAddr)(reinterpret_cast<void*>(pSceneSys), reinterpret_cast<void*>(pSceneObj));
    }

    inline bool IsValidEnemySceneObj(PageRangeCache& cache, uintptr_t pSceneObj, uint32_t expectedEntIdx) {
        if (!IsPlausiblePtr(pSceneObj) || !cache.IsWritable(pSceneObj, 0xD0u)) return false;
        uint32_t hOwner = *reinterpret_cast<const uint32_t*>(pSceneObj + kOffSceneObjOwnerC0);
        if (hOwner == 0u || hOwner == 0xFFFFFFFFu || (hOwner & 0x7FFFu) != (expectedEntIdx & 0x7FFFu)) return false;
        uint64_t typeFlags = *reinterpret_cast<const uint64_t*>(pSceneObj + kOffSceneObjTypeFlags80);
        return (typeFlags & kSceneObjTypeCharacters) != 0ULL;
    }

    inline void RestoreFarVisRecord(PageRangeCache& cache, const FarVisRecord& rec) {
        if (!rec.sceneObj || !IsValidEnemySceneObj(cache, rec.sceneObj, rec.entIdx)) return;
        auto* pFlags78 = reinterpret_cast<uint64_t*>(rec.sceneObj + kOffSceneObjFlags78);
        auto* pFlags80 = reinterpret_cast<uint64_t*>(rec.sceneObj + kOffSceneObjTypeFlags80);
        auto* pByte9A  = reinterpret_cast<uint8_t*>(rec.sceneObj + kOffSceneObjSizeCull9A);
        if (rec.origPvs) *pFlags78 |= kSceneObjFlagUsePvs;
        *pByte9A = static_cast<uint8_t>((*pByte9A & ~0x0Cu) | (rec.orig9A & 0x0Cu));
        uint64_t cur80 = *pFlags80;
        uint64_t want80 = rec.origNoC ? (cur80 | kSceneObjTypeNoCull) : (cur80 & ~kSceneObjTypeNoCull);
        if (want80 != cur80) {
            *pFlags80 = want80;
            NotifySceneSystemFlagsChanged(cache, rec.sceneObj);
        }
    }

    inline void RestoreAllFarVisibility(PageRangeCache& cache) {
        for (size_t i = 0; i < g_farVisCount; ++i) {
            RestoreFarVisRecord(cache, g_farVisRecs[i]);
        }
        g_farVisCount = 0;
        g_farVisRestorePending.store(false, std::memory_order_release);
    }

    // Synchronous main-thread far-range PVS / Software-Occluder / Screen-Size cull bypass ONLY on live enemies.
    // Leaves all world geometry PVS-culled (0% FPS impact); cleanly restores flags on death/disable/shutdown.
    inline void RefreshFarVisibilityOnGameThread(ULONGLONG nowMs) {
        PageRangeCache& cache = g_gameThreadPageCache;
        cache.RefreshIfStale(nowMs);

        const bool wantFarVis =
            g_Config.visuals.wallhack &&
            (g_Config.visuals.chams_occluded || g_Config.visuals.chams_visible || g_Config.visuals.chams_smoke) &&
            g_sessionAuthorized.load(std::memory_order_acquire) &&
            !VipShield::PanicGuard::IsPanicActive() &&
            (Aegis::GetTamperReasons() == Aegis::TR_NONE) &&
            !g_farVisRestorePending.load(std::memory_order_acquire);

        if (!wantFarVis) {
            if (g_farVisCount > 0) RestoreAllFarVisibility(cache);
            return;
        }

        int sIdx = g_snapActive.load(std::memory_order_acquire);
        const TargetSnapshot& snap = g_snaps[sIdx];
        if (snap.targetCount == 0u) {
            if (g_farVisCount > 0) RestoreAllFarVisibility(cache);
            return;
        }

        for (size_t r = 0; r < g_farVisCount; ++r) g_farVisRecs[r].seen = false;

        const uintptr_t offNode = offsets::m_pGameSceneNode();
        uint32_t lim = (snap.targetCount > kMaxTargets) ? kMaxTargets : snap.targetCount;
        for (uint32_t i = 0; i < lim; ++i) {
            const TargetSample& t = snap.targets[i];
            uint32_t entIdx = t.pawnIdx & 0x7FFFu;
            if (entIdx == 0u || entIdx >= kMaxEntityIndex) continue;
            if (!IsLiveEntityFast(cache, t.pawnPtr)) continue;

            uintptr_t pNode = 0;
            if (!SafeReadCached(cache, t.pawnPtr + offNode, pNode) || !IsPlausiblePtr(pNode)) continue;

            int32_t objCount = 0;
            uintptr_t arrPtr = 0;
            if (!SafeReadCached(cache, pNode + kOffSceneNodeObjCount, objCount) || objCount <= 0 || objCount > 16) continue;
            if (!SafeReadCached(cache, pNode + kOffSceneNodeObjArr, arrPtr) || !IsPlausiblePtr(arrPtr)) continue;
            if (!cache.IsReadable(arrPtr, static_cast<size_t>(objCount) * sizeof(uintptr_t))) continue;

            for (int32_t k = 0; k < objCount; ++k) {
                uintptr_t wrapper = 0;
                if (!SafeReadCached(cache, arrPtr + static_cast<size_t>(k) * sizeof(uintptr_t), wrapper) || !IsPlausiblePtr(wrapper)) continue;
                uintptr_t pSceneObj = 0;
                if (!SafeReadCached(cache, wrapper + kOffSceneWrapperObjPtr, pSceneObj)) continue;
                if (!IsValidEnemySceneObj(cache, pSceneObj, entIdx)) continue;

                // Find or insert tracking record
                size_t slot = g_farVisCount;
                for (size_t r = 0; r < g_farVisCount; ++r) {
                    if (g_farVisRecs[r].sceneObj == pSceneObj) {
                        slot = r;
                        g_farVisRecs[r].entIdx = entIdx;
                        g_farVisRecs[r].seen = true;
                        break;
                    }
                }
                auto* pFlags78 = reinterpret_cast<uint64_t*>(pSceneObj + kOffSceneObjFlags78);
                auto* pFlags80 = reinterpret_cast<uint64_t*>(pSceneObj + kOffSceneObjTypeFlags80);
                auto* pByte9A  = reinterpret_cast<uint8_t*>(pSceneObj + kOffSceneObjSizeCull9A);

                if (slot == g_farVisCount && g_farVisCount < kMaxFarVisRecords) {
                    FarVisRecord& nr = g_farVisRecs[g_farVisCount++];
                    nr.sceneObj = pSceneObj;
                    nr.entIdx   = entIdx;
                    nr.origPvs  = ((*pFlags78 & kSceneObjFlagUsePvs) != 0ULL) ? 1u : 0u;
                    nr.origNoC  = ((*pFlags80 & kSceneObjTypeNoCull) != 0ULL) ? 1u : 0u;
                    nr.orig9A   = static_cast<uint8_t>(*pByte9A & 0x0Cu);
                    nr.seen     = true;
                }

                // 1. Clear client PVS bit (exact CS2 client.dll!0x180c9a266)
                if ((*pFlags78 & kSceneObjFlagUsePvs) != 0ULL) {
                    *pFlags78 &= ~kSceneObjFlagUsePvs;
                }
                // 2. Boost screen-size cull multiplier to 4.0x (scenesystem.dll!0x1800f0acb)
                if ((*pByte9A & 0x0Cu) != 0x0Cu) {
                    *pByte9A |= 0x0Cu;
                }
                // 3. Set NO_CULL bit 0x20 + sync CSceneWorld flat array (skips PVS + Fog + Software Occluder!)
                if ((*pFlags80 & kSceneObjTypeNoCull) == 0ULL) {
                    *pFlags80 |= kSceneObjTypeNoCull;
                    NotifySceneSystemFlagsChanged(cache, pSceneObj);
                }
                // 4. Directly re-assert NO_CULL (0x20) on this enemy's own CSceneWorld bounds entry every frame
                //    (O(1) per enemy, < 3 us total; prevents CS2 from re-culling moving enemies behind walls/doors!)
                uintptr_t boundsEntry = 0;
                if (SafeReadCached(cache, pSceneObj + 0x20u, boundsEntry) &&
                    IsPlausiblePtr(boundsEntry) && cache.IsWritable(boundsEntry, 0x30u)) {
                    if (*reinterpret_cast<const uintptr_t*>(boundsEntry + 0x28u) == pSceneObj) {
                        auto* pEntryFlags = reinterpret_cast<uint64_t*>(boundsEntry + 0x20u);
                        if ((*pEntryFlags & kSceneObjTypeNoCull) == 0ULL) {
                            *pEntryFlags |= kSceneObjTypeNoCull;
                        }
                    }
                }
            }
        }

        // Prune and restore any scene objects that left the live enemy set
        size_t w = 0;
        for (size_t r = 0; r < g_farVisCount; ++r) {
            if (g_farVisRecs[r].seen) {
                if (w != r) g_farVisRecs[w] = g_farVisRecs[r];
                ++w;
            } else {
                RestoreFarVisRecord(cache, g_farVisRecs[r]);
            }
        }
        g_farVisCount = w;
    }

    inline void __fastcall hkFrameStageNotify(void* pClient, int stage) {
        CallbackScope scope;
        FnFrameStageNotify orig = g_oFrameStageNotify;
        if (orig) {
            orig(pClient, stage);
        }
        if (g_shuttingDown.load(std::memory_order_acquire)) {
            if (g_farVisCount > 0 || g_trackedBombGlowCount > 0) {
                g_gameThreadPageCache.RefreshIfStale(GetTickCount64());
                if (g_farVisCount > 0) RestoreAllFarVisibility(g_gameThreadPageCache);
                if (g_trackedBombGlowCount > 0) ScrubAllTrackedBombGlows(g_gameThreadPageCache);
            }
            return;
        }
        if (!ShouldRunTraceOnStage(stage)) return;

        ULONGLONG now = GetTickCount64();
        static ULONGLONG s_lastEdgeGlowRefreshMs = 0ULL;
        if (g_farVisRestorePending.load(std::memory_order_acquire) ||
            s_lastEdgeGlowRefreshMs == 0ULL || now < s_lastEdgeGlowRefreshMs ||
            (now - s_lastEdgeGlowRefreshMs) >= 50ULL) {
            s_lastEdgeGlowRefreshMs = now;
            RefreshEdgeGlowOnGameThread(now);
        }
        // Keep O(<= 10 enemies) far-range PVS/occluder bypass active on EVERY main render frame (< 5 us, 0% FPS impact)
        if (stage == kStageRenderStartMain || g_farVisRestorePending.load(std::memory_order_acquire)) {
            RefreshFarVisibilityOnGameThread(now);
        }

        bool ranHeavyTraceThisFrame = false;

        // Synchronous per-frame Self-Only CS2 TraceShape grenade throw-preview (rate-limited + delta-cached to eliminate 300Hz spikes)
        // Runs ONLY on kStageRenderStartMain and ONLY when local player holds a grenade (0 traces otherwise!).
        if (stage == kStageRenderStartMain) {
            // 1-pointer check on CS2's live smoke list: lets Chams skip the entire WriteSmokeDepth GPU pass
            // whenever zero smokes are popped on the map (+40-80 FPS boost, 0ms wake-up when a smoke pops!)
            if (g_ppSmokeListHead) {
                uintptr_t smokeHead = 0;
                if (SafeReadCached(g_gameThreadPageCache, reinterpret_cast<uintptr_t>(g_ppSmokeListHead), smokeHead)) {
                    g_hasLiveSmokeInWorld.store(smokeHead != 0u, std::memory_order_relaxed);
                } else {
                    g_hasLiveSmokeInWorld.store(true, std::memory_order_relaxed);
                }
            } else {
                g_hasLiveSmokeInWorld.store(true, std::memory_order_relaxed);
            }
            const int hIdx = g_grenadeHoldersActive.load(std::memory_order_acquire);
            const GrenadeESP::GrenadeHolderBatch& holders = g_grenadeHolders[hIdx];
            const int curPrev  = g_grenadePreviewsActive.load(std::memory_order_relaxed);
            const int nextPrev = 1 - curPrev;
            GrenadeESP::GrenadePreviewSnapshot& outSnap = g_grenadePreviews[nextPrev];

            static ULONGLONG                s_lastGrenTraceMs  = 0ULL;
            static GrenadeESP::GrenadeType  s_lastGrenType     = GrenadeESP::GrenadeType::None;
            static GrenadeESP::Vec3         s_lastGrenEye{};
            static Vec3                     s_lastGrenAng{};
            static Vec3                     s_lastGrenVel{};
            static float                    s_lastGrenStr      = -1.0f;
            static bool                     s_lastGrenPin      = false;
            static bool                     s_lastGrenValid    = false;

            const bool wantGrenPreview =
                g_Config.visuals.grenade_esp &&
                g_sessionAuthorized.load(std::memory_order_acquire) &&
                !VipShield::PanicGuard::IsPanicActive() &&
                (Aegis::GetTamperReasons() == Aegis::TR_NONE) &&
                holders.count > 0u && holders.items[0].active &&
                holders.items[0].type != GrenadeESP::GrenadeType::None &&
                holders.items[0].pawnPtr != 0 &&
                g_ppTraceMgr && g_fnTraceShape && g_pTraceFilterVTable;

            bool publishNewPreview = true;
            outSnap.count = 0u;

            if (!wantGrenPreview) {
                s_lastGrenValid = false;
                if (g_grenadePreviews[curPrev].count == 0u) {
                    publishNewPreview = false;
                }
            } else {
                g_gameThreadPageCache.RefreshIfStale(now);
                void* pTraceMgr = nullptr;
                const auto& h = holders.items[0];
                uintptr_t eyeAngOff = offsets::v_angle() ? offsets::v_angle() : offsets::m_angEyeAngles();
                uintptr_t originOff = offsets::m_vOldOrigin();
                if (eyeAngOff && originOff &&
                    SafeReadCached(g_gameThreadPageCache, reinterpret_cast<uintptr_t>(g_ppTraceMgr), pTraceMgr) &&
                    IsPlausiblePtr(reinterpret_cast<uintptr_t>(pTraceMgr)) &&
                    IsLiveEntityFast(g_gameThreadPageCache, h.pawnPtr)) {
                    Vec3 pawnOrigin{}, viewOff{}, eyeAng{}, pVel{};
                    if (SafeReadCached(g_gameThreadPageCache, h.pawnPtr + originOff, pawnOrigin) &&
                        SafeReadCached(g_gameThreadPageCache, h.pawnPtr + eyeAngOff, eyeAng) &&
                        std::isfinite(pawnOrigin.x) && std::isfinite(pawnOrigin.y) && std::isfinite(pawnOrigin.z) &&
                        std::isfinite(eyeAng.x) && std::isfinite(eyeAng.y)) {
                        SafeReadCached(g_gameThreadPageCache, h.pawnPtr + kOffViewOffset, viewOff);
                        float vz = (std::isfinite(viewOff.z) && viewOff.z >= 15.0f && viewOff.z <= 85.0f) ? viewOff.z : 64.0f;
                        float vx = (std::isfinite(viewOff.x) && std::fabs(viewOff.x) < 32.0f) ? viewOff.x : 0.0f;
                        float vy = (std::isfinite(viewOff.y) && std::fabs(viewOff.y) < 32.0f) ? viewOff.y : 0.0f;

                        if (uintptr_t velOff = offsets::m_vecAbsVelocity()) {
                            SafeReadCached(g_gameThreadPageCache, h.pawnPtr + velOff, pVel);
                            if (!std::isfinite(pVel.x) || !std::isfinite(pVel.y) || !std::isfinite(pVel.z)) pVel = {};
                        }

                        bool pinPulled = false;
                        float throwStr = 1.0f;
                        if (h.weaponPtr && IsPlausiblePtr(h.weaponPtr)) {
                            if (uintptr_t pinOff = offsets::m_bPinPulled()) {
                                SafeReadCached(g_gameThreadPageCache, h.weaponPtr + pinOff, pinPulled);
                            }
                            if (uintptr_t strOff = offsets::m_flThrowStrength()) {
                                float rawStr = 1.0f;
                                if (SafeReadCached(g_gameThreadPageCache, h.weaponPtr + strOff, rawStr) &&
                                    std::isfinite(rawStr) && rawStr >= 0.0f && rawStr <= 1.0f) {
                                    throwStr = (pinPulled || rawStr > 0.01f) ? rawStr : 1.0f;
                                }
                            }
                        }

                        GrenadeESP::Vec3 eyePos{ pawnOrigin.x + vx, pawnOrigin.y + vy, pawnOrigin.z + vz };
                        const bool stateAlmostSame =
                            s_lastGrenValid &&
                            s_lastGrenType == h.type &&
                            s_lastGrenPin == pinPulled &&
                            std::fabs(throwStr - s_lastGrenStr) < 0.005f &&
                            std::fabs(eyePos.x - s_lastGrenEye.x) < 0.25f &&
                            std::fabs(eyePos.y - s_lastGrenEye.y) < 0.25f &&
                            std::fabs(eyePos.z - s_lastGrenEye.z) < 0.25f &&
                            std::fabs(eyeAng.x - s_lastGrenAng.x) < 0.05f &&
                            std::fabs(eyeAng.y - s_lastGrenAng.y) < 0.05f &&
                            std::fabs(pVel.x - s_lastGrenVel.x) < 1.0f &&
                            std::fabs(pVel.y - s_lastGrenVel.y) < 1.0f &&
                            std::fabs(pVel.z - s_lastGrenVel.z) < 1.0f;
                        const ULONGLONG elapsedMs = (now >= s_lastGrenTraceMs) ? (now - s_lastGrenTraceMs) : 999ULL;
                        if (s_lastGrenValid && ((stateAlmostSame && elapsedMs < 40ULL) || elapsedMs < 8ULL)) {
                            publishNewPreview = false; // Reuse cached trajectory (0 TraceShape calls)
                        } else {
                            GrenadeESP::Vec3 srcPos{}, fwd{}, startVel{};
                            if (GrenadeESP::ComputeCS2ThrowLaunch(
                                    eyePos, eyeAng.x, eyeAng.y, { pVel.x, pVel.y, pVel.z }, throwStr,
                                    srcPos, fwd, startVel)) {
                                ranHeavyTraceThisFrame = true;
                                s_lastGrenTraceMs = now;
                                s_lastGrenType    = h.type;
                                s_lastGrenEye     = eyePos;
                                s_lastGrenAng     = eyeAng;
                                s_lastGrenVel     = pVel;
                                s_lastGrenStr     = throwStr;
                                s_lastGrenPin     = pinPulled;

                                const TraceRay ray{};
                                TraceFilter baseFilter{};
                                baseFilter.vtable    = g_pTraceFilterVTable;
                                baseFilter.traceMask = kTraceMaskGrenade;
                                if (g_fnGetEntityHandle) {
                                    uint32_t hSkip = g_fnGetEntityHandle(reinterpret_cast<void*>(h.pawnPtr));
                                    baseFilter.skipHandles[0] = hSkip;
                                    baseFilter.skipHandles[2] = hSkip;
                                }

                                auto traceWorld = [&](const GrenadeESP::Vec3& from, const GrenadeESP::Vec3& to,
                                                      float& outFrac, GrenadeESP::Vec3& outEnd, GrenadeESP::Vec3& outNorm) -> bool {
                                    Vec3 a{ from.x, from.y, from.z };
                                    Vec3 b{ to.x, to.y, to.z };
                                    TraceFilter f = baseFilter;
                                    GameTrace tr{};
                                    g_fnTraceShape(pTraceMgr, &ray, &a, &b, &f, &tr);
                                    float frac = tr.Fraction();
                                    if (!std::isfinite(frac) || frac >= 0.999f) {
                                        outFrac = 1.0f;
                                        outEnd  = to;
                                        outNorm = { 0.0f, 0.0f, 1.0f };
                                        return false;
                                    }
                                    outFrac = std::clamp(frac, 0.0f, 1.0f);
                                    Vec3 ep = tr.EndPos();
                                    Vec3 nm = tr.Normal();
                                    outEnd  = { ep.x, ep.y, ep.z };
                                    outNorm = { nm.x, nm.y, nm.z };
                                    return true;
                                };

                                // Exact CS2 ThrowGrenade launch clip: trace src -> src + fwd*22, back off 6u (prevents wall-phasing!)
                                GrenadeESP::Vec3 launchProbe{
                                    srcPos.x + fwd.x * 22.0f,
                                    srcPos.y + fwd.y * 22.0f,
                                    srcPos.z + fwd.z * 22.0f
                                };
                                float lFrac = 1.0f;
                                GrenadeESP::Vec3 lEnd = launchProbe;
                                GrenadeESP::Vec3 lNorm{ 0.0f, 0.0f, 1.0f };
                                traceWorld(srcPos, launchProbe, lFrac, lEnd, lNorm);
                                GrenadeESP::Vec3 startPos{
                                    lEnd.x - fwd.x * 6.0f,
                                    lEnd.y - fwd.y * 6.0f,
                                    lEnd.z - fwd.z * 6.0f
                                };

                                GrenadeESP::GrenadePreviewEntry& dst = outSnap.items[0];
                                dst = GrenadeESP::GrenadePreviewEntry{};
                                dst.type      = h.type;
                                dst.active    = true;
                                dst.pinPulled = pinPulled;

                                GrenadeESP::SimulateCS2GrenadeWithTrace(
                                    startPos, startVel, h.type, traceWorld,
                                    dst.points, dst.pointCount,
                                    dst.bounces, dst.bounceNormals, dst.bounceCount,
                                    dst.landingPos, dst.landingNormal);

                                if (dst.pointCount >= 2u) {
                                    outSnap.count = 1u;
                                    s_lastGrenValid = true;
                                } else {
                                    s_lastGrenValid = false;
                                }
                            }
                        }
                    }
                }
            }
            if (publishNewPreview) {
                g_grenadePreviewsActive.store(nextPrev, std::memory_order_release);
            }
        }

        if (stage == kStageRenderStartMain) {
            g_lastMainStageTickMs = now;
        } else if (g_lastMainStageTickMs != 0ULL && now >= g_lastMainStageTickMs && (now - g_lastMainStageTickMs) < 16ULL) {
            return; // Already evaluated on main render stage this frame
        }

        // Normal 3-layer GPU stencil pipeline (fastMode) needs zero CPU traces;
        // fallback path keeps a light 15ms throttle.
        if (g_stencilFastMode.load(std::memory_order_acquire)) {
            if (g_hasAnySmokeStates.load(std::memory_order_acquire) || g_rrCursor != 0u) {
                ClearMask();
            }
            return;
        }
        if (now >= g_lastTraceTickMs && (now - g_lastTraceTickMs) < 15ULL) {
            return;
        }
        g_lastTraceTickMs = now;
        EvaluateAllTargetsOnGameThread(now);
    }

} // namespace detail

// ============================================================================
// Public API
// ============================================================================

inline void SetSessionAuthorized(bool ok) {
    detail::g_sessionAuthorized.store(ok, std::memory_order_release);
}

inline void SetStencilFastMode(bool active) {
    detail::g_stencilFastMode.store(active, std::memory_order_release);
}

inline void PublishTargets(const TargetSnapshot& snap) {
    int next = 1 - detail::g_snapActive.load(std::memory_order_relaxed);
    detail::g_snaps[next] = snap;
    detail::g_snapActive.store(next, std::memory_order_release);
    detail::g_snapSeq.fetch_add(1u, std::memory_order_relaxed);
}

inline void ClearTargets() {
    TargetSnapshot empty{};
    PublishTargets(empty);
    detail::ClearMask();
}

inline void PublishEdgeGlowTargets(const EdgeGlowSnapshot& snap) {
    int next = 1 - detail::g_edgeSnapActive.load(std::memory_order_relaxed);
    detail::g_edgeSnaps[next] = snap;
    detail::g_edgeSnapActive.store(next, std::memory_order_release);
}

inline void ClearEdgeGlowTargets() {
    EdgeGlowSnapshot empty{};
    PublishEdgeGlowTargets(empty);
}

inline bool HasLiveSmokeInWorld() {
    return detail::g_hasLiveSmokeInWorld.load(std::memory_order_relaxed);
}

inline void PublishGrenadeHolders(const GrenadeESP::GrenadeHolderBatch& batch) {
    int next = 1 - detail::g_grenadeHoldersActive.load(std::memory_order_relaxed);
    detail::g_grenadeHolders[next] = batch;
    detail::g_grenadeHoldersActive.store(next, std::memory_order_release);
}

inline void CopyGrenadePreviews(GrenadeESP::GrenadePreviewSnapshot& out) {
    int active = detail::g_grenadePreviewsActive.load(std::memory_order_acquire);
    out = detail::g_grenadePreviews[active];
}

inline void ClearGrenadePreviews() {
    GrenadeESP::GrenadeHolderBatch empty{};
    PublishGrenadeHolders(empty);
    int next = 1 - detail::g_grenadePreviewsActive.load(std::memory_order_relaxed);
    detail::g_grenadePreviews[next].count = 0u;
    detail::g_grenadePreviewsActive.store(next, std::memory_order_release);
}

inline bool IsEntityWallbangable(uint32_t) {
    return false;
}

inline bool IsEntityFullyVisible(uint32_t entIdx) {
    if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
    int buf = detail::g_wbBufActive.load(std::memory_order_acquire);
    return ((detail::g_fullyVisBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
}

inline bool IsEntityHeadVisible(uint32_t entIdx) {
    if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
    int buf = detail::g_wbBufActive.load(std::memory_order_acquire);
    return ((detail::g_headVisBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
}

inline bool IsEntityHandsVisible(uint32_t entIdx) {
    if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
    int buf = detail::g_wbBufActive.load(std::memory_order_acquire);
    return ((detail::g_handsVisBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
}

inline bool IsEntityPelvisVisible(uint32_t entIdx) {
    if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
    int buf = detail::g_wbBufActive.load(std::memory_order_acquire);
    return ((detail::g_pelvisVisBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
}

inline bool IsEntityFullyOccluded(uint32_t entIdx) {
    if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
    int buf = detail::g_wbBufActive.load(std::memory_order_acquire);
    return ((detail::g_fullyOccBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
}

inline bool IsEntityBehindTranslucent(uint32_t entIdx) {
    if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
    int buf = detail::g_wbBufActive.load(std::memory_order_acquire);
    return ((detail::g_translucentCoverBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
}

inline bool HasAnySmokeStates() {
    return detail::g_hasAnySmokeStates.load(std::memory_order_acquire);
}

inline uint8_t GetEntitySmokeZoneStates(uint32_t entIdx) {
    if (entIdx == 0u || entIdx >= kMaxEntityIndex) return 0u;
    if (!detail::g_hasAnySmokeStates.load(std::memory_order_acquire)) return 0u;
    int buf = detail::g_smokeBufActive.load(std::memory_order_acquire);
    return detail::g_smokeZoneStates[buf][entIdx];
}

inline bool IsReady() {
    return detail::g_initialized.load(std::memory_order_acquire) &&
           !detail::g_shuttingDown.load(std::memory_order_acquire) &&
           detail::g_fnTraceShape != nullptr &&
           detail::g_oFrameStageNotify != nullptr;
}

inline bool Init() {
    if (detail::g_initialized.load(std::memory_order_acquire)) return true;
    detail::g_shuttingDown.store(false, std::memory_order_release);

    auto clientName = ENCRYPT("client.dll");
    HMODULE hClient = PatternScanner::FindModulePEB(clientName);
    if (!hClient) return false;

    uintptr_t base = reinterpret_cast<uintptr_t>(hClient);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    size_t imgSize = nt->OptionalHeader.SizeOfImage;
    if (imgSize < 0x10000u) return false;

    // 1. Dynamically resolve TraceShape, g_pGameTraceManager, CTraceFilter vtable, and helpers
    uintptr_t pTraceShape = PatternScanner::FindPattern(
        clientName, ENCRYPT("48 89 54 24 10 48 89 4C 24 08 55 53 56 57 41 54 41 56 41 57 48 8D AC 24 ? ? ? ? B8 ? ? ? ?"));
    uintptr_t pGetEntHandle = PatternScanner::FindPattern(
        clientName, ENCRYPT("48 85 C9 74 32 48 8B 49 10 48 85 C9 74 29 44 8B 41 10 BA FF 7F 00 00 8B 49 30"));
    uintptr_t pGetCollGroup = PatternScanner::FindPattern(
        clientName, ENCRYPT("40 53 48 83 EC 20 48 8B D9 48 85 C9 74 23 66 90 48 8B 03 48 8B CB FF 90 18 02"));
    uintptr_t pTraceMgrSite = PatternScanner::FindPattern(
        clientName, ENCRYPT("48 8B 0D ? ? ? ? 4C 8D 4B 0C 4C 8B C3 48 8D 55 50 0F 10 00 0F 11 45 50"));
    uintptr_t pFilterVtSite = PatternScanner::FindPattern(
        clientName, ENCRYPT("48 8D 05 ? ? ? ? C7 44 24 5C FF FF FF FF 48 89 44 24 30 C7 44 24 62 00 00 FF FF"));
    // Optional 1-match CS2 1.42.0.1 GetSurfaceData (RVA 0x9E2EC0) for Glass ('Y') / Grate ('G') detection
    uintptr_t pGetSurfData = PatternScanner::FindPattern(
        clientName, ENCRYPT("48 63 41 10 48 8B 0D ? ? ? ? 48 C1 E0 05 48 03 41 28 C3"));

    // Optional 1-match CS2 client.dll (0x6B171503) SmokeVolume::GetSmokeDensityLOS (RVA 0x007CCBF0)
    // Dynamically resolves g_ppSmokeListHead (+0x3F), m_bDidSmokeEffect (+0xD3), and m_pNextSmoke (+0x268).
    uintptr_t pSmokeLosFn = PatternScanner::FindPattern(
        clientName,
        ENCRYPT("48 8B C4 55 53 56 41 55 41 57 48 8D 68 ? 48 81 EC ? ? ? ? "
                "0F 29 78 ? 0F 57 FF 44 0F 29 48 ? 49 8B F0 4C 8B EA 4C 8B F9 "
                "4D 85 C0 74 10 F2 0F 10 02 F2 41 0F 11 00 8B 42 08 41 89 40 08 48 8B 1D ? ? ? ?"));
    uintptr_t ppSmokeList      = 0;
    uintptr_t offSmokeDidEff   = 0x1364u;
    uintptr_t offSmokeNext     = 0x1358u;
    if (pSmokeLosFn) {
        uintptr_t candHead = PatternScanner::ResolveRIP(pSmokeLosFn + 0x3Fu, 3, 7);
        if (candHead > base && candHead < base + imgSize) {
            ppSmokeList = candHead;
            const auto* code = reinterpret_cast<const uint8_t*>(pSmokeLosFn);
            if (code[0xD3] == 0x44u && code[0xD4] == 0x38u && code[0xD5] == 0xA3u) {
                int32_t disp = 0;
                std::memcpy(&disp, code + 0xD6, sizeof(disp));
                if (disp >= 0x100 && disp <= 0x4000) offSmokeDidEff = static_cast<uintptr_t>(disp);
            }
            if (code[0x268] == 0x48u && code[0x269] == 0x8Bu && code[0x26A] == 0x83u) {
                int32_t disp = 0;
                std::memcpy(&disp, code + 0x26B, sizeof(disp));
                if (disp >= 0x100 && disp <= 0x4000) offSmokeNext = static_cast<uintptr_t>(disp);
            }
        } else {
            pSmokeLosFn = 0;
        }
    }

    // Optional 1-match CS2 1.42.0.1 g_pSceneSystem (client.dll!0x0C9A5D1 -> RVA 0x02796C50) for far-range NO_CULL sync
    uintptr_t pSceneSysSite = PatternScanner::FindPattern(
        clientName, ENCRYPT("48 BA 00 00 00 00 00 00 02 00 48 0B CA 48 39 0B 74 16 48 89 0B 48 8B D6 48 8B 0D ? ? ? ?"));
    uintptr_t ppSceneSys = 0;
    if (pSceneSysSite) {
        uintptr_t cand = PatternScanner::ResolveRIP(pSceneSysSite + 23u, 3, 7);
        if (cand > base && cand < base + imgSize) ppSceneSys = cand;
    }
    uintptr_t sceneBase = 0;
    size_t    sceneSize = 0;
    if (HMODULE hScene = PatternScanner::FindModulePEB(ENCRYPT("scenesystem.dll"))) {
        uintptr_t sb = reinterpret_cast<uintptr_t>(hScene);
        const auto* sdos = reinterpret_cast<const IMAGE_DOS_HEADER*>(sb);
        if (sdos->e_magic == IMAGE_DOS_SIGNATURE) {
            const auto* snt = reinterpret_cast<const IMAGE_NT_HEADERS*>(sb + sdos->e_lfanew);
            if (snt->Signature == IMAGE_NT_SIGNATURE && snt->OptionalHeader.SizeOfImage >= 0x10000u) {
                sceneBase = sb;
                sceneSize = snt->OptionalHeader.SizeOfImage;
            }
        }
    }

    if (!pTraceShape || !pGetEntHandle || !pGetCollGroup || !pTraceMgrSite || !pFilterVtSite) {
        return false;
    }

    uintptr_t ppTraceMgr = PatternScanner::ResolveRIP(pTraceMgrSite, 3, 7);
    uintptr_t pFilterVt  = PatternScanner::ResolveRIP(pFilterVtSite, 3, 7);
    if (ppTraceMgr <= base || ppTraceMgr >= base + imgSize) return false;
    if (pFilterVt  <= base || pFilterVt  >= base + imgSize) return false;

    // 2. Locate ISource2Client ("Source2Client002") via client.dll!CreateInterface
    auto fnCreateIface = reinterpret_cast<FnCreateInterface>(
        detail::ResolveExport(hClient, ENCRYPT("CreateInterface")));
    if (!fnCreateIface) return false;

    void* pClientIface = fnCreateIface(ENCRYPT("Source2Client002"), nullptr);
    if (!detail::IsPlausiblePtr(reinterpret_cast<uintptr_t>(pClientIface))) return false;

    void*** ppClientVt = reinterpret_cast<void***>(pClientIface);
    void**  pOrigVt    = *ppClientVt;
    if (!detail::IsInClientSection(hClient, reinterpret_cast<uintptr_t>(pOrigVt),
                                   IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_DISCARDABLE)) {
        return false;
    }

    // Count valid executable VTable slots dynamically (212 slots on CS2 1.42.0.1; must cover slot 36)
    size_t slotCount = 0;
    while (slotCount < 512 &&
           detail::IsInClientSection(hClient, reinterpret_cast<uintptr_t>(pOrigVt[slotCount]),
                                     IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
        ++slotCount;
    }
    if (slotCount <= kFrameStageNotifyIdx) return false;

    // 3. Allocate PAGE_READONLY SipHash-sealed shadow VTable preserving [-1] RTTI CompleteObjectLocator
    if (!detail::g_clientShadow.Create(pOrigVt, slotCount, kFrameStageNotifyIdx,
                                       reinterpret_cast<void*>(&detail::hkFrameStageNotify))) {
        return false;
    }
    void** pShadowVt = detail::g_clientShadow.vtable;

    // 4. Publish resolved pointers BEFORE swapping VTable
    detail::g_clientBase          = base;
    detail::g_clientSize          = imgSize;
    detail::g_sceneSysBase        = sceneBase;
    detail::g_sceneSysSize        = sceneSize;
    detail::g_ppSceneSystem       = reinterpret_cast<void**>(ppSceneSys);
    detail::g_ppTraceMgr          = reinterpret_cast<void**>(ppTraceMgr);
    detail::g_pTraceFilterVTable  = reinterpret_cast<void*>(pFilterVt);
    detail::g_fnTraceShape        = reinterpret_cast<FnTraceShape>(pTraceShape);
    detail::g_fnGetEntityHandle   = reinterpret_cast<FnGetEntityHandle>(pGetEntHandle);
    detail::g_fnGetCollisionGroup = reinterpret_cast<FnGetCollisionGroup>(pGetCollGroup);
    detail::g_fnGetSurfaceData     = reinterpret_cast<FnGetSurfaceData>(pGetSurfData);
    detail::g_fnGetSmokeDensityLOS = reinterpret_cast<FnGetSmokeDensityLOS>(pSmokeLosFn);
    detail::g_ppSmokeListHead      = reinterpret_cast<uintptr_t*>(ppSmokeList);
    detail::g_offSmokeDidEffect    = offSmokeDidEff;
    detail::g_offSmokeNext         = offSmokeNext;
    detail::g_ppClientVTable       = ppClientVt;
    detail::g_pOrigClientVTable   = pOrigVt;
    detail::g_oFrameStageNotify   = reinterpret_cast<FnFrameStageNotify>(pOrigVt[kFrameStageNotifyIdx]);

    InterlockedExchangePointer(reinterpret_cast<void* volatile*>(ppClientVt), pShadowVt);
    detail::g_initialized.store(true, std::memory_order_release);
    return true;
}

inline bool VerifyIntegrity() {
    if (!detail::g_initialized.load(std::memory_order_acquire) ||
        detail::g_shuttingDown.load(std::memory_order_acquire)) {
        return true;
    }
    if (!detail::g_clientShadow.Verify()) {
        Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
        return false;
    }
    return true;
}

inline bool Shutdown() {
    detail::g_farVisRestorePending.store(true, std::memory_order_release);
    // Give FrameStageNotify up to 120ms to restore original CSceneAnimatableObject flags & C4 glow on game thread
    for (int w = 0; w < 12 && (detail::g_farVisCount > 0 || detail::g_trackedBombGlowCount > 0); ++w) {
        Sleep(10);
    }
    detail::g_shuttingDown.store(true, std::memory_order_release);
    ClearTargets();
    ClearEdgeGlowTargets();

    bool restored = true;
    if (detail::g_ppClientVTable && detail::g_pOrigClientVTable && detail::g_clientShadow.IsValid()) {
        void** pShadowVt = detail::g_clientShadow.vtable;
        void* prev = InterlockedCompareExchangePointer(
            reinterpret_cast<void* volatile*>(detail::g_ppClientVTable),
            detail::g_pOrigClientVTable,
            pShadowVt);
        restored = (prev == pShadowVt || prev == detail::g_pOrigClientVTable);
    }

    for (int i = 0; i < 400 && detail::g_inCallbacks.load(std::memory_order_acquire) > 0; ++i) {
        Sleep(5);
    }
    Sleep(40);
    bool drained = (detail::g_inCallbacks.load(std::memory_order_acquire) == 0);

    if (restored && drained) {
        detail::g_clientShadow.Destroy();
    }

    SecureZeroMemory(detail::g_farVisRecs, sizeof(detail::g_farVisRecs));
    SecureZeroMemory(detail::g_trackedBombGlows, sizeof(detail::g_trackedBombGlows));
    detail::g_farVisCount = 0;
    detail::g_trackedBombGlowCount = 0;
    detail::g_initialized.store(false, std::memory_order_release);
    return restored && drained;
}

} // namespace Wallbang
