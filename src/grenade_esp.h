#pragma once
#include <cstdint>
#include <cstring>
#include <cmath>
#include <algorithm>

// =============================================================================
// GrenadeESP & WeaponAmmo: Pure-Math, Zero-Allocation VIP Helpers
// - Exact CS2 magazine capacities by item definition index (zero extra syscalls)
// - Grenade designer-name classification (HE, Smoke, Flash, Molotov, Incendiary, Decoy, Inferno)
// - All / Enemy / Self filter logic
// - CS2 ballistic flight-arc & landing-point predictor (sv_gravity=800, scale=0.4 -> 320 u/s^2)
// - Fixed-capacity snapshot structs (0 heap allocations, 0 FPS / 0 ping impact)
// =============================================================================

namespace GrenadeESP {

struct Vec3 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};

enum class GrenadeType : uint8_t {
    None       = 0,
    HE         = 1,
    Smoke      = 2,
    Flash      = 3,
    Molotov    = 4,
    Incendiary = 5,
    Decoy      = 6,
    Inferno    = 7
};

inline constexpr size_t kMaxGrenades      = 24;
inline constexpr size_t kMaxTrailPoints   = 48;
inline constexpr size_t kMaxPredictPoints = 24;

struct GrenadeSnapshotEntry {
    uintptr_t   entityPtr        = 0;
    GrenadeType type             = GrenadeType::None;
    bool        active           = false;
    bool        isSelf           = false;
    bool        isEnemy          = false;
    bool        inFlight         = false;
    bool        detonated        = false;
    Vec3        pos{};
    Vec3        vel{};
    Vec3        landingPos{};
    float       totalDurationSec = 0.0f;
    float       remainingSec     = 0.0f;
    uint64_t    sampleTickMs     = 0ULL;
    uint16_t    trailCount       = 0u;
    Vec3        trail[kMaxTrailPoints]{};
    uint16_t    predCount        = 0u;
    Vec3        predArc[kMaxPredictPoints]{};
};

struct GrenadeSnapshot {
    uint32_t             count = 0u;
    GrenadeSnapshotEntry items[kMaxGrenades]{};
};

// Exact CS2 standard magazine capacity by weapon item definition index (0 = melee/grenade/C4)
inline int GetWeaponMaxClip(short weaponId) {
    switch (weaponId) {
        case 1:  return 7;   // Desert Eagle
        case 2:  return 30;  // Dual Berettas
        case 3:  return 20;  // Five-SeveN
        case 4:  return 20;  // Glock-18
        case 7:  return 30;  // AK-47
        case 8:  return 30;  // AUG
        case 9:  return 5;   // AWP
        case 10: return 25;  // FAMAS
        case 11: return 20;  // G3SG1
        case 13: return 35;  // Galil AR
        case 14: return 100; // M249
        case 16: return 30;  // M4A4
        case 17: return 30;  // MAC-10
        case 19: return 50;  // P90
        case 23: return 30;  // MP5-SD
        case 24: return 25;  // UMP-45
        case 25: return 7;   // XM1014
        case 26: return 64;  // PP-Bizon
        case 27: return 5;   // MAG-7
        case 28: return 150; // Negev
        case 29: return 7;   // Sawed-Off
        case 30: return 18;  // Tec-9
        case 31: return 1;   // Zeus x27
        case 32: return 13;  // P2000
        case 33: return 30;  // MP7
        case 34: return 30;  // MP9
        case 35: return 8;   // Nova
        case 36: return 13;  // P250
        case 38: return 20;  // SCAR-20
        case 39: return 30;  // SG 553
        case 40: return 10;  // SSG 08
        case 60: return 20;  // M4A1-S
        case 61: return 12;  // USP-S
        case 63: return 12;  // CZ75-Auto
        case 64: return 8;   // R8 Revolver
        default: return 0;   // Knife, grenades, C4, unknown
    }
}

consteval uint64_t HashDesignerConst(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    while (*s) {
        h ^= static_cast<uint8_t>(*s++);
        h *= 1099511628211ULL;
    }
    return h;
}

inline uint64_t HashDesignerRuntime(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < 64u && s[i]; ++i) {
        h ^= static_cast<uint8_t>(s[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

inline GrenadeType ClassifyGrenadeDesignerName(const char* name) {
    if (!name || !name[0]) return GrenadeType::None;
    switch (HashDesignerRuntime(name)) {
        case HashDesignerConst("hegrenade_projectile"):    return GrenadeType::HE;
        case HashDesignerConst("smokegrenade_projectile"): return GrenadeType::Smoke;
        case HashDesignerConst("flashbang_projectile"):    return GrenadeType::Flash;
        case HashDesignerConst("molotov_projectile"):      return GrenadeType::Molotov;
        case HashDesignerConst("incendiary_projectile"):   return GrenadeType::Incendiary;
        case HashDesignerConst("decoy_projectile"):        return GrenadeType::Decoy;
        case HashDesignerConst("inferno"):                 return GrenadeType::Inferno;
        default:                                           return GrenadeType::None;
    }
}

// Filter modes: 0 = All, 1 = Enemy only, 2 = Self only
inline bool ShouldShowGrenadeForFilter(int filterMode, bool isSelf, bool isEnemy) {
    if (filterMode == 1) return isEnemy && !isSelf;
    if (filterMode == 2) return isSelf;
    return true; // 0 = All
}

inline bool IsFiniteVec3(const Vec3& v) {
    return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z) &&
           std::fabs(v.x) < 65536.0f && std::fabs(v.y) < 65536.0f && std::fabs(v.z) < 65536.0f;
}

inline float DistSq3(const Vec3& a, const Vec3& b) {
    float dx = a.x - b.x;
    float dy = a.y - b.y;
    float dz = a.z - b.z;
    return dx * dx + dy * dy + dz * dz;
}

// Predicts remaining ballistic arc & landing point for a thrown CS2 grenade.
// CS2 default sv_gravity = 800.0 u/s^2, grenade gravity scale = 0.4 -> 320.0 u/s^2.
// Stops at fuse time or when descending below floorEstimateZ (when valid).
inline uint16_t PredictBallisticTrajectory(
    const Vec3& startPos,
    const Vec3& startVel,
    GrenadeType type,
    float floorEstimateZ,
    bool hasFloorEstimate,
    Vec3 (&outPts)[kMaxPredictPoints],
    Vec3& outLandingPos
) {
    outLandingPos = startPos;
    if (!IsFiniteVec3(startPos) || !IsFiniteVec3(startVel)) return 0u;

    const float speedSq = startVel.x * startVel.x + startVel.y * startVel.y + startVel.z * startVel.z;
    if (speedSq < 100.0f) { // < 10 u/s: already resting on floor
        return 0u;
    }

    constexpr float kGrenadeGravity = 320.0f; // 800 * 0.4
    float maxSimSec = 1.6f;
    switch (type) {
        case GrenadeType::Flash:      maxSimSec = 1.45f; break;
        case GrenadeType::HE:         maxSimSec = 1.55f; break;
        case GrenadeType::Molotov:
        case GrenadeType::Incendiary: maxSimSec = 1.80f; break;
        case GrenadeType::Smoke:      maxSimSec = 2.00f; break;
        case GrenadeType::Decoy:      maxSimSec = 1.80f; break;
        default:                      return 0u;
    }

    const float dt = maxSimSec / static_cast<float>(kMaxPredictPoints - 1);
    Vec3 p = startPos;
    Vec3 v = startVel;
    uint16_t count = 0u;
    outPts[count++] = p;

    for (size_t step = 1; step < kMaxPredictPoints; ++step) {
        Vec3 nextP{
            p.x + v.x * dt,
            p.y + v.y * dt,
            p.z + v.z * dt - 0.5f * kGrenadeGravity * dt * dt
        };
        v.z -= kGrenadeGravity * dt;

        // Clamp cleanly to estimated ground plane when descending
        if (hasFloorEstimate && v.z < 0.0f && nextP.z <= floorEstimateZ && p.z > floorEstimateZ) {
            float denom = p.z - nextP.z;
            float t = (denom > 0.001f) ? std::clamp((p.z - floorEstimateZ) / denom, 0.0f, 1.0f) : 1.0f;
            nextP.x = p.x + (nextP.x - p.x) * t;
            nextP.y = p.y + (nextP.y - p.y) * t;
            nextP.z = floorEstimateZ;
            outPts[count++] = nextP;
            p = nextP;
            break;
        }

        outPts[count++] = nextP;
        p = nextP;
    }

    outLandingPos = p;
    return count;
}

inline float GetEffectRadiusUnits(GrenadeType type) {
    switch (type) {
        case GrenadeType::Smoke:      return 144.0f;
        case GrenadeType::Molotov:
        case GrenadeType::Incendiary:
        case GrenadeType::Inferno:    return 115.0f;
        case GrenadeType::HE:         return 95.0f;
        case GrenadeType::Flash:      return 65.0f;
        case GrenadeType::Decoy:      return 55.0f;
        default:                      return 60.0f;
    }
}

inline const char* GetGrenadeShortTag(GrenadeType type) {
    switch (type) {
        case GrenadeType::HE:         return "HE";
        case GrenadeType::Smoke:      return "SMOKE";
        case GrenadeType::Flash:      return "FLASH";
        case GrenadeType::Molotov:    return "MOLOTOV";
        case GrenadeType::Incendiary: return "INCEND";
        case GrenadeType::Decoy:      return "DECOY";
        case GrenadeType::Inferno:    return "FIRE";
        default:                      return "";
    }
}

inline GrenadeType GrenadeTypeFromWeaponId(short weaponId) {
    switch (weaponId) {
        case 43: return GrenadeType::Flash;
        case 44: return GrenadeType::HE;
        case 45: return GrenadeType::Smoke;
        case 46: return GrenadeType::Molotov;
        case 47: return GrenadeType::Decoy;
        case 48: return GrenadeType::Incendiary;
        default: return GrenadeType::None;
    }
}

// =============================================================================
// Live Pre-Throw Grenade Trajectory & Bounce Prediction (Self-Only, 300-FPS Smooth)
// Uses exact CS2 CBaseCSGrenade::ThrowGrenade launch math + wall/floor TraceFn
// =============================================================================
inline constexpr size_t kMaxPreviewHolders = 1;
inline constexpr size_t kMaxPreviewPoints  = 128;
inline constexpr size_t kMaxPreviewBounces = 8;

struct GrenadeHolderInput {
    uintptr_t   pawnPtr       = 0;
    uintptr_t   weaponPtr     = 0;
    GrenadeType type          = GrenadeType::None;
    bool        active        = false;
};

struct GrenadeHolderBatch {
    uint32_t           count = 0u;
    GrenadeHolderInput items[kMaxPreviewHolders]{};
};

struct GrenadePreviewEntry {
    GrenadeType type          = GrenadeType::None;
    bool        active        = false;
    bool        pinPulled     = false;
    Vec3        landingPos{};
    Vec3        landingNormal{ 0.0f, 0.0f, 1.0f };
    uint16_t    pointCount    = 0u;
    Vec3        points[kMaxPreviewPoints]{};
    uint8_t     bounceCount   = 0u;
    Vec3        bounces[kMaxPreviewBounces]{};
    Vec3        bounceNormals[kMaxPreviewBounces]{};
};

struct GrenadePreviewSnapshot {
    uint32_t            count = 0u;
    GrenadePreviewEntry items[kMaxPreviewHolders]{};
};

// Exact CS2 CBaseCSGrenade throw launch origin, forward direction & initial velocity
inline bool ComputeCS2ThrowLaunch(
    const Vec3& eyePos,
    float eyePitchDeg,
    float eyeYawDeg,
    const Vec3& playerVel,
    float throwStrength,
    Vec3& outSrcPos,
    Vec3& outFwd,
    Vec3& outStartVel
) {
    if (!IsFiniteVec3(eyePos) || !std::isfinite(eyePitchDeg) || !std::isfinite(eyeYawDeg)) return false;

    float pitch = std::clamp(eyePitchDeg, -89.0f, 89.0f);
    // CS2 upward throw compensation: pitch -= (90 - |pitch|) * (10 / 90)
    pitch -= (90.0f - std::fabs(pitch)) * (10.0f / 90.0f);
    pitch = std::clamp(pitch, -89.0f, 89.0f);

    constexpr float kDeg2Rad = 0.017453292519943295f;
    const float pRad = pitch * kDeg2Rad;
    const float yRad = eyeYawDeg * kDeg2Rad;
    const float cp = std::cos(pRad);
    const float sp = std::sin(pRad);
    const float cy = std::cos(yRad);
    const float sy = std::sin(yRad);

    Vec3 fwd{ cp * cy, cp * sy, -sp };

    float s = std::clamp(std::isfinite(throwStrength) ? throwStrength : 1.0f, 0.0f, 1.0f);
    float baseSpeed = 750.0f * 0.9f; // CS2 grenade base throw speed (675 u/s)
    float throwSpeed = std::clamp(baseSpeed, 15.0f, 750.0f) * (s * 0.7f + 0.3f);

    Vec3 pVel = IsFiniteVec3(playerVel) ? playerVel : Vec3{};

    outSrcPos = {
        eyePos.x,
        eyePos.y,
        eyePos.z + (s * 12.0f - 12.0f)
    };
    outFwd = fwd;
    outStartVel = {
        fwd.x * throwSpeed + pVel.x * 1.25f,
        fwd.y * throwSpeed + pVel.y * 1.25f,
        fwd.z * throwSpeed + pVel.z * 1.25f
    };
    return IsFiniteVec3(outSrcPos) && IsFiniteVec3(outStartVel);
}

// Simulates CS2 grenade flight at exact 64-tick (0.015625s) with Source 2 leapfrog gravity
// and exact ResolveFlyCollisionCustom reflection ((vel - 2*dot*n) * 0.45).
template<typename TraceFn>
inline void SimulateCS2GrenadeWithTrace(
    const Vec3& startPos,
    const Vec3& startVel,
    GrenadeType type,
    TraceFn&& traceWorld,
    Vec3 (&outPts)[kMaxPreviewPoints],
    uint16_t& outPtCount,
    Vec3 (&outBounces)[kMaxPreviewBounces],
    Vec3 (&outBounceNormals)[kMaxPreviewBounces],
    uint8_t& outBounceCount,
    Vec3& outLandingPos,
    Vec3& outLandingNormal
) {
    outPtCount       = 0u;
    outBounceCount   = 0u;
    outLandingPos    = startPos;
    outLandingNormal = { 0.0f, 0.0f, 1.0f };
    if (!IsFiniteVec3(startPos) || !IsFiniteVec3(startVel)) return;

    constexpr float kTickDt         = 1.0f / 64.0f; // Exact CS2 64-tick interval (0.015625s)
    constexpr float kGrenadeGravity = 320.0f;       // sv_gravity(800) * 0.4
    constexpr float kElasticity     = 0.45f;        // Exact CS2 grenade elasticity (scales full reflected velocity!)

    float maxFuseSec = 1.60f;
    switch (type) {
        case GrenadeType::Flash:      maxFuseSec = 1.45f; break;
        case GrenadeType::HE:         maxFuseSec = 1.55f; break;
        case GrenadeType::Molotov:
        case GrenadeType::Incendiary: maxFuseSec = 2.00f; break;
        case GrenadeType::Smoke:      maxFuseSec = 4.00f; break;
        case GrenadeType::Decoy:      maxFuseSec = 3.60f; break;
        default:                      return;
    }

    const int maxTicks = static_cast<int>(maxFuseSec / kTickDt + 0.5f);
    Vec3 pos = startPos;
    Vec3 vel = startVel;
    outPts[outPtCount++] = pos;

    for (int tick = 0; tick < maxTicks; ++tick) {
        // Source 2 PhysicsToss: half gravity BEFORE move
        vel.z -= 0.5f * kGrenadeGravity * kTickDt;

        Vec3 nextPos{
            pos.x + vel.x * kTickDt,
            pos.y + vel.y * kTickDt,
            pos.z + vel.z * kTickDt
        };

        float frac = 1.0f;
        Vec3 hitEnd = nextPos;
        Vec3 hitNormal{ 0.0f, 0.0f, 1.0f };
        bool hit = traceWorld(pos, nextPos, frac, hitEnd, hitNormal);

        if (hit && frac < 1.0f) {
            float nLenSq = hitNormal.x * hitNormal.x + hitNormal.y * hitNormal.y + hitNormal.z * hitNormal.z;
            if (nLenSq < 0.25f || nLenSq > 2.25f || !IsFiniteVec3(hitNormal)) {
                hitNormal = { 0.0f, 0.0f, 1.0f };
            } else {
                float invLen = 1.0f / std::sqrt(nLenSq);
                hitNormal.x *= invLen;
                hitNormal.y *= invLen;
                hitNormal.z *= invLen;
            }

            pos = {
                hitEnd.x + hitNormal.x * 2.0f,
                hitEnd.y + hitNormal.y * 2.0f,
                hitEnd.z + hitNormal.z * 2.0f
            };
            if (outPtCount < kMaxPreviewPoints) outPts[outPtCount++] = pos;
            if (outBounceCount < kMaxPreviewBounces) {
                outBounces[outBounceCount]       = pos;
                outBounceNormals[outBounceCount] = hitNormal;
                ++outBounceCount;
            }
            outLandingNormal = hitNormal;

            // Molotov / Incendiary detonates immediately on walkable floor (normal.z > 0.7)
            if ((type == GrenadeType::Molotov || type == GrenadeType::Incendiary) && hitNormal.z > 0.70f) {
                outLandingPos = pos;
                return;
            }

            // Exact CS2 ResolveFlyCollisionCustom: mirror reflect (overbounce=2.0), then scale ENTIRE velocity by 0.45
            float dot = vel.x * hitNormal.x + vel.y * hitNormal.y + vel.z * hitNormal.z;
            vel.x = (vel.x - hitNormal.x * (2.0f * dot)) * kElasticity;
            vel.y = (vel.y - hitNormal.y * (2.0f * dot)) * kElasticity;
            vel.z = (vel.z - hitNormal.z * (2.0f * dot)) * kElasticity;

            // Floor low-speed rest (Smoke/Decoy detonate once speed drops below threshold on floor)
            if (hitNormal.z > 0.70f) {
                float speedSq = vel.x * vel.x + vel.y * vel.y + vel.z * vel.z;
                if ((type == GrenadeType::Smoke || type == GrenadeType::Decoy) && speedSq < 400.0f) {
                    outLandingPos = pos;
                    return;
                }
                if (speedSq < 100.0f) {
                    outLandingPos = pos;
                    return;
                }
            }

            // Advance remaining fraction of this tick with the reflected velocity
            float remDt = (1.0f - frac) * kTickDt;
            if (remDt > 1e-4f) {
                Vec3 remNext{
                    pos.x + vel.x * remDt,
                    pos.y + vel.y * remDt,
                    pos.z + vel.z * remDt
                };
                float rFrac = 1.0f;
                Vec3 rEnd = remNext;
                Vec3 rNorm{ 0.0f, 0.0f, 1.0f };
                if (traceWorld(pos, remNext, rFrac, rEnd, rNorm) && rFrac < 1.0f) {
                    pos = { rEnd.x + rNorm.x * 2.0f, rEnd.y + rNorm.y * 2.0f, rEnd.z + rNorm.z * 2.0f };
                } else {
                    pos = remNext;
                }
            }
        } else {
            pos = nextPos;
            // Store every 2nd tick (32 Hz smooth polyline) so up to 4.0s easily fits in 128 points
            if (((tick & 1) == 0) && outPtCount < kMaxPreviewPoints) {
                outPts[outPtCount++] = pos;
            }
        }

        // Source 2 PhysicsToss: second half of gravity AFTER move
        vel.z -= 0.5f * kGrenadeGravity * kTickDt;
    }

    if (outPtCount < kMaxPreviewPoints) {
        outPts[outPtCount++] = pos;
    }
    outLandingPos = pos;
}

} // namespace GrenadeESP
