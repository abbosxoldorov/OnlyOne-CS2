#pragma once
#include <cstdint>
#include <cstring>
#include <cmath>
#include <algorithm>

// =============================================================================
// VipExtras: Pure-Logic, Zero-Allocation Helpers for:
//   3. Sniper Crosshair (AWP / SSG08 / SCAR-20 / G3SG1 when unscoped)
//   4. Dropped Weapons & Defuse Kit ESP (tier-colored VIP pills)
//   5. Enemy Footstep / Sound Ripple ESP (3D expanding floor waves)
// =============================================================================

namespace VipExtras {

struct Vec3 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};

// Precomputed 24-segment unit circle LUT (zero per-frame sin/cos in 3D ripple rendering)
inline constexpr size_t kCircleSegs = 24;
inline constexpr float kCircleCos[kCircleSegs] = {
     1.000000f,  0.965926f,  0.866025f,  0.707107f,  0.500000f,  0.258819f,
     0.000000f, -0.258819f, -0.500000f, -0.707107f, -0.866025f, -0.965926f,
    -1.000000f, -0.965926f, -0.866025f, -0.707107f, -0.500000f, -0.258819f,
     0.000000f,  0.258819f,  0.500000f,  0.707107f,  0.866025f,  0.965926f
};
inline constexpr float kCircleSin[kCircleSegs] = {
     0.000000f,  0.258819f,  0.500000f,  0.707107f,  0.866025f,  0.965926f,
     1.000000f,  0.965926f,  0.866025f,  0.707107f,  0.500000f,  0.258819f,
     0.000000f, -0.258819f, -0.500000f, -0.707107f, -0.866025f, -0.965926f,
    -1.000000f, -0.965926f, -0.866025f, -0.707107f, -0.500000f, -0.258819f
};

// 3. Sniper Crosshair: true for AWP (9), SSG 08 (40), SCAR-20 (38), G3SG1 (11)
inline bool IsSniperWeaponId(short weaponId) {
    return weaponId == 9 || weaponId == 40 || weaponId == 38 || weaponId == 11;
}

// 4. Dropped Items Classification
enum class ItemTier : uint8_t {
    None     = 0,
    HighGold = 1, // AWP, AK-47, M4A4, M4A1-S, SSG 08, Deagle
    KitCyan  = 2, // Defuse Kit, Smoke
    FireOrg  = 3, // Molotov, Incendiary, HE
    FlashYel = 4, // Flashbang
    Standard = 5  // Other rifles, SMGs, pistols, shotguns
};

struct DroppedItemSpec {
    ItemTier    tier    = ItemTier::None;
    const char* label   = "";
    const char* glyph   = ""; // undefeated_ttf weapon icon glyph (empty = text only)
    int         maxClip = 0;  // 0 for grenades / defuse kit
};

inline DroppedItemSpec ClassifyDroppedDesignerName(const char* name) {
    if (!name || !name[0]) return {};
    // High-value VIP weapons (Gold)
    if (std::strcmp(name, "weapon_awp") == 0)            return { ItemTier::HighGold, "AWP",     "Z", 5  };
    if (std::strcmp(name, "weapon_ak47") == 0)           return { ItemTier::HighGold, "AK-47",   "W", 30 };
    if (std::strcmp(name, "weapon_m4a1_silencer") == 0)  return { ItemTier::HighGold, "M4A1-S",  "T", 20 };
    if (std::strcmp(name, "weapon_m4a1") == 0)           return { ItemTier::HighGold, "M4A4",    "S", 30 };
    if (std::strcmp(name, "weapon_ssg08") == 0)          return { ItemTier::HighGold, "SSG 08",  "a", 10 };
    if (std::strcmp(name, "weapon_deagle") == 0)         return { ItemTier::HighGold, "DEAGLE",  "A", 7  };
    // Defuse Kit & Smoke (Cyan)
    if (std::strcmp(name, "item_defuser") == 0)          return { ItemTier::KitCyan,  "DEFUSE",  "",  0  };
    if (std::strcmp(name, "weapon_smokegrenade") == 0)   return { ItemTier::KitCyan,  "SMOKE",   "k", 0  };
    // HE & Molotov/Incendiary (Orange-Red)
    if (std::strcmp(name, "weapon_hegrenade") == 0)      return { ItemTier::FireOrg,  "HE",      "j", 0  };
    if (std::strcmp(name, "weapon_molotov") == 0)        return { ItemTier::FireOrg,  "MOLOTOV", "l", 0  };
    if (std::strcmp(name, "weapon_incgrenade") == 0)     return { ItemTier::FireOrg,  "INCEND",  "n", 0  };
    // Flashbang (Gold-White)
    if (std::strcmp(name, "weapon_flashbang") == 0)      return { ItemTier::FlashYel, "FLASH",   "i", 0  };
    // Standard tactical rifles / SMGs / pistols (Silver)
    if (std::strcmp(name, "weapon_aug") == 0)            return { ItemTier::Standard, "AUG",     "U", 30 };
    if (std::strcmp(name, "weapon_sg556") == 0)          return { ItemTier::Standard, "SG 553",  "V", 30 };
    if (std::strcmp(name, "weapon_famas") == 0)          return { ItemTier::Standard, "FAMAS",   "R", 25 };
    if (std::strcmp(name, "weapon_galilar") == 0)        return { ItemTier::Standard, "GALIL",   "Q", 35 };
    if (std::strcmp(name, "weapon_scar20") == 0)         return { ItemTier::Standard, "SCAR-20", "Y", 20 };
    if (std::strcmp(name, "weapon_g3sg1") == 0)          return { ItemTier::Standard, "G3SG1",   "X", 20 };
    if (std::strcmp(name, "weapon_p90") == 0)            return { ItemTier::Standard, "P90",     "P", 50 };
    if (std::strcmp(name, "weapon_mp9") == 0)            return { ItemTier::Standard, "MP9",     "O", 30 };
    if (std::strcmp(name, "weapon_mac10") == 0)          return { ItemTier::Standard, "MAC-10",  "K", 30 };
    if (std::strcmp(name, "weapon_mp7") == 0)            return { ItemTier::Standard, "MP7",     "N", 30 };
    if (std::strcmp(name, "weapon_mp5sd") == 0)          return { ItemTier::Standard, "MP5-SD",  "L", 30 };
    if (std::strcmp(name, "weapon_ump45") == 0)          return { ItemTier::Standard, "UMP-45",  "O", 25 };
    if (std::strcmp(name, "weapon_xm1014") == 0)         return { ItemTier::Standard, "XM1014",  "b", 7  };
    if (std::strcmp(name, "weapon_mag7") == 0)           return { ItemTier::Standard, "MAG-7",   "d", 5  };
    if (std::strcmp(name, "weapon_nova") == 0)           return { ItemTier::Standard, "NOVA",    "e", 8  };
    if (std::strcmp(name, "weapon_usp_silencer") == 0)   return { ItemTier::Standard, "USP-S",   "G", 12 };
    if (std::strcmp(name, "weapon_glock") == 0)          return { ItemTier::Standard, "GLOCK",   "D", 20 };
    if (std::strcmp(name, "weapon_fiveseven") == 0)      return { ItemTier::Standard, "FIVE-7",  "C", 20 };
    if (std::strcmp(name, "weapon_tec9") == 0)           return { ItemTier::Standard, "TEC-9",   "H", 18 };
    if (std::strcmp(name, "weapon_p250") == 0)           return { ItemTier::Standard, "P250",    "F", 13 };
    if (std::strcmp(name, "weapon_taser") == 0)          return { ItemTier::Standard, "ZEUS",    "J", 1  };
    return {};
}

inline constexpr size_t kMaxDroppedItems   = 32;

struct DroppedItemEntry {
    Vec3        pos{};
    ItemTier    tier     = ItemTier::None;
    const char* label    = "";
    const char* glyph    = "";
    float       distM    = 0.0f;
    int         clip     = -1;
    int         maxClip  = 0;
};

struct DroppedItemSnapshot {
    uint32_t         count = 0u;
    DroppedItemEntry items[kMaxDroppedItems]{};
};

// Build two orthonormal tangent vectors lying on the 3D surface perpendicular to `n`
inline void BuildSurfaceTangents(const Vec3& n, Vec3& outU, Vec3& outV) {
    Vec3 ref = (std::fabs(n.z) < 0.9f) ? Vec3{ 0.0f, 0.0f, 1.0f } : Vec3{ 1.0f, 0.0f, 0.0f };
    outU = {
        ref.y * n.z - ref.z * n.y,
        ref.z * n.x - ref.x * n.z,
        ref.x * n.y - ref.y * n.x
    };
    float lenU = std::sqrt(outU.x * outU.x + outU.y * outU.y + outU.z * outU.z);
    if (lenU > 1e-5f) {
        outU.x /= lenU; outU.y /= lenU; outU.z /= lenU;
    } else {
        outU = { 1.0f, 0.0f, 0.0f };
    }
    outV = {
        n.y * outU.z - n.z * outU.y,
        n.z * outU.x - n.x * outU.z,
        n.x * outU.y - n.y * outU.x
    };
}

struct VipExtrasSnapshot {
    bool                showSniperCrosshair = false;
    DroppedItemSnapshot dropped{};
};

} // namespace VipExtras
