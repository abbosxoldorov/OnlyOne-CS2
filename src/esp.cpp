#include <windows.h>
#include "esp.h"
#include "memory.h"
#include "offsets.h"
#include "config.h"
#include "obf.h"
#include "imgui.h"
#include "esp_health_ui.h"
#include "grenade_esp.h"
#include "vip_extras.h"
#include "chams.h"
#include "wallbang.h"
#include "auth.h"
#include "bypass.h"
#include "havsizlik/cvar_resolver.h"
#include "havsizlik/engine_state_gate.h"
#include "havsizlik/input_guard.h"
#include "havsizlik/input_system_sync.h"
#include "havsizlik/code_baseline_seal.h"
#include "havsizlik/game_code_oracle.h"
#include "havsizlik/image_disk_audit.h"
#include "havsizlik/write_guard.h"
#include "vip_shield.h"
#include "havsizlik/aegis_shield.h"
#include "menu.h"
#include <cstring>
#include <cmath>
#include <cstdio>

extern void LogMsg(const char* msg);
extern std::atomic<bool> g_MenuOpen;
extern std::atomic<bool> g_ExitRequested;
extern std::atomic<HWND> g_hwnd;

static Memory* g_mem = nullptr;
static std::atomic<bool> g_espResetWorldCaches{false};

struct PlayerData {
    bool valid;
    int health;
    int pawnIdx;

    int team;
    bool spotted;
    bool isSpectatingMe;
    float distFactor;
    float fadeAlpha;
    Vector3 position;
    Vector3 velocity;
    Vector3 bonePositions[bones::MAX_BONE_INDEX];
    bool hasBones;
    bool hadBonesLastFrame;
    bool isDormant;
    char name[32];
    short weaponId;
    int ammoClip;
    int ammoMax;
    bool isReloading;
    uintptr_t pawn;
    uintptr_t boneArrayPtr;
};

static constexpr int kMaxPlayers = 65;
static VipShield::SecureArena<PlayerData, kMaxPlayers> g_players;
static float g_viewMatrix[16];
static int g_localTeam = 0;
static Vector3 g_localPos = {};
static uintptr_t g_localPawn = 0;
static int g_localPlayerIndex = -1;

struct SpectatorData {
    char name[32];
    int team;
};
static SpectatorData g_activeSpectators[64];
static int g_numSpectators = 0;
static char g_spectatedPlayerName[32] = "";

struct BombData {
    bool isPlanted;
    bool isDropped;
    bool isBeingDefused;
    Vector3 position;
    int site; // 0=A, 1=B
    float blowTime;
    float timerLength;
    float defuseTime;
    float defuseLength;
    ULONGLONG sampleTickMs;
    uintptr_t entityPtr;
    int carrierPawnIdx;
};
static BombData g_bomb = {};
static GrenadeESP::GrenadeSnapshot g_grenades = {};
static VipExtras::VipExtrasSnapshot g_vipExtras = {};



#include <thread>
#include <mutex>
#include <atomic>

static VipShield::SecureArena<PlayerData, kMaxPlayers> g_players_back;
static float g_viewMatrix_back[16];
static int g_localTeam_back = 0;
static Vector3 g_localPos_back = {};
static uintptr_t g_localPawn_back = 0;
static int g_localPlayerIndex_back = -1;
static SpectatorData g_activeSpectators_back[64];
static int g_numSpectators_back = 0;
static char g_spectatedPlayerName_back[32] = "";
static BombData g_bomb_back = {};
static GrenadeESP::GrenadeSnapshot g_grenades_back = {};
static VipExtras::VipExtrasSnapshot g_vipExtras_back = {};
static bool g_isDeathmatch_back = false;
static bool g_isDeathmatch = false;

std::mutex g_ESPDataMutex;
std::atomic<bool> g_ESPThreadRunning;
static HANDLE g_ESPThreadHandle = nullptr;
static std::atomic<uint64_t> g_espDataSeq{0};
static uint64_t g_espRenderedSeq = 0;
static std::atomic<uintptr_t> g_liveViewMatrixAddr{0};

static VipShield::SecureArena<PlayerData, kMaxPlayers> g_players_render;
static float g_viewMatrix_render[16];
static int g_localTeam_render = 0;
static Vector3 g_localPos_render = {};
static int g_numSpectators_render = 0;
static SpectatorData g_activeSpectators_render[64];
static char g_spectatedPlayerName_render[32] = "";
static BombData g_bomb_render = {};
static GrenadeESP::GrenadeSnapshot g_grenades_render = {};
static VipExtras::VipExtrasSnapshot g_vipExtras_render = {};
static bool g_isDeathmatch_render = false;

static bool WorldToScreen(const Vector3& world, Vector2& screen, int sw, int sh) {
    if (sw <= 0 || sh <= 0) return false;
    if (!std::isfinite(world.x) || !std::isfinite(world.y) || !std::isfinite(world.z)) return false;
    float w = g_viewMatrix_render[12] * world.x + g_viewMatrix_render[13] * world.y + g_viewMatrix_render[14] * world.z + g_viewMatrix_render[15];
    if (!std::isfinite(w) || w < 0.001f) return false;
    float x = g_viewMatrix_render[0] * world.x + g_viewMatrix_render[1] * world.y + g_viewMatrix_render[2] * world.z + g_viewMatrix_render[3];
    float y = g_viewMatrix_render[4] * world.x + g_viewMatrix_render[5] * world.y + g_viewMatrix_render[6] * world.z + g_viewMatrix_render[7];
    float inv_w = 1.0f / w;
    x *= inv_w;
    y *= inv_w;
    float sx = (sw * 0.5f) * (1.0f + x);
    float sy = (sh * 0.5f) * (1.0f - y);
    if (!std::isfinite(sx) || !std::isfinite(sy)) return false;
    screen.x = sx;
    screen.y = sy;
    return (sx >= -100.0f && sx <= static_cast<float>(sw) + 100.0f &&
            sy >= -100.0f && sy <= static_cast<float>(sh) + 100.0f);
}

static bool IsLiveEntity(uintptr_t ent) {
    constexpr uintptr_t kMaxUserAddr = 0x00007FFFFFFFFFFFULL;
    if (!g_mem || !g_mem->IsValid() || ent < 0x10000ULL || ent > kMaxUserAddr) return false;
    uintptr_t clientStart = g_mem->clientBase;
    uintptr_t clientEnd   = clientStart + (g_mem->clientSize ? g_mem->clientSize : 0x3000000ULL);

    // 1. Entity vtable must reside in client.dll
    uintptr_t entVtable = g_mem->Read<uintptr_t>(ent);
    if (entVtable <= clientStart || entVtable >= clientEnd) return false;

    // 2. Entity identity (m_pEntity at +0x10) must point back to ent at +0x00
    // CS2 zeroes m_pInstance immediately when an entity is being removed at match end
    uintptr_t identity = g_mem->Read<uintptr_t>(ent + 0x10);
    if (identity < 0x10000ULL || identity > kMaxUserAddr) return false;
    if (g_mem->Read<uintptr_t>(identity) != ent) return false;

    // 3. CGlowProperty vtable at ent + m_Glow() must also reside in client.dll
    uintptr_t glowBase = ent + offsets::m_Glow();
    uintptr_t glowVtable = g_mem->Read<uintptr_t>(glowBase);
    if (glowVtable <= clientStart || glowVtable >= clientEnd) return false;

    return true;
}

static bool IsEntityDesignerName(uintptr_t ent, const char* expected) {
    if (!g_mem || !g_mem->IsValid() || !ent || !expected) return false;
    size_t wantLen = strlen(expected);
    if (wantLen == 0 || wantLen > 30) return false;

    uintptr_t identity = g_mem->Read<uintptr_t>(ent + 0x10); // CEntityInstance::m_pEntity
    if (!g_mem->IsValidAddress(identity)) return false;
    if (g_mem->Read<uintptr_t>(identity) != ent) return false;

    uintptr_t namePtr = g_mem->Read<uintptr_t>(identity + 0x20); // CEntityIdentity::m_designerName
    if (!g_mem->IsValidAddress(namePtr)) return false;

    char buf[32] = {};
    if (!g_mem->ReadRaw(namePtr, buf, wantLen + 1)) return false;
    return (memcmp(buf, expected, wantLen + 1) == 0);
}

static uintptr_t s_nonPlantedC4Cache[2048] = {};
static uintptr_t s_nonDropC4Cache[2048]    = {};

static void ResetNonC4EntityCaches() {
    std::memset(s_nonPlantedC4Cache, 0, sizeof(s_nonPlantedC4Cache));
    std::memset(s_nonDropC4Cache,    0, sizeof(s_nonDropC4Cache));
}

static uint32_t GetEntityIndexFromPtr(uintptr_t ent) {
    if (!g_mem || !g_mem->IsValid() || !ent || ent < 0x10000) return 0u;
    uintptr_t identity = g_mem->Read<uintptr_t>(ent + 0x10);
    if (!g_mem->IsValidAddress(identity)) return 0u;
    if (g_mem->Read<uintptr_t>(identity) != ent) return 0u;
    uint32_t handle = g_mem->Read<uint32_t>(identity + 0x10);
    if (!handle || handle == 0xFFFFFFFFu) return 0u;
    uint32_t idx = handle & 0x7FFFu;
    return (idx > 0u && idx < 32768u) ? idx : 0u;
}

static uintptr_t FindActivePlantedC4(uintptr_t client, uintptr_t entityList, bool allowFullScan) {
    if (!g_mem || !g_mem->IsValid() || !client) return 0;

    // 1. Primary: walk g_PlantedC4 singly-linked list (client + dwPlantedC4, next pointer at +0x1280)
    if (offsets::dwPlantedC4() != 0) {
        uintptr_t node = g_mem->Read<uintptr_t>(client + offsets::dwPlantedC4());
        for (int step = 0; step < 8 && g_mem->IsValidAddress(node); ++step) {
            if (IsLiveEntity(node)) {
                bool ticking = g_mem->Read<bool>(node + offsets::m_bBombTicking());
                bool defused = g_mem->Read<bool>(node + offsets::m_bBombDefused());
                if (ticking && !defused) {
                    return node;
                }
            }
            uintptr_t next = g_mem->Read<uintptr_t>(node + 0x1280);
            if (next == node) break;
            node = next;
        }
    }

    // 2. Fallback: throttled bulk-read scan with per-slot negative cache (eliminates 1500+ syscall bursts!)
    if (allowFullScan && entityList) {
        static uint8_t s_c4ChunkBuf[512 * 0x70];
        auto plantedTag = ENCRYPT("planted_c4"); // Keep Decrypted object alive for full loop scope!
        for (int chunkIdx = 0; chunkIdx < 4; ++chunkIdx) { // indices 0..2047
            uintptr_t sub = g_mem->Read<uintptr_t>(entityList + 0x8 * chunkIdx + 0x10);
            if (!g_mem->IsValidAddress(sub)) continue;
            if (!g_mem->ReadRaw(sub, s_c4ChunkBuf, sizeof(s_c4ChunkBuf))) continue;
            int startSlot = (chunkIdx == 0) ? 65 : 0;
            for (int slot = startSlot; slot < 512; ++slot) {
                int globalIdx = chunkIdx * 512 + slot;
                uintptr_t ent = *reinterpret_cast<const uintptr_t*>(s_c4ChunkBuf + static_cast<size_t>(slot) * 0x70u);
                if (!g_mem->IsValidAddress(ent)) {
                    s_nonPlantedC4Cache[globalIdx] = 0;
                    continue;
                }
                if (s_nonPlantedC4Cache[globalIdx] == ent) continue;
                if (!IsEntityDesignerName(ent, plantedTag)) {
                    s_nonPlantedC4Cache[globalIdx] = ent;
                    continue;
                }
                if (!IsLiveEntity(ent)) continue;
                bool ticking = g_mem->Read<bool>(ent + offsets::m_bBombTicking());
                bool defused = g_mem->Read<bool>(ent + offsets::m_bBombDefused());
                if (ticking && !defused) {
                    return ent;
                }
            }
        }
    }
    return 0;
}

static uintptr_t ResolveEntityFromHandle(uintptr_t entityList, uint32_t handle) {
    if (!g_mem || !entityList || !handle || handle == 0xFFFFFFFF) return 0;
    uint32_t idx = handle & 0x7FFF;
    if (idx == 0 || idx >= 32768) return 0;
    uintptr_t sub = g_mem->Read<uintptr_t>(entityList + 0x8 * (idx >> 9) + 0x10);
    if (!sub || sub < 0x10000) return 0;
    uintptr_t ent = g_mem->Read<uintptr_t>(sub + 0x70 * (idx & 0x1FF));
    return (ent >= 0x10000) ? ent : 0;
}

// Single-syscall handle resolution using pre-fetched entityList chunk pointers (cuts handle syscalls by 50%)
static uintptr_t ResolveEntityFromHandleCached(const uintptr_t chunkPtrs[64], uint32_t handle) {
    if (!g_mem || !handle || handle == 0xFFFFFFFFu) return 0;
    uint32_t idx = handle & 0x7FFFu;
    if (idx == 0u || idx >= 32768u) return 0;
    uintptr_t sub = chunkPtrs[idx >> 9];
    if (!sub || sub < 0x10000) return 0;
    uintptr_t ent = g_mem->Read<uintptr_t>(sub + 0x70 * (idx & 0x1FFu));
    return (ent >= 0x10000) ? ent : 0;
}

AEGIS_NOINLINE
static void ApplyEntityGlow(uintptr_t ent, unsigned char r, unsigned char g, unsigned char b, unsigned char a, int32_t glowType = 3) {
    if (!IsLiveEntity(ent)) return;
    if (!AEGIS_REQUIRE_EXEC_PERMIT(0x6002u)) return;
    uintptr_t glowBase = ent + offsets::m_Glow();
    if (!g_mem->IsValidAddress(glowBase)) return;

    struct ColorRGBA {
        unsigned char r, g, b, a;
        bool operator!=(const ColorRGBA& o) const { return r != o.r || g != o.g || b != o.b || a != o.a; }
    };
    ColorRGBA targetCol = {r, g, b, a};

    // Single bulk read of CGlowProperty (0x58B): delta-only writes -> only consume WriteGuard when a write is actually needed
    uint8_t glowBuf[0x58] = {};
    if (g_mem->ReadRaw(glowBase, glowBuf, sizeof(glowBuf))) {
        ColorRGBA curCol{};
        int32_t curType = 0;
        bool curGlowing = false;
        std::memcpy(&curCol, glowBuf + offsets::m_glowColor(), sizeof(ColorRGBA));
        std::memcpy(&curType, glowBuf + offsets::m_iGlowType(), sizeof(int32_t));
        std::memcpy(&curGlowing, glowBuf + offsets::m_bGlowing(), sizeof(bool));
        const bool needCol  = (curCol != targetCol);
        const bool needType = (curType != glowType);
        const bool needOn   = !curGlowing;
        if (!needCol && !needType && !needOn) return;
        if (!WriteGuard::AllowGameWrite(glowBase, 0x58, false)) return;
        if (needCol) {
            g_mem->Write<ColorRGBA>(glowBase + offsets::m_glowColor(), targetCol);
        }
        if (needType) {
            g_mem->Write<int32_t>(glowBase + offsets::m_iGlowType(), glowType);
        }
        if (needOn) {
            g_mem->Write<bool>(glowBase + offsets::m_bGlowing(), true);
        }
        return;
    }

    ColorRGBA curCol = g_mem->Read<ColorRGBA>(glowBase + offsets::m_glowColor());
    int32_t curType  = g_mem->Read<int32_t>(glowBase + offsets::m_iGlowType());
    bool curGlowing  = g_mem->Read<bool>(glowBase + offsets::m_bGlowing());
    if (!(curCol != targetCol) && curType == glowType && curGlowing) return;
    if (!WriteGuard::AllowGameWrite(glowBase, 0x58, false)) return;
    if (curCol != targetCol) {
        g_mem->Write<ColorRGBA>(glowBase + offsets::m_glowColor(), targetCol);
    }
    if (curType != glowType) {
        g_mem->Write<int32_t>(glowBase + offsets::m_iGlowType(), glowType);
    }
    if (!curGlowing) {
        g_mem->Write<bool>(glowBase + offsets::m_bGlowing(), true);
    }
}

static void DisableEntityGlow(uintptr_t ent) {
    if (!IsLiveEntity(ent)) return;
    uintptr_t glowBase = ent + offsets::m_Glow();
    if (!g_mem->IsValidAddress(glowBase)) return;
    if (!WriteGuard::AllowGameWrite(glowBase, 0x58, true)) return;

    // Only write if glow is actually active — prevents unnecessary heap writes during match teardown
    bool isGlowing   = g_mem->Read<bool>(glowBase + offsets::m_bGlowing());
    bool isHighlight = g_mem->Read<bool>(glowBase + 0x50);
    int32_t glowType = g_mem->Read<int32_t>(glowBase + offsets::m_iGlowType());
    if (!isGlowing && !isHighlight && glowType == 0) return;

    struct ColorRGBA { unsigned char r, g, b, a; };
    ColorRGBA zeroCol = {0, 0, 0, 0};
    g_mem->Write<bool>(glowBase + 0x50, false);
    g_mem->Write<bool>(glowBase + offsets::m_bGlowing(), false);
    g_mem->Write<bool>(glowBase + 0x44, false);
    g_mem->Write<int32_t>(glowBase + offsets::m_iGlowType(), 0);
    g_mem->Write<ColorRGBA>(glowBase + offsets::m_glowColor(), zeroCol);
}

static void DisablePlantedC4ListGlow(uintptr_t client) {
    if (!g_mem || !g_mem->IsValid() || !client || offsets::dwPlantedC4() == 0) return;
    uintptr_t node = g_mem->Read<uintptr_t>(client + offsets::dwPlantedC4());
    for (int step = 0; step < 8 && g_mem->IsValidAddress(node); ++step) {
        DisableEntityGlow(node);
        uintptr_t next = g_mem->Read<uintptr_t>(node + 0x1280);
        if (next == node) break;
        node = next;
    }
}

static void DisablePawnAndWeaponsGlow(uintptr_t pawn, uintptr_t entityList) {
    if (!IsLiveEntity(pawn)) return;
    DisableEntityGlow(pawn);
    uintptr_t ws = g_mem->Read<uintptr_t>(pawn + offsets::m_pWeaponServices());
    if (ws && ws >= 0x10000) {
        if (uintptr_t e = ResolveEntityFromHandle(entityList, g_mem->Read<uint32_t>(ws + offsets::m_hActiveWeapon()))) DisableEntityGlow(e);
        if (uintptr_t e = ResolveEntityFromHandle(entityList, g_mem->Read<uint32_t>(ws + 0x64))) DisableEntityGlow(e);
        int32_t cnt = g_mem->Read<int32_t>(ws + 0x48);
        uintptr_t arr = g_mem->Read<uintptr_t>(ws + 0x50);
        if (cnt > 0 && cnt <= 32 && arr >= 0x10000) {
            for (int w = 0; w < cnt; ++w)
                if (uintptr_t e = ResolveEntityFromHandle(entityList, g_mem->Read<uint32_t>(arr + w * 4))) DisableEntityGlow(e);
        }
    }
}

static bool IsDeathmatch() {
    if (g_Config.misc.deathmatch) return true; // Session-only manual FFA toggle (always resets to false on load/save)
    bool cvarDm = false;
    if (CvarResolver::TryReadMpTeammatesAreEnemies(cvarDm)) {
        return cvarDm;
    }
    if (!g_mem || !g_mem->IsValid()) return false;
    uintptr_t convarSlotRva = offsets::dwMpTeammatesAreEnemies();
    if (!convarSlotRva) return false;
    uintptr_t convarPtr = g_mem->Read<uintptr_t>(g_mem->clientBase + convarSlotRva);
    if (!convarPtr || !g_mem->IsValidAddress(convarPtr)) return false;
    return g_mem->Read<uint8_t>(convarPtr + 0x58) == 1;
}

AEGIS_NOINLINE
void ESP_ReadThreadFunc() {
    // Hide ESP reader thread from user-mode debuggers & clear HWBP via IndirectSyscall
    Bypass::HardenCurrentThread();
    // Run ESP reader slightly below normal priority so CS2's render & network threads always win CPU scheduling
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    ULONGLONG nextDrCheckMs = GetTickCount64() + 1500ULL;
    while (g_ESPThreadRunning) {
        ULONGLONG nowDr = GetTickCount64();
        if (nowDr >= nextDrCheckMs) {
            Bypass::HardenThreadLight();
            nextDrCheckMs = nowDr + 1500ULL;
        }
        static int invalidFrames = 0;
        if (!g_mem || !g_mem->IsValid()) {
            Chams::ClearEnemySet();
            invalidFrames++;
            if (invalidFrames > 3) {
                for (int i = 0; i < kMaxPlayers; ++i) {
                    g_players_back[i].valid = false;
                    g_players_back[i].hasBones = false;
                    g_players_back[i].hadBonesLastFrame = false;
                }
            }
            for (int s = 0; s < 10 && g_ESPThreadRunning.load(std::memory_order_acquire); ++s) {
                Sleep(10);
            }
            continue;
        }
        invalidFrames = 0;
        
        uintptr_t client = g_mem->clientBase;

        // VIP Panic Guard (F9) or Bypass/Aegis Tamper: scrub Type-3 Glow from memory and pause ESP safely
        static bool s_scrubbedOnTamper = false;
        bool panicNow  = VipShield::PanicGuard::IsPanicActive();
        bool tamperNow = Bypass::IsTampered() || !AEGIS_GUARD_INTERNAL(0x6001u);
        if (!tamperNow) s_scrubbedOnTamper = false;
        if (panicNow || tamperNow) {
            Chams::SetSessionAuthorized(false);
            Chams::ClearEnemySet();
            Wallbang::SetSessionAuthorized(false);
            Wallbang::ClearTargets();
            Wallbang::ClearEdgeGlowTargets();
            Wallbang::ClearGrenadePreviews();
            for (int i = 0; i < kMaxPlayers; ++i) g_players_back[i].valid = false;
            g_bomb_back.isPlanted = false;
            g_bomb_back.isDropped = false;
            g_numSpectators_back = 0;
            {
                std::lock_guard<std::mutex> lock(g_ESPDataMutex);
                for (int i = 0; i < kMaxPlayers; ++i) g_players[i].valid = false;
                g_bomb.isPlanted = false;
                g_bomb.isDropped = false;
                g_numSpectators = 0;
                g_espDataSeq.fetch_add(1u, std::memory_order_release);
            }
            bool doScrub = panicNow
                ? VipShield::PanicGuard::ConsumeGlowScrubRequest()
                : !s_scrubbedOnTamper;
            if (tamperNow) s_scrubbedOnTamper = true;
            if (doScrub) {
                uintptr_t elPanic = g_mem->Read<uintptr_t>(client + offsets::dwEntityList());
                if (elPanic) {
                    uintptr_t c0 = g_mem->Read<uintptr_t>(elPanic + 0x10);
                    if (c0) {
                        for (int c = 1; c <= 64; ++c) {
                            uintptr_t ctrl = g_mem->Read<uintptr_t>(c0 + 0x70 * (c & 0x1FF));
                            if (!ctrl) continue;
                            uint32_t ph = g_mem->Read<uint32_t>(ctrl + offsets::m_hPlayerPawn());
                            if (uintptr_t p = ResolveEntityFromHandle(elPanic, ph)) {
                                DisablePawnAndWeaponsGlow(p, elPanic);
                            }
                        }
                    }
                }
                DisablePlantedC4ListGlow(client);
                if (g_bomb_back.entityPtr) DisableEntityGlow(g_bomb_back.entityPtr);
            }
            Sleep(30);
            continue;
        }

        if (!g_Config.visuals.enabled && !g_Config.info.show_spec_warning && !g_Config.info.show_spectators && !g_Config.visuals.bomb_esp && !g_Config.visuals.grenade_esp) {
            g_liveViewMatrixAddr.store(0u, std::memory_order_release);
            Chams::ClearEnemySet();
            Wallbang::ClearEdgeGlowTargets();
            for (int i = 0; i < kMaxPlayers; ++i) g_players_back[i].valid = false;
            g_isDeathmatch_back = false;
            {
                std::lock_guard<std::mutex> lock(g_ESPDataMutex);
                g_isDeathmatch = false;
                for (int i = 0; i < kMaxPlayers; ++i) g_players[i].valid = false;
                g_espDataSeq.fetch_add(1u, std::memory_order_release);
            }
            for (int s = 0; s < 10 && g_ESPThreadRunning.load(std::memory_order_acquire); ++s) {
                Sleep(10);
            }
            continue;
        }

        const ULONGLONG loopNowMs = GetTickCount64();

        g_mem->ReadRaw(client + offsets::dwViewMatrix(), g_viewMatrix_back, sizeof(g_viewMatrix_back));

        g_localPawn_back = 0;
        uintptr_t localCtrl = 0;
        bool localIsAliveNow = false;
        uintptr_t entityList = g_mem->Read<uintptr_t>(client + offsets::dwEntityList());
        uintptr_t chunkPtrs[64] = {};
        if (entityList && g_mem->IsValidAddress(entityList)) {
            g_mem->ReadRaw(entityList + 0x10, chunkPtrs, sizeof(chunkPtrs));
        }
        uintptr_t chunk0 = chunkPtrs[0];

        // Bulk-read slots 0..64 of chunk0 in ONE single ReadRaw (replaces ~256 per-slot syscalls)
        static uint8_t s_chunk0Buf[65 * 0x70];
        static int     s_lastLocalCtrlSlot = 0;
        uintptr_t ctrlPtrs[65] = {};
        bool      ctrlAlive[65] = {};
        uint32_t  localPawnEntIdx = 0u;
        bool      haveChunk0 = (chunk0 && g_mem->IsValidAddress(chunk0) &&
                                g_mem->ReadRaw(chunk0, s_chunk0Buf, sizeof(s_chunk0Buf)));
        if (haveChunk0) {
            for (int c = 1; c <= 64; ++c) {
                uintptr_t ctrl = *reinterpret_cast<const uintptr_t*>(s_chunk0Buf + static_cast<size_t>(c) * 0x70u);
                if (ctrl >= 0x10000) ctrlPtrs[c] = ctrl;
            }
            auto tryClaimLocal = [&](int c) -> bool {
                uintptr_t ctrl = ctrlPtrs[c];
                if (!ctrl) return false;
                if (!g_mem->Read<bool>(ctrl + 0x790)) return false; // m_bIsLocalPlayerController
                localCtrl = ctrl;
                s_lastLocalCtrlSlot = c;
                bool localIsAlive = g_mem->Read<bool>(ctrl + offsets::m_bPawnIsAlive());
                localIsAliveNow = localIsAlive;
                ctrlAlive[c] = localIsAlive;
                uint32_t ph = localIsAlive
                    ? g_mem->Read<uint32_t>(ctrl + offsets::m_hPlayerPawn())
                    : g_mem->Read<uint32_t>(ctrl + offsets::m_hObserverPawn());
                if (ph && ph != 0xFFFFFFFFu) {
                    localPawnEntIdx = ph & 0x7FFFu;
                    g_localPawn_back = ResolveEntityFromHandleCached(chunkPtrs, ph);
                }
                return true;
            };
            if (s_lastLocalCtrlSlot < 1 || s_lastLocalCtrlSlot > 64 || !tryClaimLocal(s_lastLocalCtrlSlot)) {
                for (int c = 1; c <= 64; ++c) {
                    if (c == s_lastLocalCtrlSlot) continue;
                    if (tryClaimLocal(c)) break;
                }
            }
        }
        
        g_localTeam_back = 0;
        int localCtrlTeam = 0;
        int localPawnTeam = 0;
        if (localCtrl && localCtrl > 0x10000) {
            localCtrlTeam = (int)g_mem->Read<uint8_t>(localCtrl + offsets::m_iTeamNum());
        }
        if (g_localPawn_back && g_localPawn_back > 0x10000) {
            localPawnTeam = (int)g_mem->Read<uint8_t>(g_localPawn_back + offsets::m_iTeamNum_pawn());
        }
        if (localCtrlTeam >= 2 && localCtrlTeam <= 3 && localPawnTeam >= 2 && localPawnTeam <= 3) {
            // Only trust team when controller & pawn agree (prevents transient glow flicker during team switch)
            g_localTeam_back = (localCtrlTeam == localPawnTeam) ? localPawnTeam : 0;
        } else if (localPawnTeam >= 2 && localPawnTeam <= 3) {
            g_localTeam_back = localPawnTeam;
        } else if (localCtrlTeam >= 2 && localCtrlTeam <= 3) {
            g_localTeam_back = localCtrlTeam;
        }

        for (int i = 0; i < kMaxPlayers; ++i) {
            g_players_back[i].valid = false;
        }

        static int loopCount = 0; loopCount++;
        int validPawns = 0;
        int pawnsFound = 0;
        uintptr_t chunk0Check = haveChunk0 ? chunk0 : 0;

        static uintptr_t s_glowedPawn[65]    = {};
        static uint32_t  s_glowedCol[65]     = {};
        static ULONGLONG s_lastDmCheckMs     = 0;
        static bool      s_cachedIsDM        = false;
        static ULONGLONG s_lastNameRefreshMs = 0;
        static ULONGLONG s_lastSpecCheckMs   = 0;
        static ULONGLONG s_lastC4FullScanMs  = 0;

        // If match ended, disconnecting, or in main menu, clear state safely and skip all memory writes.
        // Debounce 3 consecutive invalid reads so a single transient hiccup never flickers Chams/Glow off for 1 frame.
        static int s_missingLocalFrames = 0;
        if (!entityList || !chunk0Check || !localCtrl || !g_localPawn_back || !IsLiveEntity(g_localPawn_back)) {
            if (++s_missingLocalFrames < 3 && entityList && chunk0Check) {
                Sleep(4);
                continue;
            }
            Chams::ClearEnemySet();
            Wallbang::ClearTargets();
            Wallbang::ClearEdgeGlowTargets();
            Wallbang::ClearGrenadePreviews();
            if (entityList) {
                for (int sc = 1; sc <= 64; ++sc) {
                    if (s_glowedPawn[sc] != 0) {
                        DisablePawnAndWeaponsGlow(s_glowedPawn[sc], entityList);
                    }
                }
            }
            std::memset(s_glowedPawn, 0, sizeof(s_glowedPawn));
            std::memset(s_glowedCol, 0, sizeof(s_glowedCol));
            s_lastDmCheckMs     = 0;
            s_lastNameRefreshMs = 0;
            s_lastSpecCheckMs   = 0;
            s_lastC4FullScanMs  = 0;
            ResetNonC4EntityCaches();
            g_bomb_back = {};
            g_isDeathmatch_back = false;
            g_numSpectators_back = 0;
            g_spectatedPlayerName_back[0] = '\0';
            {
                std::lock_guard<std::mutex> lock(g_ESPDataMutex);
                g_localTeam = 0;
                g_localPawn = 0;
                g_localPlayerIndex = -1;
                g_numSpectators = 0;
                g_spectatedPlayerName[0] = '\0';
                g_bomb = {};
                g_isDeathmatch = false;
                for (int i = 0; i < kMaxPlayers; ++i) {
                    g_players[i].valid = false;
                    g_players[i].hasBones = false;
                    g_players[i].hadBonesLastFrame = false;
                }
                g_espDataSeq.fetch_add(1u, std::memory_order_release);
            }
            Sleep(30);
            continue;
        }
        
        // Verify SecureArena canary integrity
        if (!g_players_back.IsCanaryIntact() || !g_players.IsCanaryIntact()) {
            Sleep(30);
            continue;
        }

        // Cache mp_teammates_are_enemies ConVar read at 2 Hz (every 500 ms)
        if (s_lastDmCheckMs == 0 || (loopNowMs >= s_lastDmCheckMs && (loopNowMs - s_lastDmCheckMs) >= 500ULL)) {
            s_cachedIsDM = IsDeathmatch();
            s_lastDmCheckMs = loopNowMs;
        }
        g_isDeathmatch_back = s_cachedIsDM;

        struct CtrlName { char name[128]; };
        static CtrlName  ctrlNames[65]       = {};
        static uintptr_t ctrlNamePtrCache[65]= {};
        const bool refreshNamesNow = (s_lastNameRefreshMs == 0) ||
            (loopNowMs >= s_lastNameRefreshMs && (loopNowMs - s_lastNameRefreshMs) >= 250ULL);
        if (refreshNamesNow) {
            s_lastNameRefreshMs = loopNowMs;
        }
        g_localPlayerIndex_back = -1;

        uintptr_t pawnList[65]    = {};
        uint32_t  pawnHandles[65] = {};

        // 1. Single pass over cached chunk0 controllers: names (4 Hz), alive state, pawn handles & pointers
        for (int c = 1; c <= 64; ++c) {
            uintptr_t controller = ctrlPtrs[c];
            if (!controller) {
                ctrlNames[c].name[0] = '\0';
                ctrlNamePtrCache[c] = 0;
                continue;
            }

            if (refreshNamesNow || ctrlNamePtrCache[c] != controller) {
                ctrlNames[c].name[0] = '\0';
                uintptr_t nameAddr = g_mem->Read<uintptr_t>(controller + offsets::m_sSanitizedPlayerName());
                if (nameAddr) {
                    g_mem->ReadRaw(nameAddr, ctrlNames[c].name, 31);
                    ctrlNames[c].name[31] = '\0';
                }
                ctrlNamePtrCache[c] = controller;
            }

            bool isAlive = (controller == localCtrl) ? ctrlAlive[c] : g_mem->Read<bool>(controller + offsets::m_bPawnIsAlive());
            ctrlAlive[c] = isAlive;
            uint32_t pawnHandle = isAlive
                ? g_mem->Read<uint32_t>(controller + offsets::m_hPlayerPawn())
                : g_mem->Read<uint32_t>(controller + offsets::m_hObserverPawn());
            pawnHandles[c] = pawnHandle;

            if (pawnHandle && pawnHandle != 0xFFFFFFFF) {
                uintptr_t pawn = ResolveEntityFromHandleCached(chunkPtrs, pawnHandle);
                if (pawn) {
                    pawnList[c] = pawn;
                    if (g_localPawn_back && pawn == g_localPawn_back) {
                        g_localPlayerIndex_back = c;
                    }
                }
            }
        }

        // 2. Determine localViewTarget (who we are spectating)
        uintptr_t localViewTarget = g_localPawn_back;
        g_spectatedPlayerName_back[0] = '\0';
        
        if (localCtrl && !g_mem->Read<bool>(localCtrl + offsets::m_bPawnIsAlive())) {
            if (g_localPawn_back && g_localPawn_back >= 0x10000) {
                uintptr_t localObserverServices = g_mem->Read<uintptr_t>(g_localPawn_back + offsets::m_pObserverServices());
                if (localObserverServices) {
                    uint32_t targetHandle = g_mem->Read<uint32_t>(localObserverServices + offsets::m_hObserverTarget());
                    if (uintptr_t tPawn = ResolveEntityFromHandle(entityList, targetHandle)) {
                        localViewTarget = tPawn;
                    }
                }
            }
        }

        g_localPos_back = {};
        if (localViewTarget && localViewTarget > 0x10000) {
            g_localPos_back = g_mem->Read<Vector3>(localViewTarget + offsets::m_vOldOrigin());
        }

        // 3. If we are dead and spectating someone else, find their name
        if (localViewTarget != g_localPawn_back) {
            for (int c = 1; c <= 64; ++c) {
                if (pawnList[c] && pawnList[c] == localViewTarget) {
                    strncpy(g_spectatedPlayerName_back, ctrlNames[c].name, sizeof(g_spectatedPlayerName_back) - 1);
                    g_spectatedPlayerName_back[sizeof(g_spectatedPlayerName_back) - 1] = '\0';
                    break;
                }
            }
        }

        // 4. Find all players spectating localViewTarget (throttled to 10 Hz / 100 ms)
        if (!g_Config.info.show_spectators) {
            g_numSpectators_back = 0;
        } else if (s_lastSpecCheckMs == 0 || (loopNowMs >= s_lastSpecCheckMs && (loopNowMs - s_lastSpecCheckMs) >= 100ULL)) {
            s_lastSpecCheckMs = loopNowMs;
            g_numSpectators_back = 0;
            for (int c = 1; c <= 64; ++c) {
                if (!ctrlPtrs[c] || ctrlAlive[c] || !pawnList[c] ||
                    pawnList[c] == localViewTarget || pawnList[c] == g_localPawn_back) {
                    continue;
                }
                uintptr_t observerPawn = pawnList[c];
                uintptr_t observerServices = g_mem->Read<uintptr_t>(observerPawn + offsets::m_pObserverServices());
                if (!observerServices) continue;
                uint32_t targetHandle = g_mem->Read<uint32_t>(observerServices + offsets::m_hObserverTarget());
                uintptr_t tPawn = ResolveEntityFromHandle(entityList, targetHandle);
                if (tPawn && tPawn == localViewTarget) {
                    char specName[32] = "Unknown";
                    if (ctrlNames[c].name[0]) {
                        strncpy(specName, ctrlNames[c].name, sizeof(specName) - 1);
                        specName[sizeof(specName) - 1] = '\0';
                    }
                    int specTeam = (int)g_mem->Read<uint8_t>(ctrlPtrs[c] + offsets::m_iTeamNum());
                    if (g_numSpectators_back < 64) {
                        bool found = false;
                        for (int k = 0; k < g_numSpectators_back; ++k) {
                            if (strcmp(g_activeSpectators_back[k].name, specName) == 0) {
                                found = true;
                                break;
                            }
                        }
                        if (!found) {
                            strncpy(g_activeSpectators_back[g_numSpectators_back].name, specName, sizeof(g_activeSpectators_back[g_numSpectators_back].name) - 1);
                            g_activeSpectators_back[g_numSpectators_back].name[sizeof(g_activeSpectators_back[g_numSpectators_back].name) - 1] = '\0';
                            g_activeSpectators_back[g_numSpectators_back].team = specTeam;
                            g_numSpectators_back++;
                        }
                    }
                }
            }
        }

        static uintptr_t s_lastPlantedC4  = 0;
        static uintptr_t s_lastDroppedC4  = 0;
        static uintptr_t s_cachedWeaponC4 = 0;
        Wallbang::EdgeGlowSnapshot edgeGlowSnap{};
        const bool syncGlowActive = Wallbang::IsReady();

        uint32_t activePlantedBombIdx = 0u;
        uint32_t activeDroppedBombIdx = 0u;
        if (g_Config.visuals.bomb_esp && localCtrl) {
            bool canBombGlow = auth::VerifySession() &&
                               !VipShield::PanicGuard::IsPanicActive() &&
                               (Aegis::GetTamperReasons() == Aegis::TR_NONE);
            const bool allowC4FullScan = (s_lastC4FullScanMs == 0) ||
                (loopNowMs >= s_lastC4FullScanMs && (loopNowMs - s_lastC4FullScanMs) >= 400ULL);
            if (allowC4FullScan) s_lastC4FullScanMs = loopNowMs;

            uintptr_t activePlanted = FindActivePlantedC4(client, entityList, allowC4FullScan);

            if (s_lastPlantedC4 && s_lastPlantedC4 != activePlanted) {
                DisableEntityGlow(s_lastPlantedC4);
                s_lastPlantedC4 = 0;
            }

            if (activePlanted) {
                float blowAbs   = g_mem->Read<float>(activePlanted + offsets::m_flC4Blow());
                float timerLen  = g_mem->Read<float>(activePlanted + offsets::m_flTimerLength());
                bool  beingDef  = g_mem->Read<bool>(activePlanted + offsets::m_bBeingDefused());
                float defAbs    = g_mem->Read<float>(activePlanted + offsets::m_flDefuseCountDown());
                float defLen    = g_mem->Read<float>(activePlanted + offsets::m_flDefuseLength());
                if (!std::isfinite(timerLen) || timerLen < 10.0f || timerLen > 120.0f) timerLen = 40.0f;
                if (!std::isfinite(defLen) || defLen < 3.0f || defLen > 20.0f) defLen = 10.0f;

                float curTime = 0.0f;
                bool  hasCurTime = false;
                uintptr_t globalVars = g_mem->Read<uintptr_t>(client + offsets::dwGlobalVars());
                if (g_mem->IsValidAddress(globalVars)) {
                    // Verified on CS2 client.dll 1.42.0.1 (0xD15F75: movss xmm6, [rax+0x30])
                    static int curTimeOffset = 0x30;
                    float cand = g_mem->Read<float>(globalVars + curTimeOffset);
                    float diff = blowAbs - cand;
                    if (std::isfinite(cand) && std::isfinite(diff) && diff >= -2.0f && diff <= timerLen + 15.0f) {
                        curTime = cand;
                        hasCurTime = true;
                    } else {
                        const int possibleOffsets[] = {0x30, 0x2C, 0x34, 0x28, 0x38, 0x3C, 0x40};
                        for (int off : possibleOffsets) {
                            float testTime = g_mem->Read<float>(globalVars + off);
                            float testDiff = blowAbs - testTime;
                            if (std::isfinite(testTime) && std::isfinite(testDiff) &&
                                testDiff > 0.0f && testDiff <= timerLen + 10.0f) {
                                curTimeOffset = off;
                                curTime = testTime;
                                hasCurTime = true;
                                break;
                            }
                        }
                    }
                }

                float blowRem = hasCurTime ? (blowAbs - curTime) : 0.0f;
                float defRem  = (beingDef && hasCurTime) ? (defAbs - curTime) : 0.0f;
                if (!std::isfinite(blowRem)) blowRem = 0.0f;
                if (!std::isfinite(defRem))  defRem  = 0.0f;

                if (blowRem > -0.5f && blowRem <= timerLen + 15.0f) {
                    g_bomb_back.isPlanted      = true;
                    g_bomb_back.entityPtr      = activePlanted;
                    g_bomb_back.site           = g_mem->Read<int>(activePlanted + offsets::m_nBombSite());
                    g_bomb_back.blowTime       = std::max(0.0f, blowRem);
                    g_bomb_back.timerLength    = timerLen;
                    g_bomb_back.isBeingDefused = beingDef && (defRem > 0.0f && defRem <= defLen + 2.0f);
                    g_bomb_back.defuseTime     = g_bomb_back.isBeingDefused ? defRem : 0.0f;
                    g_bomb_back.defuseLength   = defLen;
                    g_bomb_back.sampleTickMs   = loopNowMs;

                    uintptr_t sceneNode = g_mem->Read<uintptr_t>(activePlanted + offsets::m_pGameSceneNode());
                    if (g_mem->IsValidAddress(sceneNode)) {
                        g_bomb_back.position = g_mem->Read<Vector3>(sceneNode + offsets::m_vecAbsOrigin());
                    }

                    if (canBombGlow) {
                        // Planted C4: BOTH 100% solid bright red chams AND native red outer glow halo!
                        activePlantedBombIdx = GetEntityIndexFromPtr(activePlanted);
                        if (edgeGlowSnap.count < (Wallbang::kMaxTargets + 2u)) {
                            edgeGlowSnap.items[edgeGlowSnap.count++] = { activePlanted, 0xFF1414FFu, 3, true };
                        }
                        if (!syncGlowActive) {
                            ApplyEntityGlow(activePlanted, 255, 20, 20, 255, 3);
                        }
                        s_lastPlantedC4 = activePlanted;
                    } else {
                        if (!syncGlowActive) DisableEntityGlow(activePlanted);
                    }
                } else {
                    g_bomb_back.isPlanted = false;
                    DisableEntityGlow(activePlanted);
                }
            } else {
                g_bomb_back.isPlanted = false;
            }

            // Check dropped/carried C4: instant tick-rate tracking via s_cachedWeaponC4 + 400ms fallback scan
            if (g_bomb_back.isPlanted) {
                g_bomb_back.isDropped = false;
                g_bomb_back.carrierPawnIdx = 0;
                if (s_lastDroppedC4) {
                    DisableEntityGlow(s_lastDroppedC4);
                    s_lastDroppedC4 = 0;
                }
            } else {
                auto weaponC4Tag = ENCRYPT("weapon_c4");
                auto checkWeaponC4 = [&](uintptr_t ent, uintptr_t& outDropped) -> bool {
                    if (!g_mem->IsValidAddress(ent)) return false;
                    if (!IsEntityDesignerName(ent, weaponC4Tag)) return false;
                    if (!IsLiveEntity(ent)) return false;
                    s_cachedWeaponC4 = ent;
                    uint32_t ownerHandle = g_mem->Read<uint32_t>(ent + offsets::m_hOwnerEntity());
                    if (!ownerHandle || ownerHandle == 0xFFFFFFFFu) {
                        bool alreadyPlanted = g_mem->Read<bool>(ent + 0x1F9B);
                        uintptr_t sceneNode = g_mem->Read<uintptr_t>(ent + offsets::m_pGameSceneNode());
                        if (!alreadyPlanted && g_mem->IsValidAddress(sceneNode)) {
                            Vector3 pos = g_mem->Read<Vector3>(sceneNode + offsets::m_vecAbsOrigin());
                            bool validPos = std::isfinite(pos.x) && std::isfinite(pos.y) && std::isfinite(pos.z) &&
                                            (std::fabs(pos.x) + std::fabs(pos.y) + std::fabs(pos.z) > 1.0f);
                            if (validPos) {
                                g_bomb_back.isDropped = true;
                                g_bomb_back.carrierPawnIdx = 0;
                                g_bomb_back.entityPtr = ent;
                                g_bomb_back.position  = pos;
                                outDropped = ent;
                                if (canBombGlow) {
                                    // Dropped C4: BOTH luminous golden-yellow chams AND native yellow outer glow halo!
                                    activeDroppedBombIdx = GetEntityIndexFromPtr(ent);
                                    if (edgeGlowSnap.count < (Wallbang::kMaxTargets + 2u)) {
                                        edgeGlowSnap.items[edgeGlowSnap.count++] = { ent, 0xFF00E1FFu, 3, true };
                                    }
                                    if (!syncGlowActive) {
                                        ApplyEntityGlow(ent, 255, 225, 0, 255, 3);
                                    }
                                } else {
                                    if (!syncGlowActive) DisableEntityGlow(ent);
                                }
                                return true;
                            }
                        }
                        DisableEntityGlow(ent);
                        return false;
                    } else {
                        g_bomb_back.isDropped = false;
                        g_bomb_back.carrierPawnIdx = static_cast<int>(ownerHandle & 0x7FFFu);
                        if (s_lastDroppedC4 == ent) {
                            DisableEntityGlow(ent);
                        }
                        return true;
                    }
                };

                uintptr_t activeDropped = 0;
                bool resolvedC4 = false;
                if (s_lastDroppedC4 && checkWeaponC4(s_lastDroppedC4, activeDropped)) {
                    resolvedC4 = true;
                } else if (s_cachedWeaponC4 && s_cachedWeaponC4 != s_lastDroppedC4 && checkWeaponC4(s_cachedWeaponC4, activeDropped)) {
                    resolvedC4 = true;
                }
                if (!resolvedC4 && allowC4FullScan && entityList) {
                    s_cachedWeaponC4 = 0;
                    g_bomb_back.isDropped = false;
                    g_bomb_back.carrierPawnIdx = 0;
                    static uint8_t s_dropChunkBuf[512 * 0x70];
                    for (int chunkIdx = 0; chunkIdx < 4; ++chunkIdx) {
                        uintptr_t sub = chunkPtrs[chunkIdx];
                        if (!g_mem->IsValidAddress(sub)) continue;
                        if (!g_mem->ReadRaw(sub, s_dropChunkBuf, sizeof(s_dropChunkBuf))) continue;
                        int startSlot = (chunkIdx == 0) ? 65 : 0;
                        for (int slot = startSlot; slot < 512; ++slot) {
                            int globalIdx = chunkIdx * 512 + slot;
                            uintptr_t ent = *reinterpret_cast<const uintptr_t*>(s_dropChunkBuf + static_cast<size_t>(slot) * 0x70u);
                            if (!g_mem->IsValidAddress(ent)) {
                                s_nonDropC4Cache[globalIdx] = 0;
                                continue;
                            }
                            if (s_nonDropC4Cache[globalIdx] == ent) continue;
                            if (checkWeaponC4(ent, activeDropped)) {
                                resolvedC4 = true;
                                break;
                            }
                            s_nonDropC4Cache[globalIdx] = ent;
                        }
                        if (resolvedC4) break;
                    }
                    if (s_lastDroppedC4 && s_lastDroppedC4 != activeDropped) {
                        DisableEntityGlow(s_lastDroppedC4);
                    }
                    s_lastDroppedC4 = activeDropped;
                } else if (resolvedC4) {
                    if (s_lastDroppedC4 && s_lastDroppedC4 != activeDropped) {
                        DisableEntityGlow(s_lastDroppedC4);
                    }
                    s_lastDroppedC4 = activeDropped;
                }
            }
        } else {
            if (s_lastPlantedC4) {
                DisableEntityGlow(s_lastPlantedC4);
                s_lastPlantedC4 = 0;
            }
            if (s_lastDroppedC4) {
                DisableEntityGlow(s_lastDroppedC4);
                s_lastDroppedC4 = 0;
            }
            s_cachedWeaponC4 = 0;
        }
        Chams::PublishPlantedBombIndex(activePlantedBombIdx);
        Chams::PublishDroppedBombIndex(activeDroppedBombIdx);

        s_missingLocalFrames = 0;
        if (!localCtrl) { // match ended / map change: do not touch entities
            Chams::ClearEnemySet();
            Wallbang::ClearTargets();
            Wallbang::ClearEdgeGlowTargets();
            Wallbang::ClearGrenadePreviews();
            for (int i = 0; i < kMaxPlayers; ++i) g_players_back[i].valid = false;
            g_bomb_back.isPlanted = false; g_bomb_back.isDropped = false;
            g_grenades_back.count = 0u;
            g_vipExtras_back = VipExtras::VipExtrasSnapshot{};
            { std::lock_guard<std::mutex> lk(g_ESPDataMutex); for (int i = 0; i < kMaxPlayers; ++i) g_players[i].valid = false; g_bomb = g_bomb_back; g_grenades.count = 0u; g_vipExtras = VipExtras::VipExtrasSnapshot{}; g_espDataSeq.fetch_add(1u, std::memory_order_release); }
            for (int s = 0; s < 10 && g_ESPThreadRunning.load(std::memory_order_acquire); ++s) {
                Sleep(10);
            }
            continue;
        }
        bool isDM = s_cachedIsDM;
        const bool sessionValidNow = auth::VerifySession();
        const bool allowGameMutations = sessionValidNow;
        Chams::SetSessionAuthorized(allowGameMutations);
        // Keep Wallbang authorized for read-only TraceShape/Smoke visibility in Safe Mode
        Wallbang::SetSessionAuthorized(sessionValidNow);
        uint32_t chamsEnemyIndices[64] = {};
        size_t   chamsEnemyCount = 0;
        uint32_t chamsTeammateIndices[256] = {};
        size_t   chamsTeammateCount = 0;
        auto pushTeammateIdx = [&](uint32_t idx) {
            uint32_t e = idx & 0x7FFFu;
            if (e > 0u && e < 32768u && chamsTeammateCount < 256u) {
                chamsTeammateIndices[chamsTeammateCount++] = e;
            }
        };
        static uint32_t  s_cachedFgIndices[512] = {};
        static size_t    s_cachedFgCount        = 0;
        static ULONGLONG s_lastFgRefreshMs      = 0;
        static uintptr_t s_scrubbedTeamPawn[65] = {};
        static ULONGLONG s_scrubbedTeamMs[65]   = {};
        static uint32_t  s_cachedWepHandle[65]  = {};
        static short     s_cachedWepId[65]      = {};

        const bool chamsActive = Chams::IsReady();
        const bool collectForegroundMask = chamsActive && g_Config.visuals.wallhack &&
                                           (g_Config.visuals.chams_occluded || g_Config.visuals.chams_smoke) && sessionValidNow;
        const bool refreshFgNow = collectForegroundMask &&
            (s_lastFgRefreshMs == 0 || (loopNowMs >= s_lastFgRefreshMs && (loopNowMs - s_lastFgRefreshMs) >= 100ULL));
        if (refreshFgNow) {
            s_lastFgRefreshMs = loopNowMs;
            s_cachedFgCount = 0;
        }

        auto pushFgIdx = [&](uint32_t idx) {
            uint32_t e = idx & 0x7FFFu;
            if (e == 0u || e >= 32768u || s_cachedFgCount >= 512u) return;
            for (size_t k = 0; k < s_cachedFgCount; ++k) {
                if (s_cachedFgIndices[k] == e) return;
            }
            s_cachedFgIndices[s_cachedFgCount++] = e;
        };
        // Minimal 10 Hz foreground mask: ALL ENEMY weapons + attached scene-node gear (defuser, wearables, holstered items; NEVER teammates!)
        // Offsets verified against CS2 1.42.0.1 client.dll schema:
        //   CPlayer_WeaponServices: m_hMyWeapons=+0x48 (+0x50 ptr), m_hActiveWeapon=+0x60, m_hLastWeapon=+0x64
        //   CGameSceneNode: m_pOwner=+0x30, m_pChild=+0x40, m_pNextSibling=+0x48
        auto collectEnemyWeaponForRestore = [&](uintptr_t pawnPtr, uint32_t pawnEntIdx, uintptr_t pawnSceneNode) {
            if (!refreshFgNow) return;
            uintptr_t ws = g_mem->Read<uintptr_t>(pawnPtr + offsets::m_pWeaponServices());
            if (ws && ws >= 0x10000) {
                uint32_t hAct = g_mem->Read<uint32_t>(ws + offsets::m_hActiveWeapon());
                if (hAct && hAct != 0xFFFFFFFFu) pushFgIdx(hAct);
                uint32_t hLast = g_mem->Read<uint32_t>(ws + 0x64);
                if (hLast && hLast != 0xFFFFFFFFu && hLast != hAct) pushFgIdx(hLast);
                int32_t cnt = g_mem->Read<int32_t>(ws + 0x48);
                uintptr_t arr = g_mem->Read<uintptr_t>(ws + 0x50);
                if (cnt > 0 && cnt <= 32 && arr >= 0x10000) {
                    uint32_t wepHandles[32] = {};
                    if (g_mem->ReadRaw(arr, wepHandles, static_cast<size_t>(cnt) * sizeof(uint32_t))) {
                        for (int w = 0; w < cnt; ++w) {
                            uint32_t hw = wepHandles[w];
                            if (hw && hw != 0xFFFFFFFFu && hw != hAct && hw != hLast) {
                                pushFgIdx(hw);
                            }
                        }
                    }
                }
            }
            if (pawnSceneNode && pawnSceneNode >= 0x10000) {
                uintptr_t childNode = g_mem->Read<uintptr_t>(pawnSceneNode + 0x40); // CGameSceneNode::m_pChild
                for (int step = 0; step < 16 && childNode && childNode >= 0x10000; ++step) {
                    uintptr_t childOwner = g_mem->Read<uintptr_t>(childNode + 0x30); // CGameSceneNode::m_pOwner
                    if (childOwner && childOwner >= 0x10000 && childOwner != pawnPtr) {
                        uint32_t childIdx = GetEntityIndexFromPtr(childOwner);
                        if (childIdx != 0u && childIdx != pawnEntIdx) {
                            pushFgIdx(childIdx);
                        }
                    }
                    uintptr_t nextNode = g_mem->Read<uintptr_t>(childNode + 0x48); // CGameSceneNode::m_pNextSibling
                    if (nextNode == childNode) break;
                    childNode = nextNode;
                }
            }
        };

        // Track native-glowed pawns (fallback-only if Chams did not init)
        static bool s_prevWallhack = false;
        const bool forceScrubAll = (s_prevWallhack && !g_Config.visuals.wallhack);
        s_prevWallhack = g_Config.visuals.wallhack;
        if (forceScrubAll) {
            Wallbang::PublishEdgeGlowTargets(edgeGlowSnap);
        }

        auto clearSlotGlowIfNeeded = [&](int slot, uintptr_t curPawn) {
            if (s_glowedPawn[slot] != 0) {
                DisablePawnAndWeaponsGlow(s_glowedPawn[slot], entityList);
                if (curPawn && curPawn != s_glowedPawn[slot]) {
                    DisablePawnAndWeaponsGlow(curPawn, entityList);
                }
                s_glowedPawn[slot] = 0;
                s_glowedCol[slot]  = 0;
            } else if (forceScrubAll && curPawn) {
                DisablePawnAndWeaponsGlow(curPawn, entityList);
            }
        };

        Wallbang::TargetSnapshot wbSnap{};
        GrenadeESP::GrenadeHolderBatch grenadeHolders{};
        g_vipExtras_back.showSniperCrosshair = false;
        if ((g_Config.visuals.grenade_esp || g_Config.visuals.sniper_crosshair) &&
            sessionValidNow && g_localPawn_back) {
            short localWepId = 0;
            uintptr_t localWs = g_mem->Read<uintptr_t>(g_localPawn_back + offsets::m_pWeaponServices());
            if (localWs) {
                uint32_t localWepH = g_mem->Read<uint32_t>(localWs + offsets::m_hActiveWeapon());
                uintptr_t localWep = ResolveEntityFromHandleCached(chunkPtrs, localWepH);
                if (localWep) {
                    uintptr_t attrMgr = offsets::m_AttributeManager();
                    uintptr_t itemDef = offsets::m_iItemDefinitionIndex();
                    localWepId = (attrMgr && itemDef) ? g_mem->Read<short>(localWep + attrMgr + 0x50 + itemDef) : 0;
                    if (g_Config.visuals.grenade_esp) {
                        GrenadeESP::GrenadeType localGType = GrenadeESP::GrenadeTypeFromWeaponId(localWepId);
                        if (localGType != GrenadeESP::GrenadeType::None) {
                            auto& out = grenadeHolders.items[0];
                            out.pawnPtr   = g_localPawn_back;
                            out.weaponPtr = localWep;
                            out.type      = localGType;
                            out.active    = true;
                            grenadeHolders.count = 1u;
                        }
                    }
                    if (g_Config.visuals.sniper_crosshair && VipExtras::IsSniperWeaponId(localWepId)) {
                        uintptr_t scopedOff = offsets::m_bIsScoped();
                        bool isScoped = scopedOff ? g_mem->Read<bool>(g_localPawn_back + scopedOff) : false;
                        g_vipExtras_back.showSniperCrosshair = !isScoped;
                    }
                }
            }
        }

        const bool wantTraceSnap = g_Config.visuals.wallhack &&
                                   (g_Config.visuals.chams_occluded || g_Config.visuals.chams_visible || g_Config.visuals.chams_smoke) &&
                                   sessionValidNow;
        uintptr_t viewEyePawn = (localViewTarget && IsLiveEntity(localViewTarget)) ? localViewTarget : g_localPawn_back;
        if (wantTraceSnap && viewEyePawn && IsLiveEntity(viewEyePawn)) {
            wbSnap.localPawn = viewEyePawn;
            Vector3 viewOff = g_mem->Read<Vector3>(viewEyePawn + Wallbang::kOffViewOffset);
            float vz = (std::isfinite(viewOff.z) && viewOff.z >= 15.0f && viewOff.z <= 85.0f) ? viewOff.z : 64.0f;
            float vx = (std::isfinite(viewOff.x) && std::fabs(viewOff.x) < 32.0f) ? viewOff.x : 0.0f;
            float vy = (std::isfinite(viewOff.y) && std::fabs(viewOff.y) < 32.0f) ? viewOff.y : 0.0f;
            wbSnap.localEye = { g_localPos_back.x + vx, g_localPos_back.y + vy, g_localPos_back.z + vz };
        }

        for (int c = 1; c <= 64; ++c) {
            uintptr_t controller = ctrlPtrs[c];
            if (!controller) {
                clearSlotGlowIfNeeded(c, 0);
                continue;
            }

            bool isAlive = ctrlAlive[c];
            uint32_t pawnHandle = isAlive ? pawnHandles[c] : g_mem->Read<uint32_t>(controller + offsets::m_hPlayerPawn());
            if (!pawnHandle || pawnHandle == 0xFFFFFFFF) {
                clearSlotGlowIfNeeded(c, 0);
                continue;
            }

            uint32_t i = pawnHandle & 0x7FFF;
            if (i == 0 || i >= 32768) {
                clearSlotGlowIfNeeded(c, 0);
                continue;
            }

            uintptr_t pawn = isAlive ? pawnList[c] : ResolveEntityFromHandleCached(chunkPtrs, pawnHandle);
            if (!pawn || pawn < 0x10000) {
                clearSlotGlowIfNeeded(c, 0);
                continue;
            }

            // Never glow or render ESP on our own pawn or the pawn we are currently spectating/controlling
            if (pawn == g_localPawn_back || pawn == localViewTarget) {
                clearSlotGlowIfNeeded(c, pawn);
                pushTeammateIdx(i);
                continue;
            }

            // Batch-read pawn health, gameSceneNode, and team in a single ReadRaw syscall when contiguous
            const uintptr_t offHp   = offsets::m_iHealth();
            const uintptr_t offNode = offsets::m_pGameSceneNode();
            const uintptr_t offTeam = offsets::m_iTeamNum_pawn();
            int health = 0;
            uintptr_t gameSceneNode = 0;
            int team = 0;
            bool pawnBatched = false;
            if (offHp && offNode && offTeam) {
                const uintptr_t minOff = std::min({offHp, offNode, offTeam});
                const uintptr_t maxEnd = std::max({offHp + sizeof(int), offNode + sizeof(uintptr_t), offTeam + sizeof(uint8_t)});
                const size_t span = static_cast<size_t>(maxEnd - minOff);
                if (span <= 0x200u) {
                    uint8_t pawnHdrBuf[0x200]{};
                    if (g_mem->ReadRaw(pawn + minOff, pawnHdrBuf, span)) {
                        std::memcpy(&health,        pawnHdrBuf + (offHp   - minOff), sizeof(int));
                        std::memcpy(&gameSceneNode, pawnHdrBuf + (offNode - minOff), sizeof(uintptr_t));
                        team = static_cast<int>(pawnHdrBuf[offTeam - minOff]);
                        pawnBatched = true;
                    }
                }
            }
            if (!pawnBatched) {
                health = g_mem->Read<int>(pawn + offHp);
            }
            if (health <= 0 || health > 1000000) {
                clearSlotGlowIfNeeded(c, pawn);
                continue;
            }

            // Record every live player pawn (teammates + enemies) so visibility rays natively skip foreground players
            if (wantTraceSnap && wbSnap.allPlayerCount < Wallbang::kMaxTargets) {
                wbSnap.allPlayerPawns[wbSnap.allPlayerCount]   = pawn;
                wbSnap.allPlayerIndices[wbSnap.allPlayerCount] = i;
                ++wbSnap.allPlayerCount;
            }

            if (!pawnBatched) {
                gameSceneNode = g_mem->Read<uintptr_t>(pawn + offNode);
            }
            if (!gameSceneNode) continue;

            if (!pawnBatched) {
                team = (int)g_mem->Read<uint8_t>(pawn + offTeam);
            }
            int ctrlTeam = (int)g_mem->Read<uint8_t>(controller + offsets::m_iTeamNum());
            int resolvedTeam = (team >= 2 && team <= 3) ? team : ctrlTeam;
            if (resolvedTeam < 2 || resolvedTeam > 3) {
                clearSlotGlowIfNeeded(c, pawn);
                continue;
            }

            bool isTeammate = false;
            if (!isDM) {
                if (g_localTeam_back >= 2 && g_localTeam_back <= 3) {
                    bool teamMismatch = (team >= 2 && team <= 3 && ctrlTeam >= 2 && ctrlTeam <= 3 && team != ctrlTeam);
                    isTeammate = teamMismatch || (resolvedTeam == g_localTeam_back) || (team == g_localTeam_back) || (ctrlTeam == g_localTeam_back);
                } else {
                    isTeammate = true;
                }
            }

            if (isTeammate) {
                clearSlotGlowIfNeeded(c, pawn);
                pushTeammateIdx(i);
                // Also include teammate's active weapon so CS2 spectator glow never lights up teammate gear
                uintptr_t wsTm = g_mem->Read<uintptr_t>(pawn + offsets::m_pWeaponServices());
                if (wsTm && wsTm >= 0x10000) {
                    uint32_t hActTm = g_mem->Read<uint32_t>(wsTm + offsets::m_hActiveWeapon());
                    if (hActTm && hActTm != 0xFFFFFFFFu) pushTeammateIdx(hActTm);
                }
                // Strictly scrub any native/spectator glow on teammates (every tick when dead/spectating!)
                const ULONGLONG scrubIntervalMs = localIsAliveNow ? 1000ULL : 0ULL;
                if (s_scrubbedTeamPawn[c] != pawn ||
                    (loopNowMs >= s_scrubbedTeamMs[c] && (loopNowMs - s_scrubbedTeamMs[c]) >= scrubIntervalMs)) {
                    DisablePawnAndWeaponsGlow(pawn, entityList);
                    s_scrubbedTeamPawn[c] = pawn;
                    s_scrubbedTeamMs[c]   = loopNowMs;
                }
                continue;
            }
            team = resolvedTeam;

            // Only enemy held weapons + attached gear enter foreground restore mask (NEVER teammates!)
            collectEnemyWeaponForRestore(pawn, static_cast<uint32_t>(i), gameSceneNode);

            short wepId = 0;
            int wepClip = -1;
            int wepMax  = 0;
            bool wepReload = false;
            uintptr_t activeWepPtr = 0;
            if (g_Config.visuals.weapon || g_Config.visuals.ammo_esp || g_Config.visuals.grenade_esp) {
                uintptr_t weaponServices = g_mem->Read<uintptr_t>(pawn + offsets::m_pWeaponServices());
                if (weaponServices) {
                    uint32_t activeWeaponHandle = g_mem->Read<uint32_t>(weaponServices + offsets::m_hActiveWeapon());
                    uintptr_t weapon = 0;
                    if (activeWeaponHandle != 0u && activeWeaponHandle == s_cachedWepHandle[c] && s_cachedWepId[c] != 0) {
                        wepId = s_cachedWepId[c];
                        if (g_Config.visuals.ammo_esp ||
                            (g_Config.visuals.grenade_esp && GrenadeESP::GrenadeTypeFromWeaponId(wepId) != GrenadeESP::GrenadeType::None)) {
                            weapon = ResolveEntityFromHandleCached(chunkPtrs, activeWeaponHandle);
                        }
                    } else if ((weapon = ResolveEntityFromHandleCached(chunkPtrs, activeWeaponHandle)) != 0) {
                        uintptr_t attrMgr = offsets::m_AttributeManager();
                        uintptr_t itemDef = offsets::m_iItemDefinitionIndex();
                        if (attrMgr && itemDef) {
                            wepId = g_mem->Read<short>(weapon + attrMgr + 0x50 + itemDef);
                        }
                        if (wepId == 0 && !attrMgr) {
                            wepId = g_mem->Read<short>(weapon + 0x11A8 + 0x50 + 0x1BA);
                            if (wepId == 0) wepId = g_mem->Read<short>(weapon + 0x1200 + 0x50 + 0x1BA);
                            if (wepId == 0) wepId = g_mem->Read<short>(weapon + 0x1098 + 0x50 + 0x1BA);
                            if (wepId == 0) wepId = g_mem->Read<short>(weapon + 0x10A8 + 0x50 + 0x1BA);
                        }
                        s_cachedWepHandle[c] = activeWeaponHandle;
                        s_cachedWepId[c]     = wepId;
                    }
                    activeWepPtr = weapon;
                    if (g_Config.visuals.ammo_esp && weapon) {
                        wepMax = GrenadeESP::GetWeaponMaxClip(wepId);
                        uintptr_t clipOff = offsets::m_iClip1();
                        if (wepMax > 0 && clipOff) {
                            int32_t rawClip = g_mem->Read<int32_t>(weapon + clipOff);
                            if (rawClip >= 0 && rawClip <= 250) {
                                wepClip = rawClip;
                                if (wepClip > wepMax) wepMax = wepClip;
                            }
                            uintptr_t reloadOff = offsets::m_bInReload();
                            if (reloadOff) {
                                wepReload = g_mem->Read<bool>(weapon + reloadOff);
                            }
                        }
                    }
                }
            }

            bool dormant = g_mem->Read<bool>(gameSceneNode + offsets::m_bDormant());

            PlayerData& pd = g_players_back[c];
            pd.valid = true;
            validPawns++;
            pd.isDormant = dormant;
            pd.health = health;
            pd.pawnIdx = static_cast<int>(i);

            pd.team = team;
            pd.pawn = pawn;
            pd.weaponId = wepId;
            pd.ammoClip = wepClip;
            pd.ammoMax = wepMax;
            pd.isReloading = wepReload;
            
            Vector3 pos = g_mem->Read<Vector3>(pawn + offsets::m_vOldOrigin());
            if (!std::isfinite(pos.x) || !std::isfinite(pos.y) || !std::isfinite(pos.z) ||
                (pos.x == 0.0f && pos.y == 0.0f && pos.z == 0.0f)) {
                pd.valid = false;
                continue;
            }
            pd.position = pos;
            pd.hasBones = false;
            pd.boneArrayPtr = 0;

            if (c > 0 && c < 65 && ctrlNames[c].name[0]) {
                strncpy(pd.name, ctrlNames[c].name, sizeof(pd.name) - 1);
                pd.name[sizeof(pd.name) - 1] = '\0';
            } else {
                pd.name[0] = 0;
            }
            pd.spotted = false;

            // Full parity with ESP: every alive enemy (health > 0 already verified above) gets Chams
            bool whAllowed = g_Config.visuals.wallhack && sessionValidNow;
            if (whAllowed && !isDM) {
                if (g_localTeam_back < 2 || g_localTeam_back > 3 || team == g_localTeam_back) {
                    whAllowed = false;
                }
            }
            if (whAllowed) {
                if (chamsActive) {
                    if (chamsEnemyCount < 64u) {
                        chamsEnemyIndices[chamsEnemyCount++] = i;
                    }
                }
                // Zero CGlowProperty writes on player pawns (eliminates 64 Hz CS2 edge-flicker & WriteGuard syscalls!)
                clearSlotGlowIfNeeded(c, pawn);
            } else {
                clearSlotGlowIfNeeded(c, pawn);
            }

            float dx = pos.x - g_localPos_back.x;
            float dy = pos.y - g_localPos_back.y;
            float dz = pos.z - g_localPos_back.z;
            float playerDist = std::sqrt(dx*dx + dy*dy + dz*dz);
            float t = playerDist / 3000.0f;
            if (t > 1.0f) t = 1.0f;
            pd.distFactor = t;

            if (g_Config.visuals.skeleton || g_Config.visuals.box || g_Config.visuals.health ||
                g_Config.visuals.weapon || (whAllowed && wantTraceSnap)) {
                uintptr_t boneArrayPtr = g_mem->Read<uintptr_t>(gameSceneNode + offsets::m_modelState() + offsets::m_boneArray());
                if (boneArrayPtr >= 0x10000 && boneArrayPtr <= 0x00007FFFFFFFFFFFULL) {
                    char boneData[30 * 32];
                    if (g_mem->ReadRaw(boneArrayPtr, boneData, sizeof(boneData))) {
                        // Validate head bone to ensure it's not garbage data
                        Vector3 headTest = *reinterpret_cast<Vector3*>(&boneData[bones::HEAD * 32]);
                        if (std::isfinite(headTest.x) && std::isfinite(headTest.y) && std::isfinite(headTest.z) &&
                            headTest.z > pd.position.z && headTest.z < pd.position.z + 90.0f) {
                            pd.boneArrayPtr = boneArrayPtr;
                            for (int b = 0; b < bones::MAX_BONE_INDEX; ++b) {
                                pd.bonePositions[b] = *reinterpret_cast<Vector3*>(&boneData[b * 32]);
                            }
                            pd.hasBones = true;
                            pd.hadBonesLastFrame = true;
                        }
                    }
                }
            }

            if (whAllowed && wantTraceSnap && wbSnap.localPawn &&
                wbSnap.targetCount < Wallbang::kMaxTargets) {
                Wallbang::TargetSample& ts = wbSnap.targets[wbSnap.targetCount++];
                ts.pawnIdx = i;
                ts.pawnPtr = pawn;
                ts.armor   = 0;
                if (pd.hasBones) {
                    auto safeBone = [&](int boneIdx, float fallbackDx, float fallbackDz) -> Wallbang::Vec3 {
                        const Vector3& b = pd.bonePositions[boneIdx];
                        if (std::isfinite(b.x) && std::isfinite(b.y) && std::isfinite(b.z)) {
                            float relX = b.x - pos.x;
                            float relY = b.y - pos.y;
                            float relZ = b.z - pos.z;
                            if (relZ >= 4.0f && relZ <= 86.0f && (relX * relX + relY * relY) <= 2025.0f) {
                                return { b.x, b.y, b.z };
                            }
                        }
                        return { pos.x + fallbackDx, pos.y, pos.z + fallbackDz };
                    };
                    Wallbang::Vec3 hd = safeBone(bones::HEAD,        0.0f, 64.0f);
                    Wallbang::Vec3 ch = safeBone(bones::SPINE_1,     0.0f, 46.0f);
                    Wallbang::Vec3 pv = safeBone(bones::PELVIS,      0.0f, 34.0f);
                    Wallbang::Vec3 al = safeBone(bones::ARM_UPPER_L, -11.0f, 52.0f);
                    Wallbang::Vec3 ar = safeBone(bones::ARM_UPPER_R,  11.0f, 52.0f);
                    Wallbang::Vec3 kl = safeBone(bones::LEG_LOWER_L, -6.0f, 18.0f);
                    Wallbang::Vec3 kr = safeBone(bones::LEG_LOWER_R,  6.0f, 18.0f);
                    ts.chest                       = ch;
                    ts.head                        = hd;
                    ts.hasHead                     = true;
                    ts.hullPts[Wallbang::kHullHead]   = hd;
                    ts.hullPts[Wallbang::kHullChest]  = ch;
                    ts.hullPts[Wallbang::kHullPelvis] = pv;
                    ts.hullPts[Wallbang::kHullArmL]   = al;
                    ts.hullPts[Wallbang::kHullArmR]   = ar;
                    ts.hullPts[Wallbang::kHullKneeL]  = kl;
                    ts.hullPts[Wallbang::kHullKneeR]  = kr;
                    ts.hullCount                   = Wallbang::kHullPointCount;
                } else {
                    ts.chest                       = { pos.x, pos.y, pos.z + 44.0f };
                    ts.head                        = { pos.x, pos.y, pos.z + 64.0f };
                    ts.hasHead                     = true;
                    ts.hullPts[Wallbang::kHullHead]   = { pos.x, pos.y, pos.z + 64.0f };
                    ts.hullPts[Wallbang::kHullChest]  = { pos.x, pos.y, pos.z + 46.0f };
                    ts.hullPts[Wallbang::kHullPelvis] = { pos.x, pos.y, pos.z + 34.0f };
                    ts.hullPts[Wallbang::kHullArmL]   = { pos.x - 11.0f, pos.y, pos.z + 52.0f };
                    ts.hullPts[Wallbang::kHullArmR]   = { pos.x + 11.0f, pos.y, pos.z + 52.0f };
                    ts.hullPts[Wallbang::kHullKneeL]  = { pos.x - 6.0f,  pos.y, pos.z + 18.0f };
                    ts.hullPts[Wallbang::kHullKneeR]  = { pos.x + 6.0f,  pos.y, pos.z + 18.0f };
                    ts.hullCount                   = Wallbang::kHullPointCount;
                }
            }
        }
        // --- VIP Grenade Tracker & Ballistic Predictor (20 Hz entity discovery + 120 Hz live trail, zero heap allocs) ---
        g_grenades_back.count = 0u;
        if (g_Config.visuals.grenade_esp && sessionValidNow && entityList) {
            struct TrackedGrenade {
                uintptr_t   entityPtr        = 0;
                uint32_t    entIndex         = 0;
                GrenadeESP::GrenadeType type = GrenadeESP::GrenadeType::None;
                bool        isSelf           = false;
                bool        isEnemy          = false;
                bool        seen             = false;
                bool        detonated        = false;
                ULONGLONG   firstSeenMs      = 0ULL;
                ULONGLONG   detonateTickMs   = 0ULL;
                float       floorEstimateZ   = 0.0f;
                bool        hasFloorEst      = false;
                uint16_t    trailCount       = 0u;
                GrenadeESP::Vec3 trail[GrenadeESP::kMaxTrailPoints]{};
            };
            static TrackedGrenade s_tracked[GrenadeESP::kMaxGrenades]{};
            static size_t         s_trackedCount = 0u;
            static ULONGLONG      s_lastGrenadeScanMs = 0ULL;

            auto readDesignerName = [&](uintptr_t ent, char (&outName)[32]) -> bool {
                outName[0] = '\0';
                uintptr_t identity = g_mem->Read<uintptr_t>(ent + 0x10);
                if (!g_mem->IsValidAddress(identity)) return false;
                if (g_mem->Read<uintptr_t>(identity) != ent) return false;
                uintptr_t namePtr = g_mem->Read<uintptr_t>(identity + 0x20);
                if (!g_mem->IsValidAddress(namePtr)) return false;
                if (!g_mem->ReadRaw(namePtr, outName, sizeof(outName) - 1)) return false;
                outName[sizeof(outName) - 1] = '\0';
                return outName[0] != '\0';
            };

            auto classifyThrower = [&](uintptr_t ent, bool& outSelf, bool& outEnemy, float& outFloorZ, bool& outHasFloor) {
                outSelf = false;
                outEnemy = false;
                outFloorZ = g_localPos_back.z;
                outHasFloor = std::isfinite(g_localPos_back.z);

                uintptr_t throwerOff = offsets::m_hThrower();
                uint32_t hThrower = throwerOff ? g_mem->Read<uint32_t>(ent + throwerOff) : 0u;
                if (!hThrower || hThrower == 0xFFFFFFFFu) {
                    uintptr_t ownerOff = offsets::m_hOwnerEntity();
                    if (ownerOff) hThrower = g_mem->Read<uint32_t>(ent + ownerOff);
                }
                if (hThrower && hThrower != 0xFFFFFFFFu) {
                    uintptr_t throwerPawn = ResolveEntityFromHandleCached(chunkPtrs, hThrower);
                    if (throwerPawn) {
                        if (throwerPawn == g_localPawn_back) {
                            outSelf = true;
                            outEnemy = false;
                            outFloorZ = g_localPos_back.z;
                            outHasFloor = std::isfinite(outFloorZ);
                            return;
                        }
                        int tTeam = g_mem->Read<int>(throwerPawn + offsets::m_iTeamNum_pawn());
                        if (isDM || (g_localTeam_back >= 2 && g_localTeam_back <= 3 && tTeam >= 2 && tTeam <= 3 && tTeam != g_localTeam_back)) {
                            outEnemy = true;
                        }
                        Vector3 tPos = g_mem->Read<Vector3>(throwerPawn + offsets::m_vOldOrigin());
                        if (std::isfinite(tPos.z)) {
                            outFloorZ = tPos.z;
                            outHasFloor = true;
                        }
                    }
                }
            };

            // 1. Batch-read non-null entity chunks (1 ReadRaw/chunk + diff cache -> ~3 syscalls instead of 12,000!)
            static uint8_t   s_chunkBuf[512u * 0x70u]{};
            static uintptr_t s_seenEntByIdx[32u * 512u]{};
            if (s_lastGrenadeScanMs == 0ULL || loopNowMs < s_lastGrenadeScanMs || (loopNowMs - s_lastGrenadeScanMs) >= 80ULL) {
                s_lastGrenadeScanMs = loopNowMs;
                for (uint32_t chunkIdx = 0u; chunkIdx < 32u; ++chunkIdx) {
                    uintptr_t chunk = chunkPtrs[chunkIdx];
                    if (!chunk) continue;
                    if (!g_mem->ReadRaw(chunk, s_chunkBuf, sizeof(s_chunkBuf))) continue;
                    uint32_t startLocal = (chunkIdx == 0u) ? 65u : 0u;
                    for (uint32_t li = startLocal; li < 512u; ++li) {
                        uint32_t entIdx = (chunkIdx << 9) | li;
                        const uint8_t* slot = s_chunkBuf + static_cast<size_t>(li) * 0x70u;
                        uintptr_t ent = 0;
                        std::memcpy(&ent, slot, sizeof(ent));
                        if (!g_mem->IsValidAddress(ent)) {
                            s_seenEntByIdx[entIdx] = 0;
                            continue;
                        }
                        if (s_seenEntByIdx[entIdx] == ent) continue; // static map prop/door already inspected!
                        s_seenEntByIdx[entIdx] = ent;

                        bool alreadyTracked = false;
                        for (size_t k = 0; k < s_trackedCount; ++k) {
                            if (s_tracked[k].entityPtr == ent) { alreadyTracked = true; break; }
                        }
                        if (alreadyTracked) continue;

                        uintptr_t namePtr = 0;
                        std::memcpy(&namePtr, slot + 0x20u, sizeof(namePtr));
                        if (!g_mem->IsValidAddress(namePtr)) continue;
                        char dName[32]{};
                        if (!g_mem->ReadRaw(namePtr, dName, sizeof(dName) - 1)) continue;
                        dName[sizeof(dName) - 1] = '\0';

                        GrenadeESP::GrenadeType gType = GrenadeESP::ClassifyGrenadeDesignerName(dName);
                        if (gType == GrenadeESP::GrenadeType::None) continue;

                        if (gType == GrenadeESP::GrenadeType::Molotov) {
                            uintptr_t incOff = offsets::m_bIsIncGrenade();
                            if (incOff && g_mem->Read<bool>(ent + incOff)) {
                                gType = GrenadeESP::GrenadeType::Incendiary;
                            }
                        }

                        if (s_trackedCount < GrenadeESP::kMaxGrenades) {
                            TrackedGrenade& tg = s_tracked[s_trackedCount++];
                            tg = TrackedGrenade{};
                            tg.entityPtr   = ent;
                            tg.entIndex    = entIdx;
                            tg.type        = gType;
                            tg.firstSeenMs = loopNowMs;
                            classifyThrower(ent, tg.isSelf, tg.isEnemy, tg.floorEstimateZ, tg.hasFloorEst);
                        }
                    }
                }
            }

            // 2. Update all tracked grenades at full reader cadence (~120 Hz) and publish snapshot
            float curTimeSec = 0.0f;
            bool hasCurTimeSec = false;
            uintptr_t gvPtr = g_mem->Read<uintptr_t>(client + offsets::dwGlobalVars());
            if (g_mem->IsValidAddress(gvPtr)) {
                float ct = g_mem->Read<float>(gvPtr + 0x30);
                if (std::isfinite(ct) && ct > 0.0f && ct < 1000000.0f) {
                    curTimeSec = ct;
                    hasCurTimeSec = true;
                }
            }

            const uintptr_t offNode      = offsets::m_pGameSceneNode();
            const uintptr_t offAbsOrg    = offsets::m_vecAbsOrigin();
            const uintptr_t offVel       = offsets::m_vecAbsVelocity();
            const uintptr_t offExpl      = offsets::m_bExplodeEffectBegan();
            const uintptr_t offDidSmoke  = offsets::m_bDidSmokeEffect();
            const uintptr_t offSmokeTick = offsets::m_nSmokeEffectTickBegin();
            const uintptr_t offSmokePos  = offsets::m_vSmokeDetonationPos();
            const uintptr_t offFireTick  = offsets::m_nFireEffectTickBegin();

            size_t writeIdx = 0u;
            for (size_t k = 0; k < s_trackedCount; ++k) {
                TrackedGrenade& tg = s_tracked[k];
                char dName[32]{};
                if (!readDesignerName(tg.entityPtr, dName) ||
                    GrenadeESP::ClassifyGrenadeDesignerName(dName) == GrenadeESP::GrenadeType::None) {
                    continue; // entity destroyed
                }

                uintptr_t node = offNode ? g_mem->Read<uintptr_t>(tg.entityPtr + offNode) : 0;
                if (!g_mem->IsValidAddress(node)) continue;
                Vector3 rawPos = g_mem->Read<Vector3>(node + offAbsOrg);
                GrenadeESP::Vec3 pos{ rawPos.x, rawPos.y, rawPos.z };
                if (!GrenadeESP::IsFiniteVec3(pos) || (pos.x == 0.0f && pos.y == 0.0f && pos.z == 0.0f)) {
                    continue;
                }

                GrenadeESP::Vec3 vel{};
                if (offVel && tg.type != GrenadeESP::GrenadeType::Inferno) {
                    Vector3 rv = g_mem->Read<Vector3>(tg.entityPtr + offVel);
                    vel = { rv.x, rv.y, rv.z };
                    if (!GrenadeESP::IsFiniteVec3(vel)) vel = {};
                }

                bool exploded = false;
                if (tg.type == GrenadeESP::GrenadeType::HE || tg.type == GrenadeESP::GrenadeType::Flash) {
                    if (offExpl && g_mem->Read<bool>(tg.entityPtr + offExpl)) {
                        exploded = true;
                    }
                    if (exploded) continue; // already detonated HE/Flash
                }

                bool didSmoke = false;
                if (tg.type == GrenadeESP::GrenadeType::Smoke) {
                    if (offDidSmoke && g_mem->Read<bool>(tg.entityPtr + offDidSmoke)) {
                        didSmoke = true;
                        if (!tg.detonated) {
                            tg.detonated = true;
                            tg.detonateTickMs = loopNowMs;
                        }
                        if (offSmokePos) {
                            Vector3 sp = g_mem->Read<Vector3>(tg.entityPtr + offSmokePos);
                            GrenadeESP::Vec3 sPos{ sp.x, sp.y, sp.z };
                            if (GrenadeESP::IsFiniteVec3(sPos) && (std::fabs(sPos.x) + std::fabs(sPos.y) > 1.0f)) {
                                pos = sPos;
                            }
                        }
                    }
                } else if (tg.type == GrenadeESP::GrenadeType::Inferno) {
                    tg.detonated = true;
                    if (tg.detonateTickMs == 0ULL) tg.detonateTickMs = tg.firstSeenMs;
                }

                float speedSq = vel.x * vel.x + vel.y * vel.y + vel.z * vel.z;
                bool inFlight = !tg.detonated && (tg.type != GrenadeESP::GrenadeType::Inferno) && (speedSq >= 100.0f);

                // Append to 48-point trail ring buffer when grenade moved >= 4 units
                if (!tg.detonated && tg.type != GrenadeESP::GrenadeType::Inferno) {
                    bool addPt = (tg.trailCount == 0u) ||
                                 (GrenadeESP::DistSq3(tg.trail[tg.trailCount - 1u], pos) >= 16.0f);
                    if (addPt) {
                        if (tg.trailCount < GrenadeESP::kMaxTrailPoints) {
                            tg.trail[tg.trailCount++] = pos;
                        } else {
                            std::memmove(tg.trail, tg.trail + 1, (GrenadeESP::kMaxTrailPoints - 1) * sizeof(GrenadeESP::Vec3));
                            tg.trail[GrenadeESP::kMaxTrailPoints - 1] = pos;
                        }
                    }
                }

                // Compute remaining duration / fuse timer
                float totalSec = 0.0f;
                float remSec   = 0.0f;
                float aliveSec = static_cast<float>(loopNowMs - tg.firstSeenMs) * 0.001f;
                if (tg.type == GrenadeESP::GrenadeType::Smoke && didSmoke) {
                    totalSec = 18.0f;
                    int32_t beginTick = offSmokeTick ? g_mem->Read<int32_t>(tg.entityPtr + offSmokeTick) : 0;
                    if (hasCurTimeSec && beginTick > 0) {
                        float elapsed = curTimeSec - (static_cast<float>(beginTick) * (1.0f / 64.0f));
                        remSec = std::clamp(totalSec - elapsed, 0.0f, totalSec);
                    } else {
                        float elapsed = static_cast<float>(loopNowMs - tg.detonateTickMs) * 0.001f;
                        remSec = std::clamp(totalSec - elapsed, 0.0f, totalSec);
                    }
                    if (remSec <= 0.05f) continue;
                } else if (tg.type == GrenadeESP::GrenadeType::Inferno) {
                    totalSec = 7.0f;
                    int32_t fireTick = offFireTick ? g_mem->Read<int32_t>(tg.entityPtr + offFireTick) : 0;
                    if (hasCurTimeSec && fireTick > 0) {
                        float elapsed = curTimeSec - (static_cast<float>(fireTick) * (1.0f / 64.0f));
                        remSec = std::clamp(totalSec - elapsed, 0.0f, totalSec);
                    } else {
                        remSec = std::clamp(totalSec - aliveSec, 0.0f, totalSec);
                    }
                    if (remSec <= 0.05f) continue;
                } else if (tg.type == GrenadeESP::GrenadeType::HE) {
                    totalSec = 1.55f;
                    remSec   = std::clamp(totalSec - aliveSec, 0.0f, totalSec);
                    if (aliveSec > 4.0f) continue;
                } else if (tg.type == GrenadeESP::GrenadeType::Flash) {
                    totalSec = 1.45f;
                    remSec   = std::clamp(totalSec - aliveSec, 0.0f, totalSec);
                    if (aliveSec > 3.5f) continue;
                } else if (tg.type == GrenadeESP::GrenadeType::Decoy) {
                    totalSec = 15.0f;
                    remSec   = std::clamp(totalSec - aliveSec, 0.0f, totalSec);
                    if (aliveSec > 18.0f) continue;
                } else if (tg.type == GrenadeESP::GrenadeType::Molotov || tg.type == GrenadeESP::GrenadeType::Incendiary) {
                    totalSec = 2.0f;
                    remSec   = std::clamp(totalSec - aliveSec, 0.0f, totalSec);
                    if (aliveSec > 5.0f) continue;
                } else if (tg.type == GrenadeESP::GrenadeType::Smoke) {
                    if (aliveSec > 10.0f) continue;
                }

                // Keep alive in tracked array
                if (writeIdx != k) s_tracked[writeIdx] = tg;
                TrackedGrenade& kept = s_tracked[writeIdx++];

                if (!GrenadeESP::ShouldShowGrenadeForFilter(g_Config.visuals.grenade_filter, kept.isSelf, kept.isEnemy)) {
                    continue;
                }

                // 30m radius cap for Grenade ESP (30.0 / 0.0254 = 1181.1u -> 1,395,003u^2)
                {
                    const float gdx = pos.x - g_localPos_back.x;
                    const float gdy = pos.y - g_localPos_back.y;
                    const float gdz = pos.z - g_localPos_back.z;
                    if ((gdx * gdx + gdy * gdy + gdz * gdz) > 1395003.0f) {
                        continue;
                    }
                }

                if (g_grenades_back.count < GrenadeESP::kMaxGrenades) {
                    GrenadeESP::GrenadeSnapshotEntry& out = g_grenades_back.items[g_grenades_back.count++];
                    out = GrenadeESP::GrenadeSnapshotEntry{};
                    out.entityPtr        = kept.entityPtr;
                    out.type             = kept.type;
                    out.active           = true;
                    out.isSelf           = kept.isSelf;
                    out.isEnemy          = kept.isEnemy;
                    out.inFlight         = inFlight;
                    out.detonated        = kept.detonated;
                    out.pos              = pos;
                    out.vel              = vel;
                    out.landingPos       = pos;
                    out.totalDurationSec = totalSec;
                    out.remainingSec     = remSec;
                    out.sampleTickMs     = loopNowMs;
                    out.trailCount       = kept.trailCount;
                    if (kept.trailCount > 0u) {
                        std::memcpy(out.trail, kept.trail, kept.trailCount * sizeof(GrenadeESP::Vec3));
                    }
                    if (inFlight) {
                        out.predCount = GrenadeESP::PredictBallisticTrajectory(
                            pos, vel, kept.type, kept.floorEstimateZ, kept.hasFloorEst,
                            out.predArc, out.landingPos);
                    }
                }
            }
            s_trackedCount = writeIdx;
        }

        // #4 Dropped Weapons & Defuse Kit ESP:
        //   - Full chunk discovery every 160ms (~6 Hz) -> minimal syscalls, 0 game FPS drop
        //   - Active dropped items position & pickup refresh every 16ms (~60 Hz) -> silky smooth tracking!
        static ULONGLONG s_lastDroppedScanMs    = 0ULL;
        static ULONGLONG s_lastDroppedPosMs     = 0ULL;
        static uint8_t   s_dropChunkBuf[512u * 0x70u]{};
        static uintptr_t s_dropSeenEnt[16u * 512u]{};
        static uint8_t   s_dropSeenTier[16u * 512u]{};
        static const char* s_dropSeenLabel[16u * 512u]{};
        static const char* s_dropSeenGlyph[16u * 512u]{};
        static int16_t   s_dropSeenMaxClip[16u * 512u]{};
        static uintptr_t s_dropActiveEnt[VipExtras::kMaxDroppedItems]{};
        static uintptr_t s_dropActiveNode[VipExtras::kMaxDroppedItems]{};
        if (!g_Config.visuals.dropped_items_esp || !sessionValidNow || !entityList) {
            g_vipExtras_back.dropped.count = 0u;
            std::memset(s_dropActiveEnt,  0, sizeof(s_dropActiveEnt));
            std::memset(s_dropActiveNode, 0, sizeof(s_dropActiveNode));
        } else if (s_lastDroppedScanMs == 0ULL || loopNowMs < s_lastDroppedScanMs || (loopNowMs - s_lastDroppedScanMs) >= 160ULL) {
            s_lastDroppedScanMs = loopNowMs;
            s_lastDroppedPosMs  = loopNowMs;
            g_vipExtras_back.dropped.count = 0u;
            const uintptr_t offOwner  = offsets::m_hOwnerEntity();
            const uintptr_t offNode   = offsets::m_pGameSceneNode();
            const uintptr_t offAbsOrg = offsets::m_vecAbsOrigin();
            const uintptr_t offClip1  = offsets::m_iClip1();
            for (uint32_t chunkIdx = 0u; chunkIdx < 16u && g_vipExtras_back.dropped.count < VipExtras::kMaxDroppedItems; ++chunkIdx) {
                uintptr_t chunk = chunkPtrs[chunkIdx];
                if (!chunk) continue;
                if (!g_mem->ReadRaw(chunk, s_dropChunkBuf, sizeof(s_dropChunkBuf))) continue;
                uint32_t startLocal = (chunkIdx == 0u) ? 65u : 0u;
                for (uint32_t li = startLocal; li < 512u && g_vipExtras_back.dropped.count < VipExtras::kMaxDroppedItems; ++li) {
                    const uint32_t entIdx = (chunkIdx << 9) | li;
                    const uint8_t* slot = s_dropChunkBuf + static_cast<size_t>(li) * 0x70u;
                    uintptr_t ent = 0;
                    std::memcpy(&ent, slot, sizeof(ent));
                    if (!g_mem->IsValidAddress(ent)) {
                        s_dropSeenEnt[entIdx]     = 0;
                        s_dropSeenTier[entIdx]    = 0;
                        s_dropSeenMaxClip[entIdx] = 0;
                        continue;
                    }

                    VipExtras::ItemTier tier = static_cast<VipExtras::ItemTier>(s_dropSeenTier[entIdx]);
                    const char* label = s_dropSeenLabel[entIdx];
                    const char* glyph = s_dropSeenGlyph[entIdx];
                    int maxClip       = static_cast<int>(s_dropSeenMaxClip[entIdx]);

                    if (s_dropSeenEnt[entIdx] != ent) {
                        s_dropSeenEnt[entIdx]     = ent;
                        s_dropSeenTier[entIdx]    = 0;
                        s_dropSeenLabel[entIdx]   = "";
                        s_dropSeenGlyph[entIdx]   = "";
                        s_dropSeenMaxClip[entIdx] = 0;
                        tier    = VipExtras::ItemTier::None;
                        maxClip = 0;

                        uintptr_t namePtr = 0;
                        std::memcpy(&namePtr, slot + 0x20u, sizeof(namePtr));
                        if (g_mem->IsValidAddress(namePtr)) {
                            char dName[32]{};
                            if (g_mem->ReadRaw(namePtr, dName, sizeof(dName) - 1)) {
                                dName[sizeof(dName) - 1] = '\0';
                                if (dName[0] == 'w' || dName[0] == 'i') {
                                    VipExtras::DroppedItemSpec spec = VipExtras::ClassifyDroppedDesignerName(dName);
                                    if (spec.tier != VipExtras::ItemTier::None) {
                                        s_dropSeenTier[entIdx]    = static_cast<uint8_t>(spec.tier);
                                        s_dropSeenLabel[entIdx]   = spec.label;
                                        s_dropSeenGlyph[entIdx]   = spec.glyph;
                                        s_dropSeenMaxClip[entIdx] = static_cast<int16_t>(spec.maxClip);
                                        tier    = spec.tier;
                                        label   = spec.label;
                                        glyph   = spec.glyph;
                                        maxClip = spec.maxClip;
                                    }
                                }
                            }
                        }
                    }
                    if (tier == VipExtras::ItemTier::None) continue;

                    // Must have no owner (genuinely dropped on the ground, not held in inventory)
                    uint32_t ownerH = offOwner ? g_mem->Read<uint32_t>(ent + offOwner) : 0xFFFFFFFFu;
                    if (ownerH != 0u && ownerH != 0xFFFFFFFFu) continue;

                    uintptr_t node = offNode ? g_mem->Read<uintptr_t>(ent + offNode) : 0;
                    if (!g_mem->IsValidAddress(node)) continue;
                    Vector3 ipos = g_mem->Read<Vector3>(node + offAbsOrg);
                    if (!std::isfinite(ipos.x) || !std::isfinite(ipos.y) || !std::isfinite(ipos.z) ||
                        (std::fabs(ipos.x) + std::fabs(ipos.y) + std::fabs(ipos.z) < 1.0f)) continue;

                    float ddx = ipos.x - g_localPos_back.x;
                    float ddy = ipos.y - g_localPos_back.y;
                    float ddz = ipos.z - g_localPos_back.z;
                    float distM = std::sqrt(ddx * ddx + ddy * ddy + ddz * ddz) * 0.0254f;
                    if (distM > 38.0f) continue;

                    int clipVal = -1;
                    int effectiveMax = maxClip;
                    if (maxClip > 0 && offClip1) {
                        int32_t rawClip = g_mem->Read<int32_t>(ent + offClip1);
                        if (rawClip >= 0 && rawClip <= 250) {
                            clipVal = rawClip;
                            if (clipVal > effectiveMax) effectiveMax = clipVal;
                        }
                    }

                    const size_t dIdx = g_vipExtras_back.dropped.count++;
                    s_dropActiveEnt[dIdx]  = ent;
                    s_dropActiveNode[dIdx] = node;
                    auto& dst   = g_vipExtras_back.dropped.items[dIdx];
                    dst.pos     = { ipos.x, ipos.y, ipos.z };
                    dst.tier    = tier;
                    dst.label   = label;
                    dst.glyph   = glyph;
                    dst.distM   = distM;
                    dst.clip    = clipVal;
                    dst.maxClip = effectiveMax;
                }
            }
        } else if (g_vipExtras_back.dropped.count > 0u &&
                   (s_lastDroppedPosMs == 0ULL || loopNowMs < s_lastDroppedPosMs || (loopNowMs - s_lastDroppedPosMs) >= 16ULL)) {
            // Fast 60 Hz position & pickup refresh on ONLY the few already-discovered dropped items (~0.005 ms)
            s_lastDroppedPosMs = loopNowMs;
            const uintptr_t offOwner  = offsets::m_hOwnerEntity();
            const uintptr_t offAbsOrg = offsets::m_vecAbsOrigin();
            size_t outCnt = 0u;
            const size_t curCnt = std::min<size_t>(g_vipExtras_back.dropped.count, VipExtras::kMaxDroppedItems);
            for (size_t k = 0u; k < curCnt; ++k) {
                uintptr_t ent  = s_dropActiveEnt[k];
                uintptr_t node = s_dropActiveNode[k];
                if (!g_mem->IsValidAddress(ent) || !g_mem->IsValidAddress(node)) continue;
                uint32_t ownerH = offOwner ? g_mem->Read<uint32_t>(ent + offOwner) : 0xFFFFFFFFu;
                if (ownerH != 0u && ownerH != 0xFFFFFFFFu) continue; // Picked up -> hide immediately!
                Vector3 ipos = g_mem->Read<Vector3>(node + offAbsOrg);
                if (!std::isfinite(ipos.x) || !std::isfinite(ipos.y) || !std::isfinite(ipos.z) ||
                    (std::fabs(ipos.x) + std::fabs(ipos.y) + std::fabs(ipos.z) < 1.0f)) continue;
                float ddx = ipos.x - g_localPos_back.x;
                float ddy = ipos.y - g_localPos_back.y;
                float ddz = ipos.z - g_localPos_back.z;
                float distM = std::sqrt(ddx * ddx + ddy * ddy + ddz * ddz) * 0.0254f;
                if (distM > 38.0f) continue;
                if (outCnt != k) {
                    g_vipExtras_back.dropped.items[outCnt] = g_vipExtras_back.dropped.items[k];
                    s_dropActiveEnt[outCnt]  = ent;
                    s_dropActiveNode[outCnt] = node;
                }
                g_vipExtras_back.dropped.items[outCnt].pos   = { ipos.x, ipos.y, ipos.z };
                g_vipExtras_back.dropped.items[outCnt].distM = distM;
                ++outCnt;
            }
            g_vipExtras_back.dropped.count = static_cast<uint32_t>(outCnt);
        }

        // =========================================================================
        // Live CS2 Sky Color (C_EnvSky) & World Brightness / Night Mode (C_PostProcessingVolume)
        // Runs at 4 Hz (250ms) on 1..8 map entities -> 0.0% FPS / 0.0% ping impact;
        // saves originals and cleanly restores when disabled or on panic/unload.
        // =========================================================================
        {
            struct SavedSky {
                uintptr_t ent = 0;
                uint32_t  origTint = 0;
                uint32_t  origTintLight = 0;
                float     origBright = 1.0f;
                bool      saved = false;
            };
            static SavedSky      s_skies[4]{};
            static size_t        s_skyCount = 0u;
            static ULONGLONG     s_lastEnvScanMs = 0ULL;
            static uint8_t       s_envChunkBuf[512u * 0x70u]{};

            static uint32_t      s_lastAppliedSkyRgb = 0u;
            static bool          s_lastAppliedSky    = false;

            if (g_espResetWorldCaches.exchange(false, std::memory_order_acq_rel)) {
                s_skyCount      = 0u;
                s_lastEnvScanMs = 0ULL;
            }

            const bool wantSky = g_Config.visuals.sky_color_enabled && sessionValidNow && !panicNow && !tamperNow;
            uint8_t r8Now = static_cast<uint8_t>(std::clamp(g_Config.visuals.col_sky[0], 0.0f, 1.0f) * 255.0f);
            uint8_t g8Now = static_cast<uint8_t>(std::clamp(g_Config.visuals.col_sky[1], 0.0f, 1.0f) * 255.0f);
            uint8_t b8Now = static_cast<uint8_t>(std::clamp(g_Config.visuals.col_sky[2], 0.0f, 1.0f) * 255.0f);
            uint32_t packedSkyNow = static_cast<uint32_t>(r8Now) | (static_cast<uint32_t>(g8Now) << 8) |
                                    (static_cast<uint32_t>(b8Now) << 16) | (0xFFu << 24);
            const bool envDirty = (wantSky != s_lastAppliedSky) || (wantSky && packedSkyNow != s_lastAppliedSkyRgb);

            if ((wantSky || s_skyCount > 0u) && entityList &&
                (envDirty || s_lastEnvScanMs == 0ULL || loopNowMs < s_lastEnvScanMs || (loopNowMs - s_lastEnvScanMs) >= 250ULL)) {
                s_lastEnvScanMs     = loopNowMs;
                s_lastAppliedSky    = wantSky;
                s_lastAppliedSkyRgb = packedSkyNow;

                auto envSkyTag = ENCRYPT("env_sky");
                if (s_skyCount > 0u && !IsEntityDesignerName(s_skies[0].ent, envSkyTag)) {
                    s_skyCount = 0u;
                }

                // Discover env_sky across chunks ONLY when sky_color_enabled is ON and no env_sky is cached yet
                static ULONGLONG s_lastFullEnvScanMs = 0ULL;
                bool needScan = wantSky && (s_skyCount == 0u) &&
                                (s_lastFullEnvScanMs == 0ULL || loopNowMs < s_lastFullEnvScanMs || (loopNowMs - s_lastFullEnvScanMs) >= 3000ULL);
                if (needScan) {
                    s_lastFullEnvScanMs = loopNowMs;
                    for (uint32_t chunkIdx = 0u; chunkIdx < 32u; ++chunkIdx) {
                        uintptr_t chunk = chunkPtrs[chunkIdx];
                        if (!chunk) continue;
                        if (!g_mem->ReadRaw(chunk, s_envChunkBuf, sizeof(s_envChunkBuf))) continue;
                        uint32_t startLocal = (chunkIdx == 0u) ? 65u : 0u;
                        for (uint32_t li = startLocal; li < 512u; ++li) {
                            const uint8_t* slot = s_envChunkBuf + static_cast<size_t>(li) * 0x70u;
                            uintptr_t ent = 0, namePtr = 0;
                            std::memcpy(&ent, slot, sizeof(ent));
                            std::memcpy(&namePtr, slot + 0x20u, sizeof(namePtr));
                            if (!g_mem->IsValidAddress(ent) || !g_mem->IsValidAddress(namePtr)) continue;
                            char dName[32]{};
                            if (!g_mem->ReadRaw(namePtr, dName, sizeof(dName) - 1)) continue;
                            dName[sizeof(dName) - 1] = '\0';
                            if (dName[0] == 'e' && std::strcmp(dName, static_cast<const char*>(envSkyTag)) == 0 && s_skyCount < 4u) {
                                bool dup = false;
                                for (size_t k = 0; k < s_skyCount; ++k) if (s_skies[k].ent == ent) { dup = true; break; }
                                if (!dup) s_skies[s_skyCount++] = SavedSky{ ent, 0, 0, 1.0f, false };
                            }
                        }
                    }
                }

                // Delta-only apply or restore C_EnvSky tint color (zero redundant NtWriteVirtualMemory syscalls)
                const uintptr_t offTint      = offsets::m_vTintColor();
                const uintptr_t offTintLight = offsets::m_vTintColorLightingOnly();
                const uintptr_t offSkyBright = offsets::m_flBrightnessScale();
                if (offTint) {
                    for (size_t si = 0; si < s_skyCount; ++si) {
                        auto& sk = s_skies[si];
                        if (!IsEntityDesignerName(sk.ent, envSkyTag)) continue;
                        if (!sk.saved) {
                            sk.origTint      = g_mem->Read<uint32_t>(sk.ent + offTint);
                            sk.origTintLight = offTintLight ? g_mem->Read<uint32_t>(sk.ent + offTintLight) : sk.origTint;
                            sk.origBright    = offSkyBright ? g_mem->Read<float>(sk.ent + offSkyBright) : 1.0f;
                            sk.saved = true;
                        }
                        if (wantSky) {
                            if (g_mem->Read<uint32_t>(sk.ent + offTint) != packedSkyNow &&
                                WriteGuard::AllowGameWrite(sk.ent + offTint, sizeof(uint32_t), false)) {
                                g_mem->Write<uint32_t>(sk.ent + offTint, packedSkyNow);
                            }
                            if (offTintLight && g_mem->Read<uint32_t>(sk.ent + offTintLight) != packedSkyNow &&
                                WriteGuard::AllowGameWrite(sk.ent + offTintLight, sizeof(uint32_t), false)) {
                                g_mem->Write<uint32_t>(sk.ent + offTintLight, packedSkyNow);
                            }
                            if (offSkyBright && std::fabs(g_mem->Read<float>(sk.ent + offSkyBright) - sk.origBright) > 0.001f &&
                                WriteGuard::AllowGameWrite(sk.ent + offSkyBright, sizeof(float), false)) {
                                g_mem->Write<float>(sk.ent + offSkyBright, sk.origBright);
                            }
                        } else if (sk.saved) {
                            if (g_mem->Read<uint32_t>(sk.ent + offTint) != sk.origTint &&
                                WriteGuard::AllowGameWrite(sk.ent + offTint, sizeof(uint32_t), true)) {
                                g_mem->Write<uint32_t>(sk.ent + offTint, sk.origTint);
                            }
                            if (offTintLight && g_mem->Read<uint32_t>(sk.ent + offTintLight) != sk.origTintLight &&
                                WriteGuard::AllowGameWrite(sk.ent + offTintLight, sizeof(uint32_t), true)) {
                                g_mem->Write<uint32_t>(sk.ent + offTintLight, sk.origTintLight);
                            }
                            if (offSkyBright && std::fabs(g_mem->Read<float>(sk.ent + offSkyBright) - sk.origBright) > 0.001f &&
                                WriteGuard::AllowGameWrite(sk.ent + offSkyBright, sizeof(float), true)) {
                                g_mem->Write<float>(sk.ent + offSkyBright, sk.origBright);
                            }
                        }
                    }
                    if (!wantSky) s_skyCount = 0u;
                }
            }
        }

        if (refreshFgNow) {
            Chams::PublishForegroundIndices(s_cachedFgIndices, s_cachedFgCount);
        }
        Chams::PublishLocalPawnIndex(localPawnEntIdx);
        Chams::PublishTeammateIndices(chamsTeammateIndices, chamsTeammateCount);
        Chams::PublishEnemyIndices(chamsEnemyIndices, chamsEnemyCount);
        Wallbang::PublishTargets(wbSnap);
        Wallbang::PublishEdgeGlowTargets(edgeGlowSnap);
        Wallbang::PublishGrenadeHolders(grenadeHolders);
        
        g_liveViewMatrixAddr.store(client + offsets::dwViewMatrix(), std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(g_ESPDataMutex);
            memcpy(g_viewMatrix, g_viewMatrix_back, sizeof(g_viewMatrix));
            g_localTeam = g_localTeam_back;
            g_localPos = g_localPos_back;
            g_localPawn = g_localPawn_back;
            g_localPlayerIndex = g_localPlayerIndex_back;
            g_isDeathmatch = g_isDeathmatch_back;
            g_numSpectators = g_numSpectators_back;
            memcpy(g_activeSpectators, g_activeSpectators_back, sizeof(g_activeSpectators));
            strncpy(g_spectatedPlayerName, g_spectatedPlayerName_back, sizeof(g_spectatedPlayerName) - 1);
            g_spectatedPlayerName[sizeof(g_spectatedPlayerName) - 1] = '\0';
            g_bomb = g_bomb_back;
            if (g_grenades_back.count > 0u || g_grenades.count > 0u) {
                g_grenades = g_grenades_back;
            }
            g_vipExtras = g_vipExtras_back;
            for (int i = 0; i < kMaxPlayers; ++i) {
                if (g_players_back[i].valid || g_players[i].valid) {
                    float oldAlpha = g_players[i].fadeAlpha;
                    g_players[i] = g_players_back[i];
                    g_players[i].fadeAlpha = oldAlpha;
                }
            }
            g_espDataSeq.fetch_add(1u, std::memory_order_release);
        }

        Sleep(8); // Smooth ~115 Hz background reader (~1.8x CS2 64-tick; ViewMatrix still updates at full 300+ FPS)
    }
}

static DWORD WINAPI ESP_ReadThreadEntry(LPVOID) {
    ESP_ReadThreadFunc();
    volatile DWORD antiTail = 1u;
    return antiTail - 1u;
}

void ESP_Init(Memory* mem) {
    g_mem = mem;
    g_players.Init();
    g_players_back.Init();
    g_players_render.Init();
    memset(g_viewMatrix, 0, sizeof(g_viewMatrix));
    
    g_ESPThreadRunning = true;
    g_ESPThreadHandle = Bypass::SpawnStealthThread(ESP_ReadThreadEntry, nullptr);
}

bool ESP_Shutdown() {
    Chams::ClearEnemySet();
    Wallbang::ClearTargets();
    Wallbang::ClearEdgeGlowTargets();
    g_Config.visuals.wallhack = false;
    g_Config.visuals.bomb_esp = false;
    g_Config.visuals.sky_color_enabled = false;
    g_Config.visuals.night_mode = false;
    Sleep(180); // let the reader thread cleanly restore C_EnvSky, exposure & glows to 100% stock CS2
    
    g_ESPThreadRunning = false;
    bool exited = true;
    if (g_ESPThreadHandle) {
        DWORD waitRes = WaitForSingleObject(g_ESPThreadHandle, 5000);
        exited = (waitRes == WAIT_OBJECT_0);
        if (exited) {
            CloseHandle(g_ESPThreadHandle);
            g_ESPThreadHandle = nullptr;
        }
    }
    
    // Cleanup Glow
    if (g_mem && g_mem->IsValid()) {
        uintptr_t client = g_mem->clientBase;
        uintptr_t entityList = g_mem->Read<uintptr_t>(client + offsets::dwEntityList());
        if (entityList) {
            uintptr_t chunk0 = g_mem->Read<uintptr_t>(entityList + 0x10);
            if (chunk0) {
                for (int c = 1; c <= 64; ++c) {
                    uintptr_t controller = g_mem->Read<uintptr_t>(chunk0 + 0x70 * (c & 0x1FF));
                    if (!controller) continue;
                    uint32_t pawnHandle = g_mem->Read<uint32_t>(controller + offsets::m_hPlayerPawn());
                    if (!pawnHandle || pawnHandle == 0xFFFFFFFF) continue;
                    uint32_t i = pawnHandle & 0x7FFF;
                    uintptr_t chunk = g_mem->Read<uintptr_t>(entityList + 0x8 * (i >> 9) + 0x10);
                    if (!chunk) continue;
                    uintptr_t pawn = g_mem->Read<uintptr_t>(chunk + 0x70 * (i & 0x1FF));
                    if (pawn) {
                        DisablePawnAndWeaponsGlow(pawn, entityList);
                    }
                }
            }
        }
        DisablePlantedC4ListGlow(client);
        if (g_bomb_back.entityPtr) {
            DisableEntityGlow(g_bomb_back.entityPtr);
        }
    }
    if (exited) {
        g_liveViewMatrixAddr.store(0u, std::memory_order_release);
        g_players.Release();
        g_players_back.Release();
        g_players_render.Release();
        SecureZeroMemory(g_viewMatrix, sizeof(g_viewMatrix));
        SecureZeroMemory(g_viewMatrix_back, sizeof(g_viewMatrix_back));
        SecureZeroMemory(g_viewMatrix_render, sizeof(g_viewMatrix_render));
        SecureZeroMemory(&g_bomb, sizeof(g_bomb));
        SecureZeroMemory(&g_bomb_back, sizeof(g_bomb_back));
        SecureZeroMemory(&g_bomb_render, sizeof(g_bomb_render));
        SecureZeroMemory(&g_grenades, sizeof(g_grenades));
        SecureZeroMemory(&g_grenades_back, sizeof(g_grenades_back));
        SecureZeroMemory(&g_grenades_render, sizeof(g_grenades_render));
        SecureZeroMemory(&g_vipExtras, sizeof(g_vipExtras));
        SecureZeroMemory(&g_vipExtras_back, sizeof(g_vipExtras_back));
        SecureZeroMemory(&g_vipExtras_render, sizeof(g_vipExtras_render));
        SecureZeroMemory(g_activeSpectators, sizeof(g_activeSpectators));
        SecureZeroMemory(g_activeSpectators_back, sizeof(g_activeSpectators_back));
        SecureZeroMemory(g_activeSpectators_render, sizeof(g_activeSpectators_render));
        SecureZeroMemory(g_spectatedPlayerName, sizeof(g_spectatedPlayerName));
        SecureZeroMemory(g_spectatedPlayerName_back, sizeof(g_spectatedPlayerName_back));
        SecureZeroMemory(g_spectatedPlayerName_render, sizeof(g_spectatedPlayerName_render));
        g_localTeam = g_localTeam_back = g_localTeam_render = 0;
        g_localPawn = g_localPawn_back = 0;
        g_localPlayerIndex = g_localPlayerIndex_back = -1;
        g_isDeathmatch = g_isDeathmatch_back = g_isDeathmatch_render = false;
        g_numSpectators = g_numSpectators_back = g_numSpectators_render = 0;
        g_localPos = g_localPos_back = g_localPos_render = {};
        g_espDataSeq.store(0u, std::memory_order_relaxed);
        g_espRenderedSeq = 0u;
        g_mem = nullptr;
    }
    return exited;
}

AEGIS_NOINLINE
void ESP_Update() {
    if (!AEGIS_GUARD_INTERNAL(0x6003u)) {
        return;
    }
    if (!g_players.IsCanaryIntact() || !g_players_back.IsCanaryIntact() || !g_players_render.IsCanaryIntact()) {
        Bypass::g_tamperDetected.store(true, std::memory_order_release);
        return;
    }
    // Always refresh live ViewMatrix at full native DX11 frame rate (260-300 FPS, ~10ns, zero mouse-look judder!)
    uintptr_t liveVmAddr = g_liveViewMatrixAddr.load(std::memory_order_acquire);
    bool gotLiveVm = false;
    if (liveVmAddr && g_mem && g_mem->IsValid()) {
        float liveVm[16];
        if (g_mem->ReadRaw(liveVmAddr, liveVm, sizeof(liveVm))) {
            memcpy(g_viewMatrix_render, liveVm, sizeof(g_viewMatrix_render));
            gotLiveVm = true;
        }
    }

    // Skip lock & entity copy when reader thread has not published a newer snapshot
    uint64_t curSeq = g_espDataSeq.load(std::memory_order_acquire);
    if (curSeq == g_espRenderedSeq) {
        return;
    }
    // Non-blocking try_to_lock: render thread (hkPresent) NEVER stalls waiting on ESP reader
    std::unique_lock<std::mutex> lock(g_ESPDataMutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        return;
    }
    for (int i = 0; i < kMaxPlayers; ++i) {
        if (g_players[i].valid || g_players_render[i].fadeAlpha > 0.0f) {
            float oldAlpha = g_players_render[i].fadeAlpha;
            g_players_render[i] = g_players[i];
            g_players_render[i].fadeAlpha = oldAlpha;
        } else if (g_players_render[i].valid) {
            g_players_render[i].valid = false;
        }
    }
    if (!gotLiveVm) {
        memcpy(g_viewMatrix_render, g_viewMatrix, sizeof(g_viewMatrix_render));
    }
    g_localTeam_render = g_localTeam;
    g_localPos_render = g_localPos;
    g_isDeathmatch_render = g_isDeathmatch;
    g_numSpectators_render = g_numSpectators;
    memcpy(g_activeSpectators_render, g_activeSpectators, sizeof(g_activeSpectators_render));
    strncpy(g_spectatedPlayerName_render, g_spectatedPlayerName, sizeof(g_spectatedPlayerName_render) - 1);
    g_spectatedPlayerName_render[sizeof(g_spectatedPlayerName_render) - 1] = '\0';
    g_bomb_render = g_bomb;
    if (g_grenades.count > 0u || g_grenades_render.count > 0u) {
        g_grenades_render = g_grenades;
    }
    g_vipExtras_render = g_vipExtras;
    g_espRenderedSeq = g_espDataSeq.load(std::memory_order_relaxed);
}

struct EspRect2D {
    float x0, y0, x1, y1;
};

// Subtracts an occluder rectangle `occ` from every rectangle in `rects[0..count)`.
// Produces up to `maxCount` disjoint visible sub-rectangles (0 heap allocations).
static int SubtractOccluderFromRects(EspRect2D* rects, int count, int maxCount, const EspRect2D& occ) {
    if (count <= 0 || occ.x1 <= occ.x0 || occ.y1 <= occ.y0) return count;
    EspRect2D next[32]{};
    const int cap = (maxCount < 32) ? maxCount : 32;
    int outCount = 0;
    for (int i = 0; i < count; ++i) {
        const EspRect2D& r = rects[i];
        if (r.x1 <= occ.x0 || r.x0 >= occ.x1 || r.y1 <= occ.y0 || r.y0 >= occ.y1) {
            if (outCount < cap) next[outCount++] = r;
            continue;
        }
        const float ix0 = (r.x0 > occ.x0) ? r.x0 : occ.x0;
        const float iy0 = (r.y0 > occ.y0) ? r.y0 : occ.y0;
        const float ix1 = (r.x1 < occ.x1) ? r.x1 : occ.x1;
        const float iy1 = (r.y1 < occ.y1) ? r.y1 : occ.y1;
        // Top strip
        if (iy0 > r.y0 + 0.5f && outCount < cap) {
            next[outCount++] = EspRect2D{ r.x0, r.y0, r.x1, iy0 };
        }
        // Bottom strip
        if (r.y1 > iy1 + 0.5f && outCount < cap) {
            next[outCount++] = EspRect2D{ r.x0, iy1, r.x1, r.y1 };
        }
        // Left-middle strip
        if (ix0 > r.x0 + 0.5f && iy1 > iy0 + 0.5f && outCount < cap) {
            next[outCount++] = EspRect2D{ r.x0, iy0, ix0, iy1 };
        }
        // Right-middle strip
        if (r.x1 > ix1 + 0.5f && iy1 > iy0 + 0.5f && outCount < cap) {
            next[outCount++] = EspRect2D{ ix1, iy0, r.x1, iy1 };
        }
    }
    for (int i = 0; i < outCount; ++i) rects[i] = next[i];
    return outCount;
}

AEGIS_NOINLINE
void ESP_Render(int screenWidth, int screenHeight) {
    if (Bypass::IsTampered() || VipShield::PanicGuard::IsPanicActive() || !AEGIS_REQUIRE_EXEC_PERMIT(0x6004u)) return;
    if (!g_Config.visuals.enabled && !g_Config.info.show_spectators && !g_Config.visuals.bomb_esp && !g_Config.visuals.grenade_esp) return;

    ImDrawList* dl = ImGui::GetForegroundDrawList();
    float dt = ImGui::GetIO().DeltaTime;

    // Sort active enemies nearest-to-farthest so front enemies' bodies & headers always occlude back headers
    struct SortedEnemySlot {
        int   idx;
        float distSq;
    };
    SortedEnemySlot sortedEnemies[kMaxPlayers]{};
    int sortedEnemyCount = 0;
    for (int i = 1; i < kMaxPlayers; ++i) {
        float targetAlpha = g_players_render[i].valid ? (g_players_render[i].isDormant ? 0.4f : 1.0f) : 0.0f;
        g_players_render[i].fadeAlpha += (targetAlpha - g_players_render[i].fadeAlpha) * 12.0f * dt;
        if (g_players_render[i].fadeAlpha < 0.01f) g_players_render[i].fadeAlpha = 0.0f;
        if (g_players_render[i].fadeAlpha > 0.99f) g_players_render[i].fadeAlpha = 1.0f;
        if (g_players_render[i].fadeAlpha < 0.01f) continue;

        bool isTeammate = !g_isDeathmatch_render &&
            (g_localTeam_render < 2 || g_localTeam_render > 3 ||
             g_players_render[i].team < 2 || g_players_render[i].team > 3 ||
             g_players_render[i].team == g_localTeam_render);
        if (isTeammate) continue;

        float ddx = g_players_render[i].position.x - g_localPos_render.x;
        float ddy = g_players_render[i].position.y - g_localPos_render.y;
        float ddz = g_players_render[i].position.z - g_localPos_render.z;
        sortedEnemies[sortedEnemyCount++] = SortedEnemySlot{ i, ddx * ddx + ddy * ddy + ddz * ddz };
    }
    for (int a = 1; a < sortedEnemyCount; ++a) {
        SortedEnemySlot key = sortedEnemies[a];
        int b = a - 1;
        while (b >= 0 && sortedEnemies[b].distSq > key.distSq) {
            sortedEnemies[b + 1] = sortedEnemies[b];
            --b;
        }
        sortedEnemies[b + 1] = key;
    }

    EspRect2D frontBodyRects[kMaxPlayers]{};
    int       frontBodyCount = 0;
    EspRect2D frontLabelRects[kMaxPlayers]{};
    int       frontLabelCount = 0;

    for (int s = 0; s < sortedEnemyCount; ++s) {
        const int i = sortedEnemies[s].idx;

        Vector2 screenPos{};
        bool feetOnScreen = WorldToScreen(g_players_render[i].position, screenPos, screenWidth, screenHeight);
        bool onScreen = feetOnScreen;
        if (!onScreen && g_players_render[i].hasBones) {
            Vector2 probeScr{};
            if (WorldToScreen(g_players_render[i].bonePositions[bones::SPINE_1], probeScr, screenWidth, screenHeight) ||
                WorldToScreen(g_players_render[i].bonePositions[bones::HEAD], probeScr, screenWidth, screenHeight)) {
                onScreen = true;
            }
        }

        float distAlpha = 1.0f;
        float finalAlpha = g_players_render[i].fadeAlpha * distAlpha;
        int aa = (int)(finalAlpha * 255);
        if (aa > 255) aa = 255; if (aa < 0) aa = 0;

        if (!onScreen) {
            // Off-screen Indicators (uchburchak)
            if (g_Config.visuals.offscreen) {
                float dx = g_players_render[i].position.x - g_localPos_render.x;
                float dy = g_players_render[i].position.y - g_localPos_render.y;
                float yawToEnemy = std::atan2(dy, dx);
                
                // Extract camera yaw from ViewMatrix's forward vector (row 3 of V*P matrix)
                float viewYaw = std::atan2(g_viewMatrix_render[13], g_viewMatrix_render[12]);
                
                float yawDiff = viewYaw - yawToEnemy;
                float angle = yawDiff - 1.57079632679f; // Adjust 90deg offset
                float radius = screenHeight * 0.20f;
                float cx = screenWidth / 2.0f;
                float cy = screenHeight / 2.0f;
                float px = cx + std::cos(angle) * radius;
                float py = cy + std::sin(angle) * radius;
                float sz = 14.0f;
                ImVec2 p1(px + std::cos(angle) * sz, py + std::sin(angle) * sz);
                ImVec2 p2(px + std::cos(angle + 2.45f) * sz, py + std::sin(angle + 2.45f) * sz);
                ImVec2 p3(px + std::cos(angle - 2.45f) * sz, py + std::sin(angle - 2.45f) * sz);
                dl->AddTriangleFilled(p1, p2, p3, IM_COL32(255, 30, 30, aa));
                dl->AddTriangle(p1, p2, p3, IM_COL32(0, 0, 0, aa), 1.5f);
            }
            continue;
        }

        float minX = 99999, minY = 99999, maxX = -99999, maxY = -99999;
        bool anyBoneOnScreen = false;
        Vector2 boneScreens[bones::MAX_BONE_INDEX];
        bool hasScreen[bones::MAX_BONE_INDEX] = {false};

        if (g_players_render[i].hasBones) {
            auto projectPointToBounds = [&](const Vector3& pt, int storeBoneIdx) {
                if (!std::isfinite(pt.x) || !std::isfinite(pt.y) || !std::isfinite(pt.z)) return;
                if (pt.x == 0.0f && pt.y == 0.0f && pt.z == 0.0f) return;

                float bdx = pt.x - g_players_render[i].position.x;
                float bdy = pt.y - g_players_render[i].position.y;
                float bdz = pt.z - g_players_render[i].position.z;
                if (bdx*bdx + bdy*bdy + bdz*bdz > 10000.0f) return; // Reject invalid points > 100 units away

                Vector2 scr{};
                if (WorldToScreen(pt, scr, screenWidth, screenHeight)) {
                    if (storeBoneIdx >= 0 && storeBoneIdx < bones::MAX_BONE_INDEX) {
                        boneScreens[storeBoneIdx] = scr;
                        hasScreen[storeBoneIdx] = true;
                    }
                    anyBoneOnScreen = true;
                    if (scr.x < minX) minX = scr.x;
                    if (scr.x > maxX) maxX = scr.x;
                    if (scr.y < minY) minY = scr.y;
                    if (scr.y > maxY) maxY = scr.y;
                }
            };

            if (g_Config.visuals.skeleton) {
                for (int b = 0; b < bones::MAX_BONE_INDEX; ++b) {
                    projectPointToBounds(g_players_render[i].bonePositions[b], b);
                }
            } else {
                // 5x faster bounding-box projection: only 6 hull extremum bones needed when skeleton is off
                static constexpr int kHullBBoxBones[6] = {
                    bones::HEAD, bones::PELVIS,
                    bones::ARM_UPPER_L, bones::ARM_UPPER_R,
                    bones::ANKLE_L, bones::ANKLE_R
                };
                for (int b : kHullBBoxBones) {
                    projectPointToBounds(g_players_render[i].bonePositions[b], b);
                }
            }

            // True 3D helmet/crown top (+10.5u above skull-pivot HEAD bone) + ground feet:
            // Keeps name tag & health bar pinned accurately above the helmet at EVERY distance (1m..60m, standing/crouching)
            const Vector3& headBone = g_players_render[i].bonePositions[bones::HEAD];
            if (std::isfinite(headBone.x) && std::isfinite(headBone.y) && std::isfinite(headBone.z) &&
                (headBone.z > g_players_render[i].position.z + 20.0f) &&
                (headBone.z < g_players_render[i].position.z + 88.0f)) {
                Vector3 headCrown{ headBone.x, headBone.y, headBone.z + 10.5f };
                projectPointToBounds(headCrown, -1);
            }
            if (feetOnScreen && anyBoneOnScreen) {
                if (screenPos.y > maxY) maxY = screenPos.y;
            }
        }

        if (anyBoneOnScreen) {
            float boxHeight = maxY - minY;
            float boxWidth = boxHeight * 0.5f;
            float centerX = minX + (maxX - minX) * 0.5f;
            minX = centerX - boxWidth * 0.5f;
            maxX = centerX + boxWidth * 0.5f;
        } else {
            Vector3 headPos = g_players_render[i].position;
            headPos.z += 74.5f;
            Vector2 headScreen;
            if (feetOnScreen && WorldToScreen(headPos, headScreen, screenWidth, screenHeight)) {
                float boxHeight = screenPos.y - headScreen.y;
                if (boxHeight < 0) boxHeight = -boxHeight;
                float boxWidth = boxHeight * 0.5f;
                minY = headScreen.y;
                maxY = screenPos.y;
                minX = screenPos.x - boxWidth * 0.5f;
                maxX = screenPos.x + boxWidth * 0.5f;
            } else {
                continue;
            }
        }

        float boxHeight = maxY - minY;
        float centerX = minX + (maxX - minX) * 0.5f;

        if (g_Config.visuals.box) {
            ImU32 boxColor = IM_COL32(255, 0, 0, aa);

            float cl = boxHeight * 0.2f;
            auto corners = [&](ImU32 c, float t) {
                dl->AddLine(ImVec2(minX, minY), ImVec2(minX + cl, minY), c, t);
                dl->AddLine(ImVec2(minX, minY), ImVec2(minX, minY + cl), c, t);
                dl->AddLine(ImVec2(maxX, minY), ImVec2(maxX - cl, minY), c, t);
                dl->AddLine(ImVec2(maxX, minY), ImVec2(maxX, minY + cl), c, t);
                dl->AddLine(ImVec2(minX, maxY), ImVec2(minX + cl, maxY), c, t);
                dl->AddLine(ImVec2(minX, maxY), ImVec2(minX, maxY - cl), c, t);
                dl->AddLine(ImVec2(maxX, maxY), ImVec2(maxX - cl, maxY), c, t);
                dl->AddLine(ImVec2(maxX, maxY), ImVec2(maxX, maxY - cl), c, t);
            };
            corners(IM_COL32(0, 0, 0, static_cast<int>(180 * finalAlpha)), 3.5f);
            corners(boxColor, 1.8f);
        }

        if (g_players_render[i].hasBones && g_Config.visuals.skeleton) {
            ImU32 skelColor = IM_COL32(255, 255, 255, aa);
            ImU32 skelOutline = IM_COL32(0, 0, 0, static_cast<int>(150 * finalAlpha));
            auto drawLine = [&](int b1, int b2) {
                if (hasScreen[b1] && hasScreen[b2]) {
                    ImVec2 p1(boneScreens[b1].x, boneScreens[b1].y);
                    ImVec2 p2(boneScreens[b2].x, boneScreens[b2].y);
                    float ldx = p2.x - p1.x, ldy = p2.y - p1.y;
                    if (ldx * ldx + ldy * ldy > boxHeight * boxHeight * 2.25f) return;
                    dl->AddLine(p1, p2, skelOutline, 2.8f);
                    dl->AddLine(p1, p2, skelColor, 1.4f);
                }
            };
            for (int j = 0; j < 3; ++j) drawLine(bones::TRUNK_CHAIN[j], bones::TRUNK_CHAIN[j+1]);
            for (int j = 0; j < 3; ++j) drawLine(bones::L_ARM_CHAIN[j], bones::L_ARM_CHAIN[j+1]);
            for (int j = 0; j < 3; ++j) drawLine(bones::R_ARM_CHAIN[j], bones::R_ARM_CHAIN[j+1]);
            for (int j = 0; j < 2; ++j) drawLine(bones::L_LEG_CHAIN[j], bones::L_LEG_CHAIN[j+1]);
            for (int j = 0; j < 2; ++j) drawLine(bones::R_LEG_CHAIN[j], bones::R_LEG_CHAIN[j+1]);
            drawLine(bones::PELVIS, bones::LEG_UPPER_L);
            drawLine(bones::PELVIS, bones::LEG_UPPER_R);
            if (hasScreen[bones::HEAD]) {
                float hr = boxHeight * 0.055f;
                if (hr < 3.5f) hr = 3.5f;
                if (hr > 22.0f) hr = 22.0f;
                dl->AddCircle(ImVec2(boneScreens[bones::HEAD].x, boneScreens[bones::HEAD].y), hr, skelOutline, 16, 2.6f);
                dl->AddCircle(ImVec2(boneScreens[bones::HEAD].x, boneScreens[bones::HEAD].y), hr, skelColor, 16, 1.4f);
            }
        }

        extern ImFont* g_weaponFontExt;
        ImFont* espUiFont = ImGui::GetFont();
        auto drawOutlinedEspText = [&](ImFont* f, float sz, float x, float y, ImU32 col, const char* txt) {
            ImU32 sh = IM_COL32(0, 0, 0, static_cast<int>(aa * 0.88f));
            dl->AddText(f, sz, ImVec2(x + 1.0f, y + 1.0f), sh, txt);
            dl->AddText(f, sz, ImVec2(x,        y),        col, txt);
        };

        // Option 3 Ultra-Minimalist Header: Name + Colored HP Number (zero vertical bar obstructing enemies!)
        // Includes smart anti-overlap stacking so behind-enemy headers never collide with closer enemies.
        const bool showNameNow = g_Config.visuals.name && (g_players_render[i].name[0] != '\0');
        const bool showHpNow   = g_Config.visuals.health && (g_players_render[i].health > 0);
        if (showNameNow || showHpNow) {
            constexpr float kHeaderSz = 12.5f;
            constexpr float kHpGap    = 6.0f;

            ImVec2 nameSz(0.0f, 0.0f);
            if (showNameNow) {
                nameSz = espUiFont->CalcTextSizeA(kHeaderSz, FLT_MAX, 0.0f, g_players_render[i].name);
            }

            char hpBuf[16]{};
            ImVec2 hpSz(0.0f, 0.0f);
            ImU32 hpCol = IM_COL32(68, 238, 136, aa);
            if (showHpNow) {
                int hpVal = std::clamp(g_players_render[i].health, 0, 999);
                snprintf(hpBuf, sizeof(hpBuf), "%d", hpVal);
                hpSz = espUiFont->CalcTextSizeA(kHeaderSz, FLT_MAX, 0.0f, hpBuf);
                if (hpVal >= 75) {
                    hpCol = IM_COL32(68, 238, 136, aa);   // Emerald Green
                } else if (hpVal >= 40) {
                    hpCol = IM_COL32(255, 202, 58, aa);   // Warm Gold
                } else {
                    hpCol = IM_COL32(255, 69, 94, aa);    // Vivid Crimson
                }
            }

            float totalW = nameSz.x + hpSz.x + ((showNameNow && showHpNow) ? kHpGap : 0.0f);
            float lineH  = (nameSz.y > hpSz.y) ? nameSz.y : hpSz.y;
            float headGap = std::clamp(boxHeight * 0.020f, 3.0f, 6.0f);
            float nx = std::floor(centerX - totalW * 0.5f);
            float ny = std::floor(minY - lineH - headGap);

            // Depth-based 2D occlusion clipping (zero vertical stacking):
            // Any part of a farther enemy's header covered by a closer enemy's body or header is cleanly clipped away.
            EspRect2D visibleParts[32]{};
            visibleParts[0] = EspRect2D{ nx - 1.0f, ny - 1.0f, nx + totalW + 2.0f, ny + lineH + 2.0f };
            int visCount = 1;
            for (int fb = 0; fb < frontBodyCount && visCount > 0; ++fb) {
                visCount = SubtractOccluderFromRects(visibleParts, visCount, 32, frontBodyRects[fb]);
            }
            for (int fl = 0; fl < frontLabelCount && visCount > 0; ++fl) {
                visCount = SubtractOccluderFromRects(visibleParts, visCount, 32, frontLabelRects[fl]);
            }

            if (visCount > 0) {
                for (int vp = 0; vp < visCount; ++vp) {
                    dl->PushClipRect(ImVec2(visibleParts[vp].x0, visibleParts[vp].y0),
                                     ImVec2(visibleParts[vp].x1, visibleParts[vp].y1), true);
                    float curX = nx;
                    if (showNameNow) {
                        drawOutlinedEspText(espUiFont, kHeaderSz, curX, ny, IM_COL32(246, 249, 255, aa), g_players_render[i].name);
                        curX += nameSz.x + kHpGap;
                    }
                    if (showHpNow) {
                        drawOutlinedEspText(espUiFont, kHeaderSz, curX, ny, hpCol, hpBuf);
                    }
                    dl->PopClipRect();
                }
                if (frontLabelCount < kMaxPlayers) {
                    frontLabelRects[frontLabelCount++] = EspRect2D{ nx - 2.0f, ny - 1.0f, nx + totalW + 2.0f, ny + lineH + 1.0f };
                }
            }
        }

        // Register this enemy's body box as an occluder for all farther enemies
        if (frontBodyCount < kMaxPlayers && maxX > minX && maxY > minY) {
            frontBodyRects[frontBodyCount++] = EspRect2D{ minX - 1.0f, minY - 1.0f, maxX + 1.0f, maxY + 1.0f };
        }

        float currentBottomY = maxY + 3.0f;

        if (g_Config.visuals.weapon && g_players_render[i].weaponId != 0) {
            const char* wName = "J"; // Default
            bool isBomb = false;
            switch (g_players_render[i].weaponId) {
                case 1: wName = "A"; break; // Deagle
                case 2: wName = "B"; break; // Dualies
                case 3: wName = "C"; break; // Five-Seven
                case 4: wName = "D"; break; // Glock
                case 7: wName = "W"; break; // AK47
                case 8: wName = "U"; break; // AUG
                case 9: wName = "Z"; break; // AWP
                case 10: wName = "R"; break; // FAMAS
                case 11: wName = "X"; break; // G3SG1
                case 13: wName = "Q"; break; // Galil
                case 14: wName = "g"; break; // M249
                case 16: wName = "S"; break; // M4A4
                case 17: wName = "K"; break; // MAC-10
                case 19: wName = "P"; break; // P90
                case 23: wName = "L"; break; // MP5
                case 24: wName = "O"; break; // UMP-45
                case 25: wName = "b"; break; // XM1014
                case 26: wName = "M"; break; // Bizon
                case 27: wName = "d"; break; // MAG-7
                case 28: wName = "f"; break; // Negev
                case 29: wName = "c"; break; // Sawed-off
                case 30: wName = "H"; break; // Tec-9
                case 31: wName = "J"; break; // Zeus
                case 32: wName = "E"; break; // P2000
                case 33: wName = "N"; break; // MP7
                case 34: wName = "O"; break; // MP9
                case 35: wName = "e"; break; // Nova
                case 36: wName = "F"; break; // P250
                case 38: wName = "Y"; break; // SCAR-20
                case 39: wName = "V"; break; // SG553
                case 40: wName = "a"; break; // SSG08
                case 42: wName = "]"; break; // Knife (Vanilla)
                case 43: wName = "i"; break; // Flash
                case 44: wName = "j"; break; // HE
                case 45: wName = "k"; break; // Smoke
                case 46: wName = "l"; break; // Molotov
                case 47: wName = "m"; break; // Decoy
                case 48: wName = "n"; break; // Incendiary
                case 49: wName = "o"; isBomb = true; break; // C4
                case 59: wName = "]"; break; // Knife (T)
                case 60: wName = "T"; break; // M4A1-S
                case 61: wName = "G"; break; // USP-S
                case 63: wName = "I"; break; // CZ75
                case 64: wName = "J"; break; // Revolver
            }

            float fontSize = 13.5f;
            ImFont* weaponFont = g_weaponFontExt ? g_weaponFontExt : espUiFont;
            ImVec2 ws = weaponFont->CalcTextSizeA(fontSize, FLT_MAX, 0.0f, wName);

            bool hasBomb = (g_players_render[i].pawnIdx != 0 && g_players_render[i].pawnIdx == g_bomb_render.carrierPawnIdx);
            ImU32 wepColor = hasBomb ? IM_COL32(255, 70, 80, aa) : IM_COL32(242, 246, 255, aa);

            float wx = std::floor(centerX - ws.x * 0.5f);
            float wy = std::floor(currentBottomY);

            // Clean outlined weapon icon (zero opaque black box covering enemies behind!)
            dl->AddText(weaponFont, fontSize, ImVec2(wx + 1.0f, wy + 1.0f), IM_COL32(0, 0, 0, static_cast<int>(aa * 0.85f)), wName);
            dl->AddText(weaponFont, fontSize, ImVec2(wx, wy), wepColor, wName);
            currentBottomY += ws.y + 2.0f;
        }

        // Ultra-slim VIP Enemy Weapon Ammo Bar (2px) & crisp 10.5px outlined count
        if (g_Config.visuals.ammo_esp && g_players_render[i].ammoMax > 0 && g_players_render[i].ammoClip >= 0) {
            const int clip = g_players_render[i].ammoClip;
            const int maxC = g_players_render[i].ammoMax;
            const bool reloading = g_players_render[i].isReloading;
            const float ratio = std::clamp(static_cast<float>(clip) / static_cast<float>(maxC), 0.0f, 1.0f);
            const float nowT = static_cast<float>(ImGui::GetTime());

            ImU32 fillCol = IM_COL32(95, 220, 255, aa); // Full: Ice-Cyan
            if (reloading) {
                float p = 0.55f + 0.45f * std::sin(nowT * 9.0f);
                fillCol = IM_COL32(200, 120, 255, static_cast<int>(aa * p));
            } else if (ratio <= 0.20f || clip == 0) {
                float p = 0.65f + 0.35f * std::sin(nowT * 10.0f);
                fillCol = IM_COL32(255, 65, 85, static_cast<int>(aa * p));
            } else if (ratio <= 0.35f) {
                fillCol = IM_COL32(255, 190, 55, aa);
            }

            char ammoTxt[20]{};
            if (reloading) snprintf(ammoTxt, sizeof(ammoTxt), "RELOAD");
            else           snprintf(ammoTxt, sizeof(ammoTxt), "%d/%d", clip, maxC);

            constexpr float kAmmoSz = 10.5f;
            ImVec2 ts = espUiFont->CalcTextSizeA(kAmmoSz, FLT_MAX, 0.0f, ammoTxt);
            const float barW = std::max(30.0f, ts.x + 4.0f);
            const float barH = 2.0f;
            const float bx = std::floor(centerX - barW * 0.5f);
            const float by = std::floor(currentBottomY);

            dl->AddRectFilled(ImVec2(bx - 1.0f, by - 1.0f), ImVec2(bx + barW + 1.0f, by + barH + 1.0f),
                              IM_COL32(0, 0, 0, static_cast<int>(aa * 0.72f)), 0.0f);
            float fillW = reloading ? (barW * (0.5f + 0.5f * std::sin(nowT * 7.0f))) : (barW * ratio);
            if (fillW > 0.5f) {
                dl->AddRectFilled(ImVec2(bx, by), ImVec2(bx + fillW, by + barH), fillCol, 0.0f);
            }

            float ty = by + barH + 1.5f;
            drawOutlinedEspText(espUiFont, kAmmoSz, std::floor(centerX - ts.x * 0.5f), ty,
                                reloading ? fillCol : IM_COL32(232, 242, 255, aa), ammoTxt);
            currentBottomY = ty + ts.y + 1.5f;
        }

        if (g_Config.visuals.distance) {
            float dx = g_players_render[i].position.x - g_localPos_render.x;
            float dy = g_players_render[i].position.y - g_localPos_render.y;
            float dz = g_players_render[i].position.z - g_localPos_render.z;
            float dist = std::sqrt(dx*dx + dy*dy + dz*dz) * 0.0254f;
            char distText[16];
            snprintf(distText, sizeof(distText), "%.0fm", dist);
            constexpr float kDistSz = 10.5f;
            ImVec2 ts = espUiFont->CalcTextSizeA(kDistSz, FLT_MAX, 0.0f, distText);
            drawOutlinedEspText(espUiFont, kDistSz, std::floor(centerX - ts.x * 0.5f), std::floor(currentBottomY),
                                IM_COL32(200, 210, 222, aa), distText);
        }

    }

    if (g_Config.info.show_spectators) {
        int specCount = g_numSpectators_render;

        static char static_header[256];
        static char static_no_one_header[256];
        static char static_spec_name[64][128];

        if (specCount > 0) {
            // O'ng chetda - panel kengligi 240, vertikal markazda
            float panel_w = 240.0f;
            float panel_x = screenWidth - panel_w - 20.0f;
            
            // Animation for pulse effect (Yellow / Blue)
            float t = (float)ImGui::GetTime();
            float pulse = 0.5f + std::sin(t * 4.0f) * 0.5f;

            if (g_spectatedPlayerName_render[0]) {
                // Dead, watching someone else
                static auto specEn = ENCRYPT("WATCHING:");
                static auto specRu = ENCRYPT("СМОТРЯТ ЗА:");
                static auto specUz = ENCRYPT("KUZATILMOQDA:");
                
                const char* specText;
                if (g_Config.misc.language == 2) specText = (const char*)specUz;
                else if (g_Config.misc.language == 1) specText = (const char*)specRu;
                else specText = (const char*)specEn;

                snprintf(static_header, sizeof(static_header), "%d %s %s", specCount, specText, g_spectatedPlayerName_render);
            } else {
                // Alive, watching ourselves
                static auto specEn = ENCRYPT("WATCHING YOU");
                static auto specRu = ENCRYPT("СМОТРЯТ ЗА ВАМИ");
                static auto specUz = ENCRYPT("SIZNI KUZATYAPTI");
                
                const char* specText;
                if (g_Config.misc.language == 2) specText = (const char*)specUz;
                else if (g_Config.misc.language == 1) specText = (const char*)specRu;
                else specText = (const char*)specEn;

                snprintf(static_header, sizeof(static_header), "%d %s", specCount, specText);
            }

            ImVec2 hsize = ImGui::CalcTextSize(static_header);

            float panel_h = hsize.y + 12.0f + (specCount * (hsize.y + 4.0f)) + 16.0f;
            float panel_y = (screenHeight - panel_h) * 0.5f;

            // Deep blue/black background with glassmorphism style
            dl->AddRectFilled(ImVec2(panel_x, panel_y),
                              ImVec2(panel_x + panel_w, panel_y + panel_h),
                              IM_COL32(10, 15, 25, 230), 8.0f);

            // Terrorist Yellow / Specnaz Blue gradient border simulation
            ImU32 alertColor = IM_COL32(255, 215, 0, (int)(150 + 105 * pulse)); // Gold/Yellow
            dl->AddRect(ImVec2(panel_x, panel_y),
                        ImVec2(panel_x + panel_w, panel_y + panel_h),
                        alertColor, 8.0f, 0, 2.0f);
                        
            // Left side accent line (Specnaz Blue)
            dl->AddLine(ImVec2(panel_x + 4, panel_y + 4), 
                        ImVec2(panel_x + 4, panel_y + panel_h - 4), 
                        IM_COL32(0, 150, 255, 220), 3.0f);

            // Simple alert dot
            dl->AddCircleFilled(ImVec2(panel_x + 20, panel_y + 18), 4.0f, alertColor, 12);
            dl->AddCircle(ImVec2(panel_x + 20, panel_y + 18), 7.0f, IM_COL32(0, 150, 255, (int)(100 + 100 * pulse)), 12, 1.5f);

            // Header text (Gold/Yellow)
            dl->AddText(ImGui::GetFont(), 16.0f, ImVec2(panel_x + 36, panel_y + 10),
                        IM_COL32(255, 220, 50, 255), static_header);
                        
            // Divider line
            dl->AddLine(ImVec2(panel_x + 15, panel_y + 32), 
                        ImVec2(panel_x + panel_w - 15, panel_y + 32), 
                        IM_COL32(255, 255, 255, 40), 1.0f);

            // Render each spectator name with their team color
            float y_offset = panel_y + 38.0f;
            for (int i = 0; i < specCount; ++i) {
                ImU32 nameColor = IM_COL32(180, 180, 180, 255); // Default grey
                if (g_activeSpectators_render[i].team == 2) {
                    nameColor = IM_COL32(255, 220, 50, 255); // Terrorist (Yellow)
                } else if (g_activeSpectators_render[i].team == 3) {
                    nameColor = IM_COL32(0, 180, 255, 255); // CT (Blue/Cyan)
                }
                
                if (g_activeSpectators_render[i].name[0]) {
                    snprintf(static_spec_name[i], sizeof(static_spec_name[i]), "%s", g_activeSpectators_render[i].name);
                } else {
                    static auto decryptedUnknown = ENCRYPT("?");
                    snprintf(static_spec_name[i], sizeof(static_spec_name[i]), "%s", (const char*)decryptedUnknown);
                }
                
                dl->AddText(ImVec2(panel_x + 16, y_offset), nameColor, static_spec_name[i]);
                y_offset += hsize.y + 4.0f;
            }
        } else {
            // No one is watching - draw dim indicator
            if (g_spectatedPlayerName_render[0]) {
                static auto spec0En = ENCRYPT("No watching:");
                static auto spec0Ru = ENCRYPT("Никто не смотрит:");
                static auto spec0Uz = ENCRYPT("Hech kim kuzatmayapti:");
                
                const char* specText0;
                if (g_Config.misc.language == 2) specText0 = (const char*)spec0Uz;
                else if (g_Config.misc.language == 1) specText0 = (const char*)spec0Ru;
                else specText0 = (const char*)spec0En;
                
                snprintf(static_no_one_header, sizeof(static_no_one_header), "%s %s", specText0, g_spectatedPlayerName_render);
            } else {
                static auto spec0En = ENCRYPT("No watching");
                static auto spec0Ru = ENCRYPT("Никто не смотрит");
                static auto spec0Uz = ENCRYPT("Hech kim kuzatmayapti");
                
                const char* specText0;
                if (g_Config.misc.language == 2) specText0 = (const char*)spec0Uz;
                else if (g_Config.misc.language == 1) specText0 = (const char*)spec0Ru;
                else specText0 = (const char*)spec0En;
                
                snprintf(static_no_one_header, sizeof(static_no_one_header), "%s", specText0);
            }
            
            float panel_w = 220.0f;
            if (g_spectatedPlayerName_render[0]) {
                panel_w = 260.0f; // Give more room for the spectated player's name
            }

            ImVec2 hsize = ImGui::CalcTextSize(static_no_one_header);
            float panel_h = hsize.y + 16.0f;
            float panel_x = screenWidth - panel_w - 20.0f;
            float panel_y = (screenHeight - panel_h) * 0.5f;

            dl->AddRectFilled(ImVec2(panel_x, panel_y),
                              ImVec2(panel_x + panel_w, panel_y + panel_h),
                              IM_COL32(10, 15, 25, 120), 8.0f);
            
            // Dim blue border
            dl->AddRect(ImVec2(panel_x, panel_y),
                        ImVec2(panel_x + panel_w, panel_y + panel_h),
                        IM_COL32(0, 150, 255, 60), 8.0f, 0, 1.0f);

            // Left side accent line (Specnaz Blue, dim)
            dl->AddLine(ImVec2(panel_x + 4, panel_y + 4), 
                        ImVec2(panel_x + 4, panel_y + panel_h - 4), 
                        IM_COL32(0, 150, 255, 60), 3.0f);

            // Simple dot
            dl->AddCircleFilled(ImVec2(panel_x + 20, panel_y + (panel_h * 0.5f)), 3.0f, IM_COL32(0, 150, 255, 100), 12);

            // Header text (Dim Cyan/Blue)
            dl->AddText(ImGui::GetFont(), 16.0f, ImVec2(panel_x + 36, panel_y + 8),
                        IM_COL32(100, 200, 255, 120), static_no_one_header);
        }
    }
    
    if (g_Config.visuals.bomb_esp && g_bomb_render.isPlanted) {
        ULONGLONG nowMs = GetTickCount64();
        float elapsedSec = (g_bomb_render.sampleTickMs != 0 && nowMs >= g_bomb_render.sampleTickMs)
            ? std::min(0.25f, static_cast<float>(nowMs - g_bomb_render.sampleTickMs) * 0.001f)
            : 0.0f;

        float timerLen = (g_bomb_render.timerLength >= 10.0f && g_bomb_render.timerLength <= 120.0f)
            ? g_bomb_render.timerLength : 40.0f;
        float timeRemaining = std::clamp(g_bomb_render.blowTime - elapsedSec, 0.0f, timerLen);
        float defuseRemaining = g_bomb_render.isBeingDefused
            ? std::max(0.0f, g_bomb_render.defuseTime - elapsedSec) : 0.0f;

        extern ImFont* g_weaponFontExt;
        auto lblDefuseTag = ENCRYPT("DEFUSE");
        auto lblOkTag     = ENCRYPT("OK");
        auto lblLateTag   = ENCRYPT("LATE");

        EspHealthUI::DrawBombCountdownHud(
            dl, g_weaponFontExt, screenWidth, screenHeight,
            g_bomb_render.site,
            timeRemaining, timerLen,
            g_bomb_render.isBeingDefused, defuseRemaining, g_bomb_render.defuseLength,
            static_cast<float>(ImGui::GetTime()),
            lblDefuseTag, lblOkTag, lblLateTag);
    }
    
    // PRO VIP Minimalist Grenade ESP (Memesense/Skeet clean style: thin trajectory arc + crisp label + sleek timer bar)
    if (g_Config.visuals.grenade_esp) {
        const ULONGLONG nowMs = GetTickCount64();
        ImFont* uiFont = ImGui::GetFont();

        auto getGrenadeAccent = [](GrenadeESP::GrenadeType t, int& r, int& g, int& b) {
            switch (t) {
                case GrenadeESP::GrenadeType::HE:         r = 255; g = 90;  b = 75;  break;
                case GrenadeESP::GrenadeType::Smoke:      r = 215; g = 238; b = 255; break;
                case GrenadeESP::GrenadeType::Flash:      r = 255; g = 240; b = 155; break;
                case GrenadeESP::GrenadeType::Molotov:
                case GrenadeESP::GrenadeType::Incendiary:
                case GrenadeESP::GrenadeType::Inferno:    r = 255; g = 135; b = 55;  break;
                case GrenadeESP::GrenadeType::Decoy:      r = 200; g = 150; b = 255; break;
                default:                                  r = 235; g = 235; b = 235; break;
            }
        };

        // Helper: sleek minimalist label + thin horizontal timer bar (exact screenshot style)
        auto drawMinimalGrenadeMarker = [&](const GrenadeESP::Vec3& worldPos, const char* tag,
                                            float fracRemaining, bool hasBar, int r, int g, int b) {
            Vector2 scr{};
            if (!WorldToScreen({ worldPos.x, worldPos.y, worldPos.z + 4.0f }, scr, screenWidth, screenHeight)) return;

            const float fontSize = 11.5f;
            ImVec2 tSz = uiFont->CalcTextSizeA(fontSize, FLT_MAX, 0.0f, tag);
            float tx = scr.x - tSz.x * 0.5f;
            float ty = scr.y - tSz.y - (hasBar ? 5.0f : 2.0f);

            // Crisp 1px drop shadow + clean white uppercase text
            dl->AddText(uiFont, fontSize, ImVec2(tx + 1.0f, ty + 1.0f), IM_COL32(0, 0, 0, 210), tag);
            dl->AddText(uiFont, fontSize, ImVec2(tx, ty), IM_COL32(242, 246, 252, 240), tag);

            if (hasBar) {
                const float barW = std::max(32.0f, tSz.x + 6.0f);
                const float barH = 3.0f;
                const float bx = scr.x - barW * 0.5f;
                const float by = scr.y - 2.0f;
                float clamped = std::clamp(fracRemaining, 0.0f, 1.0f);

                dl->AddRectFilled(ImVec2(bx - 1.0f, by - 1.0f), ImVec2(bx + barW + 1.0f, by + barH + 1.0f),
                                  IM_COL32(0, 0, 0, 200), 0.0f);
                if (clamped > 0.01f) {
                    dl->AddRectFilled(ImVec2(bx, by), ImVec2(bx + barW * clamped, by + barH),
                                      IM_COL32(r, g, b, 240), 0.0f);
                }
            }
        };

        // --- Part A: Live 300-FPS Self-Only VIP Pre-Throw Arc & 3D Surface-Aligned Landing Beacon ---
        GrenadeESP::GrenadePreviewSnapshot prevSnap{};
        Wallbang::CopyGrenadePreviews(prevSnap);
        if (prevSnap.count > 0u && prevSnap.items[0].active && prevSnap.items[0].pointCount >= 2u) {
            const auto& pr = prevSnap.items[0];
            int r = 235, g = 242, b = 255;
            getGrenadeAccent(pr.type, r, g, b);
            const float pinMul = pr.pinPulled ? 1.0f : 0.72f;
            const float timeSec = static_cast<float>(nowMs % 60000ULL) * 0.001f;

            // Helper: draw a 3D ring aligned to any wall/floor surface normal
            auto drawSurfaceRing3D = [&](const GrenadeESP::Vec3& center, const GrenadeESP::Vec3& norm,
                                         float radius, int segs, ImU32 col, float thickness, float rotPhase = 0.0f) {
                VipExtras::Vec3 n{ norm.x, norm.y, norm.z };
                float nLen = std::sqrt(n.x * n.x + n.y * n.y + n.z * n.z);
                if (nLen > 1e-4f) { n.x /= nLen; n.y /= nLen; n.z /= nLen; }
                else { n = { 0.0f, 0.0f, 1.0f }; }
                VipExtras::Vec3 u{}, v{};
                VipExtras::BuildSurfaceTangents(n, u, v);
                ImVec2 ringPts[36]{};
                int cnt = 0;
                const int nSeg = std::clamp(segs, 10, 32);
                for (int s = 0; s <= nSeg; ++s) {
                    float a = rotPhase + static_cast<float>(s) * (6.2831853f / static_cast<float>(nSeg));
                    float ca = std::cos(a) * radius;
                    float sa = std::sin(a) * radius;
                    Vector3 wp{
                        center.x + u.x * ca + v.x * sa + n.x * 0.8f,
                        center.y + u.y * ca + v.y * sa + n.y * 0.8f,
                        center.z + u.z * ca + v.z * sa + n.z * 0.8f
                    };
                    Vector2 sc{};
                    if (WorldToScreen(wp, sc, screenWidth, screenHeight)) {
                        ringPts[cnt++] = ImVec2(sc.x, sc.y);
                    } else if (cnt >= 2) {
                        dl->AddPolyline(ringPts, cnt, col, ImDrawFlags_None, thickness);
                        cnt = 0;
                    } else {
                        cnt = 0;
                    }
                }
                if (cnt >= 2) {
                    dl->AddPolyline(ringPts, cnt, col, ImDrawFlags_None, thickness);
                }
            };

            // 1. Dual-layer neon-silk trajectory ribbon with gradient accent + traveling energy pulse
            const float pulsePos = std::fmod(timeSec * 1.45f, 1.0f);
            const float invCnt   = 1.0f / static_cast<float>(pr.pointCount - 1u);
            for (uint16_t k = 1u; k < pr.pointCount; ++k) {
                Vector2 s0{}, s1{};
                if (WorldToScreen({ pr.points[k - 1u].x, pr.points[k - 1u].y, pr.points[k - 1u].z }, s0, screenWidth, screenHeight) &&
                    WorldToScreen({ pr.points[k].x, pr.points[k].y, pr.points[k].z }, s1, screenWidth, screenHeight)) {
                    const float frac = static_cast<float>(k) * invCnt;
                    // Smooth fade-in near hand so it never obscures the viewmodel
                    const float handFade = std::clamp(frac * 6.0f, 0.15f, 1.0f);
                    // Traveling luminous bead along the arc
                    float dPulse = std::fabs(frac - pulsePos);
                    if (dPulse > 0.5f) dPulse = 1.0f - dPulse;
                    const float pulseBoost = std::max(0.0f, 1.0f - dPulse * 9.0f);

                    // Blend from crisp ice-white near hand to vivid grenade accent near landing
                    const int cr = static_cast<int>(242.0f + (static_cast<float>(r) - 242.0f) * frac);
                    const int cg = static_cast<int>(246.0f + (static_cast<float>(g) - 246.0f) * frac);
                    const int cb = static_cast<int>(255.0f + (static_cast<float>(b) - 255.0f) * frac);

                    const int glowA = static_cast<int>((42.0f + 58.0f * pulseBoost) * handFade * pinMul);
                    const int coreA = static_cast<int>((175.0f + 75.0f * pulseBoost) * handFade * pinMul);
                    dl->AddLine(ImVec2(s0.x, s0.y), ImVec2(s1.x, s1.y), IM_COL32(r, g, b, glowA), 4.6f + 1.8f * pulseBoost);
                    dl->AddLine(ImVec2(s0.x, s0.y), ImVec2(s1.x, s1.y), IM_COL32(cr, cg, cb, coreA), 1.65f + 0.85f * pulseBoost);
                }
            }

            // 2. 3D surface-aligned bounce rings + crisp diamond core on every wall/floor bounce
            for (uint8_t bi = 0u; bi < pr.bounceCount && bi < GrenadeESP::kMaxPreviewBounces; ++bi) {
                drawSurfaceRing3D(pr.bounces[bi], pr.bounceNormals[bi], 5.5f, 16,
                                  IM_COL32(r, g, b, static_cast<int>(195.0f * pinMul)), 1.5f, timeSec * 1.2f);
                Vector2 bs{};
                if (WorldToScreen({ pr.bounces[bi].x, pr.bounces[bi].y, pr.bounces[bi].z }, bs, screenWidth, screenHeight)) {
                    const float dR = 3.2f;
                    ImVec2 dPts[4] = {
                        ImVec2(bs.x, bs.y - dR), ImVec2(bs.x + dR, bs.y),
                        ImVec2(bs.x, bs.y + dR), ImVec2(bs.x - dR, bs.y)
                    };
                    dl->AddConvexPolyFilled(dPts, 4, IM_COL32(255, 255, 255, static_cast<int>(235.0f * pinMul)));
                    dl->AddPolyline(dPts, 4, IM_COL32(r, g, b, static_cast<int>(240.0f * pinMul)), ImDrawFlags_Closed, 1.2f);
                }
            }

            // 3. VIP 3D surface-aligned landing beacon (outer ring + breathing inner pulse + 4 corner ticks + vertical light stem)
            const float pulseWave = 0.5f + 0.5f * std::sin(timeSec * 4.2f);
            const float outerR = (pr.type == GrenadeESP::GrenadeType::Smoke) ? 34.0f
                               : (pr.type == GrenadeESP::GrenadeType::Molotov || pr.type == GrenadeESP::GrenadeType::Incendiary) ? 30.0f
                               : (pr.type == GrenadeESP::GrenadeType::HE) ? 26.0f : 20.0f;
            const float innerR = 7.5f + 5.5f * pulseWave;

            // Soft glow outer ring + crisp accent ring + breathing inner ring
            drawSurfaceRing3D(pr.landingPos, pr.landingNormal, outerR, 28,
                              IM_COL32(r, g, b, static_cast<int>(55.0f * pinMul)), 4.2f, 0.0f);
            drawSurfaceRing3D(pr.landingPos, pr.landingNormal, outerR, 28,
                              IM_COL32(r, g, b, static_cast<int>(215.0f * pinMul)), 1.7f, 0.0f);
            drawSurfaceRing3D(pr.landingPos, pr.landingNormal, innerR, 20,
                              IM_COL32(255, 255, 255, static_cast<int>((185.0f - 85.0f * pulseWave) * pinMul)), 1.35f, timeSec * 1.5f);

            // 4 rotating tactical crosshair ticks on the outer landing ring
            {
                VipExtras::Vec3 n{ pr.landingNormal.x, pr.landingNormal.y, pr.landingNormal.z };
                float nLen = std::sqrt(n.x * n.x + n.y * n.y + n.z * n.z);
                if (nLen > 1e-4f) { n.x /= nLen; n.y /= nLen; n.z /= nLen; }
                else { n = { 0.0f, 0.0f, 1.0f }; }
                VipExtras::Vec3 u{}, v{};
                VipExtras::BuildSurfaceTangents(n, u, v);
                for (int ti = 0; ti < 4; ++ti) {
                    float a = timeSec * 0.9f + static_cast<float>(ti) * 1.5707963f;
                    float ca = std::cos(a), sa = std::sin(a);
                    float rIn = outerR - 4.5f, rOut = outerR + 4.5f;
                    Vector3 wA{
                        pr.landingPos.x + (u.x * ca + v.x * sa) * rIn + n.x * 0.8f,
                        pr.landingPos.y + (u.y * ca + v.y * sa) * rIn + n.y * 0.8f,
                        pr.landingPos.z + (u.z * ca + v.z * sa) * rIn + n.z * 0.8f
                    };
                    Vector3 wB{
                        pr.landingPos.x + (u.x * ca + v.x * sa) * rOut + n.x * 0.8f,
                        pr.landingPos.y + (u.y * ca + v.y * sa) * rOut + n.y * 0.8f,
                        pr.landingPos.z + (u.z * ca + v.z * sa) * rOut + n.z * 0.8f
                    };
                    Vector2 pA{}, pB{};
                    if (WorldToScreen(wA, pA, screenWidth, screenHeight) &&
                        WorldToScreen(wB, pB, screenWidth, screenHeight)) {
                        dl->AddLine(ImVec2(pA.x, pA.y), ImVec2(pB.x, pB.y), IM_COL32(255, 255, 255, static_cast<int>(215.0f * pinMul)), 1.5f);
                    }
                }
            }

            // Center diamond + vertical luminous stem to grenade tag
            Vector2 ls{}, lsTop{};
            GrenadeESP::Vec3 tagPos{ pr.landingPos.x, pr.landingPos.y, pr.landingPos.z + 14.0f };
            if (WorldToScreen({ pr.landingPos.x, pr.landingPos.y, pr.landingPos.z + 1.5f }, ls, screenWidth, screenHeight)) {
                if (WorldToScreen({ tagPos.x, tagPos.y, tagPos.z }, lsTop, screenWidth, screenHeight)) {
                    dl->AddLine(ImVec2(ls.x, ls.y), ImVec2(lsTop.x, lsTop.y), IM_COL32(r, g, b, static_cast<int>(165.0f * pinMul)), 1.2f);
                }
                const float dR = pr.pinPulled ? 4.4f : 3.6f;
                ImVec2 dPts[4] = {
                    ImVec2(ls.x, ls.y - dR), ImVec2(ls.x + dR, ls.y),
                    ImVec2(ls.x, ls.y + dR), ImVec2(ls.x - dR, ls.y)
                };
                dl->AddCircleFilled(ImVec2(ls.x, ls.y), dR + 3.5f, IM_COL32(r, g, b, static_cast<int>(55.0f * pinMul)), 14);
                dl->AddConvexPolyFilled(dPts, 4, IM_COL32(r, g, b, static_cast<int>(245.0f * pinMul)));
                dl->AddPolyline(dPts, 4, IM_COL32(255, 255, 255, static_cast<int>(235.0f * pinMul)), ImDrawFlags_Closed, 1.1f);
            }
            drawMinimalGrenadeMarker(tagPos, GrenadeESP::GetGrenadeShortTag(pr.type), 1.0f, false, r, g, b);
        }

        // --- Part B: Active Thrown Projectiles & Landed/Detonated Smoke/Fire (Exact Screenshot Style) ---
        const uint32_t gCnt = std::min<uint32_t>(g_grenades_render.count, static_cast<uint32_t>(GrenadeESP::kMaxGrenades));
        for (uint32_t gi = 0u; gi < gCnt; ++gi) {
            const auto& gr = g_grenades_render.items[gi];
            if (!gr.active) continue;
            {
                const float gdx = gr.pos.x - g_localPos_render.x;
                const float gdy = gr.pos.y - g_localPos_render.y;
                const float gdz = gr.pos.z - g_localPos_render.z;
                if ((gdx * gdx + gdy * gdy + gdz * gdz) > 1395003.0f) continue;
            }

            int r = 235, g = 242, b = 255;
            getGrenadeAccent(gr.type, r, g, b);

            float elapsed = (gr.sampleTickMs != 0ULL && nowMs >= gr.sampleTickMs)
                ? std::min(0.25f, static_cast<float>(nowMs - gr.sampleTickMs) * 0.001f) : 0.0f;
            float remSec = std::max(0.0f, gr.remainingSec - elapsed);

            // 1. Clean thin translucent flight trail arc (matches screenshot)
            if (gr.trailCount >= 2u) {
                for (uint16_t t = 1u; t < gr.trailCount; ++t) {
                    Vector2 p0{}, p1{};
                    if (WorldToScreen({ gr.trail[t - 1u].x, gr.trail[t - 1u].y, gr.trail[t - 1u].z }, p0, screenWidth, screenHeight) &&
                        WorldToScreen({ gr.trail[t].x, gr.trail[t].y, gr.trail[t].z }, p1, screenWidth, screenHeight)) {
                        float frac = static_cast<float>(t) / static_cast<float>(gr.trailCount);
                        int a = static_cast<int>(45.0f + 150.0f * frac);
                        dl->AddLine(ImVec2(p0.x, p0.y), ImVec2(p1.x, p1.y), IM_COL32(235, 242, 250, a), 1.2f);
                    }
                }
            }

            // 2. Thin predicted arc while airborne
            if (gr.inFlight && gr.predCount >= 2u) {
                for (uint16_t p = 1u; p < gr.predCount; ++p) {
                    Vector2 s0{}, s1{};
                    if (WorldToScreen({ gr.predArc[p - 1u].x, gr.predArc[p - 1u].y, gr.predArc[p - 1u].z }, s0, screenWidth, screenHeight) &&
                        WorldToScreen({ gr.predArc[p].x, gr.predArc[p].y, gr.predArc[p].z }, s1, screenWidth, screenHeight)) {
                        dl->AddLine(ImVec2(s0.x, s0.y), ImVec2(s1.x, s1.y), IM_COL32(235, 242, 250, 125), 1.1f);
                    }
                }
            }

            // 3. Minimalist Label + Horizontal Timer Bar at exact grenade / smoke / fire position
            bool hasTimer = (gr.totalDurationSec > 0.1f && remSec > 0.0f);
            float frac = hasTimer ? (remSec / gr.totalDurationSec) : 1.0f;
            drawMinimalGrenadeMarker(gr.pos, GrenadeESP::GetGrenadeShortTag(gr.type), frac, hasTimer, r, g, b);
        }
    }

    // =========================================================================
    // #4 PRO VIP Dropped Weapons & Defuse Kit ESP (Permanent: Diamond Pin)
    // =========================================================================
    if (g_Config.visuals.dropped_items_esp && g_vipExtras_render.dropped.count > 0u) {
        extern ImFont* g_weaponFontExt;
        const uint32_t dCnt = std::min<uint32_t>(g_vipExtras_render.dropped.count, static_cast<uint32_t>(VipExtras::kMaxDroppedItems));
        ImFont* uiFont     = ImGui::GetFont();
        ImFont* weaponFont = g_weaponFontExt ? g_weaponFontExt : uiFont;

        auto drawOutlined = [&](ImFont* fnt, float fSize, ImVec2 pos, ImU32 col, int shadowA, const char* txt) {
            ImU32 sh = IM_COL32(0, 0, 0, shadowA);
            dl->AddText(fnt, fSize, ImVec2(pos.x + 1.0f, pos.y + 1.0f), sh, txt);
            dl->AddText(fnt, fSize, ImVec2(pos.x - 0.8f, pos.y),        sh, txt);
            dl->AddText(fnt, fSize, ImVec2(pos.x + 0.8f, pos.y),        sh, txt);
            dl->AddText(fnt, fSize, ImVec2(pos.x,        pos.y - 0.8f), sh, txt);
            dl->AddText(fnt, fSize, pos, col, txt);
        };

        for (uint32_t di = 0u; di < dCnt; ++di) {
            const auto& item = g_vipExtras_render.dropped.items[di];
            const bool isVipDrop = (item.tier == VipExtras::ItemTier::HighGold || item.tier == VipExtras::ItemTier::KitCyan);

            Vector2 gnd{};
            if (!WorldToScreen({ item.pos.x, item.pos.y, item.pos.z + 1.5f }, gnd, screenWidth, screenHeight)) continue;

            int r = 205, g = 216, b = 230;
            switch (item.tier) {
                case VipExtras::ItemTier::HighGold: r = 255; g = 208; b = 78;  break;
                case VipExtras::ItemTier::KitCyan:  r = 72;  g = 228; b = 255; break;
                case VipExtras::ItemTier::FireOrg:  r = 255; g = 118; b = 52;  break;
                case VipExtras::ItemTier::FlashYel: r = 255; g = 238; b = 148; break;
                default:                            r = 200; g = 212; b = 228; break;
            }

            const float distFade = std::clamp(1.12f - (item.distM / 42.0f), 0.44f, 1.0f);
            const int aMain      = static_cast<int>(242.0f * distFade);
            const int aSub       = static_cast<int>(195.0f * distFade);
            const int aShadow    = static_cast<int>(200.0f * distFade);
            const bool hasGlyph  = (g_weaponFontExt && item.glyph && item.glyph[0]);

            // Diamond Pin: 3D ground micro diamond + delicate vertical hairline stem + compact icon & short name
            const float dR = isVipDrop ? 3.5f : 2.3f;
            ImVec2 dPts[4] = {
                ImVec2(gnd.x, gnd.y - dR), ImVec2(gnd.x + dR, gnd.y),
                ImVec2(gnd.x, gnd.y + dR), ImVec2(gnd.x - dR, gnd.y)
            };
            if (isVipDrop) {
                dl->AddCircleFilled(ImVec2(gnd.x, gnd.y), 6.5f, IM_COL32(r, g, b, static_cast<int>(42.0f * distFade)), 14);
            }
            dl->AddConvexPolyFilled(dPts, 4, IM_COL32(r, g, b, aMain));
            dl->AddPolyline(dPts, 4, IM_COL32(0, 0, 0, static_cast<int>(150.0f * distFade)), ImDrawFlags_Closed, 1.0f);

            const float stemH = isVipDrop ? 12.0f : 8.0f;
            dl->AddLine(ImVec2(gnd.x, gnd.y - dR - 0.5f), ImVec2(gnd.x, gnd.y - dR - stemH), IM_COL32(r, g, b, static_cast<int>(170.0f * distFade)), 1.0f);

            float topY = gnd.y - dR - stemH - 2.0f;
            if (hasGlyph) {
                const float iconSz = isVipDrop ? 13.0f : 11.5f;
                ImVec2 gSz = weaponFont->CalcTextSizeA(iconSz, FLT_MAX, 0.0f, item.glyph);
                drawOutlined(weaponFont, iconSz, ImVec2(gnd.x - gSz.x * 0.5f, topY - gSz.y), IM_COL32(r, g, b, aMain), aShadow, item.glyph);
                if (isVipDrop) {
                    ImVec2 tSz = uiFont->CalcTextSizeA(9.5f, FLT_MAX, 0.0f, item.label);
                    drawOutlined(uiFont, 9.5f, ImVec2(gnd.x - tSz.x * 0.5f, topY - gSz.y - tSz.y), IM_COL32(238, 244, 252, aSub), aShadow, item.label);
                }
            } else {
                ImVec2 tSz = uiFont->CalcTextSizeA(10.0f, FLT_MAX, 0.0f, item.label);
                drawOutlined(uiFont, 10.0f, ImVec2(gnd.x - tSz.x * 0.5f, topY - tSz.y), IM_COL32(r, g, b, aMain), aShadow, item.label);
            }
        }
    }

    // =========================================================================
    // #3 PRO VIP Sniper Crosshair (Unscoped AWP / SSG08 / SCAR-20 / G3SG1)
    // =========================================================================
    if (g_Config.visuals.sniper_crosshair && g_vipExtras_render.showSniperCrosshair) {
        const float cx = screenWidth * 0.5f;
        const float cy = screenHeight * 0.5f;
        const float gap = 4.0f;
        const float len = 6.5f;

        // Subtle dark halo + crisp luminous cyan/white precision crosshair
        dl->AddCircleFilled(ImVec2(cx, cy), 2.8f, IM_COL32(0, 0, 0, 165), 12);
        dl->AddCircleFilled(ImVec2(cx, cy), 1.6f, IM_COL32(95, 235, 255, 250), 12);

        const float segs[4][4] = {
            { cx - gap - len, cy, cx - gap, cy },
            { cx + gap, cy, cx + gap + len, cy },
            { cx, cy - gap - len, cx, cy - gap },
            { cx, cy + gap, cx, cy + gap + len }
        };
        for (int s = 0; s < 4; ++s) {
            dl->AddLine(ImVec2(segs[s][0], segs[s][1]), ImVec2(segs[s][2], segs[s][3]), IM_COL32(0, 0, 0, 175), 3.2f);
            dl->AddLine(ImVec2(segs[s][0], segs[s][1]), ImVec2(segs[s][2], segs[s][3]), IM_COL32(235, 250, 255, 240), 1.4f);
        }
    }

    // Planted C4 uchun ekranda (Screen ESP) hech narsa chizilmaydi, foydalanuvchi faqat in-game glow xohlaydi
}

void ESP_NotifyMatchTransition() {
    g_espResetWorldCaches.store(true, std::memory_order_release);
}

