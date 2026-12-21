#pragma once
// =====================================================================
// OnlyOne ExLoader Free Edition — Clean Config (Zero Auth / Zero Removed Features)
// =====================================================================
#include <windows.h>
#include <wincrypt.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cmath>
#include "encrypt.h"
#include "stealth_api.h"

struct VisualsConfig {
    bool  enabled = true;
    bool  box = false;
    bool  skeleton = false;
    bool  health = true;

    bool  name = true;
    bool  weapon = true;
    bool  distance = true;
    bool  offscreen = true;
    bool  wallhack = true;
    bool  bomb_esp = true;

    bool  chams_visible  = true;
    bool  chams_occluded = true;
    bool  chams_wallbang = false;
    bool  edge_glow      = false;
    bool  chams_smoke    = true;

    float col_visible[4]   = { 0.88f, 0.96f, 1.00f, 1.00f };
    float col_occluded[4]  = { 1.00f, 0.56f, 0.66f, 0.95f };
    float col_wallbang[4]  = { 1.00f, 0.20f, 0.38f, 0.90f };
    float col_edge_glow[4] = { 0.85f, 0.88f, 1.00f, 0.42f };
    float col_smoke[4]     = { 1.00f, 0.78f, 0.35f, 0.95f };
    int   chams_style      = 4;
    bool  ammo_esp         = true;
    bool  grenade_esp      = true;
    int   grenade_filter   = 0;
    bool  sniper_crosshair = true;
    bool  dropped_items_esp = true;
    bool  sound_esp        = false;
    bool  sky_color_enabled = false;
    bool  night_mode        = false;
    float col_sky[4]        = { 0.08f, 0.20f, 0.48f, 1.00f };
    float world_brightness  = 0.35f;
    int   chams_preset      = 0;
    int   dropped_style     = 4;
};

struct GlowThemePreset {
    const char* name;
    float vis[4];
    float occ[4];
    float smk[4];
};

inline constexpr int kGlowThemeCount = 6;
inline constexpr GlowThemePreset kGlowThemes[kGlowThemeCount] = {
    { "Sakura Ice",    { 0.88f, 0.96f, 1.00f, 1.00f }, { 1.00f, 0.56f, 0.66f, 0.95f }, { 1.00f, 0.78f, 0.35f, 0.95f } },
    { "Cyber Violet",  { 0.35f, 0.95f, 1.00f, 1.00f }, { 0.68f, 0.32f, 1.00f, 0.95f }, { 1.00f, 0.35f, 0.85f, 0.95f } },
    { "Emerald Frost", { 0.38f, 0.72f, 0.72f, 1.00f }, { 0.28f, 0.52f, 1.00f, 0.95f }, { 1.00f, 0.80f, 0.20f, 0.95f } },
    { "Blood Diamond", { 0.94f, 0.98f, 1.00f, 1.00f }, { 1.00f, 0.16f, 0.28f, 0.95f }, { 1.00f, 0.55f, 0.10f, 0.95f } },
    { "Sunset Gold",   { 1.00f, 0.90f, 0.52f, 1.00f }, { 1.00f, 0.30f, 0.45f, 0.95f }, { 0.72f, 0.52f, 1.00f, 0.95f } },
    { "Arctic Ghost",  { 0.58f, 0.88f, 1.00f, 1.00f }, { 0.42f, 0.48f, 0.88f, 0.95f }, { 1.00f, 0.92f, 0.72f, 0.95f } }
};

inline void ApplyGlowPreset(VisualsConfig& v, int presetIdx) {
    if (presetIdx < 0 || presetIdx >= kGlowThemeCount) presetIdx = 0;
    v.chams_preset = presetIdx;
    const auto& p = kGlowThemes[presetIdx];
    for (int i = 0; i < 4; ++i) {
        v.col_visible[i]  = p.vis[i];
        v.col_occluded[i] = p.occ[i];
        v.col_smoke[i]    = p.smk[i];
    }
}

struct MiscConfig {
    bool deathmatch = false;
    int  language   = 0; // 0=English, 1=Russian, 2=Uzbek
    bool light_mode = true;
};

struct InfoConfig {
    bool show_spectators   = true;
    bool show_spec_warning = true;
};

struct SecurityConfig {
    bool anti_screenshot = false;
    int  menu_key        = VK_INSERT;
};
static_assert(sizeof(SecurityConfig) == 8, "SecurityConfig ABI layout must remain 8 bytes");

struct Config {
    VisualsConfig  visuals;
    MiscConfig     misc;
    InfoConfig     info;
    SecurityConfig security;
};

extern Config g_Config;

inline void SanitizeColor4(float col[4], const float def[4]) {
    for (int i = 0; i < 4; ++i) {
        if (!std::isfinite(col[i])) col[i] = def[i];
        if (col[i] < 0.0f) col[i] = 0.0f;
        if (col[i] > 1.0f) col[i] = 1.0f;
    }
}

inline void SanitizeConfigState(Config& c) {
    VisualsConfig def{};
    SanitizeColor4(c.visuals.col_visible,   def.col_visible);
    SanitizeColor4(c.visuals.col_occluded,  def.col_occluded);
    SanitizeColor4(c.visuals.col_wallbang,  def.col_wallbang);
    SanitizeColor4(c.visuals.col_edge_glow, def.col_edge_glow);
    SanitizeColor4(c.visuals.col_smoke,     def.col_smoke);
    SanitizeColor4(c.visuals.col_sky,       def.col_sky);
    c.visuals.box            = false;
    c.visuals.skeleton       = false;
    c.visuals.chams_wallbang = false;
    c.visuals.edge_glow      = false;
    c.visuals.sound_esp      = false;
    c.visuals.chams_style    = 4;
    c.visuals.dropped_style  = 4;
    if (c.visuals.grenade_filter < 0 || c.visuals.grenade_filter > 2) c.visuals.grenade_filter = 0;
    if (c.visuals.chams_preset < 0 || c.visuals.chams_preset >= kGlowThemeCount) c.visuals.chams_preset = 0;
    if (!std::isfinite(c.visuals.world_brightness)) c.visuals.world_brightness = 0.35f;
    if (c.visuals.world_brightness < 0.05f) c.visuals.world_brightness = 0.05f;
    if (c.visuals.world_brightness > 1.00f) c.visuals.world_brightness = 1.00f;
    if (c.misc.language < 0 || c.misc.language > 2) c.misc.language = 0;
    if (c.security.menu_key <= 0 || c.security.menu_key >= 256) c.security.menu_key = VK_INSERT;
    c.visuals.enabled = c.visuals.wallhack ||
                        c.visuals.health || c.visuals.name || c.visuals.weapon || c.visuals.ammo_esp ||
                        c.visuals.distance || c.visuals.offscreen || c.visuals.grenade_esp ||
                        c.visuals.sniper_crosshair || c.visuals.dropped_items_esp ||
                        c.visuals.sky_color_enabled || c.visuals.night_mode;
}

inline void ResetVisualDefaults(Config& c) {
    int  savedLang    = c.misc.language;
    bool savedTheme   = c.misc.light_mode;
    int  savedMenuKey = c.security.menu_key;
    c = Config{};
    // Turn OFF every menu feature toggle on Reset Defaults
    c.visuals.enabled           = false;
    c.visuals.box               = false;
    c.visuals.skeleton          = false;
    c.visuals.health            = false;
    c.visuals.name              = false;
    c.visuals.weapon            = false;
    c.visuals.ammo_esp          = false;
    c.visuals.distance          = false;
    c.visuals.offscreen         = false;
    c.visuals.wallhack          = false;
    c.visuals.bomb_esp          = false;
    c.visuals.chams_visible     = false;
    c.visuals.chams_occluded    = false;
    c.visuals.chams_smoke       = false;
    c.visuals.grenade_esp       = false;
    c.visuals.sniper_crosshair  = false;
    c.visuals.dropped_items_esp = false;
    c.visuals.sky_color_enabled = false;
    c.visuals.night_mode        = false;
    c.info.show_spectators      = false;
    c.info.show_spec_warning    = false;
    c.misc.deathmatch           = false;
    c.misc.language             = savedLang;
    c.misc.light_mode           = savedTheme;
    c.security.menu_key         = savedMenuKey;
    c.security.anti_screenshot  = false;
    SanitizeConfigState(c);
}

struct ExLoaderSaveBlob {
    uint32_t magic;   // 0x4F4E4558u ('ONEX')
    uint32_t version; // 1
    Config   cfg;
};

inline void GetConfigSavePath(char* outPath, size_t maxLen) {
    char appData[MAX_PATH] = {0};
    DWORD adLen = GetEnvironmentVariableA("APPDATA", appData, MAX_PATH);
    if (adLen > 0 && adLen < MAX_PATH - 32) {
        char dirPath[MAX_PATH] = {0};
        snprintf(dirPath, sizeof(dirPath), "%s\\OnlyOne", appData);
        CreateDirectoryA(dirPath, nullptr);
        snprintf(outPath, maxLen, "%s\\config.bin", dirPath);
        return;
    }
    char tmpDir[MAX_PATH] = {0};
    DWORD len = StealthAPI::GetTempPathASafe(MAX_PATH, tmpDir);
    if (len > 0 && len < MAX_PATH - 32) {
        snprintf(outPath, maxLen, "%sOnlyOne_config.bin", tmpDir);
    } else {
        snprintf(outPath, maxLen, "OnlyOne_config.bin");
    }
}

inline std::atomic<bool>      g_configSavePending{false};
inline std::atomic<ULONGLONG> g_configSaveTickMs{0ULL};

inline void SaveConfigNow() {
    char path[MAX_PATH] = {0};
    GetConfigSavePath(path, sizeof(path));

    SanitizeConfigState(g_Config);

    ExLoaderSaveBlob blob{};
    blob.magic   = 0x4F4E4558u;
    blob.version = 1u;
    blob.cfg     = g_Config;
    blob.cfg.misc.deathmatch = false;

    char tmpPath[MAX_PATH] = {0};
    int tn = snprintf(tmpPath, sizeof(tmpPath), "%s.tmp", path);
    const bool useTemp = (tn > 0 && static_cast<size_t>(tn) < sizeof(tmpPath));
    const char* writeTarget = useTemp ? tmpPath : path;

    FILE* fp = fopen(writeTarget, "wb");
    bool writeOk = false;
    if (fp) {
        bool w1 = (fwrite(&blob, sizeof(blob), 1, fp) == 1);
        bool fl = (fflush(fp) == 0);
        bool cl = (fclose(fp) == 0);
        writeOk = (w1 && fl && cl);
    }
    if (useTemp) {
        if (writeOk) {
            if (!MoveFileExA(tmpPath, path, MOVEFILE_REPLACE_EXISTING)) {
                DeleteFileA(path);
                if (rename(tmpPath, path) != 0) {
                    DeleteFileA(tmpPath);
                }
            }
        } else {
            DeleteFileA(tmpPath);
        }
    }
}

inline void SaveConfig() {
    g_configSaveTickMs.store(GetTickCount64(), std::memory_order_relaxed);
    g_configSavePending.store(true, std::memory_order_release);
}

inline void FlushPendingConfigSave(bool force = false) {
    if (!g_configSavePending.load(std::memory_order_acquire)) return;
    if (!force) {
        ULONGLONG now = GetTickCount64();
        ULONGLONG req = g_configSaveTickMs.load(std::memory_order_relaxed);
        if (now >= req && (now - req) < 400ULL) return;
    }
    if (g_configSavePending.exchange(false, std::memory_order_acq_rel)) {
        SaveConfigNow();
    }
}

inline void LoadConfig() {
    char path[MAX_PATH] = {0};
    GetConfigSavePath(path, sizeof(path));
    FILE* fp = fopen(path, "rb");
    if (!fp) return;

    ExLoaderSaveBlob blob{};
    size_t rd = fread(&blob, 1, sizeof(blob), fp);
    fclose(fp);

    if (rd == sizeof(blob) && blob.magic == 0x4F4E4558u && blob.version == 1u) {
        g_Config = blob.cfg;
        g_Config.misc.deathmatch = false;
        SanitizeConfigState(g_Config);
    }
}
