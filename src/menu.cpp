#include <windows.h>
#include <shellapi.h>
#include <d3d11.h>
#include <wincodec.h>
#include <vector>
#include <map>
#include <cmath>
#include <atomic>
#include <cstdio>
#pragma execution_character_set("utf-8")
#include "menu.h"
#include "config.h"
#include "encrypt.h"
#include "esp.h"
#include "imgui.h"
#include "imgui_internal.h"
#include "auth.h"
#include "stealth_api.h"
#include "vip_shield.h"
#include "havsizlik/aegis_shield.h"

extern std::atomic<bool> g_ExitRequested;
extern std::atomic<bool> g_MenuOpen;
Config g_Config;


extern ID3D11Device* GetMenuD3DDevice();

#include "bg_image.h"

static ID3D11ShaderResourceView* g_bg_srv = nullptr;
static int g_bg_w = 0, g_bg_h = 0;
static bool g_bg_attempted = false;

static bool LoadTextureFromMemory(const unsigned char* data, size_t size, ID3D11ShaderResourceView** out_srv, int* out_w, int* out_h) {
    ID3D11Device* device = GetMenuD3DDevice();
    if (!device) return false;
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return false;
    struct ComUninitGuard {
        bool shouldUninit;
        ~ComUninitGuard() { if (shouldUninit) CoUninitialize(); }
    } comGuard{ SUCCEEDED(hr) };

    IWICImagingFactory* factory = nullptr;
    hr = CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
    if (FAILED(hr)) return false;

    IWICStream* stream = nullptr;
    hr = factory->CreateStream(&stream);
    if (FAILED(hr)) { factory->Release(); return false; }
    hr = stream->InitializeFromMemory((BYTE*)data, (DWORD)size);
    if (FAILED(hr)) { stream->Release(); factory->Release(); return false; }

    IWICBitmapDecoder* decoder = nullptr;
    hr = factory->CreateDecoderFromStream(stream, nullptr, WICDecodeMetadataCacheOnLoad, &decoder);
    if (FAILED(hr)) { stream->Release(); factory->Release(); return false; }

    IWICBitmapFrameDecode* frame = nullptr;
    hr = decoder->GetFrame(0, &frame);
    if (FAILED(hr)) { decoder->Release(); factory->Release(); return false; }

    UINT width = 0, height = 0;
    frame->GetSize(&width, &height);

    IWICFormatConverter* converter = nullptr;
    hr = factory->CreateFormatConverter(&converter);
    if (SUCCEEDED(hr)) {
        hr = converter->Initialize(frame, GUID_WICPixelFormat32bppRGBA, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom);
    }

    std::vector<unsigned char> pixels(width * height * 4);
    if (SUCCEEDED(hr)) {
        hr = converter->CopyPixels(nullptr, width * 4, (UINT)pixels.size(), pixels.data());
    }

    if (SUCCEEDED(hr)) {
        D3D11_TEXTURE2D_DESC desc = {};
        desc.Width = width; desc.Height = height; desc.MipLevels = 1; desc.ArraySize = 1;
        desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM; desc.SampleDesc.Count = 1;
        desc.Usage = D3D11_USAGE_DEFAULT; desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;

        D3D11_SUBRESOURCE_DATA data = {};
        data.pSysMem = pixels.data(); data.SysMemPitch = width * 4;

        ID3D11Texture2D* texture = nullptr;
        hr = device->CreateTexture2D(&desc, &data, &texture);
        if (SUCCEEDED(hr)) {
            D3D11_SHADER_RESOURCE_VIEW_DESC srv_desc = {};
            srv_desc.Format = desc.Format; srv_desc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
            srv_desc.Texture2D.MipLevels = 1;
            hr = device->CreateShaderResourceView(texture, &srv_desc, out_srv);
            texture->Release();
        }
    }
    if (converter) converter->Release();
    frame->Release(); decoder->Release(); stream->Release(); factory->Release();
    if (SUCCEEDED(hr)) { *out_w = (int)width; *out_h = (int)height; return true; }
    return false;
}

static void EnsureBackgroundLoaded() {
    if (g_bg_attempted) return;
    g_bg_attempted = true;
    LoadTextureFromMemory(bg_image_data, bg_image_size, &g_bg_srv, &g_bg_w, &g_bg_h);
}

void Menu_Shutdown() {
    if (g_bg_srv) {
        g_bg_srv->Release();
        g_bg_srv = nullptr;
    }
    g_bg_w = 0;
    g_bg_h = 0;
    g_bg_attempted = false;
}

static ImU32 Col(float r, float g, float b, float a = 1.0f) { return ImGui::GetColorU32(ImVec4(r, g, b, a)); }
static ImVec4 Accent() { return ImVec4(168.0f / 255.0f, 85.0f / 255.0f, 247.0f / 255.0f, 1.00f); }

namespace tr {
    enum {
        TAB_VISUAL, TAB_GLOW, TAB_WORLD, TAB_SETTINGS,
        VIS_SKELETON, VIS_HEALTH, VIS_NAME, VIS_DISTANCE, VIS_SNAPLINES, VIS_WEAPON,
        VIS_SECTION_TITLE, VIS_SECTION_SUB,
        GLOW_SECTION_TITLE, GLOW_SECTION_SUB,
        GLOW_ENABLE, GLOW_VISIBLE, GLOW_OCCLUDED, GLOW_SMOKE,
        GLOW_STYLE, GLOW_THEMES,
        KEY_PRESS_KEY,
        MISC_SECTION_TITLE, MISC_SECTION_SUB,
        SET_LANGUAGE, SET_SECURITY, SET_ANTISS,
        SET_SECTION_TITLE, SET_SECTION_SUB,
        BTN_RESET, BTN_EXIT,
        EXTRA_BOMB, EXTRA_SPEC,
        SET_MENU_KEY,
        VIS_AMMO, EXTRA_GRENADE, EXTRA_GRENADE_TARGET, GRENADE_ALL, GRENADE_ENEMY, GRENADE_SELF,
        EXTRA_SNIPER_XHAIR, EXTRA_DROPPED_ITEMS,
        EXTRA_SKY_COLOR, EXTRA_NIGHT_MODE, EXTRA_BRIGHTNESS,
        STR_COUNT
    };

    struct EncStr96 {
        char data[96]{};
        static constexpr char KeyAt(size_t i, uint32_t seed) {
            return static_cast<char>((((seed >> ((i & 3u) * 8u)) ^ (i * 0x5Bu + 0x3Du)) & 0xFFu) | 1u);
        }
        template<size_t N>
        constexpr EncStr96(const char (&s)[N]) {
            constexpr uint32_t seed = static_cast<uint32_t>(BUILD_SEED ^ 0xA53C9E17u);
            for (size_t i = 0; i < 96; ++i) {
                char c = (i < N) ? s[i] : 0;
                data[i] = c ^ KeyAt(i, seed);
            }
        }
        void DecodeTo(char (&out)[96]) const {
            constexpr uint32_t seed = static_cast<uint32_t>(BUILD_SEED ^ 0xA53C9E17u);
            for (size_t i = 0; i < 95; ++i) {
                out[i] = data[i] ^ KeyAt(i, seed);
                if (out[i] == 0) return;
            }
            out[95] = 0;
        }
    };

    static constexpr EncStr96 en[STR_COUNT] = {
        "ESP", "Glow", "World", "Settings",
        "Skeleton", "Health Bar", "Player Name", "Distance", "Off-screen Indicators", "Weapon ESP",
        "ESP", "Player & match overlays",
        "Glow", "3D enemy chams & curated themes",
        "Enable Glow", "Visible (Open Air)", "Behind Cover", "In Smoke",
        "Visible Effect", "Color Themes",
        "Press a key...",
        "World", "Atmosphere & tactical utilities",
        "Language", "Security", "Anti Screenshot",
        "Settings", "Preferences & session",
        "Reset Defaults", "Turn Off Cheat",
        "Bomb ESP", "Show Spectators",
        "Menu Key",
        "Weapon Ammo", "Grenade ESP", "Grenade Filter", "All", "Enemy", "Self",
        "Sniper Crosshair", "Dropped Weapons",
        "Sky Color", "World Brightness (Night)", "Brightness"
    };
    static constexpr EncStr96 ru[STR_COUNT] = {
        "ESP", "Glow", "Мир", "Настройки",
        "Скелет", "Здоровье", "Имена", "Дистанция", "Индикаторы вне экрана", "Оружие",
        "ESP", "Отображение игроков и матча",
        "Glow", "3D подсветка и готовые палитры",
        "Включить Glow", "Видимый (Открыто)", "За укрытием", "В дыму",
        "Эффект (Открыто)", "Цветовые темы",
        "Нажмите кнопку...",
        "Мир", "Атмосфера и утилиты",
        "Язык", "Безопасность", "Анти-Скриншот",
        "Настройки", "Интерфейс и сессия",
        "Сбросить настройки", "Выключить чит",
        "ESP Бомбы", "Наблюдатели",
        "Кнопка меню",
        "Патроны", "Гранаты (VIP)", "Фильтр гранат", "Все", "Враги", "Свои",
        "Прицел снайперки", "Оружие на земле",
        "Цвет неба", "Яркость мира (Ночь)", "Яркость"
    };
    static constexpr EncStr96 uz[STR_COUNT] = {
        "ESP", "Glow", "Dunyo", "Sozlama",
        "Skelet", "Jon chizig'i", "Ismlar", "Masofa", "Ekrandan tashqari", "Qurol",
        "ESP", "O'yinchilar va o'yin ma'lumoti",
        "Glow", "3D yoritish va tayyor rang mavzulari",
        "Glow yoqish", "Ochiq joyda", "To'siq ortida", "Tutun ichida",
        "Ochiq joy effekti", "Tayyor ranglar",
        "Tugmani bosing...",
        "Dunyo", "Osmon, yorug'lik va granatalar",
        "Til", "Xavfsizlik", "Anti screenshot",
        "Sozlamalar", "Interfeys va sessiya",
        "Boshlang'ich holat", "Chitni o'chirish",
        "Bomba ESP", "Tomoshabinlar",
        "Menyu tugmasi",
        "Qurol o'qlari", "Granata ESP", "Granata filtri", "Hammasi", "Dushman", "O'zim",
        "Snayper nishoni", "Yerdagi qurollar",
        "Osmon rangi", "Xarita yorug'ligi (Tun)", "Yorug'lik"
    };

    static inline const char* T(int key) {
        if (key < 0 || key >= STR_COUNT) return "";
        static char s_ring[32][96];
        static uint32_t s_slot = 0;
        char (&buf)[96] = s_ring[(s_slot++) & 31u];
        switch (g_Config.misc.language) {
            case 1: ru[key].DecodeTo(buf); break;
            case 2: uz[key].DecodeTo(buf); break;
            default: en[key].DecodeTo(buf); break;
        }
        return buf;
    }
    static const char* const lang_names[] = { "English", "Русский", "O'zbekcha" };
    static inline const char* const* LangNames() { return lang_names; }
}

static const char* GetVKName(int vk) {
    static char buf[32];
    if (vk <= 0) return "?";
    switch (vk) {
        case VK_LBUTTON: return "Mouse 1"; case VK_RBUTTON: return "Mouse 2"; case VK_MBUTTON: return "Mouse 3";
        case VK_XBUTTON1: return "Mouse 4"; case VK_XBUTTON2: return "Mouse 5"; case VK_LSHIFT: return "L-Shift";
        case VK_RSHIFT: return "R-Shift"; case VK_LCONTROL: return "L-Ctrl"; case VK_RCONTROL: return "R-Ctrl";
        case VK_LMENU: return "L-Alt"; case VK_RMENU: return "R-Alt"; case VK_SHIFT: return "Shift";
        case VK_CONTROL: return "Ctrl"; case VK_MENU: return "Alt"; case VK_SPACE: return "Space";
        case VK_TAB: return "Tab"; case VK_RETURN: return "Enter"; case VK_BACK: return "Backspace";
        case VK_ESCAPE: return "Esc"; case VK_CAPITAL: return "CapsLock";
        case VK_INSERT: return "Insert"; case VK_DELETE: return "Delete";
        case VK_HOME: return "Home"; case VK_END: return "End";
        case VK_PRIOR: return "Page Up"; case VK_NEXT: return "Page Down";
        case VK_SNAPSHOT: return "PrintScreen"; case VK_PAUSE: return "Pause";
        case VK_UP: return "Up"; case VK_DOWN: return "Down";
        case VK_LEFT: return "Left"; case VK_RIGHT: return "Right";
        case VK_OEM_3: return "~";
    }
    if (vk >= VK_F1 && vk <= VK_F24) {
        snprintf(buf, sizeof(buf), "F%d", (vk - VK_F1) + 1);
        return buf;
    }
    if ((vk >= '0' && vk <= '9') || (vk >= 'A' && vk <= 'Z')) {
        buf[0] = static_cast<char>(vk);
        buf[1] = '\0';
        return buf;
    }
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) {
        snprintf(buf, sizeof(buf), "Num %d", vk - VK_NUMPAD0);
        return buf;
    }
    UINT scanCode = MapVirtualKeyA(vk, MAPVK_VK_TO_VSC);
    LONG lParam = (LONG)(scanCode << 16);
    if (vk==VK_LEFT||vk==VK_UP||vk==VK_RIGHT||vk==VK_DOWN||vk==VK_PRIOR||vk==VK_NEXT||vk==VK_END||vk==VK_HOME||vk==VK_INSERT||vk==VK_DELETE) lParam |= (1L << 24);
    if (GetKeyNameTextA(lParam, buf, sizeof(buf)) > 0) return buf;
    snprintf(buf, sizeof(buf), "Key %d", vk); return buf;
}

static void Toggle(const char* label, bool* value) {
    ImGuiIO& io = ImGui::GetIO();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    float availW = std::max(160.0f, ImGui::GetContentRegionAvail().x);
    ImVec2 size(availW, 30.0f);
    ImVec4 ac = Accent();

    static std::map<const void*, float> anim;
    float& t = anim[value];
    t += ((*value ? 1.0f : 0.0f) - t) * std::fmin(io.DeltaTime * 14.0f, 1.0f);

    bool hovered = ImGui::IsMouseHoveringRect(p, ImVec2(p.x + size.x, p.y + size.y));
    ImU32 card_bg, card_bd;
    if (g_Config.misc.light_mode) {
        card_bg = hovered ? Col(0.95f, 0.95f, 0.98f, 1.0f) : Col(0.99f, 0.99f, 1.0f, 1.0f);
        card_bd = hovered ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.35f)) : Col(0, 0, 0, 0.06f);
    } else {
        card_bg = hovered ? Col(0.14f, 0.14f, 0.19f, 0.85f) : Col(0.10f, 0.10f, 0.14f, 0.65f);
        card_bd = hovered ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.42f)) : Col(1, 1, 1, 0.05f);
    }
    dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), card_bg, 7.0f);
    dl->AddRect(p, ImVec2(p.x + size.x, p.y + size.y), card_bd, 7.0f);

    ImGui::PushID(value);
    ImGui::InvisibleButton(ENCRYPT("##Tgl"), size);
    if (ImGui::IsItemClicked()) {
        *value = !*value;
        SaveConfig();
    }
    ImGui::PopID();

    ImU32 text_col = g_Config.misc.light_mode ? Col(0.08f, 0.08f, 0.12f, 1.0f) : Col(0.92f, 0.92f, 0.96f, 1.0f);
    dl->AddText(ImVec2(p.x + 11.0f, p.y + 7.5f), text_col, label);

    float switch_w = 34.0f, switch_h = 18.0f;
    ImVec2 sp(p.x + size.x - switch_w - 10.0f, p.y + (size.y - switch_h) * 0.5f);

    ImVec4 swOff = g_Config.misc.light_mode ? ImVec4(0.82f, 0.82f, 0.86f, 1.0f) : ImVec4(0.22f, 0.22f, 0.28f, 1.0f);
    ImU32 sw_bg = ImGui::GetColorU32(ImLerp(swOff, ac, t));
    dl->AddRectFilled(sp, ImVec2(sp.x + switch_w, sp.y + switch_h), sw_bg, switch_h * 0.5f);

    float knob_r = switch_h * 0.5f - 2.0f;
    float knob_x = sp.x + 2.0f + knob_r + t * (switch_w - 4.0f - knob_r * 2.0f);
    dl->AddCircleFilled(ImVec2(knob_x, sp.y + switch_h * 0.5f), knob_r, Col(1, 1, 1, 1.0f));
}

static void ToggleWithColor(const char* label, bool* value, float color[4], bool allowAlpha, bool masterEnabled) {
    ImGuiIO& io = ImGui::GetIO();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    float availW = std::max(160.0f, ImGui::GetContentRegionAvail().x);
    ImVec2 size(availW, 32.0f);
    ImVec4 ac = Accent();

    static std::map<const void*, float> anim;
    float& t = anim[value];
    t += ((*value ? 1.0f : 0.0f) - t) * std::fmin(io.DeltaTime * 14.0f, 1.0f);

    float dim = masterEnabled ? 1.0f : 0.45f;
    bool hovered = ImGui::IsMouseHoveringRect(p, ImVec2(p.x + size.x, p.y + size.y));

    ImU32 card_bg, card_bd;
    if (g_Config.misc.light_mode) {
        card_bg = hovered ? Col(0.95f, 0.95f, 0.98f, dim) : Col(0.99f, 0.99f, 1.0f, dim);
        card_bd = hovered ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.35f * dim)) : Col(0, 0, 0, 0.06f * dim);
    } else {
        card_bg = hovered ? Col(0.14f, 0.14f, 0.19f, 0.85f * dim) : Col(0.10f, 0.10f, 0.14f, 0.65f * dim);
        card_bd = hovered ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.42f * dim)) : Col(1, 1, 1, 0.05f * dim);
    }
    dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), card_bg, 7.0f);
    dl->AddRect(p, ImVec2(p.x + size.x, p.y + size.y), card_bd, 7.0f);

    // Swatch geometry (left of toggle switch)
    const float switch_w = 34.0f, switch_h = 18.0f;
    const float swatch_w = 24.0f, swatch_h = 16.0f;
    ImVec2 sp(p.x + size.x - switch_w - 10.0f, p.y + (size.y - switch_h) * 0.5f);
    ImVec2 swMin(sp.x - swatch_w - 8.0f, p.y + (size.y - swatch_h) * 0.5f);
    ImVec2 swMax(swMin.x + swatch_w, swMin.y + swatch_h);

    ImGui::PushID(value);

    // Track which color swatch is currently expanded inline (100% reliable in CS2, zero popup clipping/z-order bugs!)
    static float* s_openColorPicker = nullptr;

    // Interactive swatch button (must be checked before card toggle)
    ImGui::SetCursorScreenPos(swMin);
    ImGui::InvisibleButton(ENCRYPT("##ColBtn"), ImVec2(swatch_w, swatch_h));
    bool swatchHovered = ImGui::IsItemHovered();
    if (ImGui::IsItemClicked(0)) {
        s_openColorPicker = (s_openColorPicker == color) ? nullptr : color;
    }

    // Card toggle area (left side + switch area, excluding swatch)
    ImGui::SetCursorScreenPos(p);
    ImGui::InvisibleButton(ENCRYPT("##TglColCard"), ImVec2(std::max(10.0f, swMin.x - p.x - 4.0f), size.y));
    bool cardClicked = ImGui::IsItemClicked(0);

    ImGui::SetCursorScreenPos(ImVec2(sp.x - 4.0f, p.y));
    ImGui::InvisibleButton(ENCRYPT("##TglColSw"), ImVec2(size.x - (sp.x - p.x) + 4.0f, size.y));
    if (cardClicked || ImGui::IsItemClicked(0)) {
        *value = !*value;
        SaveConfig();
    }

    // Advance layout cursor cleanly below the 32px card
    ImGui::SetCursorScreenPos(p);
    ImGui::Dummy(size);

    // Inline expanding compact VIP Color Picker + 8 quick presets
    if (s_openColorPicker == color) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, g_Config.misc.light_mode ? ImVec4(0.96f, 0.96f, 0.99f, 1.0f) : ImVec4(0.08f, 0.08f, 0.12f, 0.96f));
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 7.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8.0f, 8.0f));
        if (ImGui::BeginChild(ENCRYPT("##InlineColBox"), ImVec2(availW, 206.0f), true)) {
            static constexpr float kPresets[8][3] = {
                { 0.80f, 0.93f, 1.00f }, // Ice-Pearl
                { 1.00f, 0.20f, 0.38f }, // Crimson-Rose
                { 1.00f, 0.72f, 0.12f }, // Amber-Gold
                { 0.08f, 0.20f, 0.48f }, // Midnight-Blue
                { 0.30f, 0.92f, 0.58f }, // Emerald-Mint
                { 0.66f, 0.33f, 0.97f }, // VIP-Violet
                { 1.00f, 0.40f, 0.85f }, // Neon-Pink
                { 0.18f, 0.85f, 1.00f }  // Cyber-Cyan
            };
            for (int pi = 0; pi < 8; ++pi) {
                if (pi > 0) ImGui::SameLine(0.0f, 4.0f);
                ImGui::PushID(pi);
                ImVec4 pc(kPresets[pi][0], kPresets[pi][1], kPresets[pi][2], 1.0f);
                if (ImGui::ColorButton(ENCRYPT("##Pre"), pc, ImGuiColorEditFlags_NoTooltip | ImGuiColorEditFlags_NoAlpha, ImVec2(19.0f, 15.0f))) {
                    color[0] = kPresets[pi][0];
                    color[1] = kPresets[pi][1];
                    color[2] = kPresets[pi][2];
                    if (!allowAlpha) color[3] = 1.0f;
                    SaveConfig();
                }
                ImGui::PopID();
            }
            ImGui::SameLine(0.0f, 6.0f);
            if (ImGui::SmallButton(ENCRYPT("OK"))) {
                s_openColorPicker = nullptr;
                SaveConfig();
            }

            ImGuiColorEditFlags pflags =
                ImGuiColorEditFlags_NoSidePreview |
                ImGuiColorEditFlags_NoInputs |
                ImGuiColorEditFlags_PickerHueBar;
            if (allowAlpha) {
                pflags |= ImGuiColorEditFlags_AlphaBar | ImGuiColorEditFlags_AlphaPreviewHalf;
            } else {
                pflags |= ImGuiColorEditFlags_NoAlpha;
            }
            ImGui::SetNextItemWidth(std::max(140.0f, availW - 46.0f));
            if (ImGui::ColorPicker4(ENCRYPT("##Picker"), color, pflags)) {
                if (!allowAlpha) color[3] = 1.0f;
                SaveConfig();
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor();
    }
    ImGui::PopID();

    // Label text
    ImU32 text_col = g_Config.misc.light_mode
        ? Col(0.08f, 0.08f, 0.12f, dim)
        : Col(0.92f, 0.92f, 0.96f, dim);
    dl->AddText(ImVec2(p.x + 11.0f, p.y + 8.5f), text_col, label);

    // Draw color swatch pill with subtle border & hover ring
    float swAlpha = allowAlpha ? std::fmax(0.25f, color[3]) * dim : dim;
    ImU32 swFill = ImGui::GetColorU32(ImVec4(color[0], color[1], color[2], swAlpha));
    dl->AddRectFilled(swMin, swMax, Col(0.15f, 0.15f, 0.18f, dim), 4.0f);
    dl->AddRectFilled(swMin, swMax, swFill, 4.0f);
    ImU32 swBorder = swatchHovered
        ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 1.0f))
        : (g_Config.misc.light_mode ? Col(0.0f, 0.0f, 0.0f, 0.25f * dim) : Col(1.0f, 1.0f, 1.0f, 0.28f * dim));
    dl->AddRect(swMin, swMax, swBorder, 4.0f, 0, swatchHovered ? 1.6f : 1.0f);

    // Draw toggle switch
    ImVec4 swOff = g_Config.misc.light_mode ? ImVec4(0.82f, 0.82f, 0.86f, dim) : ImVec4(0.22f, 0.22f, 0.28f, dim);
    ImVec4 swOn  = ImVec4(ac.x, ac.y, ac.z, dim);
    ImU32 sw_bg = ImGui::GetColorU32(ImLerp(swOff, swOn, t));
    dl->AddRectFilled(sp, ImVec2(sp.x + switch_w, sp.y + switch_h), sw_bg, switch_h * 0.5f);

    float knob_r = switch_h * 0.5f - 2.0f;
    float knob_x = sp.x + 2.0f + knob_r + t * (switch_w - 4.0f - knob_r * 2.0f);
    dl->AddCircleFilled(ImVec2(knob_x, sp.y + switch_h * 0.5f), knob_r, Col(1, 1, 1, dim));
}

static void StyleSelector(const char* label, int* style, const char* opt0, const char* opt1, const char* opt2, bool masterEnabled) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    ImVec2 size(390.0f, 44.0f);
    ImVec4 ac = Accent();
    float dim = masterEnabled ? 1.0f : 0.45f;

    ImU32 card_bg = g_Config.misc.light_mode
        ? Col(1.0f, 1.0f, 1.0f, dim)
        : Col(0.08f, 0.08f, 0.11f, 0.52f * dim);
    ImU32 card_border = g_Config.misc.light_mode
        ? Col(0.0f, 0.0f, 0.0f, 0.06f * dim)
        : Col(1.0f, 1.0f, 1.0f, 0.06f * dim);
    dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), card_bg, 8.0f);
    dl->AddRect(p, ImVec2(p.x + size.x, p.y + size.y), card_border, 8.0f);

    ImU32 lbl_col = g_Config.misc.light_mode
        ? Col(0.05f, 0.05f, 0.08f, dim)
        : Col(0.95f, 0.95f, 0.98f, dim);
    dl->AddText(ImVec2(p.x + 15.0f, p.y + 13.0f), lbl_col, label);

    const char* opts[3] = { opt0, opt1, opt2 };
    const float pillAreaW = 228.0f;
    const float pillGap   = 4.0f;
    const float pillW     = (pillAreaW - pillGap * 2.0f) / 3.0f;
    const float pillH     = 26.0f;
    const float startX    = p.x + size.x - pillAreaW - 12.0f;
    const float startY    = p.y + (size.y - pillH) * 0.5f;

    ImGui::PushID(style);
    for (int i = 0; i < 3; ++i) {
        ImVec2 bMin(startX + i * (pillW + pillGap), startY);
        ImVec2 bMax(bMin.x + pillW, bMin.y + pillH);
        ImGui::SetCursorScreenPos(bMin);
        ImGui::PushID(i);
        ImGui::InvisibleButton(ENCRYPT("##StyPill"), ImVec2(pillW, pillH));
        bool hov = ImGui::IsItemHovered();
        if (ImGui::IsItemClicked(0)) {
            if (*style != i) {
                *style = i;
                SaveConfig();
            }
        }
        ImGui::PopID();

        bool sel = (*style == i);
        ImU32 bg = sel
            ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, dim))
            : (g_Config.misc.light_mode
                ? (hov ? Col(0.88f, 0.88f, 0.92f, dim) : Col(0.93f, 0.93f, 0.96f, dim))
                : (hov ? Col(0.20f, 0.20f, 0.25f, dim) : Col(0.14f, 0.14f, 0.18f, dim)));
        ImU32 fg = sel
            ? Col(1.0f, 1.0f, 1.0f, dim)
            : (g_Config.misc.light_mode ? Col(0.18f, 0.18f, 0.24f, dim) : Col(0.80f, 0.80f, 0.86f, dim));

        dl->AddRectFilled(bMin, bMax, bg, 6.0f);
        ImVec2 ts = ImGui::CalcTextSize(opts[i]);
        dl->AddText(ImVec2(bMin.x + (pillW - ts.x) * 0.5f, bMin.y + (pillH - ts.y) * 0.5f), fg, opts[i]);
    }
    ImGui::PopID();

    ImGui::SetCursorScreenPos(p);
    ImGui::Dummy(size);
}

static bool VipSliderFloat(const char* label, const char* id, float* val, float minV, float maxV, const char* fmt = "%.2f") {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    float availW = std::max(140.0f, ImGui::GetContentRegionAvail().x);
    float totalH = 38.0f;
    bool light = g_Config.misc.light_mode;
    ImVec4 ac = Accent();

    // Header label + value badge
    ImU32 lblCol = light ? Col(0.18f, 0.18f, 0.25f, 1.0f) : Col(0.84f, 0.85f, 0.92f, 1.0f);
    dl->AddText(ImVec2(p.x + 2.0f, p.y + 1.0f), lblCol, label);

    char valBuf[32];
    snprintf(valBuf, sizeof(valBuf), fmt, *val);
    ImVec2 vs = ImGui::CalcTextSize(valBuf);
    ImVec2 vbMin(p.x + availW - vs.x - 12.0f, p.y - 1.0f);
    ImVec2 vbMax(p.x + availW, p.y + 16.0f);
    dl->AddRectFilled(vbMin, vbMax, light ? Col(0.90f, 0.90f, 0.95f, 1.0f) : ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.18f)), 5.0f);
    dl->AddText(ImVec2(vbMin.x + 6.0f, p.y + 0.5f), light ? Col(0.25f, 0.12f, 0.55f, 1.0f) : IM_COL32(220, 195, 255, 255), valBuf);

    // Track geometry
    float trackY = p.y + 25.0f;
    float trackH = 5.0f;
    ImVec2 trMin(p.x + 2.0f, trackY);
    ImVec2 trMax(p.x + availW - 2.0f, trackY + trackH);
    float trackW = trMax.x - trMin.x;

    // Interactive invisible hit area (live update while dragging, save ONLY on release to avoid DPAPI stutter!)
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + 16.0f));
    ImGui::InvisibleButton(id, ImVec2(availW, 22.0f));
    if (ImGui::IsItemActive()) {
        float mx = ImGui::GetIO().MousePos.x;
        float frac = (mx - trMin.x) / std::max(1.0f, trackW);
        if (frac < 0.0f) frac = 0.0f;
        if (frac > 1.0f) frac = 1.0f;
        float nv = minV + frac * (maxV - minV);
        if (std::fabs(nv - *val) > 0.001f) {
            *val = nv;
        }
    }
    bool released = ImGui::IsItemDeactivated();
    bool hovered = ImGui::IsItemHovered() || ImGui::IsItemActive();

    float norm = (*val - minV) / std::max(0.0001f, maxV - minV);
    if (norm < 0.0f) norm = 0.0f;
    if (norm > 1.0f) norm = 1.0f;
    float fillX = trMin.x + norm * trackW;

    // Background rail
    dl->AddRectFilled(trMin, trMax, light ? Col(0.84f, 0.85f, 0.90f, 1.0f) : Col(0.16f, 0.17f, 0.24f, 1.0f), 3.0f);
    // Gradient active fill (Violet -> Cyan)
    if (fillX > trMin.x + 1.0f) {
        dl->AddRectFilledMultiColor(
            trMin, ImVec2(fillX, trMax.y),
            IM_COL32(155, 81, 224, 255), IM_COL32(56, 189, 248, 255),
            IM_COL32(56, 189, 248, 255), IM_COL32(155, 81, 224, 255));
    }
    // Glowing knob
    ImVec2 knobC(fillX, trackY + trackH * 0.5f);
    if (hovered) {
        dl->AddCircleFilled(knobC, 9.0f, ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.28f)), 16);
    }
    dl->AddCircleFilled(knobC, hovered ? 6.0f : 5.2f, Col(1.0f, 1.0f, 1.0f, 1.0f), 16);
    dl->AddCircle(knobC, hovered ? 6.0f : 5.2f, IM_COL32(155, 81, 224, 220), 16, 1.4f);

    ImGui::SetCursorScreenPos(p);
    ImGui::Dummy(ImVec2(availW, totalH));
    return released;
}

static void GlowThemeCard(int presetIdx) {
    if (presetIdx < 0 || presetIdx >= kGlowThemeCount) return;
    const auto& preset = kGlowThemes[presetIdx];
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    float availW = std::max(180.0f, ImGui::GetContentRegionAvail().x);
    ImVec2 size(availW, 42.0f);
    bool light = g_Config.misc.light_mode;
    bool active = (g_Config.visuals.chams_preset == presetIdx);
    ImVec4 ac = Accent();

    ImGui::PushID(700 + presetIdx);
    ImGui::InvisibleButton(ENCRYPT("##GlowTheme"), size);
    bool hovered = ImGui::IsItemHovered();
    if (ImGui::IsItemClicked(0)) {
        ApplyGlowPreset(g_Config.visuals, presetIdx);
        SaveConfig();
    }
    ImGui::PopID();

    ImU32 bg, bd;
    if (light) {
        bg = active ? Col(0.95f, 0.93f, 1.00f, 1.0f) : (hovered ? Col(0.96f, 0.96f, 0.99f, 1.0f) : Col(0.99f, 0.99f, 1.0f, 1.0f));
        bd = active ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.85f)) : (hovered ? Col(0, 0, 0, 0.14f) : Col(0, 0, 0, 0.07f));
    } else {
        bg = active ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.16f)) : (hovered ? Col(0.13f, 0.14f, 0.20f, 0.90f) : Col(0.09f, 0.10f, 0.15f, 0.80f));
        bd = active ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.85f)) : (hovered ? Col(1, 1, 1, 0.12f) : Col(1, 1, 1, 0.05f));
    }
    dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), bg, 8.0f);
    dl->AddRect(p, ImVec2(p.x + size.x, p.y + size.y), bd, 8.0f, 0, active ? 1.5f : 1.0f);

    // Active left accent indicator pill
    if (active) {
        dl->AddRectFilled(ImVec2(p.x + 3.0f, p.y + 10.0f), ImVec2(p.x + 6.0f, p.y + size.y - 10.0f),
                          IM_COL32(168, 85, 247, 255), 2.0f);
    }

    // Theme Name
    ImU32 nameCol = active
        ? (light ? Col(0.18f, 0.08f, 0.42f, 1.0f) : Col(1.0f, 1.0f, 1.0f, 1.0f))
        : (light ? Col(0.15f, 0.16f, 0.22f, 1.0f) : Col(0.84f, 0.86f, 0.92f, 1.0f));
    dl->AddText(ImVec2(p.x + 14.0f, p.y + 13.5f), nameCol, preset.name);

    // 3 Harmonious Color Swatch Pills on Right (Open / Behind Cover / In Smoke)
    const float pillW = 24.0f, pillH = 14.0f, gap = 6.0f;
    float startX = p.x + size.x - 12.0f - (pillW * 3.0f + gap * 2.0f);
    float pillY  = p.y + (size.y - pillH) * 0.5f;
    const float* cols[3] = { preset.vis, preset.occ, preset.smk };
    for (int i = 0; i < 3; ++i) {
        ImVec2 sMin(startX + i * (pillW + gap), pillY);
        ImVec2 sMax(sMin.x + pillW, sMin.y + pillH);
        ImU32 fill = ImGui::GetColorU32(ImVec4(cols[i][0], cols[i][1], cols[i][2], 1.0f));
        dl->AddRectFilled(sMin, sMax, fill, 4.0f);
        dl->AddRect(sMin, sMax, light ? Col(0, 0, 0, 0.18f) : Col(1, 1, 1, 0.22f), 4.0f);
    }
}

static bool TopNavTab(const char* label, int index, int* tab, float width) {
    ImGuiIO& io = ImGui::GetIO();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    ImVec2 size(width, 32.0f);
    bool selected = (*tab == index);
    bool light = g_Config.misc.light_mode;
    ImVec4 ac = Accent();

    static std::map<int, float> anim;
    float& t = anim[index];
    t += ((selected ? 1.0f : 0.0f) - t) * std::fmin(io.DeltaTime * 14.0f, 1.0f);

    ImGui::PushID(500 + index);
    ImGui::InvisibleButton(ENCRYPT("##TopTab"), size);
    if (ImGui::IsItemClicked(0)) *tab = index;
    bool hovered = ImGui::IsItemHovered();
    ImGui::PopID();

    if (t > 0.01f || hovered) {
        ImU32 bg = 0;
        if (light) {
            bg = selected ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.12f))
                          : (hovered ? Col(0.0f, 0.0f, 0.0f, 0.045f) : 0);
        } else {
            bg = selected ? ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.18f))
                          : (hovered ? Col(1.0f, 1.0f, 1.0f, 0.05f) : 0);
        }
        if (bg) dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), bg, 7.0f);
        if (t > 0.05f) {
            float barW = (size.x - 16.0f) * t;
            float barX = p.x + (size.x - barW) * 0.5f;
            dl->AddRectFilledMultiColor(
                ImVec2(barX, p.y + size.y - 2.5f),
                ImVec2(barX + barW, p.y + size.y),
                IM_COL32(168, 85, 247, static_cast<int>(255 * t)),
                IM_COL32(56, 189, 248, static_cast<int>(255 * t)),
                IM_COL32(56, 189, 248, static_cast<int>(255 * t)),
                IM_COL32(168, 85, 247, static_cast<int>(255 * t)));
        }
    }

    ImVec2 ts = ImGui::CalcTextSize(label);
    float iconW = 14.0f;
    float totalW = iconW + 5.0f + ts.x;
    float startX = p.x + (size.x - totalW) * 0.5f;
    ImVec2 ic(startX + 6.0f, p.y + size.y * 0.5f);

    ImVec4 baseCol = light ? ImVec4(0.28f, 0.30f, 0.38f, 1.0f) : ImVec4(0.72f, 0.75f, 0.84f, 0.78f);
    ImVec4 actCol  = light ? ImVec4(0.45f, 0.16f, 0.85f, 1.0f) : ImVec4(1.00f, 1.00f, 1.00f, 1.00f);
    ImU32 col = ImGui::GetColorU32(ImLerp(baseCol, actCol, t));

    if (index == 0) { // ESP: Eye
        dl->AddCircle(ic, 3.4f, col, 12, 1.3f);
        dl->AddBezierQuadratic(ImVec2(ic.x - 6.0f, ic.y), ImVec2(ic.x, ic.y - 4.5f), ImVec2(ic.x + 6.0f, ic.y), col, 1.3f);
        dl->AddBezierQuadratic(ImVec2(ic.x - 6.0f, ic.y), ImVec2(ic.x, ic.y + 4.5f), ImVec2(ic.x + 6.0f, ic.y), col, 1.3f);
    } else if (index == 1) { // GLOW: Radiant Orb
        dl->AddCircleFilled(ic, 2.2f, col, 10);
        dl->AddCircle(ic, 4.6f, col, 14, 1.2f);
        dl->AddLine(ImVec2(ic.x, ic.y - 6.8f), ImVec2(ic.x, ic.y - 5.3f), col, 1.3f);
        dl->AddLine(ImVec2(ic.x, ic.y + 5.3f), ImVec2(ic.x, ic.y + 6.8f), col, 1.3f);
    } else if (index == 2) { // WORLD: Globe
        dl->AddCircle(ic, 5.2f, col, 14, 1.3f);
        dl->AddLine(ImVec2(ic.x - 5.0f, ic.y), ImVec2(ic.x + 5.0f, ic.y), col, 1.1f);
        dl->AddLine(ImVec2(ic.x, ic.y - 5.0f), ImVec2(ic.x, ic.y + 5.0f), col, 1.1f);
    } else if (index == 3) { // COMBAT: Crosshair
        dl->AddCircle(ic, 4.2f, col, 12, 1.2f);
        dl->AddLine(ImVec2(ic.x - 6.5f, ic.y), ImVec2(ic.x - 2.0f, ic.y), col, 1.3f);
        dl->AddLine(ImVec2(ic.x + 2.0f, ic.y), ImVec2(ic.x + 6.5f, ic.y), col, 1.3f);
        dl->AddLine(ImVec2(ic.x, ic.y - 6.5f), ImVec2(ic.x, ic.y - 2.0f), col, 1.3f);
        dl->AddLine(ImVec2(ic.x, ic.y + 2.0f), ImVec2(ic.x, ic.y + 6.5f), col, 1.3f);
    } else { // SETTINGS: Gear
        dl->AddCircle(ic, 3.2f, col, 10, 1.3f);
        for (int i = 0; i < 6; ++i) {
            float a = i * (3.14159f / 3.0f);
            dl->AddLine(ImVec2(ic.x + cosf(a) * 3.2f, ic.y + sinf(a) * 3.2f),
                        ImVec2(ic.x + cosf(a) * 5.6f, ic.y + sinf(a) * 5.6f), col, 1.3f);
        }
    }

    dl->AddText(ImVec2(startX + iconW + 4.0f, p.y + (size.y - ts.y) * 0.5f), col, label);
    return selected;
}

void SetupMenuTheme() {
    ImGuiStyle& s = ImGui::GetStyle();
    s.WindowPadding = ImVec2(0, 0); s.FramePadding = ImVec2(8, 5);
    s.ItemSpacing = ImVec2(8, 8); s.ScrollbarSize = 5;
    s.WindowBorderSize = 0; s.ChildBorderSize = 0; s.FrameBorderSize = 1.0f;
    s.WindowRounding = 12; s.ChildRounding = 10;
    s.FrameRounding = 6; s.GrabRounding = 6; s.TabRounding = 6;
    s.PopupRounding = 7;

    ImVec4* c = s.Colors;
    c[ImGuiCol_WindowBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_ChildBg] = ImVec4(0, 0, 0, 0);

    if (g_Config.misc.light_mode) {
        c[ImGuiCol_PopupBg] = ImVec4(0.98f, 0.98f, 1.0f, 0.98f);
        c[ImGuiCol_Border] = ImVec4(0, 0, 0, 0.1f);
        c[ImGuiCol_Text] = ImVec4(0.1f, 0.1f, 0.15f, 1.0f);
        c[ImGuiCol_TextDisabled] = ImVec4(0.5f, 0.5f, 0.5f, 1.0f);
        c[ImGuiCol_Button] = ImVec4(0, 0, 0, 0.05f);
        c[ImGuiCol_ButtonHovered] = ImVec4(0, 0, 0, 0.08f);
        c[ImGuiCol_ButtonActive] = ImVec4(0, 0, 0, 0.12f);
        c[ImGuiCol_FrameBg] = ImVec4(0, 0, 0, 0.05f);
        c[ImGuiCol_FrameBgHovered] = ImVec4(0, 0, 0, 0.08f);
        c[ImGuiCol_FrameBgActive] = ImVec4(0, 0, 0, 0.12f);
        c[ImGuiCol_Header] = ImVec4(0, 0, 0, 0.05f);
        c[ImGuiCol_HeaderHovered] = ImVec4(0, 0, 0, 0.08f);
        c[ImGuiCol_HeaderActive] = ImVec4(0, 0, 0, 0.12f);
    } else {
        c[ImGuiCol_PopupBg] = ImVec4(0.05f, 0.05f, 0.07f, 0.95f);
        c[ImGuiCol_Border] = ImVec4(1, 1, 1, 0.05f);
        c[ImGuiCol_Text] = ImVec4(0.95f, 0.95f, 0.98f, 1.0f);
        c[ImGuiCol_TextDisabled] = ImVec4(0.5f, 0.5f, 0.5f, 1.0f);
        c[ImGuiCol_Button] = ImVec4(1, 1, 1, 0.05f);
        c[ImGuiCol_ButtonHovered] = ImVec4(1, 1, 1, 0.08f);
        c[ImGuiCol_ButtonActive] = ImVec4(1, 1, 1, 0.12f);
        c[ImGuiCol_FrameBg] = ImVec4(1, 1, 1, 0.03f);
        c[ImGuiCol_FrameBgHovered] = ImVec4(1, 1, 1, 0.06f);
        c[ImGuiCol_FrameBgActive] = ImVec4(1, 1, 1, 0.09f);
        c[ImGuiCol_Header] = ImVec4(1, 1, 1, 0.05f);
        c[ImGuiCol_HeaderHovered] = ImVec4(1, 1, 1, 0.08f);
        c[ImGuiCol_HeaderActive] = ImVec4(1, 1, 1, 0.12f);
    }
}

void ThemeToggle(ImVec2 p, bool* value) {
    ImVec2 size(52, 28);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImGuiIO& io = ImGui::GetIO();

    static std::map<const void*, float> anim;
    float& t = anim[value];
    t += ((*value ? 1.0f : 0.0f) - t) * io.DeltaTime * 14.0f;

    ImGui::SetCursorScreenPos(p);
    ImGui::InvisibleButton(ENCRYPT("##TT"), size);
    bool hovered = ImGui::IsItemHovered();
    if (ImGui::IsItemClicked()) {
        *value = !*value;
        SaveConfig();
    }

    ImU32 track_bg = g_Config.misc.light_mode ? Col(0.85f, 0.85f, 0.88f, 1.0f) : Col(0.05f, 0.05f, 0.06f, 1.0f);
    dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), track_bg, size.y * 0.5f);
    dl->AddRect(p, ImVec2(p.x + size.x, p.y + size.y), g_Config.misc.light_mode ? Col(0, 0, 0, 0.05f) : Col(1, 1, 1, 0.05f), size.y * 0.5f);

    float knob_radius = size.y * 0.5f - 2.0f;
    float knob_x = p.x + 2.0f + knob_radius + t * (size.x - 4.0f - knob_radius * 2.0f);
    ImVec2 knob_center(knob_x, p.y + size.y * 0.5f);

    ImU32 knob_bg = g_Config.misc.light_mode ? Col(1.0f, 1.0f, 1.0f, 1.0f) : Col(0.12f, 0.12f, 0.15f, 1.0f);
    dl->AddCircleFilled(knob_center, knob_radius, knob_bg);
    if (g_Config.misc.light_mode) dl->AddCircle(knob_center, knob_radius, Col(0, 0, 0, 0.05f));

    ImU32 glow_col = ImGui::GetColorU32(ImLerp(ImVec4(0.2f, 0.7f, 1.0f, 1.0f), ImVec4(1.0f, 0.7f, 0.1f, 1.0f), t));
    if (hovered || !g_Config.misc.light_mode) {
        dl->AddCircle(knob_center, knob_radius, glow_col, 24, 1.5f);
        for (int i = 1; i <= 2; i++) {
            dl->AddCircle(knob_center, knob_radius + i * 0.5f, ImGui::GetColorU32(ImLerp(ImVec4(0.2f, 0.7f, 1.0f, 0.3f / i), ImVec4(1.0f, 0.7f, 0.1f, 0.3f / i), t)), 24, 1.0f);
        }
    }

    if (t < 0.5f) {
        ImVec2 p1(knob_center.x - 2.5f, knob_center.y - 4.5f);
        ImVec2 p2(knob_center.x - 2.5f, knob_center.y + 4.5f);
        dl->AddBezierQuadratic(p1, ImVec2(knob_center.x + 5.0f, knob_center.y), p2, glow_col, 1.5f);
        dl->AddBezierQuadratic(p1, ImVec2(knob_center.x + 1.0f, knob_center.y), p2, glow_col, 1.5f);
    } else {
        dl->AddCircle(knob_center, knob_radius * 0.35f, glow_col, 12, 1.5f);
        for (int i = 0; i < 8; i++) {
            float ang = i * 3.14159f / 4.0f;
            dl->AddLine(
                ImVec2(knob_center.x + cosf(ang) * knob_radius * 0.55f, knob_center.y + sinf(ang) * knob_radius * 0.55f),
                ImVec2(knob_center.x + cosf(ang) * knob_radius * 0.8f, knob_center.y + sinf(ang) * knob_radius * 0.8f),
                glow_col, 1.5f);
        }
    }
}

static std::atomic<bool>      g_isBindingMenuKey{false};
static std::atomic<ULONGLONG> g_ignoreMenuToggleUntil{0};

bool IsMenuKeyBindingActive() {
    if (g_isBindingMenuKey.load()) return true;
    return GetTickCount64() < g_ignoreMenuToggleUntil.load();
}

static void MenuKeybind(const char* label, int* key) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    ImVec2 size(std::max(180.0f, ImGui::GetContentRegionAvail().x), 32.0f);
    ImVec4 ac = Accent();

    bool hovered = ImGui::IsMouseHoveringRect(p, ImVec2(p.x + size.x, p.y + size.y));
    ImU32 card_bg;
    if (g_Config.misc.light_mode) {
        card_bg = hovered ? Col(0.96f, 0.96f, 0.98f, 1.0f) : Col(1.0f, 1.0f, 1.0f, 1.0f);
        dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), card_bg, 8.0f);
        dl->AddRect(p, ImVec2(p.x + size.x, p.y + size.y), Col(0, 0, 0, 0.05f), 8.0f);
        for (int g = 1; g <= 4; g++) {
            dl->AddRect(ImVec2(p.x - g, p.y - g), ImVec2(p.x + size.x + g, p.y + size.y + g), Col(0, 0, 0, 0.03f / g), 8.0f + g);
        }
    } else {
        card_bg = hovered ? Col(0.12f, 0.12f, 0.15f, 0.6f) : Col(0.08f, 0.08f, 0.11f, 0.5f);
        dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), card_bg, 8.0f);
        dl->AddRect(p, ImVec2(p.x + size.x, p.y + size.y), Col(1, 1, 1, 0.05f), 8.0f);
    }

    ImGui::InvisibleButton(ENCRYPT("##MenuKeyBtn"), size);
    static bool s_waitRelease = false;

    if (ImGui::IsItemClicked(0) && !g_isBindingMenuKey.load()) {
        g_isBindingMenuKey.store(true);
        s_waitRelease = true;
    }

    if (g_isBindingMenuKey.load()) {
        if (s_waitRelease) {
            bool anyDown = StealthAPI::IsKeyDown(VK_LBUTTON);
            if (!anyDown && *key > 0 && *key < 256 && StealthAPI::IsKeyDown(*key)) {
                anyDown = true;
            }
            if (!anyDown) s_waitRelease = false;
        } else {
            if (StealthAPI::IsKeyDown(VK_ESCAPE) || StealthAPI::IsKeyDown(VK_RBUTTON)) {
                g_ignoreMenuToggleUntil.store(GetTickCount64() + 300ULL);
                g_isBindingMenuKey.store(false);
            } else {
                for (int vk = 4; vk < 255; ++vk) {
                    if (vk == VK_LWIN || vk == VK_RWIN || vk == VK_APPS) continue;
                    if (vk >= VK_LSHIFT && vk <= VK_RMENU) continue;
                    if (vk == VK_END || vk == VK_F9) continue;
                    if (StealthAPI::IsKeyDown(vk)) {
                        *key = vk;
                        SaveConfig();
                        g_ignoreMenuToggleUntil.store(GetTickCount64() + 350ULL);
                        g_isBindingMenuKey.store(false);
                        break;
                    }
                }
            }
        }
    }

    ImU32 text_col = g_Config.misc.light_mode ? Col(0.05f, 0.05f, 0.08f, 1.0f) : Col(0.95f, 0.95f, 0.98f, 1.0f);
    dl->AddText(ImVec2(p.x + 15, p.y + 9), text_col, label);

    bool bindingNow = g_isBindingMenuKey.load();
    const char* keyName = bindingNow ? tr::T(tr::KEY_PRESS_KEY) : GetVKName(*key);
    ImVec2 keySize = ImGui::CalcTextSize(keyName);

    ImU32 key_bg = bindingNow
        ? ImGui::GetColorU32(ac)
        : (g_Config.misc.light_mode ? Col(0.90f, 0.90f, 0.93f, 1.0f) : Col(0.16f, 0.16f, 0.20f, 1.0f));
    ImU32 key_fg = bindingNow ? Col(1.0f, 1.0f, 1.0f, 1.0f) : text_col;

    float badgePadX = 10.0f;
    float badgeW = keySize.x + badgePadX * 2.0f;
    ImVec2 badgeMin(p.x + size.x - badgeW - 12.0f, p.y + 6.0f);
    ImVec2 badgeMax(p.x + size.x - 12.0f, p.y + size.y - 6.0f);
    dl->AddRectFilled(badgeMin, badgeMax, key_bg, 6.0f);
    dl->AddText(ImVec2(badgeMin.x + badgePadX, p.y + 9.0f), key_fg, keyName);
}

AEGIS_NOINLINE
void RenderMenu(bool& open) {
    if (!AEGIS_GUARD_INTERNAL(0x8001u)) {
        open = false;
        return;
    }
    SetupMenuTheme();
    EnsureBackgroundLoaded();

    static float fade = 0.0f;
    static int s_lastFrame = -10;
    if (!open) {
        g_isBindingMenuKey.store(false);
        fade = 0.0f;
        return;
    }
    int curFrame = ImGui::GetFrameCount();
    if (curFrame - s_lastFrame > 2) {
        fade = 0.0f;
        g_isBindingMenuKey.store(false);
    }
    s_lastFrame = curFrame;

    ImGuiIO& io = ImGui::GetIO();

    fade += (1.0f - fade) * std::fmin(io.DeltaTime * 10.0f, 1.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_Alpha, fade);

    ImVec2 win_size(760.0f, 496.0f);
    ImGui::SetNextWindowSize(win_size, ImGuiCond_Always);
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoResize |
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoScrollbar;

    if (ImGui::Begin(ENCRYPT("##DxOverlayCtx"), nullptr, flags)) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        ImVec2 wp = ImGui::GetWindowPos();
        ImVec2 ws = ImGui::GetWindowSize();
        ImVec2 br(wp.x + ws.x, wp.y + ws.y);
        ImVec4 ac = Accent();
        bool light = g_Config.misc.light_mode;

        // Window Base (VIP Obsidian / Frost Silk)
        if (light) {
            dl->AddRectFilled(wp, br, Col(0.94f, 0.95f, 0.97f, 0.99f), 12.0f);
            dl->AddRect(wp, br, Col(0.06f, 0.09f, 0.16f, 0.11f), 12.0f);
        } else {
            dl->AddRectFilled(wp, br, Col(0.043f, 0.047f, 0.067f, 0.98f), 12.0f);
            dl->AddRect(wp, br, Col(1.0f, 1.0f, 1.0f, 0.08f), 12.0f);
        }
        // Top VIP Gradient Bar (Violet -> Cyber Cyan) + subtle glow bleed
        dl->AddRectFilledMultiColor(
            ImVec2(wp.x + 10.0f, wp.y),
            ImVec2(br.x - 10.0f, wp.y + 2.5f),
            IM_COL32(168, 85, 247, 255), IM_COL32(56, 189, 248, 255),
            IM_COL32(56, 189, 248, 255), IM_COL32(168, 85, 247, 255));
        if (!light) {
            dl->AddRectFilledMultiColor(
                ImVec2(wp.x + 12.0f, wp.y + 2.5f),
                ImVec2(br.x - 12.0f, wp.y + 14.0f),
                IM_COL32(168, 85, 247, 26), IM_COL32(56, 189, 248, 22),
                IM_COL32(56, 189, 248, 0),  IM_COL32(168, 85, 247, 0));
        }

        // --- TOP HEADER BAR (52px) ---
        const float headerH = 52.0f;
        const float footerH = 34.0f;
        ImU32 barBg  = light ? Col(1.0f, 1.0f, 1.0f, 0.98f) : Col(0.055f, 0.063f, 0.090f, 0.98f);
        ImU32 barSep = light ? Col(0.06f, 0.09f, 0.16f, 0.08f) : Col(1.0f, 1.0f, 1.0f, 0.06f);
        dl->AddRectFilled(ImVec2(wp.x, wp.y + 2.5f), ImVec2(br.x, wp.y + headerH), barBg, 12.0f, ImDrawFlags_RoundCornersTop);
        dl->AddLine(ImVec2(wp.x, wp.y + headerH), ImVec2(br.x, wp.y + headerH), barSep, 1.0f);

        // Brand Prism Logo + ONLY ONE + VIP Badge
        ImVec2 lc(wp.x + 22.0f, wp.y + 27.0f);
        ImVec2 diamond[4] = {
            ImVec2(lc.x, lc.y - 8.0f), ImVec2(lc.x + 7.0f, lc.y),
            ImVec2(lc.x, lc.y + 8.0f), ImVec2(lc.x - 7.0f, lc.y)
        };
        dl->AddConvexPolyFilled(diamond, 4, IM_COL32(168, 85, 247, 235));
        dl->AddPolyline(diamond, 4, IM_COL32(56, 189, 248, 255), ImDrawFlags_Closed, 1.4f);

        dl->AddText(ImGui::GetFont(), 19.0f, ImVec2(wp.x + 36.0f, wp.y + 17.5f), light ? Col(0.07f, 0.08f, 0.13f, 1.0f) : Col(0.96f, 0.97f, 1.0f, 1.0f), ENCRYPT("ONLY"));
        dl->AddText(ImGui::GetFont(), 19.0f, ImVec2(wp.x + 84.0f, wp.y + 17.5f), ImGui::GetColorU32(ac), ENCRYPT("ONE"));
        ImVec2 badgeMin(wp.x + 128.0f, wp.y + 20.0f);
        ImVec2 badgeMax(wp.x + 157.0f, wp.y + 35.0f);
        dl->AddRectFilled(badgeMin, badgeMax, ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.20f)), 4.0f);
        dl->AddRect(badgeMin, badgeMax, ImGui::GetColorU32(ImVec4(ac.x, ac.y, ac.z, 0.65f)), 4.0f);
        dl->AddText(ImGui::GetFont(), 10.5f, ImVec2(badgeMin.x + 5.5f, badgeMin.y + 2.0f), ImGui::GetColorU32(ac), ENCRYPT("VIP"));

        // 4 Dedicated Top Navigation Tabs (ESP | Glow | World | Settings)
        static int tab = 0;
        if (tab < 0 || tab > 3) tab = 0;
        const float navTabW = 112.0f;
        const float navGap  = 8.0f;
        float navStartX = wp.x + 184.0f;
        ImGui::SetCursorScreenPos(ImVec2(navStartX, wp.y + 11.0f));
        TopNavTab(tr::T(tr::TAB_VISUAL),   0, &tab, navTabW); ImGui::SameLine(0.0f, navGap);
        TopNavTab(tr::T(tr::TAB_GLOW),     1, &tab, navTabW); ImGui::SameLine(0.0f, navGap);
        TopNavTab(tr::T(tr::TAB_WORLD),    2, &tab, navTabW); ImGui::SameLine(0.0f, navGap);
        TopNavTab(tr::T(tr::TAB_SETTINGS), 3, &tab, navTabW);

        ThemeToggle(ImVec2(br.x - 66.0f, wp.y + 13.0f), &g_Config.misc.light_mode);

        const char* statusText = "OnlyOne Free | CS2";

        // --- ELEVATED CARD HELPER ---
        auto beginVipCard = [&](const char* id, const char* header, float cardW, float cardH) {
            ImGui::PushStyleColor(ImGuiCol_ChildBg, light ? ImVec4(1.0f, 1.0f, 1.0f, 0.96f) : ImVec4(0.071f, 0.078f, 0.118f, 0.94f));
            ImGui::PushStyleColor(ImGuiCol_Border,  light ? ImVec4(0.06f, 0.09f, 0.16f, 0.08f) : ImVec4(1.0f, 1.0f, 1.0f, 0.06f));
            ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10.0f);
            ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14.0f, 12.0f));
            ImGui::BeginChild(id, ImVec2(cardW, cardH), ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding);
            ImDrawList* cdl = ImGui::GetWindowDrawList();
            ImVec2 wpC = ImGui::GetWindowPos();
            ImVec2 wsC = ImGui::GetWindowSize();
            if (!light) {
                cdl->AddLine(ImVec2(wpC.x + 10.0f, wpC.y + 1.0f), ImVec2(wpC.x + wsC.x - 10.0f, wpC.y + 1.0f), Col(1.0f, 1.0f, 1.0f, 0.09f), 1.0f);
            }
            ImVec2 cp = ImGui::GetCursorScreenPos();
            cdl->AddRectFilled(ImVec2(cp.x, cp.y + 1.5f), ImVec2(cp.x + 3.0f, cp.y + 13.5f), IM_COL32(168, 85, 247, 255), 1.5f);
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 10.0f);
            ImGui::TextColored(light ? ImVec4(0.28f, 0.30f, 0.40f, 1.0f) : ImVec4(0.76f, 0.78f, 0.88f, 1.0f), "%s", header);
            ImVec2 sepP = ImGui::GetCursorScreenPos();
            cdl->AddLine(ImVec2(sepP.x, sepP.y - 1.0f), ImVec2(sepP.x + ImGui::GetContentRegionAvail().x, sepP.y - 1.0f), barSep, 1.0f);
            ImGui::Dummy(ImVec2(0.0f, 3.0f));
        };
        auto endVipCard = [&]() {
            ImGui::EndChild();
            ImGui::PopStyleVar(3);
            ImGui::PopStyleColor(2);
        };

        // --- MAIN 2-COLUMN CONTENT CANVAS ---
        const float padX = 16.0f;
        const float contentW = ws.x - padX * 2.0f;
        const float contentH = ws.y - headerH - footerH - 24.0f;
        const float colGap = 14.0f;
        const float colW = (contentW - colGap) * 0.5f;

        ImGui::SetCursorScreenPos(ImVec2(wp.x + padX, wp.y + headerH + 12.0f));
        if (ImGui::BeginChild(ENCRYPT("##Content"), ImVec2(contentW, contentH), false)) {
            if (tab == 0) {
                // TAB 0: ESP (Pure Player & Info Overlays)
                beginVipCard(ENCRYPT("##CardEspL"), ENCRYPT("PLAYER ESP"), colW, contentH);
                Toggle(tr::T(tr::VIS_HEALTH),    &g_Config.visuals.health);
                Toggle(tr::T(tr::VIS_NAME),      &g_Config.visuals.name);
                Toggle(tr::T(tr::VIS_WEAPON),    &g_Config.visuals.weapon);
                Toggle(tr::T(tr::VIS_AMMO),      &g_Config.visuals.ammo_esp);
                Toggle(tr::T(tr::VIS_DISTANCE),  &g_Config.visuals.distance);
                Toggle(tr::T(tr::VIS_SNAPLINES), &g_Config.visuals.offscreen);
                endVipCard();

                ImGui::SameLine(0.0f, colGap);

                beginVipCard(ENCRYPT("##CardEspR"), ENCRYPT("MATCH INFO"), colW, contentH);
                Toggle(tr::T(tr::EXTRA_BOMB),          &g_Config.visuals.bomb_esp);
                Toggle(tr::T(tr::EXTRA_SPEC),          &g_Config.info.show_spectators);
                Toggle(tr::T(tr::EXTRA_DROPPED_ITEMS), &g_Config.visuals.dropped_items_esp);
                endVipCard();
            }
            else if (tab == 1) {
                // TAB 1: GLOW (Pure 3D Enemy Chams, Independent Glow Brightness & Curated Color Themes)
                beginVipCard(ENCRYPT("##CardGlowL"), ENCRYPT("CHAMS LAYERS"), colW, contentH);
                Toggle(tr::T(tr::GLOW_ENABLE),   &g_Config.visuals.wallhack);
                Toggle(tr::T(tr::GLOW_VISIBLE),  &g_Config.visuals.chams_visible);
                Toggle(tr::T(tr::GLOW_OCCLUDED), &g_Config.visuals.chams_occluded);
                Toggle(tr::T(tr::GLOW_SMOKE),    &g_Config.visuals.chams_smoke);
                g_Config.visuals.chams_style = 4;
                endVipCard();

                ImGui::SameLine(0.0f, colGap);

                beginVipCard(ENCRYPT("##CardGlowR"), tr::T(tr::GLOW_THEMES), colW, contentH);
                for (int pi = 0; pi < kGlowThemeCount; ++pi) {
                    GlowThemeCard(pi);
                }
                endVipCard();
            }
            else if (tab == 2) {
                // TAB 2: WORLD (Atmosphere, Sky, Brightness & Tactical Utilities)
                beginVipCard(ENCRYPT("##CardWorldL"), ENCRYPT("SKY & LIGHTING"), colW, contentH);
                ToggleWithColor(tr::T(tr::EXTRA_SKY_COLOR), &g_Config.visuals.sky_color_enabled, g_Config.visuals.col_sky, false, true);
                Toggle(tr::T(tr::EXTRA_NIGHT_MODE), &g_Config.visuals.night_mode);
                if (g_Config.visuals.night_mode) {
                    ImGui::Dummy(ImVec2(0.0f, 2.0f));
                    if (VipSliderFloat(tr::T(tr::EXTRA_BRIGHTNESS), ENCRYPT("##BrightSl"), &g_Config.visuals.world_brightness, 0.05f, 1.00f, "%.2f")) {
                        SaveConfig();
                    }
                }
                endVipCard();

                ImGui::SameLine(0.0f, colGap);

                beginVipCard(ENCRYPT("##CardWorldR"), ENCRYPT("TACTICAL UTILITIES"), colW, contentH);
                Toggle(tr::T(tr::EXTRA_GRENADE), &g_Config.visuals.grenade_esp);
                Toggle(tr::T(tr::EXTRA_SNIPER_XHAIR), &g_Config.visuals.sniper_crosshair);
                endVipCard();
            }
            else if (tab == 3) {
                // TAB 3: SETTINGS (App Preferences & Session only)
                beginVipCard(ENCRYPT("##CardSetL"), ENCRYPT("PREFERENCES"), colW, contentH);
                ImGui::TextColored(light ? ImVec4(0.28f, 0.30f, 0.40f, 1.0f) : ImVec4(0.75f, 0.78f, 0.88f, 0.90f), "%s", tr::T(tr::SET_LANGUAGE));
                ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x);
                if (ImGui::Combo(ENCRYPT("##Lang"), &g_Config.misc.language, tr::LangNames(), 3)) {
                    SaveConfig();
                }
                ImGui::Dummy(ImVec2(0.0f, 2.0f));
                MenuKeybind(tr::T(tr::SET_MENU_KEY), &g_Config.security.menu_key);
                endVipCard();

                ImGui::SameLine(0.0f, colGap);

                beginVipCard(ENCRYPT("##CardSetR"), ENCRYPT("SESSION"), colW, contentH);
                float btnW = ImGui::GetContentRegionAvail().x;
                if (ImGui::Button(tr::T(tr::BTN_RESET), ImVec2(btnW, 34.0f))) {
                    ResetVisualDefaults(g_Config);
                    SaveConfig();
                }
                ImGui::Dummy(ImVec2(0.0f, 4.0f));
                ImGui::PushStyleColor(ImGuiCol_Button,        ImVec4(0.80f, 0.16f, 0.25f, 0.78f));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.90f, 0.22f, 0.32f, 0.94f));
                ImGui::PushStyleColor(ImGuiCol_ButtonActive,  ImVec4(0.96f, 0.28f, 0.38f, 1.00f));
                if (ImGui::Button(tr::T(tr::BTN_EXIT), ImVec2(btnW, 36.0f))) {
                    g_MenuOpen.store(false, std::memory_order_release);
                    g_ExitRequested.store(true, std::memory_order_release);
                }
                ImGui::PopStyleColor(3);
                ImGui::Dummy(ImVec2(0.0f, 8.0f));
                ImGui::Separator();
                ImGui::Dummy(ImVec2(0.0f, 8.0f));
                {
                    auto lerpV4 = [](const ImVec4& a, const ImVec4& b, float t) -> ImVec4 {
                        return ImVec4(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t,
                                      a.z + (b.z - a.z) * t, a.w + (b.w - a.w) * t);
                    };
                    ImDrawList* cdl = ImGui::GetWindowDrawList();
                    ImVec2 sMin = ImGui::GetCursorScreenPos();
                    sMin.x = std::floor(sMin.x);
                    sMin.y = std::floor(sMin.y);
                    const float sW = std::floor(btnW);
                    const float sH = 36.0f;
                    ImVec2 sMax(sMin.x + sW, sMin.y + sH);

                    bool setTgClk = ImGui::InvisibleButton(ENCRYPT("##SettingsTgBtn"), ImVec2(sW, sH));
                    bool setTgHov = ImGui::IsItemHovered();
                    static float s_setTgHover = 0.0f;
                    s_setTgHover += ((setTgHov ? 1.0f : 0.0f) - s_setTgHover) * std::fmin(ImGui::GetIO().DeltaTime * 14.0f, 1.0f);

                    const ImVec4 palTelegram   = ImVec4(0.245f, 0.745f, 0.975f, 1.00f);
                    const ImVec4 palTelegramHi = ImVec4(0.450f, 0.850f, 1.000f, 1.00f);
                    const ImVec4 capBg   = light ? ImVec4(0.945f, 0.955f, 0.980f, 1.00f) : ImVec4(0.095f, 0.108f, 0.155f, 0.96f);
                    const ImVec4 capHov  = light ? ImVec4(0.895f, 0.945f, 0.995f, 1.00f) : ImVec4(0.130f, 0.155f, 0.225f, 0.99f);
                    const ImVec4 bdHair  = light ? ImVec4(0.060f, 0.090f, 0.160f, 0.12f) : ImVec4(1.000f, 1.000f, 1.000f, 0.09f);
                    const ImVec4 txtIdle = light ? ImVec4(0.200f, 0.230f, 0.320f, 1.00f) : ImVec4(0.780f, 0.815f, 0.900f, 1.00f);
                    const ImVec4 txtHov  = light ? ImVec4(0.060f, 0.380f, 0.640f, 1.00f) : ImVec4(0.980f, 0.990f, 1.000f, 1.00f);

                    cdl->AddRectFilled(sMin, sMax, ImGui::GetColorU32(lerpV4(capBg, capHov, s_setTgHover)), 10.0f);
                    cdl->AddRect(sMin, sMax, ImGui::GetColorU32(lerpV4(bdHair, palTelegram, s_setTgHover * 0.65f)), 10.0f, 0, 1.0f);

                    auto lblObj = ENCRYPT("Telegram  @OnlyONE_CS2");
                    const char* lbl = lblObj;
                    const float fSz = 14.0f;
                    ImVec2 tsz = ImGui::GetFont()->CalcTextSizeA(fSz, FLT_MAX, 0.0f, lbl);
                    const float icoW = 16.0f;
                    const float gap  = 8.0f;
                    const float startX = std::floor(sMin.x + (sW - (icoW + gap + tsz.x)) * 0.5f);
                    const float cy     = std::floor(sMin.y + sH * 0.5f);

                    const ImU32 icoCol   = ImGui::GetColorU32(lerpV4(palTelegram, palTelegramHi, s_setTgHover));
                    const ImU32 planeCol = light ? IM_COL32(255, 255, 255, 255) : IM_COL32(14, 18, 28, 255);
                    const float cx = startX + icoW * 0.5f;
                    cdl->AddCircleFilled(ImVec2(cx, cy), 7.5f, icoCol, 24);
                    ImVec2 tip(cx + 4.0f, cy - 3.0f);
                    ImVec2 topL(cx - 4.2f, cy + 0.1f);
                    ImVec2 midB(cx - 0.8f, cy + 1.2f);
                    ImVec2 botR(cx + 2.2f, cy + 3.3f);
                    cdl->AddTriangleFilled(tip, topL, midB, planeCol);
                    cdl->AddTriangleFilled(tip, midB, botR, planeCol);

                    cdl->AddText(ImGui::GetFont(), fSz,
                                 ImVec2(std::floor(startX + icoW + gap), std::floor(sMin.y + (sH - tsz.y) * 0.5f)),
                                 ImGui::GetColorU32(lerpV4(txtIdle, txtHov, s_setTgHover)), lbl);

                    if (setTgClk) {
                        StealthAPI::ShellExecuteASafe(nullptr, ENCRYPT("open"), ENCRYPT("https://t.me/OnlyONE_CS2"), nullptr, nullptr, SW_SHOWNORMAL);
                    }
                }
                endVipCard();
            }

            g_Config.visuals.box = false;
            g_Config.visuals.skeleton = false;
            g_Config.visuals.enabled = g_Config.visuals.wallhack ||
                                       g_Config.visuals.health || g_Config.visuals.name || g_Config.visuals.weapon || g_Config.visuals.ammo_esp ||
                                       g_Config.visuals.distance || g_Config.visuals.offscreen || g_Config.visuals.grenade_esp ||
                                       g_Config.visuals.sniper_crosshair || g_Config.visuals.dropped_items_esp ||
                                       g_Config.visuals.sky_color_enabled || g_Config.visuals.night_mode;
        }
        ImGui::EndChild();

        // --- BOTTOM STATUS FOOTER BAR (34px) ---
        dl->AddRectFilled(ImVec2(wp.x, br.y - footerH), br, barBg, 12.0f, ImDrawFlags_RoundCornersBottom);
        dl->AddLine(ImVec2(wp.x, br.y - footerH), ImVec2(br.x, br.y - footerH), barSep, 1.0f);
        dl->AddCircleFilled(ImVec2(wp.x + 20.0f, br.y - footerH * 0.5f), 3.6f, IM_COL32(52, 211, 153, 255));
        dl->AddText(ImGui::GetFont(), 12.0f, ImVec2(wp.x + 31.0f, br.y - footerH + 10.0f),
                    light ? Col(0.24f, 0.26f, 0.34f, 1.0f) : Col(0.74f, 0.77f, 0.86f, 1.0f), statusText);

        // OnlyOne.exe Glass-Pill Telegram Button (right-aligned in footer)
        {
            auto lerpV4 = [](const ImVec4& a, const ImVec4& b, float t) -> ImVec4 {
                return ImVec4(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t,
                              a.z + (b.z - a.z) * t, a.w + (b.w - a.w) * t);
            };
            auto tgLabelObj = ENCRYPT("Telegram  @OnlyONE_CS2");
            const char* tgLabel  = tgLabelObj;
            const float tgFontSz = 13.5f;
            ImVec2 tgSz = ImGui::GetFont()->CalcTextSizeA(tgFontSz, FLT_MAX, 0.0f, tgLabel);
            const float iconW = 16.0f;
            const float padX  = 12.0f;
            const float gap   = 7.0f;
            const float tgW   = std::floor(padX * 2.0f + iconW + gap + tgSz.x);
            const float tgH   = 25.0f;
            const float tgX   = std::floor(br.x - tgW - 14.0f);
            const float tgY   = std::floor(br.y - footerH + (footerH - tgH) * 0.5f);
            ImVec2 tMin(tgX, tgY);
            ImVec2 tMax(tgX + tgW, tgY + tgH);

            ImGui::SetCursorScreenPos(tMin);
            bool tgClk = ImGui::InvisibleButton(ENCRYPT("##VipFooterTg"), ImVec2(tgW, tgH));
            bool tgHov = ImGui::IsItemHovered();

            static float s_tgHover = 0.0f;
            float dt = ImGui::GetIO().DeltaTime;
            s_tgHover += ((tgHov ? 1.0f : 0.0f) - s_tgHover) * std::fmin(dt * 14.0f, 1.0f);

            const ImVec4 palTelegram   = ImVec4(0.245f, 0.745f, 0.975f, 1.00f);
            const ImVec4 palTelegramHi = ImVec4(0.450f, 0.850f, 1.000f, 1.00f);
            const ImVec4 capBg   = light ? ImVec4(0.945f, 0.955f, 0.980f, 1.00f) : ImVec4(0.090f, 0.102f, 0.145f, 0.95f);
            const ImVec4 capHov  = light ? ImVec4(0.895f, 0.945f, 0.995f, 1.00f) : ImVec4(0.125f, 0.148f, 0.215f, 0.98f);
            const ImVec4 bdHair  = light ? ImVec4(0.060f, 0.090f, 0.160f, 0.12f) : ImVec4(1.000f, 1.000f, 1.000f, 0.09f);
            const ImVec4 txtIdle = light ? ImVec4(0.220f, 0.250f, 0.340f, 1.00f) : ImVec4(0.750f, 0.785f, 0.870f, 1.00f);
            const ImVec4 txtHov  = light ? ImVec4(0.060f, 0.380f, 0.640f, 1.00f) : ImVec4(0.980f, 0.990f, 1.000f, 1.00f);

            dl->AddRectFilled(tMin, tMax, ImGui::GetColorU32(lerpV4(capBg, capHov, s_tgHover)), 8.0f);
            dl->AddRect(tMin, tMax, ImGui::GetColorU32(lerpV4(bdHair, palTelegram, s_tgHover * 0.65f)), 8.0f, 0, 1.0f);

            // Crisp Telegram circle + paper-plane icon in OnlyOne.exe palette
            const ImU32 icoCol = ImGui::GetColorU32(lerpV4(palTelegram, palTelegramHi, s_tgHover));
            const float cx = std::floor(tgX + padX + iconW * 0.5f);
            const float cy = std::floor(tgY + tgH * 0.5f);
            dl->AddCircleFilled(ImVec2(cx, cy), 7.0f, icoCol, 24);
            const ImU32 planeCol = light ? IM_COL32(255, 255, 255, 255) : IM_COL32(14, 18, 28, 255);
            ImVec2 tip(cx + 3.8f, cy - 2.8f);
            ImVec2 topL(cx - 4.0f, cy + 0.1f);
            ImVec2 midB(cx - 0.8f, cy + 1.1f);
            ImVec2 botR(cx + 2.1f, cy + 3.1f);
            dl->AddTriangleFilled(tip, topL, midB, planeCol);
            dl->AddTriangleFilled(tip, midB, botR, planeCol);

            // Razor-sharp label (pixel-snapped)
            const float txtX = std::floor(tgX + padX + iconW + gap);
            const float txtY = std::floor(tgY + (tgH - tgSz.y) * 0.5f);
            dl->AddText(ImGui::GetFont(), tgFontSz, ImVec2(txtX, txtY),
                        ImGui::GetColorU32(lerpV4(txtIdle, txtHov, s_tgHover)), tgLabel);

            if (tgClk) {
                StealthAPI::ShellExecuteASafe(nullptr, ENCRYPT("open"), ENCRYPT("https://t.me/OnlyONE_CS2"), nullptr, nullptr, SW_SHOWNORMAL);
            }
        }

        ImGui::End();
    }
    ImGui::PopStyleVar();
}



