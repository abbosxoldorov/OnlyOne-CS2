#pragma once
// =====================================================================
// Upgraded Classic Vertical Health Bar UI for ESP
// - Keeps the familiar left-side vertical silhouette (bottom-to-top fill)
// - Vibrant 3-stop Emerald -> Amber -> Crimson vertical vertex gradient
// - Frosted obsidian glass frame, smooth damage-trail catch-up animation,
//   25% tactical micro-ticks, low-HP crimson urgency glow & crisp HP tag
// =====================================================================
#include <cstdint>
#include <cstdio>
#include <cmath>
#include <algorithm>

#ifdef IMGUI_VERSION
#include "imgui.h"
#endif

namespace EspHealthUI {

struct Rgb {
    uint8_t r;
    uint8_t g;
    uint8_t b;
};

inline uint8_t ClampU8(float v) {
    if (v <= 0.0f) return 0;
    if (v >= 255.0f) return 255;
    return static_cast<uint8_t>(v + 0.5f);
}

inline Rgb LerpRgb(Rgb a, Rgb b, float t) {
    t = std::clamp(t, 0.0f, 1.0f);
    return {
        ClampU8(a.r + (b.r - a.r) * t),
        ClampU8(a.g + (b.g - a.g) * t),
        ClampU8(a.b + (b.b - a.b) * t)
    };
}

// Vibrant 3-stop palette (no muddy olive/brown at 50% HP):
// 100% Emerald Mint (46, 232, 138) -> 50% Warm Amber (255, 198, 58) -> 0% Crimson Coral (255, 62, 78)
inline Rgb EvalHealthColor(float frac) {
    frac = std::clamp(frac, 0.0f, 1.0f);
    constexpr Rgb kLow  = { 255,  62,  78 };
    constexpr Rgb kMid  = { 255, 198,  58 };
    constexpr Rgb kHigh = {  46, 232, 138 };
    if (frac >= 0.5f) {
        return LerpRgb(kMid, kHigh, (frac - 0.5f) * 2.0f);
    }
    return LerpRgb(kLow, kMid, frac * 2.0f);
}

inline Rgb ScaleRgb(Rgb c, float factor) {
    return {
        ClampU8(c.r * factor),
        ClampU8(c.g * factor),
        ClampU8(c.b * factor)
    };
}

struct TrailSlot {
    uintptr_t pawn      = 0;
    float     trailFrac = 1.0f;
};

inline float UpdateTrail(TrailSlot& slot, uintptr_t pawn, float hpFrac, float dt) {
    hpFrac = std::clamp(hpFrac, 0.0f, 1.0f);
    if (!std::isfinite(dt) || dt < 0.0f) dt = 0.0f;
    if (dt > 0.1f) dt = 0.1f;

    if (pawn == 0 || slot.pawn != pawn || hpFrac >= slot.trailFrac) {
        slot.pawn      = pawn;
        slot.trailFrac = hpFrac;
        return hpFrac;
    }

    float diff = slot.trailFrac - hpFrac;
    float step = std::max(0.35f, diff * 4.5f) * dt;
    slot.trailFrac = std::max(hpFrac, slot.trailFrac - step);
    return slot.trailFrac;
}

#ifdef IMGUI_VERSION
inline void ShadeVertsLinearH(ImDrawList* dl, int vtxStart, int vtxEnd,
                              float x0, float x1, Rgb leftRgb, Rgb rightRgb, int alpha) {
    if (!dl || vtxEnd <= vtxStart || x1 <= x0 + 0.001f) return;
    float invW = 1.0f / (x1 - x0);
    ImDrawVert* verts = dl->VtxBuffer.Data;
    for (int i = vtxStart; i < vtxEnd; ++i) {
        float t = std::clamp((verts[i].pos.x - x0) * invW, 0.0f, 1.0f);
        Rgb c = LerpRgb(leftRgb, rightRgb, t);
        ImU32 orig = verts[i].col;
        int origA = static_cast<int>((orig >> IM_COL32_A_SHIFT) & 0xFFu);
        int outA  = (origA * alpha) / 255;
        verts[i].col = IM_COL32(c.r, c.g, c.b, outA);
    }
}

inline void ShadeVertsLinearV(ImDrawList* dl, int vtxStart, int vtxEnd,
                              float yTop, float yBot, Rgb topRgb, Rgb botRgb, int alpha) {
    if (!dl || vtxEnd <= vtxStart || yBot <= yTop + 0.001f) return;
    float invH = 1.0f / (yBot - yTop);
    ImDrawVert* verts = dl->VtxBuffer.Data;
    for (int i = vtxStart; i < vtxEnd; ++i) {
        float t = std::clamp((verts[i].pos.y - yTop) * invH, 0.0f, 1.0f);
        Rgb c = LerpRgb(topRgb, botRgb, t);
        ImU32 orig = verts[i].col;
        int origA = static_cast<int>((orig >> IM_COL32_A_SHIFT) & 0xFFu);
        int outA  = (origA * alpha) / 255;
        verts[i].col = IM_COL32(c.r, c.g, c.b, outA);
    }
}

// Ultra-slim Skeet/Memesense-style vertical left-side health bar (zero bulky boxes!).
inline void DrawVerticalHealthBar(ImDrawList* dl,
                                  float minX,
                                  float minY,
                                  float maxY,
                                  int rawHealth,
                                  float trailFrac,
                                  int aa) {
    if (!dl || aa <= 1) return;

    float boxH = maxY - minY;
    if (!std::isfinite(boxH) || boxH < 4.0f) return;

    int hpVal = std::clamp(rawHealth, 0, 999);
    float hpFrac = std::clamp(hpVal / 100.0f, 0.0f, 1.0f);
    trailFrac = std::clamp(trailFrac, hpFrac, 1.0f);

    Rgb baseCol = EvalHealthColor(hpFrac);
    Rgb topCol  = ScaleRgb(baseCol, 1.12f);
    Rgb botCol  = ScaleRgb(baseCol, 0.72f);
    bool lowHp  = (hpVal > 0 && hpVal <= 25);

    // Ultra-slim 2.5px bar with crisp 1px border (never covers enemies behind!)
    float barW  = 2.5f;
    float barX1 = std::floor(minX - 4.0f);
    float barX0 = barX1 - barW;
    float barY0 = std::floor(minY);
    float barY1 = std::floor(maxY);
    float barH  = std::max(4.0f, barY1 - barY0);

    // Crisp 1px dark backing outline (zero thick capsule!)
    dl->AddRectFilled(ImVec2(barX0 - 1.0f, barY0 - 1.0f),
                      ImVec2(barX1 + 1.0f, barY1 + 1.0f),
                      IM_COL32(0, 0, 0, static_cast<int>(aa * 0.72f)), 0.0f);

    float fillH  = barH * hpFrac;
    float trailH = barH * trailFrac;
    float fillTopY  = barY1 - fillH;
    float trailTopY = barY1 - trailH;

    // Smooth animated white damage-trail catch-up
    if (trailFrac > hpFrac + 0.008f && trailH > 1.0f) {
        dl->AddRectFilled(ImVec2(barX0, trailTopY), ImVec2(barX1, barY1),
                          IM_COL32(255, 225, 220, static_cast<int>(aa * 0.75f)), 0.0f);
    }

    // Vibrant vertical gradient health fill
    if (hpFrac > 0.004f && fillH > 1.0f) {
        int vtxStart = dl->VtxBuffer.Size;
        dl->AddRectFilled(ImVec2(barX0, fillTopY), ImVec2(barX1, barY1), IM_COL32(255, 255, 255, 255), 0.0f);
        int vtxEnd = dl->VtxBuffer.Size;
        ShadeVertsLinearV(dl, vtxStart, vtxEnd, barY0, barY1, topCol, botCol, aa);
    }

    // Crisp transparent outlined HP number ONLY when injured (zero opaque black box!)
    if (hpVal > 0 && hpVal < 100 && barH >= 22.0f) {
        ImFont* font = ImGui::GetFont();
        if (font) {
            char hpTxt[12] = {};
            snprintf(hpTxt, sizeof(hpTxt), "%d", hpVal);
            constexpr float kFontSz = 10.5f;
            ImVec2 ts = font->CalcTextSizeA(kFontSz, FLT_MAX, 0.0f, hpTxt);

            float tx = std::floor(barX0 - 3.0f - ts.x);
            float ty = std::floor(fillTopY - ts.y * 0.5f);
            ty = std::clamp(ty, barY0 - 2.0f, std::max(barY0 - 2.0f, barY1 - ts.y + 2.0f));

            ImU32 shCol  = IM_COL32(0, 0, 0, static_cast<int>(aa * 0.90f));
            ImU32 txtCol = lowHp ? IM_COL32(255, 110, 118, aa) : IM_COL32(245, 248, 255, aa);
            dl->AddText(font, kFontSz, ImVec2(tx + 1.0f, ty + 1.0f), shCol, hpTxt);
            dl->AddText(font, kFontSz, ImVec2(tx,        ty),        txtCol, hpTxt);
        }
    }
}

// Sleek Broadcast-style Bomb Countdown Ribbon anchored directly beneath CS2's top score panel.
// Layout: [ Solid Jewel-Colored A/B Left Tab ] | [ C4 Icon + Crisp 16.5px Timer + Live Dot / Gradient Bar ]
inline void DrawBombCountdownHud(ImDrawList* dl,
                                 ImFont* weaponFont,
                                 int screenWidth,
                                 int screenHeight,
                                 int site,
                                 float timeRemaining,
                                 float timerLength,
                                 bool isBeingDefused,
                                 float defuseRemaining,
                                 float defuseLength,
                                 float timeSec,
                                 const char* lblDefuseTag,
                                 const char* lblOkTag,
                                 const char* lblLateTag) {
    if (!dl || screenWidth <= 0 || screenHeight <= 0) return;
    ImFont* font = ImGui::GetFont();
    if (!font) return;

    float tLen = (timerLength >= 10.0f && timerLength <= 120.0f) ? timerLength : 40.0f;
    float rem  = std::clamp(timeRemaining, 0.0f, tLen);
    float dLen = (defuseLength >= 3.0f && defuseLength <= 20.0f) ? defuseLength : 10.0f;
    float dRem = isBeingDefused ? std::clamp(defuseRemaining, 0.0f, dLen) : 0.0f;

    bool canDefuse = isBeingDefused && (dRem < rem);
    bool critical  = (!isBeingDefused && rem <= 10.0f);

    // Bar / live indicator palette: Emerald (>20s) -> Amber (10-20s) -> Crimson (<=10s), Cyan/Orange when defusing
    Rgb barCol = { 54, 228, 144 };
    if (rem <= 10.0f)      barCol = { 255,  58,  76 };
    else if (rem <= 20.0f) barCol = { 255, 196,  60 };
    if (isBeingDefused) {
        barCol = canDefuse ? Rgb{ 52, 198, 255 } : Rgb{ 255, 102, 54 };
    }
    Rgb barDark  = ScaleRgb(barCol, 0.68f);
    Rgb barLight = ScaleRgb(barCol, 1.14f);

    // Left A/B site tab: rich signature crimson (matches planted red glow), shifts to cyan/orange while defusing
    Rgb tabTop = { 228,  46,  66 };
    Rgb tabBot = { 164,  22,  40 };
    if (isBeingDefused) {
        if (canDefuse) { tabTop = { 34, 168, 236 }; tabBot = { 18, 114, 182 }; }
        else           { tabTop = { 232,  92,  44 }; tabBot = { 172,  52,  22 }; }
    }

    const char* siteChar = (site == 0) ? "A" : "B";
    char timeBuf[24] = {};
    snprintf(timeBuf, sizeof(timeBuf), "%.1fs", rem);

    // Keep font sizes tight around Segoe UI 16px native atlas size -> razor-sharp zero-blur glyphs
    constexpr float kSiteFontSz = 17.5f;
    constexpr float kTimeFontSz = 17.0f;
    constexpr float kIconFontSz = 15.0f;
    ImVec2 siteSz = font->CalcTextSizeA(kSiteFontSz, FLT_MAX, 0.0f, siteChar);
    ImVec2 timeSz = font->CalcTextSizeA(kTimeFontSz, FLT_MAX, 0.0f, timeBuf);
    ImVec2 iconSz = weaponFont ? weaponFont->CalcTextSizeA(kIconFontSz, FLT_MAX, 0.0f, "o") : ImVec2(0.0f, 0.0f);

    const float tabW   = 34.0f;
    const float bodyW  = std::max(134.0f, 12.0f + (weaponFont ? (iconSz.x + 7.0f) : 0.0f) + timeSz.x + 28.0f);
    const float cardW  = tabW + bodyW;
    const float cardH  = 36.0f;
    const float cardR  = 9.0f;
    const float cardX  = std::floor(screenWidth - cardW - 20.0f);
    const float cardY  = 20.0f; // Top-right corner, matching 20px HUD margin
    ImVec2 cMin(cardX, cardY);
    ImVec2 cMax(cardX + cardW, cardY + cardH);

    float pulseSpeed = (rem <= 5.0f) ? 9.5f : (critical ? 5.2f : 2.6f);
    float pulse = 0.5f + 0.5f * std::sin(timeSec * pulseSpeed);

    // 1. Soft layered depth shadow (or rhythmic crimson urgency halo when <= 10s)
    if (critical) {
        int haloA = static_cast<int>(24.0f + pulse * 46.0f);
        dl->AddRectFilled(ImVec2(cMin.x - 2.5f, cMin.y - 2.5f), ImVec2(cMax.x + 2.5f, cMax.y + 2.5f),
                          IM_COL32(255, 52, 70, haloA), cardR + 2.5f);
    } else {
        dl->AddRectFilled(ImVec2(cMin.x, cMin.y + 2.0f), ImVec2(cMax.x, cMax.y + 3.0f),
                          IM_COL32(0, 0, 0, 125), cardR + 1.0f);
    }

    // 2. Obsidian smoked-glass base
    dl->AddRectFilled(cMin, cMax, IM_COL32(10, 12, 18, 232), cardR);

    // 3. Sculpted solid-gradient left [A] / [B] site tab (cleanly clipped to left rounded corners!)
    {
        float tabX1 = cMin.x + tabW;
        dl->PushClipRect(cMin, ImVec2(tabX1, cMax.y), true);
        int tStart = dl->VtxBuffer.Size;
        dl->AddRectFilled(cMin, cMax, IM_COL32(255, 255, 255, 255), cardR);
        int tEnd = dl->VtxBuffer.Size;
        ShadeVertsLinearV(dl, tStart, tEnd, cMin.y, cMax.y, tabTop, tabBot, 255);
        dl->PopClipRect();

        // Crisp 1px vertical highlight divider between site tab and obsidian body
        dl->AddLine(ImVec2(tabX1, cMin.y + 1.0f), ImVec2(tabX1, cMax.y - 1.0f),
                    IM_COL32(255, 255, 255, 42), 1.0f);

        // Centered bold white A / B site letter with crisp shadow
        ImVec2 sPos(std::floor(cMin.x + (tabW - siteSz.x) * 0.5f),
                    std::floor(cMin.y + (cardH - siteSz.y) * 0.5f));
        dl->AddText(font, kSiteFontSz, ImVec2(sPos.x + 1.0f, sPos.y + 1.0f), IM_COL32(0, 0, 0, 145), siteChar);
        dl->AddText(font, kSiteFontSz, sPos, IM_COL32(255, 255, 255, 255), siteChar);
    }

    // 4. Right body top row: C4 icon + crisp countdown timer + pulsing live beacon
    float bodyX0 = cMin.x + tabW + 10.0f;
    float bodyX1 = cMax.x - 10.0f;
    float topMidY = cMin.y + 13.5f;
    float curX = bodyX0;

    if (weaponFont) {
        ImVec2 iPos(curX, std::floor(topMidY - iconSz.y * 0.5f) + 0.5f);
        dl->AddText(weaponFont, kIconFontSz, ImVec2(iPos.x + 1.0f, iPos.y + 1.0f), IM_COL32(0, 0, 0, 175), "o");
        dl->AddText(weaponFont, kIconFontSz, iPos, IM_COL32(barCol.r, barCol.g, barCol.b, 235), "o");
        curX += iconSz.x + 7.0f;
    }

    ImVec2 tPos(curX, std::floor(topMidY - timeSz.y * 0.5f));
    ImU32 timeCol = critical ? IM_COL32(255, 92, 102, 255) : IM_COL32(255, 255, 255, 255);
    dl->AddText(font, kTimeFontSz, ImVec2(tPos.x + 1.0f, tPos.y + 1.0f), IM_COL32(0, 0, 0, 200), timeBuf);
    dl->AddText(font, kTimeFontSz, tPos, timeCol, timeBuf);

    // Subtle pulsing live status dot on far right
    ImVec2 dotC(bodyX1 - 3.5f, topMidY);
    dl->AddCircleFilled(dotC, 2.8f + pulse * 2.0f, IM_COL32(barCol.r, barCol.g, barCol.b, 64), 14);
    dl->AddCircleFilled(dotC, 2.5f, IM_COL32(barCol.r, barCol.g, barCol.b, 255), 14);

    // 5. Sleek rounded gradient progress bar integrated cleanly at bottom of body + 5s & 10s tactical ticks
    float barY0 = cMax.y - 8.5f;
    float barH  = 4.0f;
    float barY1 = barY0 + barH;
    float barR  = barH * 0.5f;
    float barW  = bodyX1 - bodyX0;
    dl->AddRectFilled(ImVec2(bodyX0, barY0), ImVec2(bodyX1, barY1), IM_COL32(255, 255, 255, 26), barR);

    float frac = std::clamp(rem / tLen, 0.0f, 1.0f);
    if (frac > 0.005f) {
        float fillW = std::max(barH, barW * frac);
        ImVec2 fMax(bodyX0 + fillW, barY1);
        int vStart = dl->VtxBuffer.Size;
        dl->AddRectFilled(ImVec2(bodyX0, barY0), fMax, IM_COL32(255, 255, 255, 255), barR);
        int vEnd = dl->VtxBuffer.Size;
        ShadeVertsLinearH(dl, vStart, vEnd, bodyX0, bodyX1, barDark, barLight, 255);
        if (fillW > 5.0f) {
            dl->AddLine(ImVec2(bodyX0 + 1.5f, barY0 + 1.0f), ImVec2(fMax.x - 1.5f, barY0 + 1.0f),
                        IM_COL32(255, 255, 255, 75), 1.0f);
        }
    }

    for (float markSec : { 5.0f, 10.0f }) {
        if (markSec < tLen) {
            float mx = std::floor(bodyX0 + barW * (markSec / tLen)) + 0.5f;
            dl->AddLine(ImVec2(mx, barY0), ImVec2(mx, barY1), IM_COL32(10, 12, 18, 170), 1.0f);
        }
    }

    // Subtle 1px top glass sheen + refined hairline outer border
    dl->AddLine(ImVec2(cMin.x + cardR, cMin.y + 1.0f), ImVec2(cMax.x - cardR, cMin.y + 1.0f),
                IM_COL32(255, 255, 255, 50), 1.0f);
    ImU32 cardRim = (critical || isBeingDefused)
        ? IM_COL32(barCol.r, barCol.g, barCol.b, static_cast<int>(120.0f + pulse * 50.0f))
        : IM_COL32(255, 255, 255, 36);
    dl->AddRect(cMin, cMax, cardRim, cardR, 0, 1.0f);

    // 6. Connected sleek Defuse sub-pill underneath when CT is defusing
    if (isBeingDefused) {
        Rgb dCol   = canDefuse ? Rgb{ 52, 198, 255 } : Rgb{ 255, 102, 54 };
        Rgb dDark  = ScaleRgb(dCol, 0.70f);
        Rgb dLight = ScaleRgb(dCol, 1.12f);

        float dTop = cMax.y + 4.0f;
        float dH   = 26.0f;
        float dR   = 7.5f;
        ImVec2 dMin(cMin.x, dTop);
        ImVec2 dMax(cMax.x, dTop + dH);

        dl->AddRectFilled(ImVec2(dMin.x, dMin.y + 1.5f), ImVec2(dMax.x, dMax.y + 2.0f), IM_COL32(0, 0, 0, 105), dR);
        dl->AddRectFilled(dMin, dMax, IM_COL32(10, 14, 22, 228), dR);
        dl->AddRect(dMin, dMax, IM_COL32(dCol.r, dCol.g, dCol.b, 130), dR, 0, 1.0f);

        char defBuf[32] = {};
        snprintf(defBuf, sizeof(defBuf), "%s %.1fs", lblDefuseTag, dRem);
        constexpr float kDefSz = 13.0f;
        ImVec2 dTxtSz = font->CalcTextSizeA(kDefSz, FLT_MAX, 0.0f, defBuf);
        dl->AddCircleFilled(ImVec2(dMin.x + 11.0f, dMin.y + 9.5f), 2.4f, IM_COL32(dCol.r, dCol.g, dCol.b, 255), 12);
        dl->AddText(font, kDefSz, ImVec2(dMin.x + 18.0f, std::floor(dMin.y + 9.5f - dTxtSz.y * 0.5f)),
                    IM_COL32(242, 248, 255, 255), defBuf);

        const char* statusPill = canDefuse ? lblOkTag : lblLateTag;
        constexpr float kTagSz = 11.0f;
        ImVec2 stSz = font->CalcTextSizeA(kTagSz, FLT_MAX, 0.0f, statusPill);
        float stW = stSz.x + 9.0f;
        float stH = 14.0f;
        ImVec2 stMin(dMax.x - 8.0f - stW, dMin.y + 2.5f);
        ImVec2 stMax(stMin.x + stW, stMin.y + stH);
        dl->AddRectFilled(stMin, stMax, IM_COL32(dCol.r, dCol.g, dCol.b, 42), 4.0f);
        dl->AddRect(stMin, stMax, IM_COL32(dCol.r, dCol.g, dCol.b, 140), 4.0f, 0, 1.0f);
        dl->AddText(font, kTagSz,
                    ImVec2(std::floor(stMin.x + (stW - stSz.x) * 0.5f), std::floor(stMin.y + (stH - stSz.y) * 0.5f)),
                    IM_COL32(dCol.r, dCol.g, dCol.b, 255), statusPill);

        float dbX0 = dMin.x + 9.0f, dbX1 = dMax.x - 9.0f;
        float dbY0 = dMax.y - 5.5f, dbH  = 2.8f;
        float dFrac = std::clamp(dRem / dLen, 0.0f, 1.0f);
        dl->AddRectFilled(ImVec2(dbX0, dbY0), ImVec2(dbX1, dbY0 + dbH), IM_COL32(255, 255, 255, 26), 1.4f);
        if (dFrac > 0.005f) {
            float dfW = std::max(dbH, (dbX1 - dbX0) * dFrac);
            int dvStart = dl->VtxBuffer.Size;
            dl->AddRectFilled(ImVec2(dbX0, dbY0), ImVec2(dbX0 + dfW, dbY0 + dbH), IM_COL32(255, 255, 255, 255), 1.4f);
            int dvEnd = dl->VtxBuffer.Size;
            ShadeVertsLinearH(dl, dvStart, dvEnd, dbX0, dbX1, dDark, dLight, 255);
        }
    }
}
#endif

} // namespace EspHealthUI
