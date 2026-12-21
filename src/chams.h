#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <new>
#include <cstdio>
#include <cmath>
#include "indirect_syscall.h"
#include "scanner.h"
#include "encrypt.h"
#include "config.h"
#include "wallbang.h"
#include "vip_shield.h"
#include "havsizlik/code_baseline_seal.h"
#include "havsizlik/game_code_oracle.h"

namespace Chams {

// ============================================================================
// Verified CS2 1.42.0.1 (SourceRevision 11314713) Source 2 Rendering ABI
//   client.dll           (Timestamp 0x6B04AA9E, verified CS2 1.42.0.1):
//     - CRenderingPipelineCsgo::AddLayersToView : VTable[0] (RVA 0x011DD500, 1-match AOB, 5 args)
//     - CRenderingPipelineCsgo VTable           : 14 slots [0..13] (RVA 0x01D2B380)
//     - CRenderingPipelineCsgo global singleton : .data RVA 0x02252730 (unique ctor 0x11CF700 <- 0x128B6C)
//   scenesystem.dll      (Timestamp 0x6B04A8D8):
//     - CAnimatableSceneObjectDesc::DrawArray : VTable[1] (RVA 0x00059FC0)
//     - CAnimatableSceneObjectDesc VTable     : 27 slots [0..26] (RVA 0x005E5C90)
//     - Global singleton instance in .data    : RVA 0x00675670
//     - CSceneView::AddRenderLayer            : VTable[1] (RVA 0x00121070, 4 args)
//     - CSceneView VTable                     : 112 slots [0..111] (RVA 0x005F2178)
//     - sizeof(CMeshDrawPrimitive_t)          : 0x70 bytes
//       +0x08 : CRenderMeshDrawCall*    m_pDrawCall (+0x70 = non-meshlet extra handle, verified 0x7df8b/0x7e7b1)
//       +0x18 : CSceneAnimatableObject* m_pObject
//       +0x20 : IMaterial2*             m_pMaterial
//       +0x30 : ScenePrimitiveStencilDesc* m_pStencilDesc (verified BindMaterial 0x55657 -> BuildStencilDesc 0xeb6f0)
//       +0x48 : uintptr_t               m_pExtra48  (0 when meshlets active; *(m_pDrawCall+0x70) when direct draw)
//       +0x50 : uint32_t                m_colValue  (RGBA bytes, default 0xFFFFFFFF)
//       +0x62 : uint16_t                m_nFlags    (0x2800 = 0x2000 Meshlets | 0x0800 GPU cull, verified 0x7e75d)
//     - CSceneAnimatableObject::m_hOwner      : +0xC0 (CEntityHandle, low 15 bits = entity index)
//     - CSceneLayer layout (verified scenesystem.dll!0x120440..0x120735, 0x0c7370, 0x0c7790, 0x0ef276..0x0ef2b5):
//       +0x010 : RenderViewport_t  m_viewport (0x1C bytes)
//       +0x030 : uint32_t          m_nRenderMode (CUtlStringToken, "CsgoForward" = 0xBD79F698)
//       +0x048 : uint64_t          m_nLayerFlags (bit 0x1=Translucent, 0x80000=GlowSolidRT, 1<<0x23/0x2B=StencilBreak)
//       +0x050 : uint32_t          m_nClearFlags (0 = preserve Color/Depth/Stencil)
//       +0x058 : uint32_t          m_nColorTargetCount
//       +0x060 : uint64_t          m_hColorTarget (non-owning handle; identical across Characters Forward & post-smoke)
//       +0x0A0 : uint8_t           m_bHasDepth
//       +0x0A8 : uint64_t          m_hDepthTarget (non-owning handle; identical across Characters Forward & post-smoke)
//       +0x0E0 : CRenderAttributes (non-owning parent ptrs at +0x180,+0x1E0,+0x250,+0x300,+0x360,+0x3E0,+0x420,+0x450,+0x460)
//       +0x480 : ObjectFilterMasks (uint64_t[4] + uint32_t[4] = 0x30 bytes; Characters Forward = 0x2000000000000)
//       +0x4B8 : char[64]          m_szName (inline layer name, verified scenesystem.dll!0x1206d2)
//       +0x6C8 : uint8_t           m_bHasLayerStencil (per-primitive +0x30 overrides layer +0x6C8 at 0x5569a..0x556ac)
//       +0x880 : CSceneLayer*      m_pStencilOwner (shared across consecutive layers with +0x50=0 & no bit 0x2B)
//       +0x888 : uint32_t[8]       m_nStencilBitTags (atomic bit-plane registry; slot 0="Default" 0x75de364e)
//       +0x2088: uint8_t           m_nExtraFlags (bit 0 set by CSceneLayer::VTable[3] RVA 0x0C7280)
//   rendersystemdx11.dll (Timestamp 0x6B04A81B, verified CS2 1.42.0.1):
//     - CRenderDeviceDx11::VTable[31] (RVA 0x000319B0 -> 0x00037870) natively caches
//       ID3D11DepthStencilState* in a 4-shard SwissTable at [pRenderDevice + 0x160] (zero hook needed!)
//     - Lookup table RVA 0x3f37e0 = {1..8} (verified 0x47830..0x47958):
//       Stencil ops encoded as (D3D11_STENCIL_OP - 1): 0=KEEP, 1=ZERO, 2=REPLACE
//       Stencil funcs encoded as (D3D11_COMPARISON_FUNC - 1): 5=NOT_EQUAL, 7=ALWAYS (bit 3 = 0)
//   materialsystem2.dll  (Timestamp 0x6AFCFDD8):
//     - Interface "VMaterialSystem2_001" via CreateInterface
//     - IMaterialSystem2::CreateMaterial      : VTable[29] (RVA 0x0003AF00)
//     - IMaterial2::GetName                   : VTable[0]  (RVA 0x0000B350)
//     - KeyValues3::SetTypeEx                 : RVA 0x0008F7F0
//     - KeyValues3::~KeyValues3               : RVA 0x0008F8A0
//   tier0.dll            (Timestamp 0x6AF4A3E4):
//     - Export ?LoadKV3@@YA_NPEAVKeyValues3@@PEAVCUtlString@@PEBDAEBUKV3ID_t@@2I@Z
//   csgo/shaders_pc_dir.vpk & pak01_dir.vpk (verified CS2 1.42.0.1):
//     - csgo_complex.vfx   : D_CS_VERTEX_ANIMATION, F_SELF_ILLUM, F_TRANSLUCENT, F_ANISOTROPIC_GLOSS,
//                            F_DISABLE_Z_BUFFERING, F_DISABLE_Z_PREPASS, F_DO_NOT_CAST_SHADOWS
//     - csgo_effects.vfx   : D_CS_VERTEX_ANIMATION, F_ADDITIVE_BLEND, F_DISABLE_Z_BUFFERING, F_DISABLE_Z_PREPASS,
//                            g_flFresnelExponent/Falloff/Min/Max, g_flColorBoost, g_flOpacityScale, g_tMask1..3
//     - csgo_character.vfx : D_CS_VERTEX_ANIMATION, F_IRIDESCENCE, F_ANISOTROPIC_GLOSS, g_flIridescent*, g_flSheenScale
//     - csgo_simple.vfx    : D_CS_VERTEX_ANIMATION, g_flMetalness, g_tColor/Normal/AO
//     - solidcolor.vfx     : F_IGNOREZ, F_DISABLE_Z_WRITE, F_DISABLE_STENCIL_WRITE, F_BLEND_MODE, g_vColorTint
// ============================================================================

inline constexpr size_t   kMeshPrimitiveStride       = 0x70;
inline constexpr size_t   kPrimOffsetDrawCall        = 0x08;
inline constexpr size_t   kPrimOffsetObject          = 0x18;
inline constexpr size_t   kPrimOffsetMaterial        = 0x20;
inline constexpr size_t   kPrimOffsetStencil         = 0x30; // CMeshDrawPrimitive_t::m_pStencilDesc (verified scenesystem.dll!0x55657)
inline constexpr size_t   kPrimOffsetExtra48         = 0x48;
inline constexpr size_t   kPrimOffsetColor           = 0x50;
inline constexpr size_t   kPrimOffsetFlags           = 0x62;
inline constexpr size_t   kDrawCallExtra70Offset     = 0x70;
inline constexpr uint16_t kPrimFlagMeshlets          = 0x2000u;
inline constexpr uint16_t kPrimFlagMeshletsMask      = 0x2800u; // exact GeneratePrimitives mask (scenesystem.dll!0x7e75d)
inline constexpr size_t   kSceneObjectOwnerOffset    = 0xC0;
// Verified CS2 1.42.0.1 scenesystem.dll (Timestamp 0x6B04A8D8) CSceneAnimatableObject transform & bone ABI:
//   - +0x30 : matrix3x4_t   m_worldTransform (48 bytes, 3x4 floats; verified 0x544e0, 0x54704)
//   - +0xD0 : int32_t       m_nBoneCount     (verified 0x53aa0, 0x5425f, 0xfa48b)
//   - +0xD8 : matrix3x4a_t* m_pBoneMatrices  (16-byte aligned, stride 0x30 = 48 bytes, world-space; verified 0x53bf8, 0xfa484..0xfa5a4)
inline constexpr size_t   kSceneObjTransformOff      = 0x30;
inline constexpr size_t   kSceneObjBoneCountOff      = 0xD0;
inline constexpr size_t   kSceneObjBonePtrOff        = 0xD8;
inline constexpr size_t   kBoneMatrixStride          = 0x30;
inline constexpr int32_t  kMaxGhostBones             = 256;
// Verified CS2 1.42.0.1 scenesystem.dll (Timestamp 0x6B04A8D8) CSceneView / CSceneWorld / CSceneObject culling ABI:
//   - CSceneView worlds array  : +0xCA0 count, +0xCA8 entries (stride 0x10, +0x00 = CSceneWorld*) [0x0f55f9..0x0f56c9]
//   - CSceneWorld bounds lists : Bucket0 (+0xAC/+0xB8), Bucket1 (+0xCC/+0xD8)                     [0x0f562f..0x0f569a]
//   - CSceneView extra objects : +0x3498 count, +0x34A0 CSceneObject**                            [0x0f56d9..0x0f570b]
//   - SceneObjectBoundsEntry_t : stride 0x30, +0x20 m_nObjectFlags, +0x28 CSceneObject*           [0x0f0751..0x0f07e9]
//   - CSceneObject back-ptr    : +0x20 -> SceneObjectBoundsEntry_t*                               [0x036dc4, 0x0f570b]
//   - Bit 0x20 on entry +0x20  : SCENEOBJECT_FLAG_NO_CULL (bypasses frustum/clip/PVS/fog/fade/culling-boxes at 0x0f07d9)
inline constexpr size_t   kSceneViewWorldsCountOff   = 0xCA0;
inline constexpr size_t   kSceneViewWorldsPtrOff     = 0xCA8;
inline constexpr size_t   kSceneWorldEntryStride     = 0x10;
inline constexpr size_t   kSceneWorldBucket0CountOff = 0xAC;
inline constexpr size_t   kSceneWorldBucket0PtrOff   = 0xB8;
inline constexpr size_t   kSceneWorldBucket1CountOff = 0xCC;
inline constexpr size_t   kSceneWorldBucket1PtrOff   = 0xD8;
inline constexpr size_t   kSceneViewExtraObjsCntOff  = 0x3498;
inline constexpr size_t   kSceneViewExtraObjsPtrOff  = 0x34A0;
inline constexpr size_t   kBoundsEntryStride         = 0x30;
inline constexpr size_t   kBoundsEntryFlagsOff       = 0x20;
inline constexpr size_t   kBoundsEntryObjectOff      = 0x28;
inline constexpr size_t   kSceneObjBoundsPtrOff      = 0x20;
inline constexpr size_t   kSceneObjTypeFlagsOff      = 0x80;
inline constexpr uint64_t kSceneObjFlagNoCull        = 0x20ULL;
inline constexpr uint64_t kSceneObjTypeCharacters    = 0x2000000000000ULL;
inline constexpr size_t   kSceneLayerViewportOff     = 0x10;
inline constexpr size_t   kSceneLayerRenderModeOff   = 0x30;
inline constexpr size_t   kSceneLayerFlagsOff        = 0x48;
inline constexpr size_t   kSceneLayerClearFlagsOff   = 0x50;
inline constexpr size_t   kSceneLayerColorCountOff   = 0x58;
inline constexpr size_t   kSceneLayerColorTargetOff  = 0x60;
inline constexpr size_t   kSceneLayerHasDepthOff     = 0xA0;
inline constexpr size_t   kSceneLayerDepthTargetOff  = 0xA8;
inline constexpr size_t   kSceneLayerRenderAttrsOff  = 0xE0;
inline constexpr size_t   kSceneLayerObjFilterOff    = 0x480;
inline constexpr size_t   kSceneLayerObjFilterBytes  = 0x30; // uint64_t[4] + uint32_t[4]
inline constexpr size_t   kSceneLayerNameOff         = 0x4B8; // inline char[64] verified scenesystem.dll!0x1206d2
inline constexpr size_t   kSceneLayerHasStencilOff   = 0x6C8; // verified scenesystem.dll!0x5567e
inline constexpr size_t   kSceneLayerStencilOwnerOff = 0x880; // verified scenesystem.dll!0xeb721 / 0xef2b5
inline constexpr size_t   kSceneLayerStencilSlotsOff = 0x888; // verified scenesystem.dll!0xeb73c / 0xc74bf
inline constexpr size_t   kSceneLayerExtra2088Off    = 0x2088; // verified scenesystem.dll!0x0c7280
inline constexpr uint32_t kChamsReserveCs2Bit1       = 0x43533231u; // "CS21" reserves bit 0x02 used by Characters Forward
inline constexpr uint32_t kChamsVisStencilTag        = 0x4F4F5653u; // "OOVS" private hardware stencil bit-plane tag (>= bit 0x04)
inline constexpr uint64_t kSceneLayerFlagTransluc    = 0x1ULL;
inline constexpr uint64_t kSceneLayerFlagGlowSolid   = 0x80000ULL;
inline constexpr uint64_t kSceneLayerFlagForwardBase = 0x400004ULL;
inline constexpr uint64_t kSceneLayerFlagOccCullMask = 0x3800ULL; // Characters Forward GPU/occlusion cull bits (absent on Glows 0x480000)
inline constexpr uint64_t kSceneLayerFlagClearMask   = (0x1ULL | 0x80000ULL | (1ULL << 0x23) | (1ULL << 0x2B));
inline constexpr uint32_t kRenderModeCsgoForward     = 0xBD79F698u; // "CsgoForward" (verified scenesystem.dll!0x12113c)
inline constexpr uint32_t kRenderModeDepth           = 0x37233BA9u; // "Depth"
inline constexpr uint32_t kRenderModeDecals          = 0xDBE56DC6u; // "Decals"
inline constexpr uint32_t kRenderModeToolsWireframe  = 0xDB240A48u; // "ToolsWireframe"
inline constexpr uint32_t kRenderModeFirstpersonLeg  = 0xD5883303u; // "FirstpersonLegsPrepass"
inline constexpr uint32_t kRenderModeProjectionDep   = 0x6AE371EAu; // "ProjectionDepth"
inline constexpr size_t   kCreateMaterialVTableIdx    = 29;
inline constexpr size_t   kDrawArrayVTableIdx         = 1;
inline constexpr size_t   kAddLayersToViewVTableIdx   = 0;
inline constexpr size_t   kAddRenderLayerVTableIdx    = 1;
inline constexpr size_t   kAddProceduralLayerVTableIdx= 2;  // CSceneView::VTable[2] (+0x10), tail-called by VTable[11] & VTable[13]
inline constexpr size_t   kAddFullscreenPassVTableIdx = 11; // CSceneView::VTable[11] (+0x58), used by WriteSmokeDepth
inline constexpr size_t   kSceneLayerIntAttrsOff      = 0x1F0; // CRenderAttributes int map (12 inline slots, overflow +0x68)
inline constexpr size_t   kSceneLayerTexAttrsOff      = 0x260; // CRenderAttributes texture map (8 inline slots, overflow +0xA8)
inline constexpr size_t   kSceneLayerTexIdxAttrsOff   = 0x500; // CRenderAttributes tex-index map (16 inline slots, overflow +0xC8)
inline constexpr size_t   kSceneLayerTexBarriersOff   = 0x718; // CUtlVector<TexBarrier_t>
// Verified CS2 1.42.0.1 MurmurHash2 (seed 0x31415926) attribute hashes in client.dll!0x11e0489..0x11e06ca & 0x11e5370..0x11e5c10:
inline constexpr uint32_t kHashSceneDepth             = 0xBB095F48u; // "scenedepth" (WriteSmokeDepth)
inline constexpr uint32_t kHashSmokeHalfDepth         = 0xB808E695u; // "smokehalfdepth" (WriteSmokeDepth)
inline constexpr uint32_t kHashSmokeQuarterDepth      = 0x7E3D1CB9u; // "smokequarterdepth" (WriteSmokeDepth)
inline constexpr uint32_t kHashZerothMoment           = 0x8C3871A3u; // "zeroth_moment" (both)
inline constexpr uint32_t kHashSmokeMoments           = 0x75966D29u; // moments texture (both)
inline constexpr uint32_t kHashForcedMixedRes         = 0x50932DAEu; // "forcedmixedresolution" (WriteSmokeDepth)
inline constexpr uint32_t kHashMboitHiResDepth        = 0x5523DB14u; // "hiresdepth" (MboitFinalPass == scenedepth)
inline constexpr uint32_t kHashMboitHalfDepth         = 0x9CE661F9u; // "smokeoptimdepthhalftex" (MboitFinalPass == smokehalfdepth)
inline constexpr uint32_t kHashMboitQuarterDepth      = 0xBF83C4C7u; // "smokeoptimdepthquartertex" (MboitFinalPass == smokequarterdepth)
inline constexpr uint32_t kHashMboitOptimDepth        = 0x7D18FE32u; // "smokeoptimdepthtex" (MboitFinalPass fallback)
inline constexpr uint32_t kHashMboitUpscaleMixed      = 0x24749980u; // "d_upscale_mixed" (MboitFinalPass == forcedmixedresolution)
inline constexpr size_t   kPostSmokeRingSize          = 8u;
inline constexpr uint32_t kMaxEntityIndex            = 32768u;
inline constexpr size_t   kBitsetWords               = kMaxEntityIndex / 64u;
inline constexpr uint32_t kNeutralWhiteRgba          = 0xFFFFFFFFu;

// Verified CS2 1.42.0.1 CSceneView::AddRenderLayer r9 (CBufferString + CUtlStringToken) ABI
// Consumed by scenesystem.dll!0x1210da..0x12113c
struct alignas(8) SceneRenderModeArg {
    uint32_t token         = kRenderModeCsgoForward; // +0x00
    uint32_t pad04         = 0u;                     // +0x04
    uint32_t strLen        = 11u;                    // +0x08
    uint32_t strFlags      = 0xC0000010u;            // +0x0C (bit 30=inline, bit 31=fixed, cap=16)
    char     inlineStr[16] = "CsgoForward";          // +0x10
};
static_assert(offsetof(SceneRenderModeArg, token)     == 0x00, "SceneRenderModeArg token offset");
static_assert(offsetof(SceneRenderModeArg, strLen)    == 0x08, "SceneRenderModeArg strLen offset");
static_assert(offsetof(SceneRenderModeArg, strFlags)  == 0x0C, "SceneRenderModeArg strFlags offset");
static_assert(offsetof(SceneRenderModeArg, inlineStr) == 0x10, "SceneRenderModeArg inlineStr offset");

// Verified CS2 1.42.0.1 per-primitive stencil descriptor consumed by scenesystem.dll!0xeb6f0
// and applied by materialsystem2.dll!0x27880..0x27945 (preserves shader Depth state, overrides Stencil + Ref).
struct alignas(8) ScenePrimitiveStencilDesc {
    uint32_t readBitTags[8]   = {}; // +0x00..+0x1F (0-terminated -> StencilReadMask)
    uint32_t writeBitTags[8]  = {}; // +0x20..+0x3F (0-terminated -> StencilRef, and StencilWriteMask if !bCustomWriteMask)
    uint8_t  frontFailOp      = 0u; // +0x40 (D3D11_STENCIL_OP - 1: 0=KEEP, 1=ZERO, 2=REPLACE)
    uint8_t  frontDepthFailOp = 0u; // +0x41
    uint8_t  frontPassOp      = 0u; // +0x42
    uint8_t  frontFunc        = 7u; // +0x43 (D3D11_COMPARISON - 1: 5=NOT_EQUAL, 7=ALWAYS; bit 3 must be 0)
    uint8_t  backFailOp       = 0u; // +0x44
    uint8_t  backDepthFailOp  = 0u; // +0x45
    uint8_t  backPassOp       = 0u; // +0x46
    uint8_t  backFunc         = 7u; // +0x47
    uint8_t  bCustomWriteMask = 0u; // +0x48 (0 = writeBitTags mask, 1 = customWriteMask)
    uint8_t  customWriteMask  = 0u; // +0x49
    uint8_t  pad4A[6]         = {};
};
static_assert(offsetof(ScenePrimitiveStencilDesc, readBitTags)      == 0x00, "StencilDesc readBitTags offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, writeBitTags)     == 0x20, "StencilDesc writeBitTags offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, frontFailOp)      == 0x40, "StencilDesc frontFailOp offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, frontDepthFailOp) == 0x41, "StencilDesc frontDepthFailOp offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, frontPassOp)      == 0x42, "StencilDesc frontPassOp offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, frontFunc)        == 0x43, "StencilDesc frontFunc offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, backFailOp)       == 0x44, "StencilDesc backFailOp offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, backDepthFailOp)  == 0x45, "StencilDesc backDepthFailOp offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, backPassOp)       == 0x46, "StencilDesc backPassOp offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, backFunc)         == 0x47, "StencilDesc backFunc offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, bCustomWriteMask) == 0x48, "StencilDesc bCustomWriteMask offset");
static_assert(offsetof(ScenePrimitiveStencilDesc, customWriteMask)  == 0x49, "StencilDesc customWriteMask offset");

struct KV3ID_t {
    const char* szName;
    uint64_t    unk0;
    uint64_t    unk1;
};

struct KeyValues3Storage {
    uint64_t m_header;
    uint64_t m_value;
};

struct StrongMaterialHandle {
    void* const* m_pBinding;
};

using FnCreateInterface = void*(__cdecl*)(const char* szName, int* pReturnCode);

using FnSetTypeExKV3 = void*(__fastcall*)(
    KeyValues3Storage* pKV3,
    uint8_t nType,
    uint8_t nSubType
);

using FnDestroyKV3 = void(__fastcall*)(
    KeyValues3Storage* pKV3
);

using FnLoadKV3 = bool(__fastcall*)(
    KeyValues3Storage* pOut,
    void* pOutErrString,
    const char* szKV3Text,
    const KV3ID_t* pFormatId,
    const char* szName,
    uint32_t nFlags
);

using FnCreateMaterial = StrongMaterialHandle*(__fastcall*)(
    void* pMatSys,
    StrongMaterialHandle* pOutHandle,
    const char* szName,
    KeyValues3Storage* pKV3,
    uint32_t nFlags,
    uint8_t bUnk
);

using FnMaterialGetName = const char*(__fastcall*)(void* pMaterial);

using FnDrawArray = void(__fastcall*)(
    void* pAnimatableSceneObjectDesc,
    void* pRenderContext,
    void* pPrimitives,
    int   nCount,
    void* pSceneView,
    void* pSceneLayer,
    void* pPerFrameStats
);

using FnAddLayersToView = void(__fastcall*)(
    void* pPipeline,
    void* pSceneView,
    void* pArg3,
    void* pArg4,
    void* pArg5
);

using FnAddRenderLayer = void*(__fastcall*)(
    void* pSceneView,
    const char* pszName,
    const void* pViewport,
    const void* pRenderMode
);

using FnAddProceduralLayer = void*(__fastcall*)(
    void* pSceneView,
    const char* pszName,
    const void* pViewport,
    void* pProceduralObj,
    uint8_t bFlag
);

using FnAddFullscreenPass = void*(__fastcall*)(
    void* pSceneView,
    const char* pszName,
    const void* pViewport,
    void* pMaterial,
    const void* pRenderTargetsDesc,
    uint8_t bFlag
);

using FnCreateFadeLayer = void*(__fastcall*)(
    float fadeAlpha,
    const void* pFadeMatHandle,
    const void* pViewport
);

using FnSetLayerTexByHandle = void(__fastcall*)(
    void* pSceneLayer,
    uint32_t hash,
    uint64_t hRenderTexture,
    uint32_t arg4,
    uint32_t arg5,
    uint32_t arg6
);
using FnSetTexIdxAttr = void(__fastcall*)(void* pTexIdxMap, uint32_t hash, uint64_t val);
using FnSetTexAttr    = void(__fastcall*)(void* pTexMap, uint32_t hash, const void* pTexEntry16);
using FnAddTexBarrier = void(__fastcall*)(void* pBarrierVec, const void* pBarrier12);
using FnSetIntAttr    = void(__fastcall*)(void* pIntMap, uint32_t hash, uint32_t val);

// Verified CS2 1.42.0.1 scenesystem.dll!0x121850..0x12189b (0x80 bytes copied to layer+0x58..+0xD7)
struct alignas(16) SceneLayerRenderTargetsDesc {
    uint32_t colorCount      = 0u;      // +0x00 -> layer+0x58
    uint32_t pad04           = 0u;      // +0x04
    uint64_t colorTargets[8] = {};      // +0x08..+0x47 -> layer+0x60..+0x9F
    uint8_t  hasDepth        = 1u;      // +0x48 -> layer+0xA0
    uint8_t  pad49[7]        = {};      // +0x49..+0x4F
    uint64_t depthTarget     = ~0ULL;   // +0x50 -> layer+0xA8
    uint64_t extra[5]        = {};      // +0x58..+0x7F
};
static_assert(sizeof(SceneLayerRenderTargetsDesc) == 0x80, "SceneLayerRenderTargetsDesc must be 0x80 bytes");
static_assert(offsetof(SceneLayerRenderTargetsDesc, colorTargets) == 0x08, "colorTargets offset");
static_assert(offsetof(SceneLayerRenderTargetsDesc, hasDepth)     == 0x48, "hasDepth offset");
static_assert(offsetof(SceneLayerRenderTargetsDesc, depthTarget)  == 0x50, "depthTarget offset");

namespace detail {

    inline std::atomic<bool>     g_initialized{false};
    inline std::atomic<bool>     g_shuttingDown{false};
    inline std::atomic<int>      g_inCallbacks{0};
    inline std::atomic<int>      g_activeEnemyBuf{0};
    inline std::atomic<bool>     g_hasAnyEnemies{false};
    inline std::atomic<bool>     g_sessionAuthorized{false};
    inline uint64_t              g_enemyBits[2][kBitsetWords] = {};
    // Double-buffered foreground entity mask (enemy held weapons ONLY вЂ” NEVER teammates!)
    inline std::atomic<int>      g_activeForegroundBuf{0};
    inline uint64_t              g_foregroundBits[2][kBitsetWords] = {};
    // Double-buffered teammate entity mask (used ONLY to suppress CS2 dead/spectator blue glow on teammates!)
    inline std::atomic<int>      g_activeTeammateBuf{0};
    inline std::atomic<bool>     g_hasAnyTeammates{false};
    inline uint64_t              g_teammateBits[2][kBitsetWords] = {};
    // Active planted C4 (solid bright red glow) & dropped C4 (luminous yellow glow) entity indices
    inline std::atomic<uint32_t> g_plantedBombIdx{0u};
    inline std::atomic<uint32_t> g_droppedBombIdx{0u};

    // Permanent static-duration hardware stencil descriptors (safe across worker threads)
    // Pass 1 (Visible / Normal Z-test): ALWAYS pass stencil, REPLACE only private bit B on Z-pass, KEEP on Z-fail.
    inline constexpr ScenePrimitiveStencilDesc kStencilMarkVisible = {
        { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u },
        { kChamsVisStencilTag, 0u, 0u, 0u, 0u, 0u, 0u, 0u },
        0u, 0u, 2u, 7u, // front: fail=KEEP, depthFail=KEEP, pass=REPLACE, func=ALWAYS
        0u, 0u, 2u, 7u, // back : fail=KEEP, depthFail=KEEP, pass=REPLACE, func=ALWAYS
        0u, 0u,         // StencilWriteMask = B (private bit only), StencilRef = B
        {}
    };
    // Pass 2A (Behind Solid Wall / IgnoreZ): pass ONLY where (StencilBuffer & B) != B (i.e. B == 0); strictly read-only.
    inline constexpr ScenePrimitiveStencilDesc kStencilOnlyOccluded = {
        { kChamsVisStencilTag, 0u, 0u, 0u, 0u, 0u, 0u, 0u },
        { kChamsVisStencilTag, 0u, 0u, 0u, 0u, 0u, 0u, 0u },
        0u, 0u, 0u, 5u, // front: all KEEP, func=NOT_EQUAL (D3D11_COMPARISON_NOT_EQUAL=6 -> 5)
        0u, 0u, 0u, 5u, // back : all KEEP, func=NOT_EQUAL
        1u, 0u,         // bCustomWriteMask=1, customWriteMask=0 -> StencilWriteMask=0 (read-only), StencilRef=B
        {}
    };
    // Pass 2B (Wall-Clear / In-Smoke IgnoreZ): pass ONLY where (StencilBuffer & B) == B (i.e. B == 1); strictly read-only.
    // Verified rendersystemdx11.dll!0x3f37e0[2] == 3 == D3D11_COMPARISON_EQUAL.
    inline constexpr ScenePrimitiveStencilDesc kStencilOnlyWallClear = {
        { kChamsVisStencilTag, 0u, 0u, 0u, 0u, 0u, 0u, 0u },
        { kChamsVisStencilTag, 0u, 0u, 0u, 0u, 0u, 0u, 0u },
        0u, 0u, 0u, 2u, // front: all KEEP, func=EQUAL (D3D11_COMPARISON_EQUAL=3 -> 2)
        0u, 0u, 0u, 2u, // back : all KEEP, func=EQUAL
        1u, 0u,         // bCustomWriteMask=1, customWriteMask=0 -> StencilWriteMask=0 (read-only), StencilRef=B
        {}
    };

    // Material factory state cached on Init() for debounced render-thread live color updates
    inline HMODULE               g_hMatSysMod = nullptr;
    inline void*                 g_pMatSys    = nullptr;
    inline FnCreateMaterial      g_fnCreateMaterial = nullptr;
    inline FnLoadKV3             g_fnLoadKV3        = nullptr;
    inline FnSetTypeExKV3        g_fnSetTypeEx      = nullptr;
    inline FnDestroyKV3          g_fnDestroyKV3     = nullptr;

    // Active material pointers (lock-free atomic reads in hkDrawArray)
    //   g_pOccludedMaterial    : bold IgnoreZ material for enemies behind solid walls/cover
    //   g_pSmokeMaterial       : bold IgnoreZ material for fallback non-pipeline smoke path
    //   g_pSmokeZMaterial      : 100% opaque normal Z-tested material (F_DISABLE_Z_BUFFERING=0, FresnelMin=1.0, Opacity=1.0)
    //                            drawn in Layer 1 right after pOccMat and BEFORE WriteSmokeDepth (zero stencil needed!)
    //   g_pVisibleMaterial     : luminous 3D Fresnel material for open-air enemies
    //   g_pBombMaterial        : 100% solid bright crimson red IgnoreZ material for planted C4 ONLY
    //   g_pDroppedBombMaterial : luminous glowing neon-gold yellow IgnoreZ material for dropped C4 ONLY
    //   g_pStencilMaskMaterial : optional legacy fallback marker
    inline std::atomic<void*>    g_pOccludedMaterial{nullptr};
    inline std::atomic<void*>    g_pSmokeMaterial{nullptr};
    inline std::atomic<void*>    g_pSmokeZMaterial{nullptr};
    inline std::atomic<void*>    g_pVisibleMaterial{nullptr};
    inline std::atomic<void*>    g_pBombMaterial{nullptr};
    inline std::atomic<void*>    g_pDroppedBombMaterial{nullptr};
    inline std::atomic<void*>    g_pStencilMaskMaterial{nullptr};
    inline std::atomic<uint32_t> g_localPawnIdx{0u};

    // Ring buffer keeps StrongMaterialHandles alive across live color updates
    inline constexpr size_t      kHandleRingSize = 96u;
    inline StrongMaterialHandle  g_handleRing[kHandleRingSize] = {};
    inline size_t                g_handleRingPos = 0;
    inline uint32_t              g_matVersionSeq = 0;
    inline uint32_t              g_builtColVisible  = 0;
    inline uint32_t              g_builtColOccluded = 0;
    inline uint32_t              g_builtColSmoke    = 0;
    inline int                   g_builtChamsStyle  = -1;
    inline int                   g_builtNightKey    = -1;
    inline ULONGLONG             g_lastRebuildTickMs = 0;

    inline void***                        g_ppSingletonVTable = nullptr;
    inline void**                         g_pOrigVTable = nullptr;
    inline VipShield::SealedShadowVTable  g_drawShadow{};
    inline FnDrawArray                    g_oDrawArray = nullptr;

    // Post-smoke two-layer pipeline hook state (CRenderingPipelineCsgo::AddLayersToView + CSceneView::AddRenderLayer)
    inline HMODULE                        g_hSceneSysMod = nullptr;
    inline std::atomic<int>               g_inPipelineCallbacks{0};
    inline std::atomic<bool>              g_pipelineHookActive{false};
    inline void***                        g_ppPipelineVTable = nullptr;
    inline void**                         g_pOrigPipelineVTable = nullptr;
    inline VipShield::SealedShadowVTable  g_pipelineShadow{};
    inline FnAddLayersToView              g_oAddLayersToView = nullptr;

    // Cached CSceneView shadow VTable (PAGE_READONLY, SipHash-sealed, zero per-frame heap allocations)
    inline std::atomic_flag               g_svVTableLock = ATOMIC_FLAG_INIT;
    inline void**                         g_pSceneViewOrigVTable = nullptr;
    inline VipShield::SealedShadowVTable  g_sceneViewShadow{};
    inline FnAddRenderLayer               g_oAddRenderLayer = nullptr;
    inline FnAddProceduralLayer           g_oAddProceduralLayer = nullptr;
    inline FnAddFullscreenPass            g_oAddFullscreenPass = nullptr;

    // Verified CS2 1.42.0.1 WriteSmokeDepth ABI (client.dll!0x11e04e7..0x11e06ca):
    // Enables CS2's own volumetric smoke depth writer onto MAIN DepthRT on ALL maps (Dust2, Mirage, etc.)
    // without patching client.dll .text, giving 0ms pixel-exact smoke occlusion + bullet/HE holes!
    inline void* const* const*            g_ppWriteSmokeDepthMat  = nullptr; // client.dll global StrongMaterialHandle*
    inline FnSetLayerTexByHandle          g_fnSetLayerTexByHandle = nullptr;
    inline FnSetTexIdxAttr                g_fnSetTexIdxAttr       = nullptr;
    inline FnSetTexAttr                   g_fnSetTexAttr         = nullptr;
    inline FnAddTexBarrier                g_fnAddTexBarrier      = nullptr;
    inline FnSetIntAttr                   g_fnSetIntAttr         = nullptr;
    inline std::atomic<bool>              g_wsdReady{false};

    // Verified CS2 1.42.0.1 native fade_to_black procedural layer ABI (client.dll!0x11e3946..0x11e39aa, 1-match AOB):
    // Renders CS2's own fullscreen fade_to_black.vmat onto ColorRT RIGHT BEFORE Chams layers!
    inline const void*                    g_pFadeToBlackMat      = nullptr;
    inline FnCreateFadeLayer              g_fnCreateFadeLayer    = nullptr;
    inline std::atomic<bool>              g_fadeLayerReady{false};

    // Runtime-resolved RTTI VTables & tracking table for per-enemy/planted-C4 NO_CULL bypass
    struct NoCullTrackEntry {
        uintptr_t objAddr        = 0;
        uint64_t  addedEntryBits = 0;
        uint64_t  addedObjBits   = 0;
    };
    inline void*                 g_pSceneWorldVTable    = nullptr;
    inline void*                 g_pAnimatableObjVTable = nullptr;
    inline std::atomic_flag      g_noCullLock           = ATOMIC_FLAG_INIT;
    inline std::atomic<bool>     g_hasNoCullTracked{false};
    inline constexpr size_t      kMaxNoCullTracked      = 128u;
    inline NoCullTrackEntry      g_noCullTracked[kMaxNoCullTracked] = {};
    inline size_t                g_noCullTrackedCount   = 0u;

    // Per-session randomized neutral layer & material names (zero static "Chams"/"oo_" signatures in RAM)
    inline char                  g_preLayerName[32]     = {};
    inline char                  g_wsdLayerName[32]     = {};
    inline char                  g_occLayerName[32]     = {};
    inline char                  g_visLayerName[32]     = {};
    inline char                  g_nightLayerName[32]   = {};
    inline size_t                g_preLayerNameLen      = 0u;
    inline size_t                g_occLayerNameLen      = 0u;
    inline size_t                g_visLayerNameLen      = 0u;
    inline char                  g_matPrefix[16]        = {};

    inline void InitSessionNames() {
        uint64_t seed = __rdtsc() ^ static_cast<uint64_t>(GetCurrentProcessId()) ^
                        (static_cast<uint64_t>(BUILD_SEED) << 17) ^
                        reinterpret_cast<uintptr_t>(&g_occLayerName);
        seed ^= seed >> 33;
        seed *= 0xff51afd7ed558ccdULL;
        seed ^= seed >> 33;
        uint32_t h1 = static_cast<uint32_t>(seed & 0xFFFFu);
        uint32_t h2 = static_cast<uint32_t>((seed >> 16) & 0xFFFFFFu);

        auto fmtPre = ENCRYPT("PreFwd_%04x0");
        auto fmtWsd = ENCRYPT("PostFwd_%04xD");
        auto fmtOcc = ENCRYPT("PostFwd_%04xA");
        auto fmtVis = ENCRYPT("PostFwd_%04xB");
        auto fmtNgt = ENCRYPT("PostFwd_%04xN");
        auto fmtMat = ENCRYPT("aux_%06x");
        snprintf(g_preLayerName, sizeof(g_preLayerName), (const char*)fmtPre, h1);
        snprintf(g_wsdLayerName, sizeof(g_wsdLayerName), (const char*)fmtWsd, h1);
        snprintf(g_occLayerName, sizeof(g_occLayerName), (const char*)fmtOcc, h1);
        snprintf(g_visLayerName, sizeof(g_visLayerName), (const char*)fmtVis, h1);
        snprintf(g_nightLayerName, sizeof(g_nightLayerName), (const char*)fmtNgt, h1);
        snprintf(g_matPrefix, sizeof(g_matPrefix), (const char*)fmtMat, h2);
        g_preLayerNameLen = std::strlen(g_preLayerName) + 1u;
        g_occLayerNameLen = std::strlen(g_occLayerName) + 1u;
        g_visLayerNameLen = std::strlen(g_visLayerName) + 1u;
    }

    // Lock-free 8-slot ring buffer of recently injected pre-smoke & post-smoke layer triples (CPU/GPU pipelining safe)
    inline std::atomic<uintptr_t> g_postSmokePreLayers[kPostSmokeRingSize] = {};
    inline std::atomic<uintptr_t> g_postSmokeVisLayers[kPostSmokeRingSize] = {};
    inline std::atomic<uintptr_t> g_postSmokeOccLayers[kPostSmokeRingSize] = {};
    inline std::atomic<bool>      g_postSmokeHasDepth[kPostSmokeRingSize]  = {};
    inline std::atomic<uint32_t>  g_postSmokeRingSeq{0u};
    inline std::atomic<ULONGLONG> g_lastPostSmokeTickMs{0ULL};

    inline constexpr SceneRenderModeArg kCsgoForwardModeArg = {};

    inline thread_local void*    tl_activeSceneView      = nullptr;
    inline thread_local void*    tl_pCharsLayer          = nullptr;
    inline thread_local void*    tl_pPreMarkLayer        = nullptr;
    inline thread_local void*    tl_pSmokeMaskDepthLayer = nullptr;
    inline thread_local void*    tl_pMboitLayer          = nullptr;
    inline thread_local bool     tl_insertedPostSmoke    = false;

    struct PipelineCallbackScope {
        PipelineCallbackScope()  { g_inPipelineCallbacks.fetch_add(1, std::memory_order_acq_rel); }
        ~PipelineCallbackScope() { g_inPipelineCallbacks.fetch_sub(1, std::memory_order_acq_rel); }
    };

    // Lock-free 128-slot direct-mapped cache: IMaterial2* -> submesh body-zone tag
    // Allows skipping IgnoreZ Pass 1 on visible head/gloves/defuser submeshes when peeking over cover
    // without any per-frame string or virtual call overhead.
    inline constexpr uint8_t     kSubmeshBody    = 0u;
    inline constexpr uint8_t     kSubmeshHead    = 1u;
    inline constexpr uint8_t     kSubmeshHands   = 2u;
    inline constexpr uint8_t     kSubmeshDefuser = 3u;
    inline constexpr size_t      kMatTagCacheSz  = 128u;
    inline std::atomic<uintptr_t> g_matTagPtrs[kMatTagCacheSz] = {};
    inline std::atomic<uint8_t>   g_matTagVals[kMatTagCacheSz] = {};

    inline bool ContainsCaseInsensitive(const char* haystack, const char* needle) {
        if (!haystack || !needle || !*needle) return false;
        for (const char* h = haystack; *h; ++h) {
            const char* a = h;
            const char* b = needle;
            while (*a && *b) {
                char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a + ('a' - 'A')) : *a;
                char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b + ('a' - 'A')) : *b;
                if (ca != cb) break;
                ++a;
                ++b;
            }
            if (!*b) return true;
        }
        return false;
    }

    inline uint8_t ClassifySubmeshTagFromName(const char* matName) {
        if (!matName || !*matName) return kSubmeshBody;
        if (ContainsCaseInsensitive(matName, "gasmask") ||
            ContainsCaseInsensitive(matName, "head") ||
            ContainsCaseInsensitive(matName, "face") ||
            ContainsCaseInsensitive(matName, "balaclava") ||
            ContainsCaseInsensitive(matName, "mask") ||
            ContainsCaseInsensitive(matName, "helmet") ||
            ContainsCaseInsensitive(matName, "visor") ||
            ContainsCaseInsensitive(matName, "eyeball") ||
            ContainsCaseInsensitive(matName, "glasses") ||
            ContainsCaseInsensitive(matName, "lenses") ||
            ContainsCaseInsensitive(matName, "goggles") ||
            ContainsCaseInsensitive(matName, "neck") ||
            ContainsCaseInsensitive(matName, "hair") ||
            ContainsCaseInsensitive(matName, "beard") ||
            ContainsCaseInsensitive(matName, "_hat") ||
            ContainsCaseInsensitive(matName, "boonie")) {
            return kSubmeshHead;
        }
        if (ContainsCaseInsensitive(matName, "glove") ||
            ContainsCaseInsensitive(matName, "bare_arm") ||
            ContainsCaseInsensitive(matName, "hand") ||
            ContainsCaseInsensitive(matName, "watch")) {
            return kSubmeshHands;
        }
        if (ContainsCaseInsensitive(matName, "defuser") ||
            ContainsCaseInsensitive(matName, "holster") ||
            ContainsCaseInsensitive(matName, "pouch")) {
            return kSubmeshDefuser;
        }
        return kSubmeshBody;
    }

    inline void ClearMaterialTagCache() {
        for (size_t i = 0; i < kMatTagCacheSz; ++i) {
            g_matTagPtrs[i].store(0u, std::memory_order_relaxed);
            g_matTagVals[i].store(kSubmeshBody, std::memory_order_relaxed);
        }
    }

    inline uint32_t PackColorRgba(const float col[4]) {
        auto toByte = [](float v) -> uint32_t {
            if (!std::isfinite(v) || v <= 0.0f) return 0u;
            if (v >= 1.0f) return 255u;
            return static_cast<uint32_t>(v * 255.0f + 0.5f);
        };
        return toByte(col[0]) | (toByte(col[1]) << 8) | (toByte(col[2]) << 16) | (toByte(col[3]) << 24);
    }

    // Locale-independent [0.000 .. 1.000] dot-decimal formatter for KV3 text
    inline void FormatUnitFloatDot(char* out, size_t cap, float v) {
        if (!std::isfinite(v) || v <= 0.0f) {
            snprintf(out, cap, "0.000");
            return;
        }
        if (v >= 1.0f) {
            snprintf(out, cap, "1.000");
            return;
        }
        int milli = static_cast<int>(v * 1000.0f + 0.5f);
        if (milli >= 1000) {
            snprintf(out, cap, "1.000");
        } else {
            snprintf(out, cap, "0.%03d", milli);
        }
    }

    // Locale-independent sRGB -> Linear [0.000 .. 1.000] converter for CS2 HDR shaders
    // Prevents ACES Filmic tonemapper from desaturating vivid colors into pure white under ColorBoost!
    inline void FormatLinearColorDot(char* out, size_t cap, float srgb) {
        if (!std::isfinite(srgb) || srgb <= 0.0f) {
            snprintf(out, cap, "0.000");
            return;
        }
        if (srgb >= 1.0f) {
            snprintf(out, cap, "1.000");
            return;
        }
        FormatUnitFloatDot(out, cap, std::pow(srgb, 2.2f));
    }

    // Locale-independent HDR float formatter (0.00 .. 300.00) for KV3 ColorBoost / SelfIllum
    inline void FormatHdrFloatDot(char* out, size_t cap, float v) {
        if (!std::isfinite(v) || v <= 0.0f) {
            snprintf(out, cap, "0.00");
            return;
        }
        if (v > 300.0f) v = 300.0f;
        int centi = static_cast<int>(v * 100.0f + 0.5f);
        snprintf(out, cap, "%d.%02d", centi / 100, centi % 100);
    }

    inline int ComputeNightBoostKey() { return 0; }
    inline float ComputeNightExposureBoost() { return 1.0f; }
    inline float GetVisibleGlowGain()  { return 3.50f; }
    inline float GetOccludedGlowGain() { return 2.80f; }

    inline void StoreLiveHandle(const StrongMaterialHandle& h) {
        g_handleRing[g_handleRingPos] = h;
        g_handleRingPos = (g_handleRingPos + 1u) % kHandleRingSize;
    }

    struct CallbackScope {
        CallbackScope()  { g_inCallbacks.fetch_add(1, std::memory_order_acq_rel); }
        ~CallbackScope() { g_inCallbacks.fetch_sub(1, std::memory_order_acq_rel); }
    };

    inline bool IsPlausibleUserPtr(uintptr_t addr) {
        return addr >= 0x10000ULL && addr < 0x00007FFFFFFFFFFFULL && ((addr & 0x7ULL) == 0ULL);
    }

    inline bool GetModulePeBounds(HMODULE hMod, uintptr_t& baseOut, size_t& imageSizeOut) {
        baseOut = 0;
        imageSizeOut = 0;
        if (!hMod) return false;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        baseOut = base;
        imageSizeOut = nt->OptionalHeader.SizeOfImage;
        return imageSizeOut >= 0x1000u;
    }

    inline bool IsAddressInSection(HMODULE hMod, uintptr_t addr, DWORD requiredChars, DWORD forbiddenChars) {
        if (!hMod || !addr) return false;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD s = 0; s < nt->FileHeader.NumberOfSections; ++s) {
            DWORD ch = sec[s].Characteristics;
            if ((ch & requiredChars) != requiredChars) continue;
            if ((ch & forbiddenChars) != 0) continue;
            uintptr_t start = base + sec[s].VirtualAddress;
            size_t sz = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (addr >= start && addr < start + sz) return true;
        }
        return false;
    }

    inline void* ResolveExportByName(HMODULE hMod, const char* exportName) {
        if (!hMod || !exportName || !*exportName) return nullptr;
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
            const char* cur = reinterpret_cast<const char*>(base + names[i]);
            if (strcmp(cur, exportName) == 0) {
                uint32_t fnRva = funcs[ords[i]];
                if (fnRva >= dir.VirtualAddress && fnRva < dir.VirtualAddress + dir.Size) {
                    return nullptr; // forwarded export not expected here
                }
                return reinterpret_cast<void*>(base + fnRva);
            }
        }
        return nullptr;
    }

    inline void* FindVTableByRttiName(HMODULE hMod, const char* rttiName) {
        if (!hMod || !rttiName || !*rttiName) return nullptr;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

        const size_t nameLen = std::strlen(rttiName) + 1u;
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        uint32_t tdRva = 0u;

        // 1. Locate TypeDescriptor (name sits at +0x10 inside MSVC x64 RTTI TypeDescriptor)
        for (WORD s = 0; s < nt->FileHeader.NumberOfSections && tdRva == 0u; ++s) {
            DWORD ch = sec[s].Characteristics;
            if ((ch & IMAGE_SCN_MEM_READ) == 0 || (ch & IMAGE_SCN_MEM_DISCARDABLE) != 0) continue;
            if ((ch & IMAGE_SCN_MEM_EXECUTE) != 0) continue;
            size_t sz = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (sz <= nameLen + 0x10u) continue;
            const auto* p = reinterpret_cast<const uint8_t*>(base + sec[s].VirtualAddress);
            for (size_t off = 0x10u; off + nameLen <= sz; ++off) {
                if (p[off] == static_cast<uint8_t>(rttiName[0]) &&
                    std::memcmp(p + off, rttiName, nameLen) == 0) {
                    tdRva = sec[s].VirtualAddress + static_cast<uint32_t>(off - 0x10u);
                    break;
                }
            }
        }
        if (tdRva == 0u) return nullptr;

        // 2. Locate RTTICompleteObjectLocator in .rdata (sig==1, offset==0, pTypeDesc==tdRva, pSelf==colRva)
        uintptr_t colVa = 0u;
        for (WORD s = 0; s < nt->FileHeader.NumberOfSections && colVa == 0u; ++s) {
            DWORD ch = sec[s].Characteristics;
            if ((ch & IMAGE_SCN_MEM_READ) == 0 || (ch & IMAGE_SCN_MEM_EXECUTE) != 0 ||
                (ch & IMAGE_SCN_MEM_WRITE) != 0 || (ch & IMAGE_SCN_MEM_DISCARDABLE) != 0) continue;
            size_t sz = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (sz < 24u) continue;
            const auto* p = reinterpret_cast<const uint8_t*>(base + sec[s].VirtualAddress);
            for (size_t off = 0; off + 24u <= sz; off += 4u) {
                const auto* u = reinterpret_cast<const uint32_t*>(p + off);
                if (u[0] == 1u && u[1] == 0u && u[3] == tdRva &&
                    u[5] == sec[s].VirtualAddress + static_cast<uint32_t>(off)) {
                    colVa = base + sec[s].VirtualAddress + off;
                    break;
                }
            }
        }
        if (colVa == 0u) return nullptr;

        // 3. Locate VTable slot [-1] == colVa in .rdata; VTable starts at +8 and slot[0] must be executable
        for (WORD s = 0; s < nt->FileHeader.NumberOfSections; ++s) {
            DWORD ch = sec[s].Characteristics;
            if ((ch & IMAGE_SCN_MEM_READ) == 0 || (ch & IMAGE_SCN_MEM_EXECUTE) != 0 ||
                (ch & IMAGE_SCN_MEM_WRITE) != 0 || (ch & IMAGE_SCN_MEM_DISCARDABLE) != 0) continue;
            size_t sz = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (sz < 16u) continue;
            const auto* p = reinterpret_cast<const uint8_t*>(base + sec[s].VirtualAddress);
            for (size_t off = 0; off + 16u <= sz; off += 8u) {
                if (*reinterpret_cast<const uintptr_t*>(p + off) == colVa) {
                    uintptr_t firstFn = *reinterpret_cast<const uintptr_t*>(p + off + 8u);
                    if (IsAddressInSection(hMod, firstFn, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
                        return const_cast<uint8_t*>(p + off + 8u);
                    }
                }
            }
        }
        return nullptr;
    }

    inline bool IsPageReadable(uintptr_t addr, size_t len) {
        if (!addr || !len) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(addr), &mbi)) {
            return false;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        DWORD prot = mbi.Protect & 0xFFu;
        if (prot == 0) return false;
        uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        return (addr + len <= regionEnd);
    }

    inline bool QueryReadableRegion(uintptr_t addr, uintptr_t& outRegionEnd, uintptr_t& outNextAddr) {
        outRegionEnd = 0;
        outNextAddr  = (addr + 0x1000ULL) & ~0xFFFULL;
        if (!addr) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!IndirectSyscall::QueryVirtual(reinterpret_cast<HANDLE>(-1), reinterpret_cast<LPCVOID>(addr), &mbi)) {
            return false;
        }
        uintptr_t rEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (rEnd > addr) outNextAddr = rEnd;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        DWORD prot = mbi.Protect & 0xFFu;
        if (prot == 0) return false;
        outRegionEnd = rEnd;
        return (outRegionEnd > addr);
    }

    // Finds the unique VTable in `hMod` .rdata whose slot `[slotIdx] == pMethodFn`
    // Queries VirtualQuery ONCE per memory region (zero per-8-byte syscall stall on large client.dll!)
    inline void** FindVTableForMethod(HMODULE hMod, uintptr_t pMethodFn, size_t slotIdx) {
        if (!hMod || !pMethodFn || slotIdx > 32u) return nullptr;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);

        void** found = nullptr;
        int matchCount = 0;
        const size_t minCheckSlots = (slotIdx + 1u > 4u) ? (slotIdx + 1u) : 4u;
        const size_t checkBytes = minCheckSlots * sizeof(uintptr_t);

        for (WORD s = 0; s < nt->FileHeader.NumberOfSections; ++s) {
            DWORD ch = sec[s].Characteristics;
            if ((ch & IMAGE_SCN_MEM_READ) == 0) continue;
            if ((ch & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_DISCARDABLE)) != 0) continue;

            uintptr_t start = base + sec[s].VirtualAddress;
            size_t sz = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (sz < checkBytes + 16u) continue;
            uintptr_t secEnd = start + sz;

            uintptr_t cur = start + 16u;
            while (cur + checkBytes <= secEnd) {
                uintptr_t regEnd = 0, nextAddr = 0;
                if (!QueryReadableRegion(cur, regEnd, nextAddr)) {
                    cur = (nextAddr > cur) ? ((nextAddr + 7ULL) & ~7ULL) : (cur + 0x1000ULL);
                    continue;
                }
                uintptr_t chunkEnd = (regEnd < secEnd) ? regEnd : secEnd;
                for (uintptr_t a = cur; a + checkBytes <= chunkEnd; a += 8) {
                    const auto* vt = reinterpret_cast<const uintptr_t*>(a);
                    if (vt[slotIdx] != pMethodFn) continue;
                    bool validNeighbors = true;
                    for (size_t k = 0; k < minCheckSlots; ++k) {
                        if (k == slotIdx) continue;
                        if (!IsAddressInSection(hMod, vt[k], IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
                            validNeighbors = false;
                            break;
                        }
                    }
                    if (!validNeighbors) continue;
                    found = reinterpret_cast<void**>(a);
                    matchCount++;
                }
                cur = (chunkEnd > cur) ? ((chunkEnd + 7ULL) & ~7ULL) : (cur + 0x1000ULL);
            }
        }
        return (matchCount == 1) ? found : nullptr;
    }

    // Finds the CAnimatableSceneObjectDesc VTable in scenesystem.dll .rdata whose slot [1] == pDrawArrayFn
    inline void** FindVTableForDrawArray(HMODULE hSceneSys, uintptr_t pDrawArrayFn) {
        return FindVTableForMethod(hSceneSys, pDrawArrayFn, kDrawArrayVTableIdx);
    }

    // Finds the unique static singleton instance in `hMod` .data whose vtable ptr == `pOrigVTable`
    // Queries VirtualQuery ONCE per memory region (< 1ms even across 20MB client.dll .data!)
    inline void*** FindSingletonInstanceForVTable(HMODULE hMod, void** pOrigVTable) {
        if (!hMod || !pOrigVTable) return nullptr;
        uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        uintptr_t targetVt = reinterpret_cast<uintptr_t>(pOrigVTable);

        void*** found = nullptr;
        int matchCount = 0;
        for (WORD s = 0; s < nt->FileHeader.NumberOfSections; ++s) {
            DWORD ch = sec[s].Characteristics;
            if ((ch & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE)) != (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE)) continue;
            if ((ch & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_DISCARDABLE)) != 0) continue;

            uintptr_t start = base + sec[s].VirtualAddress;
            size_t sz = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (sz < 8u) continue;
            uintptr_t secEnd = start + sz;

            uintptr_t cur = start;
            while (cur + 8u <= secEnd) {
                uintptr_t regEnd = 0, nextAddr = 0;
                if (!QueryReadableRegion(cur, regEnd, nextAddr)) {
                    cur = (nextAddr > cur) ? ((nextAddr + 7ULL) & ~7ULL) : (cur + 0x1000ULL);
                    continue;
                }
                uintptr_t chunkEnd = (regEnd < secEnd) ? regEnd : secEnd;
                for (uintptr_t a = cur; a + 8u <= chunkEnd; a += 8) {
                    if (*reinterpret_cast<const uintptr_t*>(a) == targetVt) {
                        found = reinterpret_cast<void***>(a);
                        matchCount++;
                    }
                }
                cur = (chunkEnd > cur) ? ((chunkEnd + 7ULL) & ~7ULL) : (cur + 0x1000ULL);
            }
        }
        return (matchCount == 1) ? found : nullptr;
    }

    inline bool CreateMaterialFromKv3(
        void* pMatSys,
        FnCreateMaterial fnCreateMaterial,
        FnLoadKV3 fnLoadKV3,
        FnSetTypeExKV3 fnSetTypeEx,
        FnDestroyKV3 fnDestroyKV3,
        HMODULE hMatSysMod,
        const KV3ID_t& kv3Id,
        const char* virtName,
        const char* expectedSubstr,
        const char* kv3Text,
        StrongMaterialHandle& outHandle,
        void*& outMat
    ) {
        outHandle.m_pBinding = nullptr;
        outMat = nullptr;

        KeyValues3Storage kv3 = {0ULL, 0ULL};
        fnSetTypeEx(&kv3, 1u, 8u);
        bool loaded = fnLoadKV3(&kv3, nullptr, kv3Text, &kv3Id, "", 0u);
        if (!loaded) {
            fnDestroyKV3(&kv3);
            return false;
        }

        StrongMaterialHandle handle = {nullptr};
        fnCreateMaterial(pMatSys, &handle, virtName, &kv3, 0u, 1u);
        fnDestroyKV3(&kv3);

        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(handle.m_pBinding))) {
            return false;
        }
        void* pMat = *(handle.m_pBinding);
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pMat))) {
            return false;
        }
        void** pMatVt = *reinterpret_cast<void***>(pMat);
        if (!IsAddressInSection(hMatSysMod, reinterpret_cast<uintptr_t>(pMatVt), IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_DISCARDABLE)) {
            return false;
        }
        auto fnGetName = reinterpret_cast<FnMaterialGetName>(pMatVt[0]);
        if (!IsAddressInSection(hMatSysMod, reinterpret_cast<uintptr_t>(fnGetName), IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
            return false;
        }
        const char* createdName = fnGetName(pMat);
        if (!createdName || !strstr(createdName, expectedSubstr)) {
            return false;
        }

        outHandle = handle;
        outMat = pMat;
        return true;
    }

    inline bool TryCreateEffectsIgnoreZ(
        const KV3ID_t& kv3Id,
        const char* sr, const char* sg, const char* sb, const char* sa,
        const char* fresnelExp, const char* fresnelMin, const char* colorBoost,
        const char* tagPrefix, uint32_t ver,
        StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96]  = {};
        char subName[64]   = {};
        char kv3Buf[1536]  = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"csgo_effects.vfx\"\n"
            "    F_DISABLE_Z_BUFFERING = 1\n"
            "    F_DISABLE_Z_PREPASS = 1\n"
            "    F_DO_NOT_CAST_SHADOWS = 1\n"
            "    F_ADDITIVE_BLEND = 0\n"
            "    g_bFogEnabled = 0\n"
            "    g_flColorBoost = %s\n"
            "    g_flFadeDistance = 0.0\n"
            "    g_flFadeFalloff = 0.0\n"
            "    g_flFadeMax = 1.0\n"
            "    g_flFadeMin = 1.0\n"
            "    g_flFresnelExponent = %s\n"
            "    g_flFresnelFalloff = 1.0\n"
            "    g_flFresnelMax = 1.0\n"
            "    g_flFresnelMin = %s\n"
            "    g_flOpacityScale = %s\n"
            "    g_tColor = resource:\"materials/dev/primary_white_color_tga_f7b257f6.vtex\"\n"
            "    g_tMask1 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_tMask2 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_tMask3 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_vColorTint = [%s, %s, %s, 1.0]\n"
            "}\n"
        );
        int written = snprintf(kv3Buf, sizeof(kv3Buf), (const char*)fmt,
                               colorBoost, fresnelExp, fresnelMin, sa, sr, sg, sb);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(kv3Buf)) return false;
        snprintf(subName, sizeof(subName), "%s_fx_%04u", tagPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        return CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                     g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
    }

    inline bool TryCreateComplexIgnoreZ(
        const KV3ID_t& kv3Id,
        const char* sr, const char* sg, const char* sb, const char* sa,
        const char* selfIllumScale, const char* selfIllumBright,
        const char* tagPrefix, uint32_t ver,
        StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96]  = {};
        char subName[64]   = {};
        char kv3Buf[1536]  = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"csgo_complex.vfx\"\n"
            "    F_DISABLE_Z_BUFFERING = 1\n"
            "    F_DISABLE_Z_PREPASS = 1\n"
            "    F_DO_NOT_CAST_SHADOWS = 1\n"
            "    F_TRANSLUCENT = 1\n"
            "    F_SELF_ILLUM = 1\n"
            "    g_bFogEnabled = 0\n"
            "    g_flMetalness = 0.65\n"
            "    g_flModelTintAmount = 1.0\n"
            "    g_flOpacityScale = %s\n"
            "    g_flSelfIllumAlbedoFactor = 1.0\n"
            "    g_flSelfIllumBrightness = %s\n"
            "    g_flSelfIllumScale = %s\n"
            "    g_vColorTint = [%s, %s, %s, 1.0]\n"
            "    g_vSelfIllumTint = [%s, %s, %s, 1.0]\n"
            "    g_tAmbientOcclusion = resource:\"materials/default/default_ao_tga_559f1ac6.vtex\"\n"
            "    g_tColor = resource:\"materials/dev/primary_white_color_tga_f7b257f6.vtex\"\n"
            "    g_tNormal = resource:\"materials/default/default_normal_tga_7be61377.vtex\"\n"
            "    g_tSelfIllumMask = resource:\"materials/default/default_selfillummask_tga_92610a68.vtex\"\n"
            "}\n"
        );
        int written = snprintf(kv3Buf, sizeof(kv3Buf), (const char*)fmt,
                               sa, selfIllumBright, selfIllumScale, sr, sg, sb, sr, sg, sb);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(kv3Buf)) return false;
        snprintf(subName, sizeof(subName), "%s_cx_%04u", tagPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        return CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                     g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
    }

    inline bool TryCreateSolidIgnoreZ(
        const KV3ID_t& kv3Id,
        const char* sr, const char* sg, const char* sb, const char* sa, int blendMode,
        const char* tagPrefix, uint32_t ver,
        StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96] = {};
        char subName[64]  = {};
        char kv3Buf[768]  = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"solidcolor.vfx\"\n"
            "    F_IGNOREZ = 1\n"
            "    F_DISABLE_Z_WRITE = 1\n"
            "    F_DISABLE_STENCIL_WRITE = 1\n"
            "    F_BLEND_MODE = %d\n"
            "    g_vColorTint = [%s, %s, %s, %s]\n"
            "}\n"
        );
        snprintf(kv3Buf, sizeof(kv3Buf), (const char*)fmt, blendMode, sr, sg, sb, sa);
        snprintf(subName, sizeof(subName), "%s_sc_%04u", tagPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        return CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                     g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
    }

    // Unified Behind-Cover Material Builder (matches Screenshot 2 bold opaque style):
    // Identical across ALL obstacles (thick walls, thin wood, crates, doors, glass, smoke).
    //   csgo_effects.vfx (F_DISABLE_Z_BUFFERING=1, ColorBoost=4.50, FresnelMin=0.75, Opacity=1.000)
    //   -> fallback csgo_complex.vfx (opaque 1.000) -> fallback solidcolor.vfx (opaque 1.000)
    inline bool BuildIgnoreZMaterialForColor(const float col[4], int /*style*/, const char* tagPrefix, void*& outMat, float gainOverride = -1.0f) {
        outMat = nullptr;
        if (!g_pMatSys || !g_fnCreateMaterial || !g_fnLoadKV3 || !g_fnSetTypeEx || !g_fnDestroyKV3 || !g_hMatSysMod) {
            return false;
        }

        char sr[16], sg[16], sb[16], boostStr[16];
        FormatLinearColorDot(sr, sizeof(sr), col[0]);
        FormatLinearColorDot(sg, sizeof(sg), col[1]);
        FormatLinearColorDot(sb, sizeof(sb), col[2]);
        float occBoost = (gainOverride > 0.0f) ? gainOverride : (2.60f * ComputeNightExposureBoost());
        if (occBoost > 45.0f) occBoost = 45.0f;
        FormatHdrFloatDot(boostStr, sizeof(boostStr), occBoost);

        auto kv3GenericName = ENCRYPT("generic");
        KV3ID_t kv3Id = { kv3GenericName, 0x469806E97412167CULL, 0xE73790B53EE6F2AFULL };

        uint32_t ver = ++g_matVersionSeq;
        StrongMaterialHandle handle = {nullptr};
        void* pMat = nullptr;

        char siScale[16], siBright[16];
        FormatHdrFloatDot(siScale,  sizeof(siScale),  std::fmin(24.0f, occBoost * 1.10f));
        FormatHdrFloatDot(siBright, sizeof(siBright), std::fmin(6.00f, occBoost * 0.25f));
        if (!TryCreateEffectsIgnoreZ(kv3Id, sr, sg, sb, "1.000", "1.80", "0.75", boostStr, tagPrefix, ver, handle, pMat))
            if (!TryCreateComplexIgnoreZ(kv3Id, sr, sg, sb, "1.000", siScale, siBright, tagPrefix, ver, handle, pMat))
                TryCreateSolidIgnoreZ(kv3Id, sr, sg, sb, "1.000", 0, tagPrefix, ver, handle, pMat);

        if (!pMat) return false;
        StoreLiveHandle(handle);
        outMat = pMat;
        return true;
    }

    // Normal Z-tested csgo_effects.vfx (F_DISABLE_Z_BUFFERING=0, reversed-Z GREATER_EQUAL):
    // Supports both translucent Pearl/Fullbright (additiveBlend=false) and blazing HDR Neon/Halo (additiveBlend=true).
    inline bool TryCreateEffectsVisible(
        const KV3ID_t& kv3Id,
        const char* sr, const char* sg, const char* sb, const char* sa,
        const char* fresnelExp, const char* fresnelMin, const char* colorBoost,
        const char* tagPrefix, uint32_t ver,
        StrongMaterialHandle& outHandle, void*& outMat,
        bool additiveBlend = false
    ) {
        char virtName[96]  = {};
        char subName[64]   = {};
        char kv3Buf[1536]  = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"csgo_effects.vfx\"\n"
            "    F_DISABLE_Z_BUFFERING = 0\n"
            "    F_DISABLE_Z_PREPASS = 1\n"
            "    F_DO_NOT_CAST_SHADOWS = 1\n"
            "    F_ADDITIVE_BLEND = %d\n"
            "    g_bFogEnabled = 0\n"
            "    g_flColorBoost = %s\n"
            "    g_flFadeDistance = 0.0\n"
            "    g_flFadeFalloff = 0.0\n"
            "    g_flFadeMax = 1.0\n"
            "    g_flFadeMin = 1.0\n"
            "    g_flFresnelExponent = %s\n"
            "    g_flFresnelFalloff = 1.0\n"
            "    g_flFresnelMax = 1.0\n"
            "    g_flFresnelMin = %s\n"
            "    g_flOpacityScale = %s\n"
            "    g_tColor = resource:\"materials/dev/primary_white_color_tga_f7b257f6.vtex\"\n"
            "    g_tMask1 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_tMask2 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_tMask3 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_vColorTint = [%s, %s, %s, 1.0]\n"
            "}\n"
        );
        int written = snprintf(kv3Buf, sizeof(kv3Buf), (const char*)fmt,
                               additiveBlend ? 1 : 0, colorBoost, fresnelExp, fresnelMin, sa, sr, sg, sb);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(kv3Buf)) return false;
        snprintf(subName, sizeof(subName), "%s_vfx_%04u", tagPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        return CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                     g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
    }

    // 0-alpha invisible hardware Z-tested stencil marker (solidcolor.vfx, F_IGNOREZ=0, F_BLEND_MODE=1):
    // Marks private stencil bit B=1 on visible teammates, held weapons, and !chams_visible enemies
    // inside ChamsVisMark without touching ColorRT or DepthRT (teammates stay invisible in smoke!).
    inline bool TryCreateStencilMaskSolid(
        const KV3ID_t& kv3Id, uint32_t ver,
        StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96] = {};
        char subName[64]  = {};
        char kv3Buf[768]  = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"solidcolor.vfx\"\n"
            "    F_IGNOREZ = 0\n"
            "    F_DISABLE_Z_WRITE = 1\n"
            "    F_DISABLE_STENCIL_WRITE = 0\n"
            "    F_BLEND_MODE = 1\n"
            "    g_vColorTint = [0.000, 0.000, 0.000, 0.000]\n"
            "}\n"
        );
        int written = snprintf(kv3Buf, sizeof(kv3Buf), "%s", (const char*)fmt);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(kv3Buf)) return false;
        snprintf(subName, sizeof(subName), "%s_m_%04u", g_matPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        bool ok = CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                        g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
        SecureZeroMemory(kv3Buf, sizeof(kv3Buf));
        return ok;
    }

    // Skinned zero-output hardware Z-tested stencil marker (csgo_effects.vfx, D_CS_VERTEX_ANIMATION,
    // F_DISABLE_Z_BUFFERING=0, F_ADDITIVE_BLEND=1, RGB=0, ColorBoost=0, Opacity=1.0):
    //   - Full skeletal animation match with every CS2 agent model (unlike solidcolor.vfx!)
    //   - Alpha=1.0 prevents any alpha-test discard; additive RGB=0 adds exact (0,0,0) -> ColorRT untouched!
    //   - Translucent DepthWrite=0 guarantees materialsystem2.dll emits opcode 0x0e+0x0b so kStencilMarkVisible
    //     preserves DepthEnable=1, DepthWrite=0, DepthFunc=LEQUAL/GEQUAL while writing private stencil bit B=1!
    inline bool TryCreateEffectsStencilMarker(
        const KV3ID_t& kv3Id, uint32_t ver,
        StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96] = {};
        char subName[64]  = {};
        char kv3Buf[1536] = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"csgo_effects.vfx\"\n"
            "    F_DISABLE_Z_BUFFERING = 0\n"
            "    F_DISABLE_Z_PREPASS = 1\n"
            "    F_DO_NOT_CAST_SHADOWS = 1\n"
            "    F_ADDITIVE_BLEND = 1\n"
            "    g_bFogEnabled = 0\n"
            "    g_flColorBoost = 0.00\n"
            "    g_flFadeDistance = 0.0\n"
            "    g_flFadeFalloff = 0.0\n"
            "    g_flFadeMax = 1.0\n"
            "    g_flFadeMin = 1.0\n"
            "    g_flFresnelExponent = 1.00\n"
            "    g_flFresnelFalloff = 1.0\n"
            "    g_flFresnelMax = 1.0\n"
            "    g_flFresnelMin = 1.00\n"
            "    g_flOpacityScale = 1.000\n"
            "    g_tColor = resource:\"materials/dev/primary_white_color_tga_f7b257f6.vtex\"\n"
            "    g_tMask1 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_tMask2 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_tMask3 = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "    g_vColorTint = [0.000, 0.000, 0.000, 1.0]\n"
            "}\n"
        );
        int written = snprintf(kv3Buf, sizeof(kv3Buf), "%s", (const char*)fmt);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(kv3Buf)) return false;
        snprintf(subName, sizeof(subName), "%s_mk_%04u", g_matPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        bool ok = CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                        g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
        SecureZeroMemory(kv3Buf, sizeof(kv3Buf));
        return ok;
    }

    inline bool BuildStencilMaskMaterial(void*& outMat) {
        outMat = nullptr;
        if (!g_pMatSys || !g_fnCreateMaterial || !g_fnLoadKV3 || !g_fnSetTypeEx || !g_fnDestroyKV3 || !g_hMatSysMod) {
            return false;
        }
        auto kv3GenericName = ENCRYPT("generic");
        KV3ID_t kv3Id = { kv3GenericName, 0x469806E97412167CULL, 0xE73790B53EE6F2AFULL };
        uint32_t ver = ++g_matVersionSeq;
        StrongMaterialHandle handle = {nullptr};
        void* pMat = nullptr;
        if (!TryCreateEffectsStencilMarker(kv3Id, ver, handle, pMat)) {
            TryCreateStencilMaskSolid(kv3Id, ver, handle, pMat);
        }
        if (!pMat) return false;
        StoreLiveHandle(handle);
        outMat = pMat;
        return true;
    }

    inline bool TryCreateVisibleComplexVip(
        const KV3ID_t& kv3Id, const char* sr, const char* sg, const char* sb,
        const char* metalness, const char* selfIllumScale, const char* selfIllumBright, bool anisoGloss,
        uint32_t ver, StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96] = {};
        char subName[64]  = {};
        char kv3Buf[1536] = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"csgo_complex.vfx\"\n"
            "    F_DISABLE_Z_BUFFERING = 0\n"
            "    F_DISABLE_Z_PREPASS = 1\n"
            "    F_DO_NOT_CAST_SHADOWS = 1\n"
            "    F_TRANSLUCENT = 0\n"
            "    F_SELF_ILLUM = 1\n"
            "    F_ANISOTROPIC_GLOSS = %d\n"
            "    g_bFogEnabled = 0\n"
            "    g_flMetalness = %s\n"
            "    g_flReflectance = 1.0\n"
            "    g_flModelTintAmount = 1.0\n"
            "    g_flSelfIllumAlbedoFactor = 1.0\n"
            "    g_flSelfIllumBrightness = %s\n"
            "    g_flSelfIllumScale = %s\n"
            "    g_vColorTint = [%s, %s, %s, 1.0]\n"
            "    g_vSelfIllumTint = [%s, %s, %s, 1.0]\n"
            "    g_tAmbientOcclusion = resource:\"materials/default/default_ao_tga_559f1ac6.vtex\"\n"
            "    g_tColor = resource:\"materials/dev/primary_white_color_tga_f7b257f6.vtex\"\n"
            "    g_tNormal = resource:\"materials/default/default_normal_tga_7be61377.vtex\"\n"
            "    g_tSelfIllumMask = resource:\"materials/default/default_selfillummask_tga_92610a68.vtex\"\n"
            "}\n"
        );
        int written = snprintf(kv3Buf, sizeof(kv3Buf), (const char*)fmt,
                               anisoGloss ? 1 : 0, metalness, selfIllumBright, selfIllumScale,
                               sr, sg, sb, sr, sg, sb);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(kv3Buf)) return false;
        snprintf(subName, sizeof(subName), "%s_cx_%04u", g_matPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        bool ok = CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                        g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
        SecureZeroMemory(kv3Buf, sizeof(kv3Buf));
        return ok;
    }

    inline bool TryCreateVisibleCharacterPearl(
        const KV3ID_t& kv3Id, const char* sr, const char* sg, const char* sb,
        uint32_t ver, StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96] = {};
        char subName[64]  = {};
        char kv3Buf[1536] = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"csgo_character.vfx\"\n"
            "    F_DISABLE_Z_BUFFERING = 0\n"
            "    F_DISABLE_Z_PREPASS = 1\n"
            "    F_DO_NOT_CAST_SHADOWS = 1\n"
            "    F_IRIDESCENCE = 1\n"
            "    F_ANISOTROPIC_GLOSS = 1\n"
            "    g_bFogEnabled = 0\n"
            "    g_flModelTintAmount = 1.0\n"
            "    g_flIridescentStrength = 0.90\n"
            "    g_flIridescentFresnelStrength = 1.40\n"
            "    g_flIridescentHueShift = 0.15\n"
            "    g_flSheenScale = 0.70\n"
            "    g_vColorTint = [%s, %s, %s, 1.0]\n"
            "    g_tAmbientOcclusion = resource:\"materials/default/default_ao_tga_559f1ac6.vtex\"\n"
            "    g_tColor = resource:\"materials/dev/primary_white_color_tga_f7b257f6.vtex\"\n"
            "    g_tNormal = resource:\"materials/default/default_normal_tga_7be61377.vtex\"\n"
            "    g_tIridescentThickness_Mask = resource:\"materials/default/default_mask_tga_344101f8.vtex\"\n"
            "}\n"
        );
        int written = snprintf(kv3Buf, sizeof(kv3Buf), (const char*)fmt, sr, sg, sb);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(kv3Buf)) return false;
        snprintf(subName, sizeof(subName), "%s_ch_%04u", g_matPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        bool ok = CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                        g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
        SecureZeroMemory(kv3Buf, sizeof(kv3Buf));
        return ok;
    }

    inline bool TryCreateVisibleSimple(
        const KV3ID_t& kv3Id, const char* sr, const char* sg, const char* sb,
        const char* metalness,
        uint32_t ver, StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96] = {};
        char subName[64]  = {};
        char kv3Buf[1024] = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"csgo_simple.vfx\"\n"
            "    F_DISABLE_Z_BUFFERING = 0\n"
            "    F_DISABLE_Z_PREPASS = 1\n"
            "    F_DO_NOT_CAST_SHADOWS = 1\n"
            "    g_bFogEnabled = 0\n"
            "    g_flMetalness = %s\n"
            "    g_flModelTintAmount = 1.0\n"
            "    g_vColorTint = [%s, %s, %s, 1.0]\n"
            "    g_tAmbientOcclusion = resource:\"materials/default/default_ao_tga_559f1ac6.vtex\"\n"
            "    g_tColor = resource:\"materials/dev/primary_white_color_tga_f7b257f6.vtex\"\n"
            "    g_tNormal = resource:\"materials/default/default_normal_tga_7be61377.vtex\"\n"
            "}\n"
        );
        snprintf(kv3Buf, sizeof(kv3Buf), (const char*)fmt, metalness, sr, sg, sb);
        snprintf(subName, sizeof(subName), "%s_sp_%04u", g_matPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        bool ok = CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                        g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
        SecureZeroMemory(kv3Buf, sizeof(kv3Buf));
        return ok;
    }

    inline bool TryCreateVisibleSolidFallback(
        const KV3ID_t& kv3Id, const char* sr, const char* sg, const char* sb,
        uint32_t ver, StrongMaterialHandle& outHandle, void*& outMat
    ) {
        char virtName[96] = {};
        char subName[64]  = {};
        char kv3Buf[768]  = {};
        auto fmt = ENCRYPT(
            "<!-- kv3 encoding:text:version{e21c7f3c-8a33-41c5-9977-a76d3a32aa0d} "
            "format:generic:version{7412167c-06e9-4698-aff2-e63eb59037e7} -->\n"
            "{\n"
            "    shader = \"solidcolor.vfx\"\n"
            "    F_IGNOREZ = 0\n"
            "    F_DISABLE_Z_WRITE = 0\n"
            "    F_DISABLE_STENCIL_WRITE = 0\n"
            "    F_BLEND_MODE = 0\n"
            "    g_vColorTint = [%s, %s, %s, 1.0]\n"
            "}\n"
        );
        snprintf(kv3Buf, sizeof(kv3Buf), (const char*)fmt, sr, sg, sb);
        snprintf(subName, sizeof(subName), "%s_sc_%04u", g_matPrefix, ver);
        snprintf(virtName, sizeof(virtName), "materials/dev/%s.vmat", subName);
        bool ok = CreateMaterialFromKv3(g_pMatSys, g_fnCreateMaterial, g_fnLoadKV3, g_fnSetTypeEx, g_fnDestroyKV3,
                                        g_hMatSysMod, kv3Id, virtName, subName, kv3Buf, outHandle, outMat);
        SecureZeroMemory(kv3Buf, sizeof(kv3Buf));
        return ok;
    }

    // Visible Open-View Material Builder (normal Z-test, F_DISABLE_Z_BUFFERING=0) with true linear color + Night Mode HDR boost:
    //   style 0 (Rim Halo)       : Razor-sharp luminous additive edge outline over real model (user favorite!)
    //   style 1 (Glass Hologram) : Sleek 52% translucent colored crystal glass shell
    //   style 2 (Electric Aura)  : Vibrant full-body additive neon energy shield
    //   style 3 (Liquid Chrome)  : Glossy 3D metallic/latex specular finish with self-illum
    //   style 4 (Flat Neon)      : Crisp 100% solid zero-shadow matte esports fullbright
    inline bool BuildVisibleMaterialForColor(const float col[4], int style, void*& outMat) {
        outMat = nullptr;
        if (!g_pMatSys || !g_fnCreateMaterial || !g_fnLoadKV3 || !g_fnSetTypeEx || !g_fnDestroyKV3 || !g_hMatSysMod) {
            return false;
        }

        char sr[16], sg[16], sb[16], boostStr[16];
        FormatLinearColorDot(sr, sizeof(sr), col[0]);
        FormatLinearColorDot(sg, sizeof(sg), col[1]);
        FormatLinearColorDot(sb, sizeof(sb), col[2]);

        const float nightBoost = ComputeNightExposureBoost();
        const float glowGain   = GetVisibleGlowGain();

        auto kv3GenericName = ENCRYPT("generic");
        KV3ID_t kv3Id = { kv3GenericName, 0x469806E97412167CULL, 0xE73790B53EE6F2AFULL };

        uint32_t ver = ++g_matVersionSeq;
        StrongMaterialHandle handle = {nullptr};
        void* pMat = nullptr;

        if (style == 0) {
            // 0: Rim Halo (Pure Luminous Edge Shine scaled by user's Glow Shine slider)
            float b = std::fmin(45.0f, glowGain * 1.00f * nightBoost);
            FormatHdrFloatDot(boostStr, sizeof(boostStr), b);
            if (!TryCreateEffectsVisible(kv3Id, sr, sg, sb, "1.000", "3.10", "0.04", boostStr, g_matPrefix, ver, handle, pMat, true))
                if (!TryCreateEffectsVisible(kv3Id, sr, sg, sb, "0.850", "3.00", "0.10", boostStr, g_matPrefix, ver, handle, pMat, false))
                    TryCreateVisibleSolidFallback(kv3Id, sr, sg, sb, ver, handle, pMat);
        } else if (style == 1) {
            // 1: Glass Hologram (Translucent 54% Crystal Glass Shell)
            float b = std::fmin(35.0f, glowGain * 0.60f * nightBoost);
            FormatHdrFloatDot(boostStr, sizeof(boostStr), b);
            if (!TryCreateEffectsVisible(kv3Id, sr, sg, sb, "0.540", "1.80", "0.28", boostStr, g_matPrefix, ver, handle, pMat, false))
                if (!TryCreateVisibleCharacterPearl(kv3Id, sr, sg, sb, ver, handle, pMat))
                    TryCreateVisibleSolidFallback(kv3Id, sr, sg, sb, ver, handle, pMat);
        } else if (style == 2) {
            // 2: Electric Aura (Full-Body Additive Neon Energy Field)
            float b = std::fmin(40.0f, glowGain * 0.75f * nightBoost);
            FormatHdrFloatDot(boostStr, sizeof(boostStr), b);
            if (!TryCreateEffectsVisible(kv3Id, sr, sg, sb, "0.880", "1.40", "0.38", boostStr, g_matPrefix, ver, handle, pMat, true))
                if (!TryCreateEffectsVisible(kv3Id, sr, sg, sb, "0.880", "1.40", "0.40", boostStr, g_matPrefix, ver, handle, pMat, false))
                    TryCreateVisibleSolidFallback(kv3Id, sr, sg, sb, ver, handle, pMat);
        } else if (style == 3) {
            // 3: Liquid Chrome (Glossy 3D Metallic/Latex Specular + Self-Illum)
            char siScale[16], siBright[16];
            FormatHdrFloatDot(siScale,  sizeof(siScale),  std::fmin(14.0f, glowGain * 0.32f * nightBoost));
            FormatHdrFloatDot(siBright, sizeof(siBright), std::fmin(3.50f, glowGain * 0.08f * nightBoost));
            float b = std::fmin(35.0f, glowGain * 0.60f * nightBoost);
            FormatHdrFloatDot(boostStr, sizeof(boostStr), b);
            if (!TryCreateVisibleComplexVip(kv3Id, sr, sg, sb, "0.90", siScale, siBright, true, ver, handle, pMat))
                if (!TryCreateVisibleCharacterPearl(kv3Id, sr, sg, sb, ver, handle, pMat))
                    if (!TryCreateEffectsVisible(kv3Id, sr, sg, sb, "0.850", "2.40", "0.35", boostStr, g_matPrefix, ver, handle, pMat, false))
                        TryCreateVisibleSolidFallback(kv3Id, sr, sg, sb, ver, handle, pMat);
        } else {
            // 4: Independent Luminous VIP Neon (controlled directly by Glow -> Visible Shine 1.00..15.00)
            char siScale[16], siBright[16];
            FormatHdrFloatDot(boostStr, sizeof(boostStr), glowGain);
            FormatHdrFloatDot(siScale,  sizeof(siScale),  std::fmin(24.0f, glowGain * 1.10f));
            FormatHdrFloatDot(siBright, sizeof(siBright), std::fmin(6.00f, glowGain * 0.25f));
            if (!TryCreateEffectsVisible(kv3Id, sr, sg, sb, "1.000", "1.65", "0.86", boostStr, g_matPrefix, ver, handle, pMat, false))
                if (!TryCreateVisibleComplexVip(kv3Id, sr, sg, sb, "0.20", siScale, siBright, false, ver, handle, pMat))
                    TryCreateVisibleSolidFallback(kv3Id, sr, sg, sb, ver, handle, pMat);
        }

        if (!pMat) return false;
        StoreLiveHandle(handle);
        outMat = pMat;
        return true;
    }

    // 100% opaque normal Z-tested smoke material (F_DISABLE_Z_BUFFERING=0, Opacity=1.000, FresnelMin=1.00):
    // Drawn in Layer 1 BEFORE WriteSmokeDepth, immediately after IgnoreZ pOccMat.
    // Behind-wall pixels FAIL Z-test (stay col_occluded); wall-clear pixels PASS Z-test and 100% overwrite
    // with col_smoke (zero red bleed!), then WriteSmokeDepth + Layer 2 overwrites open-air pixels with col_visible!
    // Builds the 6 fade-step Astral Gold materials for the 3D ascending kill ghost

    inline bool BuildSmokeZTestedMaterialForColor(const float col[4], const char* tagPrefix, void*& outMat) {
        outMat = nullptr;
        if (!g_pMatSys || !g_fnCreateMaterial || !g_fnLoadKV3 || !g_fnSetTypeEx || !g_fnDestroyKV3 || !g_hMatSysMod) {
            return false;
        }

        char sr[16], sg[16], sb[16], boostStr[16];
        FormatLinearColorDot(sr, sizeof(sr), col[0]);
        FormatLinearColorDot(sg, sizeof(sg), col[1]);
        FormatLinearColorDot(sb, sizeof(sb), col[2]);
        float smkBoost = std::fmin(14.0f, 2.60f * ComputeNightExposureBoost());
        FormatHdrFloatDot(boostStr, sizeof(boostStr), smkBoost);

        auto kv3GenericName = ENCRYPT("generic");
        KV3ID_t kv3Id = { kv3GenericName, 0x469806E97412167CULL, 0xE73790B53EE6F2AFULL };

        uint32_t ver = ++g_matVersionSeq;
        StrongMaterialHandle handle = {nullptr};
        void* pMat = nullptr;

        if (!TryCreateEffectsVisible(kv3Id, sr, sg, sb, "1.000", "1.80", "1.00", boostStr, tagPrefix, ver, handle, pMat, false))
            if (!TryCreateVisibleComplexVip(kv3Id, sr, sg, sb, "0.45", "0.60", "0.15", false, ver, handle, pMat))
                if (!TryCreateVisibleSimple(kv3Id, sr, sg, sb, "0.45", ver, handle, pMat))
                    TryCreateVisibleSolidFallback(kv3Id, sr, sg, sb, ver, handle, pMat);

        if (!pMat) return false;
        StoreLiveHandle(handle);
        outMat = pMat;
        return true;
    }

    inline bool CreateChamsMaterials(HMODULE hMatSysMod, HMODULE hTier0Mod) {
        uintptr_t matBase = 0;
        size_t matSize = 0;
        if (!GetModulePeBounds(hMatSysMod, matBase, matSize)) return false;

        auto createIfaceStr = ENCRYPT("CreateInterface");
        auto fnCreateInterface = reinterpret_cast<FnCreateInterface>(ResolveExportByName(hMatSysMod, createIfaceStr));
        if (!fnCreateInterface) return false;

        auto ifaceName = ENCRYPT("VMaterialSystem2_001");
        void* pMatSys = fnCreateInterface(ifaceName, nullptr);
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pMatSys))) return false;

        void** pMatSysVt = *reinterpret_cast<void***>(pMatSys);
        if (!IsAddressInSection(hMatSysMod, reinterpret_cast<uintptr_t>(pMatSysVt), IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_DISCARDABLE)) {
            return false;
        }
        auto fnCreateMaterial = reinterpret_cast<FnCreateMaterial>(pMatSysVt[kCreateMaterialVTableIdx]);
        if (!IsAddressInSection(hMatSysMod, reinterpret_cast<uintptr_t>(fnCreateMaterial), IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
            return false;
        }

        auto loadKv3Sym = ENCRYPT("?LoadKV3@@YA_NPEAVKeyValues3@@PEAVCUtlString@@PEBDAEBUKV3ID_t@@2I@Z");
        auto fnLoadKV3 = reinterpret_cast<FnLoadKV3>(ResolveExportByName(hTier0Mod, loadKv3Sym));
        if (!fnLoadKV3) return false;

        auto matModName = ENCRYPT("materialsystem2.dll");
        auto setTypePat = ENCRYPT("40 53 48 83 EC 30 80 FA 06 0F B6 C2 41 B9 16 00 00 00 48 8B D9 44 0F 45 C8 48 8B 01 45 0F B6 D1");
        uintptr_t pSetTypeEx = PatternScanner::FindPattern(matModName, setTypePat);
        if (!pSetTypeEx) return false;

        // Locate KeyValues3::~KeyValues3 (33 D2 E9 ?? ?? ?? ??) immediately following SetTypeEx (+0xB0 on 1.42.0.1)
        uintptr_t pDestroyKV3 = 0;
        for (size_t off = 0x98; off <= 0xE0; ++off) {
            const auto* bytes = reinterpret_cast<const uint8_t*>(pSetTypeEx + off);
            if (bytes[0] == 0x33 && bytes[1] == 0xD2 && bytes[2] == 0xE9 && bytes[7] == 0xCC) {
                int32_t rel = *reinterpret_cast<const int32_t*>(bytes + 3);
                uintptr_t jmpTarget = (pSetTypeEx + off + 7) + rel;
                if (IsAddressInSection(hMatSysMod, jmpTarget, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
                    pDestroyKV3 = pSetTypeEx + off;
                    if (rel > 0x1000) {
                        break;
                    }
                    pDestroyKV3 = 0;
                }
            }
        }
        if (!pDestroyKV3) return false;

        g_hMatSysMod       = hMatSysMod;
        g_pMatSys          = pMatSys;
        g_fnCreateMaterial = fnCreateMaterial;
        g_fnLoadKV3        = fnLoadKV3;
        g_fnSetTypeEx      = reinterpret_cast<FnSetTypeExKV3>(pSetTypeEx);
        g_fnDestroyKV3     = reinterpret_cast<FnDestroyKV3>(pDestroyKV3);

        void* pOccMat         = nullptr;
        void* pSmokeMat       = nullptr;
        void* pSmokeZMat      = nullptr;
        void* pVisMat         = nullptr;
        void* pBombMat        = nullptr;
        void* pDroppedBombMat = nullptr;
        void* pStencilMaskMat = nullptr;

        int initStyle = g_Config.visuals.chams_style;
        if (initStyle < 0 || initStyle > 4) initStyle = 4;

        if (!BuildIgnoreZMaterialForColor(g_Config.visuals.col_occluded, initStyle, g_matPrefix, pOccMat, GetOccludedGlowGain())) return false;
        if (!BuildVisibleMaterialForColor(g_Config.visuals.col_visible, initStyle, pVisMat)) return false;
        if (!BuildIgnoreZMaterialForColor(g_Config.visuals.col_smoke, initStyle, g_matPrefix, pSmokeMat)) {
            pSmokeMat = pOccMat;
        }
        BuildSmokeZTestedMaterialForColor(g_Config.visuals.col_smoke, g_matPrefix, pSmokeZMat);

        // Planted C4: 100% solid bright crimson red glow (FresnelMin=1.00, ColorBoost=4.80, IgnoreZ)
        {
            auto kv3GenericName = ENCRYPT("generic");
            KV3ID_t kv3Id = { kv3GenericName, 0x469806E97412167CULL, 0xE73790B53EE6F2AFULL };
            StrongMaterialHandle hPlanted = {nullptr};
            uint32_t verPlanted = ++g_matVersionSeq;
            if (TryCreateEffectsIgnoreZ(kv3Id, "1.000", "0.030", "0.030", "1.000", "1.60", "1.00", "4.80",
                                        g_matPrefix, verPlanted, hPlanted, pBombMat) && pBombMat) {
                StoreLiveHandle(hPlanted);
            } else {
                const float kBombSolidRed[4] = { 1.00f, 0.03f, 0.03f, 1.00f };
                if (!BuildIgnoreZMaterialForColor(kBombSolidRed, 0, g_matPrefix, pBombMat)) {
                    pBombMat = pOccMat;
                }
            }
            // Dropped C4: luminous glowing neon-gold yellow (Fresnel rim glow + ColorBoost=4.80, IgnoreZ)
            StrongMaterialHandle hDropped = {nullptr};
            uint32_t verDropped = ++g_matVersionSeq;
            if (TryCreateEffectsIgnoreZ(kv3Id, "1.000", "0.860", "0.040", "1.000", "2.20", "0.65", "4.80",
                                        g_matPrefix, verDropped, hDropped, pDroppedBombMat) && pDroppedBombMat) {
                StoreLiveHandle(hDropped);
            } else {
                const float kBombGlowYellow[4] = { 1.00f, 0.86f, 0.04f, 1.00f };
                if (!BuildIgnoreZMaterialForColor(kBombGlowYellow, 0, g_matPrefix, pDroppedBombMat)) {
                    pDroppedBombMat = pOccMat;
                }
            }
        }
        BuildStencilMaskMaterial(pStencilMaskMat); // optional fallback if solidcolor unavailable

        g_pOccludedMaterial.store(pOccMat, std::memory_order_release);
        g_pSmokeMaterial.store(pSmokeMat, std::memory_order_release);
        g_pSmokeZMaterial.store(pSmokeZMat, std::memory_order_release);
        g_pVisibleMaterial.store(pVisMat, std::memory_order_release);
        g_pBombMaterial.store(pBombMat, std::memory_order_release);
        g_pDroppedBombMaterial.store(pDroppedBombMat, std::memory_order_release);
        g_pStencilMaskMaterial.store(pStencilMaskMat, std::memory_order_release);
        g_builtColOccluded = PackColorRgba(g_Config.visuals.col_occluded);
        g_builtColSmoke    = PackColorRgba(g_Config.visuals.col_smoke);
        g_builtColVisible  = PackColorRgba(g_Config.visuals.col_visible);
        g_builtChamsStyle  = initStyle;
        g_builtNightKey    = ComputeNightBoostKey();
        g_lastRebuildTickMs = GetTickCount64();
        return true;
    }

    // Strict CsgoForward opaque whitelist: rejects Depth, ShadowDepth, Forward (player_visibility_data_color_rt),
    // Decals, OpaqueRefract, Subsurface, ToolsWireframe, FirstpersonLegsPrepass, ProjectionDepth, Translucent & GlowSolidRT
    inline bool IsMainForwardOpaqueLayer(const void* pSceneLayer) {
        uintptr_t layerAddr = reinterpret_cast<uintptr_t>(pSceneLayer);
        if (!IsPlausibleUserPtr(layerAddr)) return false;

        const auto* base = static_cast<const uint8_t*>(pSceneLayer);
        uint32_t renderMode = *reinterpret_cast<const uint32_t*>(base + kSceneLayerRenderModeOff);
        uint64_t layerFlags = *reinterpret_cast<const uint64_t*>(base + kSceneLayerFlagsOff);

        if (renderMode != kRenderModeCsgoForward) return false;
        if ((layerFlags & kSceneLayerFlagTransluc) != 0ULL) return false;
        if ((layerFlags & kSceneLayerFlagGlowSolid) != 0ULL) return false;
        return true;
    }

    inline bool IsGlowSolidLayer(const void* pSceneLayer) {
        uintptr_t layerAddr = reinterpret_cast<uintptr_t>(pSceneLayer);
        if (!IsPlausibleUserPtr(layerAddr)) return false;
        const auto* base = static_cast<const uint8_t*>(pSceneLayer);
        uint64_t layerFlags = *reinterpret_cast<const uint64_t*>(base + kSceneLayerFlagsOff);
        return (layerFlags & kSceneLayerFlagGlowSolid) != 0ULL;
    }

    inline bool IsEnemyEntityIndexFast(uint32_t entIdx) {
        if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
        int buf = g_activeEnemyBuf.load(std::memory_order_acquire);
        return ((g_enemyBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
    }

    inline bool IsForegroundEntityIndexFast(uint32_t entIdx) {
        if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
        int buf = g_activeForegroundBuf.load(std::memory_order_acquire);
        return ((g_foregroundBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
    }

    inline bool IsTeammateEntityIndexFast(uint32_t entIdx) {
        if (entIdx == 0u || entIdx >= kMaxEntityIndex) return false;
        int buf = g_activeTeammateBuf.load(std::memory_order_acquire);
        return ((g_teammateBits[buf][entIdx >> 6] >> (entIdx & 63u)) & 1ULL) != 0ULL;
    }

    // Layer classification for hkDrawArray:
    //   0 = kLayerRoleOther        : Depth/Shadow/Translucent/Decals/Glow/Particles -> untouched
    //   1 = kLayerRoleMainForward  : Pre-smoke CsgoForward opaque (Characters Forward / Dynamic Opaque)
    //   2 = kLayerRolePostSmokeVis : Injected post-smoke Layer 2 вЂ” Normal Z-test native restore + Open-Air pVisMat
    //   3 = kLayerRolePostSmokeOcc : Injected post-smoke Layer 1 вЂ” Stencil-split IgnoreZ (B==0 pOccMat, B==1 pSmokeMat) + Planted C4
    //   4 = kLayerRolePreSmokeMark : Injected pre-smoke Layer 0 (right after StencilClear, before WriteSmokeDepth) вЂ” marks B=1 on wall-clear enemy pixels
    inline constexpr uint8_t kLayerRoleOther        = 0u;
    inline constexpr uint8_t kLayerRoleMainForward  = 1u;
    inline constexpr uint8_t kLayerRolePostSmokeVis = 2u;
    inline constexpr uint8_t kLayerRolePostSmokeOcc = 3u;
    inline constexpr uint8_t kLayerRolePreSmokeMark = 4u;

    inline void ClearPostSmokeLayerRing() {
        for (size_t i = 0; i < kPostSmokeRingSize; ++i) {
            g_postSmokePreLayers[i].store(0u, std::memory_order_release);
            g_postSmokeVisLayers[i].store(0u, std::memory_order_release);
            g_postSmokeOccLayers[i].store(0u, std::memory_order_release);
            g_postSmokeHasDepth[i].store(false, std::memory_order_release);
        }
        g_lastPostSmokeTickMs.store(0ULL, std::memory_order_release);
    }

    inline void PublishPostSmokeLayerTriple(void* pPreLayer, void* pVisLayer, void* pOccLayer, bool hasSmokeDepth) {
        uint32_t seq  = g_postSmokeRingSeq.fetch_add(1u, std::memory_order_acq_rel);
        size_t   slot = static_cast<size_t>(seq) & (kPostSmokeRingSize - 1u);
        g_postSmokePreLayers[slot].store(reinterpret_cast<uintptr_t>(pPreLayer), std::memory_order_release);
        g_postSmokeVisLayers[slot].store(reinterpret_cast<uintptr_t>(pVisLayer), std::memory_order_release);
        g_postSmokeOccLayers[slot].store(reinterpret_cast<uintptr_t>(pOccLayer), std::memory_order_release);
        g_postSmokeHasDepth[slot].store(hasSmokeDepth, std::memory_order_release);
        g_lastPostSmokeTickMs.store(GetTickCount64(), std::memory_order_release);
    }

    inline bool IsPostSmokePipelineActive() {
        if (!g_pipelineHookActive.load(std::memory_order_acquire)) return false;
        ULONGLONG lastMs = g_lastPostSmokeTickMs.load(std::memory_order_acquire);
        if (lastMs == 0ULL) return false;
        ULONGLONG nowMs = GetTickCount64();
        return (nowMs >= lastMs) && ((nowMs - lastMs) < 500ULL);
    }

    inline uint8_t IdentifyLayerRole(const void* pSceneLayer, size_t* outSlot = nullptr) {
        if (outSlot) *outSlot = kPostSmokeRingSize;
        if (!IsMainForwardOpaqueLayer(pSceneLayer)) return kLayerRoleOther;
        uintptr_t layerAddr = reinterpret_cast<uintptr_t>(pSceneLayer);
        const auto* base = static_cast<const uint8_t*>(pSceneLayer);

        for (size_t i = 0; i < kPostSmokeRingSize; ++i) {
            if (g_postSmokePreLayers[i].load(std::memory_order_acquire) == layerAddr && g_preLayerNameLen > 0u) {
                if (std::memcmp(base + kSceneLayerNameOff, g_preLayerName, g_preLayerNameLen) == 0) {
                    if (outSlot) *outSlot = i;
                    return kLayerRolePreSmokeMark;
                }
            }
            if (g_postSmokeVisLayers[i].load(std::memory_order_acquire) == layerAddr && g_visLayerNameLen > 0u) {
                if (std::memcmp(base + kSceneLayerNameOff, g_visLayerName, g_visLayerNameLen) == 0) {
                    if (outSlot) *outSlot = i;
                    return kLayerRolePostSmokeVis;
                }
            }
            if (g_postSmokeOccLayers[i].load(std::memory_order_acquire) == layerAddr && g_occLayerNameLen > 0u) {
                if (std::memcmp(base + kSceneLayerNameOff, g_occLayerName, g_occLayerNameLen) == 0) {
                    if (outSlot) *outSlot = i;
                    return kLayerRolePostSmokeOcc;
                }
            }
        }
        return kLayerRoleMainForward;
    }

    inline bool IsPostSmokeTriggerLayerName(const char* pszName) {
        if (!pszName || !*pszName) return false;
        // Trigger right after MboitFinalPass + WriteSmokeDepth + OverlaySmoke, BEFORE ViewModelForward.
        // GameOverlay Particles is 100% unconditional (covers free-cam/spectator when ViewModel is skipped).
        auto sVmDepth = ENCRYPT("ViewModel Depth Prepass");
        if (std::strcmp(pszName, (const char*)sVmDepth) == 0) return true;
        auto sVmFwd = ENCRYPT("ViewModelForward");
        if (std::strcmp(pszName, (const char*)sVmFwd) == 0) return true;
        auto sVmOvl = ENCRYPT("ViewModelForwardOverlap");
        if (std::strcmp(pszName, (const char*)sVmOvl) == 0) return true;
        auto sOverlayPart = ENCRYPT("GameOverlay Particles");
        if (std::strcmp(pszName, (const char*)sOverlayPart) == 0) return true;
        auto sGlowSolid = ENCRYPT("Glows: Render Objects Solid Color");
        if (std::strcmp(pszName, (const char*)sGlowSolid) == 0) return true;
        return false;
    }

    inline bool IsValidCharsTemplateLayer(const void* pCharsLayer) {
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pCharsLayer))) return false;
        const auto* src = static_cast<const uint8_t*>(pCharsLayer);
        if (*reinterpret_cast<const uint32_t*>(src + kSceneLayerRenderModeOff) != kRenderModeCsgoForward) return false;
        if (*reinterpret_cast<const uint32_t*>(src + kSceneLayerColorCountOff) == 0u) return false;
        if (*reinterpret_cast<const uint64_t*>(src + kSceneLayerColorTargetOff) == 0ULL) return false;
        if (*(src + kSceneLayerHasDepthOff) == 0u) return false;
        if (*reinterpret_cast<const uint64_t*>(src + kSceneLayerDepthTargetOff) == 0ULL) return false;
        return true;
    }

    // Configures a newly created CSceneLayer (from CSceneView::AddRenderLayer) to share Characters Forward's
    // exact ColorRT, DepthRT, CRenderAttributes parent chain, and CHARACTERS-only object filter mask without
    // clearing color/depth/stencil or setting layer-owned stencil (+0x6C8 = 0).
    // Verified destructor-safe against scenesystem.dll!0x0c7790 (~CSceneLayer never frees parent pointers).
    inline void ConfigurePostSmokeLayer(void* pDstLayer, const void* pCharsLayer, bool stripOccCull = false, uint32_t clearFlags = 0u) {
        auto* dst       = static_cast<uint8_t*>(pDstLayer);
        const auto* src = static_cast<const uint8_t*>(pCharsLayer);

        uint64_t srcFlags = *reinterpret_cast<const uint64_t*>(src + kSceneLayerFlagsOff);
        uint64_t clearMask = kSceneLayerFlagClearMask | (stripOccCull ? kSceneLayerFlagOccCullMask : 0ULL);
        *reinterpret_cast<uint64_t*>(dst + kSceneLayerFlagsOff) =
            (srcFlags & ~clearMask) | kSceneLayerFlagForwardBase;
        *reinterpret_cast<uint32_t*>(dst + kSceneLayerClearFlagsOff)  = clearFlags;
        *reinterpret_cast<uint32_t*>(dst + kSceneLayerColorCountOff)  =
            *reinterpret_cast<const uint32_t*>(src + kSceneLayerColorCountOff);
        *reinterpret_cast<uint64_t*>(dst + kSceneLayerColorTargetOff) =
            *reinterpret_cast<const uint64_t*>(src + kSceneLayerColorTargetOff);
        *(dst + kSceneLayerHasDepthOff) = *(src + kSceneLayerHasDepthOff);
        *reinterpret_cast<uint64_t*>(dst + kSceneLayerDepthTargetOff) =
            *reinterpret_cast<const uint64_t*>(src + kSceneLayerDepthTargetOff);

        // Link CRenderAttributes (+0xE0) non-owning parent chain to Characters Forward's attributes
        // Exact sub-block offsets verified from scenesystem.dll!0x12047f..0x120520:
        //   +0x180 -> +0x000, +0x1E0 -> +0x0B0, +0x250 -> +0x110, +0x300 -> +0x180,
        //   +0x360 -> +0x230, +0x3E0 -> +0x290, +0x420 -> +0x310, +0x450 -> +0x350, +0x460 -> +0x000
        uintptr_t pCharsAttrs = reinterpret_cast<uintptr_t>(src + kSceneLayerRenderAttrsOff);
        *reinterpret_cast<uintptr_t*>(dst + 0x180) = pCharsAttrs + 0x000u;
        *reinterpret_cast<uintptr_t*>(dst + 0x1E0) = pCharsAttrs + 0x0B0u;
        *reinterpret_cast<uintptr_t*>(dst + 0x250) = pCharsAttrs + 0x110u;
        *reinterpret_cast<uintptr_t*>(dst + 0x300) = pCharsAttrs + 0x180u;
        *reinterpret_cast<uintptr_t*>(dst + 0x360) = pCharsAttrs + 0x230u;
        *reinterpret_cast<uintptr_t*>(dst + 0x3E0) = pCharsAttrs + 0x290u;
        *reinterpret_cast<uintptr_t*>(dst + 0x420) = pCharsAttrs + 0x310u;
        *reinterpret_cast<uintptr_t*>(dst + 0x450) = pCharsAttrs + 0x350u;
        *reinterpret_cast<uintptr_t*>(dst + 0x460) = pCharsAttrs;

        // Copy CHARACTERS-only object include/exclude filter masks (+0x480..+0x4AF)
        std::memcpy(dst + kSceneLayerObjFilterOff, src + kSceneLayerObjFilterOff, kSceneLayerObjFilterBytes);

        // Disable layer-owned stencil so per-primitive kStencilMarkVisible / kStencilOnlyOccluded control stencil cleanly
        *(dst + kSceneLayerHasStencilOff) = 0u;

        // Mirror bit 0 of +0x2088 (CSceneLayer::VTable[3] RVA 0x0C7280)
        *(dst + kSceneLayerExtra2088Off) |= static_cast<uint8_t>(*(src + kSceneLayerExtra2088Off) & 1u);
    }

    // Pure read-only CRenderAttributes lookup helpers (verified client.dll!0x16a530, 0x18a220, 0xe5f1d0)
    inline bool LookupLayerIntAttr(const void* pSceneLayer, uint32_t hash, uint32_t& outVal) {
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pSceneLayer))) return false;
        const auto* map = static_cast<const uint8_t*>(pSceneLayer) + kSceneLayerIntAttrsOff;
        const auto* keys = reinterpret_cast<const uint32_t*>(map);
        const auto* vals = reinterpret_cast<const uint32_t*>(map + 0x30u);
        for (size_t i = 0; i < 12u; ++i) {
            if (keys[i] == hash) {
                outVal = vals[i];
                return true;
            }
        }
        uintptr_t nodeAddr = *reinterpret_cast<const uintptr_t*>(map + 0x68u);
        for (int hops = 0; hops < 8 && IsPlausibleUserPtr(nodeAddr); ++hops) {
            const auto* node = reinterpret_cast<const uint8_t*>(nodeAddr);
            const auto* nKeys = reinterpret_cast<const uint32_t*>(node + 0x10u);
            const auto* nVals = reinterpret_cast<const uint32_t*>(node + 0x40u);
            for (size_t i = 0; i < 12u; ++i) {
                if (nKeys[i] == hash) {
                    outVal = nVals[i];
                    return true;
                }
            }
            nodeAddr = *reinterpret_cast<const uintptr_t*>(node);
        }
        return false;
    }

    struct alignas(16) LayerTexAttrEntry {
        void*    pTexture = nullptr;
        uint32_t pad08    = 0xFFFFFFFFu;
        uint32_t pad0C    = 0u;
    };
    static_assert(sizeof(LayerTexAttrEntry) == 16, "LayerTexAttrEntry must be 16 bytes");

    inline bool LookupLayerTexAttr(const void* pSceneLayer, uint32_t hash, LayerTexAttrEntry& outEntry) {
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pSceneLayer))) return false;
        const auto* map = static_cast<const uint8_t*>(pSceneLayer) + kSceneLayerTexAttrsOff;
        const auto* keys = reinterpret_cast<const uint32_t*>(map);
        const auto* vals = reinterpret_cast<const LayerTexAttrEntry*>(map + 0x20u);
        for (size_t i = 0; i < 8u; ++i) {
            if (keys[i] == hash) {
                outEntry = vals[i];
                return IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(outEntry.pTexture));
            }
        }
        uintptr_t nodeAddr = *reinterpret_cast<const uintptr_t*>(map + 0xA8u);
        for (int hops = 0; hops < 8 && IsPlausibleUserPtr(nodeAddr); ++hops) {
            const auto* node = reinterpret_cast<const uint8_t*>(nodeAddr);
            const auto* nKeys = reinterpret_cast<const uint32_t*>(node + 0x10u);
            const auto* nVals = reinterpret_cast<const LayerTexAttrEntry*>(node + 0x30u);
            for (size_t i = 0; i < 8u; ++i) {
                if (nKeys[i] == hash) {
                    outEntry = nVals[i];
                    return IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(outEntry.pTexture));
                }
            }
            nodeAddr = *reinterpret_cast<const uintptr_t*>(node);
        }
        return false;
    }

    inline bool LookupLayerTexIdxAttr(const void* pSceneLayer, uint32_t hash, uint64_t& outVal) {
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pSceneLayer))) return false;
        const auto* map = static_cast<const uint8_t*>(pSceneLayer) + kSceneLayerTexIdxAttrsOff;
        const auto* keys = reinterpret_cast<const uint32_t*>(map);
        const auto* vals = reinterpret_cast<const uint64_t*>(map + 0x40u);
        for (size_t i = 0; i < 16u; ++i) {
            if (keys[i] == hash) {
                outVal = vals[i];
                return true;
            }
        }
        uintptr_t nodeAddr = *reinterpret_cast<const uintptr_t*>(map + 0xC8u);
        for (int hops = 0; hops < 8 && IsPlausibleUserPtr(nodeAddr); ++hops) {
            const auto* node = reinterpret_cast<const uint8_t*>(nodeAddr);
            const auto* nKeys = reinterpret_cast<const uint32_t*>(node + 0x10u);
            const auto* nVals = reinterpret_cast<const uint64_t*>(node + 0x50u);
            for (size_t i = 0; i < 16u; ++i) {
                if (nKeys[i] == hash) {
                    outVal = nVals[i];
                    return true;
                }
            }
            nodeAddr = *reinterpret_cast<const uintptr_t*>(node);
        }
        return false;
    }

    inline bool CopySmokeTexAttr(void* pDstLayer, uint32_t dstHash, const void* pSrcLayer, uint32_t srcHash) {
        LayerTexAttrEntry texEntry{};
        uint64_t idxVal = 0ULL;
        if (!LookupLayerTexAttr(pSrcLayer, srcHash, texEntry)) return false;
        if (!LookupLayerTexIdxAttr(pSrcLayer, srcHash, idxVal)) return false;

        auto* dst = static_cast<uint8_t*>(pDstLayer);
        g_fnSetTexIdxAttr(dst + kSceneLayerTexIdxAttrsOff, dstHash, idxVal);
        g_fnSetTexAttr(dst + kSceneLayerTexAttrsOff, dstHash, &texEntry);

        struct alignas(8) TexBarrierEntry {
            void*    pTexture = nullptr;
            uint32_t state    = 0u;
            uint32_t pad0C    = 0u;
        } barrier{ texEntry.pTexture, 0u, 0u };
        g_fnAddTexBarrier(dst + kSceneLayerTexBarriersOff, &barrier);
        return true;
    }

    // Runs CS2's own materials/dev/write_smoke_depth_water_reflection.vmat into MAIN DepthRT
    // whenever MboitFinalPass ran on this frame (ALL maps: Dust2, Mirage, Inferno, Ancient, etc.).
    // Verified: ColorWrite=0, DepthEnable=1, DepthWrite=1, StencilEnable=0 -> leaves ColorRT and
    // Layer 0's private hardware stencil bit B 100% untouched while writing exact volumetric smoke
    // front-surface depth (including bullet holes & HE blast holes) into MAIN DepthRT!
    inline bool TryInjectWriteSmokeDepthLayer(
        void* pSceneView,
        const void* pCharsLayer,
        const void* pMboitLayer,
        const void* pSmokeMaskDepthLayer
    ) {
        if (!g_wsdReady.load(std::memory_order_acquire) || !g_oAddFullscreenPass) return false;
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pMboitLayer))) return false;
        if (!g_ppWriteSmokeDepthMat || !g_fnSetLayerTexByHandle || !g_fnSetTexIdxAttr ||
            !g_fnSetTexAttr || !g_fnAddTexBarrier || !g_fnSetIntAttr) {
            return false;
        }

        const void* const* pMatHandle = *g_ppWriteSmokeDepthMat;
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pMatHandle))) return false;
        void* pWsdMat = const_cast<void*>(*pMatHandle);
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pWsdMat))) return false;

        // Pre-validate unconditional live smoke textures on MboitFinalPass BEFORE adding any layer
        LayerTexAttrEntry tmpTex{};
        uint64_t tmpIdx = 0ULL;
        const bool hasSceneDepth = LookupLayerTexAttr(pMboitLayer, kHashMboitHiResDepth, tmpTex) &&
                                   LookupLayerTexIdxAttr(pMboitLayer, kHashMboitHiResDepth, tmpIdx);
        const bool hasZeroth     = LookupLayerTexAttr(pMboitLayer, kHashZerothMoment, tmpTex) &&
                                   LookupLayerTexIdxAttr(pMboitLayer, kHashZerothMoment, tmpIdx);
        const bool hasMoments    = LookupLayerTexAttr(pMboitLayer, kHashSmokeMoments, tmpTex) &&
                                   LookupLayerTexIdxAttr(pMboitLayer, kHashSmokeMoments, tmpIdx);
        const bool hasHalf       = LookupLayerTexAttr(pMboitLayer, kHashMboitHalfDepth, tmpTex) &&
                                   LookupLayerTexIdxAttr(pMboitLayer, kHashMboitHalfDepth, tmpIdx);
        const bool hasQuarter    = LookupLayerTexAttr(pMboitLayer, kHashMboitQuarterDepth, tmpTex) &&
                                   LookupLayerTexIdxAttr(pMboitLayer, kHashMboitQuarterDepth, tmpIdx);
        const bool hasOptim      = LookupLayerTexAttr(pMboitLayer, kHashMboitOptimDepth, tmpTex) &&
                                   LookupLayerTexIdxAttr(pMboitLayer, kHashMboitOptimDepth, tmpIdx);
        if (!hasZeroth || !hasMoments || (!hasHalf && !hasQuarter)) {
            return false;
        }

        const auto* chars = static_cast<const uint8_t*>(pCharsLayer);
        const uint64_t mainDepthTarget = *reinterpret_cast<const uint64_t*>(chars + kSceneLayerDepthTargetOff);
        SceneLayerRenderTargetsDesc rtDesc{};
        rtDesc.colorCount      = 0u;
        rtDesc.colorTargets[0] = ~0ULL;
        rtDesc.hasDepth        = 1u;
        rtDesc.depthTarget     = mainDepthTarget;

        const void* pCharsViewport = chars + kSceneLayerViewportOff;
        void* pWsdLayer = g_oAddFullscreenPass(pSceneView, g_wsdLayerName, pCharsViewport, pWsdMat, &rtDesc, 0u);
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pWsdLayer))) {
            return false;
        }

        if (hasSceneDepth) {
            CopySmokeTexAttr(pWsdLayer, kHashSceneDepth, pMboitLayer, kHashMboitHiResDepth);
        } else if (IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pSmokeMaskDepthLayer))) {
            uint64_t hSceneDepthCopy = *reinterpret_cast<const uint64_t*>(
                static_cast<const uint8_t*>(pSmokeMaskDepthLayer) + kSceneLayerDepthTargetOff);
            if (hSceneDepthCopy != 0ULL && hSceneDepthCopy != ~0ULL && hSceneDepthCopy != mainDepthTarget) {
                g_fnSetLayerTexByHandle(pWsdLayer, kHashSceneDepth, hSceneDepthCopy, 0u, 1u, 0u);
            }
        }
        CopySmokeTexAttr(pWsdLayer, kHashZerothMoment, pMboitLayer, kHashZerothMoment);
        CopySmokeTexAttr(pWsdLayer, kHashSmokeMoments, pMboitLayer, kHashSmokeMoments);

        if (hasHalf) {
            CopySmokeTexAttr(pWsdLayer, kHashSmokeHalfDepth, pMboitLayer, kHashMboitHalfDepth);
        } else if (hasOptim) {
            CopySmokeTexAttr(pWsdLayer, kHashSmokeHalfDepth, pMboitLayer, kHashMboitOptimDepth);
        } else {
            CopySmokeTexAttr(pWsdLayer, kHashSmokeHalfDepth, pMboitLayer, kHashMboitQuarterDepth);
        }

        if (hasQuarter) {
            CopySmokeTexAttr(pWsdLayer, kHashSmokeQuarterDepth, pMboitLayer, kHashMboitQuarterDepth);
        } else if (hasOptim) {
            CopySmokeTexAttr(pWsdLayer, kHashSmokeQuarterDepth, pMboitLayer, kHashMboitOptimDepth);
        } else {
            CopySmokeTexAttr(pWsdLayer, kHashSmokeQuarterDepth, pMboitLayer, kHashMboitHalfDepth);
        }

        uint32_t mixedFlag = 0u;
        LookupLayerIntAttr(pMboitLayer, kHashMboitUpscaleMixed, mixedFlag);
        g_fnSetIntAttr(static_cast<uint8_t*>(pWsdLayer) + kSceneLayerIntAttrsOff, kHashForcedMixedRes, mixedFlag ? 1u : 0u);
        return true;
    }

    inline void* __fastcall hkAddProceduralLayer(
        void* pSceneView,
        const char* pszName,
        const void* pViewport,
        void* pProceduralObj,
        uint8_t bFlag
    ) {
        FnAddProceduralLayer orig = g_oAddProceduralLayer;
        if (!orig) return nullptr;

        void* pResult = orig(pSceneView, pszName, pViewport, pProceduralObj, bFlag);

        // Capture SmokeMaskCopyDepth (hSceneDepth fallback) and primary full-res MboitFinalPass
        if (pSceneView == tl_activeSceneView && !tl_insertedPostSmoke &&
            pszName && IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pResult))) {
            if (tl_pSmokeMaskDepthLayer == nullptr) {
                auto sMaskCopy = ENCRYPT("SmokeMaskCopyDepth");
                if (std::strcmp(pszName, (const char*)sMaskCopy) == 0) {
                    tl_pSmokeMaskDepthLayer = pResult;
                }
            }
            if (tl_pMboitLayer == nullptr) {
                auto sMboitFinal = ENCRYPT("MboitFinalPass");
                if (std::strcmp(pszName, (const char*)sMboitFinal) == 0) {
                    tl_pMboitLayer = pResult;
                }
            }
        }
        return pResult;
    }

    inline void* __fastcall hkAddRenderLayer(
        void* pSceneView,
        const char* pszName,
        const void* pViewport,
        const void* pRenderMode
    ) {
        FnAddRenderLayer orig = g_oAddRenderLayer;
        if (!orig) return nullptr;

        // Zero-stencil 4-pass post-smoke sequence (AFTER MboitFinalPass & OverlaySmoke, BEFORE ViewModel):
        //   Pass 1A  (pOccLayer, BEFORE pSmokeLayer & WriteSmokeDepth):
        //     - ALL IgnoreZ pOccMat (col_occluded) batches finish completely across every character submesh
        //     - IgnoreZ pBombMat (100% solid red) on planted C4 ONLY
        //   Pass 1B  (pSmokeLayer, AFTER pOccLayer & BEFORE WriteSmokeDepth, ONLY when smoke active):
        //     - Normal Z-tested 100% opaque pSmokeZMat (col_smoke) against PRE-WriteSmokeDepth MAIN DepthRT
        //       on BOTH enemy body + all attached weapons/gear -> because ALL IgnoreZ batches finished in
        //       Pass 1A, later submesh batches (body behind belt/holster/lenses/weapon) can NEVER overwrite
        //       earlier front submeshes with IgnoreZ red! Behind-wall FAILS Z-test (stays col_occluded);
        //       wall-clear PASSES Z-test (100% uniform solid col_smoke, zero red bleed!).
        //   Pass 1.5 (WriteSmokeDepth, ONLY when smoke active):
        //     - Writes volumetric smoke front-surface depth into MAIN DepthRT (ColorWrite = 0)
        //   Pass 2   (pVisLayer, AFTER WriteSmokeDepth):
        //     - Normal Z-test against POST-WriteSmokeDepth MAIN DepthRT -> open-air pixels PASS Z-test ->
        //       native restore + pVisMat (col_visible)! Smoke pixels keep col_smoke; wall pixels keep col_occluded!
        if (pSceneView == tl_activeSceneView && pszName &&
            !tl_insertedPostSmoke && tl_pCharsLayer != nullptr &&
            IsPostSmokeTriggerLayerName(pszName)) {
            tl_insertedPostSmoke = true;
            if (IsValidCharsTemplateLayer(tl_pCharsLayer)) {
                const auto* chars = static_cast<const uint8_t*>(tl_pCharsLayer);
                const void* pCharsViewport = chars + kSceneLayerViewportOff;

                // Layer 0 (Native CS2 fade_to_black.vmat World Brightness Dim Pass, BEFORE Chams):
                // Darkens ONLY the surrounding world in ColorRT without touching DepthRT or camera Exposure!
                if (g_Config.visuals.night_mode &&
                    g_Config.visuals.world_brightness < 0.995f &&
                    g_fadeLayerReady.load(std::memory_order_acquire) &&
                    g_fnCreateFadeLayer != nullptr &&
                    g_pFadeToBlackMat != nullptr &&
                    g_oAddProceduralLayer != nullptr) {
                    float b = g_Config.visuals.world_brightness;
                    if (b < 0.05f) b = 0.05f;
                    float fadeAlpha = 1.0f - b;
                    if (fadeAlpha > 0.93f) fadeAlpha = 0.93f;
                    void* pFadeObj = g_fnCreateFadeLayer(fadeAlpha, g_pFadeToBlackMat, pCharsViewport);
                    if (IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pFadeObj))) {
                        void* pFadeLayer = g_oAddProceduralLayer(pSceneView, g_nightLayerName, pCharsViewport, pFadeObj, 1u);
                        if (IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pFadeLayer))) {
                            auto* fl = static_cast<uint8_t*>(pFadeLayer);
                            *reinterpret_cast<uint64_t*>(fl + kSceneLayerFlagsOff)       |= 0x804ULL;
                            *reinterpret_cast<uint32_t*>(fl + kSceneLayerClearFlagsOff)   = 0u;
                            *reinterpret_cast<uint32_t*>(fl + kSceneLayerColorCountOff)   = 1u;
                            *reinterpret_cast<uint64_t*>(fl + kSceneLayerColorTargetOff)  =
                                *reinterpret_cast<const uint64_t*>(chars + kSceneLayerColorTargetOff);
                            *reinterpret_cast<uint8_t*> (fl + kSceneLayerHasDepthOff)     = 0u;
                            *reinterpret_cast<uint64_t*>(fl + kSceneLayerDepthTargetOff)  = ~0ULL;
                        }
                    }
                }

                // Layer 1A: ALL IgnoreZ pOccMat + pBombMat batches run AFTER world dim pass
                void* pOccLayer   = orig(pSceneView, g_occLayerName, pCharsViewport, &kCsgoForwardModeArg);
                void* pSmokeLayer = nullptr;
                bool  hasSmokeDepth = false;
                if (IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pOccLayer))) {
                    ConfigurePostSmokeLayer(pOccLayer, tl_pCharsLayer, true, 0u);
                    if (tl_pMboitLayer != nullptr &&
                        g_Config.visuals.wallhack &&
                        g_Config.visuals.chams_smoke &&
                        Wallbang::HasLiveSmokeInWorld() &&
                        g_pSmokeZMaterial.load(std::memory_order_acquire) != nullptr) {
                        // Layer 1B: Dedicated normal Z-tested smoke layer BEFORE WriteSmokeDepth!
                        // Separate CSceneLayer guarantees ALL IgnoreZ batches finished in Layer 1A first.
                        pSmokeLayer = orig(pSceneView, g_preLayerName, pCharsViewport, &kCsgoForwardModeArg);
                        if (IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pSmokeLayer))) {
                            ConfigurePostSmokeLayer(pSmokeLayer, tl_pCharsLayer, true, 0u);
                        } else {
                            pSmokeLayer = nullptr;
                        }
                        hasSmokeDepth = TryInjectWriteSmokeDepthLayer(
                            pSceneView, tl_pCharsLayer, tl_pMboitLayer, tl_pSmokeMaskDepthLayer);
                    }
                    void* pVisLayer = orig(pSceneView, g_visLayerName, pCharsViewport, &kCsgoForwardModeArg);
                    if (IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pVisLayer))) {
                        ConfigurePostSmokeLayer(pVisLayer, tl_pCharsLayer, false, 0u);
                        PublishPostSmokeLayerTriple(pSmokeLayer, pVisLayer, pOccLayer, hasSmokeDepth);
                    }
                }
            }
        }

        void* pResult = orig(pSceneView, pszName, pViewport, pRenderMode);

        if (pSceneView == tl_activeSceneView && pszName && pResult && tl_pCharsLayer == nullptr) {
            auto sCharsFwd = ENCRYPT("Characters Forward");
            if (std::strcmp(pszName, (const char*)sCharsFwd) == 0) {
                tl_pCharsLayer = pResult;
            }
        }
        return pResult;
    }

    inline bool EnsureSceneViewShadowVTable(void* pSceneView) {
        if (!g_hSceneSysMod || !IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pSceneView))) return false;
        void** pCurVt = *reinterpret_cast<void***>(pSceneView);
        if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pCurVt))) return false;

        if (g_sceneViewShadow.IsValid()) {
            return (pCurVt == g_pSceneViewOrigVTable);
        }

        while (g_svVTableLock.test_and_set(std::memory_order_acquire)) {}

        bool ok = false;
        if (g_sceneViewShadow.IsValid()) {
            ok = (pCurVt == g_pSceneViewOrigVTable);
        } else if (IsAddressInSection(g_hSceneSysMod, reinterpret_cast<uintptr_t>(pCurVt),
                                      IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_DISCARDABLE)) {
            // Dynamically count valid executable slots up to 512 (CSceneView has 112 slots on CS2 1.42.0.1)
            size_t slotCount = 0;
            while (slotCount < 512u &&
                   IsAddressInSection(g_hSceneSysMod, reinterpret_cast<uintptr_t>(pCurVt[slotCount]),
                                      IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
                ++slotCount;
            }
            if (slotCount > kAddFullscreenPassVTableIdx && slotCount >= 32u) {
                if (g_sceneViewShadow.Create(pCurVt, slotCount,
                                             kAddRenderLayerVTableIdx, reinterpret_cast<void*>(&hkAddRenderLayer),
                                             kAddProceduralLayerVTableIdx, reinterpret_cast<void*>(&hkAddProceduralLayer))) {
                    g_oAddRenderLayer      = reinterpret_cast<FnAddRenderLayer>(pCurVt[kAddRenderLayerVTableIdx]);
                    g_oAddProceduralLayer  = reinterpret_cast<FnAddProceduralLayer>(pCurVt[kAddProceduralLayerVTableIdx]);
                    g_oAddFullscreenPass   = reinterpret_cast<FnAddFullscreenPass>(pCurVt[kAddFullscreenPassVTableIdx]);
                    g_pSceneViewOrigVTable = pCurVt;
                    ok = true;
                }
            }
        }

        g_svVTableLock.clear(std::memory_order_release);
        return ok;
    }

    inline void RestoreAllTrackedNoCull() {
        if (!g_hasNoCullTracked.load(std::memory_order_acquire)) return;
        while (g_noCullLock.test_and_set(std::memory_order_acquire)) {}
        for (size_t i = 0; i < g_noCullTrackedCount; ++i) {
            const NoCullTrackEntry& rec = g_noCullTracked[i];
            uintptr_t objAddr = rec.objAddr;
            if (!IsPlausibleUserPtr(objAddr) || !IsPageReadable(objAddr, kSceneObjectOwnerOffset + 4u)) continue;
            if (g_pAnimatableObjVTable && *reinterpret_cast<void* const*>(objAddr) != g_pAnimatableObjVTable) continue;
            if (rec.addedObjBits != 0ULL) {
                auto* pObjType = reinterpret_cast<uint64_t*>(objAddr + kSceneObjTypeFlagsOff);
                *pObjType &= ~rec.addedObjBits;
            }
            if (rec.addedEntryBits != 0ULL) {
                uintptr_t entryAddr = *reinterpret_cast<const uintptr_t*>(objAddr + kSceneObjBoundsPtrOff);
                if (!IsPlausibleUserPtr(entryAddr) || !IsPageReadable(entryAddr, kBoundsEntryStride)) continue;
                if (*reinterpret_cast<const uintptr_t*>(entryAddr + kBoundsEntryObjectOff) != objAddr) continue;
                auto* pFlags = reinterpret_cast<uint64_t*>(entryAddr + kBoundsEntryFlagsOff);
                *pFlags &= ~rec.addedEntryBits;
            }
        }
        SecureZeroMemory(g_noCullTracked, sizeof(g_noCullTracked));
        g_noCullTrackedCount = 0u;
        g_hasNoCullTracked.store(false, std::memory_order_release);
        g_noCullLock.clear(std::memory_order_release);
    }

    // Synchronizes kSceneObjFlagNoCull (bit 0x20) on live enemy CSceneAnimatableObjects and
    // (kSceneObjFlagNoCull | kSceneObjTypeCharacters) on the active planted C4 before CSceneView culling.
    // Self-validates CSceneWorld VTable, CSceneAnimatableObject VTable, and entry <-> object back-pointer.
    inline void SyncEnemySceneObjectNoCull(void* pSceneView, bool enableEnemies, bool enableBomb) {
        if (!g_pSceneWorldVTable || !g_pAnimatableObjVTable) return;
        uintptr_t svAddr = reinterpret_cast<uintptr_t>(pSceneView);
        // Thread-local 8-slot page-verified cache (0 NtQueryVirtualMemory syscalls/frame, zero cross-thread race)
        thread_local uintptr_t s_okPages[8]{};
        thread_local ULONGLONG s_okPageTickMs = 0ULL;
        thread_local uint32_t  s_wr = 0u;
        const ULONGLONG curMs = GetTickCount64();
        if (curMs < s_okPageTickMs || (curMs - s_okPageTickMs) >= 1000ULL) {
            s_okPageTickMs = curMs;
            std::memset(s_okPages, 0, sizeof(s_okPages));
        }
        auto isPageOkCached = [&](uintptr_t addr, size_t len) -> bool {
            if (len == 0u) return false;
            uintptr_t pg    = addr & ~0xFFFULL;
            uintptr_t endPg = (addr + len - 1u) & ~0xFFFULL;
            if (pg == endPg) {
                for (int k = 0; k < 8; ++k) {
                    if (s_okPages[k] == pg) return true;
                }
            }
            if (!IsPageReadable(addr, len)) return false;
            if (pg == endPg) {
                s_okPages[(s_wr++) & 7u] = pg;
            }
            return true;
        };

        if (!IsPlausibleUserPtr(svAddr) || !isPageOkCached(svAddr, kSceneViewExtraObjsPtrOff + 8u)) return;

        const uint32_t bombIdx    = enableBomb ? (g_plantedBombIdx.load(std::memory_order_acquire) & 0x7FFFu) : 0u;
        const uint32_t droppedIdx = enableBomb ? (g_droppedBombIdx.load(std::memory_order_acquire) & 0x7FFFu) : 0u;

        while (g_noCullLock.test_and_set(std::memory_order_acquire)) {}

        bool seen[kMaxNoCullTracked] = {};
        auto findTracked = [&](uintptr_t objAddr) -> int {
            for (size_t i = 0; i < g_noCullTrackedCount; ++i) {
                if (g_noCullTracked[i].objAddr == objAddr) return static_cast<int>(i);
            }
            return -1;
        };
        auto processEntry = [&](uint8_t* entry) {
            if (!IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(entry))) return;
            uintptr_t objAddr = *reinterpret_cast<const uintptr_t*>(entry + kBoundsEntryObjectOff);
            if (!IsPlausibleUserPtr(objAddr)) return;
            if (*reinterpret_cast<void* const*>(objAddr) != g_pAnimatableObjVTable) return;
            if (*reinterpret_cast<const uintptr_t*>(objAddr + kSceneObjBoundsPtrOff) !=
                reinterpret_cast<uintptr_t>(entry)) {
                return;
            }

            uint32_t hOwner = *reinterpret_cast<const uint32_t*>(objAddr + kSceneObjectOwnerOffset);
            uint32_t entIdx = (hOwner != 0u && hOwner != 0xFFFFFFFFu) ? (hOwner & 0x7FFFu) : 0u;
            const bool isTargetBomb  = (bombIdx != 0u && entIdx == bombIdx) || (droppedIdx != 0u && entIdx == droppedIdx);
            const bool isTargetEnemy = (enableEnemies && IsEnemyEntityIndexFast(entIdx));

            uint64_t desiredEntryBits = 0ULL;
            uint64_t desiredObjBits   = 0ULL;
            if (isTargetBomb) {
                desiredEntryBits = kSceneObjFlagNoCull | kSceneObjTypeCharacters;
                desiredObjBits   = kSceneObjFlagNoCull | kSceneObjTypeCharacters;
            } else if (isTargetEnemy) {
                desiredEntryBits = kSceneObjFlagNoCull;
            }

            auto* pFlags   = reinterpret_cast<uint64_t*>(entry + kBoundsEntryFlagsOff);
            auto* pObjType = reinterpret_cast<uint64_t*>(objAddr + kSceneObjTypeFlagsOff);
            int trackedIdx = findTracked(objAddr);

            if (desiredEntryBits != 0ULL) {
                if (trackedIdx >= 0) {
                    NoCullTrackEntry& rec = g_noCullTracked[trackedIdx];
                    seen[trackedIdx] = true;
                    uint64_t missingEntry = desiredEntryBits & ~(*pFlags);
                    if (missingEntry) {
                        *pFlags |= missingEntry;
                        rec.addedEntryBits |= missingEntry;
                    }
                    uint64_t missingObj = desiredObjBits & ~(*pObjType);
                    if (missingObj) {
                        *pObjType |= missingObj;
                        rec.addedObjBits |= missingObj;
                    }
                } else {
                    uint64_t missingEntry = desiredEntryBits & ~(*pFlags);
                    uint64_t missingObj   = desiredObjBits   & ~(*pObjType);
                    if ((missingEntry || missingObj) && g_noCullTrackedCount < kMaxNoCullTracked) {
                        if (missingEntry) *pFlags |= missingEntry;
                        if (missingObj)   *pObjType |= missingObj;
                        NoCullTrackEntry& nr = g_noCullTracked[g_noCullTrackedCount];
                        nr.objAddr        = objAddr;
                        nr.addedEntryBits = missingEntry;
                        nr.addedObjBits   = missingObj;
                        seen[g_noCullTrackedCount] = true;
                        ++g_noCullTrackedCount;
                    }
                }
            } else if (trackedIdx >= 0) {
                const NoCullTrackEntry& rec = g_noCullTracked[trackedIdx];
                if (rec.addedEntryBits) *pFlags   &= ~rec.addedEntryBits;
                if (rec.addedObjBits)   *pObjType &= ~rec.addedObjBits;
                // Leave seen[trackedIdx] = false so it is pruned below
            }
        };

        const auto* sv = static_cast<const uint8_t*>(pSceneView);
        int32_t worldCount = *reinterpret_cast<const int32_t*>(sv + kSceneViewWorldsCountOff);
        uintptr_t worldsPtr = *reinterpret_cast<const uintptr_t*>(sv + kSceneViewWorldsPtrOff);
        if (worldCount > 0 && worldCount <= 16 && IsPlausibleUserPtr(worldsPtr)) {
            for (int32_t w = 0; w < worldCount; ++w) {
                uintptr_t worldAddr = *reinterpret_cast<const uintptr_t*>(
                    worldsPtr + static_cast<size_t>(w) * kSceneWorldEntryStride);
                if (!IsPlausibleUserPtr(worldAddr) || !isPageOkCached(worldAddr, kSceneWorldBucket1PtrOff + 8u)) continue;
                if (*reinterpret_cast<void* const*>(worldAddr) != g_pSceneWorldVTable) continue;

                const auto* world = reinterpret_cast<const uint8_t*>(worldAddr);
                const size_t bucketOffs[2][2] = {
                    { kSceneWorldBucket0CountOff, kSceneWorldBucket0PtrOff },
                    { kSceneWorldBucket1CountOff, kSceneWorldBucket1PtrOff }
                };
                for (int b = 0; b < 2; ++b) {
                    int32_t cnt = *reinterpret_cast<const int32_t*>(world + bucketOffs[b][0]);
                    uintptr_t arr = *reinterpret_cast<const uintptr_t*>(world + bucketOffs[b][1]);
                    if (cnt <= 0 || cnt > 65536 || !IsPlausibleUserPtr(arr) || !isPageOkCached(arr, kBoundsEntryStride)) continue;
                    auto* entries = reinterpret_cast<uint8_t*>(arr);
                    for (int32_t i = 0; i < cnt; ++i) {
                        processEntry(entries + static_cast<size_t>(i) * kBoundsEntryStride);
                    }
                }
            }
        }

        int32_t extraCount = *reinterpret_cast<const int32_t*>(sv + kSceneViewExtraObjsCntOff);
        uintptr_t extraPtr = *reinterpret_cast<const uintptr_t*>(sv + kSceneViewExtraObjsPtrOff);
        if (extraCount > 0 && extraCount <= 4096 && IsPlausibleUserPtr(extraPtr)) {
            const auto* extraArr = reinterpret_cast<const uintptr_t*>(extraPtr);
            for (int32_t i = 0; i < extraCount; ++i) {
                uintptr_t objAddr = extraArr[i];
                if (!IsPlausibleUserPtr(objAddr)) continue;
                if (*reinterpret_cast<void* const*>(objAddr) != g_pAnimatableObjVTable) continue;
                uintptr_t entryAddr = *reinterpret_cast<const uintptr_t*>(objAddr + kSceneObjBoundsPtrOff);
                if (!IsPlausibleUserPtr(entryAddr)) continue;
                processEntry(reinterpret_cast<uint8_t*>(entryAddr));
            }
        }

        // Compact tracking table, dropping entries that were cleared or destroyed
        size_t writePos = 0u;
        for (size_t i = 0; i < g_noCullTrackedCount; ++i) {
            if (seen[i]) {
                g_noCullTracked[writePos++] = g_noCullTracked[i];
            }
        }
        g_noCullTrackedCount = writePos;
        g_hasNoCullTracked.store(writePos > 0u, std::memory_order_release);

        g_noCullLock.clear(std::memory_order_release);
    }

    // Ultra-fast O(tracked <= 10 enemies) per-frame NoCull bit re-assert (< 2 microseconds, 0 bucket scans!)
    // Prevents CS2 from re-enabling PVS/software-occluder culling on far-range enemies between 10 Hz full scans.
    inline void RefreshTrackedNoCullFast() {
        if (!g_hasNoCullTracked.load(std::memory_order_acquire) || !g_pAnimatableObjVTable) return;
        if (g_noCullLock.test_and_set(std::memory_order_acquire)) return; // never stall render thread
        for (size_t i = 0; i < g_noCullTrackedCount; ++i) {
            const NoCullTrackEntry& rec = g_noCullTracked[i];
            uintptr_t objAddr = rec.objAddr;
            if (!IsPlausibleUserPtr(objAddr)) continue;
            if (*reinterpret_cast<void* const*>(objAddr) != g_pAnimatableObjVTable) continue;
            if (rec.addedObjBits != 0ULL) {
                auto* pObjType = reinterpret_cast<uint64_t*>(objAddr + kSceneObjTypeFlagsOff);
                if ((*pObjType & rec.addedObjBits) != rec.addedObjBits) {
                    *pObjType |= rec.addedObjBits;
                }
            }
            if (rec.addedEntryBits != 0ULL) {
                uintptr_t entryAddr = *reinterpret_cast<const uintptr_t*>(objAddr + kSceneObjBoundsPtrOff);
                if (!IsPlausibleUserPtr(entryAddr)) continue;
                if (*reinterpret_cast<const uintptr_t*>(entryAddr + kBoundsEntryObjectOff) != objAddr) continue;
                auto* pFlags = reinterpret_cast<uint64_t*>(entryAddr + kBoundsEntryFlagsOff);
                if ((*pFlags & rec.addedEntryBits) != rec.addedEntryBits) {
                    *pFlags |= rec.addedEntryBits;
                }
            }
        }
        g_noCullLock.clear(std::memory_order_release);
    }

    inline void __fastcall hkAddLayersToView(
        void* pPipeline,
        void* pSceneView,
        void* pArg3,
        void* pArg4,
        void* pArg5
    ) {
        PipelineCallbackScope scope;
        FnAddLayersToView orig = g_oAddLayersToView;
        if (!orig) return;

        const bool wantVis   = g_Config.visuals.chams_visible;
        const bool wantOcc   = g_Config.visuals.chams_occluded;
        const bool wantSmoke = g_Config.visuals.chams_smoke;
        const bool baseOk    =
            !g_shuttingDown.load(std::memory_order_acquire) &&
            g_sessionAuthorized.load(std::memory_order_acquire) &&
            !VipShield::PanicGuard::IsPanicActive() &&
            (Aegis::GetTamperReasons() == Aegis::TR_NONE) &&
            IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pSceneView));
        const bool wantEnemyChams = baseOk && g_Config.visuals.wallhack &&
            (wantVis || wantOcc || wantSmoke) && g_hasAnyEnemies.load(std::memory_order_acquire);
        const bool wantBombChams  = baseOk && g_Config.visuals.bomb_esp &&
            (g_plantedBombIdx.load(std::memory_order_acquire) != 0u ||
             g_droppedBombIdx.load(std::memory_order_acquire) != 0u);
        const bool wantWorldDim   = baseOk && g_Config.visuals.night_mode &&
            (g_Config.visuals.world_brightness < 0.995f) &&
            g_fadeLayerReady.load(std::memory_order_acquire);
        const bool active = wantEnemyChams || wantBombChams || wantWorldDim;

        const bool wantEnemyNoCull = wantEnemyChams && (wantOcc || wantSmoke);
        if (IsPlausibleUserPtr(reinterpret_cast<uintptr_t>(pSceneView)) &&
            (wantEnemyNoCull || wantBombChams || g_hasNoCullTracked.load(std::memory_order_acquire))) {
            SyncEnemySceneObjectNoCull(pSceneView, wantEnemyNoCull, wantBombChams);
        }

        if (!active || !EnsureSceneViewShadowVTable(pSceneView)) {
            orig(pPipeline, pSceneView, pArg3, pArg4, pArg5);
            return;
        }

        // Save/restore thread_local state to remain safe even under nested AddLayersToView calls
        void* prevSceneView      = tl_activeSceneView;
        void* prevChars          = tl_pCharsLayer;
        void* prevPreMark        = tl_pPreMarkLayer;
        void* prevSmokeMaskDepth = tl_pSmokeMaskDepthLayer;
        void* prevMboit          = tl_pMboitLayer;
        bool  prevInserted       = tl_insertedPostSmoke;

        tl_activeSceneView      = pSceneView;
        tl_pCharsLayer          = nullptr;
        tl_pPreMarkLayer        = nullptr;
        tl_pSmokeMaskDepthLayer = nullptr;
        tl_pMboitLayer          = nullptr;
        tl_insertedPostSmoke    = false;

        void*** ppSvVt    = reinterpret_cast<void***>(pSceneView);
        void**  pOrigSvVt = g_pSceneViewOrigVTable;
        void**  pShadSvVt = g_sceneViewShadow.vtable;

        bool swapped = (InterlockedCompareExchangePointer(
            reinterpret_cast<void* volatile*>(ppSvVt), pShadSvVt, pOrigSvVt) == pOrigSvVt);

        orig(pPipeline, pSceneView, pArg3, pArg4, pArg5);

        if (swapped) {
            InterlockedCompareExchangePointer(
                reinterpret_cast<void* volatile*>(ppSvVt), pOrigSvVt, pShadSvVt);
        }

        tl_activeSceneView      = prevSceneView;
        tl_pCharsLayer          = prevChars;
        tl_pPreMarkLayer        = prevPreMark;
        tl_pSmokeMaskDepthLayer = prevSmokeMaskDepth;
        tl_pMboitLayer          = prevMboit;
        tl_insertedPostSmoke    = prevInserted;
    }

    // Dynamically resolves CS2's WriteSmokeDepth global material handle & CRenderAttributes helpers
    // from a single verified 1-match AOB inside AddLayersToView (client.dll!0x11e04e7..0x11e06ca).
    inline bool ResolveWriteSmokeDepthAbi(HMODULE hClientMod) {
        g_wsdReady.store(false, std::memory_order_release);
        g_ppWriteSmokeDepthMat  = nullptr;
        g_fnSetLayerTexByHandle = nullptr;
        g_fnSetTexIdxAttr       = nullptr;
        g_fnSetTexAttr          = nullptr;
        g_fnAddTexBarrier       = nullptr;
        g_fnSetIntAttr          = nullptr;
        if (!hClientMod) return false;

        auto clientModName = ENCRYPT("client.dll");
        auto wsdPat = ENCRYPT(
            "48 8B 01 4C 8B 50 58 48 8B 05 ? ? ? ? 48 85 C0 74 05 4C 8B 08 EB 03 4C 8B CB "
            "48 8D 85 ? ? ? ? 88 5C 24 28 4C 8D 45 D0 48 89 44 24 20 48 8D 15 ? ? ? ? 41 FF D2 "
            "4C 8B 45 50 41 BD 01 00 00 00 45 33 C9 89 5C 24 28 BA 48 5F 09 BB 44 89 6C 24 20 "
            "48 8B C8 48 8B F8 E8 ? ? ? ?");
        uintptr_t pWsd = PatternScanner::FindPattern(clientModName, wsdPat);
        if (!pWsd) return false;

        const auto* code = reinterpret_cast<const uint8_t*>(pWsd);
        if (code[7] != 0x48 || code[8] != 0x8B || code[9] != 0x05 || code[0x5A] != 0xE8) return false;

        int32_t dispMat = *reinterpret_cast<const int32_t*>(code + 10);
        uintptr_t pMatGlobal = (pWsd + 14u) + dispMat;
        if (!IsAddressInSection(hClientMod, pMatGlobal, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_DISCARDABLE)) {
            return false;
        }

        int32_t dispSetTexByH = *reinterpret_cast<const int32_t*>(code + 0x5B);
        uintptr_t pSetTexByH = (pWsd + 0x5Fu) + dispSetTexByH;
        if (!IsAddressInSection(hClientMod, pSetTexByH, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
            return false;
        }

        // Inside SetLayerTextureByHandle (0x1219f10), locate its 3 consecutive E8 helpers:
        //   1) SetTexIdxAttr (0x0e5f1d0), 2) SetTexAttr (0x018a220), 3) AddTexBarrier (0x0e33120)
        const auto* fnBytes = reinterpret_cast<const uint8_t*>(pSetTexByH);
        uintptr_t foundCalls[3] = {};
        int foundCount = 0;
        for (size_t off = 0x60u; off <= 0xEAu && foundCount < 3; ++off) {
            if (fnBytes[off] == 0xE8) {
                int32_t rel = *reinterpret_cast<const int32_t*>(fnBytes + off + 1u);
                uintptr_t tgt = (pSetTexByH + off + 5u) + rel;
                if (IsAddressInSection(hClientMod, tgt, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
                    foundCalls[foundCount++] = tgt;
                    off += 4u;
                }
            }
        }
        if (foundCount != 3) return false;

        // Scan forward from pWsd + 0x60..0x220 for BA AE 2D 93 50 (0x50932dae "forcedmixedresolution") -> E8 SetIntAttr
        uintptr_t pSetIntAttr = 0;
        for (size_t off = 0x60u; off <= 0x210u; ++off) {
            if (code[off] == 0xBA && code[off + 1] == 0xAE && code[off + 2] == 0x2D &&
                code[off + 3] == 0x93 && code[off + 4] == 0x50) {
                for (size_t j = off + 5u; j <= off + 32u; ++j) {
                    if (code[j] == 0xE8) {
                        int32_t rel = *reinterpret_cast<const int32_t*>(code + j + 1u);
                        uintptr_t tgt = (pWsd + j + 5u) + rel;
                        if (IsAddressInSection(hClientMod, tgt, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
                            pSetIntAttr = tgt;
                            break;
                        }
                    }
                }
                break;
            }
        }
        if (!pSetIntAttr) return false;

        g_ppWriteSmokeDepthMat  = reinterpret_cast<void* const* const*>(pMatGlobal);
        g_fnSetLayerTexByHandle = reinterpret_cast<FnSetLayerTexByHandle>(pSetTexByH);
        g_fnSetTexIdxAttr       = reinterpret_cast<FnSetTexIdxAttr>(foundCalls[0]);
        g_fnSetTexAttr         = reinterpret_cast<FnSetTexAttr>(foundCalls[1]);
        g_fnAddTexBarrier      = reinterpret_cast<FnAddTexBarrier>(foundCalls[2]);
        g_fnSetIntAttr         = reinterpret_cast<FnSetIntAttr>(pSetIntAttr);
        g_wsdReady.store(true, std::memory_order_release);
        return true;
    }

    // Dynamically resolves CS2's native fade_to_black.vmat handle & CreateFadeLayer helper (1-match AOB in client.dll)
    inline bool ResolveFadeLayerAbi(HMODULE hClientMod) {
        g_fadeLayerReady.store(false, std::memory_order_release);
        if (!hClientMod) return false;
        auto clientModName = ENCRYPT("client.dll");
        auto fadePat = ENCRYPT("48 8B 45 C0 4C 8D 85 30 02 00 00 48 8D 15 ? ? ? ? 41 0F 28 C4 48 8B 08 48 8B 79 10 E8 ? ? ? ?");
        uintptr_t site = PatternScanner::FindPattern(clientModName, fadePat);
        if (!site) return false;

        // +0x0B: 48 8D 15 <rel32> -> &g_fadeToBlackMat (StrongMaterialHandle*)
        int32_t matRel = *reinterpret_cast<const int32_t*>(site + 0x0Eu);
        uintptr_t matAddr = (site + 0x12u) + static_cast<intptr_t>(matRel);
        // +0x1D: E8 <rel32> -> CreateFadeLayer(float fadeAlpha, const void* pFadeMatHandle, const void* pViewport)
        int32_t fnRel = *reinterpret_cast<const int32_t*>(site + 0x1Eu);
        uintptr_t fnAddr = (site + 0x22u) + static_cast<intptr_t>(fnRel);

        if (!IsAddressInSection(hClientMod, matAddr, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_DISCARDABLE)) return false;
        if (!IsAddressInSection(hClientMod, fnAddr, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) return false;

        g_pFadeToBlackMat   = reinterpret_cast<const void*>(matAddr);
        g_fnCreateFadeLayer = reinterpret_cast<FnCreateFadeLayer>(fnAddr);
        g_fadeLayerReady.store(true, std::memory_order_release);
        return true;
    }

    inline bool InstallPipelineHook(HMODULE hClientMod) {
        if (!hClientMod) return false;
        auto clientModName = ENCRYPT("client.dll");
        // Verified 1-match CS2 1.42.0.1 CRenderingPipelineCsgo::AddLayersToView (RVA 0x011DD500)
        auto addLayersPat = ENCRYPT(
            "48 89 5C 24 18 48 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 "
            "48 8D AC 24 A0 E1 FF FF B8 60 1F 00 00");
        uintptr_t pAddLayersFn = PatternScanner::FindPattern(clientModName, addLayersPat);
        if (!pAddLayersFn) return false;

        void** pOrigPipeVt = FindVTableForMethod(hClientMod, pAddLayersFn, kAddLayersToViewVTableIdx);
        if (!pOrigPipeVt) return false;

        void*** ppPipeSingleton = FindSingletonInstanceForVTable(hClientMod, pOrigPipeVt);
        if (!ppPipeSingleton) return false;

        // Dynamically count valid executable slots up to 64 (CRenderingPipelineCsgo has 14 slots on CS2 1.42.0.1)
        size_t slotCount = 0;
        while (slotCount < 64u &&
               IsAddressInSection(hClientMod, reinterpret_cast<uintptr_t>(pOrigPipeVt[slotCount]),
                                  IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
            ++slotCount;
        }
        if (slotCount < 8u) return false;

        if (!g_pipelineShadow.Create(pOrigPipeVt, slotCount, kAddLayersToViewVTableIdx,
                                     reinterpret_cast<void*>(&hkAddLayersToView))) {
            return false;
        }
        void** pPipeShadowVt = g_pipelineShadow.vtable;

        g_ppPipelineVTable     = ppPipeSingleton;
        g_pOrigPipelineVTable  = pOrigPipeVt;
        g_oAddLayersToView     = reinterpret_cast<FnAddLayersToView>(pAddLayersFn);

        InterlockedExchangePointer(reinterpret_cast<void* volatile*>(ppPipeSingleton), pPipeShadowVt);
        ResolveWriteSmokeDepthAbi(hClientMod);
        ResolveFadeLayerAbi(hClientMod);
        g_pipelineHookActive.store(true, std::memory_order_release);
        return true;
    }

    inline bool UninstallPipelineHook(bool deferRingClear) {
        g_pipelineHookActive.store(false, std::memory_order_release);
        g_wsdReady.store(false, std::memory_order_release);
        g_fadeLayerReady.store(false, std::memory_order_release);
        if (!deferRingClear) {
            ClearPostSmokeLayerRing();
        }

        bool restored = true;
        if (g_ppPipelineVTable && g_pOrigPipelineVTable && g_pipelineShadow.IsValid()) {
            void** pShadowVt = g_pipelineShadow.vtable;
            void* prev = InterlockedCompareExchangePointer(
                reinterpret_cast<void* volatile*>(g_ppPipelineVTable),
                g_pOrigPipelineVTable,
                pShadowVt);
            restored = (prev == pShadowVt || prev == g_pOrigPipelineVTable);
        }

        for (int i = 0; i < 200 && g_inPipelineCallbacks.load(std::memory_order_acquire) > 0; ++i) {
            Sleep(5);
        }
        // Let any already-submitted post-smoke CSceneLayers finish executing on render worker threads
        // while IdentifyLayerRole still recognizes and drops them cleanly (zero double-draw!).
        Sleep(120);
        bool drained = (g_inPipelineCallbacks.load(std::memory_order_acquire) == 0);

        if (restored && drained) {
            g_pipelineShadow.Destroy();
            g_sceneViewShadow.Destroy();
        }

        g_ppPipelineVTable     = nullptr;
        g_pOrigPipelineVTable  = nullptr;
        g_oAddLayersToView     = nullptr;
        g_pSceneViewOrigVTable = nullptr;
        g_oAddRenderLayer      = nullptr;
        g_oAddProceduralLayer  = nullptr;
        g_oAddFullscreenPass    = nullptr;
        g_ppWriteSmokeDepthMat  = nullptr;
        g_fnSetLayerTexByHandle = nullptr;
        g_fnSetTexIdxAttr       = nullptr;
        g_fnSetTexAttr         = nullptr;
        g_fnAddTexBarrier      = nullptr;
        g_fnSetIntAttr         = nullptr;
        g_pFadeToBlackMat      = nullptr;
        g_fnCreateFadeLayer    = nullptr;
        return restored && drained;
    }

    // Validates that scenesystem.dll!0xeb6f0 can safely resolve our private stencil bit plane.
    // Verified scenesystem.dll!0x5569a..0x556ac: per-primitive m_pStencilDesc (+0x30) overrides layer +0x6C8!
    // Atomically reserves slot 1 (bit 0x02, used by Characters Forward) so kChamsVisStencilTag ALWAYS
    // allocates slot >= 2 (bit >= 0x04), never colliding with CS2 bit 0 (0x01) or bit 1 (0x02).
    inline bool CanUseHardwareStencil(void* pSceneLayer) {
        uintptr_t layerAddr = reinterpret_cast<uintptr_t>(pSceneLayer);
        if (!IsPlausibleUserPtr(layerAddr)) return false;

        const auto* base = static_cast<const uint8_t*>(pSceneLayer);
        uintptr_t ownerAddr = *reinterpret_cast<const uintptr_t*>(base + kSceneLayerStencilOwnerOff);
        if (!IsPlausibleUserPtr(ownerAddr)) return false;

        auto* slots = reinterpret_cast<volatile LONG*>(ownerAddr + kSceneLayerStencilSlotsOff);
        // Reserve bit 1 (0x02) atomically if unused so Characters Forward's StencilRef=0x03 stays isolated
        if (slots[1] == 0) {
            InterlockedCompareExchange(&slots[1], static_cast<LONG>(kChamsReserveCs2Bit1), 0);
        }
        for (int i = 0; i < 8; ++i) {
            uint32_t tag = static_cast<uint32_t>(slots[i]);
            if (tag == kChamsVisStencilTag || tag == 0u) {
                return true;
            }
        }
        return false;
    }

    inline bool CanUseHardwareStencilWithPreLayer(void* pOccLayer, size_t ringSlot) {
        if (ringSlot >= kPostSmokeRingSize) return false;
        uintptr_t preAddr = g_postSmokePreLayers[ringSlot].load(std::memory_order_acquire);
        if (!IsPlausibleUserPtr(preAddr)) return false;
        if (!CanUseHardwareStencil(pOccLayer)) return false;
        uintptr_t occOwner = *reinterpret_cast<const uintptr_t*>(
            static_cast<const uint8_t*>(pOccLayer) + kSceneLayerStencilOwnerOff);
        uintptr_t preOwner = *reinterpret_cast<const uintptr_t*>(
            reinterpret_cast<const uint8_t*>(preAddr) + kSceneLayerStencilOwnerOff);
        return IsPlausibleUserPtr(occOwner) && (preOwner == occOwner);
    }
    // Pure classification enum for hkDrawArray:
    //   0 = kPrimUntouched       : world/teammates/props (NEVER touched; teammates stay 100% native in smoke!)
    //   1 = kPrimForegroundMask  : enemy held weapons only (marked in PreSmokeMark & native Z-tested restore in Layer 2)
    //   2 = kPrimEnemyVisOnly    : enemy needing open-air visible pass only
    //   3 = kPrimEnemyNormal     : enemy (GPU hardware stencil splits behind-wall B==0 vs wall-clear/smoke B==1!)
    //   4 = kPrimEnemySmokeOcc   : fallback-only wall-clear partial smoke
    //   5 = kPrimEnemyFullSmoke  : fallback-only wall-clear full smoke
    //   6 = kPrimPlantedBomb     : active planted C4 ONLY (Layer 1A 100% solid bright red pBombMat)
    //   7 = kPrimDroppedBomb     : dropped ground C4 ONLY (Layer 1A luminous yellow glow pDroppedBombMat)
    inline constexpr uint8_t kPrimUntouched      = 0u;
    inline constexpr uint8_t kPrimForegroundMask = 1u;
    inline constexpr uint8_t kPrimEnemyVisOnly   = 2u;
    inline constexpr uint8_t kPrimEnemyNormal    = 3u;
    inline constexpr uint8_t kPrimEnemySmokeOcc  = 4u;
    inline constexpr uint8_t kPrimEnemyFullSmoke = 5u;
    inline constexpr uint8_t kPrimPlantedBomb    = 6u;
    inline constexpr uint8_t kPrimDroppedBomb    = 7u;

    inline uint8_t GetSubmeshTagCached(void* pMat) {
        uintptr_t addr = reinterpret_cast<uintptr_t>(pMat);
        if (!IsPlausibleUserPtr(addr) || !g_hMatSysMod) return kSubmeshBody;

        size_t slot = static_cast<size_t>((addr >> 4) ^ (addr >> 12)) & (kMatTagCacheSz - 1u);
        if (g_matTagPtrs[slot].load(std::memory_order_acquire) == addr) {
            return g_matTagVals[slot].load(std::memory_order_relaxed);
        }

        uint8_t tag = kSubmeshBody;
        void** pMatVt = *reinterpret_cast<void***>(pMat);
        if (IsAddressInSection(g_hMatSysMod, reinterpret_cast<uintptr_t>(pMatVt), IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_DISCARDABLE)) {
            auto fnGetName = reinterpret_cast<FnMaterialGetName>(pMatVt[0]);
            if (IsAddressInSection(g_hMatSysMod, reinterpret_cast<uintptr_t>(fnGetName), IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
                const char* matName = fnGetName(pMat);
                if (matName) {
                    tag = ClassifySubmeshTagFromName(matName);
                }
            }
        }

        g_matTagVals[slot].store(tag, std::memory_order_relaxed);
        g_matTagPtrs[slot].store(addr, std::memory_order_release);
        return tag;
    }

    inline uint8_t ClassifyPrimitive(
        const uint8_t* prim,
        void* pOccMat,
        void* pSmokeMat,
        void* pSmokeZMat,
        void* pVisMat,
        void* pBombMat,
        void* pDroppedBombMat,
        void* pStencilMaskMat,
        bool wantEnemyChams,
        bool needPassOcc,
        bool needPassSmoke,
        bool useCpuSmokeFallback,
        bool includeForeground,
        uint32_t plantedBombIdx,
        uint32_t droppedBombIdx
    ) {
        if (!prim) return kPrimUntouched;
        void* pMat = *reinterpret_cast<void* const*>(prim + kPrimOffsetMaterial);
        if (!pMat || pMat == pOccMat || pMat == pSmokeMat || (pSmokeZMat && pMat == pSmokeZMat) ||
            pMat == pVisMat || pMat == pBombMat || (pDroppedBombMat && pMat == pDroppedBombMat) ||
            (pStencilMaskMat && pMat == pStencilMaskMat)) {
            return kPrimUntouched;
        }

        uintptr_t objAddr = *reinterpret_cast<const uintptr_t*>(prim + kPrimOffsetObject);
        if (!IsPlausibleUserPtr(objAddr)) return kPrimUntouched;

        uint32_t hOwner = *reinterpret_cast<const uint32_t*>(objAddr + kSceneObjectOwnerOffset);
        if (hOwner == 0u || hOwner == 0xFFFFFFFFu) return kPrimUntouched;

        uint32_t entIdx = hOwner & 0x7FFFu;
        if (plantedBombIdx != 0u && entIdx == plantedBombIdx && pBombMat != nullptr) {
            return kPrimPlantedBomb;
        }
        if (droppedBombIdx != 0u && entIdx == droppedBombIdx && pDroppedBombMat != nullptr) {
            return kPrimDroppedBomb;
        }

        if (!wantEnemyChams) return kPrimUntouched;

        if (!IsEnemyEntityIndexFast(entIdx)) {
            if (includeForeground && IsForegroundEntityIndexFast(entIdx)) {
                return kPrimForegroundMask;
            }
            return kPrimUntouched;
        }

        if (useCpuSmokeFallback && needPassSmoke && pSmokeMat != nullptr && Wallbang::IsReady()) {
            uint8_t packedZones = Wallbang::GetEntitySmokeZoneStates(entIdx);
            if (packedZones != 0u) {
                uint8_t subTag = GetSubmeshTagCached(pMat);
                uint8_t zState = static_cast<uint8_t>((packedZones >> (subTag * 2u)) & 0x3u);
                if (zState == Wallbang::kSmokeStateFull) {
                    return kPrimEnemyFullSmoke;
                }
                if (zState == Wallbang::kSmokeStatePartial) {
                    return kPrimEnemySmokeOcc;
                }
            }
        }

        return (needPassOcc || needPassSmoke) ? kPrimEnemyNormal : kPrimEnemyVisOnly;
    }

    // Dispatches a contiguous run of primitives through Direct Draw (0x592c0) with optional material
    // and hardware stencil overrides, restoring every mutated CMeshDrawPrimitive_t field on return.
    // All primitives in a single call receive identical m_pStencilDesc so DirectDraw's state cache
    // ([rsp+0x70]) is 100% deterministic.
    inline void DrawPrimitiveRunWithOverrides(
        FnDrawArray orig,
        void* pDesc,
        void* pRenderContext,
        uint8_t* base,
        int runStart,
        int runEnd,
        void* pSceneView,
        void* pSceneLayer,
        void* pPerFrameStats,
        void* overrideMat,
        const ScenePrimitiveStencilDesc* overrideStencil,
        bool forceDirectDraw
    ) {
        constexpr int kMaxChunk = 64;
        void*     savedMat[kMaxChunk];
        uint32_t  savedCol[kMaxChunk];
        uint16_t  savedFlags[kMaxChunk];
        uintptr_t savedExtra[kMaxChunk];
        void*     savedStencil[kMaxChunk];

        int pos = runStart;
        while (pos < runEnd) {
            int chunkLen = runEnd - pos;
            if (chunkLen > kMaxChunk) chunkLen = kMaxChunk;

            uint8_t* chunkPtr = base + static_cast<size_t>(pos) * kMeshPrimitiveStride;
            bool canBypassMeshlets = forceDirectDraw;
            if (canBypassMeshlets) {
                for (int k = 0; k < chunkLen; ++k) {
                    uint8_t* item = chunkPtr + static_cast<size_t>(k) * kMeshPrimitiveStride;
                    uint16_t fl = *reinterpret_cast<const uint16_t*>(item + kPrimOffsetFlags);
                    if ((fl & kPrimFlagMeshlets) != 0u) {
                        uintptr_t drawCall = *reinterpret_cast<const uintptr_t*>(item + kPrimOffsetDrawCall);
                        if (!IsPlausibleUserPtr(drawCall)) {
                            canBypassMeshlets = false;
                            break;
                        }
                    }
                }
            }

            // If meshlets cannot be safely bypassed on this chunk, do not attach a stencil override
            // (MeshletDraw 0x58d40 ignores prim+0x30 on indirect draws)
            const ScenePrimitiveStencilDesc* activeStencil = canBypassMeshlets ? overrideStencil : nullptr;

            for (int k = 0; k < chunkLen; ++k) {
                uint8_t* item   = chunkPtr + static_cast<size_t>(k) * kMeshPrimitiveStride;
                savedMat[k]     = *reinterpret_cast<void**>(item + kPrimOffsetMaterial);
                savedCol[k]     = *reinterpret_cast<uint32_t*>(item + kPrimOffsetColor);
                savedFlags[k]   = *reinterpret_cast<uint16_t*>(item + kPrimOffsetFlags);
                savedExtra[k]   = *reinterpret_cast<uintptr_t*>(item + kPrimOffsetExtra48);
                savedStencil[k] = *reinterpret_cast<void**>(item + kPrimOffsetStencil);

                if (overrideMat) {
                    *reinterpret_cast<void**>(item + kPrimOffsetMaterial) = overrideMat;
                    *reinterpret_cast<uint32_t*>(item + kPrimOffsetColor) = kNeutralWhiteRgba;
                }
                if (activeStencil) {
                    *reinterpret_cast<const ScenePrimitiveStencilDesc**>(item + kPrimOffsetStencil) = activeStencil;
                }
                if (canBypassMeshlets && (savedFlags[k] & kPrimFlagMeshlets) != 0u) {
                    uintptr_t drawCall = *reinterpret_cast<const uintptr_t*>(item + kPrimOffsetDrawCall);
                    *reinterpret_cast<uint16_t*>(item + kPrimOffsetFlags) =
                        static_cast<uint16_t>(savedFlags[k] & static_cast<uint16_t>(~kPrimFlagMeshletsMask));
                    if (savedExtra[k] == 0u) {
                        *reinterpret_cast<uintptr_t*>(item + kPrimOffsetExtra48) =
                            *reinterpret_cast<const uintptr_t*>(drawCall + kDrawCallExtra70Offset);
                    }
                }
            }

            orig(pDesc, pRenderContext, chunkPtr, chunkLen, pSceneView, pSceneLayer, pPerFrameStats);

            for (int k = 0; k < chunkLen; ++k) {
                uint8_t* item = chunkPtr + static_cast<size_t>(k) * kMeshPrimitiveStride;
                *reinterpret_cast<void**>(item + kPrimOffsetMaterial)    = savedMat[k];
                *reinterpret_cast<uint32_t*>(item + kPrimOffsetColor)    = savedCol[k];
                *reinterpret_cast<uint16_t*>(item + kPrimOffsetFlags)    = savedFlags[k];
                *reinterpret_cast<uintptr_t*>(item + kPrimOffsetExtra48) = savedExtra[k];
                *reinterpret_cast<void**>(item + kPrimOffsetStencil)     = savedStencil[k];
            }
            pos += chunkLen;
        }
    }

    inline void __fastcall hkDrawArray(
        void* pDesc,
        void* pRenderContext,
        void* pPrimitives,
        int   nCount,
        void* pSceneView,
        void* pSceneLayer,
        void* pPerFrameStats
    ) {
        CallbackScope scope;
        FnDrawArray orig = g_oDrawArray;
        if (!orig) return;

        size_t ringSlot = kPostSmokeRingSize;
        const uint8_t layerRole = IdentifyLayerRole(pSceneLayer, &ringSlot);

        // Fast-path for 95% of CS2 world/prop/shadow draw calls: exit in ~5ns before loading any Chams materials!
        if (layerRole == kLayerRoleOther) {
            const bool filterTeamGlow =
                g_Config.visuals.wallhack &&
                g_hasAnyTeammates.load(std::memory_order_relaxed) &&
                IsGlowSolidLayer(pSceneLayer) &&
                !g_shuttingDown.load(std::memory_order_relaxed) &&
                g_sessionAuthorized.load(std::memory_order_relaxed) &&
                !VipShield::PanicGuard::IsPanicActive() &&
                (Aegis::GetTamperReasons() == Aegis::TR_NONE) &&
                pPrimitives != nullptr && nCount > 0 && nCount <= 4096;

            if (!filterTeamGlow) {
                orig(pDesc, pRenderContext, pPrimitives, nCount, pSceneView, pSceneLayer, pPerFrameStats);
                return;
            }
            auto* rawPrims = static_cast<uint8_t*>(pPrimitives);
            bool anySkip = false;
            uint8_t skipPrim[4096];
            for (int i = 0; i < nCount; ++i) {
                uint8_t skip = 0u;
                uintptr_t objAddr = *reinterpret_cast<const uintptr_t*>(
                    rawPrims + static_cast<size_t>(i) * kMeshPrimitiveStride + kPrimOffsetObject);
                if (IsPlausibleUserPtr(objAddr)) {
                    uint32_t hOwner = *reinterpret_cast<const uint32_t*>(objAddr + kSceneObjectOwnerOffset);
                    if (hOwner != 0u && hOwner != 0xFFFFFFFFu && IsTeammateEntityIndexFast(hOwner & 0x7FFFu)) {
                        skip = 1u;
                        anySkip = true;
                    }
                }
                skipPrim[i] = skip;
            }
            if (anySkip) {
                int idx = 0;
                while (idx < nCount) {
                    if (skipPrim[idx]) { ++idx; continue; }
                    int runEnd = idx + 1;
                    while (runEnd < nCount && !skipPrim[runEnd]) ++runEnd;
                    orig(pDesc, pRenderContext,
                         rawPrims + static_cast<size_t>(idx) * kMeshPrimitiveStride,
                         runEnd - idx, pSceneView, pSceneLayer, pPerFrameStats);
                    idx = runEnd;
                }
                return;
            }
            orig(pDesc, pRenderContext, pPrimitives, nCount, pSceneView, pSceneLayer, pPerFrameStats);
            return;
        }

        const bool isInjectedLayer =
            (layerRole == kLayerRolePreSmokeMark ||
             layerRole == kLayerRolePostSmokeVis ||
             layerRole == kLayerRolePostSmokeOcc);

        const bool wantVis   = g_Config.visuals.chams_visible;
        const bool wantOcc   = g_Config.visuals.chams_occluded;
        const bool wantSmoke = g_Config.visuals.chams_smoke;
        void* pOccMat         = g_pOccludedMaterial.load(std::memory_order_acquire);
        void* pSmokeMat       = g_pSmokeMaterial.load(std::memory_order_acquire);
        void* pSmokeZMat      = g_pSmokeZMaterial.load(std::memory_order_acquire);
        void* pVisMat         = g_pVisibleMaterial.load(std::memory_order_acquire);
        void* pBombMat        = g_pBombMaterial.load(std::memory_order_acquire);
        void* pDroppedBombMat = g_pDroppedBombMaterial.load(std::memory_order_acquire);
        void* pStencilMaskMat = g_pStencilMaskMaterial.load(std::memory_order_acquire);

        const uint32_t plantedBombIdx = g_Config.visuals.bomb_esp
            ? (g_plantedBombIdx.load(std::memory_order_acquire) & 0x7FFFu) : 0u;
        const uint32_t droppedBombIdx = g_Config.visuals.bomb_esp
            ? (g_droppedBombIdx.load(std::memory_order_acquire) & 0x7FFFu) : 0u;
        const bool baseOk =
            !g_shuttingDown.load(std::memory_order_acquire) &&
            g_sessionAuthorized.load(std::memory_order_acquire) &&
            !VipShield::PanicGuard::IsPanicActive() &&
            (Aegis::GetTamperReasons() == Aegis::TR_NONE) &&
            pPrimitives != nullptr &&
            nCount > 0 && nCount <= 4096;

        const bool wantEnemyChams = baseOk && g_Config.visuals.wallhack &&
            (wantVis || wantOcc || wantSmoke) &&
            (pOccMat != nullptr || pSmokeMat != nullptr || pSmokeZMat != nullptr || pVisMat != nullptr) &&
            g_hasAnyEnemies.load(std::memory_order_acquire);
        const bool wantPlantedBombChams = baseOk && (plantedBombIdx != 0u) && (pBombMat != nullptr);
        const bool wantDroppedBombChams = baseOk && (droppedBombIdx != 0u) && (pDroppedBombMat != nullptr);
        const bool wantBombChams        = wantPlantedBombChams || wantDroppedBombChams;
        const bool chamsAllowed         = wantEnemyChams || wantBombChams;

        if (!chamsAllowed || layerRole == kLayerRoleOther) {
            if (!isInjectedLayer) {
                orig(pDesc, pRenderContext, pPrimitives, nCount, pSceneView, pSceneLayer, pPerFrameStats);
            }
            return;
        }

        if (layerRole == kLayerRoleMainForward && IsPostSmokePipelineActive()) {
            orig(pDesc, pRenderContext, pPrimitives, nCount, pSceneView, pSceneLayer, pPerFrameStats);
            return;
        }

        const bool needPassOcc   = wantEnemyChams && wantOcc   && (pOccMat   != nullptr);
        const bool needPassSmoke = wantEnemyChams && wantSmoke && (pSmokeMat != nullptr || pSmokeZMat != nullptr);
        const bool overrideVis   = wantEnemyChams && wantVis   && (pVisMat   != nullptr);
        const bool needAnyOcc    = needPassOcc || needPassSmoke;

        // Hardware GPU stencil split requires ZERO CPU smoke raycasts on our injected 3-layer pipeline!
        const bool useCpuSmokeFallback = !isInjectedLayer;

        auto* base = static_cast<uint8_t*>(pPrimitives);
        uint8_t primClass[4096];
        bool anyEnemy       = false;
        bool anyPlantedBomb = false;
        bool anyDroppedBomb = false;
        bool anyForeground  = false;
        for (int i = 0; i < nCount; ++i) {
            uint8_t cls = ClassifyPrimitive(
                base + static_cast<size_t>(i) * kMeshPrimitiveStride,
                pOccMat, pSmokeMat, pSmokeZMat, pVisMat, pBombMat, pDroppedBombMat, pStencilMaskMat,
                wantEnemyChams, needPassOcc, needPassSmoke, useCpuSmokeFallback, needAnyOcc,
                wantPlantedBombChams ? plantedBombIdx : 0u,
                wantDroppedBombChams ? droppedBombIdx : 0u);
            primClass[i] = cls;
            if (cls == kPrimPlantedBomb) anyPlantedBomb = true;
            else if (cls == kPrimDroppedBomb) anyDroppedBomb = true;
            else if (cls >= kPrimEnemyVisOnly) anyEnemy = true;
            else if (cls == kPrimForegroundMask) anyForeground = true;
        }

        auto drawClassRuns = [&](uint8_t matchA, uint8_t matchB, void* mat,
                                 const ScenePrimitiveStencilDesc* stencilDesc = nullptr) {
            if (!mat) return;
            int idx = 0;
            while (idx < nCount) {
                if (primClass[idx] != matchA && primClass[idx] != matchB) {
                    ++idx;
                    continue;
                }
                int runEnd = idx + 1;
                while (runEnd < nCount && (primClass[runEnd] == matchA || primClass[runEnd] == matchB)) {
                    ++runEnd;
                }
                DrawPrimitiveRunWithOverrides(
                    orig, pDesc, pRenderContext, base, idx, runEnd,
                    pSceneView, pSceneLayer, pPerFrameStats,
                    mat, stencilDesc, true);
                idx = runEnd;
            }
        };

        // POST-SMOKE LAYER 1B (Dedicated Z-tested smoke layer, AFTER Layer 1A and BEFORE WriteSmokeDepth):
        //   Runs ONLY after ALL IgnoreZ pOccMat batches finished in Layer 1A!
        //   Draws 100% opaque normal Z-tested pSmokeZMat (col_smoke) on BOTH enemy body + attached weapons/gear
        //   against PRE-WriteSmokeDepth MAIN DepthRT:
        //     - Behind-wall pixels FAIL Z-test -> keep Layer 1A col_occluded!
        //     - Wall-clear pixels (every submesh/belt/holster/gasmask/weapon) PASS Z-test -> 100% uniform col_smoke!
        if (layerRole == kLayerRolePreSmokeMark) {
            const bool hasSmokeDepth =
                (ringSlot < kPostSmokeRingSize) &&
                g_postSmokeHasDepth[ringSlot].load(std::memory_order_acquire);
            if (hasSmokeDepth && needPassSmoke && pSmokeZMat != nullptr && (anyEnemy || anyForeground)) {
                drawClassRuns(kPrimEnemyNormal, kPrimForegroundMask, pSmokeZMat, nullptr);
            }
            return;
        }

        // POST-SMOKE LAYER 1A (BEFORE Layer 1B & WriteSmokeDepth вЂ” ALL IgnoreZ batches finish here!):
        //   - IgnoreZ pOccMat (col_occluded) on enemy body (wall + smoke + open air)
        //   - IgnoreZ pBombMat (100% solid bright red) on planted C4 ONLY
        //   - IgnoreZ pDroppedBombMat (luminous glowing yellow) on dropped ground C4 ONLY
        if (layerRole == kLayerRolePostSmokeOcc) {
            if (anyEnemy && needPassOcc) {
                drawClassRuns(kPrimEnemyNormal, kPrimEnemyNormal, pOccMat, nullptr);
            }
            if (wantPlantedBombChams && anyPlantedBomb) {
                drawClassRuns(kPrimPlantedBomb, kPrimPlantedBomb, pBombMat, nullptr);
            }
            if (wantDroppedBombChams && anyDroppedBomb) {
                drawClassRuns(kPrimDroppedBomb, kPrimDroppedBomb, pDroppedBombMat, nullptr);
            }
            return;
        }

        // POST-SMOKE LAYER 2 (Normal Z-test against post-smoke DepthRT including WriteSmokeDepth):
        //   - Open-air pixels (including smoke edges, bullet holes, HE holes, one-way smoke gaps) PASS Z-test
        //     -> Sub-pass 2A restores native character shading + Sub-pass 2B draws pVisMat (col_visible)!
        //   - Smoke-occluded pixels FAIL post-smoke Z-test -> keep Layer 1B pSmokeMat (col_smoke)!
        //   - Behind-wall pixels FAIL post-smoke Z-test    -> keep Layer 1A pOccMat   (col_occluded)!
        //   - Teammates & Planted C4 are NEVER drawn here!
        if (layerRole == kLayerRolePostSmokeVis) {
            if (!anyEnemy && (!needAnyOcc || !anyForeground)) return;

            if (needAnyOcc) {
                int idx = 0;
                while (idx < nCount) {
                    uint8_t cls = primClass[idx];
                    if (cls != kPrimEnemyNormal && cls != kPrimForegroundMask) {
                        ++idx;
                        continue;
                    }
                    uint16_t runMeshletBit = *reinterpret_cast<const uint16_t*>(
                        base + static_cast<size_t>(idx) * kMeshPrimitiveStride + kPrimOffsetFlags) & kPrimFlagMeshlets;
                    int runEnd = idx + 1;
                    while (runEnd < nCount &&
                           (primClass[runEnd] == kPrimEnemyNormal ||
                            primClass[runEnd] == kPrimForegroundMask)) {
                        uint16_t curMeshletBit = *reinterpret_cast<const uint16_t*>(
                            base + static_cast<size_t>(runEnd) * kMeshPrimitiveStride + kPrimOffsetFlags) & kPrimFlagMeshlets;
                        if (curMeshletBit != runMeshletBit) break;
                        ++runEnd;
                    }
                    orig(pDesc, pRenderContext,
                         base + static_cast<size_t>(idx) * kMeshPrimitiveStride,
                         runEnd - idx,
                         pSceneView, pSceneLayer, pPerFrameStats);
                    idx = runEnd;
                }
            }

            if (overrideVis && anyEnemy) {
                int idx = 0;
                while (idx < nCount) {
                    uint8_t cls = primClass[idx];
                    if (cls != kPrimEnemyVisOnly && cls != kPrimEnemyNormal) {
                        ++idx;
                        continue;
                    }
                    int runEnd = idx + 1;
                    while (runEnd < nCount &&
                           (primClass[runEnd] == kPrimEnemyVisOnly ||
                            primClass[runEnd] == kPrimEnemyNormal)) {
                        ++runEnd;
                    }
                    DrawPrimitiveRunWithOverrides(
                        orig, pDesc, pRenderContext, base, idx, runEnd,
                        pSceneView, pSceneLayer, pPerFrameStats,
                        pVisMat, nullptr, true);
                    idx = runEnd;
                }
            }
            return;
        }

        // FALLBACK PATH (only when post-smoke pipeline hook is inactive)
        if (!anyEnemy && !anyPlantedBomb && !anyDroppedBomb) {
            orig(pDesc, pRenderContext, pPrimitives, nCount, pSceneView, pSceneLayer, pPerFrameStats);
            return;
        }

        if (needPassOcc && anyEnemy)                 drawClassRuns(kPrimEnemyNormal, kPrimEnemyNormal, pOccMat);
        if (needPassSmoke && anyEnemy)               drawClassRuns(kPrimEnemySmokeOcc, kPrimEnemyFullSmoke, pSmokeMat);
        if (wantPlantedBombChams && anyPlantedBomb)  drawClassRuns(kPrimPlantedBomb, kPrimPlantedBomb, pBombMat);
        if (wantDroppedBombChams && anyDroppedBomb)  drawClassRuns(kPrimDroppedBomb, kPrimDroppedBomb, pDroppedBombMat);

        orig(pDesc, pRenderContext, pPrimitives, nCount, pSceneView, pSceneLayer, pPerFrameStats);

        if (wantPlantedBombChams && anyPlantedBomb)  drawClassRuns(kPrimPlantedBomb, kPrimPlantedBomb, pBombMat);
        if (wantDroppedBombChams && anyDroppedBomb)  drawClassRuns(kPrimDroppedBomb, kPrimDroppedBomb, pDroppedBombMat);
        if (needPassSmoke && anyEnemy)               drawClassRuns(kPrimEnemyFullSmoke, kPrimEnemyFullSmoke, pSmokeMat);

        if (overrideVis && anyEnemy) {
            int idx = 0;
            while (idx < nCount) {
                uint8_t cls = primClass[idx];
                if (cls != kPrimEnemyVisOnly && cls != kPrimEnemyNormal && cls != kPrimEnemySmokeOcc) {
                    ++idx;
                    continue;
                }
                int runEnd = idx + 1;
                while (runEnd < nCount &&
                       (primClass[runEnd] == kPrimEnemyVisOnly ||
                        primClass[runEnd] == kPrimEnemyNormal ||
                        primClass[runEnd] == kPrimEnemySmokeOcc)) {
                    ++runEnd;
                }
                DrawPrimitiveRunWithOverrides(
                    orig, pDesc, pRenderContext, base, idx, runEnd,
                    pSceneView, pSceneLayer, pPerFrameStats,
                    pVisMat, nullptr, true);
                idx = runEnd;
            }
        }
    }

} // namespace detail

// ============================================================================
// Public API
// ============================================================================

inline void SetSessionAuthorized(bool ok) {
    detail::g_sessionAuthorized.store(ok, std::memory_order_release);
}

inline void ClearEnemySet() {
    int next = 1 - detail::g_activeEnemyBuf.load(std::memory_order_relaxed);
    std::memset(detail::g_enemyBits[next], 0, sizeof(detail::g_enemyBits[next]));
    detail::g_activeEnemyBuf.store(next, std::memory_order_release);
    detail::g_hasAnyEnemies.store(false, std::memory_order_release);

    int nextFg = 1 - detail::g_activeForegroundBuf.load(std::memory_order_relaxed);
    std::memset(detail::g_foregroundBits[nextFg], 0, sizeof(detail::g_foregroundBits[nextFg]));
    detail::g_activeForegroundBuf.store(nextFg, std::memory_order_release);

    int nextTm = 1 - detail::g_activeTeammateBuf.load(std::memory_order_relaxed);
    std::memset(detail::g_teammateBits[nextTm], 0, sizeof(detail::g_teammateBits[nextTm]));
    detail::g_activeTeammateBuf.store(nextTm, std::memory_order_release);
    detail::g_hasAnyTeammates.store(false, std::memory_order_release);

    detail::g_plantedBombIdx.store(0u, std::memory_order_release);
    detail::g_droppedBombIdx.store(0u, std::memory_order_release);
    detail::g_localPawnIdx.store(0u, std::memory_order_release);
}

inline void PublishLocalPawnIndex(uint32_t entIdx) {
    uint32_t clean = (entIdx > 0u && entIdx < kMaxEntityIndex) ? (entIdx & 0x7FFFu) : 0u;
    detail::g_localPawnIdx.store(clean, std::memory_order_release);
}

inline void PublishTeammateIndices(const uint32_t* indices, size_t count) {
    int next = 1 - detail::g_activeTeammateBuf.load(std::memory_order_relaxed);
    uint64_t* dst = detail::g_teammateBits[next];
    std::memset(dst, 0, sizeof(detail::g_teammateBits[next]));

    bool any = false;
    if (indices && count > 0) {
        size_t lim = (count > 256u) ? 256u : count;
        for (size_t i = 0; i < lim; ++i) {
            uint32_t entIdx = indices[i] & 0x7FFFu;
            if (entIdx > 0u && entIdx < kMaxEntityIndex) {
                dst[entIdx >> 6] |= (1ULL << (entIdx & 63u));
                any = true;
            }
        }
    }
    detail::g_activeTeammateBuf.store(next, std::memory_order_release);
    detail::g_hasAnyTeammates.store(any, std::memory_order_release);
}

inline void PublishPlantedBombIndex(uint32_t entIdx) {
    uint32_t clean = (entIdx > 0u && entIdx < kMaxEntityIndex) ? (entIdx & 0x7FFFu) : 0u;
    detail::g_plantedBombIdx.store(clean, std::memory_order_release);
}

inline void PublishDroppedBombIndex(uint32_t entIdx) {
    uint32_t clean = (entIdx > 0u && entIdx < kMaxEntityIndex) ? (entIdx & 0x7FFFu) : 0u;
    detail::g_droppedBombIdx.store(clean, std::memory_order_release);
}

inline void PublishForegroundIndices(const uint32_t* indices, size_t count) {
    int next = 1 - detail::g_activeForegroundBuf.load(std::memory_order_relaxed);
    uint64_t* dst = detail::g_foregroundBits[next];
    std::memset(dst, 0, sizeof(detail::g_foregroundBits[next]));

    if (indices && count > 0) {
        size_t lim = (count > 512u) ? 512u : count;
        for (size_t i = 0; i < lim; ++i) {
            uint32_t entIdx = indices[i] & 0x7FFFu;
            if (entIdx > 0u && entIdx < kMaxEntityIndex) {
                dst[entIdx >> 6] |= (1ULL << (entIdx & 63u));
            }
        }
    }
    detail::g_activeForegroundBuf.store(next, std::memory_order_release);
}

inline void PublishEnemyIndices(const uint32_t* indices, size_t count) {
    int next = 1 - detail::g_activeEnemyBuf.load(std::memory_order_relaxed);
    uint64_t* dst = detail::g_enemyBits[next];
    std::memset(dst, 0, sizeof(detail::g_enemyBits[next]));

    bool any = false;
    if (indices && count > 0) {
        size_t lim = (count > 64u) ? 64u : count;
        for (size_t i = 0; i < lim; ++i) {
            uint32_t entIdx = indices[i] & 0x7FFFu;
            if (entIdx > 0u && entIdx < kMaxEntityIndex) {
                dst[entIdx >> 6] |= (1ULL << (entIdx & 63u));
                any = true;
            }
        }
    }
    detail::g_activeEnemyBuf.store(next, std::memory_order_release);
    detail::g_hasAnyEnemies.store(any, std::memory_order_release);
}

inline bool IsReady() {
    return detail::g_initialized.load(std::memory_order_acquire) &&
           !detail::g_shuttingDown.load(std::memory_order_acquire) &&
           detail::g_pOccludedMaterial.load(std::memory_order_acquire) != nullptr &&
           detail::g_pVisibleMaterial.load(std::memory_order_acquire) != nullptr &&
           detail::g_oDrawArray != nullptr;
}

// Called from hkPresent (render thread) to rebuild only modified Chams materials (~100ms debounced)
inline void UpdateMaterialsIfDirty() {
    if (!IsReady()) return;

    uint32_t wantVis = detail::PackColorRgba(g_Config.visuals.col_visible);
    uint32_t wantOcc = detail::PackColorRgba(g_Config.visuals.col_occluded);
    uint32_t wantSmk = detail::PackColorRgba(g_Config.visuals.col_smoke);
    int      wantSty = g_Config.visuals.chams_style;
    if (wantSty < 0 || wantSty > 4) wantSty = 0;
    int      wantNightKey   = detail::ComputeNightBoostKey();

    bool styleChanged   = (wantSty != detail::g_builtChamsStyle);
    bool nightChanged   = (wantNightKey != detail::g_builtNightKey);
    bool dirtyVis = (wantVis != detail::g_builtColVisible) || styleChanged || nightChanged;
    bool dirtyOcc = (wantOcc != detail::g_builtColOccluded) || nightChanged;
    bool dirtySmk = (wantSmk != detail::g_builtColSmoke) || nightChanged;
    if (!dirtyVis && !dirtyOcc && !dirtySmk) return;

    ULONGLONG now = GetTickCount64();
    if (now >= detail::g_lastRebuildTickMs && (now - detail::g_lastRebuildTickMs) < 100ULL) {
        return;
    }
    detail::g_lastRebuildTickMs = now;

    bool occOk = !dirtyOcc;
    bool smkOk = !dirtySmk;
    bool visOk = !dirtyVis;
    if (dirtyOcc) {
        void* pNew = nullptr;
        if (detail::BuildIgnoreZMaterialForColor(g_Config.visuals.col_occluded, wantSty, detail::g_matPrefix, pNew, detail::GetOccludedGlowGain())) {
            detail::g_pOccludedMaterial.store(pNew, std::memory_order_release);
            detail::g_builtColOccluded = wantOcc;
            occOk = true;
        }
    }
    if (dirtySmk) {
        void* pNew  = nullptr;
        void* pNewZ = nullptr;
        bool ok1 = detail::BuildIgnoreZMaterialForColor(g_Config.visuals.col_smoke, wantSty, detail::g_matPrefix, pNew);
        bool ok2 = detail::BuildSmokeZTestedMaterialForColor(g_Config.visuals.col_smoke, detail::g_matPrefix, pNewZ);
        if (ok1) detail::g_pSmokeMaterial.store(pNew, std::memory_order_release);
        if (ok2) detail::g_pSmokeZMaterial.store(pNewZ, std::memory_order_release);
        if (ok1 || ok2) {
            detail::g_builtColSmoke = wantSmk;
            smkOk = true;
        }
    }
    if (dirtyVis) {
        void* pNew = nullptr;
        if (detail::BuildVisibleMaterialForColor(g_Config.visuals.col_visible, wantSty, pNew)) {
            detail::g_pVisibleMaterial.store(pNew, std::memory_order_release);
            detail::g_builtColVisible = wantVis;
            visOk = true;
        }
    }
    if (styleChanged && visOk) {
        detail::g_builtChamsStyle = wantSty;
    }
    if (nightChanged && occOk && smkOk && visOk) {
        detail::g_builtNightKey = wantNightKey;
    }
}

inline bool Init() {
    if (detail::g_initialized.load(std::memory_order_acquire)) return true;
    detail::g_shuttingDown.store(false, std::memory_order_release);

    auto sceneModName  = ENCRYPT("scenesystem.dll");
    auto matModName    = ENCRYPT("materialsystem2.dll");
    auto tier0ModName  = ENCRYPT("tier0.dll");
    auto clientModName = ENCRYPT("client.dll");

    HMODULE hSceneSys = PatternScanner::FindModulePEB(sceneModName);
    HMODULE hMatSys   = PatternScanner::FindModulePEB(matModName);
    HMODULE hTier0    = PatternScanner::FindModulePEB(tier0ModName);
    HMODULE hClient   = PatternScanner::FindModulePEB(clientModName);
    if (!hSceneSys || !hMatSys || !hTier0) return false;
    detail::g_hSceneSysMod = hSceneSys;

    // 1. Dynamically locate CAnimatableSceneObjectDesc::DrawArray in scenesystem.dll .text
    auto drawArrayPat = ENCRYPT("48 8B C4 48 89 50 10 48 89 48 08 53 56 41 57 48 81 EC ? ? ? ? 49 63 F1 49 8B D8 4C 8B FA 83 FE 01 0F 8C");
    uintptr_t pDrawArrayFn = PatternScanner::FindPattern(sceneModName, drawArrayPat);
    if (!pDrawArrayFn) return false;

    // 2. Dynamically locate CAnimatableSceneObjectDesc VTable in .rdata and global singleton in .data
    void** pOrigVTable = detail::FindVTableForDrawArray(hSceneSys, pDrawArrayFn);
    if (!pOrigVTable) return false;

    void*** ppSingleton = detail::FindSingletonInstanceForVTable(hSceneSys, pOrigVTable);
    if (!ppSingleton) return false;

    // 3. Count valid executable vtable slots dynamically (27 slots on CS2 1.42.0.1)
    size_t slotCount = 0;
    while (slotCount < 64 &&
           detail::IsAddressInSection(hSceneSys, reinterpret_cast<uintptr_t>(pOrigVTable[slotCount]),
                                      IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_DISCARDABLE)) {
        ++slotCount;
    }
    if (slotCount < 16) return false;

    // 4. Generate randomized per-session layer & material names, then create materials BEFORE installing hooks
    detail::InitSessionNames();
    if (!detail::CreateChamsMaterials(hMatSys, hTier0)) {
        return false;
    }

    // 5. Build PAGE_READONLY SipHash-sealed shadow VTable (preserving [-1] RTTI CompleteObjectLocator) and swap
    if (!detail::g_drawShadow.Create(pOrigVTable, slotCount, kDrawArrayVTableIdx,
                                     reinterpret_cast<void*>(&detail::hkDrawArray))) {
        detail::g_pOccludedMaterial.store(nullptr, std::memory_order_release);
        detail::g_pVisibleMaterial.store(nullptr, std::memory_order_release);
        detail::g_pStencilMaskMaterial.store(nullptr, std::memory_order_release);
        return false;
    }
    void** pShadowVTable = detail::g_drawShadow.vtable;

    detail::g_ppSingletonVTable = ppSingleton;
    detail::g_pOrigVTable       = pOrigVTable;
    detail::g_oDrawArray        = reinterpret_cast<FnDrawArray>(pDrawArrayFn);

    InterlockedExchangePointer(reinterpret_cast<void* volatile*>(ppSingleton), pShadowVTable);

    // 6. Resolve CSceneWorld & CSceneAnimatableObject VTables via RTTI for enemy NO_CULL bypass,
    //    then install optional post-smoke two-layer pipeline hook (ChamsOccDraw + ChamsVisDraw after OverlaySmoke).
    {
        auto sSceneWorldRtti = ENCRYPT(".?AVCSceneWorld@@");
        auto sAnimObjRtti    = ENCRYPT(".?AVCSceneAnimatableObject@@");
        detail::g_pSceneWorldVTable    = detail::FindVTableByRttiName(hSceneSys, (const char*)sSceneWorldRtti);
        detail::g_pAnimatableObjVTable = detail::FindVTableByRttiName(hSceneSys, (const char*)sAnimObjRtti);
    }
    if (hClient) {
        detail::InstallPipelineHook(hClient);
    }

    Wallbang::SetStencilFastMode(
        detail::g_pipelineHookActive.load(std::memory_order_acquire) &&
        detail::g_wsdReady.load(std::memory_order_acquire));
    detail::g_initialized.store(true, std::memory_order_release);
    return true;
}

inline bool VerifyIntegrity() {
    if (!detail::g_initialized.load(std::memory_order_acquire) ||
        detail::g_shuttingDown.load(std::memory_order_acquire)) {
        return true;
    }
    if (!detail::g_drawShadow.Verify()) {
        Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
        return false;
    }
    if (!detail::g_pipelineShadow.Verify()) {
        Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
        return false;
    }
    if (!detail::g_sceneViewShadow.Verify()) {
        Aegis::ReportTamper(Aegis::TR_VMT_HOOK_TAMPERED);
        return false;
    }
    return true;
}

inline void BeginShutdown() {
    detail::g_shuttingDown.store(true, std::memory_order_release);
    detail::g_pipelineHookActive.store(false, std::memory_order_release);
    detail::g_sessionAuthorized.store(false, std::memory_order_release);
    detail::RestoreAllTrackedNoCull();
    ClearEnemySet();
}

inline bool Shutdown() {
    BeginShutdown();

    // 1. Unhook CRenderingPipelineCsgo FIRST (keeping ring buffer intact while in-flight frames finish!)
    bool pipelineDrained = detail::UninstallPipelineHook(true);

    // 2. Restore CAnimatableSceneObjectDesc VTable after in-flight post-smoke layers have drained
    bool drawRestored = true;
    if (detail::g_ppSingletonVTable && detail::g_pOrigVTable && detail::g_drawShadow.IsValid()) {
        void** pShadowVt = detail::g_drawShadow.vtable;
        void* prev = InterlockedCompareExchangePointer(
            reinterpret_cast<void* volatile*>(detail::g_ppSingletonVTable),
            detail::g_pOrigVTable,
            pShadowVt);
        drawRestored = (prev == pShadowVt || prev == detail::g_pOrigVTable);
    }

    // Drain any in-flight hkDrawArray callbacks before clearing ring buffer & freeing shadow VTable
    for (int i = 0; i < 200 && detail::g_inCallbacks.load(std::memory_order_acquire) > 0; ++i) {
        Sleep(5);
    }
    Sleep(60);

    bool drained = pipelineDrained && drawRestored && (detail::g_inCallbacks.load(std::memory_order_acquire) == 0);
    if (drained) {
        detail::g_drawShadow.Destroy();
    }

    detail::ClearPostSmokeLayerRing();
    Wallbang::SetStencilFastMode(false);

    detail::g_initialized.store(false, std::memory_order_release);
    detail::ClearMaterialTagCache();
    detail::g_pOccludedMaterial.store(nullptr, std::memory_order_release);
    detail::g_pSmokeMaterial.store(nullptr, std::memory_order_release);
    detail::g_pSmokeZMaterial.store(nullptr, std::memory_order_release);
    detail::g_pVisibleMaterial.store(nullptr, std::memory_order_release);
    detail::g_pBombMaterial.store(nullptr, std::memory_order_release);
    detail::g_pDroppedBombMaterial.store(nullptr, std::memory_order_release);
    detail::g_pStencilMaskMaterial.store(nullptr, std::memory_order_release);
    detail::g_plantedBombIdx.store(0u, std::memory_order_release);
    detail::g_droppedBombIdx.store(0u, std::memory_order_release);
    detail::g_localPawnIdx.store(0u, std::memory_order_release);
    ClearEnemySet();
    detail::g_ppSingletonVTable = nullptr;
    detail::g_pOrigVTable = nullptr;
    detail::g_oDrawArray = nullptr;
    detail::RestoreAllTrackedNoCull();
    detail::g_pSceneWorldVTable    = nullptr;
    detail::g_pAnimatableObjVTable = nullptr;
    SecureZeroMemory(detail::g_preLayerName, sizeof(detail::g_preLayerName));
    SecureZeroMemory(detail::g_wsdLayerName, sizeof(detail::g_wsdLayerName));
    SecureZeroMemory(detail::g_occLayerName, sizeof(detail::g_occLayerName));
    SecureZeroMemory(detail::g_visLayerName, sizeof(detail::g_visLayerName));
    SecureZeroMemory(detail::g_nightLayerName, sizeof(detail::g_nightLayerName));
    SecureZeroMemory(detail::g_matPrefix, sizeof(detail::g_matPrefix));
    detail::g_preLayerNameLen = 0u;
    detail::g_occLayerNameLen = 0u;
    detail::g_visLayerNameLen = 0u;
    detail::g_hSceneSysMod = nullptr;
    return drained;
}

} // namespace Chams
