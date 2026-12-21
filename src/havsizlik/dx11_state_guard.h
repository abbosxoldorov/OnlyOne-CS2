#pragma once
#include <d3d11.h>
#include <cstdint>

// =============================================================================
// Dx11StateGuard: Lightweight RAII D3D11 Render-Target Backup & Restore
//
// ImGui_ImplDX11_RenderDrawData already saves and restores RS, Blend, DepthStencil,
// VS/PS shaders, InputLayout, Topology, PS SRV0, PS Sampler0, Viewports, and
// ScissorRects. This guard preserves OMRenderTargets (RTV + DSV) without
// duplicating those 11 D3D11 COM Get/Set/Release calls on every Present frame.
// =============================================================================

namespace GraphicsGuard {

    class Dx11StateGuard {
    public:
        explicit Dx11StateGuard(ID3D11DeviceContext* ctx) : m_ctx(ctx) {
            if (!m_ctx) return;
            m_ctx->OMGetRenderTargets(1, &m_rtv, &m_dsv);
            m_captured = true;
        }

        ~Dx11StateGuard() {
            Restore();
        }

        Dx11StateGuard(const Dx11StateGuard&) = delete;
        Dx11StateGuard& operator=(const Dx11StateGuard&) = delete;

        void Restore() {
            if (!m_captured || !m_ctx) return;
            m_captured = false;
            m_ctx->OMSetRenderTargets(1, &m_rtv, m_dsv);
            SafeRelease(m_rtv);
            SafeRelease(m_dsv);
        }

    private:
        template<typename T>
        static void SafeRelease(T*& ptr) {
            if (ptr) {
                ptr->Release();
                ptr = nullptr;
            }
        }

        ID3D11DeviceContext*    m_ctx = nullptr;
        bool                    m_captured = false;
        ID3D11RenderTargetView* m_rtv = nullptr;
        ID3D11DepthStencilView* m_dsv = nullptr;
    };

} // namespace GraphicsGuard
