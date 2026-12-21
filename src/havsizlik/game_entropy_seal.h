#pragma once
#include <windows.h>
#include <cstdint>
#include <intrin.h>
#include "../encrypt.h"
#include "crypto_core.h"
#include "execution_hooking/dxgi_memory_resolver.h"

// =============================================================================
// GameEntropySeal: Live CS2 .text/.rdata Byte-Derived Runtime Keying
//
// Samples live read-only code/data bytes and PE metadata from CS2's loaded
// modules (client.dll, rendersystemdx11.dll, engine2.dll, schemasystem.dll)
// and folds them via SipHash-2-4 + SplitMix64 into per-session runtime keys.
// =============================================================================

namespace GameEntropySeal {

    inline uint64_t SampleModuleBytes(const char* modName, uint64_t acc) {
        ExecutionHooking::DxgiMemoryResolver::ModuleRange m{};
        if (!ExecutionHooking::DxgiMemoryResolver::GetModuleRangePEB(modName, m)) return acc;
        acc = HavsizCrypto::SplitMix64(acc ^ m.base ^ (static_cast<uint64_t>(m.timeStamp) << 32) ^ m.imageSize);
        if (m.textStart && m.textEnd > m.textStart + 0x200) {
            uint8_t sample[64]{};
            size_t span = static_cast<size_t>(m.textEnd - m.textStart - 64);
            size_t off  = static_cast<size_t>(HavsizCrypto::SplitMix64(acc ^ __rdtsc()) % span);
            if (ExecutionHooking::DxgiMemoryResolver::IsReadable(reinterpret_cast<const void*>(m.textStart + off), sizeof(sample))) {
                std::memcpy(sample, reinterpret_cast<const void*>(m.textStart + off), sizeof(sample));
                acc ^= HavsizCrypto::SipHash24(sample, sizeof(sample), acc | 1ULL, HavsizCrypto::SplitMix64(acc) | 1ULL);
            }
        }
        return HavsizCrypto::SplitMix64(acc);
    }

    inline uint64_t DeriveSessionKey() {
        uint64_t seed = __rdtsc() ^ GetTickCount64() ^ static_cast<uint64_t>(GetCurrentProcessId());
        seed = SampleModuleBytes(ENCRYPT("client.dll"), seed);
        seed = SampleModuleBytes(ENCRYPT("rendersystemdx11.dll"), seed);
        seed = SampleModuleBytes(ENCRYPT("engine2.dll"), seed);
        seed = SampleModuleBytes(ENCRYPT("schemasystem.dll"), seed);
        seed = SampleModuleBytes(ENCRYPT("inputsystem.dll"), seed);
        seed = SampleModuleBytes(ENCRYPT("scenesystem.dll"), seed);
        seed = SampleModuleBytes(ENCRYPT("materialsystem2.dll"), seed);
        seed = SampleModuleBytes(ENCRYPT("SDL3.dll"), seed);
        seed = SampleModuleBytes(ENCRYPT("tier0.dll"), seed);
        return (HavsizCrypto::SplitMix64(seed) | 0x10001ULL);
    }

} // namespace GameEntropySeal
