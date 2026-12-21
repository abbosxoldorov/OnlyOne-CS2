#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

// ============================================================================
// Pure C++20 Cryptographic Core (Zero External Dependencies)
// - FIPS 180-4 SHA-256
// - RFC 2104 HMAC-SHA256
// - RFC 8439 ChaCha20 Stream Cipher
// - SipHash-2-4 Keyed 64-bit PRF
// - SplitMix64 & Constant-Time Helpers
// ============================================================================

namespace HavsizCrypto {

    inline uint32_t RotL32(uint32_t v, int n) {
        return (v << n) | (v >> (32 - n));
    }

    inline uint32_t RotR32(uint32_t v, int n) {
        return (v >> n) | (v << (32 - n));
    }

    inline uint64_t RotL64(uint64_t v, int n) {
        return (v << n) | (v >> (64 - n));
    }

    inline uint32_t Load32LE(const uint8_t* p) {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }

    inline uint32_t Load32BE(const uint8_t* p) {
        return (static_cast<uint32_t>(p[0]) << 24) |
               (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) |
               static_cast<uint32_t>(p[3]);
    }

    inline uint64_t Load64LE(const uint8_t* p) {
        return static_cast<uint64_t>(p[0]) |
               (static_cast<uint64_t>(p[1]) << 8) |
               (static_cast<uint64_t>(p[2]) << 16) |
               (static_cast<uint64_t>(p[3]) << 24) |
               (static_cast<uint64_t>(p[4]) << 32) |
               (static_cast<uint64_t>(p[5]) << 40) |
               (static_cast<uint64_t>(p[6]) << 48) |
               (static_cast<uint64_t>(p[7]) << 56);
    }

    inline void Store32LE(uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>(v & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    }

    inline void Store32BE(uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[3] = static_cast<uint8_t>(v & 0xFFu);
    }

    inline void Store64BE(uint8_t* p, uint64_t v) {
        p[0] = static_cast<uint8_t>((v >> 56) & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 48) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 40) & 0xFFu);
        p[3] = static_cast<uint8_t>((v >> 32) & 0xFFu);
        p[4] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        p[5] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[6] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[7] = static_cast<uint8_t>(v & 0xFFu);
    }

    inline void SecureWipe(void* ptr, size_t len) {
        if (!ptr || len == 0) return;
        volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
        for (size_t i = 0; i < len; ++i) {
            p[i] = 0;
        }
    }

    inline bool ConstantTimeEqual(const void* a, const void* b, size_t len) {
        if (!a || !b) return false;
        const auto* pa = static_cast<const volatile uint8_t*>(a);
        const auto* pb = static_cast<const volatile uint8_t*>(b);
        uint8_t diff = 0;
        for (size_t i = 0; i < len; ++i) {
            diff |= static_cast<uint8_t>(pa[i] ^ pb[i]);
        }
        return diff == 0;
    }

    inline uint64_t SplitMix64(uint64_t x) {
        x += 0x9E3779B97F4A7C15ULL;
        x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
        x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
        return x ^ (x >> 31);
    }

    // ========================================================================
    // SipHash-2-4 (128-bit key -> 64-bit keyed PRF)
    // ========================================================================
    inline void SipRound(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) {
        v0 += v1; v1 = RotL64(v1, 13); v1 ^= v0; v0 = RotL64(v0, 32);
        v2 += v3; v3 = RotL64(v3, 16); v3 ^= v2;
        v0 += v3; v3 = RotL64(v3, 21); v3 ^= v0;
        v2 += v1; v1 = RotL64(v1, 17); v1 ^= v2; v2 = RotL64(v2, 32);
    }

    inline uint64_t SipHash24(const void* data, size_t len, uint64_t k0, uint64_t k1) {
        uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
        uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
        uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
        uint64_t v3 = 0x7465646279746573ULL ^ k1;

        const auto* in = static_cast<const uint8_t*>(data);
        const size_t blocks = len / 8;
        for (size_t i = 0; i < blocks; ++i) {
            uint64_t m = Load64LE(in + i * 8);
            v3 ^= m;
            SipRound(v0, v1, v2, v3);
            SipRound(v0, v1, v2, v3);
            v0 ^= m;
        }

        uint64_t b = static_cast<uint64_t>(len & 0xFFu) << 56;
        const size_t tail = blocks * 8;
        switch (len & 7u) {
            case 7: b |= static_cast<uint64_t>(in[tail + 6]) << 48; [[fallthrough]];
            case 6: b |= static_cast<uint64_t>(in[tail + 5]) << 40; [[fallthrough]];
            case 5: b |= static_cast<uint64_t>(in[tail + 4]) << 32; [[fallthrough]];
            case 4: b |= static_cast<uint64_t>(in[tail + 3]) << 24; [[fallthrough]];
            case 3: b |= static_cast<uint64_t>(in[tail + 2]) << 16; [[fallthrough]];
            case 2: b |= static_cast<uint64_t>(in[tail + 1]) << 8;  [[fallthrough]];
            case 1: b |= static_cast<uint64_t>(in[tail + 0]);       [[fallthrough]];
            case 0: break;
        }

        v3 ^= b;
        SipRound(v0, v1, v2, v3);
        SipRound(v0, v1, v2, v3);
        v0 ^= b;

        v2 ^= 0xFFULL;
        SipRound(v0, v1, v2, v3);
        SipRound(v0, v1, v2, v3);
        SipRound(v0, v1, v2, v3);
        SipRound(v0, v1, v2, v3);
        return v0 ^ v1 ^ v2 ^ v3;
    }

    inline uint64_t SipHashU64(uint64_t value, uint64_t k0, uint64_t k1) {
        uint8_t buf[8];
        for (int i = 0; i < 8; ++i) {
            buf[i] = static_cast<uint8_t>((value >> (i * 8)) & 0xFFu);
        }
        return SipHash24(buf, sizeof(buf), k0, k1);
    }

    // ========================================================================
    // FIPS 180-4 SHA-256
    // ========================================================================
    class Sha256 {
    private:
        uint32_t m_state[8]{};
        uint64_t m_bitLen = 0;
        uint8_t  m_buf[64]{};
        size_t   m_bufLen = 0;

        static void Transform(uint32_t state[8], const uint8_t block[64]) {
            static constexpr uint32_t K[64] = {
                0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
                0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
                0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
                0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
                0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
                0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
                0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
                0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
            };
            uint32_t w[64];
            for (int i = 0; i < 16; ++i) {
                w[i] = Load32BE(block + i * 4);
            }
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = RotR32(w[i - 15], 7) ^ RotR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint32_t s1 = RotR32(w[i - 2], 17) ^ RotR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
            uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = RotR32(e, 6) ^ RotR32(e, 11) ^ RotR32(e, 25);
                uint32_t ch = (e & f) ^ ((~e) & g);
                uint32_t temp1 = h + S1 + ch + K[i] + w[i];
                uint32_t S0 = RotR32(a, 2) ^ RotR32(a, 13) ^ RotR32(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t temp2 = S0 + maj;
                h = g; g = f; f = e; e = d + temp1;
                d = c; c = b; b = a; a = temp1 + temp2;
            }
            state[0] += a; state[1] += b; state[2] += c; state[3] += d;
            state[4] += e; state[5] += f; state[6] += g; state[7] += h;
            SecureWipe(w, sizeof(w));
        }

    public:
        Sha256() { Reset(); }
        ~Sha256() { Wipe(); }

        void Reset() {
            m_state[0] = 0x6a09e667u; m_state[1] = 0xbb67ae85u;
            m_state[2] = 0x3c6ef372u; m_state[3] = 0xa54ff53au;
            m_state[4] = 0x510e527fu; m_state[5] = 0x9b05688cu;
            m_state[6] = 0x1f83d9abu; m_state[7] = 0x5be0cd19u;
            m_bitLen = 0;
            m_bufLen = 0;
            SecureWipe(m_buf, sizeof(m_buf));
        }

        void Update(const void* data, size_t len) {
            if (!data || len == 0) return;
            const auto* bytes = static_cast<const uint8_t*>(data);
            m_bitLen += static_cast<uint64_t>(len) * 8ULL;

            size_t offset = 0;
            if (m_bufLen > 0) {
                size_t need = 64 - m_bufLen;
                size_t take = (len < need) ? len : need;
                memcpy(m_buf + m_bufLen, bytes, take);
                m_bufLen += take;
                offset += take;
                if (m_bufLen == 64) {
                    Transform(m_state, m_buf);
                    m_bufLen = 0;
                }
            }
            while (offset + 64 <= len) {
                Transform(m_state, bytes + offset);
                offset += 64;
            }
            if (offset < len) {
                m_bufLen = len - offset;
                memcpy(m_buf, bytes + offset, m_bufLen);
            }
        }

        void Final(uint8_t outDigest[32]) {
            m_buf[m_bufLen++] = 0x80u;
            if (m_bufLen > 56) {
                while (m_bufLen < 64) m_buf[m_bufLen++] = 0;
                Transform(m_state, m_buf);
                m_bufLen = 0;
            }
            while (m_bufLen < 56) m_buf[m_bufLen++] = 0;
            Store64BE(m_buf + 56, m_bitLen);
            Transform(m_state, m_buf);
            for (int i = 0; i < 8; ++i) {
                Store32BE(outDigest + i * 4, m_state[i]);
            }
            Wipe();
        }

        void Wipe() {
            SecureWipe(m_state, sizeof(m_state));
            SecureWipe(m_buf, sizeof(m_buf));
            m_bitLen = 0;
            m_bufLen = 0;
        }

        static void Compute(const void* data, size_t len, uint8_t outDigest[32]) {
            Sha256 ctx;
            ctx.Update(data, len);
            ctx.Final(outDigest);
        }
    };

    // ========================================================================
    // RFC 2104 HMAC-SHA256
    // ========================================================================
    class HmacSha256 {
    private:
        Sha256  m_inner;
        uint8_t m_outerPad[64]{};

    public:
        HmacSha256(const void* key, size_t keyLen) { Init(key, keyLen); }
        ~HmacSha256() { SecureWipe(m_outerPad, sizeof(m_outerPad)); }

        void Init(const void* key, size_t keyLen) {
            uint8_t keyBlock[64]{};
            if (key && keyLen > 64) {
                Sha256::Compute(key, keyLen, keyBlock);
            } else if (key && keyLen > 0) {
                memcpy(keyBlock, key, keyLen);
            }
            uint8_t innerPad[64];
            for (int i = 0; i < 64; ++i) {
                innerPad[i]   = keyBlock[i] ^ 0x36u;
                m_outerPad[i] = keyBlock[i] ^ 0x5Cu;
            }
            m_inner.Reset();
            m_inner.Update(innerPad, 64);
            SecureWipe(keyBlock, sizeof(keyBlock));
            SecureWipe(innerPad, sizeof(innerPad));
        }

        void Update(const void* data, size_t len) {
            m_inner.Update(data, len);
        }

        void Final(uint8_t outMac[32]) {
            uint8_t innerHash[32];
            m_inner.Final(innerHash);
            Sha256 outer;
            outer.Update(m_outerPad, 64);
            outer.Update(innerHash, 32);
            outer.Final(outMac);
            SecureWipe(innerHash, sizeof(innerHash));
            SecureWipe(m_outerPad, sizeof(m_outerPad));
        }

        static void Compute(const void* key, size_t keyLen, const void* data, size_t dataLen, uint8_t outMac[32]) {
            HmacSha256 mac(key, keyLen);
            mac.Update(data, dataLen);
            mac.Final(outMac);
        }
    };

    // ========================================================================
    // RFC 8439 ChaCha20 Stream Cipher
    // ========================================================================
    class ChaCha20 {
    private:
        static inline void QuarterRound(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
            a += b; d ^= a; d = RotL32(d, 16);
            c += d; b ^= c; b = RotL32(b, 12);
            a += b; d ^= a; d = RotL32(d, 8);
            c += d; b ^= c; b = RotL32(b, 7);
        }

    public:
        static void Block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t outStream[64]) {
            uint32_t state[16] = {
                0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
                Load32LE(key + 0),  Load32LE(key + 4),  Load32LE(key + 8),  Load32LE(key + 12),
                Load32LE(key + 16), Load32LE(key + 20), Load32LE(key + 24), Load32LE(key + 28),
                counter,
                Load32LE(nonce + 0), Load32LE(nonce + 4), Load32LE(nonce + 8)
            };
            uint32_t x[16];
            memcpy(x, state, sizeof(x));
            for (int i = 0; i < 10; ++i) {
                QuarterRound(x[0], x[4], x[8],  x[12]);
                QuarterRound(x[1], x[5], x[9],  x[13]);
                QuarterRound(x[2], x[6], x[10], x[14]);
                QuarterRound(x[3], x[7], x[11], x[15]);
                QuarterRound(x[0], x[5], x[10], x[15]);
                QuarterRound(x[1], x[6], x[11], x[12]);
                QuarterRound(x[2], x[7], x[8],  x[13]);
                QuarterRound(x[3], x[4], x[9],  x[14]);
            }
            for (int i = 0; i < 16; ++i) {
                Store32LE(outStream + i * 4, x[i] + state[i]);
            }
            SecureWipe(state, sizeof(state));
            SecureWipe(x, sizeof(x));
        }

        static void Crypt(const uint8_t key[32], uint32_t initialCounter, const uint8_t nonce[12],
                          const uint8_t* in, uint8_t* out, size_t len) {
            uint8_t keystream[64];
            size_t offset = 0;
            uint32_t counter = initialCounter;
            while (offset < len) {
                Block(key, counter, nonce, keystream);
                size_t take = (len - offset < 64) ? (len - offset) : 64;
                for (size_t i = 0; i < take; ++i) {
                    out[offset + i] = in[offset + i] ^ keystream[i];
                }
                offset += take;
                ++counter;
            }
            SecureWipe(keystream, sizeof(keystream));
        }
    };

    // Derive deterministic 256-bit build root key from OO_BUILD_KEY_HEX (64 hex chars) or BUILD_SEED
    inline void DeriveBuildMasterKey(uint32_t seed, const char* hexKey64, uint8_t outKey[32]) {
        Sha256 kdf;
        const char domain[] = "OOND_V2_MASTER_KDF";
        kdf.Update(domain, sizeof(domain) - 1);
        uint8_t seedLe[4];
        Store32LE(seedLe, seed);
        kdf.Update(seedLe, sizeof(seedLe));
        if (hexKey64) {
            size_t hexLen = 0;
            while (hexKey64[hexLen] != '\0' && hexLen < 128) ++hexLen;
            if (hexLen >= 64) {
                uint8_t raw[32]{};
                auto hexNibble = [](char c) -> int {
                    if (c >= '0' && c <= '9') return c - '0';
                    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                    return -1;
                };
                bool ok = true;
                for (size_t i = 0; i < 32; ++i) {
                    int hi = hexNibble(hexKey64[i * 2]);
                    int lo = hexNibble(hexKey64[i * 2 + 1]);
                    if (hi < 0 || lo < 0) { ok = false; break; }
                    raw[i] = static_cast<uint8_t>((hi << 4) | lo);
                }
                if (ok) {
                    kdf.Update(raw, sizeof(raw));
                }
                SecureWipe(raw, sizeof(raw));
            }
        }
        kdf.Final(outKey);
    }

    inline void DerivePakKeys(uint32_t seed, const char* hexKey64, const uint8_t salt[16],
                              uint8_t outEncKey[32], uint8_t outMacKey[32]) {
        uint8_t master[32];
        DeriveBuildMasterKey(seed, hexKey64, master);
        {
            const char encLabel[] = "OOND_V2_CHACHA20_KEY";
            HmacSha256 h(master, sizeof(master));
            h.Update(encLabel, sizeof(encLabel) - 1);
            h.Update(salt, 16);
            h.Final(outEncKey);
        }
        {
            const char macLabel[] = "OOND_V2_HMAC_KEY";
            HmacSha256 h(master, sizeof(master));
            h.Update(macLabel, sizeof(macLabel) - 1);
            h.Update(salt, 16);
            h.Final(outMacKey);
        }
        SecureWipe(master, sizeof(master));
    }

} // namespace HavsizCrypto
