#pragma once
// Compile-time polymorphic ARX+SplitMix64 string encryption with automatic volatile stack wipe

#include <cstddef>
#include <cstdint>
#include <utility>

#ifndef BUILD_SEED
#define BUILD_SEED 0x4D9E3779u
#endif

namespace enc {

constexpr uint64_t SplitMix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

constexpr uint64_t ArxRound(uint64_t a, uint64_t b) {
    a = (a + b) ^ ((a << 13) | (a >> 51));
    b = (b * 0x9E3779B97F4A7C15ULL) ^ ((b << 29) | (b >> 35));
    return SplitMix64(a ^ b);
}

template<size_t N, uint32_t Seed>
struct EncryptedString {
    char data[N]{};

    static constexpr char KeyByte(size_t i) {
        uint64_t st = ArxRound(
            static_cast<uint64_t>(Seed) ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL),
            static_cast<uint64_t>(N) ^ 0xA55A3C3C69691337ULL);
        return static_cast<char>((st & 0xFFu) | 1u);
    }

    constexpr EncryptedString(const char (&str)[N]) {
        for (size_t i = 0; i < N; i++) {
            uint8_t k = static_cast<uint8_t>(KeyByte(i));
            uint8_t rot = static_cast<uint8_t>(1u + ((i * 3u + Seed) % 7u));
            uint8_t c = static_cast<uint8_t>(str[i]) ^ k;
            c = static_cast<uint8_t>((c << rot) | (c >> (8u - rot)));
            data[i] = static_cast<char>(c ^ static_cast<uint8_t>(k * 0x5Du));
        }
    }

    void decrypt(char* out) const {
        for (size_t i = 0; i < N; i++) {
            uint8_t k = static_cast<uint8_t>(KeyByte(i));
            uint8_t rot = static_cast<uint8_t>(1u + ((i * 3u + Seed) % 7u));
            uint8_t c = static_cast<uint8_t>(data[i]) ^ static_cast<uint8_t>(k * 0x5Du);
            c = static_cast<uint8_t>((c >> rot) | (c << (8u - rot)));
            out[i] = static_cast<char>(c ^ k);
        }
    }
};

template<size_t N, uint32_t Seed>
struct Decrypted {
    char buf[N];
    Decrypted(const EncryptedString<N, Seed>& enc) { enc.decrypt(buf); }
    ~Decrypted() {
        volatile char* p = buf;
        for (size_t i = 0; i < N; ++i) p[i] = 0;
    }
    operator const char*() const { return buf; }
    operator const wchar_t*() const = delete;
};

template<size_t N, uint32_t Seed>
struct EncryptedWString {
    wchar_t data[N]{};

    static constexpr wchar_t KeyWord(size_t i) {
        uint64_t st = ArxRound(
            static_cast<uint64_t>(Seed) ^ (static_cast<uint64_t>(i) * 0xBF58476D1CE4E5B9ULL),
            static_cast<uint64_t>(N) ^ 0x5AA5C3C396967331ULL);
        return static_cast<wchar_t>((st & 0xFFFFu) | 1u);
    }

    constexpr EncryptedWString(const wchar_t (&str)[N]) {
        for (size_t i = 0; i < N; i++) {
            data[i] = str[i] ^ KeyWord(i);
        }
    }

    void decrypt(wchar_t* out) const {
        for (size_t i = 0; i < N; i++) {
            out[i] = data[i] ^ KeyWord(i);
        }
    }
};

template<size_t N, uint32_t Seed>
struct DecryptedW {
    wchar_t buf[N];
    DecryptedW(const EncryptedWString<N, Seed>& enc) { enc.decrypt(buf); }
    ~DecryptedW() {
        volatile wchar_t* p = buf;
        for (size_t i = 0; i < N; ++i) p[i] = 0;
    }
    operator const wchar_t*() const { return buf; }
};

} // namespace enc

#define ENCRYPT(str) ([&]() { \
        constexpr uint32_t _seed = static_cast<uint32_t>(BUILD_SEED ^ (__LINE__ * 0x45D9F3Bu) ^ (__COUNTER__ * 0x9E3779B9u)); \
        constexpr enc::EncryptedString<sizeof(str), _seed> _enc(str); \
        return enc::Decrypted<sizeof(str), _seed>(_enc); \
    }())

#define ENCRYPTW(str) ([&]() { \
        constexpr uint32_t _seed = static_cast<uint32_t>(BUILD_SEED ^ (__LINE__ * 0x45D9F3Bu) ^ (__COUNTER__ * 0x9E3779B9u)); \
        constexpr enc::EncryptedWString<sizeof(str)/sizeof(wchar_t), _seed> _enc(str); \
        return enc::DecryptedW<sizeof(str)/sizeof(wchar_t), _seed>(_enc); \
    }())
