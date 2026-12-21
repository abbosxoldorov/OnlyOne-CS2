#pragma once
// =====================================================================
// ExLoader Free Edition — Offline Auth Stub (Zero Network / Zero HWID)
// =====================================================================
#include <atomic>
#include <cstdint>
#include <string>

namespace auth {
    inline std::atomic<bool>      IsAuthenticated{true};
    inline std::atomic<bool>      IsLifetimeKey{true};
    inline std::atomic<unsigned long long> LoginTick{0ULL};
    inline std::atomic<long long> InitialMinutes{0LL};
    inline std::atomic<long long> MinutesLeft{0LL};
    inline std::atomic<bool>      g_loginInProgress{false};
    inline std::atomic<bool>      g_loginSuccessPending{false};
    inline std::atomic<bool>      g_lastErrorWasServerReject{false};

    inline void SetStatusMessage(const std::string&) {}
    inline std::string GetStatusMessage() { return {}; }
    inline std::string TrimKey(const std::string& raw) { return raw; }

    inline bool VerifySession() { return true; }
    inline void InvalidateSession() {}
    inline void RotateSessionShards(uint64_t) {}
    inline void StartAsyncLogin(const std::string&) {}
    inline void WaitForAsyncLogin() {}
}
