#pragma once
#include <windows.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <cstdint>
#include <cstring>
#include "encrypt.h"
#include "lazy_importer.h"
#include "indirect_syscall.h"

// =====================================================================
// StealthAPI: Zero-IAT PEB + IndirectSyscall Wrappers
// Eliminates sensitive Win32 imports (GetAsyncKeyState, SendInput,
// VirtualLock, SetWindowDisplayAffinity, SetWindowLongPtr, ShellExecute,
// CreateFileMappingW, CryptProtectData, etc.) from DLL/EXE IAT tables.
// =====================================================================

namespace StealthAPI {

inline HMODULE EnsureModule(uint32_t modHash, const char* encName) {
    HMODULE mod = li::get_module(modHash);
    if (mod) return mod;
    using pLoadLibraryA = HMODULE(WINAPI*)(LPCSTR);
    static pLoadLibraryA s_loadLib = nullptr;
    if (!s_loadLib) {
        s_loadLib = reinterpret_cast<pLoadLibraryA>(LI_API("kernel32.dll", LoadLibraryA));
    }
    return (s_loadLib && encName) ? s_loadLib(encName) : nullptr;
}

inline HMODULE LoadDllHidden(const char* namePlainAlreadyEncrypted) {
    using pLoadLibraryA = HMODULE(WINAPI*)(LPCSTR);
    static pLoadLibraryA s_loadLib = nullptr;
    if (!s_loadLib) {
        s_loadLib = reinterpret_cast<pLoadLibraryA>(LI_API("kernel32.dll", LoadLibraryA));
    }
    return (s_loadLib && namePlainAlreadyEncrypted) ? s_loadLib(namePlainAlreadyEncrypted) : nullptr;
}

inline bool IsKeyDown(int vk) {
    if (vk <= 0 || vk >= 256) return false;
    using pGetAsyncKeyState = SHORT(WINAPI*)(int);
    static pGetAsyncKeyState s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pGetAsyncKeyState>(LI_API("user32.dll", GetAsyncKeyState));
    return s_fn ? ((s_fn(vk) & 0x8000) != 0) : false;
}

inline bool IsProcessForeground() {
    using pGetFg  = HWND(WINAPI*)();
    using pGetPid = DWORD(WINAPI*)(HWND, LPDWORD);
    static pGetFg  s_fg  = nullptr;
    static pGetPid s_pid = nullptr;
    if (!s_fg)  s_fg  = reinterpret_cast<pGetFg>(LI_API("user32.dll", GetForegroundWindow));
    if (!s_pid) s_pid = reinterpret_cast<pGetPid>(LI_API("user32.dll", GetWindowThreadProcessId));
    if (!s_fg || !s_pid) return false;
    HWND fg = s_fg();
    if (!fg) return false;
    DWORD fgPid = 0;
    s_pid(fg, &fgPid);
    return fgPid == GetCurrentProcessId();
}

inline UINT SendInputSafe(UINT count, LPINPUT inputs, int cbSize) {
    using pSendInput = UINT(WINAPI*)(UINT, LPINPUT, int);
    static pSendInput s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pSendInput>(LI_API("user32.dll", SendInput));
    return s_fn ? s_fn(count, inputs, cbSize) : 0;
}

inline BOOL SetWindowDisplayAffinitySafe(HWND hwnd, DWORD affinity) {
    using pFn = BOOL(WINAPI*)(HWND, DWORD);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", SetWindowDisplayAffinity));
    return s_fn ? s_fn(hwnd, affinity) : FALSE;
}

inline BOOL IsWindowUnicodeSafe(HWND hwnd) {
    using pFn = BOOL(WINAPI*)(HWND);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", IsWindowUnicode));
    return s_fn ? s_fn(hwnd) : FALSE;
}

inline LONG_PTR SetWindowLongPtrNativeSafe(HWND hwnd, int idx, LONG_PTR val) {
    using pFn = LONG_PTR(WINAPI*)(HWND, int, LONG_PTR);
    if (IsWindowUnicodeSafe(hwnd)) {
        static pFn s_fnW = nullptr;
        if (!s_fnW) s_fnW = reinterpret_cast<pFn>(LI_API("user32.dll", SetWindowLongPtrW));
        return s_fnW ? s_fnW(hwnd, idx, val) : 0;
    }
    static pFn s_fnA = nullptr;
    if (!s_fnA) s_fnA = reinterpret_cast<pFn>(LI_API("user32.dll", SetWindowLongPtrA));
    return s_fnA ? s_fnA(hwnd, idx, val) : 0;
}

inline LONG_PTR SetWindowLongPtrSafe(HWND hwnd, int idx, LONG_PTR val) {
    return SetWindowLongPtrNativeSafe(hwnd, idx, val);
}

inline LONG_PTR GetWindowLongPtrNativeSafe(HWND hwnd, int idx) {
    using pFn = LONG_PTR(WINAPI*)(HWND, int);
    if (IsWindowUnicodeSafe(hwnd)) {
        static pFn s_fnW = nullptr;
        if (!s_fnW) s_fnW = reinterpret_cast<pFn>(LI_API("user32.dll", GetWindowLongPtrW));
        return s_fnW ? s_fnW(hwnd, idx) : 0;
    }
    static pFn s_fnA = nullptr;
    if (!s_fnA) s_fnA = reinterpret_cast<pFn>(LI_API("user32.dll", GetWindowLongPtrA));
    return s_fnA ? s_fnA(hwnd, idx) : 0;
}

inline LONG_PTR GetWindowLongPtrSafe(HWND hwnd, int idx) {
    return GetWindowLongPtrNativeSafe(hwnd, idx);
}

inline LRESULT CallWindowProcNativeSafe(WNDPROC prevWndFunc, HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    using pFn = LRESULT(WINAPI*)(WNDPROC, HWND, UINT, WPARAM, LPARAM);
    if (IsWindowUnicodeSafe(hwnd)) {
        static pFn s_fnW = nullptr;
        if (!s_fnW) s_fnW = reinterpret_cast<pFn>(LI_API("user32.dll", CallWindowProcW));
        return s_fnW ? s_fnW(prevWndFunc, hwnd, msg, wParam, lParam) : 0;
    }
    static pFn s_fnA = nullptr;
    if (!s_fnA) s_fnA = reinterpret_cast<pFn>(LI_API("user32.dll", CallWindowProcA));
    return s_fnA ? s_fnA(prevWndFunc, hwnd, msg, wParam, lParam) : 0;
}

inline LRESULT CallWindowProcSafe(WNDPROC prevWndFunc, HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    return CallWindowProcNativeSafe(prevWndFunc, hwnd, msg, wParam, lParam);
}

inline BOOL VirtualLockSafe(LPVOID addr, SIZE_T sz) {
    using pFn = BOOL(WINAPI*)(LPVOID, SIZE_T);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", VirtualLock));
    return s_fn ? s_fn(addr, sz) : FALSE;
}

inline BOOL VirtualUnlockSafe(LPVOID addr, SIZE_T sz) {
    using pFn = BOOL(WINAPI*)(LPVOID, SIZE_T);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", VirtualUnlock));
    return s_fn ? s_fn(addr, sz) : FALSE;
}

inline BOOL SetHandleInformationSafe(HANDLE hObj, DWORD mask, DWORD flags) {
    using pFn = BOOL(WINAPI*)(HANDLE, DWORD, DWORD);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", SetHandleInformation));
    return s_fn ? s_fn(hObj, mask, flags) : FALSE;
}

inline HANDLE CreateFileMappingWSafe(HANDLE hFile, LPSECURITY_ATTRIBUTES sa, DWORD prot, DWORD maxHi, DWORD maxLo, LPCWSTR name) {
    using pFn = HANDLE(WINAPI*)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCWSTR);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", CreateFileMappingW));
    return s_fn ? s_fn(hFile, sa, prot, maxHi, maxLo, name) : nullptr;
}

inline HANDLE OpenFileMappingWSafe(DWORD access, BOOL inherit, LPCWSTR name) {
    using pFn = HANDLE(WINAPI*)(DWORD, BOOL, LPCWSTR);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", OpenFileMappingW));
    return s_fn ? s_fn(access, inherit, name) : nullptr;
}

inline LPVOID MapViewOfFileSafe(HANDLE hMap, DWORD access, DWORD offHi, DWORD offLo, SIZE_T bytes) {
    using pFn = LPVOID(WINAPI*)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", MapViewOfFile));
    return s_fn ? s_fn(hMap, access, offHi, offLo, bytes) : nullptr;
}

inline BOOL UnmapViewOfFileSafe(LPCVOID base) {
    using pFn = BOOL(WINAPI*)(LPCVOID);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", UnmapViewOfFile));
    return s_fn ? s_fn(base) : FALSE;
}

inline DWORD GetTempPathASafe(DWORD len, LPSTR buf) {
    using pFn = DWORD(WINAPI*)(DWORD, LPSTR);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", GetTempPathA));
    return s_fn ? s_fn(len, buf) : 0;
}

inline BOOL DeleteFileASafe(LPCSTR path) {
    using pFn = BOOL(WINAPI*)(LPCSTR);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", DeleteFileA));
    return s_fn ? s_fn(path) : FALSE;
}

inline BOOL GetComputerNameASafe(LPSTR buf, LPDWORD sz) {
    using pFn = BOOL(WINAPI*)(LPSTR, LPDWORD);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", GetComputerNameA));
    return s_fn ? s_fn(buf, sz) : FALSE;
}

inline BOOL DisableThreadLibraryCallsSafe(HMODULE hMod) {
    using pFn = BOOL(WINAPI*)(HMODULE);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", DisableThreadLibraryCalls));
    return s_fn ? s_fn(hMod) : FALSE;
}

inline VOID FreeLibraryAndExitThreadSafe(HMODULE hMod, DWORD code) {
    using pFn = VOID(WINAPI*)(HMODULE, DWORD);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("kernel32.dll", FreeLibraryAndExitThread));
    if (s_fn) {
        s_fn(hMod, code);
    }
    ExitThread(code);
}

inline HINSTANCE ShellExecuteASafe(HWND hwnd, LPCSTR op, LPCSTR file, LPCSTR params, LPCSTR dir, INT showCmd) {
    HMODULE sh = EnsureModule(li::hash_w(L"shell32.dll"), (const char*)ENCRYPT("shell32.dll"));
    if (!sh) return nullptr;
    using pFn = HINSTANCE(WINAPI*)(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, INT);
    auto fn = reinterpret_cast<pFn>(li::get_api(sh, li::hash("ShellExecuteA")));
    return fn ? fn(hwnd, op, file, params, dir, showCmd) : nullptr;
}

inline HINSTANCE ShellExecuteWSafe(HWND hwnd, LPCWSTR op, LPCWSTR file, LPCWSTR params, LPCWSTR dir, INT showCmd) {
    HMODULE sh = EnsureModule(li::hash_w(L"shell32.dll"), (const char*)ENCRYPT("shell32.dll"));
    if (!sh) return nullptr;
    using pFn = HINSTANCE(WINAPI*)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);
    auto fn = reinterpret_cast<pFn>(li::get_api(sh, li::hash("ShellExecuteW")));
    return fn ? fn(hwnd, op, file, params, dir, showCmd) : nullptr;
}

inline BOOL CryptProtectDataSafe(DATA_BLOB* inB, LPCWSTR descr, DATA_BLOB* optEnt, PVOID res, PVOID prompt, DWORD flags, DATA_BLOB* outB) {
    HMODULE c32 = EnsureModule(li::hash_w(L"crypt32.dll"), (const char*)ENCRYPT("crypt32.dll"));
    if (!c32) return FALSE;
    using pFn = BOOL(WINAPI*)(DATA_BLOB*, LPCWSTR, DATA_BLOB*, PVOID, PVOID, DWORD, DATA_BLOB*);
    auto fn = reinterpret_cast<pFn>(li::get_api(c32, li::hash("CryptProtectData")));
    return fn ? fn(inB, descr, optEnt, res, prompt, flags, outB) : FALSE;
}

inline BOOL CryptUnprotectDataSafe(DATA_BLOB* inB, LPWSTR* descr, DATA_BLOB* optEnt, PVOID res, PVOID prompt, DWORD flags, DATA_BLOB* outB) {
    HMODULE c32 = EnsureModule(li::hash_w(L"crypt32.dll"), (const char*)ENCRYPT("crypt32.dll"));
    if (!c32) return FALSE;
    using pFn = BOOL(WINAPI*)(DATA_BLOB*, LPWSTR*, DATA_BLOB*, PVOID, PVOID, DWORD, DATA_BLOB*);
    auto fn = reinterpret_cast<pFn>(li::get_api(c32, li::hash("CryptUnprotectData")));
    return fn ? fn(inB, descr, optEnt, res, prompt, flags, outB) : FALSE;
}

inline HWND CreateWindowExASafe(DWORD exStyle, LPCSTR cls, LPCSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, LPVOID param) {
    using pFn = HWND(WINAPI*)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", CreateWindowExA));
    return s_fn ? s_fn(exStyle, cls, title, style, x, y, w, h, parent, menu, inst, param) : nullptr;
}

inline BOOL DestroyWindowSafe(HWND hwnd) {
    using pFn = BOOL(WINAPI*)(HWND);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", DestroyWindow));
    return s_fn ? s_fn(hwnd) : FALSE;
}

inline HWND GetForegroundWindowSafe() {
    using pFn = HWND(WINAPI*)();
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", GetForegroundWindow));
    return s_fn ? s_fn() : nullptr;
}

inline BOOL SetPropASafe(HWND hwnd, LPCSTR name, HANDLE val) {
    using pFn = BOOL(WINAPI*)(HWND, LPCSTR, HANDLE);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", SetPropA));
    return s_fn ? s_fn(hwnd, name, val) : FALSE;
}

inline HANDLE GetPropASafe(HWND hwnd, LPCSTR name) {
    using pFn = HANDLE(WINAPI*)(HWND, LPCSTR);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", GetPropA));
    return s_fn ? s_fn(hwnd, name) : nullptr;
}

inline HWND CreateWindowExWSafe(DWORD exStyle, LPCWSTR cls, LPCWSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, LPVOID param) {
    using pFn = HWND(WINAPI*)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", CreateWindowExW));
    return s_fn ? s_fn(exStyle, cls, title, style, x, y, w, h, parent, menu, inst, param) : nullptr;
}

inline ATOM RegisterClassExWSafe(const WNDCLASSEXW* wc) {
    using pFn = ATOM(WINAPI*)(const WNDCLASSEXW*);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", RegisterClassExW));
    return s_fn ? s_fn(wc) : 0;
}

inline BOOL UnregisterClassWSafe(LPCWSTR cls, HINSTANCE inst) {
    using pFn = BOOL(WINAPI*)(LPCWSTR, HINSTANCE);
    static pFn s_fn = nullptr;
    if (!s_fn) s_fn = reinterpret_cast<pFn>(LI_API("user32.dll", UnregisterClassW));
    return s_fn ? s_fn(cls, inst) : FALSE;
}

} // namespace StealthAPI
