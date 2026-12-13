/*
 * memory.cpp – implementation of memory.h
 */
#include "memory.h"
#include <algorithm>
#include <cstring>

// ── Process helpers ───────────────────────────────────────────

DWORD FindProcessByName(const wchar_t* target) {
    ScopedHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.ok()) return 0;

    std::wstring t = target;
    for (auto& c : t) c = towupper(c);

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap, &pe)) return 0;
    do {
        std::wstring n = pe.szExeFile;
        for (auto& c : n) c = towupper(c);
        if (n == t) return pe.th32ProcessID;
    } while (Process32NextW(snap, &pe));
    return 0;
}

std::vector<ModInfo> EnumModules(DWORD pid) {
    // TH32CS_SNAPMODULE32 also captures 32-bit modules from a 64-bit process
    ScopedHandle snap(CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap.ok()) return {};

    std::vector<ModInfo> out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (!Module32FirstW(snap, &me)) return out;
    do {
        out.push_back({ me.szModule, me.szExePath,
                        (uintptr_t)me.modBaseAddr, me.modBaseSize });
    } while (Module32NextW(snap, &me));
    return out;
}

// ── Remote memory ─────────────────────────────────────────────

bool RPM(HANDLE hProc, uintptr_t addr, void* dst, size_t sz) {
    SIZE_T r = 0;
    return ReadProcessMemory(hProc, (LPCVOID)addr, dst, sz, &r) && r == sz;
}

std::vector<uint8_t> ReadSafe(HANDLE hProc, uintptr_t addr, size_t sz) {
    std::vector<uint8_t> buf(sz, 0);
    SIZE_T r = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)addr, buf.data(), sz, &r)) r = 0;
    buf.resize(r);
    return buf;
}

std::vector<uint8_t> ReadImage(HANDLE hProc, uintptr_t base, size_t totalSz) {
    std::vector<uint8_t> img(totalSz, 0);
    uintptr_t cur = base;
    uintptr_t end = base + totalSz;

    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(hProc, (LPCVOID)cur, &mbi, sizeof(mbi))) break;

        size_t chunk = std::min((uintptr_t)mbi.RegionSize, end - cur);
        DWORD prot   = mbi.Protect & 0xFF;

        if (mbi.State == MEM_COMMIT &&
            prot != PAGE_NOACCESS  &&
            !(mbi.Protect & PAGE_GUARD))
        {
            ReadProcessMemory(hProc, (LPCVOID)cur,
                              img.data() + (cur - base), chunk, nullptr);
        }

        cur += chunk;
        if (cur == (uintptr_t)mbi.BaseAddress) break; // safety: no progress
    }
    return img;
}

std::vector<MEMORY_BASIC_INFORMATION> EnumRegions(HANDLE hProc) {
    std::vector<MEMORY_BASIC_INFORMATION> regions;
    uintptr_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi{};

    while (VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        regions.push_back(mbi);
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    return regions;
}

// ── Device path → drive letter ────────────────────────────────

std::string DevicePathToDrive(const wchar_t* devicePath) {
    if (!devicePath || !devicePath[0]) return {};

    // Build a drive-letter → device-path map once
    wchar_t drives[512]{};
    if (!GetLogicalDriveStringsW(511, drives)) goto fallback;

    for (const wchar_t* d = drives; *d; d += wcslen(d) + 1) {
        wchar_t letter[3] = { d[0], d[1], 0 }; // "C:"
        wchar_t devName[MAX_PATH]{};
        if (!QueryDosDeviceW(letter, devName, MAX_PATH)) continue;

        size_t devLen = wcslen(devName);
        if (_wcsnicmp(devicePath, devName, devLen) == 0 &&
            devicePath[devLen] == L'\\')
        {
            std::wstring result = std::wstring(letter) + (devicePath + devLen);
            int needed = WideCharToMultiByte(CP_UTF8, 0,
                             result.c_str(), -1, nullptr, 0, nullptr, nullptr);
            if (needed <= 0) break;
            std::string out(needed - 1, 0);
            WideCharToMultiByte(CP_UTF8, 0, result.c_str(), -1,
                                out.data(), needed, nullptr, nullptr);
            return out;
        }
    }

fallback:
    // Just convert the raw device path to UTF-8
    int needed = WideCharToMultiByte(CP_UTF8, 0, devicePath, -1,
                                     nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(needed - 1, 0);
    WideCharToMultiByte(CP_UTF8, 0, devicePath, -1,
                        out.data(), needed, nullptr, nullptr);
    return out;
}
