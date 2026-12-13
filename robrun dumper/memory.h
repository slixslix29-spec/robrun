#pragma once
/*
 * memory.h – process attachment, remote memory reading, module enumeration
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cstdint>
#include <string>
#include <vector>

#pragma comment(lib, "psapi.lib")

// ── RAII handle ───────────────────────────────────────────────
struct ScopedHandle {
    HANDLE h;
    explicit ScopedHandle(HANDLE v = INVALID_HANDLE_VALUE) : h(v) {}
    ~ScopedHandle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    ScopedHandle(const ScopedHandle&)            = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    operator HANDLE() const { return h; }
    bool ok() const { return h && h != INVALID_HANDLE_VALUE; }
};

// ── Module descriptor ─────────────────────────────────────────
struct ModInfo {
    std::wstring name;
    std::wstring fullPath;
    uintptr_t    base;
    uint32_t     size;
};

// ── Process helpers ───────────────────────────────────────────

// Find the first process whose exe name matches (case-insensitive).
DWORD FindProcessByName(const wchar_t* target);

// Enumerate all modules (32-bit and 64-bit) loaded in the process.
std::vector<ModInfo> EnumModules(DWORD pid);

// ── Remote memory ─────────────────────────────────────────────

// Exact-size read; returns false if fewer bytes were read.
bool RPM(HANDLE hProc, uintptr_t addr, void* dst, size_t sz);

// Read up to 'sz' bytes; tolerates partial reads and inaccessible pages.
// Returns a buffer sized to what was actually read.
std::vector<uint8_t> ReadSafe(HANDLE hProc, uintptr_t addr, size_t sz);

// Read a PE image region-by-region, skipping PAGE_NOACCESS / PAGE_GUARD.
// The returned buffer is always 'totalSz' bytes; unreadable areas stay zero.
std::vector<uint8_t> ReadImage(HANDLE hProc, uintptr_t base, size_t totalSz);

// Walk VirtualQueryEx and collect all MEMORY_BASIC_INFORMATION entries.
std::vector<MEMORY_BASIC_INFORMATION> EnumRegions(HANDLE hProc);

// Convert a device path (\Device\HarddiskVolume3\...) to a drive letter path.
std::string DevicePathToDrive(const wchar_t* devicePath);
