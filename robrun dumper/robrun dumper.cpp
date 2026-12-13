/*
 * ROB RUN – Full Offset Dumper  v3.0
 *
 * Dumps everything needed to find offsets:
 *   - All loaded modules (base, size, path)
 *   - PE sections per module (VA, raw size, flags)
 *   - Import Address Table  (IAT)  – every imported function + resolved VA
 *   - Export Address Table  (EAT)  – every exported function + VA
 *   - Vtable candidates             – aligned pointers into .rdata that point into .text
 *   - All readable memory regions   – type, protect, mapped file name
 *   - Full raw binary dump
 *   - Strings with absolute address (ASCII + UTF-16LE, >= 6 chars)
 *   - Pattern / signature scanner   – configurable byte patterns
 *
 * Output: robrun_dump\
 *   offsets.txt          master offset report (human-readable)
 *   offsets.csv          same data, CSV for spreadsheet/scripts
 *   <module>.dump        reconstructed PE per module
 *   full_raw.bin         concatenated raw memory regions
 *   strings_ascii.txt    ASCII strings with VA
 *   strings_utf16.txt    UTF-16LE strings with VA
 *   regions.txt          memory map
 *
 * Build: MSVC C++20, x64, link psapi.lib
 */

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <string>
#include <unordered_map>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <span>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "dbghelp.lib")

// ══════════════════════════════════════════════════════════
//  Helpers
// ══════════════════════════════════════════════════════════

struct Handle {
    HANDLE h;
    explicit Handle(HANDLE v = INVALID_HANDLE_VALUE) : h(v) {}
    ~Handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    Handle(const Handle&)            = delete;
    Handle& operator=(const Handle&) = delete;
    operator HANDLE() const { return h; }
    bool ok() const { return h && h != INVALID_HANDLE_VALUE; }
};

static std::string Hex(uintptr_t v, int w = 16) {
    std::ostringstream o;
    o << "0x" << std::hex << std::uppercase << std::setw(w) << std::setfill('0') << v;
    return o.str();
}

static std::string ProtectStr(DWORD p) {
    switch (p & 0xFF) {
    case PAGE_NOACCESS:          return "NOACCESS";
    case PAGE_READONLY:          return "READONLY";
    case PAGE_READWRITE:         return "READWRITE";
    case PAGE_WRITECOPY:         return "WRITECOPY";
    case PAGE_EXECUTE:           return "EXECUTE";
    case PAGE_EXECUTE_READ:      return "EXECUTE_READ";
    case PAGE_EXECUTE_READWRITE: return "EXECUTE_RW";
    case PAGE_EXECUTE_WRITECOPY: return "EXECUTE_WC";
    default:                     return "OTHER";
    }
}
static std::string TypeStr(DWORD t) {
    switch (t) {
    case MEM_IMAGE:   return "IMAGE";
    case MEM_MAPPED:  return "MAPPED";
    case MEM_PRIVATE: return "PRIVATE";
    default:          return "?";
    }
}

// ══════════════════════════════════════════════════════════
//  Remote memory helpers
// ══════════════════════════════════════════════════════════

static bool ReadMem(HANDLE h, uintptr_t addr, void* dst, size_t sz) {
    SIZE_T r = 0;
    return ReadProcessMemory(h, (LPCVOID)addr, dst, sz, &r) && r == sz;
}

template<class T>
static std::optional<T> ReadVal(HANDLE h, uintptr_t addr) {
    T v{};
    if (!ReadMem(h, addr, &v, sizeof(T))) return std::nullopt;
    return v;
}

static std::vector<BYTE> ReadRegion(HANDLE h, uintptr_t addr, size_t sz) {
    std::vector<BYTE> buf(sz, 0);
    SIZE_T r = 0;
    ReadProcessMemory(h, (LPCVOID)addr, buf.data(), sz, &r);
    buf.resize(r);
    return buf;
}

// Read whole image region-by-region (skips PAGE_NOACCESS silently)
static std::vector<BYTE> ReadImage(HANDLE hProc, uintptr_t base, size_t totalSize) {
    std::vector<BYTE> img(totalSize, 0);
    uintptr_t cur = base, end = base + totalSize;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(hProc, (LPCVOID)cur, &mbi, sizeof(mbi))) break;
        size_t chunk = std::min((uintptr_t)mbi.RegionSize, end - cur);
        if (mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) != PAGE_NOACCESS)
            ReadProcessMemory(hProc, (LPCVOID)cur, img.data() + (cur - base), chunk, nullptr);
        cur += chunk;
    }
    return img;
}

// ══════════════════════════════════════════════════════════
//  Process finder
// ══════════════════════════════════════════════════════════

static DWORD FindProcess(const wchar_t* name) {
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.ok()) return 0;
    std::wstring target = name;
    for (auto& c : target) c = towupper(c);
    PROCESSENTRY32W pe{ .dwSize = sizeof(pe) };
    if (!Process32FirstW(snap, &pe)) return 0;
    do {
        std::wstring n = pe.szExeFile;
        for (auto& c : n) c = towupper(c);
        if (n == target) return pe.th32ProcessID;
    } while (Process32NextW(snap, &pe));
    return 0;
}

// ══════════════════════════════════════════════════════════
//  Module info
// ══════════════════════════════════════════════════════════

struct ModInfo {
    std::wstring name;
    std::wstring path;
    uintptr_t    base{};
    DWORD        size{};
};

static std::vector<ModInfo> EnumModules(DWORD pid) {
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap.ok()) return {};
    std::vector<ModInfo> mods;
    MODULEENTRY32W me{ .dwSize = sizeof(me) };
    if (!Module32FirstW(snap, &me)) return {};
    do {
        mods.push_back({ me.szModule, me.szExePath,
                         (uintptr_t)me.modBaseAddr, me.modBaseSize });
    } while (Module32NextW(snap, &me));
    return mods;
}

// ══════════════════════════════════════════════════════════
//  PE parsing from an in-memory image buffer
// ══════════════════════════════════════════════════════════

struct Section {
    char     name[9]{};
    uint32_t va{};
    uint32_t vsize{};
    uint32_t rawOff{};
    uint32_t flags{};
};

struct ImportEntry {
    std::string dll;
    std::string funcName;
    uint16_t    ordinal{};
    bool        byOrdinal{};
    uintptr_t   iatVA{};   // VA inside process
    uintptr_t   funcVA{};  // resolved target
};

struct ExportEntry {
    std::string name;
    uint16_t    ordinal{};
    uintptr_t   funcVA{};
    uint32_t    rva{};
    bool        isForward{};
    std::string forwardName;
};

struct PEInfo {
    uintptr_t            base{};
    uint32_t             imageSize{};
    std::vector<Section> sections;
    std::vector<ImportEntry> imports;
    std::vector<ExportEntry> exports;
    uintptr_t            entryPoint{};
    bool                 is64{};
};

// Parse from local buffer (image already read into buf, base = remote VA base)
static PEInfo ParsePE(const std::vector<BYTE>& buf, uintptr_t remoteBase) {
    PEInfo pe;
    if (buf.size() < sizeof(IMAGE_DOS_HEADER)) return pe;

    auto* dos = (IMAGE_DOS_HEADER*)buf.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return pe;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > buf.size()) return pe;

    auto* nth32 = (IMAGE_NT_HEADERS32*)(buf.data() + dos->e_lfanew);
    if (nth32->Signature != IMAGE_NT_SIGNATURE) return pe;

    pe.base      = remoteBase;
    pe.is64      = nth32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;

    auto* nth64  = (IMAGE_NT_HEADERS64*)(buf.data() + dos->e_lfanew);
    pe.imageSize = pe.is64 ? nth64->OptionalHeader.SizeOfImage
                           : nth32->OptionalHeader.SizeOfImage;
    pe.entryPoint= remoteBase + (pe.is64 ? nth64->OptionalHeader.AddressOfEntryPoint
                                         : nth32->OptionalHeader.AddressOfEntryPoint);

    // Sections
    WORD secCount = pe.is64 ? nth64->FileHeader.NumberOfSections
                            : nth32->FileHeader.NumberOfSections;
    IMAGE_SECTION_HEADER* secs = pe.is64
        ? IMAGE_FIRST_SECTION(nth64)
        : IMAGE_FIRST_SECTION(nth32);

    for (WORD i = 0; i < secCount; ++i) {
        Section s{};
        memcpy(s.name, secs[i].Name, 8);
        s.name[8] = 0;
        s.va      = secs[i].VirtualAddress;
        s.vsize   = secs[i].Misc.VirtualSize;
        s.rawOff  = secs[i].VirtualAddress; // from memory image raw=va
        s.flags   = secs[i].Characteristics;
        pe.sections.push_back(s);
    }

    // Helper: RVA → pointer in buf
    auto rvaPtr = [&](uint32_t rva) -> const BYTE* {
        if (rva == 0 || rva >= buf.size()) return nullptr;
        return buf.data() + rva;
    };

    // ── Imports ──────────────────────────────────────────
    IMAGE_DATA_DIRECTORY impDir = pe.is64
        ? nth64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
        : nth32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (impDir.VirtualAddress && impDir.Size) {
        auto* desc = (IMAGE_IMPORT_DESCRIPTOR*)rvaPtr(impDir.VirtualAddress);
        while (desc && (size_t)((BYTE*)desc - buf.data()) + sizeof(*desc) <= buf.size()
               && desc->Name) {
            const char* dllName = (const char*)rvaPtr(desc->Name);
            std::string dll = dllName ? dllName : "?";

            uint32_t thunkRVA  = desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                                          : desc->FirstThunk;
            uint32_t iatRVA    = desc->FirstThunk;
            size_t   stride    = pe.is64 ? 8 : 4;

            for (size_t j = 0; ; ++j) {
                uint32_t thunkOff = thunkRVA + (uint32_t)(j * stride);
                uint32_t iatOff   = iatRVA   + (uint32_t)(j * stride);
                if (thunkOff + stride > buf.size() || iatOff + stride > buf.size()) break;

                uint64_t thunkVal = 0, iatVal = 0;
                memcpy(&thunkVal, buf.data() + thunkOff, stride);
                memcpy(&iatVal,   buf.data() + iatOff,   stride);
                if (thunkVal == 0) break;

                ImportEntry ie;
                ie.dll    = dll;
                ie.iatVA  = remoteBase + iatOff;
                ie.funcVA = iatVal; // in-memory: already resolved to target VA

                uint64_t ordMask = pe.is64 ? 0x8000000000000000ULL : 0x80000000ULL;
                if (thunkVal & ordMask) {
                    ie.byOrdinal = true;
                    ie.ordinal   = (uint16_t)(thunkVal & 0xFFFF);
                } else {
                    uint32_t nameRVA = (uint32_t)(thunkVal & 0x7FFFFFFF);
                    if (nameRVA + 2 < buf.size()) {
                        ie.ordinal  = *(uint16_t*)(buf.data() + nameRVA);
                        ie.funcName = (char*)(buf.data() + nameRVA + 2);
                    }
                }
                pe.imports.push_back(std::move(ie));
            }
            ++desc;
        }
    }

    // ── Exports ──────────────────────────────────────────
    IMAGE_DATA_DIRECTORY expDir = pe.is64
        ? nth64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
        : nth32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

    if (expDir.VirtualAddress && expDir.Size) {
        auto* eatDir = (IMAGE_EXPORT_DIRECTORY*)rvaPtr(expDir.VirtualAddress);
        if (eatDir) {
            auto* funcs   = (uint32_t*)rvaPtr(eatDir->AddressOfFunctions);
            auto* names   = (uint32_t*)rvaPtr(eatDir->AddressOfNames);
            auto* ordAdj  = (uint16_t*)rvaPtr(eatDir->AddressOfNameOrdinals);

            // Build name→ordinal map
            std::unordered_map<uint16_t, std::string> nameMap;
            if (names && ordAdj) {
                for (uint32_t i = 0; i < eatDir->NumberOfNames; ++i) {
                    const char* n = (const char*)rvaPtr(names[i]);
                    if (n) nameMap[ordAdj[i]] = n;
                }
            }

            if (funcs) {
                for (uint32_t i = 0; i < eatDir->NumberOfFunctions; ++i) {
                    if (!funcs[i]) continue;
                    ExportEntry ee;
                    ee.ordinal = (uint16_t)(eatDir->Base + i);
                    ee.rva     = funcs[i];
                    ee.funcVA  = remoteBase + funcs[i];
                    if (nameMap.count(i)) ee.name = nameMap[i];

                    // Forward check: RVA inside export directory
                    if (funcs[i] >= expDir.VirtualAddress &&
                        funcs[i] <  expDir.VirtualAddress + expDir.Size) {
                        ee.isForward = true;
                        const char* fwd = (const char*)rvaPtr(funcs[i]);
                        if (fwd) ee.forwardName = fwd;
                    }
                    pe.exports.push_back(std::move(ee));
                }
            }
        }
    }

    return pe;
}

// ══════════════════════════════════════════════════════════
//  Vtable scanner
//  Heuristic: aligned pointer in .rdata that points into .text
// ══════════════════════════════════════════════════════════

struct VtableEntry {
    uintptr_t addr;   // VA of the vtable pointer itself
    uintptr_t target; // VA it points to (.text)
    size_t    methodCount;
};

static std::vector<VtableEntry> ScanVtables(
        const std::vector<BYTE>& img, uintptr_t base,
        const PEInfo& pe)
{
    // Find .rdata and .text boundaries
    uintptr_t rdataStart = 0, rdataEnd = 0;
    uintptr_t textStart  = 0, textEnd  = 0;
    for (auto& s : pe.sections) {
        std::string n = s.name;
        if (n == ".rdata") { rdataStart = base + s.va; rdataEnd = rdataStart + s.vsize; }
        if (n == ".text")  { textStart  = base + s.va; textEnd  = textStart  + s.vsize; }
    }
    if (!rdataStart || !textStart) return {};

    std::vector<VtableEntry> vtables;
    size_t rdataOff = rdataStart - base;
    size_t rdataLen = rdataEnd   - rdataStart;
    if (rdataOff + rdataLen > img.size()) return {};

    for (size_t i = 0; i + 8 <= rdataLen; i += 8) {
        uintptr_t ptr = 0;
        memcpy(&ptr, img.data() + rdataOff + i, 8);
        if (ptr < textStart || ptr >= textEnd) continue;

        // Count consecutive valid method pointers
        size_t count = 0;
        for (size_t j = i; j + 8 <= rdataLen; j += 8) {
            uintptr_t mp = 0;
            memcpy(&mp, img.data() + rdataOff + j, 8);
            if (mp < textStart || mp >= textEnd) break;
            ++count;
        }
        if (count >= 2) {
            vtables.push_back({ base + rdataOff + i, ptr, count });
            i += count * 8 - 8; // skip past this vtable
        }
    }
    return vtables;
}

// ══════════════════════════════════════════════════════════
//  String extraction  (ASCII + UTF-16LE)
// ══════════════════════════════════════════════════════════

static void ExtractAscii(const std::vector<BYTE>& buf, uintptr_t base,
                          std::ofstream& out, size_t minLen = 6)
{
    std::string cur;
    cur.reserve(128);
    for (size_t i = 0; i < buf.size(); ++i) {
        char c = (char)buf[i];
        if (c >= 0x20 && c <= 0x7E) {
            cur += c;
        } else {
            if (cur.size() >= minLen)
                out << Hex(base + i - cur.size()) << "  " << cur << '\n';
            cur.clear();
        }
    }
    if (cur.size() >= minLen)
        out << Hex(base + buf.size() - cur.size()) << "  " << cur << '\n';
}

static void ExtractUtf16(const std::vector<BYTE>& buf, uintptr_t base,
                          std::ofstream& out, size_t minLen = 6)
{
    std::wstring cur;
    for (size_t i = 0; i + 1 < buf.size(); i += 2) {
        wchar_t c = *(wchar_t*)(buf.data() + i);
        if (c >= 0x20 && c <= 0x7E) {
            cur += c;
        } else {
            if (cur.size() >= minLen) {
                out << Hex(base + i - cur.size() * 2) << "  ";
                for (wchar_t wc : cur) out << (char)wc;
                out << '\n';
            }
            cur.clear();
        }
    }
}

// ══════════════════════════════════════════════════════════
//  Pattern scanner  (IDA-style: "48 8B ? ? ? ? 48" with ??)
// ══════════════════════════════════════════════════════════

struct PatternByte { uint8_t val; bool wild; };

static std::vector<PatternByte> ParsePattern(const char* pat) {
    std::vector<PatternByte> out;
    for (const char* p = pat; *p; ) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (p[0] == '?' && (p[1] == '?' || p[1] == ' ' || !p[1])) {
            out.push_back({ 0, true });
            p += (p[1] == '?') ? 2 : 1;
        } else {
            char hex[3] = { p[0], p[1], 0 };
            out.push_back({ (uint8_t)strtoul(hex, nullptr, 16), false });
            p += 2;
        }
    }
    return out;
}

static std::vector<uintptr_t> ScanPattern(
        const std::vector<BYTE>& buf, uintptr_t base,
        const std::vector<PatternByte>& pat)
{
    std::vector<uintptr_t> results;
    if (pat.empty() || buf.size() < pat.size()) return results;
    size_t len = pat.size();
    for (size_t i = 0; i + len <= buf.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < len; ++j) {
            if (!pat[j].wild && buf[i + j] != pat[j].val) { match = false; break; }
        }
        if (match) results.push_back(base + i);
    }
    return results;
}

// ══════════════════════════════════════════════════════════
//  PE dump to file  (reconstruct VA→raw)
// ══════════════════════════════════════════════════════════

static bool WritePE(const std::vector<BYTE>& img, const std::wstring& path) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    std::vector<BYTE> out = img;
    auto* dos = (IMAGE_DOS_HEADER*)out.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nth = (IMAGE_NT_HEADERS64*)(out.data() + dos->e_lfanew);
    bool  is64 = nth->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    IMAGE_SECTION_HEADER* secs = is64 ? IMAGE_FIRST_SECTION(nth)
                                      : IMAGE_FIRST_SECTION((IMAGE_NT_HEADERS32*)nth);
    WORD  cnt  = nth->FileHeader.NumberOfSections;
    for (WORD i = 0; i < cnt; ++i) {
        secs[i].PointerToRawData = secs[i].VirtualAddress;
        secs[i].SizeOfRawData    = secs[i].Misc.VirtualSize;
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write((char*)out.data(), out.size());
    return f.good();
}

// ══════════════════════════════════════════════════════════
//  Progress bar
// ══════════════════════════════════════════════════════════

static void Progress(const char* label, size_t cur, size_t total) {
    int pct = total ? (int)(cur * 100 / total) : 100;
    printf("\r  %-32s [%3d%%]", label, pct);
    fflush(stdout);
}

// ══════════════════════════════════════════════════════════
//  MAIN
// ══════════════════════════════════════════════════════════

int main() {
    SetConsoleOutputCP(CP_UTF8);

    printf("╔══════════════════════════════════════════════╗\n");
    printf("║   ROB RUN – Full Offset Dumper  v3.0         ║\n");
    printf("╚══════════════════════════════════════════════╝\n\n");

    // ── 1. Find process ──────────────────────────────────
    DWORD pid = FindProcess(L"ROB RUN.EXE");
    if (!pid) {
        printf("[-] ROB RUN.exe not found. Start the game first.\n");
        getchar(); return 1;
    }
    printf("[+] PID: %lu\n", pid);

    Handle hProc(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!hProc.ok()) {
        printf("[-] OpenProcess failed (%lu). Run as Administrator.\n", GetLastError());
        getchar(); return 1;
    }

    // ── 2. Output directory ──────────────────────────────
    std::filesystem::create_directories("robrun_dump");
    std::ofstream fOffsets("robrun_dump/offsets.txt",   std::ios::trunc);
    std::ofstream fCsv    ("robrun_dump/offsets.csv",   std::ios::trunc);
    std::ofstream fRegions("robrun_dump/regions.txt",   std::ios::trunc);
    std::ofstream fStrA   ("robrun_dump/strings_ascii.txt",  std::ios::trunc);
    std::ofstream fStrW   ("robrun_dump/strings_utf16.txt",  std::ios::trunc);

    // CSV header
    fCsv << "Type,Module,Name,VA,RVA,Extra\n";

    auto csvRow = [&](const char* type, const std::string& mod,
                      const std::string& name, uintptr_t va, uintptr_t rva,
                      const std::string& extra = "") {
        fCsv << type << ',' << mod << ',' << name << ','
             << Hex(va) << ',' << Hex(rva,8) << ',' << extra << '\n';
    };

    // ── 3. Enumerate modules ─────────────────────────────
    auto mods = EnumModules(pid);
    printf("[+] Modules found: %zu\n\n", mods.size());

    fOffsets << "══════════════════════════════════════════════\n"
             << "  MODULE LIST\n"
             << "══════════════════════════════════════════════\n";

    for (auto& m : mods) {
        fOffsets << Hex(m.base) << "  size=" << Hex(m.size,8)
                 << "  " << std::string(m.name.begin(), m.name.end()) << '\n';
        csvRow("MODULE", "", std::string(m.name.begin(), m.name.end()),
               m.base, 0, std::to_string(m.size));
    }
    fOffsets << '\n';

    // ── 4. Per-module deep analysis ──────────────────────
    for (size_t mi = 0; mi < mods.size(); ++mi) {
        auto& m = mods[mi];
        std::string modNameA(m.name.begin(), m.name.end());
        Progress(modNameA.c_str(), mi, mods.size());

        // Safe name for file
        std::wstring safeName = m.name;
        for (auto& c : safeName) if (c == L' ' || c == L'\\' || c == L'/') c = L'_';

        // Read image
        std::vector<BYTE> img = ReadImage(hProc, m.base, m.size);
        if (img.empty()) continue;

        // Parse PE
        PEInfo pe = ParsePE(img, m.base);

        // ── Write PE dump ─────────────────────────────
        WritePE(img, L"robrun_dump/" + safeName + L".dump");

        // ── Report header ─────────────────────────────
        fOffsets << "══════════════════════════════════════════════\n"
                 << "  MODULE: " << modNameA << '\n'
                 << "  Base:   " << Hex(m.base) << '\n'
                 << "  Size:   " << Hex(m.size,8) << '\n'
                 << "  Entry:  " << Hex(pe.entryPoint) << '\n'
                 << "  Arch:   " << (pe.is64 ? "x64" : "x86") << '\n'
                 << "══════════════════════════════════════════════\n';

        csvRow("ENTRY", modNameA, "EntryPoint", pe.entryPoint,
               pe.entryPoint - m.base);

        // ── Sections ──────────────────────────────────
        fOffsets << "\n  SECTIONS\n  " << std::string(44, '-') << '\n';
        for (auto& s : pe.sections) {
            char flags[32]{};
            if (s.flags & IMAGE_SCN_CNT_CODE)             strcat_s(flags, "CODE ");
            if (s.flags & IMAGE_SCN_CNT_INITIALIZED_DATA)  strcat_s(flags, "DATA ");
            if (s.flags & IMAGE_SCN_MEM_EXECUTE)           strcat_s(flags, "EXEC ");
            if (s.flags & IMAGE_SCN_MEM_READ)              strcat_s(flags, "READ ");
            if (s.flags & IMAGE_SCN_MEM_WRITE)             strcat_s(flags, "WRITE");
            fOffsets << "  " << std::left << std::setw(10) << s.name
                     << "  VA=" << Hex(m.base + s.va, 8)
                     << "  RVA=" << Hex(s.va,8)
                     << "  sz=" << Hex(s.vsize,8)
                     << "  " << flags << '\n';
            csvRow("SECTION", modNameA, s.name, m.base + s.va, s.va,
                   std::to_string(s.vsize));
        }

        // ── Imports ───────────────────────────────────
        fOffsets << "\n  IMPORTS (" << pe.imports.size() << ")\n"
                 << "  " << std::string(44, '-') << '\n';
        for (auto& ie : pe.imports) {
            std::string funcLabel = ie.byOrdinal
                ? "#" + std::to_string(ie.ordinal)
                : ie.funcName;
            fOffsets << "  IAT=" << Hex(ie.iatVA)
                     << "  ->" << Hex(ie.funcVA)
                     << "  " << ie.dll << "!" << funcLabel << '\n';
            csvRow("IMPORT", modNameA, ie.dll + "!" + funcLabel,
                   ie.iatVA, ie.iatVA - m.base, Hex(ie.funcVA));
        }

        // ── Exports ───────────────────────────────────
        if (!pe.exports.empty()) {
            fOffsets << "\n  EXPORTS (" << pe.exports.size() << ")\n"
                     << "  " << std::string(44, '-') << '\n';
            for (auto& ee : pe.exports) {
                fOffsets << "  " << Hex(ee.funcVA)
                         << "  RVA=" << Hex(ee.rva,8)
                         << "  ord=" << std::dec << std::setw(5) << ee.ordinal
                         << "  " << (ee.isForward ? "[FWD:" + ee.forwardName + "] " : "")
                         << ee.name << '\n';
                csvRow("EXPORT", modNameA, ee.name.empty() ? "#"+std::to_string(ee.ordinal) : ee.name,
                       ee.funcVA, ee.rva,
                       ee.isForward ? ee.forwardName : "");
            }
        }

        // ── Vtables ───────────────────────────────────
        auto vtables = ScanVtables(img, m.base, pe);
        if (!vtables.empty()) {
            fOffsets << "\n  VTABLES (" << vtables.size() << ")\n"
                     << "  " << std::string(44, '-') << '\n';
            for (auto& vt : vtables) {
                fOffsets << "  " << Hex(vt.addr)
                         << "  RVA=" << Hex(vt.addr - m.base, 8)
                         << "  methods=" << vt.methodCount
                         << "  first->" << Hex(vt.target) << '\n';
                csvRow("VTABLE", modNameA, "vtable", vt.addr, vt.addr - m.base,
                       std::to_string(vt.methodCount));
            }
        }

        // ── Strings ───────────────────────────────────
        fStrA << "\n=== " << modNameA << " (base=" << Hex(m.base) << ") ===\n";
        ExtractAscii(img, m.base, fStrA);
        fStrW << "\n=== " << modNameA << " (base=" << Hex(m.base) << ") ===\n";
        ExtractUtf16(img, m.base, fStrW);

        fOffsets << '\n';
    }
    printf("\n\n");

    // ── 5. Pattern scanner on main module ────────────────
    // Common x64 game patterns – add your own
    struct PatDef { const char* label; const char* pat; };
    static const PatDef patterns[] = {
        { "CALL_REL32",    "E8 ?? ?? ?? ??"                        },
        { "JMP_REL32",     "E9 ?? ?? ?? ??"                        },
        { "MOV_RAX_IMM64", "48 B8 ?? ?? ?? ?? ?? ?? ?? ??"         },
        { "MOV_RCX_MEM",   "48 8B 0D ?? ?? ?? ??"                  },
        { "LEA_RCX_REL",   "48 8D 0D ?? ?? ?? ??"                  },
        { "PUSH_RBP_FRAME","55 48 89 E5"                            },
        { "SUB_RSP_IMML",  "48 83 EC ??"                            },
        { "RTTI_COMPLETE",  "?? ?? ?? ?? 00 00 00 00 01 00 00 00"  },
    };

    // Find main module
    ModInfo* mainMod = nullptr;
    for (auto& m : mods) {
        std::wstring nm = m.name;
        for (auto& c : nm) c = towupper(c);
        if (nm == L"ROB RUN.EXE") { mainMod = &m; break; }
    }

    if (mainMod) {
        printf("[*] Pattern scan on %s\n",
               std::string(mainMod->name.begin(), mainMod->name.end()).c_str());
        std::vector<BYTE> mainImg = ReadImage(hProc, mainMod->base, mainMod->size);
        fOffsets << "══════════════════════════════════════════════\n"
                 << "  PATTERN SCAN – ROB RUN.EXE\n"
                 << "══════════════════════════════════════════════\n";

        for (auto& pd : patterns) {
            auto compiled = ParsePattern(pd.pat);
            auto hits     = ScanPattern(mainImg, mainMod->base, compiled);
            fOffsets << "  [" << pd.label << "]  hits=" << hits.size() << '\n';
            size_t shown = 0;
            for (uintptr_t va : hits) {
                if (shown++ >= 32) { fOffsets << "    ... (truncated)\n"; break; }
                fOffsets << "    " << Hex(va)
                         << "  RVA=" << Hex(va - mainMod->base, 8) << '\n';
                csvRow("PATTERN", std::string(mainMod->name.begin(), mainMod->name.end()),
                       pd.label, va, va - mainMod->base, "");
            }
        }
        fOffsets << '\n';
    }

    // ── 6. Full memory map + raw dump ────────────────────
    printf("[*] Memory map + raw dump...\n");
    std::ofstream fRaw("robrun_dump/full_raw.bin", std::ios::binary | std::ios::trunc);

    fRegions << std::left
             << std::setw(20) << "BaseAddress"
             << std::setw(12) << "Size"
             << std::setw(12) << "Protect"
             << std::setw(10) << "Type"
             << std::setw(10) << "State"
             << "MappedFile\n"
             << std::string(80, '-') << '\n';

    fOffsets << "══════════════════════════════════════════════\n"
             << "  MEMORY REGIONS\n"
             << "══════════════════════════════════════════════\n";

    size_t totalBytes = 0, totalRegions = 0;
    uintptr_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi{};

    while (VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        std::string protect = ProtectStr(mbi.Protect);
        std::string type    = TypeStr(mbi.Type);

        // Mapped file name
        std::string mappedFile;
        if (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE) {
            wchar_t mfn[MAX_PATH]{};
            if (GetMappedFileNameW(hProc, mbi.BaseAddress, mfn, MAX_PATH))
                mappedFile = std::string(mfn, mfn + wcslen(mfn));
        }

        fRegions << std::left
                 << std::setw(20) << Hex((uintptr_t)mbi.BaseAddress)
                 << std::setw(12) << Hex(mbi.RegionSize,8)
                 << std::setw(12) << protect
                 << std::setw(10) << type
                 << std::setw(10) << (mbi.State == MEM_COMMIT ? "COMMIT" :
                                      mbi.State == MEM_RESERVE ? "RESERVE" : "FREE")
                 << mappedFile << '\n';

        csvRow("REGION", "", mappedFile, (uintptr_t)mbi.BaseAddress, 0,
               std::to_string(mbi.RegionSize) + "," + protect + "," + type);

        // Raw dump of committed readable pages
        constexpr DWORD readable =
            PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY | PAGE_WRITECOPY;

        if (mbi.State == MEM_COMMIT && (mbi.Protect & readable) &&
            !(mbi.Protect & PAGE_GUARD)) {
            auto buf = ReadRegion(hProc, (uintptr_t)mbi.BaseAddress, mbi.RegionSize);
            if (!buf.empty()) {
                fRaw.write((char*)buf.data(), buf.size());
                totalBytes   += buf.size();
                totalRegions += 1;
            }
        }

        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    fRaw.close();

    // ── 7. Summary ───────────────────────────────────────
    printf("\n╔══════════════════════════════════════════════╗\n");
    printf("║  DUMP COMPLETE                               ║\n");
    printf("╠══════════════════════════════════════════════╣\n");
    printf("║  Modules  : %-32zu║\n", mods.size());
    printf("║  Regions  : %-32zu║\n", totalRegions);
    printf("║  Raw dump : %-29.1f MB ║\n", totalBytes / 1048576.0);
    printf("╠══════════════════════════════════════════════╣\n");
    printf("║  robrun_dump/offsets.txt  – full report      ║\n");
    printf("║  robrun_dump/offsets.csv  – for scripts      ║\n");
    printf("║  robrun_dump/*.dump       – PE files         ║\n");
    printf("║  robrun_dump/strings_*.txt – strings+VAs    ║\n");
    printf("║  robrun_dump/regions.txt  – memory map       ║\n");
    printf("║  robrun_dump/full_raw.bin – raw binary       ║\n");
    printf("╚══════════════════════════════════════════════╝\n\n");

    printf("Press Enter to exit...");
    getchar();
    return 0;
}
