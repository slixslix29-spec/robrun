/*
 * ROB RUN – Full Offset Dumper  v4.0
 *
 * Outputs:
 *   robrun_dump\offsets.txt       human-readable master report
 *   robrun_dump\offsets.csv       CSV for scripts / spreadsheets
 *   robrun_dump\<module>.dump     reconstructed PE per loaded module
 *   robrun_dump\full_raw.bin      all readable pages concatenated
 *   robrun_dump\strings_ascii.txt ASCII strings >= 6 chars with VA
 *   robrun_dump\strings_utf16.txt UTF-16LE strings >= 6 chars with VA
 *   robrun_dump\regions.txt       full memory map
 *
 * Build: MSVC C++20 x64, link psapi.lib
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cassert>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <filesystem>
#include <optional>
#include <algorithm>
#include <unordered_map>

#pragma comment(lib, "psapi.lib")

// ─────────────────────────────────────────────────────────────
//  RAII handle
// ─────────────────────────────────────────────────────────────
struct ScopedHandle {
    HANDLE h;
    explicit ScopedHandle(HANDLE v = INVALID_HANDLE_VALUE) : h(v) {}
    ~ScopedHandle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    ScopedHandle(const ScopedHandle&)            = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    operator HANDLE() const { return h; }
    bool ok() const { return h && h != INVALID_HANDLE_VALUE; }
};

// ─────────────────────────────────────────────────────────────
//  Formatting
// ─────────────────────────────────────────────────────────────
static std::string Hex16(uintptr_t v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%016llX", (unsigned long long)v);
    return buf;
}
static std::string Hex8(uint32_t v) {
    char buf[16];
    snprintf(buf, sizeof(buf), "0x%08X", v);
    return buf;
}

// ─────────────────────────────────────────────────────────────
//  Remote memory
// ─────────────────────────────────────────────────────────────
static bool RPM(HANDLE h, uintptr_t addr, void* dst, size_t sz) {
    SIZE_T r = 0;
    return ReadProcessMemory(h, (LPCVOID)addr, dst, sz, &r) && r == sz;
}

// Read a full image region-by-region, tolerating inaccessible pages
static std::vector<uint8_t> ReadImage(HANDLE hProc, uintptr_t base, size_t totalSz) {
    std::vector<uint8_t> img(totalSz, 0);
    uintptr_t cur = base, end = base + totalSz;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(hProc, (LPCVOID)cur, &mbi, sizeof(mbi))) break;
        size_t chunk = std::min((uintptr_t)mbi.RegionSize, end - cur);
        DWORD prot = mbi.Protect & 0xFF;
        if (mbi.State == MEM_COMMIT && prot != PAGE_NOACCESS && !(mbi.Protect & PAGE_GUARD)) {
            SIZE_T r = 0;
            ReadProcessMemory(hProc, (LPCVOID)cur, img.data() + (cur - base), chunk, &r);
        }
        cur += chunk;
    }
    return img;
}

// ─────────────────────────────────────────────────────────────
//  Process / module enumeration
// ─────────────────────────────────────────────────────────────
static DWORD FindProcessByName(const wchar_t* target) {
    ScopedHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.ok()) return 0;
    std::wstring t = target;
    for (auto& c : t) c = towupper(c);
    PROCESSENTRY32W pe{ .dwSize = sizeof(pe) };
    if (!Process32FirstW(snap, &pe)) return 0;
    do {
        std::wstring n = pe.szExeFile;
        for (auto& c : n) c = towupper(c);
        if (n == t) return pe.th32ProcessID;
    } while (Process32NextW(snap, &pe));
    return 0;
}

struct ModInfo {
    std::wstring name;
    std::wstring fullPath;
    uintptr_t    base;
    uint32_t     size;
};

static std::vector<ModInfo> EnumModules(DWORD pid) {
    // Try both 32-bit and 64-bit snapshots
    ScopedHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap.ok()) return {};
    std::vector<ModInfo> out;
    MODULEENTRY32W me{ .dwSize = sizeof(me) };
    if (!Module32FirstW(snap, &me)) return out;
    do {
        out.push_back({ me.szModule, me.szExePath,
                        (uintptr_t)me.modBaseAddr, me.modBaseSize });
    } while (Module32NextW(snap, &me));
    return out;
}

// ─────────────────────────────────────────────────────────────
//  PE analysis  (from local in-memory image buffer)
// ─────────────────────────────────────────────────────────────

struct SecInfo {
    char     name[9];
    uint32_t va, vsize, flags;
};

struct ImportEntry {
    std::string dll;
    std::string funcName;
    uint16_t    hint;
    bool        byOrdinal;
    uintptr_t   iatVA;   // VA of IAT slot in remote process
    uintptr_t   funcVA;  // resolved function address
};

struct ExportEntry {
    std::string name;
    uint16_t    ordinal;
    uint32_t    rva;
    uintptr_t   funcVA;
    bool        isForward;
    std::string forwardStr;
};

struct PEInfo {
    bool   valid   = false;
    bool   is64    = false;
    uint32_t imageSize = 0;
    uintptr_t entryPoint = 0;
    std::vector<SecInfo>      sections;
    std::vector<ImportEntry>  imports;
    std::vector<ExportEntry>  exports;
};

static const uint8_t* BufAt(const std::vector<uint8_t>& buf, uint32_t rva) {
    if (rva == 0 || (size_t)rva >= buf.size()) return nullptr;
    return buf.data() + rva;
}

static PEInfo ParsePE(const std::vector<uint8_t>& buf, uintptr_t remoteBase) {
    PEInfo pe;
    if (buf.size() < sizeof(IMAGE_DOS_HEADER)) return pe;

    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return pe;

    size_t ntOff = dos->e_lfanew;
    if (ntOff + sizeof(IMAGE_NT_HEADERS64) > buf.size()) return pe;

    auto* nt32 = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + ntOff);
    if (nt32->Signature != IMAGE_NT_SIGNATURE) return pe;

    pe.is64 = nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(buf.data() + ntOff);

    pe.imageSize  = pe.is64 ? nt64->OptionalHeader.SizeOfImage
                            : nt32->OptionalHeader.SizeOfImage;
    uint32_t epRva = pe.is64 ? nt64->OptionalHeader.AddressOfEntryPoint
                             : nt32->OptionalHeader.AddressOfEntryPoint;
    pe.entryPoint = epRva ? remoteBase + epRva : 0;

    WORD secCount = pe.is64 ? nt64->FileHeader.NumberOfSections
                            : nt32->FileHeader.NumberOfSections;

    // Section headers follow the optional header
    size_t optSz  = pe.is64 ? nt64->FileHeader.SizeOfOptionalHeader
                            : nt32->FileHeader.SizeOfOptionalHeader;
    size_t secBase = ntOff + 4 + sizeof(IMAGE_FILE_HEADER) + optSz;
    if (secBase + secCount * sizeof(IMAGE_SECTION_HEADER) > buf.size()) secCount = 0;

    auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + secBase);
    for (WORD i = 0; i < secCount; ++i) {
        SecInfo s{};
        memcpy(s.name, secs[i].Name, 8); s.name[8] = 0;
        s.va    = secs[i].VirtualAddress;
        s.vsize = secs[i].Misc.VirtualSize;
        s.flags = secs[i].Characteristics;
        pe.sections.push_back(s);
    }

    // ── Data directories ─────────────────────────────
    auto getDir = [&](int idx) -> IMAGE_DATA_DIRECTORY {
        if (pe.is64) return nt64->OptionalHeader.DataDirectory[idx];
        return nt32->OptionalHeader.DataDirectory[idx];
    };

    // ── Imports ──────────────────────────────────────
    auto impDir = getDir(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (impDir.VirtualAddress && impDir.Size) {
        const auto* desc =
            reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(BufAt(buf, impDir.VirtualAddress));
        while (desc) {
            size_t descOff = (const uint8_t*)desc - buf.data();
            if (descOff + sizeof(IMAGE_IMPORT_DESCRIPTOR) > buf.size()) break;
            if (desc->Name == 0) break;

            const char* dllName = reinterpret_cast<const char*>(BufAt(buf, desc->Name));
            std::string dll = dllName ? dllName : "(?)";

            uint32_t intRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                                       : desc->FirstThunk;
            uint32_t iatRva = desc->FirstThunk;
            size_t stride   = pe.is64 ? 8u : 4u;

            for (size_t j = 0; ; ++j) {
                uint32_t intOff = intRva + (uint32_t)(j * stride);
                uint32_t iatOff = iatRva + (uint32_t)(j * stride);
                if ((size_t)(intOff + stride) > buf.size()) break;
                if ((size_t)(iatOff + stride) > buf.size()) break;

                uint64_t intVal = 0, iatVal = 0;
                memcpy(&intVal, buf.data() + intOff, stride);
                memcpy(&iatVal, buf.data() + iatOff, stride);
                if (intVal == 0) break;

                ImportEntry ie{};
                ie.dll   = dll;
                ie.iatVA = remoteBase + iatOff;
                ie.funcVA = iatVal; // in-memory: already patched to resolved VA

                uint64_t ordFlag = pe.is64 ? (uint64_t)IMAGE_ORDINAL_FLAG64
                                           : (uint64_t)IMAGE_ORDINAL_FLAG32;
                if (intVal & ordFlag) {
                    ie.byOrdinal = true;
                    ie.hint      = (uint16_t)(intVal & 0xFFFF);
                } else {
                    uint32_t nameRva = (uint32_t)(intVal & 0x7FFFFFFF);
                    const uint8_t* np = BufAt(buf, nameRva);
                    if (np && nameRva + 2 < buf.size()) {
                        ie.hint     = *(uint16_t*)np;
                        ie.funcName = reinterpret_cast<const char*>(np + 2);
                    }
                }
                pe.imports.push_back(std::move(ie));
            }
            ++desc;
        }
    }

    // ── Exports ──────────────────────────────────────
    auto expDir = getDir(IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (expDir.VirtualAddress && expDir.Size) {
        const auto* eat =
            reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(BufAt(buf, expDir.VirtualAddress));
        if (eat) {
            auto* funcs  = reinterpret_cast<const uint32_t*>(BufAt(buf, eat->AddressOfFunctions));
            auto* names  = reinterpret_cast<const uint32_t*>(BufAt(buf, eat->AddressOfNames));
            auto* ordAdj = reinterpret_cast<const uint16_t*>(BufAt(buf, eat->AddressOfNameOrdinals));

            // ordinal-index → name
            std::unordered_map<uint32_t, std::string> nameByIdx;
            if (names && ordAdj) {
                for (uint32_t i = 0; i < eat->NumberOfNames; ++i) {
                    const char* n = reinterpret_cast<const char*>(BufAt(buf, names[i]));
                    if (n) nameByIdx[ordAdj[i]] = n;
                }
            }

            if (funcs) {
                for (uint32_t i = 0; i < eat->NumberOfFunctions; ++i) {
                    if (!funcs[i]) continue;
                    ExportEntry ee{};
                    ee.ordinal = (uint16_t)(eat->Base + i);
                    ee.rva     = funcs[i];
                    ee.funcVA  = remoteBase + funcs[i];
                    if (nameByIdx.count(i)) ee.name = nameByIdx[i];
                    // Forward check
                    if (funcs[i] >= expDir.VirtualAddress &&
                        funcs[i] <  expDir.VirtualAddress + expDir.Size) {
                        ee.isForward = true;
                        const char* fwd = reinterpret_cast<const char*>(BufAt(buf, funcs[i]));
                        if (fwd) ee.forwardStr = fwd;
                    }
                    pe.exports.push_back(std::move(ee));
                }
            }
        }
    }

    pe.valid = true;
    return pe;
}

// ─────────────────────────────────────────────────────────────
//  Vtable scanner
//  Heuristic: 8-byte-aligned pointers in .rdata that point into .text
// ─────────────────────────────────────────────────────────────
struct VtEntry { uintptr_t va; uintptr_t firstMethod; size_t methodCount; };

static std::vector<VtEntry> ScanVtables(const std::vector<uint8_t>& img,
                                        uintptr_t base, const PEInfo& pe)
{
    uintptr_t rdBase = 0, rdEnd = 0, txBase = 0, txEnd = 0;
    for (auto& s : pe.sections) {
        if (!strcmp(s.name, ".rdata")) { rdBase = base+s.va; rdEnd = rdBase+s.vsize; }
        if (!strcmp(s.name, ".text"))  { txBase = base+s.va; txEnd = txBase+s.vsize; }
    }
    if (!rdBase || !txBase) return {};

    std::vector<VtEntry> out;
    size_t off = rdBase - base;
    size_t len = rdEnd  - rdBase;
    if (off + len > img.size()) return {};

    for (size_t i = 0; i + 8 <= len; i += 8) {
        uintptr_t ptr = 0;
        memcpy(&ptr, img.data() + off + i, 8);
        if (ptr < txBase || ptr >= txEnd) continue;

        // Count consecutive valid method pointers
        size_t cnt = 0;
        for (size_t j = i; j + 8 <= len; j += 8) {
            uintptr_t mp = 0;
            memcpy(&mp, img.data() + off + j, 8);
            if (mp < txBase || mp >= txEnd) break;
            ++cnt;
        }
        if (cnt >= 2) {
            out.push_back({ base + off + i, ptr, cnt });
            i += cnt * 8 - 8;
        }
    }
    return out;
}

// ─────────────────────────────────────────────────────────────
//  String extraction
// ─────────────────────────────────────────────────────────────
static void ExtractAscii(const std::vector<uint8_t>& buf, uintptr_t base,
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
                out << Hex16(base + i - cur.size()) << "  " << cur << '\n';
            cur.clear();
        }
    }
    if (cur.size() >= minLen)
        out << Hex16(base + buf.size() - cur.size()) << "  " << cur << '\n';
}

static void ExtractUtf16(const std::vector<uint8_t>& buf, uintptr_t base,
                         std::ofstream& out, size_t minLen = 6)
{
    std::string cur;
    for (size_t i = 0; i + 1 < buf.size(); i += 2) {
        uint16_t wc = 0;
        memcpy(&wc, buf.data() + i, 2);
        if (wc >= 0x20 && wc <= 0x7E) {
            cur += (char)wc;
        } else {
            if (cur.size() >= minLen)
                out << Hex16(base + i - cur.size() * 2) << "  " << cur << '\n';
            cur.clear();
        }
    }
}

// ─────────────────────────────────────────────────────────────
//  IDA-style pattern scanner  ("48 8B ? ? ?? 90")
//  Both `?` and `??` are wildcards.
// ─────────────────────────────────────────────────────────────
struct PatByte { uint8_t val; bool wild; };

static std::vector<PatByte> CompilePattern(const char* pat) {
    std::vector<PatByte> out;
    while (*pat) {
        while (*pat == ' ') ++pat;
        if (!*pat) break;
        if (*pat == '?') {
            out.push_back({ 0, true });
            ++pat;
            if (*pat == '?') ++pat; // accept both ? and ??
        } else {
            char hex[3] = { pat[0], pat[1], 0 };
            out.push_back({ (uint8_t)strtoul(hex, nullptr, 16), false });
            pat += 2;
        }
    }
    return out;
}

static std::vector<uintptr_t> ScanPattern(const std::vector<uint8_t>& buf,
                                           uintptr_t base,
                                           const std::vector<PatByte>& pat)
{
    std::vector<uintptr_t> hits;
    if (pat.empty() || buf.size() < pat.size()) return hits;
    size_t n = pat.size();
    for (size_t i = 0; i + n <= buf.size(); ++i) {
        bool ok = true;
        for (size_t j = 0; j < n; ++j) {
            if (!pat[j].wild && buf[i+j] != pat[j].val) { ok = false; break; }
        }
        if (ok) hits.push_back(base + i);
    }
    return hits;
}

// ─────────────────────────────────────────────────────────────
//  PE dump to file  (fix PointerToRawData = VirtualAddress)
// ─────────────────────────────────────────────────────────────
static bool WritePeDump(const std::vector<uint8_t>& img, const std::wstring& path) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    std::vector<uint8_t> out = img;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto* nt32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(out.data() + dos->e_lfanew);
    bool  is64 = nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;

    WORD  secCnt;
    IMAGE_SECTION_HEADER* secs;
    if (is64) {
        auto* nt64 = reinterpret_cast<IMAGE_NT_HEADERS64*>(out.data() + dos->e_lfanew);
        secCnt = nt64->FileHeader.NumberOfSections;
        secs   = IMAGE_FIRST_SECTION(nt64);
    } else {
        secCnt = nt32->FileHeader.NumberOfSections;
        secs   = IMAGE_FIRST_SECTION(nt32);
    }

    for (WORD i = 0; i < secCnt; ++i) {
        secs[i].PointerToRawData = secs[i].VirtualAddress;
        secs[i].SizeOfRawData    = secs[i].Misc.VirtualSize;
    }

    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(out.data()), out.size());
    return f.good();
}

// ─────────────────────────────────────────────────────────────
//  Protect / type strings
// ─────────────────────────────────────────────────────────────
static const char* ProtStr(DWORD p) {
    switch (p & 0xFF) {
    case PAGE_NOACCESS:          return "NOACCESS";
    case PAGE_READONLY:          return "READONLY";
    case PAGE_READWRITE:         return "READWRITE";
    case PAGE_WRITECOPY:         return "WRITECOPY";
    case PAGE_EXECUTE:           return "EXECUTE";
    case PAGE_EXECUTE_READ:      return "EXECUTE_R";
    case PAGE_EXECUTE_READWRITE: return "EXECUTE_RW";
    case PAGE_EXECUTE_WRITECOPY: return "EXECUTE_WC";
    default:                     return "OTHER";
    }
}
static const char* TypStr(DWORD t) {
    if (t == MEM_IMAGE)   return "IMAGE";
    if (t == MEM_MAPPED)  return "MAPPED";
    if (t == MEM_PRIVATE) return "PRIVATE";
    return "?";
}

// ─────────────────────────────────────────────────────────────
//  CSV helper
// ─────────────────────────────────────────────────────────────
static void CsvRow(std::ofstream& csv,
                   const char* type, const std::string& mod,
                   const std::string& name, uintptr_t va, uint32_t rva,
                   const std::string& extra = "")
{
    csv << type << ',' << mod << ',' << name << ','
        << Hex16(va) << ',' << Hex8(rva) << ',' << extra << '\n';
}

// ─────────────────────────────────────────────────────────────
//  Patterns to scan for
// ─────────────────────────────────────────────────────────────
struct PatDef { const char* label; const char* pattern; };
static const PatDef g_patterns[] = {
    { "CALL_REL32",          "E8 ?? ?? ?? ??"                              },
    { "JMP_REL32",           "E9 ?? ?? ?? ??"                              },
    { "MOV_RCX_MEM",         "48 8B 0D ?? ?? ?? ??"                        },
    { "LEA_RCX_REL",         "48 8D 0D ?? ?? ?? ??"                        },
    { "MOV_RAX_MEM",         "48 8B 05 ?? ?? ?? ??"                        },
    { "LEA_RAX_REL",         "48 8D 05 ?? ?? ?? ??"                        },
    { "MOV_RAX_IMM64",       "48 B8 ?? ?? ?? ?? ?? ?? ?? ??"               },
    { "MOV_RDX_IMM64",       "48 BA ?? ?? ?? ?? ?? ?? ?? ??"               },
    { "SUB_RSP_xx",          "48 83 EC ??"                                  },
    { "PUSH_RBP_FRAME",      "55 48 89 E5"                                  },
    { "RTTI_ObjLocator",     "?? ?? ?? ?? 00 00 00 00 01 00 00 00"         },
    { "XREF_STRING_LEA",     "4C 8D ?? ?? ?? ?? ??"                        },
};

// ─────────────────────────────────────────────────────────────
//  MAIN
// ─────────────────────────────────────────────────────────────
int main() {
    SetConsoleOutputCP(CP_UTF8);
    printf("╔══════════════════════════════════════════════╗\n"
           "║   ROB RUN – Full Offset Dumper  v4.0         ║\n"
           "╚══════════════════════════════════════════════╝\n\n");

    // ── 1. Find process ──────────────────────────────────
    DWORD pid = FindProcessByName(L"ROB RUN.EXE");
    if (!pid) {
        printf("[-] ROB RUN.exe not found. Start the game first.\n");
        getchar(); return 1;
    }
    printf("[+] PID: %lu\n", pid);

    ScopedHandle hProc(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!hProc.ok()) {
        printf("[-] OpenProcess failed (%lu). Run as Administrator.\n", GetLastError());
        getchar(); return 1;
    }

    // ── 2. Output files ──────────────────────────────────
    std::filesystem::create_directories("robrun_dump");
    std::ofstream fOff("robrun_dump/offsets.txt",        std::ios::trunc);
    std::ofstream fCsv("robrun_dump/offsets.csv",        std::ios::trunc);
    std::ofstream fReg("robrun_dump/regions.txt",        std::ios::trunc);
    std::ofstream fStrA("robrun_dump/strings_ascii.txt", std::ios::trunc);
    std::ofstream fStrW("robrun_dump/strings_utf16.txt", std::ios::trunc);

    fCsv << "Type,Module,Name,VA,RVA,Extra\n";

    auto Div = [&](const char* title) {
        fOff << "\n╔══════════════════════════════════════════════╗\n"
             << "║  " << title;
        int pad = 44 - 2 - (int)strlen(title);
        for (int i = 0; i < pad; ++i) fOff << ' ';
        fOff << "║\n"
             << "╚══════════════════════════════════════════════╝\n";
    };

    // ── 3. Module list ───────────────────────────────────
    auto mods = EnumModules(pid);
    printf("[+] Modules: %zu\n\n", mods.size());

    Div("MODULE LIST");
    for (auto& m : mods) {
        std::string na(m.name.begin(), m.name.end());
        std::string pa(m.fullPath.begin(), m.fullPath.end());
        fOff << "  " << Hex16(m.base) << "  sz=" << Hex8(m.size)
             << "  " << na << '\n'
             << "  " << pa << '\n';
        CsvRow(fCsv, "MODULE", na, na, m.base, 0, std::to_string(m.size));
    }

    // ── 4. Per-module analysis ───────────────────────────
    for (size_t mi = 0; mi < mods.size(); ++mi) {
        auto& m      = mods[mi];
        std::string modName(m.name.begin(), m.name.end());
        printf("  [%zu/%zu] %-40s\r", mi+1, mods.size(), modName.c_str());
        fflush(stdout);

        // Safe file name
        std::wstring safe = m.name;
        for (auto& c : safe)
            if (c == L' ' || c == L'\\' || c == L'/' || c == L':') c = L'_';

        std::vector<uint8_t> img = ReadImage(hProc, m.base, m.size);
        if (img.empty()) continue;

        PEInfo pe = ParsePE(img, m.base);

        // Write PE file
        WritePeDump(img, L"robrun_dump/" + safe + L".dump");

        // ── Report header ─────────────────────────────
        fOff << "\n┌──────────────────────────────────────────────\n"
             << "│ " << modName << '\n'
             << "│ Base:  " << Hex16(m.base)   << "  Size: " << Hex8(m.size) << '\n';
        if (pe.valid) {
            fOff << "│ Entry: " << Hex16(pe.entryPoint)
                 << "  Arch: " << (pe.is64 ? "x64" : "x86") << '\n';
            CsvRow(fCsv, "ENTRY", modName, "EntryPoint",
                   pe.entryPoint, pe.entryPoint ? (uint32_t)(pe.entryPoint - m.base) : 0);
        }
        fOff << "└──────────────────────────────────────────────\n";

        if (!pe.valid) continue;

        // ── Sections ──────────────────────────────────
        fOff << "\n  SECTIONS\n";
        for (auto& s : pe.sections) {
            char flags[64] = {};
            if (s.flags & IMAGE_SCN_CNT_CODE)             strncat(flags, "CODE ",      sizeof(flags)-strlen(flags)-1);
            if (s.flags & IMAGE_SCN_CNT_INITIALIZED_DATA)  strncat(flags, "IDATA ",    sizeof(flags)-strlen(flags)-1);
            if (s.flags & IMAGE_SCN_CNT_UNINITIALIZED_DATA)strncat(flags, "UDATA ",    sizeof(flags)-strlen(flags)-1);
            if (s.flags & IMAGE_SCN_MEM_EXECUTE)           strncat(flags, "EXEC ",     sizeof(flags)-strlen(flags)-1);
            if (s.flags & IMAGE_SCN_MEM_READ)              strncat(flags, "READ ",     sizeof(flags)-strlen(flags)-1);
            if (s.flags & IMAGE_SCN_MEM_WRITE)             strncat(flags, "WRITE ",    sizeof(flags)-strlen(flags)-1);

            fOff << "    " << std::left << std::setw(10) << s.name
                 << "  VA="  << Hex16(m.base + s.va)
                 << "  RVA=" << Hex8(s.va)
                 << "  sz="  << Hex8(s.vsize)
                 << "  " << flags << '\n';
            CsvRow(fCsv, "SECTION", modName, s.name, m.base + s.va, s.va,
                   std::to_string(s.vsize));
        }

        // ── Imports ───────────────────────────────────
        fOff << "\n  IMPORTS (" << pe.imports.size() << ")\n";
        for (auto& ie : pe.imports) {
            std::string label = ie.byOrdinal ? ("#" + std::to_string(ie.hint)) : ie.funcName;
            fOff << "    IAT=" << Hex16(ie.iatVA)
                 << "  ->" << Hex16(ie.funcVA)
                 << "  " << ie.dll << "!" << label << '\n';
            CsvRow(fCsv, "IMPORT", modName, ie.dll + "!" + label,
                   ie.iatVA, (uint32_t)(ie.iatVA - m.base), Hex16(ie.funcVA));
        }

        // ── Exports ───────────────────────────────────
        if (!pe.exports.empty()) {
            fOff << "\n  EXPORTS (" << pe.exports.size() << ")\n";
            for (auto& ee : pe.exports) {
                std::string label = ee.name.empty()
                    ? ("#" + std::to_string(ee.ordinal))
                    : ee.name;
                fOff << "    " << Hex16(ee.funcVA)
                     << "  RVA=" << Hex8(ee.rva)
                     << "  ord=" << std::dec << std::setw(5) << ee.ordinal
                     << "  " << (ee.isForward ? "[FWD:" + ee.forwardStr + "] " : "")
                     << label << '\n';
                CsvRow(fCsv, "EXPORT", modName, label, ee.funcVA, ee.rva,
                       ee.isForward ? ee.forwardStr : "");
            }
        }

        // ── Vtables ───────────────────────────────────
        auto vts = ScanVtables(img, m.base, pe);
        if (!vts.empty()) {
            fOff << "\n  VTABLES (" << vts.size() << ")\n";
            for (auto& v : vts) {
                fOff << "    " << Hex16(v.va)
                     << "  RVA=" << Hex8((uint32_t)(v.va - m.base))
                     << "  methods=" << std::dec << v.methodCount
                     << "  first->" << Hex16(v.firstMethod) << '\n';
                CsvRow(fCsv, "VTABLE", modName, "vtable", v.va, (uint32_t)(v.va - m.base),
                       std::to_string(v.methodCount));
            }
        }

        // ── Strings ───────────────────────────────────
        fStrA << "\n=== " << modName << "  base=" << Hex16(m.base) << " ===\n";
        ExtractAscii(img, m.base, fStrA);
        fStrW << "\n=== " << modName << "  base=" << Hex16(m.base) << " ===\n";
        ExtractUtf16(img, m.base, fStrW);
    }
    printf("\n");

    // ── 5. Pattern scan on main executable ───────────────
    ModInfo* mainMod = nullptr;
    for (auto& m : mods) {
        std::wstring nm = m.name;
        for (auto& c : nm) c = towupper(c);
        if (nm == L"ROB RUN.EXE") { mainMod = &m; break; }
    }

    if (mainMod) {
        std::string mn(mainMod->name.begin(), mainMod->name.end());
        printf("[*] Pattern scan: %s\n", mn.c_str());
        std::vector<uint8_t> img = ReadImage(hProc, mainMod->base, mainMod->size);

        Div("PATTERN SCAN – ROB RUN.EXE");
        for (auto& pd : g_patterns) {
            auto compiled = CompilePattern(pd.pattern);
            auto hits     = ScanPattern(img, mainMod->base, compiled);
            fOff << "\n  [" << pd.label << "]  " << hits.size() << " hits\n";
            size_t shown = 0;
            for (uintptr_t va : hits) {
                if (shown++ >= 32) { fOff << "    ... (more)\n"; break; }
                uint32_t rva = (uint32_t)(va - mainMod->base);
                fOff << "    " << Hex16(va) << "  RVA=" << Hex8(rva) << '\n';
                CsvRow(fCsv, "PATTERN", mn, pd.label, va, rva, "");
            }
        }
    }

    // ── 6. Memory map + raw dump ─────────────────────────
    printf("[*] Memory map + raw dump...\n");
    std::ofstream fRaw("robrun_dump/full_raw.bin", std::ios::binary | std::ios::trunc);

    fReg << std::left
         << std::setw(20) << "BaseAddress"
         << std::setw(14) << "Size"
         << std::setw(14) << "Protect"
         << std::setw(10) << "Type"
         << std::setw(10) << "State"
         << "MappedFile\n"
         << std::string(90, '-') << '\n';

    constexpr DWORD readable =
        PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY | PAGE_WRITECOPY;

    uintptr_t addr = 0;
    size_t totalBytes = 0, totalRegions = 0;
    MEMORY_BASIC_INFORMATION mbi{};

    while (VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        // Mapped file name
        char mfBuf[MAX_PATH] = {};
        wchar_t mfW[MAX_PATH] = {};
        if ((mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE) &&
            GetMappedFileNameW(hProc, mbi.BaseAddress, mfW, MAX_PATH)) {
            WideCharToMultiByte(CP_UTF8, 0, mfW, -1, mfBuf, MAX_PATH, nullptr, nullptr);
        }

        fReg << std::left
             << std::setw(20) << Hex16((uintptr_t)mbi.BaseAddress)
             << std::setw(14) << Hex8((uint32_t)mbi.RegionSize)
             << std::setw(14) << ProtStr(mbi.Protect)
             << std::setw(10) << TypStr(mbi.Type)
             << std::setw(10) << (mbi.State == MEM_COMMIT  ? "COMMIT"  :
                                   mbi.State == MEM_RESERVE ? "RESERVE" : "FREE")
             << mfBuf << '\n';

        if (mbi.State == MEM_COMMIT &&
            (mbi.Protect & readable) && !(mbi.Protect & PAGE_GUARD)) {
            std::vector<uint8_t> buf(mbi.RegionSize);
            SIZE_T r = 0;
            if (ReadProcessMemory(hProc, mbi.BaseAddress, buf.data(), mbi.RegionSize, &r) && r) {
                fRaw.write(reinterpret_cast<const char*>(buf.data()), r);
                totalBytes   += r;
                totalRegions += 1;
            }
        }

        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }

    // ── 7. Summary ───────────────────────────────────────
    printf("\n╔══════════════════════════════════════════════╗\n"
           "║  DUMP COMPLETE                               ║\n"
           "╠══════════════════════════════════════════════╣\n");
    printf("║  Modules  : %-32zu║\n", mods.size());
    printf("║  Regions  : %-32zu║\n", totalRegions);
    printf("║  Raw dump : %-29.1f MB ║\n", totalBytes / 1048576.0);
    printf("╠══════════════════════════════════════════════╣\n"
           "║  robrun_dump/offsets.txt  – full report      ║\n"
           "║  robrun_dump/offsets.csv  – CSV for scripts  ║\n"
           "║  robrun_dump/*.dump       – PE files         ║\n"
           "║  robrun_dump/strings_*.txt  – strings+VAs   ║\n"
           "║  robrun_dump/regions.txt  – memory map       ║\n"
           "║  robrun_dump/full_raw.bin – raw binary       ║\n"
           "╚══════════════════════════════════════════════╝\n\n"
           "Press Enter to exit...");
    getchar();
    return 0;
}
