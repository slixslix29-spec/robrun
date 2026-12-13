/*
 * robrun dumper.cpp – main entry point
 *
 * ROB RUN – Full Offset Dumper  v5.0
 *
 * Output (robrun_dump\):
 *   offsets.txt          human-readable master report
 *   offsets.csv          CSV for scripts / spreadsheets
 *   <module>.dump        reconstructed PE per loaded module
 *   full_raw.bin         all readable pages concatenated
 *   strings_ascii.txt    ASCII strings with absolute VA
 *   strings_utf16.txt    UTF-16LE strings with absolute VA
 *   regions.txt          full virtual memory map
 *
 * Requirements: Windows x64, run as Administrator
 * Build: MSVC C++20 x64, link psapi.lib  (set in .vcxproj)
 */

#include "memory.h"
#include "pe_parser.h"
#include "scanner.h"
#include "dumper.h"
#include "utils.h"

#include <cstdio>
#include <stdexcept>
#include <filesystem>
#include <iomanip>

// ─────────────────────────────────────────────────────────────
//  Patterns to scan for in the main executable.
//  Add your own entries here using IDA syntax.
// ─────────────────────────────────────────────────────────────
struct PatDef { const char* label; const char* pattern; };
static const PatDef g_patterns[] = {
    { "CALL_REL32",          "E8 ?? ?? ?? ??"                              },
    { "JMP_REL32",           "E9 ?? ?? ?? ??"                              },
    { "MOV_RCX_MEM",         "48 8B 0D ?? ?? ?? ??"                        },
    { "MOV_RAX_MEM",         "48 8B 05 ?? ?? ?? ??"                        },
    { "LEA_RCX_REL",         "48 8D 0D ?? ?? ?? ??"                        },
    { "LEA_RAX_REL",         "48 8D 05 ?? ?? ?? ??"                        },
    { "MOV_RAX_IMM64",       "48 B8 ?? ?? ?? ?? ?? ?? ?? ??"               },
    { "MOV_RDX_IMM64",       "48 BA ?? ?? ?? ?? ?? ?? ?? ??"               },
    { "SUB_RSP_xx",          "48 83 EC ??"                                  },
    { "PUSH_RBP_FRAME",      "55 48 89 E5"                                  },
    { "RTTI_ObjLocator",     "?? ?? ?? ?? 00 00 00 00 01 00 00 00"         },
    { "XREF_STRING_LEA",     "4C 8D ?? ?? ?? ?? ??"                        },
    { "CMP_EAX_IMM",         "3D ?? ?? ?? ??"                               },
    { "TEST_RCX_RCX",        "48 85 C9"                                     },
    { "NOP_SLIDE",           "90 90 90 90"                                  },
};

// ─────────────────────────────────────────────────────────────
//  MAIN
// ─────────────────────────────────────────────────────────────
// Forward-declare the real logic so main() can wrap it cleanly.
static int Run();

// main() has exactly ONE exit point – the window never closes on its own.
int main() {
    SetConsoleOutputCP(CP_UTF8);
    int result = 0;
    try {
        result = Run();
    } catch (const std::exception& ex) {
        printf("\n[!] Exception: %s\n", ex.what());
        result = 2;
    } catch (...) {
        printf("\n[!] Unknown exception caught.\n");
        result = 2;
    }
    printf("\nPress Enter to exit...");
    getchar();
    return result;
}

// ─────────────────────────────────────────────────────────────
//  All dumper logic lives here.
// ─────────────────────────────────────────────────────────────
static int Run() {
    printf("╔══════════════════════════════════════════════╗\n"
           "║   ROB RUN – Full Offset Dumper  v5.0         ║\n"
           "║   github.com/slixslix29-spec/robrun          ║\n"
           "╚══════════════════════════════════════════════╝\n\n");

    // ── 1. Attach to process ─────────────────────────────
    DWORD pid = FindProcessByName(L"ROB RUN.EXE");
    if (!pid) {
        printf("[-] ROB RUN.exe not found.\n"
               "    -> Start the game first, then run this as Administrator.\n");
        return 1;
    }
    printf("[+] PID: %lu\n", pid);

    ScopedHandle hProc(OpenProcess(
        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!hProc.ok()) {
        printf("[-] OpenProcess failed (error %lu).\n"
               "    -> Right-click the exe and choose 'Run as Administrator'.\n",
               GetLastError());
        return 1;
    }

    // ── 2. Create output directory and open files ────────
    std::filesystem::create_directories("robrun_dump");

    std::ofstream fOff ("robrun_dump/offsets.txt",        std::ios::trunc);
    std::ofstream fCsv ("robrun_dump/offsets.csv",        std::ios::trunc);
    std::ofstream fRegT("robrun_dump/regions.txt",        std::ios::trunc);
    std::ofstream fStrA("robrun_dump/strings_ascii.txt",  std::ios::trunc);
    std::ofstream fStrW("robrun_dump/strings_utf16.txt",  std::ios::trunc);

    if (!fOff || !fCsv || !fRegT || !fStrA || !fStrW) {
        printf("[-] Cannot create output files in robrun_dump\\\n");
        return 1;
    }

    fCsv << "Type,Module,Name,VA,RVA,Extra\n";

    // ── 3. Module enumeration ────────────────────────────
    auto mods = EnumModules(pid);
    printf("[+] Modules found: %zu\n\n", mods.size());

    BannerLine(fOff, "MODULE LIST");
    for (auto& m : mods) {
        std::string na(m.name.begin(),     m.name.end());
        std::string pa(m.fullPath.begin(), m.fullPath.end());
        fOff << "  " << Hex16(m.base) << "  sz=" << Hex8(m.size)
             << "  " << na << '\n'
             << "    " << pa << '\n';
        CsvRow(fCsv, "MODULE", na, na, m.base, 0, std::to_string(m.size));
    }

    // ── 4. Per-module deep analysis ──────────────────────
    for (size_t mi = 0; mi < mods.size(); ++mi) {
        auto& m = mods[mi];
        std::string modName(m.name.begin(), m.name.end());

        printf("  [%zu/%zu] %-40s\r",
               mi + 1, mods.size(), modName.c_str());
        fflush(stdout);

        // Safe file name (replace characters invalid in Windows filenames)
        std::wstring safe = m.name;
        for (auto& c : safe)
            if (c == L' ' || c == L'\\' || c == L'/' || c == L':' ||
                c == L'*' || c == L'?' || c == L'"' || c == L'<' ||
                c == L'>' || c == L'|')
                c = L'_';

        // Read image into local buffer
        std::vector<uint8_t> img = ReadImage(hProc, m.base, m.size);
        if (img.empty()) continue;

        // Parse PE
        PEInfo pe = ParsePE(img, m.base);

        // Reconstruct and write PE to disk
        WritePeDump(img, L"robrun_dump/" + safe + L".dump");

        // ── Report header ──────────────────────────────
        fOff << "\n┌──────────────────────────────────────────────\n"
             << "│ " << modName << "\n"
             << "│ Base:  " << Hex16(m.base) << "   Size: " << Hex8(m.size) << "\n";
        if (pe.valid) {
            fOff << "│ Entry: " << Hex16(pe.entryPoint)
                 << "   Arch: " << (pe.is64 ? "x64" : "x86") << "\n";
            if (pe.entryPoint)
                CsvRow(fCsv, "ENTRY", modName, "EntryPoint",
                       pe.entryPoint, (uint32_t)(pe.entryPoint - m.base));
        }
        fOff << "└──────────────────────────────────────────────\n";

        if (!pe.valid) continue;

        // ── Sections ──────────────────────────────────
        SubHeader(fOff, "SECTIONS", pe.sections.size());
        for (auto& s : pe.sections) {
            fOff << "    " << std::left << std::setw(10) << s.name
                 << "  VA="  << Hex16(m.base + s.va)
                 << "  RVA=" << Hex8(s.va)
                 << "  sz="  << Hex8(s.vsize)
                 << "  " << SecFlags(s.flags) << "\n";
            CsvRow(fCsv, "SECTION", modName, s.name,
                   m.base + s.va, s.va, std::to_string(s.vsize));
        }

        // ── Imports ───────────────────────────────────
        SubHeader(fOff, "IMPORTS", pe.imports.size());
        for (auto& ie : pe.imports) {
            std::string label = ie.byOrdinal
                ? ("#" + std::to_string(ie.hint))
                : ie.funcName;
            fOff << "    IAT=" << Hex16(ie.iatVA)
                 << "  ->" << Hex16(ie.funcVA)
                 << "  " << ie.dll << "!" << label << "\n";
            CsvRow(fCsv, "IMPORT", modName, ie.dll + "!" + label,
                   ie.iatVA, (uint32_t)(ie.iatVA - m.base), Hex16(ie.funcVA));
        }

        // ── Exports ───────────────────────────────────
        if (!pe.exports.empty()) {
            SubHeader(fOff, "EXPORTS", pe.exports.size());
            for (auto& ee : pe.exports) {
                std::string label = ee.name.empty()
                    ? ("#" + std::to_string(ee.ordinal))
                    : ee.name;
                fOff << "    " << Hex16(ee.funcVA)
                     << "  RVA=" << Hex8(ee.rva)
                     << "  ord=" << std::dec << std::setw(5) << ee.ordinal
                     << "  " << (ee.isForward ? "[FWD:" + ee.forwardStr + "] " : "")
                     << label << "\n";
                CsvRow(fCsv, "EXPORT", modName, label, ee.funcVA, ee.rva,
                       ee.isForward ? ee.forwardStr : "");
            }
        }

        // ── Vtables ───────────────────────────────────
        auto vts = ScanVtables(img, m.base, pe);
        if (!vts.empty()) {
            SubHeader(fOff, "VTABLES", vts.size());
            for (auto& v : vts) {
                uint32_t rva = (uint32_t)(v.va - m.base);
                fOff << "    " << Hex16(v.va)
                     << "  RVA=" << Hex8(rva)
                     << "  methods=" << std::dec << v.methodCount
                     << "  first->" << Hex16(v.firstMethod) << "\n";
                CsvRow(fCsv, "VTABLE", modName, "vtable", v.va, rva,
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
        printf("[*] Pattern scan on %s ...\n", mn.c_str());

        std::vector<uint8_t> img = ReadImage(hProc, mainMod->base, mainMod->size);
        BannerLine(fOff, "PATTERN SCAN – ROB RUN.EXE");

        for (const auto& pd : g_patterns) {
            auto compiled = CompilePattern(pd.pattern);
            auto hits     = ScanPattern(img, mainMod->base, compiled);

            fOff << "\n  [" << pd.label << "]  " << hits.size() << " hits\n";
            size_t shown = 0;
            for (uintptr_t va : hits) {
                if (shown++ >= 32) { fOff << "    ... (truncated)\n"; break; }
                uint32_t rva = (uint32_t)(va - mainMod->base);
                fOff << "    " << Hex16(va) << "  RVA=" << Hex8(rva) << "\n";
                CsvRow(fCsv, "PATTERN", mn, pd.label, va, rva, "");
            }
        }
    }

    // ── 6. Full memory map + raw binary dump ─────────────
    printf("[*] Raw memory dump...\n");
    std::ofstream fRaw("robrun_dump/full_raw.bin",
                       std::ios::binary | std::ios::trunc);
    auto stats = DumpRawMemory(hProc, fRaw, fRegT);
    fRaw.close();

    // ── 7. Summary ───────────────────────────────────────
    printf("\n╔══════════════════════════════════════════════╗\n"
           "║  DUMP COMPLETE                               ║\n"
           "╠══════════════════════════════════════════════╣\n");
    printf("║  Modules  : %-32zu║\n", mods.size());
    printf("║  Regions  : %-32zu║\n", stats.regions);
    printf("║  Raw dump : %-29.2f MB ║\n", stats.bytes / 1048576.0);
    printf("╠══════════════════════════════════════════════╣\n"
           "║  robrun_dump\\offsets.txt   full report       ║\n"
           "║  robrun_dump\\offsets.csv   for scripts       ║\n"
           "║  robrun_dump\\*.dump        PE files          ║\n"
           "║  robrun_dump\\strings_*.txt strings + VAs    ║\n"
           "║  robrun_dump\\regions.txt   memory map        ║\n"
           "║  robrun_dump\\full_raw.bin  raw binary        ║\n"
           "╚══════════════════════════════════════════════╝\n");
    return 0;
}
