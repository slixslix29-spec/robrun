#pragma once
/*
 * pe_parser.h – PE32/PE32+ analysis from an in-memory image buffer.
 *
 * All addresses are absolute VAs in the remote process (remoteBase + RVA).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

// ─────────────────────────────────────────────────────────────
//  Data types
// ─────────────────────────────────────────────────────────────

struct SecInfo {
    char     name[9];   // null-terminated section name
    uint32_t va;        // RVA from module base
    uint32_t vsize;     // virtual size in bytes
    uint32_t flags;     // IMAGE_SCN_*
};

struct ImportEntry {
    std::string dll;
    std::string funcName;   // empty when byOrdinal
    uint16_t    hint;       // hint / ordinal number
    bool        byOrdinal;
    uintptr_t   iatVA;      // VA of the IAT slot (in remote process)
    uintptr_t   funcVA;     // resolved function address (already patched in memory)
};

struct ExportEntry {
    std::string name;        // empty for nameless exports
    uint16_t    ordinal;
    uint32_t    rva;
    uintptr_t   funcVA;
    bool        isForward;
    std::string forwardStr;  // "dll.FunctionName" for forwarded exports
};

struct PEInfo {
    bool   valid      = false;
    bool   is64       = false;
    uint32_t imageSize = 0;
    uintptr_t entryPoint = 0;   // 0 when no entry point
    std::vector<SecInfo>     sections;
    std::vector<ImportEntry> imports;
    std::vector<ExportEntry> exports;
};

// ─────────────────────────────────────────────────────────────
//  Interface
// ─────────────────────────────────────────────────────────────

// Parse a PE image from a local in-memory buffer.
// 'remoteBase' is the base VA of the module in the target process –
// used to compute absolute VAs for IAT slots and function pointers.
PEInfo ParsePE(const std::vector<uint8_t>& buf, uintptr_t remoteBase);
