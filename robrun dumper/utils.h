#pragma once
/*
 * utils.h – formatting helpers, CSV writer, console banner
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <string>
#include <fstream>
#include <iomanip>
#include <sstream>

// ── Hex formatting ────────────────────────────────────────────
inline std::string Hex16(uintptr_t v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%016llX", (unsigned long long)v);
    return buf;
}
inline std::string Hex8(uint32_t v) {
    char buf[16];
    snprintf(buf, sizeof(buf), "0x%08X", v);
    return buf;
}

// ── Memory protection / type strings ─────────────────────────
inline const char* ProtStr(DWORD p) {
    switch (p & 0xFF) {
    case PAGE_NOACCESS:           return "NOACCESS   ";
    case PAGE_READONLY:           return "READONLY   ";
    case PAGE_READWRITE:          return "READWRITE  ";
    case PAGE_WRITECOPY:          return "WRITECOPY  ";
    case PAGE_EXECUTE:            return "EXECUTE    ";
    case PAGE_EXECUTE_READ:       return "EXECUTE_R  ";
    case PAGE_EXECUTE_READWRITE:  return "EXECUTE_RW ";
    case PAGE_EXECUTE_WRITECOPY:  return "EXECUTE_WC ";
    default:                      return "OTHER      ";
    }
}
inline const char* TypeStr(DWORD t) {
    if (t == MEM_IMAGE)   return "IMAGE  ";
    if (t == MEM_MAPPED)  return "MAPPED ";
    if (t == MEM_PRIVATE) return "PRIVATE";
    return "?      ";
}
inline const char* StateStr(DWORD s) {
    if (s == MEM_COMMIT)  return "COMMIT ";
    if (s == MEM_RESERVE) return "RESERVE";
    return "FREE   ";
}

// ── Section flag string ───────────────────────────────────────
inline std::string SecFlags(DWORD f) {
    std::string out;
    out.reserve(40);
    if (f & IMAGE_SCN_CNT_CODE)              out += "CODE ";
    if (f & IMAGE_SCN_CNT_INITIALIZED_DATA)  out += "IDATA ";
    if (f & IMAGE_SCN_CNT_UNINITIALIZED_DATA)out += "UDATA ";
    if (f & IMAGE_SCN_MEM_EXECUTE)           out += "EXEC ";
    if (f & IMAGE_SCN_MEM_READ)              out += "READ ";
    if (f & IMAGE_SCN_MEM_WRITE)             out += "WRITE";
    return out;
}

// ── CSV helper ────────────────────────────────────────────────
inline void CsvRow(std::ofstream& csv,
                   const char*        type,
                   const std::string& mod,
                   const std::string& name,
                   uintptr_t          va,
                   uint32_t           rva,
                   const std::string& extra = "")
{
    csv << type << ',' << mod << ',' << name << ','
        << Hex16(va) << ',' << Hex8(rva) << ',' << extra << '\n';
}

// ── Banner / section dividers in report ──────────────────────
inline void BannerLine(std::ofstream& f, const char* title) {
    f << "\n╔══════════════════════════════════════════════╗\n"
      << "║  " << title;
    int pad = 44 - 2 - (int)strlen(title);
    for (int i = 0; i < pad; ++i) f << ' ';
    f << "║\n"
      << "╚══════════════════════════════════════════════╝\n";
}

inline void SubHeader(std::ofstream& f, const char* label, size_t count) {
    f << "\n  " << label << " (" << count << ")\n"
      << "  " << std::string(50, '-') << '\n';
}
