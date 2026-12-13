/*
 * scanner.cpp – implementation of scanner.h
 */
#include "scanner.h"
#include "utils.h"
#include <cstring>
#include <algorithm>

// ─────────────────────────────────────────────────────────────
//  Pattern compiler
// ─────────────────────────────────────────────────────────────

std::vector<PatByte> CompilePattern(const char* pat) {
    std::vector<PatByte> out;
    while (pat && *pat) {
        // Skip spaces
        while (*pat == ' ') ++pat;
        if (!*pat) break;

        if (*pat == '?') {
            out.push_back({ 0, true });
            ++pat;
            if (*pat == '?') ++pat; // accept both '?' and '??'
        } else if ((*pat >= '0' && *pat <= '9') ||
                   (*pat >= 'a' && *pat <= 'f') ||
                   (*pat >= 'A' && *pat <= 'F'))
        {
            char hex[3] = { pat[0], pat[1], '\0' };
            out.push_back({ (uint8_t)strtoul(hex, nullptr, 16), false });
            pat += 2;
        } else {
            ++pat; // skip unexpected character
        }
    }
    return out;
}

// ─────────────────────────────────────────────────────────────
//  Pattern scanner  (Boyer-Moore-Horspool would be faster, but
//  for single-module scans this linear scan is plenty fast)
// ─────────────────────────────────────────────────────────────

std::vector<uintptr_t> ScanPattern(const std::vector<uint8_t>& buf,
                                    uintptr_t                   base,
                                    const std::vector<PatByte>& pat)
{
    std::vector<uintptr_t> hits;
    if (pat.empty() || buf.size() < pat.size()) return hits;

    const size_t n = pat.size();
    const size_t end = buf.size() - n;

    for (size_t i = 0; i <= end; ++i) {
        bool ok = true;
        for (size_t j = 0; j < n; ++j) {
            if (!pat[j].wild && buf[i + j] != pat[j].val) {
                ok = false;
                break;
            }
        }
        if (ok) hits.push_back(base + i);
    }
    return hits;
}

// ─────────────────────────────────────────────────────────────
//  Vtable scanner
// ─────────────────────────────────────────────────────────────

std::vector<VtEntry> ScanVtables(const std::vector<uint8_t>& img,
                                  uintptr_t                   base,
                                  const PEInfo&               pe)
{
    // Locate .rdata and .text sections
    uintptr_t rdBase = 0, rdEnd = 0;
    uintptr_t txBase = 0, txEnd = 0;

    for (const auto& s : pe.sections) {
        if (!strcmp(s.name, ".rdata")) {
            rdBase = base + s.va;
            rdEnd  = rdBase + s.vsize;
        }
        if (!strcmp(s.name, ".text")) {
            txBase = base + s.va;
            txEnd  = txBase + s.vsize;
        }
    }
    if (!rdBase || !txBase) return {};

    size_t rdOff = rdBase - base;
    size_t rdLen = rdEnd  - rdBase;
    if (rdOff + rdLen > img.size()) rdLen = img.size() - rdOff;

    std::vector<VtEntry> out;
    out.reserve(1024);

    for (size_t i = 0; i + 8 <= rdLen; i += 8) {
        uintptr_t ptr = 0;
        memcpy(&ptr, img.data() + rdOff + i, 8);

        // First pointer must be in .text
        if (ptr < txBase || ptr >= txEnd) continue;

        // Count consecutive valid method pointers
        size_t cnt = 0;
        for (size_t j = i; j + 8 <= rdLen; j += 8) {
            uintptr_t mp = 0;
            memcpy(&mp, img.data() + rdOff + j, 8);
            if (mp < txBase || mp >= txEnd) break;
            ++cnt;
        }

        if (cnt >= 2) {
            out.push_back({ base + rdOff + i, ptr, cnt });
            i += cnt * 8 - 8; // advance past this vtable
        }
    }
    return out;
}

// ─────────────────────────────────────────────────────────────
//  String extractors
// ─────────────────────────────────────────────────────────────

void ExtractAscii(const std::vector<uint8_t>& buf, uintptr_t base,
                  std::ofstream& out, size_t minLen)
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

void ExtractUtf16(const std::vector<uint8_t>& buf, uintptr_t base,
                  std::ofstream& out, size_t minLen)
{
    std::string cur;
    cur.reserve(128);
    for (size_t i = 0; i + 1 < buf.size(); i += 2) {
        uint16_t wc = 0;
        memcpy(&wc, buf.data() + i, 2);
        if (wc >= 0x20 && wc <= 0x7E) {
            cur += static_cast<char>(wc & 0xFF);
        } else {
            if (cur.size() >= minLen)
                out << Hex16(base + i - cur.size() * 2) << "  " << cur << '\n';
            cur.clear();
        }
    }
    if (cur.size() >= minLen)
        out << Hex16(base + buf.size() - cur.size() * 2) << "  " << cur << '\n';
}
