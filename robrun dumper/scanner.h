#pragma once
/*
 * scanner.h – vtable detection, IDA-style pattern scanner, string extractor
 */
#include "pe_parser.h"
#include <cstdint>
#include <vector>
#include <string>
#include <fstream>

// ─────────────────────────────────────────────────────────────
//  IDA-style pattern scanner
//  Syntax: "48 8B 05 ?? ?? ?? ??"  (spaces optional, ? or ?? = wildcard)
// ─────────────────────────────────────────────────────────────

struct PatByte {
    uint8_t val;
    bool    wild;
};

// Compile a pattern string into a PatByte sequence.
std::vector<PatByte> CompilePattern(const char* pat);

// Scan 'buf' (at remote address 'base') for all matches.
// Returns the absolute VA of each match.
std::vector<uintptr_t> ScanPattern(const std::vector<uint8_t>& buf,
                                    uintptr_t                   base,
                                    const std::vector<PatByte>& pat);

// ─────────────────────────────────────────────────────────────
//  Vtable scanner
//  Heuristic: 8-byte-aligned pointers in .rdata that point into .text.
//  Groups consecutive valid method pointers as one vtable (>= 2 methods).
// ─────────────────────────────────────────────────────────────

struct VtEntry {
    uintptr_t va;           // absolute VA of the vtable pointer array
    uintptr_t firstMethod;  // VA of the first method pointer
    size_t    methodCount;
};

std::vector<VtEntry> ScanVtables(const std::vector<uint8_t>& img,
                                  uintptr_t                   base,
                                  const PEInfo&               pe);

// ─────────────────────────────────────────────────────────────
//  String extractors
//  Writes "VA  string\n" for every run >= minLen chars.
// ─────────────────────────────────────────────────────────────

void ExtractAscii (const std::vector<uint8_t>& buf, uintptr_t base,
                   std::ofstream& out, size_t minLen = 6);

void ExtractUtf16 (const std::vector<uint8_t>& buf, uintptr_t base,
                   std::ofstream& out, size_t minLen = 6);
