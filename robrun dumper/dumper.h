#pragma once
/*
 * dumper.h – file output: PE reconstruction, raw memory dump
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <vector>
#include <string>
#include <fstream>

// Write a PE image (read from process memory) to disk.
// Patches PointerToRawData = VirtualAddress and SizeOfRawData = VirtualSize
// so the file can be loaded by PE viewers / disassemblers.
// Returns true on success.
bool WritePeDump(const std::vector<uint8_t>& img, const std::wstring& outPath);

// Dump statistics returned by DumpRawMemory.
struct RawDumpStats {
    size_t regions = 0;   // number of regions successfully read
    size_t bytes   = 0;   // total bytes written to the binary file
};

// Walk all MEMORY_BASIC_INFORMATION regions in hProc, write every readable
// committed page to 'binOut', and append string region markers to 'regOut'.
// PAGE_GUARD pages are skipped.
RawDumpStats DumpRawMemory(HANDLE        hProc,
                            std::ofstream& binOut,
                            std::ofstream& regOut);
