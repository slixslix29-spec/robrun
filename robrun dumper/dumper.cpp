/*
 * dumper.cpp – implementation of dumper.h
 */
#include "dumper.h"
#include "memory.h"
#include "utils.h"
#include <iomanip>
#include <algorithm>

// ── WritePeDump ───────────────────────────────────────────────

bool WritePeDump(const std::vector<uint8_t>& img, const std::wstring& outPath) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return false;

    std::vector<uint8_t> out = img; // working copy

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    size_t ntOff = (size_t)dos->e_lfanew;
    if (ntOff + sizeof(IMAGE_NT_HEADERS64) > out.size()) return false;

    auto* nt32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(out.data() + ntOff);
    if (nt32->Signature != IMAGE_NT_SIGNATURE) return false;

    bool is64 = nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;

    WORD  secCnt;
    IMAGE_SECTION_HEADER* secs;

    if (is64) {
        auto* nt64 = reinterpret_cast<IMAGE_NT_HEADERS64*>(out.data() + ntOff);
        secCnt = nt64->FileHeader.NumberOfSections;
        secs   = IMAGE_FIRST_SECTION(nt64);
    } else {
        secCnt = nt32->FileHeader.NumberOfSections;
        secs   = IMAGE_FIRST_SECTION(nt32);
    }

    // Guard: section header array must fit inside the buffer
    uintptr_t secsOff = (uint8_t*)secs - out.data();
    if (secsOff + (size_t)secCnt * sizeof(IMAGE_SECTION_HEADER) > out.size())
        return false;

    for (WORD i = 0; i < secCnt; ++i) {
        // In a loaded image VA == file offset (we set raw = virtual)
        secs[i].PointerToRawData = secs[i].VirtualAddress;
        secs[i].SizeOfRawData    = secs[i].Misc.VirtualSize;
    }

    std::ofstream f(outPath, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(out.data()),
            (std::streamsize)out.size());
    return f.good();
}

// ── DumpRawMemory ─────────────────────────────────────────────

RawDumpStats DumpRawMemory(HANDLE        hProc,
                            std::ofstream& binOut,
                            std::ofstream& regOut)
{
    constexpr DWORD readable =
        PAGE_READONLY          | PAGE_READWRITE      |
        PAGE_EXECUTE_READ      | PAGE_EXECUTE_READWRITE |
        PAGE_EXECUTE_WRITECOPY | PAGE_WRITECOPY;

    // Column header
    regOut << std::left
           << std::setw(20) << "BaseAddress"
           << std::setw(14) << "Size"
           << std::setw(14) << "Protect"
           << std::setw(10) << "Type"
           << std::setw(10) << "State"
           << "MappedFile\n"
           << std::string(90, '-') << '\n';

    RawDumpStats stats{};
    uintptr_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi{};

    while (VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        // Resolve mapped file path
        std::string mappedFile;
        if (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE) {
            wchar_t mfW[MAX_PATH]{};
            if (GetMappedFileNameW(hProc, mbi.BaseAddress, mfW, MAX_PATH))
                mappedFile = DevicePathToDrive(mfW);
        }

        regOut << std::left
               << std::setw(20) << Hex16((uintptr_t)mbi.BaseAddress)
               << std::setw(14) << Hex8((uint32_t)mbi.RegionSize)
               << std::setw(14) << ProtStr(mbi.Protect)
               << std::setw(10) << TypeStr(mbi.Type)
               << std::setw(10) << StateStr(mbi.State)
               << mappedFile << '\n';

        // Raw dump: only readable committed pages, no guard
        if (mbi.State == MEM_COMMIT &&
            (mbi.Protect & readable) &&
            !(mbi.Protect & PAGE_GUARD))
        {
            std::vector<uint8_t> buf(mbi.RegionSize);
            SIZE_T r = 0;
            if (ReadProcessMemory(hProc, mbi.BaseAddress,
                                  buf.data(), mbi.RegionSize, &r) && r > 0)
            {
                binOut.write(reinterpret_cast<const char*>(buf.data()),
                             (std::streamsize)r);
                stats.bytes   += r;
                stats.regions += 1;
            }
        }

        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break; // overflow guard
        addr = next;
    }
    return stats;
}
