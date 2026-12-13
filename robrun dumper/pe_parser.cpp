/*
 * pe_parser.cpp – implementation of pe_parser.h
 */
#include "pe_parser.h"
#include <cstring>
#include <algorithm>
#include <unordered_map>

// ── Internal helpers ──────────────────────────────────────────

// Return a pointer into the buffer at 'rva', or nullptr if out of range.
static const uint8_t* BufAt(const std::vector<uint8_t>& buf, uint32_t rva) {
    if (rva == 0 || (size_t)rva >= buf.size()) return nullptr;
    return buf.data() + rva;
}

// ── ParsePE ───────────────────────────────────────────────────

PEInfo ParsePE(const std::vector<uint8_t>& buf, uintptr_t remoteBase) {
    PEInfo pe{};

    // ── DOS header ────────────────────────────────────────
    if (buf.size() < sizeof(IMAGE_DOS_HEADER)) return pe;
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return pe;

    size_t ntOff = (size_t)dos->e_lfanew;
    if (ntOff + sizeof(IMAGE_NT_HEADERS64) > buf.size()) return pe;

    // ── NT headers ────────────────────────────────────────
    auto* nt32 = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + ntOff);
    if (nt32->Signature != IMAGE_NT_SIGNATURE) return pe;

    pe.is64 = nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(buf.data() + ntOff);

    pe.imageSize  = pe.is64 ? nt64->OptionalHeader.SizeOfImage
                            : nt32->OptionalHeader.SizeOfImage;
    uint32_t epRva = pe.is64 ? nt64->OptionalHeader.AddressOfEntryPoint
                             : nt32->OptionalHeader.AddressOfEntryPoint;
    pe.entryPoint  = epRva ? (remoteBase + epRva) : 0;

    // ── Section headers ───────────────────────────────────
    WORD secCount = pe.is64 ? nt64->FileHeader.NumberOfSections
                            : nt32->FileHeader.NumberOfSections;
    WORD optSz    = pe.is64 ? nt64->FileHeader.SizeOfOptionalHeader
                            : nt32->FileHeader.SizeOfOptionalHeader;
    size_t secBase = ntOff + 4 + sizeof(IMAGE_FILE_HEADER) + optSz;

    if (secBase + (size_t)secCount * sizeof(IMAGE_SECTION_HEADER) > buf.size())
        secCount = 0;

    auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + secBase);
    pe.sections.reserve(secCount);
    for (WORD i = 0; i < secCount; ++i) {
        SecInfo s{};
        memcpy(s.name, secs[i].Name, 8);
        s.name[8] = '\0';
        s.va      = secs[i].VirtualAddress;
        s.vsize   = secs[i].Misc.VirtualSize;
        s.flags   = secs[i].Characteristics;
        pe.sections.push_back(s);
    }

    // ── Data directory accessor ───────────────────────────
    auto GetDir = [&](int idx) -> IMAGE_DATA_DIRECTORY {
        if (idx >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
            return {};
        return pe.is64 ? nt64->OptionalHeader.DataDirectory[idx]
                       : nt32->OptionalHeader.DataDirectory[idx];
    };

    // ── Import table (IAT + INT) ──────────────────────────
    auto impDir = GetDir(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (impDir.VirtualAddress && impDir.Size) {
        const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            BufAt(buf, impDir.VirtualAddress));

        while (desc) {
            // Guard: descriptor must be fully inside buffer
            uintptr_t descOff = (const uint8_t*)desc - buf.data();
            if (descOff + sizeof(IMAGE_IMPORT_DESCRIPTOR) > buf.size()) break;
            if (desc->Name == 0) break; // sentinel

            const char* dllNamePtr = reinterpret_cast<const char*>(BufAt(buf, desc->Name));
            std::string dll = dllNamePtr ? dllNamePtr : "(unknown)";

            // INT (OriginalFirstThunk) holds import names; fall back to IAT
            uint32_t intRva = desc->OriginalFirstThunk
                            ? desc->OriginalFirstThunk
                            : desc->FirstThunk;
            uint32_t iatRva = desc->FirstThunk;
            size_t   stride = pe.is64 ? 8u : 4u;

            for (size_t j = 0; ; ++j) {
                uint32_t intOff = intRva + (uint32_t)(j * stride);
                uint32_t iatOff = iatRva + (uint32_t)(j * stride);

                if (intOff + stride > buf.size()) break;
                if (iatOff + stride > buf.size()) break;

                uint64_t intVal = 0, iatVal = 0;
                memcpy(&intVal, buf.data() + intOff, stride);
                memcpy(&iatVal, buf.data() + iatOff, stride);
                if (intVal == 0) break; // end of table

                ImportEntry ie{};
                ie.dll    = dll;
                ie.iatVA  = remoteBase + iatOff;
                ie.funcVA = iatVal; // in-memory image: IAT is already resolved

                // Ordinal flag differs between PE32 and PE32+
                uint64_t ordFlag = pe.is64
                    ? IMAGE_ORDINAL_FLAG64
                    : (uint64_t)IMAGE_ORDINAL_FLAG32;

                if (intVal & ordFlag) {
                    ie.byOrdinal = true;
                    ie.hint      = (uint16_t)(intVal & 0xFFFF);
                } else {
                    uint32_t nameRva = (uint32_t)(intVal & 0x7FFF'FFFF);
                    const uint8_t* np = BufAt(buf, nameRva);
                    if (np && nameRva + 2 < buf.size()) {
                        memcpy(&ie.hint, np, 2);
                        ie.funcName = reinterpret_cast<const char*>(np + 2);
                    }
                }
                pe.imports.push_back(std::move(ie));
            }
            ++desc;
        }
    }

    // ── Export table ──────────────────────────────────────
    auto expDir = GetDir(IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (expDir.VirtualAddress && expDir.Size) {
        const auto* eat = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
            BufAt(buf, expDir.VirtualAddress));

        if (eat) {
            auto* funcs  = reinterpret_cast<const uint32_t*>(BufAt(buf, eat->AddressOfFunctions));
            auto* names  = reinterpret_cast<const uint32_t*>(BufAt(buf, eat->AddressOfNames));
            auto* ordAdj = reinterpret_cast<const uint16_t*>(BufAt(buf, eat->AddressOfNameOrdinals));

            // Build ordinal-index → export name map
            std::unordered_map<uint16_t, std::string> nameByIdx;
            if (names && ordAdj && eat->NumberOfNames) {
                for (uint32_t i = 0; i < eat->NumberOfNames; ++i) {
                    if (!BufAt(buf, names[i])) continue;
                    const char* n = reinterpret_cast<const char*>(BufAt(buf, names[i]));
                    if (n) nameByIdx[ordAdj[i]] = n;
                }
            }

            if (funcs) {
                pe.exports.reserve(eat->NumberOfFunctions);
                for (uint32_t i = 0; i < eat->NumberOfFunctions; ++i) {
                    if (!funcs[i]) continue;

                    ExportEntry ee{};
                    ee.ordinal = (uint16_t)(eat->Base + i);
                    ee.rva     = funcs[i];
                    ee.funcVA  = remoteBase + funcs[i];

                    auto it = nameByIdx.find((uint16_t)i);
                    if (it != nameByIdx.end()) ee.name = it->second;

                    // A forward export's RVA points inside the export directory
                    if (funcs[i] >= expDir.VirtualAddress &&
                        funcs[i] <  expDir.VirtualAddress + expDir.Size)
                    {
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
