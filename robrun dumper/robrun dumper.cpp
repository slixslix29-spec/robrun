#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <iomanip>
#include <cstdint>
#include <cstring>
#include <filesystem>

#pragma comment(lib, "psapi.lib")

// ─────────────────────────────────────────────
//  RAII-Handle-Wrapper
// ─────────────────────────────────────────────
struct Handle {
    HANDLE h;
    explicit Handle(HANDLE h = INVALID_HANDLE_VALUE) : h(h) {}
    ~Handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    operator HANDLE() const { return h; }
    bool valid() const { return h && h != INVALID_HANDLE_VALUE; }
};

// ─────────────────────────────────────────────
//  Prozess-PID ermitteln (case-insensitiv)
// ─────────────────────────────────────────────
DWORD FindProcess(const std::wstring& targetName) {
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.valid()) return 0;

    PROCESSENTRY32W pe{ .dwSize = sizeof(PROCESSENTRY32W) };
    if (!Process32FirstW(snap, &pe)) return 0;

    std::wstring target = targetName;
    for (auto& c : target) c = towupper(c);

    do {
        std::wstring name = pe.szExeFile;
        for (auto& c : name) c = towupper(c);
        if (name == target) return pe.th32ProcessID;
    } while (Process32NextW(snap, &pe));

    return 0;
}

// ─────────────────────────────────────────────
//  Strings aus Puffer extrahieren (ASCII >= 4 Zeichen)
// ─────────────────────────────────────────────
void ExtractStrings(const std::vector<BYTE>& data, std::ofstream& out) {
    std::string cur;
    cur.reserve(128);
    for (BYTE b : data) {
        char c = static_cast<char>(b);
        if (c >= 0x20 && c <= 0x7E) {
            cur += c;
        } else {
            if (cur.size() >= 4) out << cur << '\n';
            cur.clear();
        }
    }
    if (cur.size() >= 4) out << cur << '\n';
}

// ─────────────────────────────────────────────
//  PE-Dump: Liest das Modul aus dem Speicher und
//  rekonstruiert Raw-Offsets aus den Section-Headers
// ─────────────────────────────────────────────
bool DumpModule(HANDLE hProc, uintptr_t base, const std::wstring& outPath) {
    // DOS-Header lesen
    IMAGE_DOS_HEADER dos{};
    SIZE_T read = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)base, &dos, sizeof(dos), &read) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        std::wcerr << L"[-] Invalid DOS header at 0x" << std::hex << base << L'\n';
        return false;
    }

    // NT-Header lesen
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadProcessMemory(hProc, (LPCVOID)(base + dos.e_lfanew), &nt, sizeof(nt), &read)
        || nt.Signature != IMAGE_NT_SIGNATURE) {
        std::wcerr << L"[-] Invalid NT header\n";
        return false;
    }

    // Gesamtes Image-Abbild lesen
    DWORD imageSize = nt.OptionalHeader.SizeOfImage;
    if (imageSize == 0 || imageSize > 0x40000000) { // Sicherheitslimit: 1 GB
        std::wcerr << L"[-] Unreasonable SizeOfImage: " << std::dec << imageSize << L'\n';
        return false;
    }

    std::vector<BYTE> image(imageSize, 0);
    // Regionsweise lesen (manche Seiten könnten PAGE_NOACCESS sein)
    uintptr_t addr = base;
    uintptr_t end  = base + imageSize;
    while (addr < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) break;
        size_t chunk = std::min((uintptr_t)mbi.RegionSize, end - addr);
        if (mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) != PAGE_NOACCESS) {
            ReadProcessMemory(hProc, (LPCVOID)addr, image.data() + (addr - base), chunk, &read);
        }
        addr += chunk;
    }

    // Raw-Offsets in Section-Headers patchen (Virtual → Raw)
    auto* dosH    = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
    auto* ntH     = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + dosH->e_lfanew);
    auto* sections = IMAGE_FIRST_SECTION(ntH);
    WORD  secCount = ntH->FileHeader.NumberOfSections;

    for (WORD i = 0; i < secCount; ++i) {
        sections[i].PointerToRawData = sections[i].VirtualAddress;
        sections[i].SizeOfRawData    = sections[i].Misc.VirtualSize;
    }

    std::ofstream f(outPath, std::ios::binary | std::ios::trunc);
    if (!f) { std::wcerr << L"[-] Cannot open output: " << outPath << L'\n'; return false; }
    f.write(reinterpret_cast<const char*>(image.data()), imageSize);
    return f.good();
}

// ─────────────────────────────────────────────
//  Vollständiger Rohdump aller lesbaren Regionen
// ─────────────────────────────────────────────
struct DumpStats { size_t bytes = 0; size_t regions = 0; };

DumpStats DumpAllMemory(HANDLE hProc, const std::string& binPath, const std::string& strPath) {
    std::ofstream binOut(binPath,  std::ios::binary | std::ios::trunc);
    std::ofstream strOut(strPath,  std::ios::trunc);
    DumpStats stats;

    if (!binOut || !strOut) {
        std::cerr << "[-] Cannot open output files\n";
        return stats;
    }

    constexpr DWORD readable =
        PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY | PAGE_WRITECOPY;

    uintptr_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi{};

    while (VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && (mbi.Protect & readable) && !(mbi.Protect & PAGE_GUARD)) {
            std::vector<BYTE> buf(mbi.RegionSize);
            SIZE_T read = 0;
            if (ReadProcessMemory(hProc, mbi.BaseAddress, buf.data(), mbi.RegionSize, &read) && read > 0) {
                buf.resize(read);
                binOut.write(reinterpret_cast<const char*>(buf.data()), read);
                strOut << "=== REGION 0x" << std::hex << std::setw(16) << std::setfill('0')
                       << reinterpret_cast<uintptr_t>(mbi.BaseAddress)
                       << "  size=0x" << mbi.RegionSize << " ===\n";
                ExtractStrings(buf, strOut);
                stats.bytes   += read;
                stats.regions += 1;
            }
        }
        uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    return stats;
}

// ─────────────────────────────────────────────
//  main
// ─────────────────────────────────────────────
int main() {
    SetConsoleOutputCP(CP_UTF8);
    std::cout << "=========================================\n"
              << "   ROB RUN Full Memory Dumper  v2.0\n"
              << "=========================================\n\n";

    // 1. Prozess suchen
    DWORD pid = FindProcess(L"ROB RUN.EXE");
    if (pid == 0) {
        std::cerr << "[-] ROB RUN.exe not found. Make sure it is running.\n";
        std::cin.get(); return 1;
    }
    std::cout << "[+] Process found  PID: " << std::dec << pid << '\n';

    // 2. Handle öffnen
    HANDLE hRaw = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hRaw) {
        std::cerr << "[-] OpenProcess failed (error " << GetLastError()
                  << "). Run as Administrator.\n";
        std::cin.get(); return 1;
    }
    Handle hProc(hRaw);

    // 3. Ausgabe-Verzeichnis
    std::filesystem::create_directories("robrun_dump");

    // 4. Module via Snapshot auflisten und PEs dumpen
    std::cout << "\n[*] Enumerating modules...\n";
    {
        Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
        if (!snap.valid()) {
            std::cerr << "[-] Module snapshot failed (error " << GetLastError() << ")\n";
        } else {
            MODULEENTRY32W me{ .dwSize = sizeof(MODULEENTRY32W) };
            int idx = 0;
            if (Module32FirstW(snap, &me)) {
                do {
                    uintptr_t base = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                    std::wstring modName = me.szModule;

                    // Dateiname für Dump erzeugen (Sonderzeichen ersetzen)
                    std::wstring safeName = modName;
                    for (auto& c : safeName) if (c == L' ') c = L'_';

                    std::wstring outPath = L"robrun_dump/" + safeName + L".dump";
                    std::wcout << L"  [" << std::dec << ++idx << L"] "
                               << std::left << std::setw(40) << modName
                               << L"  base=0x" << std::hex << base
                               << L"  size=0x" << me.modBaseSize << L'\n';

                    if (DumpModule(hProc, base, outPath)) {
                        std::wcout << L"      -> saved: " << outPath << L'\n';
                    }
                } while (Module32NextW(snap, &me));
            }
        }
    }

    // 5. Vollständigen Rohdump + Strings
    std::cout << "\n[*] Full raw memory dump...\n";
    auto stats = DumpAllMemory(hProc, "robrun_dump/full_raw.bin", "robrun_dump/strings.txt");

    // 6. Zusammenfassung
    double mb = static_cast<double>(stats.bytes) / (1024.0 * 1024.0);
    std::cout << "\n=========================================\n"
              << "[+] Done!\n"
              << "[+] Regions read : " << std::dec << stats.regions << '\n'
              << std::fixed << std::setprecision(2)
              << "[+] Total dumped : " << mb << " MB\n"
              << "[+] Output folder: robrun_dump/\n"
              << "=========================================\n\n";

    std::cout << "Press Enter to exit...";
    std::cin.get();
    return 0;
}
