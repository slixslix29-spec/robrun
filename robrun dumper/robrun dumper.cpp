#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <iomanip>
#include <cstdint>
#include <cstring>
#include <psapi.h>

#pragma comment(lib, "psapi.lib")

DWORD FindGameProcess() {
    DWORD myPid = GetCurrentProcessId();
    DWORD pid = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(snapshot, &pe32)) {
        do {
            if (pe32.th32ProcessID == myPid) continue;
            std::wstring exeName = pe32.szExeFile;
            for (auto& c : exeName) c = towupper(c);
            if (exeName == L"ROB RUN.EXE") {
                pid = pe32.th32ProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &pe32));
    }
    CloseHandle(snapshot);
    return pid;
}

// Sauberer Shellcode (x64) ohne '#' Zeichen
const BYTE shellcode[] = {
    0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, // mov rax, gs:[0x60] (PEB)
    0x48, 0x8B, 0x40, 0x10,                               // mov rax, [rax + 0x10] (Ldr)
    0x48, 0x8B, 0x40, 0x20,                               // mov rax, [rax + 0x20] (InMemoryOrderModuleList.Flink)
    0x48, 0x8B, 0x48, 0x20,                               // mov rcx, [rax + 0x20] (DllBase des 1. Moduls)
    0x48, 0xBA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rdx, 0x0 (Platzhalter für SharedMem)
    0x48, 0x89, 0x0A,                                     // mov [rdx], rcx
    0xC3                                                  // ret
};

void ExtractStrings(const std::vector<BYTE>& data, std::ofstream& outFile) {
    std::string current;
    for (size_t i = 0; i < data.size(); ++i) {
        char c = (char)data[i];
        if ((c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t') {
            current += c;
        }
        else {
            if (current.length() >= 4) outFile << current << "\n";
            current.clear();
        }
    }
    if (current.length() >= 4) outFile << current << "\n";
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    std::cout << "=== ROB RUN Ultimate Memory Dumper ===\n";

    DWORD pid = FindGameProcess();
    if (pid == 0) {
        std::cerr << "[-] ROB RUN.exe is not running!\n";
        std::cin.get();
        return 1;
    }

    std::cout << "[+] Game process found! PID: " << pid << "\n";

    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProcess) {
        std::cerr << "[-] OpenProcess failed. Run as Admin.\n";
        std::cin.get();
        return 1;
    }

    std::cout << "[*] Creating Shared Memory...\n";
    HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(uintptr_t), NULL);
    if (!hMap) {
        std::cerr << "[-] CreateFileMapping failed.\n";
        return 1;
    }
    uintptr_t* pSharedMemLocal = (uintptr_t*)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(uintptr_t));
    if (!pSharedMemLocal) {
        std::cerr << "[-] MapViewOfFile failed.\n";
        return 1;
    }

    std::cout << "[*] Injecting Shellcode...\n";
    BYTE patchShellcode[sizeof(shellcode)];
    memcpy(patchShellcode, shellcode, sizeof(shellcode));

    // SharedMem-Adresse in den Shellcode patchen (Offset 26 im Array)
    uintptr_t remoteSharedMemAddr = (uintptr_t)pSharedMemLocal;
    memcpy(patchShellcode + 26, &remoteSharedMemAddr, sizeof(uintptr_t));

    void* pRemoteShellcode = VirtualAllocEx(hProcess, NULL, sizeof(patchShellcode), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pRemoteShellcode) {
        std::cerr << "[-] VirtualAllocEx failed. Protector is blocking us.\n";
        return 1;
    }

    if (!WriteProcessMemory(hProcess, pRemoteShellcode, patchShellcode, sizeof(patchShellcode), NULL)) {
        std::cerr << "[-] WriteProcessMemory failed.\n";
        return 1;
    }

    std::cout << "[*] Creating Remote Thread...\n";
    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)pRemoteShellcode, NULL, 0, NULL);
    if (!hThread) {
        std::cerr << "[-] CreateRemoteThread failed. Error: " << GetLastError() << "\n";
        return 1;
    }
    WaitForSingleObject(hThread, 2000);
    CloseHandle(hThread);

    uintptr_t mainBase = *pSharedMemLocal;
    if (mainBase == 0) {
        std::cerr << "[-] Shellcode failed to get base address. Protector is blocking.\n";
        return 1;
    }

    std::cout << "[+] Main Module Base: 0x" << std::hex << mainBase << "\n";

    // Dump-Prozess
    std::string binName = "robrun_dump.bin";
    std::string txtName = "robrun_strings.txt";
    std::ofstream outBin(binName, std::ios::binary);
    std::ofstream outTxt(txtName);

    std::cout << "[*] Dumping all readable memory regions...\n";

    MEMORY_BASIC_INFORMATION mbi;
    uintptr_t address = 0;
    size_t totalDumped = 0;
    int regionCount = 0;

    while (VirtualQueryEx(hProcess, (LPCVOID)address, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT &&
            (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_READONLY ||
                mbi.Protect == PAGE_EXECUTE_READ || mbi.Protect == PAGE_EXECUTE_READWRITE ||
                mbi.Protect == PAGE_EXECUTE_WRITECOPY || mbi.Protect == PAGE_WRITECOPY)) {

            std::vector<BYTE> buffer(mbi.RegionSize);
            SIZE_T bytesRead = 0;

            if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead)) {
                outTxt << "=== REGION: 0x" << std::hex << (uintptr_t)mbi.BaseAddress
                    << " | Size: 0x" << mbi.RegionSize << " ===\n";

                outBin.write((char*)buffer.data(), bytesRead);
                ExtractStrings(buffer, outTxt);

                totalDumped += bytesRead;
                regionCount++;
            }
        }
        address = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (address < (uintptr_t)mbi.BaseAddress) break;
    }

    outBin.close();
    outTxt.close();
    CloseHandle(hProcess);

    std::cout << "\n[+] Full Dump Complete!\n";
    std::cout << "[+] Total dumped: " << std::dec << (totalDumped / 1024 / 1024) << " MB\n";
    std::cout << "[+] Saved binary to: " << binName << "\n";
    std::cout << "[+] Saved strings to: " << txtName << "\n";

    std::cout << "\nPress Enter to exit...";
    std::cin.get();
    return 0;
}