#include "pe_parser.h"
#include "pe_depwalker.h"
#include <cstdio>
#include <string>

void PrintSeparator(const char* title) {
    printf("\n========================================\n");
    printf(" %s\n", title);
    printf("========================================\n");
}

// Extract the directory portion from a full file path
std::wstring GetDirectory(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos)
        return path.substr(0, pos);
    return L"";
}

void PrintBanner() {
    std::cout << R"(
   ____       __    _ __  ____             __
  / __ \_____/ /_  (_) / / __ \___  ____  / /___  __  __
 / / / / ___/ __ \/ / __/ / / / _ \/ __ \/ / __ \/ / / /
/ /_/ / /  / /_/ / / /_/ /_/ /  __/ /_/ / / /_/ / /_/ /
\____/_/  /_.___/_/\__/_____/\___/ .___/_/\____/\__, /
                                /_/            /____/
========================================================
         PE Parser & Dependency Walker Utility
              https://www.orbitdeploy.com
========================================================
)" << '\n';
}

int wmain(int argc, wchar_t* argv[])
{
    PrintBanner();
    if (argc < 2) {
        printf("Usage: orbit_pe.exe <file_path>\n");
        printf("Example: orbit_pe.exe C:\\Windows\\System32\\notepad.exe\n");
        return 1;
    }

    pe_file file;
    if (!file.Open(argv[1])) {
        printf("Error: could not open file or not a valid PE.\n");
        return 1;
    }

    printf("File:    %ls\n", argv[1]);
    printf("Size:    %zu bytes\n", file.Size());
    printf("Type:    %s\n", file.Is64Bit() ? "PE32+ (64-bit)" : "PE32 (32-bit)");

    pe_parser parser(file);

    // DOS Header
    PrintSeparator("DOS HEADER");
    auto dos = parser.ParseDosHeader();
    printf("Magic:         0x%04X\n", dos.magic);
    printf("PE Offset:     0x%X (%d)\n", dos.lfanew, dos.lfanew);
    printf("DOS Stub:      %s", dos.hasDosStub ? "Yes" : "No");
    if (dos.hasDosStub) printf(" (%zu bytes)", dos.dosStubSize);
    printf("\n");

    // File Header
    PrintSeparator("FILE HEADER");
    auto fh = parser.ParseFileHeader();
    printf("Machine:       0x%04X (%s)\n", fh.machine, fh.machineStr.c_str());
    printf("Sections:      %u\n", fh.numberOfSections);
    printf("Timestamp:     0x%08X (%s)\n", fh.timeDateStamp, fh.timeDateStr.c_str());
    printf("Flags:         0x%04X\n", fh.characteristics);
    for (const auto& flag : fh.characteristicFlags)
        printf("               - %s\n", flag.c_str());

    // Optional Header
    PrintSeparator("OPTIONAL HEADER");
    auto oh = parser.ParseOptionalHeader();
    printf("Image Base:    0x%llX\n", oh.imageBase);
    printf("Entry Point:   0x%llX\n", oh.entryPoint);
    printf("Alignment:     Section=0x%X  File=0x%X\n", oh.sectionAlignment, oh.fileAlignment);
    printf("Size of Image: 0x%X (%u bytes)\n", oh.sizeOfImage, oh.sizeOfImage);
    printf("Subsystem:     %u (%s)\n", oh.subsystem, oh.subsystemStr.c_str());
    printf("Linker:        %u.%u\n", oh.majorLinkerVersion, oh.minorLinkerVersion);
    printf("Checksum:      0x%08X\n", oh.checksum);
    printf("DLL Flags:     0x%04X\n", oh.dllCharacteristics);
    for (const auto& flag : oh.dllCharFlags)
        printf("               - %s\n", flag.c_str());

    // Sections
    PrintSeparator("SECTIONS");
    auto sections = parser.ParseSections();
    printf("%-10s %-10s %-10s %-10s %-10s %-8s %s\n",
        "Name", "VirtSize", "VirtAddr", "RawSize", "RawOff", "Entropy", "Flags");
    printf("---------- ---------- ---------- ---------- ---------- -------- -----\n");
    for (const auto& sec : sections) {
        printf("%-10s 0x%08X 0x%08X 0x%08X 0x%08X %-5.2f    ",
            sec.name.c_str(), sec.virtualSize, sec.virtualAddress,
            sec.rawSize, sec.rawOffset, sec.entropy);
        for (size_t i = 0; i < sec.flags.size(); ++i) {
            if (i > 0) printf("|");
            printf("%s", sec.flags[i].c_str());
        }
        printf("\n");
        printf("           Verdict: %s\n", sec.entropyVerdict.c_str());
    }

    // Imports
    PrintSeparator("IMPORTS");
    auto imports = parser.ParseImports();
    for (const auto& dll : imports) {
        printf("\n  %s (%zu functions)\n", dll.dllName.c_str(), dll.functions.size());
        for (const auto& func : dll.functions) {
            if (func.byOrdinal)
                printf("    [ordinal %u]\n", func.ordinal);
            else
                printf("    %s (hint: %u)\n", func.name.c_str(), func.hint);
        }
    }

    // Exports
    PrintSeparator("EXPORTS");
    auto exps = parser.ParseExports();
    if (exps.numberOfFunctions > 0) {
        printf("DLL Name: %s\n", exps.dllName.c_str());
        printf("Number of exported functions: %u (%u with names)\n",
            exps.numberOfFunctions, exps.numberOfNames);
        for (const auto& func : exps.functions) {
            if (func.isForwarded)
                printf("    [ordinal %u] [name: %s] -> %s\n",
                    func.ordinal, func.name.c_str(), func.forwardedTo.c_str());
            else if (func.hasName)
                printf("    [ordinal %u] [name: %s] [RVA: 0x%08X]\n",
                    func.ordinal, func.name.c_str(), func.rva);
            else
                printf("    [ordinal %u] [RVA: 0x%08X]\n", func.ordinal, func.rva);
        }
    }
    else {
        printf("No exports found (normal for .exe files)\n");
    }

    // Dependency Walker
    PrintSeparator("DEPENDENCY WALKER");
    std::wstring appDir = GetDirectory(argv[1]);
    pe_depwalker depwalker(file, appDir);
    auto depReport = depwalker.Analyze();

    printf("Total DLLs: %d | Found: %d | API Sets: %d | Missing: %d\n",
        depReport.totalDlls, depReport.foundDlls, depReport.apiSetDlls, depReport.missingDlls);
    if (depReport.totalMissingFunctions > 0)
        printf("Missing functions: %d\n", depReport.totalMissingFunctions);
    printf("\n");

    for (const auto& dep : depReport.dependencies) {
        if (dep.isApiSet) {
            printf("[APISET] %s\n", dep.dllName.c_str());
        }
        else if (!dep.found) {
            printf("[MISS]   %s -> NOT FOUND\n", dep.dllName.c_str());
        }
        else if (dep.archMismatch) {
            printf("[ARCH!]  %s -> %ls (WRONG ARCHITECTURE)\n",
                dep.dllName.c_str(), dep.fullPath.c_str());
        }
        else if (!dep.missingFunctions.empty()) {
            printf("[WARN]   %s -> %ls (%zu missing functions)\n",
                dep.dllName.c_str(), dep.fullPath.c_str(), dep.missingFunctions.size());
            for (const auto& mf : dep.missingFunctions)
                printf("           - %s\n", mf.c_str());
        }
        else {
            printf("[OK]     %s -> %ls\n", dep.dllName.c_str(), dep.fullPath.c_str());
        }
    }

    printf("\n[OK] Analysis complete.\n");
    return 0;
}
