#pragma once
#include <string>
#include <vector>
#include <cstdint>

// ============================================================================
// DOS Header - relevant fields from IMAGE_DOS_HEADER
// ============================================================================
struct DosHeaderInfo {
    uint16_t magic;          // 0x5A4D ('MZ')
    int32_t  lfanew;         // file offset to the PE header
    bool     hasDosStub;     // true if a DOS stub exists between the DOS header and PE header
    size_t   dosStubSize;    // size of the DOS stub in bytes
};

// ============================================================================
// File Header - decoded IMAGE_FILE_HEADER
// ============================================================================
struct FileHeaderInfo {
    uint16_t    machine;            // raw value (0x8664, 0x14C, etc.)
    std::string machineStr;         // "x64", "x86", "ARM64", etc.
    uint16_t    numberOfSections;
    uint32_t    timeDateStamp;      // raw UNIX timestamp
    std::string timeDateStr;        // human-readable date string
    uint16_t    characteristics;    // raw flags
    std::vector<std::string> characteristicFlags;  // decoded characteristic flag names
};

// ============================================================================
// Optional Header - essential fields from IMAGE_OPTIONAL_HEADER32/64
// ============================================================================
struct OptionalHeaderInfo {
    bool     is64;
    uint64_t imageBase;
    uint64_t entryPoint;         // entry point RVA
    uint32_t sectionAlignment;
    uint32_t fileAlignment;
    uint32_t sizeOfImage;
    uint32_t sizeOfHeaders;
    uint16_t subsystem;          // raw value
    std::string subsystemStr;    // "Windows GUI", "Windows Console", etc.
    uint16_t dllCharacteristics; // raw flags
    std::vector<std::string> dllCharFlags;  // "DYNAMIC_BASE", "NX_COMPAT", "ASLR", etc.
    uint8_t  majorLinkerVersion;
    uint8_t  minorLinkerVersion;
    uint32_t checksum;
};

// ============================================================================
// Section - one entry per PE section
// ============================================================================
struct SectionInfo {
    std::string name;              // ".text", ".rdata", etc.
    uint32_t    virtualSize;
    uint32_t    virtualAddress;    // RVA
    uint32_t    rawSize;           // SizeOfRawData
    uint32_t    rawOffset;         // PointerToRawData
    uint32_t    characteristics;   // raw flags
    std::vector<std::string> flags; // "EXECUTE", "READ", "WRITE", "CODE", etc.
    double      entropy;           // Shannon entropy in range [0.0, 8.0]
    std::string entropyVerdict;    // "Normal", "Packed/Encrypted", "Empty", etc.
};

// ============================================================================
// Import Function - a single imported function entry
// ============================================================================
struct ImportFunction {
    std::string name;        // e.g. "CreateFileW"
    uint16_t    hint;        // suggested index into the DLL's export table
    uint16_t    ordinal;     // ordinal number (used when importing by ordinal)
    bool        byOrdinal;   // true = imported by ordinal, false = imported by name
};

// ============================================================================
// Import DLL - an imported DLL with all its imported functions
// ============================================================================
struct ImportDllInfo {
    std::string                 dllName;    // e.g. "kernel32.dll"
    std::vector<ImportFunction> functions;  // list of imported functions from this DLL
};

struct DependencyResult {
    std::string dllName;           // e.g. "kernel32.dll"
    std::wstring fullPath;         // resolved full path on disk
    bool        found;             // true if the DLL was located on the system
    bool        isApiSet;          // true if this is an API Set (api-ms-* or ext-ms-*)
    bool        archMismatch;      // true if the DLL architecture does not match the analyzed PE
    std::vector<std::string> missingFunctions;  // imported functions not found in the DLL's exports
    std::vector<ImportFunction> functions;       // all imported functions from this DLL
};

struct DependencyReport {
    std::vector<DependencyResult> dependencies;
    int totalDlls;
    int foundDlls;
    int missingDlls;
    int apiSetDlls;
    int totalMissingFunctions;
};
