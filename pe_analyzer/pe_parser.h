#pragma once
#include "pe_file.h"
#include "pe_types.h"

struct ExportFunction {
    uint32_t    ordinal;
    uint32_t    rva;
    std::string name;
    std::string forwardedTo;
    bool        isForwarded;
    bool        hasName;
};

struct ExportInfo {
    std::string                  dllName;
    uint32_t                     base;
    uint32_t                     numberOfFunctions;
    uint32_t                     numberOfNames;
    std::vector<ExportFunction>  functions;
};

class pe_parser {
private:
    const pe_file& m_file;
    DosHeaderInfo dhi;

public:
    pe_parser(const pe_file& file);

    DosHeaderInfo           ParseDosHeader();
    FileHeaderInfo          ParseFileHeader();
    OptionalHeaderInfo      ParseOptionalHeader();
    std::vector<SectionInfo> ParseSections();
    std::vector<ImportDllInfo> ParseImports();
    ExportInfo ParseExports();
};
