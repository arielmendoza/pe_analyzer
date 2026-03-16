// pe_depwalker.h
#pragma once
#include "pe_file.h"
#include "pe_parser.h"
#include "pe_types.h"
#include <algorithm>

class pe_depwalker {
private:
    const pe_file& m_file;
    pe_parser m_parser;
    std::wstring m_appDir;  // directory of the analyzed executable

    std::wstring FindDll(const std::string& dllName);
    bool IsApiSet(const std::string& dllName);

public:
    pe_depwalker(const pe_file& file, const std::wstring& appDir);
    DependencyReport Analyze();
};
