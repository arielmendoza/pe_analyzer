#include "pe_depwalker.h"

pe_depwalker::pe_depwalker(const pe_file& file, const std::wstring& appDir)
    : m_file(file), m_parser(file), m_appDir(appDir) {
}

bool pe_depwalker::IsApiSet(const std::string& dllName)
{
    std::string lower = dllName;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    if (lower.rfind("api-ms-", 0) == 0)
        return true;
    if (lower.rfind("ext-ms-", 0) == 0)
        return true;
    return false;
}

std::wstring pe_depwalker::FindDll(const std::string& dllName)
{
    std::wstring wideName(dllName.begin(), dllName.end());
    wchar_t fullPath[MAX_PATH] = {};

    // Search in the application directory first (side-by-side / local DLLs)
    if (!m_appDir.empty()) {
        std::wstring appPath = m_appDir + L"\\" + wideName;
        DWORD attrs = GetFileAttributesW(appPath.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES) {
            return appPath;
        }
    }

    // Fall back to SearchPathW (searches System32, Windows, and directories in PATH)
    DWORD result = SearchPathW(NULL, wideName.c_str(), NULL, MAX_PATH, fullPath, NULL);
    if (result > 0 && result < MAX_PATH)
        return fullPath;

    return L"";
}

DependencyReport pe_depwalker::Analyze()
{
    DependencyReport report = {};

    // ParseDosHeader must be called first to initialize dhi.lfanew inside pe_parser
    m_parser.ParseDosHeader();
    auto imports = m_parser.ParseImports();

    for (const auto& imp : imports) {
        DependencyResult dep;
        dep.dllName = imp.dllName;
        dep.functions = imp.functions;
        dep.isApiSet = IsApiSet(imp.dllName);
        dep.archMismatch = false;

        // Locate the DLL on disk
        if (dep.isApiSet) {
            // API Sets are virtual contracts; they don't exist as real files
            dep.found = true;
            dep.fullPath = L"(API Set)";
        }
        else {
            dep.fullPath = FindDll(imp.dllName);
            dep.found = !dep.fullPath.empty();
        }

        // If the DLL was found and is not an API Set, verify imported functions
        if (dep.found && !dep.isApiSet) {
            pe_file dllFile;
            if (dllFile.Open(dep.fullPath)) {
                // Check architecture match
                if (dllFile.Is64Bit() != m_file.Is64Bit()) {
                    dep.archMismatch = true;
                }
                else {
                    // Parse the DLL's exports and cross-reference each imported function
                    pe_parser dllParser(dllFile);
                    dllParser.ParseDosHeader();
                    auto exports = dllParser.ParseExports();

                    for (const auto& impf : imp.functions) {
                        if (impf.byOrdinal) {
                            // Look up by ordinal
                            bool found = false;
                            for (const auto& expf : exports.functions) {
                                if (expf.ordinal == impf.ordinal) {
                                    found = true;
                                    break;
                                }
                            }
                            if (!found)
                                dep.missingFunctions.push_back("[ordinal " + std::to_string(impf.ordinal) + "]");
                        }
                        else {
                            // Look up by name (case-insensitive)
                            std::string importLower = impf.name;
                            std::transform(importLower.begin(), importLower.end(), importLower.begin(), ::tolower);
                            bool found = false;
                            for (const auto& expf : exports.functions) {
                                std::string exportLower = expf.name;
                                std::transform(exportLower.begin(), exportLower.end(), exportLower.begin(), ::tolower);
                                if (importLower == exportLower) {
                                    found = true;
                                    break;
                                }
                            }
                            if (!found)
                                dep.missingFunctions.push_back(impf.name);
                        }
                    }
                }
            }
            else {
                // File exists on disk but could not be opened as a valid PE
                dep.found = false;
            }
        }

        report.dependencies.push_back(dep);
    }

    // Compute summary totals
    report.totalDlls = static_cast<int>(report.dependencies.size());
    report.foundDlls = 0;
    report.missingDlls = 0;
    report.apiSetDlls = 0;
    report.totalMissingFunctions = 0;

    for (const auto& dep : report.dependencies) {
        if (dep.isApiSet)
            report.apiSetDlls++;
        else if (dep.found)
            report.foundDlls++;
        else
            report.missingDlls++;
        report.totalMissingFunctions += static_cast<int>(dep.missingFunctions.size());
    }

    return report;
}
