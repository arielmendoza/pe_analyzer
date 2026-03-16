#define _CRT_SECURE_NO_WARNINGS
#include "pe_parser.h"
#include <ctime>

pe_parser::pe_parser(const pe_file& file) : m_file(file) {}

DosHeaderInfo pe_parser::ParseDosHeader()
{
	auto dos = m_file.At<IMAGE_DOS_HEADER>(0);
	if (!dos) return dhi;
	dhi.magic = dos->e_magic;
	dhi.lfanew = dos->e_lfanew;
	dhi.hasDosStub = (dos->e_lfanew > sizeof(IMAGE_DOS_HEADER));
	dhi.dosStubSize = dhi.hasDosStub ? (dos->e_lfanew - sizeof(IMAGE_DOS_HEADER)) : 0;
	return dhi;
}

FileHeaderInfo pe_parser::ParseFileHeader()
{
	FileHeaderInfo fhi;
	auto Header = m_file.At<IMAGE_FILE_HEADER>(dhi.lfanew + 4);
	if (!Header) return fhi;
	fhi.machine = Header->Machine;
	fhi.numberOfSections = Header->NumberOfSections;
	fhi.timeDateStamp = Header->TimeDateStamp;
	fhi.characteristics = Header->Characteristics;

	time_t rawTime = static_cast<time_t>(Header->TimeDateStamp);
	fhi.timeDateStr = std::ctime(&rawTime);
	if (!fhi.timeDateStr.empty() && fhi.timeDateStr.back() == '\n')
		fhi.timeDateStr.pop_back();

	switch (Header->Machine) {
	case 0x14C:  fhi.machineStr = "x86";     break;
	case 0x8664: fhi.machineStr = "x64";     break;
	case 0xAA64: fhi.machineStr = "ARM64";   break;
	default:     fhi.machineStr = "Unknown";  break;
	}

	if (fhi.characteristics & 0x0001) fhi.characteristicFlags.push_back("RELOCS_STRIPPED");
	if (fhi.characteristics & 0x0002) fhi.characteristicFlags.push_back("EXECUTABLE_IMAGE");
	if (fhi.characteristics & 0x0004) fhi.characteristicFlags.push_back("LINE_NUMS_STRIPPED");
	if (fhi.characteristics & 0x0020) fhi.characteristicFlags.push_back("LARGE_ADDRESS_AWARE");
	if (fhi.characteristics & 0x0100) fhi.characteristicFlags.push_back("32BIT_MACHINE");
	if (fhi.characteristics & 0x0200) fhi.characteristicFlags.push_back("DEBUG_STRIPPED");
	if (fhi.characteristics & 0x1000) fhi.characteristicFlags.push_back("SYSTEM");
	if (fhi.characteristics & 0x2000) fhi.characteristicFlags.push_back("DLL");

	return fhi;
}

OptionalHeaderInfo pe_parser::ParseOptionalHeader()
{
	OptionalHeaderInfo ohi;
	size_t offset = dhi.lfanew + 4 + sizeof(IMAGE_FILE_HEADER);

	if (m_file.Is64Bit()) {
		auto opt = m_file.At<IMAGE_OPTIONAL_HEADER64>(offset);
		if (!opt) return ohi;
		ohi.is64 = true;
		ohi.imageBase = opt->ImageBase;
		ohi.entryPoint = opt->AddressOfEntryPoint;
		ohi.sectionAlignment = opt->SectionAlignment;
		ohi.fileAlignment = opt->FileAlignment;
		ohi.sizeOfImage = opt->SizeOfImage;
		ohi.sizeOfHeaders = opt->SizeOfHeaders;
		ohi.subsystem = opt->Subsystem;
		ohi.dllCharacteristics = opt->DllCharacteristics;
		ohi.majorLinkerVersion = opt->MajorLinkerVersion;
		ohi.minorLinkerVersion = opt->MinorLinkerVersion;
		ohi.checksum = opt->CheckSum;
	}
	else {
		auto opt = m_file.At<IMAGE_OPTIONAL_HEADER32>(offset);
		if (!opt) return ohi;
		ohi.is64 = false;
		ohi.imageBase = static_cast<uint64_t>(opt->ImageBase);
		ohi.entryPoint = static_cast<uint64_t>(opt->AddressOfEntryPoint);
		ohi.sectionAlignment = opt->SectionAlignment;
		ohi.fileAlignment = opt->FileAlignment;
		ohi.sizeOfImage = opt->SizeOfImage;
		ohi.sizeOfHeaders = opt->SizeOfHeaders;
		ohi.subsystem = opt->Subsystem;
		ohi.dllCharacteristics = opt->DllCharacteristics;
		ohi.majorLinkerVersion = opt->MajorLinkerVersion;
		ohi.minorLinkerVersion = opt->MinorLinkerVersion;
		ohi.checksum = opt->CheckSum;
	}

	// Decode subsystem
	switch (ohi.subsystem) {
	case 0:  ohi.subsystemStr = "Unknown";            break;
	case 1:  ohi.subsystemStr = "Native";             break;
	case 2:  ohi.subsystemStr = "Windows GUI";        break;
	case 3:  ohi.subsystemStr = "Windows Console";    break;
	case 5:  ohi.subsystemStr = "OS/2 Console";       break;
	case 7:  ohi.subsystemStr = "POSIX Console";      break;
	case 9:  ohi.subsystemStr = "Windows CE GUI";     break;
	case 10: ohi.subsystemStr = "EFI Application";    break;
	case 11: ohi.subsystemStr = "EFI Boot Service Driver"; break;
	case 12: ohi.subsystemStr = "EFI Runtime Driver"; break;
	case 13: ohi.subsystemStr = "EFI ROM";            break;
	case 14: ohi.subsystemStr = "Xbox";               break;
	case 16: ohi.subsystemStr = "Windows Boot App";   break;
	default: ohi.subsystemStr = "Unknown";            break;
	}

	// Decode DLL characteristics flags
	if (ohi.dllCharacteristics & 0x0020) ohi.dllCharFlags.push_back("HIGH_ENTROPY_VA");
	if (ohi.dllCharacteristics & 0x0040) ohi.dllCharFlags.push_back("DYNAMIC_BASE (ASLR)");
	if (ohi.dllCharacteristics & 0x0080) ohi.dllCharFlags.push_back("FORCE_INTEGRITY");
	if (ohi.dllCharacteristics & 0x0100) ohi.dllCharFlags.push_back("NX_COMPAT (DEP)");
	if (ohi.dllCharacteristics & 0x0200) ohi.dllCharFlags.push_back("NO_ISOLATION");
	if (ohi.dllCharacteristics & 0x0400) ohi.dllCharFlags.push_back("NO_SEH");
	if (ohi.dllCharacteristics & 0x0800) ohi.dllCharFlags.push_back("NO_BIND");
	if (ohi.dllCharacteristics & 0x1000) ohi.dllCharFlags.push_back("APPCONTAINER");
	if (ohi.dllCharacteristics & 0x2000) ohi.dllCharFlags.push_back("WDM_DRIVER");
	if (ohi.dllCharacteristics & 0x4000) ohi.dllCharFlags.push_back("GUARD_CF");
	if (ohi.dllCharacteristics & 0x8000) ohi.dllCharFlags.push_back("TERMINAL_SERVER_AWARE");

	return ohi;
}

std::vector<SectionInfo> pe_parser::ParseSections()
{
	std::vector<SectionInfo> sections;
	FileHeaderInfo fhi = ParseFileHeader();
	if (fhi.numberOfSections == 0) return sections;

	// Section table starts immediately after the Optional Header:
	// offset = e_lfanew + 4 (PE sig) + sizeof(IMAGE_FILE_HEADER) + SizeOfOptionalHeader
	auto fileHdr = m_file.At<IMAGE_FILE_HEADER>(dhi.lfanew + 4);
	if (!fileHdr) return sections;
	uint16_t optHeaderSize = fileHdr->SizeOfOptionalHeader;

	size_t sectionTableOffset = dhi.lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + optHeaderSize;

	for (uint16_t i = 0; i < fhi.numberOfSections; ++i) {
		size_t secOffset = sectionTableOffset + (i * sizeof(IMAGE_SECTION_HEADER));
		auto sec = m_file.At<IMAGE_SECTION_HEADER>(secOffset);
		if (!sec) break;

		SectionInfo si;

		// Section name is 8 bytes and may not be null-terminated
		char nameBuf[9] = {};
		memcpy(nameBuf, sec->Name, 8);
		si.name = nameBuf;

		si.virtualSize = sec->Misc.VirtualSize;
		si.virtualAddress = sec->VirtualAddress;
		si.rawSize = sec->SizeOfRawData;
		si.rawOffset = sec->PointerToRawData;
		si.characteristics = sec->Characteristics;

		// Decode section characteristic flags
		if (si.characteristics & 0x00000020) si.flags.push_back("CODE");
		if (si.characteristics & 0x00000040) si.flags.push_back("INITIALIZED_DATA");
		if (si.characteristics & 0x00000080) si.flags.push_back("UNINITIALIZED_DATA");
		if (si.characteristics & 0x02000000) si.flags.push_back("DISCARDABLE");
		if (si.characteristics & 0x04000000) si.flags.push_back("NOT_CACHED");
		if (si.characteristics & 0x08000000) si.flags.push_back("NOT_PAGED");
		if (si.characteristics & 0x10000000) si.flags.push_back("SHARED");
		if (si.characteristics & 0x20000000) si.flags.push_back("EXECUTE");
		if (si.characteristics & 0x40000000) si.flags.push_back("READ");
		if (si.characteristics & 0x80000000) si.flags.push_back("WRITE");

		// Calculate Shannon entropy for the section's raw data
		si.entropy = 0.0;
		si.entropyVerdict = "Empty";
		if (sec->SizeOfRawData > 0 && sec->PointerToRawData > 0) {
			auto rawData = m_file.RawBytes(sec->PointerToRawData, sec->SizeOfRawData);
			if (rawData) {
				size_t freq[256] = {};
				for (size_t b = 0; b < sec->SizeOfRawData; ++b) {
					freq[rawData[b]]++;
				}
				double entropy = 0.0;
				double size = static_cast<double>(sec->SizeOfRawData);
				for (int j = 0; j < 256; ++j) {
					if (freq[j] > 0) {
						double p = static_cast<double>(freq[j]) / size;
						entropy -= p * log2(p);
					}
				}
				si.entropy = entropy;

				if (entropy < 1.0)      si.entropyVerdict = "Empty/Null";
				else if (entropy < 5.0) si.entropyVerdict = "Normal (code/data)";
				else if (entropy < 6.5) si.entropyVerdict = "High (compressed?)";
				else if (entropy < 7.5) si.entropyVerdict = "Very High (packed?)";
				else                    si.entropyVerdict = "Extreme (encrypted/compressed)";
			}
		}

		sections.push_back(si);
	}

	return sections;
}

std::vector<ImportDllInfo> pe_parser::ParseImports()
{
	std::vector<ImportDllInfo> vIDllinfo;

	uint32_t importRVA = 0;
	if (m_file.Is64Bit()) {
		auto nt = m_file.At<IMAGE_NT_HEADERS64>(dhi.lfanew);
		if (!nt) return vIDllinfo;
		importRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
	}
	else {
		auto nt = m_file.At<IMAGE_NT_HEADERS32>(dhi.lfanew);
		if (!nt) return vIDllinfo;
		importRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
	}

	if (importRVA == 0) return vIDllinfo;

	auto desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(m_file.RvaToPtr(importRVA));
	if (!desc) return vIDllinfo;

	// Safety cap: no legitimate PE imports more than 1024 DLLs
	const size_t kMaxDlls = 1024;
	size_t dllCount = 0;

	while (desc->Name != 0 && dllCount < kMaxDlls) {
		ImportDllInfo IDllinfo;
		const char* name = m_file.RvaToPtr(desc->Name);
		if (name) IDllinfo.dllName = name;

		// Prefer OriginalFirstThunk (INT); fall back to FirstThunk (IAT)
		uint32_t thunkRVA = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;

		// Safety cap: no legitimate DLL imports more than 4096 functions
		const size_t kMaxImports = 4096;

		if (m_file.Is64Bit()) {
			auto thunk = reinterpret_cast<const uint64_t*>(m_file.RvaToPtr(thunkRVA));
			if (thunk) {
				size_t count = 0;
				while (*thunk != 0 && count < kMaxImports) {
					ImportFunction func;
					if (*thunk & 0x8000000000000000ULL) {
						// High bit set: imported by ordinal
						func.byOrdinal = true;
						func.ordinal = static_cast<uint16_t>(*thunk & 0xFFFF);
						func.hint = 0;
					}
					else {
						auto nameEntry = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
							m_file.RvaToPtr(static_cast<uint32_t>(*thunk)));
						if (nameEntry) {
							func.byOrdinal = false;
							func.hint = nameEntry->Hint;
							func.name = nameEntry->Name;
							func.ordinal = 0;
						}
					}
					IDllinfo.functions.push_back(func);
					thunk++;
					count++;
				}
			}
		}
		else {
			auto thunk = reinterpret_cast<const uint32_t*>(m_file.RvaToPtr(thunkRVA));
			if (thunk) {
				size_t count = 0;
				while (*thunk != 0 && count < kMaxImports) {
					ImportFunction func;
					if (*thunk & 0x80000000) {
						// High bit set: imported by ordinal
						func.byOrdinal = true;
						func.ordinal = static_cast<uint16_t>(*thunk & 0xFFFF);
						func.hint = 0;
					}
					else {
						auto nameEntry = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
							m_file.RvaToPtr(*thunk));
						if (nameEntry) {
							func.byOrdinal = false;
							func.hint = nameEntry->Hint;
							func.name = nameEntry->Name;
							func.ordinal = 0;
						}
					}
					IDllinfo.functions.push_back(func);
					thunk++;
					count++;
				}
			}
		}

		vIDllinfo.push_back(IDllinfo);
		desc++;
		dllCount++;
	}

	return vIDllinfo;
}

ExportInfo pe_parser::ParseExports()
{
	ExportInfo info;

	// 1. Get Export Directory RVA (data directory index 0)
	uint32_t exportRVA = 0;
	uint32_t exportSize = 0;

	if (m_file.Is64Bit()) {
		auto nt = m_file.At<IMAGE_NT_HEADERS64>(dhi.lfanew);
		if (!nt) return info;
		exportRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
		exportSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
	}
	else {
		auto nt = m_file.At<IMAGE_NT_HEADERS32>(dhi.lfanew);
		if (!nt) return info;
		exportRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
		exportSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
	}

	if (exportRVA == 0 || exportSize == 0) return info;

	// 2. Read IMAGE_EXPORT_DIRECTORY
	auto expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(m_file.RvaToPtr(exportRVA));
	if (!expDir) return info;

	info.base = expDir->Base;
	const char* dllNamePtr = m_file.RvaToPtr(expDir->Name);
	if (dllNamePtr) info.dllName = dllNamePtr;
	info.numberOfFunctions = expDir->NumberOfFunctions;
	info.numberOfNames = expDir->NumberOfNames;

	// The three export tables: EAT (addresses), ENT (names), EOT (ordinals)
	auto addressTable = reinterpret_cast<const uint32_t*>(m_file.RvaToPtr(expDir->AddressOfFunctions));
	auto nameTable    = reinterpret_cast<const uint32_t*>(m_file.RvaToPtr(expDir->AddressOfNames));
	auto ordinalTable = reinterpret_cast<const uint16_t*>(m_file.RvaToPtr(expDir->AddressOfNameOrdinals));

	if (!addressTable) return info;

	// First pass: iterate all entries in the Export Address Table
	for (uint32_t i = 0; i < info.numberOfFunctions; i++) {
		ExportFunction exf;
		exf.ordinal = i + expDir->Base;
		exf.rva = addressTable[i];
		exf.hasName = false;
		exf.isForwarded = false;

		// A forwarded export's RVA falls within the export directory's address range
		if (exf.rva >= exportRVA && exf.rva < exportRVA + exportSize) {
			exf.isForwarded = true;
			const char* fwd = m_file.RvaToPtr(exf.rva);
			if (fwd) exf.forwardedTo = fwd;
		}

		info.functions.push_back(exf);
	}

	// Second pass: assign names to named exports via the ENT/EOT tables
	if (nameTable && ordinalTable) {
		for (uint32_t i = 0; i < info.numberOfNames; i++) {
			uint16_t idx = ordinalTable[i];  // index into the EAT
			const char* funcName = m_file.RvaToPtr(nameTable[i]);
			if (funcName && idx < info.functions.size()) {
				info.functions[idx].name = funcName;
				info.functions[idx].hasName = true;
			}
		}
	}

	return info;
}
